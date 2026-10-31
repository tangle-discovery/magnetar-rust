#!/usr/bin/env python3
"""Independent source/accounting audit; consumes existing marks, adds none.

source: bind exact git objects, release profiles and archived timing arithmetic.
scale: build an immutable source export, prove/verify a fixed input at 14/15/16.
replay: validate saved receipts, hashes, headers, and accounting without proving.
All times are raw host measurements; no hardware normalization is performed.
"""
import argparse
import csv
import hashlib
import io
import json
import math
import os
from pathlib import Path
import platform
import re
import resource
import shutil
import struct
import subprocess
import sys
import tarfile
import time
import tomllib

INHERITED = "9a945f651e3b2f2e1b1e78901c497ea10b9872e5"
RC3 = "112c26573e242ca91f60ab1f885e1ca956c6faac"
ARCHIVE = "24dc2b507741ffa4ce235cae1e444731bf6ae9fe"


def sha(b):
    return hashlib.sha256(b).hexdigest()


def git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args])


def blob(repo, rev, name):
    return git(repo, "show", f"{rev}:{name}")


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def ratio(a, b, ta, tb):
    assert all(math.isfinite(x) and x > 0 for x in (a, b, ta, tb))
    assert tb > ta
    raw = b / a
    doublings = math.log2(tb / ta)
    return {"raw_ratio": raw, "doublings": doublings,
            "per_doubling": raw ** (1 / doublings),
            "time_exponent": math.log2(raw) / doublings}


def source_audit(repo, out):
    out.mkdir(parents=True, exist_ok=False)
    profiles = []
    for label, rev in (("rc3", RC3), ("inherited", INHERITED), ("archive", ARCHIVE)):
        manifest = blob(repo, rev, "Cargo.toml")
        profile = tomllib.loads(manifest.decode())["profile"]["release"]
        assert profile["opt-level"] == 3
        files = {}
        names = git(repo, "ls-tree", "-r", "--name-only", rev).decode().splitlines()
        for name in names:
            if name.endswith("Cargo.toml") and not name.startswith("vendor/"):
                data = blob(repo, rev, name)
                doc = tomllib.loads(data.decode())
                if "profile" in doc or name == "Cargo.toml":
                    files[name] = {"sha256": sha(data), "profiles": doc.get("profile", {})}
        for name in ("Cargo.toml", "Cargo.lock", ".cargo/config.toml",
                     "magnetar.json", "crates/mpcs/src/params.rs",
                     "crates/mprove/src/bin/magnetar-prove.rs"):
            data = blob(repo, rev, name)
            dest = out / "sources" / label / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            files[name] = {**files.get(name, {}), "sha256": sha(data)}
        profiles.append({"label": label, "commit": rev,
                         "tree": git(repo, "rev-parse", rev + "^{tree}").decode().strip(),
                         "release": profile, "files": files})
    receipts = []
    for folder in ("c3-scale-20261020", "after-vsouter"):
        paths = [f"benches/{folder}/summary.csv", f"benches/{folder}/stages.csv"]
        paths += [f"benches/{folder}/logs/verify-scale.{k}.log" for k in (12, 14, 16)]
        raw = {}
        for name in paths:
            data = blob(repo, ARCHIVE, name)
            (out / folder).mkdir(exist_ok=True)
            (out / folder / Path(name).name).write_bytes(data)
            raw[Path(name).name] = {"git_path": name, "sha256": sha(data)}
        summary = list(csv.DictReader(io.StringIO(blob(repo, ARCHIVE, paths[0]).decode())))
        stages = list(csv.DictReader(io.StringIO(blob(repo, ARCHIVE, paths[1]).decode())))
        rows = []
        for k in (12, 14, 16):
            row = next(r for r in summary if r["guest"] == "verify-scale" and int(r["point_log2_t"]) == k)
            assert row["outcome"] == "ok" and int(row["log2_t"]) == k
            t = 1 << int(row["log2_t"])
            retired = int(row["retired"])
            assert 0 < retired <= t
            outer = float(next(r["seconds"] for r in stages if r["guest"] == "verify-scale"
                               and int(r["point_log2_t"]) == k and r["stage"] == "vs:outer"))
            log = (out / folder / f"verify-scale.{k}.log").read_text()
            assert abs(float(re.search(r"\[c3-timing\]\s+vs:outer\s+([\d.]+) s", log)[1]) - outer) < 1e-8
            assert int(re.search(r"^ELAPSED_MS (\d+)$", log, re.M)[1]) == int(row["prove_ms"])
            rows.append({"log2_t": k, "T": t, "retired": retired,
                         "seed_a": int(row["seed_a"]), "outer_s": outer,
                         "whole_cli_wall_s": int(row["prove_ms"]) / 1000,
                         "padded_cycles_per_s": t / (int(row["prove_ms"]) / 1000),
                         "retired_cycles_per_s": retired / (int(row["prove_ms"]) / 1000)})
        receipts.append({"archive": folder, "evidence_commit": ARCHIVE, "raw_files": raw,
                         "rows": rows,
                         "growth_14_16": ratio(rows[1]["outer_s"], rows[2]["outer_s"], rows[1]["T"], rows[2]["T"]),
                         "runtime_binary_sha256": "UNKNOWN", "exact_build_environment": "UNKNOWN"})
    result = {"schema": "prover-cost-source-v1", "profiles": profiles,
              "archived": receipts, "dispute": {"id": "c309bb08b9af", "status": "OPEN",
              "note": "Arithmetic validates archived data; wall ratios do not establish an impossibility theorem or adjudicate the referee."}}
    write_json(out / "source-audit.json", result)
    print("SOURCE_CHECKS_OK opt-level=3; archived ratios recomputed; dispute OPEN")


def host():
    values = {"hostname": platform.node(), "platform": platform.platform(),
              "machine": platform.machine(), "cpu_count": os.cpu_count(),
              "affinity": sorted(os.sched_getaffinity(0))}
    for key, path in (("cpuinfo", "/proc/cpuinfo"), ("cgroup", "/proc/self/cgroup"),
                      ("cpu_max", "/sys/fs/cgroup/cpu.max"),
                      ("cpuset", "/sys/fs/cgroup/cpuset.cpus.effective"),
                      ("memory_max", "/sys/fs/cgroup/memory.max")):
        try:
            text = Path(path).read_text()
            if key == "cpuinfo":
                text = "\n".join(text.splitlines()[:28])
            values[key] = text
        except OSError as exc:
            values[key] = str(exc)
    return values


def run_timed(argv, env, cwd, log):
    """wait4 returns accounting for this particular child, including threads."""
    with open(log, "wb") as stream:
        start = time.monotonic()
        proc = subprocess.Popen(argv, cwd=cwd, env=env, stdout=stream, stderr=subprocess.STDOUT)
        _, status, usage = os.wait4(proc.pid, 0)
        proc.returncode = os.waitstatus_to_exitcode(status)
        elapsed = time.monotonic() - start
    return {"argv": argv, "exit": proc.returncode, "wall_s": elapsed,
            "user_s": usage.ru_utime, "system_s": usage.ru_stime,
            "maxrss_kib": usage.ru_maxrss,
            "avg_cpu_parallelism": (usage.ru_utime + usage.ru_stime) / elapsed,
            "log_sha256": sha(Path(log).read_bytes()), "log": Path(log).name}


def header(data):
    assert len(data) >= 16 and data[:4] == b"MAGP", "invalid proof header"
    version, k, retired = struct.unpack_from("<III", data, 4)
    assert 0 < k <= 24 and 0 < retired <= (1 << k), "invalid actual work"
    return {"magic": "MAGP", "version": version, "log2_t": k,
            "T": 1 << k, "retired": retired, "proof_bytes": len(data)}


def parse_marks(log):
    # c3 and mspartan have independent LAST clocks. Never add vs:* to prove_vs.
    marks = [(m[1], None if m[2] == "start" else float(m[2])) for m in
             re.finditer(r"\[c3-timing\]\s+(\S+)\s+(start|[\d.]+)(?: s)?", log)]
    outer = [v for name, v in marks if name == "vs:outer" and v is not None]
    assert len(outer) == 1, "missing/duplicate outer mark"
    assert all(v is None or math.isfinite(v) and v >= 0 for _, v in marks)
    return {"outer_s": outer[0], "marks": marks,
            "note": "Separate clocks and nested marks retained; no naive all-mark total."}


def scale(repo, out, rev, program, input_path, cargo, rustc, threads):
    out.mkdir(parents=True, exist_ok=False)
    source = out / "source"
    source.mkdir()
    data = git(repo, "archive", rev)
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        tar.extractall(source, filter="data")
    env = os.environ.copy()
    # Explicit experiment policy: no inherited diagnostic/debug knobs or compiler overrides.
    removed = {k: v for k, v in env.items() if k.startswith(("MAGNETAR_", "RUST", "CARGO_PROFILE_", "RAYON_"))}
    for key in removed:
        env.pop(key)
    env.update({"RUSTC_WRAPPER": "", "RUSTC": str(rustc),
                "CARGO_TARGET_DIR": str(out / "target"), "CARGO_BUILD_JOBS": "8"})
    info = {"schema": "prover-cost-scaling-v1", "source_commit": rev,
            "source_tree": git(repo, "rev-parse", rev + "^{tree}").decode().strip(),
            "source_archive_sha256": sha(data), "host": host(),
            "cargo": subprocess.check_output([str(cargo), "-V"]).decode().strip(),
            "rustc": subprocess.check_output([str(rustc), "-Vv"]).decode(),
            "release_profile": tomllib.loads((source / "Cargo.toml").read_text())["profile"]["release"],
            "removed_environment_names": sorted(removed),
            "environment": {"MAGNETAR_THREADS": str(threads), "RAYON_NUM_THREADS": str(threads),
                            "MAGNETAR_TIMING": "1", "RUSTC_WRAPPER": "", "RUSTC": str(rustc)},
            "scope": "whole CLI includes preprocess, execute/trace, prove, self-verify, writes",
            "warmup": "one unrecorded-performance run at 2^14", "repetitions": 1,
            "limitation": "pilot ladder, not paper median-of-three or same-workload paper comparison",
            "rows": []}
    info["build"] = run_timed([str(cargo), "build", "--release", "--offline", "--locked"], env, source, out / "build.log")
    write_json(out / "scaling.json", info)
    assert info["build"]["exit"] == 0, "build failed; receipt retained"
    binaries = {n: out / "target" / "release" / n for n in
                ("magnetar-preprocess", "magnetar-prove", "magnetar-verify")}
    info["binaries"] = {n: sha(p.read_bytes()) for n, p in binaries.items()}
    elf = source / program
    seed = input_path.read_bytes()
    assert len(seed) == 32
    (out / "seed.bin").write_bytes(seed)
    info.update({"program": program, "elf_sha256": sha(elf.read_bytes()),
                 "seed_hex": seed.hex(), "input_sha256": sha(seed)})
    env.update({"MAGNETAR_THREADS": str(threads), "RAYON_NUM_THREADS": str(threads), "MAGNETAR_TIMING": "1"})
    info["preprocess"] = run_timed([str(binaries["magnetar-preprocess"]), "--program", str(elf), "--vk", str(out / "vk.bin")], env, source, out / "preprocess.log")
    assert info["preprocess"]["exit"] == 0
    for label, k in (("warmup", 14), ("e14", 14), ("e15", 15), ("e16", 16)):
        point = out / label
        point.mkdir()
        args = [str(binaries["magnetar-prove"]), "--program", str(elf), "--input", str(out / "seed.bin"),
                "--cycles", str(1 << k), "--proof", str(point / "proof.bin"), "--public", str(point / "public.json")]
        row = {"label": label, "requested_cycles": 1 << k, "host": info["host"]["hostname"],
               "input_sha256": info["input_sha256"], "elf_sha256": info["elf_sha256"]}
        row["prove"] = run_timed(args, env, source, point / "prove.log")
        info["rows"].append(row)
        write_json(out / "scaling.json", info)
        assert row["prove"]["exit"] == 0, "prove failed; receipt retained"
        proof = (point / "proof.bin").read_bytes()
        row.update(header(proof))
        row["proof_sha256"] = sha(proof)
        row["header_hex"] = proof[:16].hex()
        row["public_sha256"] = sha((point / "public.json").read_bytes())
        row["public"] = json.loads((point / "public.json").read_text())
        row["marks"] = parse_marks((point / "prove.log").read_text())
        row["padded_cycles_per_s"] = row["T"] / row["prove"]["wall_s"]
        row["retired_cycles_per_s"] = row["retired"] / row["prove"]["wall_s"]
        row["verify"] = run_timed([str(binaries["magnetar-verify"]), "--vk", str(out / "vk.bin"),
            "--cycles", str(1 << k), "--proof", str(point / "proof.bin"), "--public", str(point / "public.json")],
            env, source, point / "verify.log")
        write_json(out / "scaling.json", info)
        assert row["verify"]["exit"] == 0, "separate verify rejected"
        # This ladder is about fixed source/input/host scaling at actual T.
        assert row["T"] == 1 << k, "requested/actual mismatch; do not compare requested cycles"
        print(f"VERIFIED {label} T={row['T']} retired={row['retired']} wall_s={row['prove']['wall_s']:.6f}", flush=True)
    validate_scaling(info)
    measured = info["rows"][1:]
    info["growth"] = [{"from": a["label"], "to": b["label"],
        "whole_cli": ratio(a["prove"]["wall_s"], b["prove"]["wall_s"], a["T"], b["T"]),
        "outer": ratio(a["marks"]["outer_s"], b["marks"]["outer_s"], a["T"], b["T"])}
        for a, b in zip(measured, measured[1:])]
    write_json(out / "scaling.json", info)
    print("SCALING_CHECKS_OK fixed source/input/host; actual T and retired; separate verify")


def validate_scaling(info):
    assert info["build"]["exit"] == 0 and info["release_profile"]["opt-level"] == 3
    assert len(info["rows"]) == 4
    for row in info["rows"]:
        assert row["prove"]["exit"] == 0 and row["verify"]["exit"] == 0
        assert row["T"] == 1 << row["log2_t"] == row["requested_cycles"]
        assert 0 < row["retired"] <= row["T"]
        assert row["host"] == info["host"]["hostname"]
        assert row["input_sha256"] == info["input_sha256"] and row["elf_sha256"] == info["elf_sha256"]
        assert row["public"]["input"] == info["seed_hex"]
        assert all(math.isfinite(row["prove"][key]) and row["prove"][key] >= 0
                   for key in ("wall_s", "user_s", "system_s", "maxrss_kib"))
        assert row["prove"]["wall_s"] > 0
        assert math.isclose(row["padded_cycles_per_s"], row["T"] / row["prove"]["wall_s"])
        assert math.isclose(row["retired_cycles_per_s"], row["retired"] / row["prove"]["wall_s"])
    assert len({r["retired"] for r in info["rows"]}) == 1, "fixed input changed retired work"
    assert len({r["public_sha256"] for r in info["rows"]}) == 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    a = sub.add_parser("source")
    a.add_argument("--repo", type=Path, required=True)
    a.add_argument("--out", type=Path, required=True)
    b = sub.add_parser("scale")
    b.add_argument("--repo", type=Path, required=True)
    b.add_argument("--out", type=Path, required=True)
    b.add_argument("--rev", default=INHERITED)
    b.add_argument("--program", default="guests/bench-bin/verify-scale.elf")
    b.add_argument("--input", type=Path, required=True)
    b.add_argument("--cargo", type=Path, required=True)
    b.add_argument("--rustc", type=Path, required=True)
    b.add_argument("--threads", type=int, default=12)
    args = parser.parse_args()
    if args.mode == "source":
        source_audit(args.repo.resolve(), args.out.resolve())
    else:
        assert 1 <= args.threads <= 128
        scale(args.repo.resolve(), args.out.resolve(), args.rev, args.program,
              args.input.resolve(), args.cargo.absolute(), args.rustc.absolute(), args.threads)


if __name__ == "__main__":
    main()
