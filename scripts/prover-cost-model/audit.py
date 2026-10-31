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
    # These receipts existed in rc3; later Route-A Fibonacci receipts are distinct.
    rate_rows = []
    for label, folder, paper_rate in (("fibonacci", "benches/verify-scale/e20", 7.54e6),
            ("stream-copy", "benches/verify-scale/stream-copy-scale/e20", 6.53e6)):
        files = {}
        dest = out / "rc3-rates" / label
        dest.mkdir(parents=True)
        for name in ("proof.bin", "prove.log", "seed.bin", "public.json", "vk.bin"):
            data = blob(repo, RC3, folder + "/" + name)
            files[name] = {"git_path": folder + "/" + name, "sha256": sha(data), "bytes": len(data)}
            if name == "proof.bin":
                work = header(data)
                hdr = data[:16].hex()
                (dest / "proof-header.hex").write_text(hdr + "\n")
            elif name == "seed.bin":
                seed = data.hex()
            elif name == "prove.log":
                log = data.decode()
                (dest / name).write_bytes(data)
            elif name == "public.json":
                (dest / name).write_bytes(data)
        wall = int(re.search(r"^WALL_MS (\d+)$", log, re.M)[1]) / 1000
        assert re.search(r"^EXIT 0$", log, re.M)
        rate_rows.append({"label": label, "evidence_commit": RC3, "files": files,
                          "header_hex": hdr, **work, "whole_cli_wall_s": wall,
                          "padded_cycles_per_s": work["T"] / wall,
                          "retired_cycles_per_s": work["retired"] / wall,
                          "paper_table3_2p20_rate": paper_rate,
                          "raw_cross_host_ratio_padded": paper_rate * wall / work["T"],
                          "seed_hex": seed, "runtime_binary_sha256": "UNKNOWN",
                          "workload_equivalence": "UNKNOWN: scale guest vs paper workload",
                          "scope_equivalence": "NO: whole CLI vs paper proving-only",
                          "host_equivalence": "NO: archived Beelink vs paper M4 Max"})
    write_json(out / "rc3-rates.json", rate_rows)
    excerpts = {
        "docs/sources/magnetar-2026-2423.txt": [(938,960),(1226,1241),(1315,1377),
            (1380,1424),(1470,1496),(1748,1761),(1829,1856),(1935,1960)],
        "docs/sources/Ligerito.jl/src/ligero.jl": [(9,65)],
        "crates/mspartan/src/sparse_outer.rs": [(175,201),(716,725),(767,802),(1071,1100)],
        "crates/mspartan/src/zbits.rs": [(259,286)],
        "crates/mpcs/src/mosaic.rs": [(576,585),(640,660),(1472,1502)],
        "crates/mpcs/src/rs.rs": [(1293,1324),(1339,1363),(1775,1806)],
        "crates/mpcs/src/commit.rs": [(190,224),(678,713),(1160,1175)],
        "crates/mpcs/src/ringswitch.rs": [(1210,1263)],
        "crates/mfield/src/tower256.rs": [(104,121)],
        "crates/mprove/src/pcs.rs": [(42,60),(146,181),(642,674)],
        "crates/marith/src/layout.rs": [(88,119),(569,592)],
        "crates/mprove/src/memwire.rs": [(115,136)],
        "crates/mprove/src/memstages_stages.rs": [(43,70)],
        "crates/mprove/src/protocol3.rs": [(96,127)],
        "crates/mprove/src/c3.rs": [(262,287)],
        "crates/mprove/src/bin/magnetar-prove.rs": [(121,145)]}
    manifest = {}
    text = ["Source excerpts: " + INHERITED, "Line numbers count LF, matching nl/sed; PDF form feeds rendered [FORM FEED]."]
    for name, ranges in excerpts.items():
        data = blob(repo, INHERITED, name)
        lines = data.decode().split("\n")
        manifest[name] = {"sha256": sha(data), "ranges": ranges}
        text.append("\nFILE " + name + " sha256=" + sha(data))
        for a, b in ranges:
            text.append(f"\nLINES {a}-{b}")
            text.extend(f"{i}: " + lines[i - 1].replace("\f", "[FORM FEED]")
                        for i in range(a, min(b, len(lines)) + 1))
    write_json(out / "source-manifest.json", manifest)
    (out / "source-excerpts.txt").write_text("\n".join(text) + "\n")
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
        assert row["input_sha256"] == info["input_sha256"]
        if info.get("workload_family"):
            assert row["elf_sha256"] == info["programs"][row["label"]]["sha256"]
        else:
            assert row["elf_sha256"] == info["elf_sha256"]
        assert row["public"]["input"] == info["seed_hex"]
        assert all(math.isfinite(row["prove"][key]) and row["prove"][key] >= 0
                   for key in ("wall_s", "user_s", "system_s", "maxrss_kib"))
        assert row["prove"]["wall_s"] > 0
        assert math.isclose(row["padded_cycles_per_s"], row["T"] / row["prove"]["wall_s"])
        assert math.isclose(row["retired_cycles_per_s"], row["retired"] / row["prove"]["wall_s"])
    if not info.get("workload_family"):
        assert len({r["retired"] for r in info["rows"]}) == 1, "fixed input changed retired work"
        assert len({r["public_sha256"] for r in info["rows"]}) == 1


def family(prepared, out, input_path, cargo, rustc, threads):
    """Same workload source/seed/host; iteration count is an explicit scale axis.

    The unmodified VM truncates padding to actual halting T. Consequently a fixed
    exact ELF and input cannot yield three different actual T values. Compile
    the existing scale workload with calibrated iteration constants instead.
    """
    old = json.loads((prepared / "scaling.json").read_text())
    assert old["source_commit"] == INHERITED and old["build"]["exit"] == 0
    source = prepared / "source"
    out.mkdir(parents=True, exist_ok=False)
    env = os.environ.copy()
    for key in list(env):
        if key.startswith(("MAGNETAR_", "RUST", "CARGO_PROFILE_", "RAYON_")):
            env.pop(key)
    env.update({"PATH": str(cargo.parent) + os.pathsep + env["PATH"],
                "RUSTC_WRAPPER": "", "RUSTC": str(rustc),
                "CARGO_TARGET_DIR": str(prepared / "target"), "CARGO_BUILD_JOBS": "8"})
    binaries = {n: prepared / "target" / "release" / n for n in old["binaries"]}
    assert all(sha(p.read_bytes()) == old["binaries"][n] for n, p in binaries.items())
    seed = input_path.read_bytes()
    assert len(seed) == 32
    env["SCALE_SEED_HEX"] = seed.hex()
    info = {k: old[k] for k in ("source_commit", "source_tree", "source_archive_sha256",
                               "cargo", "rustc", "release_profile", "binaries", "build", "scope")}
    info.update({"schema": "prover-cost-scaling-v1", "workload_family": "fibonacci-scale",
                 "scale_axis": "compile-time calibrated SCALE_ITERS; exact ELF changes with T",
                 "host": host(), "seed_hex": seed.hex(), "input_sha256": sha(seed),
                 "environment": {"MAGNETAR_THREADS": str(threads), "RAYON_NUM_THREADS": str(threads),
                                 "MAGNETAR_TIMING": "1", "RUSTC_WRAPPER": ""},
                 "workload_source_sha256": sha((source / "guests/scale/src/fibonacci-scale/main.rs").read_bytes()),
                 "generator_sha256": sha((source / "guests/scale/build.sh").read_bytes()),
                 "warmup": "one run at 2^14", "repetitions": 1,
                 "limitation": "single-run pilot; no paper or cross-host speedup comparison",
                 "programs": {}, "rows": []})
    (out / "seed.bin").write_bytes(seed)
    info["guest_build"] = run_timed(["bash", "guests/scale/build.sh", "--points", "14 15 16",
                                    "--shapes", "fibonacci-scale"], env, source, out / "guest-build.log")
    write_json(out / "scaling.json", info)
    assert info["guest_build"]["exit"] == 0, "guest build failed; receipt retained"
    shutil.copyfile(source / "guests/scale/calib.csv", out / "calib.csv")
    env.update({"MAGNETAR_THREADS": str(threads), "RAYON_NUM_THREADS": str(threads), "MAGNETAR_TIMING": "1"})
    for label, k in (("warmup", 14), ("e14", 14), ("e15", 15), ("e16", 16)):
        point = out / label
        point.mkdir()
        elf = source / f"guests/scale/bin/fibonacci-scale.e{k}.elf"
        info["programs"][label] = {"path": str(elf), "sha256": sha(elf.read_bytes())}
        shutil.copyfile(elf, point / "guest.elf")
        pp = run_timed([str(binaries["magnetar-preprocess"]), "--program", str(elf), "--vk", str(point / "vk.bin")],
                       env, source, point / "preprocess.log")
        assert pp["exit"] == 0
        row = {"label": label, "requested_cycles": 1 << k, "host": info["host"]["hostname"],
               "input_sha256": info["input_sha256"], "elf_sha256": sha(elf.read_bytes()), "preprocess": pp}
        row["prove"] = run_timed([str(binaries["magnetar-prove"]), "--program", str(elf), "--input", str(out / "seed.bin"),
            "--cycles", str(1 << k), "--proof", str(point / "proof.bin"), "--public", str(point / "public.json")],
            env, source, point / "prove.log")
        info["rows"].append(row)
        write_json(out / "scaling.json", info)
        assert row["prove"]["exit"] == 0, "prove failed; receipt retained"
        proof = (point / "proof.bin").read_bytes()
        row.update(header(proof))
        row.update({"proof_sha256": sha(proof), "header_hex": proof[:16].hex(),
                    "public_sha256": sha((point / "public.json").read_bytes()),
                    "public": json.loads((point / "public.json").read_text()),
                    "marks": parse_marks((point / "prove.log").read_text())})
        row["padded_cycles_per_s"] = row["T"] / row["prove"]["wall_s"]
        row["retired_cycles_per_s"] = row["retired"] / row["prove"]["wall_s"]
        row["verify"] = run_timed([str(binaries["magnetar-verify"]), "--vk", str(point / "vk.bin"),
            "--cycles", str(1 << k), "--proof", str(point / "proof.bin"), "--public", str(point / "public.json")],
            env, source, point / "verify.log")
        write_json(out / "scaling.json", info)
        assert row["verify"]["exit"] == 0 and row["T"] == 1 << k, "verify/actual-work check failed"
        print(f"VERIFIED {label} T={row['T']} retired={row['retired']} wall_s={row['prove']['wall_s']:.6f}", flush=True)
    validate_scaling(info)
    measured = info["rows"][1:]
    info["growth"] = [{"from": a["label"], "to": b["label"],
        "whole_cli": ratio(a["prove"]["wall_s"], b["prove"]["wall_s"], a["T"], b["T"]),
        "outer": ratio(a["marks"]["outer_s"], b["marks"]["outer_s"], a["T"], b["T"])}
        for a, b in zip(measured, measured[1:])]
    write_json(out / "scaling.json", info)
    print("SCALING_CHECKS_OK calibrated family; fixed seed/source/host; actual T and retired")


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
    f = sub.add_parser("family")
    f.add_argument("--prepared", type=Path, required=True)
    f.add_argument("--out", type=Path, required=True)
    f.add_argument("--input", type=Path, required=True)
    f.add_argument("--cargo", type=Path, required=True)
    f.add_argument("--rustc", type=Path, required=True)
    f.add_argument("--threads", type=int, default=12)
    args = parser.parse_args()
    if args.mode == "source":
        source_audit(args.repo.resolve(), args.out.resolve())
    elif args.mode == "scale":
        assert 1 <= args.threads <= 128
        scale(args.repo.resolve(), args.out.resolve(), args.rev, args.program,
              args.input.resolve(), args.cargo.absolute(), args.rustc.absolute(), args.threads)
    else:
        assert 1 <= args.threads <= 128
        family(args.prepared.resolve(), args.out.resolve(), args.input.resolve(),
               args.cargo.absolute(), args.rustc.absolute(), args.threads)


if __name__ == "__main__":
    main()
