#!/usr/bin/env python3
"""Independent source-bound whole-proof ruler. Does not alter the official check.

Run `prepare` per source, then `measure` once with all compatible prepared arms.
Every invocation preserves command, PID, stdout/stderr, exit and child rusage.
Cold means a fresh CLI process, not an OS page-cache eviction.
Warm means complete verify_c3 calls, including its proof decoder; CLI JSON/I/O
is outside this in-process scope. Never use stage sums as whole-proof time.
"""
import argparse
import copy
import datetime
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import sys
import time


def stamp():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def read(path):
    try:
        return Path(path).read_text().strip()
    except OSError:
        return "UNKNOWN"


def shellout(argv, cwd=None):
    p = subprocess.run(argv, cwd=cwd, text=True, capture_output=True)
    return {"argv": argv, "exit": p.returncode, "stdout": p.stdout, "stderr": p.stderr}


def write(path, obj):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(json.dumps(obj, indent=2, allow_nan=False) + "\n")


def event(out, obj):
    with (out / "events.jsonl").open("a") as f:
        f.write(json.dumps(obj, allow_nan=False) + "\n")
        f.flush()
        os.fsync(f.fileno())


def cgroup():
    return {f: read("/sys/fs/cgroup/" + f) for f in
            ["cpu.max", "cpu.stat", "cpu.pressure", "memory.max", "memory.current",
             "memory.events", "cpuset.cpus.effective", "memory.peak"]}


def run(out, label, argv, cwd, extra=None):
    out.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    for k in ["MAGNETAR_VERIFY_REPEAT", "MAGNETAR_TIMING", "MAGNETAR_SCHEME"]:
        env.pop(k, None)
    env.update(extra or {})
    start = {"label": label, "kind": "launch", "time": stamp(), "argv": list(map(str, argv)),
             "cwd": str(cwd), "env": extra or {}, "affinity": sorted(os.sched_getaffinity(0)),
             "cgroup": cgroup()}
    with (out / (label + ".stdout")).open("wb") as stdout, (out / (label + ".stderr")).open("wb") as stderr:
        t = time.perf_counter_ns()
        proc = subprocess.Popen(argv, cwd=cwd, env=env, stdout=stdout, stderr=stderr)
        start["pid"] = proc.pid
        event(out, start)
        _, status, usage = os.wait4(proc.pid, 0)
        proc.returncode = os.waitstatus_to_exitcode(status)
        ms = (time.perf_counter_ns() - t) / 1e6
    row = {"kind": "completion", "label": label, "time": stamp(), "pid": proc.pid,
           "exit": proc.returncode, "wall_ms": ms, "user_s": usage.ru_utime,
           "system_s": usage.ru_stime, "peak_rss_kib": usage.ru_maxrss,
           "minor_faults": usage.ru_minflt, "major_faults": usage.ru_majflt,
           "voluntary_switches": usage.ru_nvcsw, "involuntary_switches": usage.ru_nivcsw,
           "cgroup": cgroup(), "stdout_sha256": digest(out / (label + ".stdout")),
           "stderr_sha256": digest(out / (label + ".stderr"))}
    event(out, row)
    return row, (out / (label + ".stderr")).read_text()


def manifest(repo, bindir):
    files = ["Cargo.toml", "Cargo.lock", "magnetar.json", "guests/scale/build.sh",
             "guests/scale/calib.csv", "guests/scale/src/fibonacci-scale/main.rs",
             "crates/mprove/src/c3.rs", "crates/mprove/src/bin/magnetar-verify.rs",
             "crates/mprove/src/bin/magnetar-prove.rs", "crates/mpcs/src/params.rs"]
    host = {"hostname": os.uname().nodename, "uname": list(os.uname()),
            "cpuinfo": read("/proc/cpuinfo"), "affinity": sorted(os.sched_getaffinity(0)),
            "cgroup": cgroup(), "pressure": read("/proc/pressure/cpu"),
            "boot_id": read("/proc/sys/kernel/random/boot_id")}
    return {"time": stamp(), "repo": str(repo), "host": host,
            "source": shellout(["git", "show", "-s", "--format=%H %T %P", "HEAD"], repo),
            "crates_tree": shellout(["git", "rev-parse", "HEAD:crates"], repo),
            "vendor_tree": shellout(["git", "rev-parse", "HEAD:vendor"], repo),
            "dirty": shellout(["git", "status", "--porcelain"], repo),
            "rustc": shellout(["rustc", "-vV"]), "cargo": shellout(["cargo", "-V"]),
            "compiler_env": {k: os.environ.get(k, "unset") for k in
                             ["RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC_WRAPPER",
                              "CARGO_TARGET_DIR", "RAYON_NUM_THREADS", "MAGNETAR_THREADS"]},
            "compiler_binaries": {k: digest(shutil.which(k)) for k in ["rustc", "cargo"]},
            "files": {p: digest(repo / p) for p in files if (repo / p).is_file()},
            "binaries": {p: digest(bindir / p) for p in
                         ["magnetar-preprocess", "magnetar-prove", "magnetar-verify", "rvrun"]}}


def prepare(a):
    repo, out, bins = Path(a.repo).resolve(), Path(a.out).resolve(), Path(a.bins).resolve()
    out.mkdir(parents=True, exist_ok=True)
    write(out / "manifest.json", manifest(repo, bins))
    seed = bytes.fromhex(a.seed)
    if len(seed) != 32:
        raise ValueError("seed must be exactly 32 bytes")
    (out / "seed.bin").write_bytes(seed)
    # Small endpoint first, then launch the expensive endpoint with durable PID receipt.
    for k in a.points:
        d = out / ("e" + str(k))
        d.mkdir(exist_ok=True)
        elf = repo / f"guests/scale/bin/fibonacci-scale.e{k}.elf"
        info = {"kind": "workload", "time": stamp(), "point": k, "cycles_flag": 1 << k,
                "statement": "build-time SCALE_ITERS fibonacci-scale; differs from seed-iteration manifest fibonacci",
                "elf": str(elf), "elf_sha256": digest(elf), "seed_hex": seed.hex(),
                "seed_sha256": digest(out / "seed.bin"),
                "elf_git": shellout(["git", "log", "-1", "--format=%H %aI %s", "--", str(elf)], repo)}
        r, log = run(d, "rvrun", [str(bins / "rvrun"), str(elf), seed.hex(), "--cycles", "40000000"], repo)
        m = re.search(r"cycles: (\d+)", log)
        retired = int(m.group(1)) if m else None
        info.update({"rvrun_exit": r["exit"], "retired": retired, "virtual_cycles": "UNKNOWN",
                     "virtual_reason": "exact records not emitted by rvrun; proof header gives padded virtual T"})
        write(d / "workload.json", info)
        if r["exit"] != 0 or retired is None or not 2 ** (k - 1) < retired <= 2 ** k:
            raise RuntimeError("real retired endpoint out of bucket; no silent cycles-floor substitution")
        r, _ = run(d, "preprocess", [str(bins / "magnetar-preprocess"), "--program", str(elf), "--vk", str(d / "vk.bin")], repo)
        if r["exit"]:
            raise RuntimeError("preprocess failed")
        r, _ = run(d, "prove", [str(bins / "magnetar-prove"), "--program", str(elf), "--input", str(out / "seed.bin"),
                                "--cycles", str(1 << k), "--proof", str(d / "proof.bin"), "--public", str(d / "public.json")], repo,
                   {"MAGNETAR_TIMING": "1"})
        if r["exit"]:
            raise RuntimeError("prove failed; partial evidence retained")
        p = (d / "proof.bin").read_bytes()
        public = json.loads((d / "public.json").read_text())
        reference = (d / "rvrun.stdout").read_text().strip()
        if public["input"] != seed.hex() or public["program"] != digest(elf) or public["output"] != reference:
            raise RuntimeError("proof public input/program/output disagrees with bound independent interpreter")
        info.update({"proof_bytes": len(p), "vk_bytes": (d / "vk.bin").stat().st_size,
                     "proof_log2_t": int.from_bytes(p[8:12], "little"),
                     "header_retired": int.from_bytes(p[12:16], "little"),
                     "hashes": {f: digest(d / f) for f in ["vk.bin", "proof.bin", "public.json"]},
                     "output_bytes": len(bytes.fromhex(json.loads((d / "public.json").read_text())["output"]))})
        write(d / "workload.json", info)


def verify_args(d, k, proof="proof.bin", public="public.json", vk="vk.bin"):
    return [str(d / "magnetar-verify"), "--vk", vk, "--cycles", str(1 << k), "--proof", proof, "--public", public]


def bind_reused(a):
    """Bind old proof bytes to a freshly built exact verifier and interpreter.

    This establishes current source compatibility, not historical generation
    binary provenance. The latter stays UNKNOWN in reuse.json.
    """
    repo, out, bins = Path(a.repo).resolve(), Path(a.out).resolve(), Path(a.bins).resolve()
    write(out / "manifest.json", manifest(repo, bins))
    for k in a.points:
        d = out / ("e" + str(k))
        public = json.loads((d / "public.json").read_text())
        elf = repo / f"guests/scale/bin/fibonacci-scale.e{k}.elf"
        r, _ = run(d, "reused-rvrun", [str(bins / "rvrun"), str(elf), public["input"], "--cycles", "40000000"], repo)
        assert r["exit"] == 0
        assert (d / "reused-rvrun.stdout").read_text().strip() == public["output"]
        assert digest(elf) == public["program"]
        r, _ = run(d, "reused-preprocess", [str(bins / "magnetar-preprocess"), "--program", str(elf), "--vk", str(d / "fresh-vk.bin")], repo)
        assert r["exit"] == 0 and (d / "fresh-vk.bin").read_bytes() == (d / "vk.bin").read_bytes()
        r, log = run(d, "reused-verify", [str(bins / "magnetar-verify"), "--vk", str(d / "vk.bin"), "--cycles", str(1 << k),
                                     "--proof", str(d / "proof.bin"), "--public", str(d / "public.json")], repo)
        assert r["exit"] == 0 and "ACCEPT" in log
        write(d / "binding.json", {"source_compatibility": "VALIDATED", "historical_generation_binary": "UNKNOWN",
                                   "elf_sha256": digest(elf), "seed_hex": public["input"],
                                   "hashes": {f: digest(d / f) for f in ["proof.bin", "public.json", "vk.bin", "fresh-vk.bin"]}})


def measure(a):
    out = Path(a.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    arms = []
    for spec in a.arms:
        label, root, binary = spec.split("=", 2)
        for k in a.points:
            source = Path(root).resolve() / ("e" + str(k))
            d = out / label / ("e" + str(k))
            d.mkdir(parents=True, exist_ok=True)
            for f in ["vk.bin", "proof.bin", "public.json"]:
                shutil.copy2(source / f, d / f)
            shutil.copy2(Path(binary).resolve(), d / "magnetar-verify")
            for f in d.iterdir():
                if f.suffix == ".elf":
                    raise RuntimeError("program present in clean verification directory")
            b = (d / "proof.bin").read_bytes()
            prepared_manifest = json.loads((Path(root).resolve() / "manifest.json").read_text())
            original_elf = Path(prepared_manifest["repo"]) / f"guests/scale/bin/fibonacci-scale.e{k}.elf"
            row = {"arm": label, "point": k, "cycles": 1 << k, "proof_log2_t": int.from_bytes(b[8:12], "little"),
                   "retired": int.from_bytes(b[12:16], "little"), "proof_bytes": len(b),
                   "key_bytes": (d / "vk.bin").stat().st_size,
                   "output_bytes": len(bytes.fromhex(json.loads((d / "public.json").read_text())["output"])),
                   "hashes": {f: digest(d / f) for f in ["vk.bin", "proof.bin", "public.json", "magnetar-verify"]},
                   "prepared_source": prepared_manifest["source"],
                   "original_program": str(original_elf),
                   "cold_ms": [], "warm_ms": [], "honest": True, "probes": {}, "no_program": "UNKNOWN"}
            trace_file = source / "trace-count.json"
            trace = json.loads(trace_file.read_text()) if trace_file.exists() else {}
            row["virtual_cycles"] = trace.get("virtual_first_halted_record", "UNKNOWN")
            row["padded_virtual_cycles"] = 1 << row["proof_log2_t"]
            arms.append((row, d))
    # One complete fresh-process warmup per endpoint, then round-robin fresh CLIs.
    for row, d in arms:
        r, log = run(d, "cold-warmup", verify_args(d, row["point"]), d)
        row["honest"] &= r["exit"] == 0 and bool(re.search(r"run 1/1 [0-9.]+ ms ACCEPT", log))
    for sample in range(a.samples):
        ordered = arms if sample % 2 == 0 else list(reversed(arms))
        for row, d in ordered:
            r, log = run(d, "cold-" + str(sample), verify_args(d, row["point"]), d)
            row["honest"] &= r["exit"] == 0 and bool(re.search(r"run 1/1 [0-9.]+ ms ACCEPT", log))
            row["cold_ms"].append(r["wall_ms"])
    # Each warm block includes one warmup and >=3 entire verify_c3 calls.
    for row, d in arms:
        jail = Path(__file__).resolve().with_name("jail.py")
        r, log = run(d, "no-program", [sys.executable, str(jail), "--root", str(d),
                      "--deny", row["original_program"], "--", *verify_args(d, row["point"])], d)
        row["no_program"] = r["exit"] == 0 and "LANDLOCK program_read_denied" in log and "confinement_installed" in log and "ms ACCEPT" in log
        reps = a.samples + 1
        r, log = run(d, "warm", verify_args(d, row["point"]), d, {"MAGNETAR_VERIFY_REPEAT": str(reps)})
        matches = re.findall(r"\[verify-warm\] run (\d+)/(\d+) ([0-9.]+) ms (ACCEPT|REJECT)", log)
        row["honest"] &= (r["exit"] == 0 and len(matches) == reps and
                          [int(m[0]) for m in matches] == list(range(1, reps + 1)) and
                          all(int(m[1]) == reps and m[3] == "ACCEPT" for m in matches))
        row["warm_ms"] = [float(m[2]) for m in matches[1:]]
        r, _ = run(d, "stage-profile", verify_args(d, row["point"]), d, {"MAGNETAR_TIMING": "1"})
        row["stage_profile_exit"] = r["exit"]
        flipped = bytearray((d / "proof.bin").read_bytes())
        flipped[len(flipped) // 2] ^= 1
        (d / "flip.bin").write_bytes(flipped)
        public = json.loads((d / "public.json").read_text())
        output = bytearray.fromhex(public["output"])
        output[0] ^= 1
        public["output"] = output.hex()
        write(d / "changed.json", public)
        # Use another endpoint's genuine program key, with its matching program
        # identity in JSON so the cryptographic key binding itself is exercised.
        other = next((dd for rr, dd in arms if rr["arm"] == row["arm"] and rr["point"] != row["point"]), None)
        if other is None:
            row["probes"]["wrong_key"] = "UNKNOWN"
        else:
            shutil.copy2(other / "vk.bin", d / "wrong-vk.bin")
            cross = json.loads((d / "public.json").read_text())
            cross["program"] = json.loads((other / "public.json").read_text())["program"]
            write(d / "cross.json", cross)
        probes = [("byte_flip", "flip.bin", "public.json", "vk.bin"),
                  ("changed_output", "proof.bin", "changed.json", "vk.bin")]
        if other is not None:
            probes.append(("wrong_key", "proof.bin", "cross.json", "wrong-vk.bin"))
        for name, proof, pub, vk in probes:
            r, log = run(d, name, verify_args(d, row["point"], proof, pub, vk), d)
            row["probes"][name] = r["exit"] != 0 and "REJECT" in log
        write(d / "row.json", row)
    rows = [r for r, _ in arms]
    write(out / "rows.json", rows)
    print(json.dumps(report(rows), indent=2, allow_nan=False))
    write(out / "report.json", report(rows))


def positive(x):
    return type(x) in (int, float) and math.isfinite(x) and x > 0


def report(rows):
    """Strict report completeness, never an official SOLVED verdict."""
    issues, results = [], {}
    if not isinstance(rows, list) or not rows:
        return {"validity": "UNKNOWN", "issues": ["no rows"], "arms": {}}
    for r in rows:
        name = str(r.get("arm", "UNKNOWN"))
        if r.get("point") not in (12, 14, 20):
            issues.append(name + ": unexpected or missing endpoint")
        if r.get("honest") is not True or r.get("no_program") is not True:
            issues.append(name + ": honest/no-program incomplete or failed")
        if set(r.get("probes", {})) != {"byte_flip", "changed_output", "wrong_key"} or any(v is not True for v in r.get("probes", {}).values()):
            issues.append(name + ": rejection incomplete or failed")
        for scope in ["cold_ms", "warm_ms"]:
            xs = r.get(scope, [])
            if not isinstance(xs, list) or len(xs) < 3 or not all(positive(x) for x in xs):
                issues.append(name + ": invalid " + scope)
        if not positive(r.get("proof_bytes")) or not positive(r.get("key_bytes")) or r.get("key_bytes", 4097) > 4096:
            issues.append(name + ": missing/invalid proof/key bytes")
        if not positive(r.get("retired")) or not 2 ** (r.get("point", 0) - 1) < r.get("retired", 0) <= 2 ** r.get("point", 0):
            issues.append(name + ": retired cycles not in endpoint bucket")
        if r.get("proof_log2_t") != r.get("point"):
            issues.append(name + ": padded virtual endpoint differs from requested endpoint")
    for name in sorted({str(r.get("arm", "UNKNOWN")) for r in rows}):
        selected = {r.get("point"): r for r in rows if str(r.get("arm")) == name}
        if len(selected) != sum(str(r.get("arm")) == name for r in rows):
            issues.append(name + ": duplicate endpoint")
        if not any(i.startswith(name + ":") for i in issues):
            results[name] = {}
            if 12 in selected and 20 in selected:
                lo, hi = selected[12], selected[20]
                results[name] = {scope: statistics.median(hi[scope]) / statistics.median(lo[scope]) for scope in ["cold_ms", "warm_ms"]}
                results[name]["within_8x"] = all(x <= 8 for x in results[name].values())
            else:
                results[name]["verify_growth"] = "UNKNOWN missing 2^12 or 2^20 endpoint"
            if 12 in selected and 14 in selected:
                ratio = selected[14]["proof_bytes"] / selected[12]["proof_bytes"]
                results[name]["proof_4x_bytes_ratio"] = ratio
                results[name]["proof_within_2x"] = ratio <= 2
        if 12 not in selected or 20 not in selected:
            issues.append(name + ": missing endpoint")
    return {"validity": "UNKNOWN" if issues else "COMPLETE_LOCAL_MEASUREMENT", "issues": issues, "arms": results,
            "official_acceptance": "UNKNOWN", "proof_4x_size_gate": "UNKNOWN unless independently measured e14", "soundness": "UNKNOWN pending independent audit"}


def calibrate():
    base = {"arm": "canary", "point": 12, "proof_log2_t": 12, "honest": True, "no_program": True, "retired": 3141,
            "proof_bytes": 100, "key_bytes": 155, "cold_ms": [1, 2, 3], "warm_ms": [1, 2, 3],
            "probes": {"byte_flip": True, "changed_output": True, "wrong_key": True}}
    hi = dict(base, point=20, proof_log2_t=20, retired=732652)
    assert report([base, hi])["validity"] == "COMPLETE_LOCAL_MEASUREMENT"
    cases = {"missing_endpoint": [base], "early_exit": [], "nan": [dict(base, cold_ms=[1, float("nan"), 2]), hi],
             "blank": [dict(base, warm_ms=[1, "", 2]), hi], "missing_timing": [dict(base, cold_ms=[]), hi],
             "failed_honest": [dict(base, honest=False), hi], "accepted_rejection": [dict(base, probes={"byte_flip": False}), hi],
             "zero_timing": [dict(base, cold_ms=[0, 0, 0]), hi], "false_retired": [dict(base, retired=5), hi]}
    for label, rows in cases.items():
        assert report(rows)["validity"] == "UNKNOWN", label
    size_only = report([base, dict(base, point=14, proof_log2_t=14, retired=11727, proof_bytes=150)])
    assert size_only["validity"] == "UNKNOWN" and size_only["arms"]["canary"]["proof_within_2x"] is True
    print("CALIBRATION PASS: known complete fixture accepted; 9 missing/NaN/failed/early-exit degradations UNKNOWN; partial size result cannot pass growth")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="mode", required=True)
    q = sub.add_parser("prepare")
    q.add_argument("--repo", required=True)
    q.add_argument("--bins", required=True)
    q.add_argument("--out", required=True)
    q.add_argument("--seed", default="cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2")
    q.add_argument("--points", nargs="+", type=int, default=[12, 20])
    q = sub.add_parser("bind-reused")
    q.add_argument("--repo", required=True)
    q.add_argument("--bins", required=True)
    q.add_argument("--out", required=True)
    q.add_argument("--points", nargs="+", type=int, default=[12, 20])
    q = sub.add_parser("measure")
    q.add_argument("--arms", nargs="+", required=True, help="label=prepared_root=verifier_binary")
    q.add_argument("--out", required=True)
    q.add_argument("--samples", type=int, default=3)
    q.add_argument("--points", nargs="+", type=int, default=[12, 20])
    sub.add_parser("calibrate")
    q = sub.add_parser("report")
    q.add_argument("rows")
    a = p.parse_args()
    if a.mode == "prepare": prepare(a)
    elif a.mode == "bind-reused": bind_reused(a)
    elif a.mode == "measure": measure(a)
    elif a.mode == "calibrate": calibrate()
    elif a.mode == "report": print(json.dumps(report(json.loads(Path(a.rows).read_text())), indent=2))


if __name__ == "__main__":
    main()
