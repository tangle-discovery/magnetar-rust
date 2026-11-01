#!/usr/bin/env python3
"""Run one isolated source check, preserving launch and wait4 receipts.

This is validation of a candidate, not the exact-release e20 profiler.
An existing output directory refuses a duplicate launch.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import time


def sha(path):
    p = Path(path)
    return {"bytes": p.stat().st_size,
            "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cwd", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("argv", nargs=argparse.REMAINDER)
    a = ap.parse_args()
    cmd = a.argv[1:] if a.argv[:1] == ["--"] else a.argv
    cwd = Path(a.cwd).resolve()
    out = Path(a.out).resolve()
    out.mkdir(parents=True, exist_ok=False)
    manifest = json.loads((cwd / "integration-source.json").read_text())
    sources = sorted(set(manifest["sources"]) | {
        "crates/mprove/src/preprocess.rs", "Cargo.toml", "Cargo.lock", "magnetar.json"})
    meta = {"kind": "evidence", "scope": "isolated candidate validation; no e20 run",
            "argv": cmd, "cwd": str(cwd), "controller_pid": os.getpid(),
            "utc": time.strftime("%FT%TZ", time.gmtime()),
            "hostname": platform.node(), "affinity": sorted(os.sched_getaffinity(0)),
            "base": manifest["patch_base"],
            "candidate": manifest.get("candidate", "6cf2b71c"),
            "runner": sha(__file__),
            "sources": {p: sha(cwd / p) for p in sources},
            "candidate_patch": sha(cwd / "integration.patch"),
            "env": {k: os.environ.get(k) for k in [
                "CARGO_HOME", "RUSTUP_HOME", "RUSTUP_TOOLCHAIN", "CARGO_TARGET_DIR",
                "CARGO_BUILD_JOBS", "RAYON_NUM_THREADS", "RUSTFLAGS",
                "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"]},
            "cpu_max": Path("/sys/fs/cgroup/cpu.max").read_text().strip(),
            "memory_max": Path("/sys/fs/cgroup/memory.max").read_text().strip()}
    meta["rustc"] = subprocess.check_output(
        [str(Path(os.environ["CARGO_HOME"]) / "bin/rustc"), "-vV"], text=True)
    (out / "launch.json").write_text(json.dumps(meta, indent=2) + "\n")
    start = time.monotonic()
    with (out / "stdout.log").open("wb") as stdout, (out / "stderr.log").open("wb") as stderr:
        p = subprocess.Popen(cmd, cwd=cwd, stdout=stdout, stderr=stderr)
        (out / "running.json").write_text(json.dumps({
            "complete": False, "controller_pid": os.getpid(), "child_pid": p.pid,
            "argv": cmd, "reason": "source check active"}, indent=2) + "\n")
        _, status, usage = os.wait4(p.pid, 0)
        p.returncode = os.waitstatus_to_exitcode(status)
    result = {"complete": True, "exit_code": p.returncode,
              "elapsed_s": time.monotonic() - start,
              "wait4_cpu_s": usage.ru_utime + usage.ru_stime,
              "wait4_maxrss_kib": usage.ru_maxrss,
              "scope": "complete check command, not a prover-stage measurement"}
    (out / "final.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result), flush=True)
    raise SystemExit(p.returncode)


if __name__ == "__main__":
    main()
