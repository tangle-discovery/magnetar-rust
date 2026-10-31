#!/usr/bin/env python3
"""Capture source/input/host identity without reading authentication material.

Run from repository root. This records evidence, never a security verdict.
"""
import argparse
import datetime
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import shutil
import subprocess


def command(argv):
    p = subprocess.run(argv, capture_output=True, text=True, check=False)
    return {"argv": argv, "exit": p.returncode, "stdout": p.stdout,
            "stderr": p.stderr}


def digest(path):
    p = Path(path)
    return {"path": str(p), "bytes": p.stat().st_size,
            "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}


def optional_text(path):
    p = Path(path)
    return p.read_text().strip() if p.exists() else None


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--inputs", default="../inputs")
    a.add_argument("--source", default="9a945f651e3b2f2e1b1e78901c497ea10b9872e5")
    args = a.parse_args()
    manifest = json.loads(Path("magnetar.json").read_text())
    claims = json.loads((Path(args.inputs) / "claims.json").read_text())["claims"]
    q = manifest["parameters"]["queries"]
    rho = manifest["parameters"]["rate"]
    bits = q * math.log2(2 / (1 + rho))
    report = {
        "kind": "evidence", "time_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "source": command(["git", "rev-parse", args.source]),
        "tree": command(["git", "rev-parse", args.source + "^{tree}"]),
        "working_tree": command(["git", "status", "--porcelain"]),
        "ancestor": command(["git", "merge-base", "--is-ancestor",
                             "b07ba242a873998b2c9e3c2599c28bcc703fa532", args.source]),
        "source_profile": command(["git", "show", args.source + ":Cargo.toml"]),
        "hardware": {"hostname": platform.node(), "platform": platform.platform(),
                     "lscpu": command(["lscpu", "--json"]),
                     "cpu_max": optional_text("/sys/fs/cgroup/cpu.max"),
                     "memory_max": optional_text("/sys/fs/cgroup/memory.max"),
                     "cpuset_effective": optional_text("/sys/fs/cgroup/cpuset.cpus.effective"),
                     "affinity": sorted(os.sched_getaffinity(0))},
        "environment": {k: os.environ.get(k) for k in [
            "CARGO_HOME", "RUSTUP_HOME", "RUSTC_WRAPPER", "RUSTFLAGS",
            "CARGO_BUILD_JOBS", "CARGO_TARGET_DIR", "CARGO_PROFILE_RELEASE_OPT_LEVEL",
            "CARGO_PROFILE_RELEASE_LTO", "RAYON_NUM_THREADS", "MAGNETAR_THREADS"]},
        "tools": {name: command([shutil.which(name), flag]) if shutil.which(name) else None
                  for name, flag in [("rustc", "-Vv"), ("cargo", "-V"), ("cc", "--version")]},
        "inputs": [digest(p) for p in sorted(Path(args.inputs).rglob("*"))
                   if p.is_file() and ("profile-examples" in p.parts or p.name in {
                       "claims.json", "commission.md", "previous.md", "repository.md"}
                       or "sources" in p.parts)],
        "binaries": [digest(p) for p in sorted(Path("target/release").glob("magnetar-*"))
                     if p.is_file() and p.suffix != ".d"],
        "manifest": digest("magnetar.json"), "cargo_lock": digest("Cargo.lock"),
        "parameters": {"queries": q, "rate": rho, "per_level_bits": bits,
                       "ten_level_union_bits": bits - math.log2(10),
                       "scope": "parameter arithmetic only; theorem/field/hash/level audit not settled"},
        "claims": {"total": len(claims), "required": sum(c["required"] for c in claims),
                   "open_assessment": [c["id"] for c in claims if c["required"]]},
        "limitations": ["No hidden verdict", "No stage or proving-rate measurement",
                        "No independent-reference execution is inferred from declared gaps",
                        "No cross-machine speedup or normalization"]}
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
