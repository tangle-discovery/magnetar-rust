#!/usr/bin/env python3
"""Bind the frozen tensor lineage and local measurement environment. Read-only."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
SOURCES = {
    "rc3": "112c26573e242ca91f60ab1f885e1ca956c6faac",
    "rc4": "2adaf6dbf3970e26cab0708dea9020fa56364544",
    "main": "9a945f651e3b2f2e1b1e78901c497ea10b9872e5",
}
FILES = ["Cargo.toml", "Cargo.lock", "magnetar.json", ".cargo/config.toml",
         "crates/mpcs/src/params.rs", "crates/mpcs/src/rs.rs",
         "crates/mpcs/src/evalarg.rs", "crates/mpcs/src/commit.rs",
         "crates/mprove/src/pcs.rs", "crates/mprove/src/preprocess.rs"]


def run(argv):
    p = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True)
    return {"argv": argv, "exit": p.returncode, "stdout": p.stdout, "stderr": p.stderr}


def read(path):
    try:
        return Path(path).read_text()
    except OSError as e:
        return str(e)


def main():
    out = Path(sys.argv[1]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    evidence = {"utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "sources": {}, "commands": [], "host": {}}
    for name, commit in SOURCES.items():
        tree = run(["git", "rev-parse", commit + "^{tree}"])
        if tree["exit"]:
            raise RuntimeError(tree)
        files = {}
        for file in FILES:
            p = subprocess.run(["git", "show", commit + ":" + file], cwd=ROOT,
                               capture_output=True, check=True)
            files[file] = hashlib.sha256(p.stdout).hexdigest()
        evidence["sources"][name] = {"commit": commit, "tree": tree["stdout"].strip(),
                                      "sha256": files}
    for before, after in [("rc3", "rc4"), ("rc4", "main")]:
        delta = run(["git", "diff", "--full-index", SOURCES[before], SOURCES[after],
                     "--", *FILES])
        if delta["exit"]:
            raise RuntimeError(delta)
        (out / f"{before}-{after}.diff").write_text(delta["stdout"])
    for argv in [["git", "status", "--short", "--branch"], ["git", "rev-parse", "HEAD"],
                 ["rustc", "-Vv"], ["cargo", "-Vv"], ["uname", "-a"],
                 ["lscpu"], ["taskset", "-pc", str(os.getpid())]]:
        evidence["commands"].append(run(argv))
    for file in ["/proc/cpuinfo", "/proc/self/status", "/proc/self/cgroup",
                 "/proc/pressure/cpu", "/sys/fs/cgroup/cpu.max",
                 "/sys/fs/cgroup/cpu.stat", "/sys/fs/cgroup/cpuset.cpus.effective",
                 "/sys/fs/cgroup/memory.max", "/proc/sys/kernel/random/boot_id"]:
        evidence["host"][file] = read(file)
    evidence["environment"] = {k: os.environ.get(k) for k in
        ["RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC_WRAPPER", "CARGO_TARGET_DIR",
         "CARGO_HOME", "RUSTUP_HOME", "MAGNETAR_THREADS", "RAYON_NUM_THREADS"]}
    (out / "source-host.json").write_text(json.dumps(evidence, indent=2) + "\n")
    print("TENSOR_SOURCE_AUDIT_BOUND rc3 rc4 main; timing UNKNOWN until native runs")


if __name__ == "__main__":
    main()
