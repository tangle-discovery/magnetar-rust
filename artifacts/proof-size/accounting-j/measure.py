#!/usr/bin/env python3
"""Capture local native proof runs; metrics describe this sandbox only."""
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[3]
BASE = Path(__file__).resolve().parent

def digest(path):
    b = Path(path).read_bytes()
    return {"bytes": len(b), "sha256": hashlib.sha256(b).hexdigest()}

def call(argv, log):
    start = time.time_ns()
    with open(log, "wb") as f:
        p = subprocess.Popen(argv, cwd=ROOT, stdout=f, stderr=subprocess.STDOUT,
                             env={**os.environ, "RAYON_NUM_THREADS": "8", "MAGNETAR_TIMING": "1"})
        _, status, usage = os.wait4(p.pid, 0)
        p.returncode = os.waitstatus_to_exitcode(status)
    return {"argv": list(map(str, argv)), "exit": p.returncode,
            "wall_ns": time.time_ns()-start, "user_s": usage.ru_utime,
            "system_s": usage.ru_stime, "peak_rss_KiB": usage.ru_maxrss,
            "log": str(Path(log).relative_to(ROOT))}

def main():
    mode = sys.argv[1]
    if mode not in ("current-small", "current-e20"):
        raise SystemExit("expected current-small or current-e20")
    out = BASE / mode
    out.mkdir(exist_ok=True)
    guest = "guests/fibonacci.elf" if mode == "current-small" else "guests/scale/bin/fibonacci-scale.e20.elf"
    cycles = 4096 if mode == "current-small" else 1048576
    seed = bytes(32) if mode == "current-small" else bytes.fromhex("cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2")
    (out/"seed.bin").write_bytes(seed)
    (out/"seed.hex").write_text(seed.hex()+"\n")
    tracked = subprocess.check_output(["git", "ls-files", "crates", "Cargo.toml", "Cargo.lock", ".cargo", "vendor", "magnetar.json"], cwd=ROOT, text=True).splitlines()
    source = {p: digest(ROOT/p) for p in tracked}
    binaries = {f"target/release/magnetar-{x}": digest(ROOT/f"target/release/magnetar-{x}") for x in ("preprocess", "prove", "verify")}
    receipt = {"schema": "magnetar-proof-accounting-v1", "mode": mode,
               "commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
               "source_tree": subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], cwd=ROOT, text=True).strip(),
               "source_files": source, "binaries": binaries, "guest": guest,
               "input_hex": seed.hex(), "requested_cycles": cycles,
               "hardware": {"hostname": platform.node(), "platform": platform.platform(),
                            "sandbox": "sandbox-8d150267ebb5", "runtime_actor": "magnetar-rust-sandbox-20261031j:s1:s0",
                            "lscpu": subprocess.check_output(["lscpu"], text=True),
                            "cpu_max": Path("/sys/fs/cgroup/cpu.max").read_text().strip(),
                            "memory_max": Path("/sys/fs/cgroup/memory.max").read_text().strip(),
                            "affinity": sorted(os.sched_getaffinity(0))},
               "environment": {"RAYON_NUM_THREADS": "8", "MAGNETAR_TIMING": "1"},
               "security_bits": json.loads((ROOT/"magnetar.json").read_text())["security_bits"],
               "classification": "unsafe-baseline diagnosis; full 120-bit soundness unestablished",
               "build_command": ["cargo", "build", "--release", "--offline", "--locked"],
               "toolchain": subprocess.check_output(["/nix/profile/bin/rustc", "--version"], text=True).strip(),
               "commands": []}
    def run(argv, label):
        record = call(argv, out/(label+".log"))
        receipt["commands"].append(record)
        (out/"receipt.json").write_text(json.dumps(receipt, indent=2)+"\n")
        if record["exit"]:
            raise SystemExit(f"{label} failed: {record['exit']}")
    op = lambda name: str((out/name).relative_to(ROOT))
    run(["target/release/magnetar-preprocess", "--program", guest, "--vk", op("vk.bin")], "preprocess")
    run(["target/release/magnetar-prove", "--program", guest, "--input", op("seed.bin"), "--cycles", str(cycles), "--proof", op("proof.bin"), "--public", op("public.json")], "prove")
    run(["target/release/magnetar-verify", "--vk", op("vk.bin"), "--cycles", str(cycles), "--proof", op("proof.bin"), "--public", op("public.json")], "verify")
    receipt["files"] = {p: digest(ROOT/p) for p in [guest]+[op(n) for n in ("proof.bin", "vk.bin", "seed.bin", "public.json")]}
    receipt["complete"] = True
    (out/"receipt.json").write_text(json.dumps(receipt, indent=2)+"\n")
    print(mode, "BOUND", receipt["files"][op("proof.bin")]["bytes"], flush=True)

if __name__ == "__main__":
    main()
