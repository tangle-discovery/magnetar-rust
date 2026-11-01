#!/usr/bin/env python3
"""Source-bound diagnostic receipts for strict RV64I guest budgets.

This measures existing ELFs and the native runner; it is not an impossibility
proof, an independent ISA reference, or a current-source verifier-growth result.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import time


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(argv, out, label, cwd):
    begin = time.perf_counter()
    with (out / (label + ".stdout.log")).open("wb") as stdout, (out / (label + ".stderr.log")).open("wb") as stderr:
        proc = subprocess.Popen(argv, cwd=cwd, stdout=stdout, stderr=stderr)
        _, status, usage = os.wait4(proc.pid, 0)
        proc.returncode = os.waitstatus_to_exitcode(status)
    return dict(argv=argv, exit=proc.returncode, wall_s=time.perf_counter()-begin,
                cpu_user_s=usage.ru_utime, cpu_system_s=usage.ru_stime,
                max_rss_kib=usage.ru_maxrss, stdout=(out / (label + ".stdout.log")).read_text(),
                stderr=(out / (label + ".stderr.log")).read_text())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[3])
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    root = args.repo.resolve()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    runner = root / "target/release/rvrun"
    seeds = [bytes(32), bytes([255])*32, bytes(range(32)),
             hashlib.sha256(b"magnetar-verify-growth-d:diagnostic:0").digest()]
    receipt = dict(source=subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip(),
                   machine=platform.uname()._asdict(), runner_sha256=sha(runner),
                   cpu_max=Path("/sys/fs/cgroup/cpu.max").read_text().strip(),
                   cpuset=Path("/sys/fs/cgroup/cpuset.cpus.effective").read_text().strip(),
                   memory_max=Path("/sys/fs/cgroup/memory.max").read_text().strip(),
                   scope="native existing-ELF output/count diagnostics; strict4096 separate from large-budget correctness; no ISA independence, impossibility, or verifier-growth acceptance",
                   rows=[])
    for guest in ("keccak-f1600", "sha256-merkle-path"):
        elf = root / "guests" / (guest + ".elf")
        for i, seed in enumerate(seeds):
            row = dict(guest=guest, seed_hex=seed.hex(), elf_sha256=sha(elf))
            large = run([str(runner), str(elf), seed.hex(), "--cycles", "1048576"], out, guest+"-"+str(i)+"-large", root)
            count = re.search(r"^cycles: ([0-9]+)$", large["stderr"], re.M)
            row["large_budget"] = large
            row["retired"] = int(count[1]) if large["exit"] == 0 and count else None
            row["output_bytes"] = len(large["stdout"].strip())//2 if large["exit"] == 0 else None
            row["strict4096"] = run([str(runner), str(elf), seed.hex(), "--cycles", "4096"], out, guest+"-"+str(i)+"-strict", root)
            row["strict4096_fit"] = row["strict4096"]["exit"] == 0
            if row["retired"] is not None:
                row["halted_padding_at_next_power_of_two"] = (1 << (row["retired"]-1).bit_length()) - row["retired"]
            receipt["rows"].append(row)
            (out / "receipt.json").write_text(json.dumps(receipt, indent=2)+"\n")
    print("GUEST_BUDGET_DIAGNOSTICS " + json.dumps([
        dict(guest=r["guest"], seed=r["seed_hex"], retired=r["retired"], strict4096_fit=r["strict4096_fit"], output_bytes=r["output_bytes"])
        for r in receipt["rows"]]))
    return int(any(r["retired"] is None for r in receipt["rows"]))


if __name__ == "__main__":
    raise SystemExit(main())
