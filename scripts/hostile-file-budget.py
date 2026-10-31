#!/usr/bin/env python3
"""Calibrate raw-file failure under a native verifier address-space budget.

Creates one sparse all-zero8GiB input at a time and removes it afterwards.
No large file contents are read by this harness. Honest control runs first.
"""
import argparse
import importlib.util
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--fixture", type=Path, required=True)
    ap.add_argument("--bins", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()
    spec = importlib.util.spec_from_file_location("hostile", ROOT / "scripts/hostile-verifier.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    p = m.Probe(args.out, args.bins)
    fixture = args.fixture.resolve()
    argv = [p.bins / "magnetar-verify", "--vk", fixture / "vk.bin", "--cycles", 4096,
            "--proof", fixture / "proof.bin", "--public", fixture / "public.json"]
    p.run("budget-honest", argv, 0, memory_mib=2048)
    sparse = p.out / "sparse-zero-file"
    failures = []
    p.receipt["sparse_input"] = {"construction": "empty file truncated to8GiB; all bytes zero",
                                  "size_bytes": 8 * 2**30, "rlimit_as_mib": 2048}
    try:
        for flag in ["--vk", "--proof", "--public"]:
            with sparse.open("wb") as file:
                file.truncate(8 * 2**30)
            stat = sparse.stat()
            changed = list(argv)
            changed[changed.index(flag)+1] = sparse
            row = p.run("oversize-" + flag[2:], changed, memory_mib=2048, timeout=30)
            row["input_size_bytes"] = stat.st_size
            row["input_allocated_bytes"] = stat.st_blocks * 512
            row["clean_rejection"] = row["exit"] == 1 and not row["timeout"]
            if not row["clean_rejection"]: failures.append(flag)
            p.save()
    finally:
        sparse.unlink(missing_ok=True)
    p.receipt["failed_controls"] = failures
    p.save()
    print("NATIVE_FILE_BUDGET", "PASS" if not failures else "OPEN", failures)
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
