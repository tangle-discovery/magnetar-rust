#!/usr/bin/env python3
"""Bind synthetic production Twist measurements; never reports a speed gain."""
import argparse
import copy
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import subprocess
import time


ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "target/release/examples/memory_cardinality_audit"


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def checked_row(row, n, distinct):
    if not isinstance(row, dict):
        raise ValueError("row must be an object")
    for key in ("stage_wall_s", "stage_cpu_s", "cpu_per_wall"):
        value = row[key]
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(key)
        if not math.isfinite(value) or value <= 0:
            raise ValueError(key)
    for key in ("rss_start_kib", "rss_end_kib", "process_hwm_through_stage_kib",
                "largest_stage_allocation_request_bytes", "stage_allocation_requests",
                "kernel_sized_stage_allocation_requests",
                "stage_wire_bytes", "claims"):
        value = row[key]
        if type(value) is not int or value <= 0:
            raise ValueError(key)
    if (row["schema"], row["t"], row["distinct_read"], row["distinct_write"],
            row["a"], row["d"], row["p"]) != (1, 1 << n, distinct, distinct, 27, 3, 1):
        raise ValueError("geometry mismatch")
    if row["roundtrip"] is not True or row["first_message_corruption_rejected"] is not True:
        raise ValueError("stage check failed")
    kernel = 16 * distinct * distinct
    if row["source_kernel_bytes"] != kernel:
        raise ValueError("source allocation model mismatch")
    if row["source_kernel_entries_across_i2_i3"] != 54 * distinct * distinct:
        raise ValueError("source work model mismatch")
    if row["largest_stage_allocation_request_bytes"] < kernel:
        raise ValueError("expected production kernel allocation not observed")
    return row


def selftest():
    row = dict(schema=1, t=8, distinct_read=2, distinct_write=2, a=27, d=3, p=1,
               stage_wall_s=1.0, stage_cpu_s=1.0, cpu_per_wall=1.0,
               rss_start_kib=1, rss_end_kib=1, process_hwm_through_stage_kib=1,
               largest_stage_allocation_request_bytes=64, stage_allocation_requests=1,
               kernel_sized_stage_allocation_requests=54,
               source_kernel_bytes=64, source_kernel_entries_across_i2_i3=216,
               stage_wire_bytes=1, claims=1, roundtrip=True,
               first_message_corruption_rejected=True)
    checked_row(row, 3, 2)
    degraded = []
    for key, value in (("stage_cpu_s", float("nan")), ("stage_wall_s", 0),
                       ("roundtrip", False), ("source_kernel_bytes", 0),
                       ("largest_stage_allocation_request_bytes", 1)):
        bad = copy.deepcopy(row)
        bad[key] = value
        degraded.append(bad)
    bad = copy.deepcopy(row)
    del bad["claims"]
    degraded.extend([bad, {}, "PASS"])
    for bad in degraded:
        try:
            checked_row(bad, 3, 2)
        except (ValueError, KeyError, TypeError):
            continue
        raise AssertionError("degraded data accepted")
    return len(degraded)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--selftest", action="store_true")
    parser.add_argument("--cases", nargs="+", default=["8:256", "9:512", "10:1024",
                                                       "11:16", "11:128", "11:512", "11:2048"])
    args = parser.parse_args()
    rejected = selftest()
    if args.selftest:
        print(f"reader selftest: known-good accepted; {rejected} degraded forms rejected")
        return
    if args.out is None:
        parser.error("--out required")
    cases = []
    for case in args.cases:
        n, distinct = map(int, case.split(":"))
        if not 3 <= n <= 12 or distinct <= 0 or distinct & (distinct - 1) or distinct > 1 << n:
            parser.error("invalid geometry")
        cases.append((n, distinct))
    args.out.mkdir(parents=True, exist_ok=False)
    env = os.environ.copy()
    env["MAGNETAR_THREADS"] = "2"
    for key in list(env):
        if key.startswith("MAGNETAR_") and key != "MAGNETAR_THREADS":
            del env[key]
    def git(*argv):
        return subprocess.check_output(["git", "-C", str(ROOT), *argv], text=True).strip()
    files = ["crates/mprove/examples/memory_cardinality_audit.rs",
             "scripts/memory-cardinality-audit.py", "crates/mprove/src/memwire.rs",
             "crates/mprove/src/memstages_stages.rs", "Cargo.toml", "Cargo.lock"]
    report = dict(schema=1, kind="instrumented-synthetic-stage-evidence",
                  utc=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                  source_head=git("rev-parse", "HEAD"), branch=git("branch", "--show-current"),
                  source_hashes={p: digest(ROOT / p) for p in files},
                  binary_sha256=digest(EXAMPLE), hardware=platform.uname()._asdict(),
                  cpu_model=next((s.split(":", 1)[1].strip() for s in
                                  Path("/proc/cpuinfo").read_text().splitlines()
                                  if s.startswith("model name")), "UNKNOWN"),
                  configured_threads=2, actual_active_workers="UNKNOWN",
                  allocation_accounting="atomic maximum request and request count in stage only",
                  rss_semantics="process cumulative VmHWM through stage; end VmRSS; no sampled local peak",
                  exact_release_e20_stage_attribution="UNKNOWN; parent-owned",
                  measured_gain="UNKNOWN; no mutation or speed comparison", reader_degraded_rejected=rejected,
                  rows=[])
    for name in ("cpu.max", "cpuset.cpus.effective", "memory.max"):
        p = Path("/sys/fs/cgroup") / name
        report[name] = p.read_text().strip() if p.exists() else "UNKNOWN"
    for n, distinct in cases:
        stem = f"n{n}-d{distinct}"
        argv = [str(EXAMPLE), str(n), str(distinct)]
        start = time.monotonic()
        p = subprocess.run(argv, cwd=ROOT, env=env, capture_output=True, text=True, timeout=180)
        (args.out / f"{stem}.stdout").write_text(p.stdout)
        (args.out / f"{stem}.stderr").write_text(p.stderr)
        record = dict(argv=argv, returncode=p.returncode, process_wall_s=time.monotonic() - start,
                      stdout_sha256=digest(args.out / f"{stem}.stdout"),
                      stderr_sha256=digest(args.out / f"{stem}.stderr"))
        report["rows"].append(record)
        (args.out / "receipt.json").write_text(json.dumps(report, indent=2, allow_nan=False) + "\n")
        if p.returncode:
            raise RuntimeError(f"{stem}: exit {p.returncode}")
        record["data"] = checked_row(json.loads(p.stdout), n, distinct)
        (args.out / "receipt.json").write_text(json.dumps(report, indent=2, allow_nan=False) + "\n")
        print(f"checked {stem}: stage roundtrip + first-message rejection; "
              f"largest allocation={record['data']['largest_stage_allocation_request_bytes']}", flush=True)
    print(f"synthetic stage audit: {len(cases)}/{len(cases)} checked; full-proof performance UNKNOWN")


if __name__ == "__main__":
    main()
