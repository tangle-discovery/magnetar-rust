#!/usr/bin/env python3
"""Capture one native command, without cumulative RUSAGE_CHILDREN peak errors."""
import argparse
import datetime
import hashlib
import json
import os
import pathlib
import platform
import subprocess
import sys
import threading
import time


def digest(path):
    path = pathlib.Path(path)
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None


def read(path):
    try:
        return pathlib.Path(path).read_text()
    except OSError:
        return None


def cpu_summary():
    raw = read("/proc/cpuinfo") or ""
    rows = [dict(line.split(":", 1) for line in block.splitlines() if ":" in line)
            for block in raw.split("\n\n") if block.strip()]
    rows = [{k.strip(): v.strip() for k, v in row.items()} for row in rows]
    return {"visible_processors": len(rows),
            "models": sorted({row.get("model name", "UNKNOWN") for row in rows}),
            "first_processor": rows[0] if rows else {}}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    parser.add_argument("--bind", action="append", default=[])
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    argv = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not argv:
        parser.error("command required")
    out = pathlib.Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    report = {
        "schema": "prover-rate-command-v1", "argv": argv, "cwd": os.getcwd(),
        "started_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "source_sha": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
        "bound_files_before": {p: digest(p) for p in args.bind},
        "platform": platform.platform(), "cpuinfo": cpu_summary(),
        "affinity": sorted(os.sched_getaffinity(0)),
        "cgroup_cpu_max": read("/sys/fs/cgroup/cpu.max"),
        "cgroup_memory_max": read("/sys/fs/cgroup/memory.max"),
        "cgroup_cpuset": read("/sys/fs/cgroup/cpuset.cpus.effective"),
        "environment": {k: v for k, v in os.environ.items()
                        if k.startswith(("MAGNETAR_", "RAYON_", "CARGO_", "RUST"))
                        and not any(x in k for x in ("TOKEN", "SECRET", "CREDENTIAL", "PASSWORD"))},
        "rss_sample_interval_s": 0.1,
        "rss_semantics": "sampled /proc/PID/status VmRSS of this command only; samples may miss transients",
        "wait4_semantics": "Linux wait4 for this one child: CPU includes waited descendants; ru_maxrss is maximum KiB, not sum, and not a difference of cumulative child maxima",
    }
    stop = threading.Event()
    samples = []
    start = time.monotonic()
    with out.with_suffix(".stdout").open("wb") as stdout, out.with_suffix(".stderr").open("wb") as stderr:
        child = subprocess.Popen(argv, stdout=stdout, stderr=stderr)

        def sample():
            while not stop.is_set():
                status = read(f"/proc/{child.pid}/status")
                if status:
                    fields = {line.split(":", 1)[0]: line.split(":", 1)[1].strip()
                              for line in status.splitlines() if ":" in line}
                    samples.append({"elapsed_s": time.monotonic() - start,
                                    **{k: fields.get(k) for k in ("VmRSS", "VmHWM", "Threads")}})
                stop.wait(0.1)

        thread = threading.Thread(target=sample, daemon=True)
        thread.start()
        _, status, usage = os.wait4(child.pid, 0)
        child.returncode = os.waitstatus_to_exitcode(status)
        elapsed = time.monotonic() - start
        stop.set()
        thread.join()
    report.update({"exit_code": child.returncode, "elapsed_s": elapsed,
                   "process_tree_user_s": usage.ru_utime, "process_tree_system_s": usage.ru_stime,
                   "process_tree_cpu_s": usage.ru_utime + usage.ru_stime,
                   "cpu_over_wall": (usage.ru_utime + usage.ru_stime) / elapsed,
                   "wait4_peak_rss_kib": usage.ru_maxrss,
                   "bound_files_after": {p: digest(p) for p in args.bind}})
    out.with_suffix(".rss.json").write_text(json.dumps(samples) + "\n")
    out.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({k: report[k] for k in ("exit_code", "elapsed_s", "process_tree_cpu_s", "wait4_peak_rss_kib")}))
    return child.returncode if child.returncode >= 0 else 128 - child.returncode


if __name__ == "__main__":
    sys.exit(main())
