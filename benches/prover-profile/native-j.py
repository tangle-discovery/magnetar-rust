#!/usr/bin/env python3
"""Native unsafe-baseline receipts. Never substitutes inherited measurements.

External marker arrival and sampled RSS are approximate. wait4 is the independent
lifetime CPU/peak authority. Only an explicit final receipt means completion.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import selectors
import subprocess
import time


def digest(path):
    p = Path(path)
    return {"path": str(p.resolve()), "bytes": p.stat().st_size,
            "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}


def read(path):
    try:
        return Path(path).read_text().strip()
    except OSError as e:
        return str(e)


def snap(pid, start):
    try:
        stat = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        status = dict(line.split(":", 1) for line in
                      Path(f"/proc/{pid}/status").read_text().splitlines())
        return {"wall_s": time.monotonic() - start,
                "cpu_s": (int(stat[11]) + int(stat[12])) / os.sysconf("SC_CLK_TCK"),
                "rss_kib": int(status.get("VmRSS", "0 kB").split()[0]),
                "hwm_kib": int(status.get("VmHWM", "0 kB").split()[0]),
                "threads": int(status["Threads"]), "state": stat[0]}
    except (OSError, KeyError, ValueError):
        return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--identity", action="append", default=[])
    ap.add_argument("argv", nargs=argparse.REMAINDER)
    a = ap.parse_args()
    argv = a.argv[1:] if a.argv[:1] == ["--"] else a.argv
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=False)
    start = time.monotonic()
    meta = {"argv": argv, "cwd": os.getcwd(), "start_utc": time.strftime("%FT%TZ", time.gmtime()),
            "hostname": platform.node(), "uname": list(platform.uname()),
            "source": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
            "git_status": subprocess.check_output(["git", "status", "--porcelain"], text=True),
            "binary": digest(argv[0]), "runner": digest(__file__),
            "inputs": [digest(p) for p in a.identity],
            "tick_hz": os.sysconf("SC_CLK_TCK"), "sample_period_s": 0.02,
            "affinity": sorted(os.sched_getaffinity(0)),
            "env": {k: os.environ.get(k) for k in ["RAYON_NUM_THREADS", "MAGNETAR_THREADS", "MAGNETAR_TIMING", "MAGNETAR_RSS", "MAGNETAR_PROFILE_J", "MAGNETAR_MMAP_KIB", "CARGO_TARGET_DIR", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC_WRAPPER"]},
            "cpuinfo": read("/proc/cpuinfo"),
            "cgroup": {p: read("/sys/fs/cgroup/" + p) for p in ["cpu.max", "cpu.stat", "memory.max", "memory.current", "memory.events", "cpuset.cpus.effective"]},
            "scope": "unsafe-baseline diagnostics; no full-system soundness conclusion"}
    with (out / "stdout.log").open("wb") as stdout, (out / "stderr.log").open("wb") as stderr, (out / "samples.jsonl").open("w", buffering=1) as samples, (out / "events.jsonl").open("w", buffering=1) as events:
        p = subprocess.Popen(argv, stdout=stdout, stderr=subprocess.PIPE)
        meta["pid"] = p.pid
        meta["proc_exe"] = os.readlink(f"/proc/{p.pid}/exe")
        (out / "meta.json").write_text(json.dumps(meta, indent=2) + "\n")
        sel = selectors.DefaultSelector()
        sel.register(p.stderr, selectors.EVENT_READ)
        pending = b""
        latest = None
        count = 0
        max_rss = 0
        max_threads = 0
        last_heartbeat = 0
        while sel.get_map():
            s = snap(p.pid, start)
            if s:
                samples.write(json.dumps(s) + "\n")
                latest = s
                count += 1
                max_rss = max(max_rss, s["rss_kib"])
                max_threads = max(max_threads, s["threads"])
                if s["wall_s"] - last_heartbeat >= 10:
                    (out / "partial.json").write_text(json.dumps({"complete": False, "latest": latest, "samples": count, "sampled_peak_rss_kib": max_rss, "max_threads": max_threads}, indent=2) + "\n")
                    last_heartbeat = s["wall_s"]
            for key, _ in sel.select(0.02):
                data = os.read(key.fd, 65536)
                if not data:
                    sel.unregister(key.fileobj)
                    continue
                stderr.write(data)
                stderr.flush()
                pending += data
                while b"\n" in pending:
                    line, pending = pending.split(b"\n", 1)
                    events.write(json.dumps({"wall_s": time.monotonic() - start,
                                             "line": line.decode(errors="replace"),
                                             "snapshot": snap(p.pid, start)}) + "\n")
        if pending:
            events.write(json.dumps({"wall_s": time.monotonic() - start, "line": pending.decode(errors="replace"), "truncated_line": True}) + "\n")
        _, status, usage = os.wait4(p.pid, 0)
        p.returncode = os.waitstatus_to_exitcode(status)
    cpu = usage.ru_utime + usage.ru_stime
    elapsed = time.monotonic() - start
    final = {"complete": True, "exit_code": p.returncode, "elapsed_s": elapsed,
             "cpu_user_s": usage.ru_utime, "cpu_system_s": usage.ru_stime, "cpu_s": cpu,
             "average_parallelism": cpu / elapsed, "rss_kib_lifetime_peak": usage.ru_maxrss,
             "samples": count, "sampled_peak_rss_kib": max_rss, "max_threads": max_threads,
             "last_proc": latest,
             "wait4_minus_last_proc_cpu_s": cpu - (latest["cpu_s"] if latest else 0),
             "minor_faults": usage.ru_minflt, "major_faults": usage.ru_majflt,
             "voluntary_switches": usage.ru_nvcsw, "involuntary_switches": usage.ru_nivcsw,
             "sampler_cpu_s": time.process_time(),
             "cgroup_final": {p: read("/sys/fs/cgroup/" + p) for p in ["cpu.stat", "memory.events"]}}
    (out / "final.json").write_text(json.dumps(final, indent=2) + "\n")
    print(json.dumps(final), flush=True)
    raise SystemExit(0 if p.returncode == 0 else 1)


if __name__ == "__main__":
    main()
