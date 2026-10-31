#!/usr/bin/env python3
"""Measure an unmodified native child. No timeout; argv follows --.

/proc CPU counts are process-wide ticks (all child threads). RSS is a
sample of current process RSS, NOT VmHWM. wait4 gives lifetime exact rusage.
Marker arrival is an external observation, not an in-process boundary.
"""
import argparse
import json
import os
from pathlib import Path
import selectors
import subprocess
import time


def snap(pid, t0):
    try:
        fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        status = Path(f"/proc/{pid}/status").read_text()
        d = {a: b.strip() for a, b in (line.split(":", 1) for line in status.splitlines())}
        return {"wall_s": time.monotonic() - t0,
                "cpu_s": (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK"),
                "rss_kib": int(d.get("VmRSS", "0 kB").split()[0]),
                "hwm_kib_cumulative": int(d.get("VmHWM", "0 kB").split()[0]),
                "threads": int(d["Threads"])}
    except (FileNotFoundError, ProcessLookupError):
        return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("argv", nargs=argparse.REMAINDER)
    a = ap.parse_args()
    argv = a.argv[1:] if a.argv[:1] == ["--"] else a.argv
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=False)
    t0 = time.monotonic()
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with (out / "stdout.log").open("wb") as stdout, (out / "stderr.log").open("wb") as stderr, (out / "samples.jsonl").open("w") as samples, (out / "events.jsonl").open("w") as events:
        p = subprocess.Popen(argv, stdout=stdout, stderr=subprocess.PIPE)
        meta = {"argv": argv, "cwd": os.getcwd(), "start_utc": started,
                "pid": p.pid, "tick_hz": os.sysconf("SC_CLK_TCK"),
                "sample_period_s": 0.02,
                "env": {k: v for k, v in os.environ.items() if k.startswith(("MAGNETAR_", "RAYON_", "CARGO_", "RUST")) and not any(s in k for s in ("TOKEN", "KEY", "SECRET", "PASSWORD"))},
                "sampler": "external /proc process CPU ticks/current RSS/thread count; wait4 lifetime rusage"}
        (out / "meta.json").write_text(json.dumps(meta, indent=2) + "\n")
        sel = selectors.DefaultSelector()
        sel.register(p.stderr, selectors.EVENT_READ)
        pending = b""
        while sel.get_map():
            s = snap(p.pid, t0)
            if s:
                samples.write(json.dumps(s) + "\n")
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
                    ev = {"wall_s": time.monotonic() - t0,
                          "line": line.decode("utf-8", errors="replace"),
                          "snapshot": snap(p.pid, t0)}
                    events.write(json.dumps(ev) + "\n")
                    events.flush()
        if pending:
            events.write(json.dumps({"wall_s": time.monotonic() - t0,
                                     "line": pending.decode(errors="replace"),
                                     "truncated_line": True}) + "\n")
        _, status, usage = os.wait4(p.pid, 0)
        rc = os.waitstatus_to_exitcode(status)
        p.returncode = rc
    final = {"exit_code": rc, "elapsed_s": time.monotonic() - t0,
             "cpu_user_s": usage.ru_utime, "cpu_system_s": usage.ru_stime,
             "cpu_s": usage.ru_utime + usage.ru_stime,
             "rss_kib_lifetime_peak": usage.ru_maxrss,
             "minor_faults": usage.ru_minflt, "major_faults": usage.ru_majflt,
             "voluntary_switches": usage.ru_nvcsw, "involuntary_switches": usage.ru_nivcsw,
             "sampler_cpu_s": time.process_time()}
    (out / "final.json").write_text(json.dumps(final, indent=2) + "\n")
    print(json.dumps(final), flush=True)
    raise SystemExit(0 if rc == 0 else 1)


if __name__ == "__main__":
    main()
