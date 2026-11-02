#!/usr/bin/env python3
"""peak_rss.py — run a command, sample /proc/<pid>/status VmHWM, report peak RSS + wall time.

Usage: peak_rss.py <command> [args...]

Prints on stdout (the child's own stdout/stderr pass through):
    PEAK_RSS_BYTES <int>   max VmHWM observed in /proc/<pid>/status, bytes
    WALL_MS <int>          wall-clock milliseconds the command ran
    WALL_US <int>          the same wall in microseconds (ms-scale verifies)
    EXIT <int>             child exit status

VmHWM is the kernel's own monotonic high-water mark of resident set size,
so the sampled max is exact up to the last successful read before the
process exits; the poll cadence is 50 ms. /usr/bin/time is absent on this
host, so this is the sanctioned RSS source (kernel VmHWM, not a guess).
The exit status of peak_rss.py is the child's exit status.
"""
import subprocess
import sys
import time

POLL_SECONDS = 0.05


def sample_vmhwm_bytes(pid):
    try:
        with open(f"/proc/{pid}/status", "r") as f:
            for line in f:
                if line.startswith("VmHWM:"):
                    # "VmHWM:\t   123456 kB" — field is KiB per proc(5)
                    return int(line.split()[1]) * 1024
    except (FileNotFoundError, ProcessLookupError, PermissionError):
        pass
    return None


def main():
    if len(sys.argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    cmd = sys.argv[1:]
    t0 = time.monotonic()
    proc = subprocess.Popen(cmd)
    peak = 0
    try:
        while True:
            v = sample_vmhwm_bytes(proc.pid)
            if v is not None and v > peak:
                peak = v
            if proc.poll() is not None:
                break
            time.sleep(POLL_SECONDS)
    except KeyboardInterrupt:
        proc.terminate()
        proc.wait()
        raise
    proc.wait()
    t1 = time.monotonic()
    # Child CPU (user+sys) from the kernel's own accounting — the honest
    # per-run metric under host PSI contention (walls mix regimes).
    import resource
    ru = resource.getrusage(resource.RUSAGE_CHILDREN)
    cpu_ms = int((ru.ru_utime + ru.ru_stime) * 1000)
    print(f"PEAK_RSS_BYTES {peak}")
    print(f"WALL_MS {int((t1 - t0) * 1000)}")
    print(f"WALL_US {int((t1 - t0) * 1_000_000)}")
    print(f"CPU_MS {cpu_ms}")
    print(f"EXIT {proc.returncode}")
    return proc.returncode


if __name__ == "__main__":
    sys.exit(main())
