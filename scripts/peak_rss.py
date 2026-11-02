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
The child is reaped with wait4 on its own thread, so WALL_MS/WALL_US are
the exact exit time (the earlier poll-and-sleep loop rounded every wall up
by as much as one 50 ms poll: ms-scale verifies read as 50 or 100 ms), and
the kernel's ru_maxrss of that child joins the VmHWM samples in the peak.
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
    import os
    import threading
    done = {}
    t0 = time.monotonic()
    proc = subprocess.Popen(cmd)

    def reap():
        _, status, ru = os.wait4(proc.pid, 0)
        done["t1"] = time.monotonic()
        done["status"] = status
        done["ru"] = ru

    waiter = threading.Thread(target=reap, daemon=True)
    waiter.start()
    peak = 0
    try:
        while waiter.is_alive():
            v = sample_vmhwm_bytes(proc.pid)
            if v is not None and v > peak:
                peak = v
            waiter.join(POLL_SECONDS)
    except KeyboardInterrupt:
        proc.terminate()
        waiter.join()
        raise
    t1 = done["t1"]
    ru = done["ru"]
    # the child was reaped by wait4 above; hand Popen its exit status
    proc.returncode = os.waitstatus_to_exitcode(done["status"])
    # ru_maxrss is the kernel's exact peak RSS of this child (KiB on Linux)
    peak = max(peak, ru.ru_maxrss * 1024)
    # Child CPU (user+sys) from the kernel's own accounting of this child —
    # the honest per-run metric under host PSI contention (walls mix regimes).
    cpu_ms = int((ru.ru_utime + ru.ru_stime) * 1000)
    print(f"PEAK_RSS_BYTES {peak}")
    print(f"WALL_MS {int((t1 - t0) * 1000)}")
    print(f"WALL_US {int((t1 - t0) * 1_000_000)}")
    print(f"CPU_MS {cpu_ms}")
    print(f"EXIT {proc.returncode}")
    return proc.returncode


if __name__ == "__main__":
    sys.exit(main())
