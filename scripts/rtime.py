#!/usr/bin/env python3
"""rtime.py — minimal /usr/bin/time -v substitute for bench.sh.

Usage: rtime.py -- <command> [args...]
Prints on stdout (child stdout/stderr pass through to fd 1/2):
    ELAPSED_MS <int>   wall-clock milliseconds of the child
    MAX_RSS_KIB <int>  maximum resident set size in KiB (getrusage
                       RUSAGE_CHILDREN ru_maxrss; on Linux this is KiB and
                       is the same quantity /usr/bin/time -v reports as
                       "Maximum resident set size (kbytes)")
    EXIT <int>         child exit status
Note: RUSAGE_CHILDREN aggregates all reaped children of this process; the
command is exec'ed as a single direct child, so the reading is exact.
"""
import os
import resource
import subprocess
import sys
import time

if len(sys.argv) < 3 or sys.argv[1] != "--":
    print(__doc__, file=sys.stderr)
    sys.exit(2)

cmd = sys.argv[2:]
t0 = time.monotonic()
proc = subprocess.run(cmd)
t1 = time.monotonic()
ru = resource.getrusage(resource.RUSAGE_CHILDREN)
print(f"ELAPSED_MS {int((t1 - t0) * 1000)}")
print(f"MAX_RSS_KIB {ru.ru_maxrss}")
print(f"EXIT {proc.returncode}")
sys.exit(proc.returncode)
