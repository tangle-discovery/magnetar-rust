#!/usr/bin/env python3
"""rusage.py: a /usr/bin/time -v substitute that also reports CPU time.

Usage: rusage.py [--json FILE] -- <command> [args...]
The child's stdout and stderr pass through. On stdout after the child exits:
    USER_S <float>      user CPU seconds of the child (all threads)
    SYS_S <float>       system CPU seconds of the child
    CPU_S <float>       USER_S + SYS_S, the core seconds the bar metric divides
    ELAPSED_MS <int>    wall-clock milliseconds
    MAX_RSS_KIB <int>   peak resident set size in KiB (getrusage RUSAGE_CHILDREN
                        ru_maxrss, the quantity /usr/bin/time -v prints as
                        "Maximum resident set size (kbytes)")
    EXIT <int>          child exit status
The command runs as the single direct child, so RUSAGE_CHILDREN is exact.
The exit status of rusage.py is the child's.
"""
import json
import resource
import subprocess
import sys
import time


def main():
    argv = sys.argv[1:]
    out_json = None
    if argv[:1] == ["--json"]:
        out_json, argv = argv[1], argv[2:]
    if argv[:1] != ["--"] or len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    cmd = argv[1:]
    t0 = time.monotonic()
    proc = subprocess.run(cmd)
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    ru = resource.getrusage(resource.RUSAGE_CHILDREN)
    rec = {
        "USER_S": round(ru.ru_utime, 3),
        "SYS_S": round(ru.ru_stime, 3),
        "CPU_S": round(ru.ru_utime + ru.ru_stime, 3),
        "ELAPSED_MS": elapsed_ms,
        "MAX_RSS_KIB": ru.ru_maxrss,
        "EXIT": proc.returncode,
    }
    for k, v in rec.items():
        print(f"{k} {v}")
    if out_json:
        with open(out_json, "w") as f:
            json.dump(rec, f, indent=1)
    return proc.returncode


if __name__ == "__main__":
    sys.exit(main())
