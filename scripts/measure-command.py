#!/usr/bin/env python3
"""Run one argv, retaining native output plus source/host/CPU/wall/RSS receipt."""
import hashlib, json, os, platform, subprocess, sys, time
from pathlib import Path
dest = Path(sys.argv[1]); argv = sys.argv[2:]
dest.parent.mkdir(parents=True, exist_ok=True)
start = time.monotonic()
with dest.with_suffix('.log').open('wb') as log:
    pid = os.fork()
    if pid == 0:
        os.dup2(log.fileno(), 1); os.dup2(log.fileno(), 2)
        os.execvp(argv[0], argv)
    _, status, ru = os.wait4(pid, 0)
code = os.waitstatus_to_exitcode(status)
r = {'argv': argv, 'exit': code, 'wall_seconds': time.monotonic()-start,
     'user_seconds': ru.ru_utime, 'system_seconds': ru.ru_stime, 'max_rss_kib': ru.ru_maxrss,
     'source_commit': subprocess.check_output(['git','rev-parse','HEAD'], text=True).strip(),
     'source_diff_sha256': hashlib.sha256(subprocess.check_output(['git','diff','HEAD'])).hexdigest(),
     'host': platform.uname()._asdict(), 'affinity': sorted(os.sched_getaffinity(0)),
     'cpu_model': next(s.split(':',1)[1].strip() for s in Path('/proc/cpuinfo').read_text().splitlines() if s.startswith('model name'))}
for p in ['cpu.max','cpuset.cpus.effective','memory.max']:
    r[p] = Path('/sys/fs/cgroup',p).read_text().strip()
dest.with_suffix('.json').write_text(json.dumps(r,indent=2)+'\n')
print(json.dumps({k:r[k] for k in ['exit','wall_seconds','user_seconds','system_seconds','max_rss_kib']}), flush=True)
sys.exit(code if code >= 0 else 128-code)
