#!/usr/bin/env python3
"""Record local compiler, binary, source and host provenance without secrets."""
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import time

here = Path(__file__).resolve().parent
def cmd(argv):
    p = subprocess.run(argv, capture_output=True, text=True)
    return dict(argv=argv, exit=p.returncode, stdout=p.stdout, stderr=p.stderr)
files = {}
for p in [Path(shutil.which('rustc')), Path(shutil.which('cargo')),
          Path(subprocess.check_output(['rustc','--print','sysroot'],text=True).strip())/'bin/rustc',
          Path(subprocess.check_output(['rustc','--print','sysroot'],text=True).strip())/'bin/cargo',
          Path('/lib/x86_64-linux-gnu/libc.so.6'),
          Path('Cargo.toml'), Path('Cargo.lock'), Path('.cargo/config.toml')] + [Path('target/release')/n for n in ('magnetar-prove','magnetar-verify','magnetar-preprocess')]:
    data = p.read_bytes()
    files[str(p)] = dict(bytes=len(data), sha256=hashlib.sha256(data).hexdigest(), resolved=str(p.resolve()))
info = dict(captured_utc=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()), cwd=os.getcwd(),
            platform=platform.platform(), hostname=platform.node(), affinity=sorted(os.sched_getaffinity(0)),
            argv=sys.argv, files=files)
info['commands'] = [cmd(a) for a in (['rustc','-Vv'], ['cargo','-Vv'], ['git','rev-parse','HEAD'],
    ['git','branch','--show-current'], ['git','diff','9a945f651e3b2f2e1b1e78901c497ea10b9872e5','--',
      'crates','Cargo.toml','Cargo.lock','vendor','.cargo'], ['ldd','target/release/magnetar-verify'],
    ['git','config','--get-all','remote.origin.push'])]
for p in ('/proc/cpuinfo','/proc/meminfo','/proc/self/cgroup','/sys/fs/cgroup/cpu.max',
          '/sys/fs/cgroup/memory.max','/sys/fs/cgroup/cpuset.cpus.effective','/sys/devices/system/cpu/online'):
    info[p] = Path(p).read_text() if Path(p).exists() else 'UNKNOWN'
info['environment'] = {k: os.environ.get(k) for k in ('RUSTFLAGS','RUSTC_WRAPPER','CARGO_HOME','RUSTUP_HOME',
    'MAGNETAR_THREADS','RAYON_NUM_THREADS','MAGNETAR_TIMING','MAGNETAR_VERIFY_REPEAT')}
print(json.dumps(info, indent=2))
