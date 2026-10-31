#!/usr/bin/env python3
"""Local-only pinned Debian QEMU install. Network is only needed here."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import urllib.request

HERE = Path(__file__).resolve().parent
tools = HERE/'tools'
tools.mkdir(exist_ok=True)
for item in json.loads((HERE/'packages.json').read_text()):
    path = tools/Path(item['Filename']).name
    if not path.exists():
        urllib.request.urlretrieve('https://deb.debian.org/debian/'+item['Filename'],path)
    assert hashlib.sha256(path.read_bytes()).hexdigest() == item['SHA256'], str(path)
    subprocess.run(['dpkg-deb','-x',str(path),str(tools/'extracted')],check=True)
env = os.environ.copy()
env['LD_LIBRARY_PATH'] = str(tools/'extracted/usr/lib/x86_64-linux-gnu')
subprocess.run([str(tools/'extracted/usr/bin/qemu-system-riscv64'),'--version'],env=env,check=True)
print('LOCAL_QEMU_READY')
