#!/usr/bin/env python3
"""Atomically launch the transported RC5 helper once; never rebuild a binary."""
import datetime
import json
import os
from pathlib import Path
import subprocess
import sys

workspace = Path(__file__).resolve().parents[3]
out = workspace / 'rc5-e20-native'
latch = workspace / 'rc5-e20-once.json'
command = [sys.executable, str(workspace / 'transport-rc5/run_frozen_release.py'),
           '--archive', str(workspace / 'transport-rc5/packed-release.tar.xz'),
           '--manifest', str(workspace / 'transport-rc5/packed-release-manifest.json'),
           '--source-root', str(workspace / 'rc5-source'), '--out', str(out)]
fd = os.open(latch, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o444)
receipt = {'state': 'LATCHED', 'command': command,
           'utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
           'sandbox_branch': subprocess.check_output(['git', '-C', str(workspace / 'repo'),
                            'branch', '--show-current'], text=True).strip(),
           'source': '2b2a908759c1c9e8cad31d8b4a48e024160504ca',
           'crates_tree': '84fd04587be3cdffd1c8ca884e6eb4bf879865ba'}
with os.fdopen(fd, 'w') as handle:
    json.dump(receipt, handle, indent=2)
    handle.write('\n')
    handle.flush()
    os.fsync(handle.fileno())
with (workspace / 'rc5-e20-controller.log').open('xb') as log:
    process = subprocess.Popen(command, cwd=workspace, stdin=subprocess.DEVNULL,
                               stdout=log, stderr=subprocess.STDOUT,
                               start_new_session=True)
receipt.update(state='HELPER_LAUNCHED', helper_pid=process.pid)
(workspace / 'rc5-e20-launch.json').write_text(json.dumps(receipt, indent=2) + '\n')
print(json.dumps(receipt, indent=2))
