#!/usr/bin/env python3
"""Root-owned diagnostic: complete and archive the entire experiment before settling."""
import datetime
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import traceback

OUT = Path(__file__).resolve().parent
ROOT = OUT.parents[3]
MAIN = ROOT.parent / 'repo'
REF = 'refs/disco/magnetar-rust-sandbox-20261101b/root-profile'
ENV = dict(os.environ)
ENV.pop('RUSTC_WRAPPER', None)
ENV.update(PATH='/opt/cache/cargo/bin:' + ENV['PATH'], CARGO_HOME='/opt/cache/cargo', RUSTUP_HOME='/home/agent/.rustup', RUSTUP_TOOLCHAIN='1.90.0')

def put(name, value):
    path = OUT / name
    temporary = path.with_suffix(path.suffix + '.tmp')
    temporary.write_text(json.dumps(value, indent=2, allow_nan=False) + '\n')
    temporary.replace(path)

def run(argv, name):
    with (OUT / (name + '.log')).open('w') as log:
        proc = subprocess.run(argv, cwd=ROOT, env=ENV, stdout=log, stderr=subprocess.STDOUT)
    if proc.returncode:
        raise RuntimeError(f'{name} exited {proc.returncode}; see retained log')

def archive(phase):
    paths = []
    for path in OUT.rglob('*'):
        if not path.is_file() or path.suffix == '.tmp':
            continue
        relative = path.relative_to(OUT)
        if relative.parts[0] == 'bin' or 'verifier-files-only' in relative.parts or '__pycache__' in relative.parts or path.suffix == '.pyc':
            continue
        paths.append(str(path.relative_to(ROOT)))
    subprocess.run(['git', 'add', '--', *paths, 'benches/prover-profile/native-j.py'], cwd=ROOT, check=True)
    dirty = subprocess.run(['git', 'diff', '--cached', '--quiet'], cwd=ROOT).returncode
    if dirty:
        subprocess.run(['git', 'commit', '-m', 'Preserve root profile ' + phase], cwd=ROOT, check=True)
    subprocess.run(['git', 'push', '--no-thin', 'origin', 'HEAD:' + REF], cwd=ROOT, check=True)

def main():
    put('root-identity.json', {
        'producer': 'root native process, not an additional Runtime worker',
        'sandbox': 'sandbox-cf13d8377289', 'host': os.uname().nodename,
        'pid': os.getpid(), 'session': os.getsid(0),
        'utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'source': '52c15195e372abcd736577d2a987f2ce7631dbd6',
        'scope': 'New tape-F256 source; distinct from unresolved worker f1b9fcf measurement.',
        'old_measurement': 'sandbox-e3694fcbdad7 controller8537/native8624 final state UNKNOWN',
        'operator_controls_stop': True,
        'no_stage_gain_claim': True,
    })
    archive('registration')
    if not (OUT / 'freeze-done.json').exists():
        run(['cargo', 'build', '--release', '--offline', '--locked'], 'build')
        run(['cargo', 'test', '--release', '--offline', '--locked', '-p', 'mpcs', '--test', 'noninteractive_extractor_b'], 'extractor-coexistence')
    gate = json.loads((MAIN / 'artifacts/root-b/post-tape-main/gates-receipt.json').read_text())
    if not gate.get('development_controls_pass'):
        raise RuntimeError('post-merge native gate did not pass')
    put('post-merge-gate-reference.json', {'source': gate['source_commit'], 'commands': gate['commands'], 'receipt_sha256': hashlib.sha256((MAIN / 'artifacts/root-b/post-tape-main/gates-receipt.json').read_bytes()).hexdigest()})
    if not (OUT / 'freeze-done.json').exists():
        run([sys.executable, str(OUT / 'controller.py'), 'freeze'], 'freeze-driver')
    if not (OUT / 'calibrate-done.json').exists():
        run([sys.executable, str(OUT / 'controller.py'), 'calibrate'], 'calibrate-driver')
    archive('calibration and frozen binary')
    put('root-state.json', {'phase': 'e20', 'status': 'RUNNING', 'pid': os.getpid(), 'utc': datetime.datetime.now(datetime.timezone.utc).isoformat()})
    archive('before single e20 launch')
    run([sys.executable, str(OUT / 'controller.py'), 'e20'], 'e20-driver')
    put('root-state.json', {'phase': 'e20', 'status': 'COMPLETE', 'pid': os.getpid(), 'utc': datetime.datetime.now(datetime.timezone.utc).isoformat(), 'full_security_bits': 'UNKNOWN'})
    archive('complete native e20 and rejection controls')

if __name__ == '__main__':
    try:
        main()
    except BaseException as error:
        put('root-failure.json', {'type': type(error).__name__, 'error': str(error), 'traceback': traceback.format_exc(), 'utc': datetime.datetime.now(datetime.timezone.utc).isoformat()})
        try:
            archive('failure and partial native artifacts')
        except BaseException:
            traceback.print_exc()
        raise
