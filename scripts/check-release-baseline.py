#!/usr/bin/env python3
"""Capture native release controls without treating them as a soundness proof."""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import time


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', type=Path, required=True)
    args = ap.parse_args()
    root = Path(__file__).resolve().parents[1]
    dest = args.out.resolve()
    dest.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env.pop('RUSTC_WRAPPER', None)
    env['GUEST_ELF'] = str(root / 'guests/fibonacci.elf')
    commands = [
        ['cargo', 'build', '--release', '--offline', '--locked'],
        ['bash', 'scripts/selfcheck.sh'],
        ['python3', 'scripts/check-current-binding.py', '--out', str(dest / 'current-binding')],
        ['python3', 'scripts/reference-fips.py', '--out', str(dest / 'fips.json')],
    ]
    receipt = {
        'utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'source_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip(),
        'host': platform.node(), 'platform': platform.platform(),
        'cpu': subprocess.check_output(['lscpu'], text=True),
        'rustc': subprocess.check_output(['rustc', '-Vv'], text=True),
        'cgroup': {name: Path('/sys/fs/cgroup', name).read_text().strip()
                   for name in ['cpu.max', 'memory.max', 'cpuset.cpus.effective']},
        'commands': [],
        'scope': 'Native development controls only. Short halted selfcheck guests do not establish true-trace scaling; a program-free working directory is not an OS access-denial jail. No full-system security certificate or outside acceptance.',
    }
    for i, argv in enumerate(commands):
        start = time.monotonic()
        with (dest / f'gate-{i}.log').open('w') as log:
            proc = subprocess.run(argv, cwd=root, env=env, stdout=log, stderr=subprocess.STDOUT)
        row = {'argv': argv, 'exit': proc.returncode, 'elapsed_seconds': time.monotonic() - start,
               'log': f'gate-{i}.log'}
        receipt['commands'].append(row)
        print(json.dumps(row), flush=True)
        if proc.returncode:
            break
    receipt['hashes'] = {}
    for path in [root / 'scripts/check-release-baseline.py', root / 'magnetar.json',
                 root / 'crates/mpcs/src/params.rs', root / 'Cargo.toml',
                 *[root / 'target/release' / name for name in
                   ['magnetar-preprocess', 'magnetar-prove', 'magnetar-verify', 'rvrun']],
                 *dest.glob('gate-*.log')]:
        receipt['hashes'][str(path.relative_to(root))] = hashlib.sha256(path.read_bytes()).hexdigest()
    passed = len(receipt['commands']) == len(commands) and all(r['exit'] == 0 for r in receipt['commands'])
    receipt['development_controls_pass'] = passed
    (dest / 'gates-receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print('NATIVE_RELEASE_CONTROLS_PASS' if passed else 'NATIVE_RELEASE_CONTROLS_FAIL')
    return 0 if passed else 1


if __name__ == '__main__':
    raise SystemExit(main())
