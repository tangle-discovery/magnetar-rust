```python
#!/usr/bin/env python3
"""Rebuild and rerun the checked partial route, preserving every command result.

From repo root, use --out artifacts/prover-rate/d/virtual/<fresh-directory>.
No profiling run, root production integration, or security-bit claim is made.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--out', required=True, type=Path)
    args = parser.parse_args()
    repo = Path(__file__).resolve().parents[5]
    out = args.out.resolve()
    assert out.is_relative_to(repo / 'artifacts/prover-rate/d/virtual'), out
    out.mkdir(parents=True, exist_ok=False)
    env = os.environ.copy()
    env['PATH'] = '/nix/profile/bin:' + env['PATH']
    env.pop('RUSTC_WRAPPER', None)
    artifact = repo / 'artifacts/prover-rate/d/virtual'
    records = []

    def run(label, argv, decisive=None):
        started = time.monotonic()
        with (out / (label + '.log')).open('w') as log:
            proc = subprocess.run([str(x) for x in argv], cwd=repo, env=env,
                                  stdout=log, stderr=subprocess.STDOUT)
        row = {'label': label, 'argv': [str(x) for x in argv], 'exit': proc.returncode,
               'wall_seconds': time.monotonic() - started,
               'log_sha256': hashlib.sha256((out / (label + '.log')).read_bytes()).hexdigest()}
        records.append(row)
        (out / 'commands.json').write_text(json.dumps(records, indent=2) + '\n')
        assert proc.returncode == 0, row
        if decisive:
            assert decisive in (out / (label + '.log')).read_text(), row

    run('build', ['cargo', 'build', '--release', '--offline', '--locked'])
    run('selfcheck', ['bash', 'scripts/selfcheck.sh'], 'PASS=14 FAIL=0 SKIP=0')
    run('mspartan', ['cargo', 'test', '--release', '--offline', '--locked', '-p', 'mspartan'])
    run('binding', ['python3', 'scripts/check-current-binding.py', '--out', out / 'binding'],
        'NATIVE_CURRENT_BINDING_PASS')
    for name, program in [('wide', 'guests/wide/w-store-parity.elf'),
                          ('entry', 'guests/fresh/fresh-entry-mid.elf')]:
        native = out / name
        run(name + '-controls', ['python3', artifact / 'check-store-native.py',
                                '--out', native, '--program', program], 'NATIVE_VIRTUAL_CONTROLS_PASS')
        run(name + '-reductions', ['bash', artifact / 'advance/run-native-projection.sh', native, program],
            'all_leaf_changes_reject=14')
        run(name + '-program-free', [native / 'native-projection', '--verify-lower', native / 'input.bin',
                                    native / 'vk.bin', native / 'proof.bin', native / 'public.json'],
            'PROGRAM_FREE_LOWER_VERIFY_PASS covered=6 residual_leaves=14')
    print('EXACT_THREE_NEW_CONSUMERS_REPLAY_PASS full_virtual_coverage=OPEN established_bits=0')


if __name__ == '__main__':
    main()
```
