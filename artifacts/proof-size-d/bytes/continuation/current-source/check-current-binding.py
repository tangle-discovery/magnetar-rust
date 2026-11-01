#!/usr/bin/env python3
"""Run native honest/modified-proof verification on the current release build.

First run cargo build --release --offline --locked. The verifier's working
directory contains no program; this script does not claim an OS read-denial jail.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--seed', help='optional exact 32-byte hex input')
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    target = Path(os.environ.get('CARGO_TARGET_DIR', root / 'target')).resolve()
    dest = args.out.resolve()
    dest.mkdir(parents=True, exist_ok=False)
    seed = bytes.fromhex(args.seed) if args.seed else secrets.token_bytes(32)
    assert len(seed) == 32
    (dest / 'input.bin').write_bytes(seed)
    compile_cmd = ['rustc', '--edition=2021', '-C', 'opt-level=3', '-C', 'panic=abort',
                   '-L', 'dependency=' + str(target / 'release/deps')]
    for name in ['mprove', 'mspartan', 'msumcheck', 'mfield', 'mhash']:
        compile_cmd += ['--extern', name + '=' + str(target / ('release/lib' + name + '.rlib'))]
    compile_cmd += [str(root / 'scripts/check-current-binding.rs'), '-o', str(dest / 'check-binding')]
    bins = target / 'release'
    commands = [compile_cmd,
        [str(bins / 'magnetar-preprocess'), '--program', str(root / 'guests/fibonacci.elf'), '--vk', str(dest / 'vk.bin')],
        [str(bins / 'magnetar-prove'), '--program', str(root / 'guests/fibonacci.elf'), '--input', str(dest / 'input.bin'),
         '--cycles', '8192', '--proof', str(dest / 'proof.bin'), '--public', str(dest / 'public.json')],
        [str(bins / 'magnetar-verify'), '--vk', str(dest / 'vk.bin'), '--cycles', '8192', '--proof', str(dest / 'proof.bin'), '--public', str(dest / 'public.json')],
        [str(dest / 'check-binding'), str(dest / 'vk.bin'), str(dest / 'public.json'), str(dest / 'proof.bin'), str(dest / 'modified.bin')],
        [str(bins / 'magnetar-verify'), '--vk', str(dest / 'vk.bin'), '--cycles', '8192', '--proof', str(dest / 'modified.bin'), '--public', str(dest / 'public.json')]]
    observations = []
    for i, cmd in enumerate(commands):
        with (dest / f'command-{i}.log').open('w') as log:
            result = subprocess.run(cmd, cwd=dest, stdout=log, stderr=subprocess.STDOUT)
        observations.append({'argv': cmd, 'exit': result.returncode})
        if i < len(commands) - 1:
            assert result.returncode == 0, observations[-1]
        else:
            assert result.returncode > 0, observations[-1]
            assert 'vs verify: RoundSumMismatch' in (dest / f'command-{i}.log').read_text()
    receipt = {'source_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip(),
        'input_hex': seed.hex(), 'commands': observations, 'hashes': {},
        'verification': 'honest accepts; current-prefix/message modified polynomial rejects at VS RoundSumMismatch; known invalid 0*0=1 relation rejects',
        'scope': 'verification controls, not a full-system soundness proof or OS read-denial jail'}
    for file in dest.iterdir():
        if file.is_file(): receipt['hashes'][file.name] = hashlib.sha256(file.read_bytes()).hexdigest()
    for name in ['magnetar-preprocess', 'magnetar-prove', 'magnetar-verify']:
        receipt['hashes'][name] = hashlib.sha256((bins / name).read_bytes()).hexdigest()
    for name in ['check-current-binding.py', 'check-current-binding.rs']:
        receipt['hashes'][name] = hashlib.sha256((root / 'scripts' / name).read_bytes()).hexdigest()
    (dest / 'receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print((dest / 'command-4.log').read_text(), end='')
    print('NATIVE_CURRENT_BINDING_PASS')


if __name__ == '__main__':
    main()
