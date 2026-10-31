#!/usr/bin/env python3
"""Rerun actual-consumer controls on the offline native release, with receipts."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import time


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', type=Path, required=True)
    args = ap.parse_args()
    root = Path(__file__).resolve().parents[1]
    dest = args.out.resolve()
    dest.mkdir(parents=True, exist_ok=False)
    env = dict(os.environ)
    cargo_bin = Path(env.get('CARGO_HOME', str(Path.home() / '.cargo'))) / 'bin'
    env['PATH'] = str(cargo_bin) + os.pathsep + env['PATH']
    if env.get('RUSTC_WRAPPER') and not shutil.which(env['RUSTC_WRAPPER'], path=env['PATH']):
        env.pop('RUSTC_WRAPPER')
    env.setdefault('MAGNETAR_THREADS', '8')
    env.setdefault('RAYON_NUM_THREADS', '8')
    env['GUEST_ELF'] = str(root / 'guests/fibonacci.elf')
    target = Path(env.get('CARGO_TARGET_DIR', str(root / 'target'))).resolve()
    commands = []

    def run(argv, expect=0, cwd=root):
        index = len(commands)
        started = time.monotonic()
        with (dest / f'command-{index}.log').open('w') as log:
            p = subprocess.run([str(x) for x in argv], cwd=cwd, env=env, stdout=log, stderr=subprocess.STDOUT, timeout=1800)
        commands.append({'argv': [str(x) for x in argv], 'cwd': str(cwd), 'exit': p.returncode,
                         'expect': expect, 'wall_s': time.monotonic() - started})
        (dest / 'commands.json').write_text(json.dumps(commands, indent=2) + '\n')
        assert p.returncode == expect, commands[-1]

    run(['cargo', 'build', '--release', '--offline', '--locked'])
    for crate, test in [('mprove', 'virtual_consumers::tests'),
                        ('mprove', 'continuity_claims_match_committed_g_and_reject_broken_edges'),
                        ('mprove', 'records_counter_splice_preserving_xor_is_rejected_by_continuity'),
                        ('mspartan', 'virtual_')]:
        run(['cargo', 'test', '--lib', '--release', '--offline', '--locked', '-p', crate, test, '--', '--nocapture'])
    run(['bash', 'scripts/selfcheck.sh'])
    run(['python3', 'scripts/check-virtual-statements.py', '--repo', root, '--out', dest / 'statements'])
    run(['python3', 'scripts/check-current-binding.py', '--out', dest / 'binding', '--seed', bytes(range(32)).hex()])
    binary = dest / 'check-consumers'
    cmd = ['rustc', '--edition=2021', '-C', 'opt-level=3', '-C', 'panic=abort', '-L', 'dependency=' + str(target / 'release/deps')]
    for name in ['mprove', 'mfield']:
        cmd += ['--extern', name + '=' + str(target / ('release/lib' + name + '.rlib'))]
    cmd += [root / 'scripts/check-virtual-consumers.rs', '-o', binary]
    run(cmd)
    binding = dest / 'binding'
    run([binary, binding / 'vk.bin', binding / 'public.json', binding / 'proof.bin', dest / 'coordinated.bin'], cwd=dest)
    run([target / 'release/magnetar-verify', '--vk', binding / 'vk.bin', '--public', binding / 'public.json',
         '--proof', dest / 'coordinated.bin', '--cycles', '8192'], expect=1, cwd=dest)
    sources = ['crates/mprove/src/virtual_consumers.rs', 'crates/mprove/src/c3.rs', 'crates/mprove/src/pcs.rs',
               'scripts/check-virtual-consumers.py', 'scripts/check-virtual-consumers.rs', 'scripts/check-virtual-statements.py']
    receipt = {'source_commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip(),
               'source_sha256': {p: hashlib.sha256((root / p).read_bytes()).hexdigest() for p in sources},
               'commands': commands, 'security_bits': json.loads((root / 'magnetar.json').read_text())['security_bits'],
               'scope': 'Actual virtual consumers, no virtual G components, native honest/unsat/coordinated controls; no whole-system security certificate'}
    assert receipt['security_bits'] == 0
    (dest / 'receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print('VIRTUAL_CONSUMER_NATIVE_CONTROLS_PASS')


if __name__ == '__main__':
    main()
