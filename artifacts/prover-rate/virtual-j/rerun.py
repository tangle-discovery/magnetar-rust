#!/usr/bin/env python3
"""Native verification packet. Run from the repaired repository root.

All timings printed by invoked checks are unsafe-baseline diagnostics.
Consumer evidence is conditional; root owns the full-system soundness verdict.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--repo', type=Path, default=Path.cwd())
    parser.add_argument('--out', type=Path)
    args = parser.parse_args()
    repo = args.repo.resolve()
    source = repo / 'artifacts/prover-rate/virtual-j'
    dest = args.out.resolve() if args.out else Path(tempfile.mkdtemp(prefix='native-', dir=source))
    dest.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env['RUSTC_WRAPPER'] = ''
    env.setdefault('MAGNETAR_THREADS', '4')
    target = Path(env.get('CARGO_TARGET_DIR', repo / 'target')).resolve()
    commands = [
        ['cargo', 'build', '--release', '--offline', '--locked'],
        ['cargo', 'test', '--release', '--offline', '--locked', '-p', 'mprove', '--lib', 'virtual_', '--', '--nocapture'],
        ['bash', 'scripts/selfcheck.sh'],
    ]
    compiler = ['rustc', '--edition=2021', '-C', 'opt-level=3', '-C', 'panic=abort', '-L', 'dependency=' + str(target / 'release/deps')]
    for name in ['mfield', 'mhash', 'mpoly']:
        compiler += ['--extern', name + '=' + str(target / ('release/lib' + name + '.rlib'))]
    compiler += [str(source / 'fresh-point-kernel.rs'), '-o', str(dest / 'fresh-point-kernel')]
    commands += [compiler, [str(dest / 'fresh-point-kernel')],
        ['cargo', 'test', '--release', '--offline', '--locked', '-p', 'mprove', '--lib', 'records_counter_splice', '--', '--nocapture'],
        ['python3', 'scripts/check-current-binding.py', '--out', str(dest / 'binding'), '--seed', '09' * 32],
        ['python3', 'artifacts/verify-growth/budget-j/check-budget.py', '--phase', 'after',
         '--bins', str(target / 'release'), '--out', str(dest / 'budget')]]
    audit = ['rustc', '--edition=2021', '-C', 'opt-level=3', '-C', 'panic=abort', '-L', 'dependency=' + str(target / 'release/deps')]
    for name in ['mprove', 'mfield', 'mhash', 'marith', 'mpoly']:
        audit += ['--extern', name + '=' + str(target / ('release/lib' + name + '.rlib'))]
    audit += [str(source / 'bound-audit.rs'), '-o', str(dest / 'bound-audit')]
    commands += [audit, [str(dest / 'bound-audit'), str(dest / 'binding/vk.bin'),
                        str(dest / 'binding/public.json'), str(dest / 'binding/proof.bin')]]
    receipts = []
    selected = []
    for i, argv in enumerate(commands):
        log = dest / f'command-{i}.log'
        with log.open('w') as f:
            p = subprocess.run(argv, cwd=repo, env=env, stdout=f, stderr=subprocess.STDOUT)
        content = log.read_text()
        receipts.append({'argv': argv, 'cwd': str(repo), 'exit': p.returncode,
                         'log': log.name, 'sha256': hashlib.sha256(log.read_bytes()).hexdigest()})
        # Publish a declared filter; the raw logs remain locally hashed above.
        chosen = [line for line in content.splitlines() if line.startswith((
            'VIRTUAL_', 'FRESH_POINT_KERNEL', 'kernel_mask=', 'scope=',
            'CURRENT_', 'NATIVE_', 'STRICT_', 'PASS', 'FAIL', 'SKIP', 'test result:', 'error:'))]
        selected += [f'COMMAND {i}: ' + json.dumps(argv), f'EXIT {p.returncode}'] + chosen
        assert p.returncode == 0, f'command {i} failed: {log}'
    result = {
        'source': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=repo, text=True).strip(),
        'worker_branch': subprocess.check_output(['git', 'branch', '--show-current'], cwd=repo, text=True).strip(),
        'hostname': platform.node(), 'commands': receipts,
        'scope': 'checked strict-cycle main464ca04; all11 virtual segments uncommitted; original F256 consumer evidence; root acceptance and full-system security unestablished',
        'label': 'unsafe-baseline diagnostics', 'files': {},
        'filter': 'only lines with listed prefixes in rerun.py; raw command logs identified by SHA256',
    }
    for file in ['crates/mprove/src/virtual_bytecode.rs', 'crates/mprove/src/virtual_shift.rs',
                 'crates/mprove/src/virtual_state.rs', 'crates/mprove/src/virtual_memory.rs',
                 'crates/mprove/src/virtual_ram_address.rs', 'crates/mprove/src/c3.rs',
                 'crates/mprove/src/pcs.rs', 'crates/mprove/src/lib.rs',
                 'scripts/check-current-binding.rs', 'artifacts/verify-growth/budget-j/check-budget.py', 'crates/mprove/src/budget.rs', 'artifacts/prover-rate/virtual-j/fresh-point-kernel.rs',
                 'artifacts/prover-rate/virtual-j/bound-audit.rs',
                 'artifacts/prover-rate/virtual-j/rerun.py']:
        result['files'][file] = hashlib.sha256((repo / file).read_bytes()).hexdigest()
    for name in ['magnetar-preprocess', 'magnetar-prove', 'magnetar-verify']:
        result['files']['target/release/' + name] = hashlib.sha256((target / 'release' / name).read_bytes()).hexdigest()
    (dest / 'receipt.json').write_text(json.dumps(result, indent=2) + '\n')
    (dest / 'selected.log').write_text('\n'.join(selected) + '\n')
    print('\n'.join(selected))
    print('VIRTUAL_J_PACKET_PASS all11 virtual segments uncommitted; original-point consumer evidence passes; full-system security unestablished')
    print('receipt=' + str(dest / 'receipt.json'))


if __name__ == '__main__':
    main()
