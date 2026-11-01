#!/usr/bin/env python3
"""Freeze and run route-d native diagnostics without rebuilding active binaries.

Run freeze only after the required offline build. Run a small gate before e20.
The output is evidence, never a full-system security or promotion verdict.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / 'artifacts/prover-rate/d/profile'
BIN = OUT / 'frozen-bin'
TARGET = ROOT / 'target'


def sha(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def command(argv, log, cwd=ROOT):
    argv = [str(x) for x in argv]
    with Path(log).open('w') as f:
        p = subprocess.run(argv, cwd=cwd, stdout=f, stderr=subprocess.STDOUT)
    row = {'argv': argv, 'cwd': str(cwd), 'exit_code': p.returncode, 'log': str(log)}
    print(json.dumps(row), flush=True)
    if p.returncode:
        raise RuntimeError(row)
    return row


def freeze():
    BIN.mkdir(exist_ok=False)
    for name in ('magnetar-prove', 'magnetar-verify', 'magnetar-preprocess'):
        shutil.copyfile(TARGET / 'release' / name, BIN / name)
        (BIN / name).chmod(0o555)
    source = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    files = subprocess.check_output(['git', 'ls-files', '-z'], cwd=ROOT).decode().split('\0')
    selected = [p for p in files if p and (p.startswith(('crates/', 'vendor/', '.cargo/', 'guests/'))
                or p in ('Cargo.toml', 'Cargo.lock', 'magnetar.json', 'gaps.json'))]
    compiler = subprocess.check_output(['rustup', 'which', 'rustc'], text=True).strip()
    receipt = {'source_commit': source,
               'crates_tree': subprocess.check_output(['git', 'rev-parse', 'HEAD:crates'], cwd=ROOT, text=True).strip(),
               'production_diff_from_inherited': subprocess.check_output(['git', 'diff', '3d17c0b', '--', 'crates', 'vendor', 'Cargo.toml', 'Cargo.lock', '.cargo', 'guests'], cwd=ROOT, text=True),
               'rustc_vv': subprocess.check_output(['rustc', '-Vv'], text=True),
               'cargo_version': subprocess.check_output(['cargo', '-V'], text=True),
               'compiler': {'path': compiler, 'sha256': sha(compiler)},
               'source_files': {p: sha(ROOT / p) for p in selected},
               'build_files': {str(p.relative_to(ROOT)): sha(p) for p in sorted((TARGET/'release').rglob('*')) if p.is_file()},
               'target_directory': str(TARGET),
               'profiler_files': {str(p.relative_to(ROOT)): sha(p) for p in sorted(Path(__file__).parent.glob('*.py'))},
               'frozen_binaries': {p.name: sha(p) for p in BIN.iterdir()},
               'build_command': ['env', '-u', 'RUSTC_WRAPPER', 'cargo', 'build', '--release', '--offline', '--locked']}
    (OUT / 'freeze.json').write_text(json.dumps(receipt, indent=2) + '\n')
    # Reuse the existing source-bound probe; compile into a separate immutable file.
    probe = ROOT / 'artifacts/root-j/release-profile/trace_receipt.rs'
    command(['rustc', '--edition=2021', '-C', 'opt-level=3', '-C', 'panic=abort',
             '-L', 'dependency=' + str(TARGET/'release/deps'),
             '--extern', 'mprove=' + str(TARGET/'release/libmprove.rlib'),
             '--extern', 'mvm=' + str(TARGET/'release/libmvm.rlib'),
             '--extern', 'mpcs=' + str(TARGET/'release/libmpcs.rlib'),
             probe, '-o', BIN/'trace-receipt'], OUT/'probe-build.log')
    (BIN/'trace-receipt').chmod(0o555)
    receipt['probe'] = {'source': str(probe), 'source_sha256': sha(probe),
                        'binary_sha256': sha(BIN/'trace-receipt')}
    (OUT / 'freeze.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print('FREEZE_COMPLETE', flush=True)


def run(label, program, cycles):
    frozen = json.loads((OUT/'freeze.json').read_text())
    for name, expected in frozen['frozen_binaries'].items():
        assert sha(BIN/name) == expected, 'frozen binary changed'
    dest = OUT/label
    dest.mkdir(exist_ok=False)
    seed = OUT/'input.bin'
    if not seed.exists():
        seed.write_bytes(bytes.fromhex('cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2'))
    program = program.resolve()
    commands = []
    # Gate trace output is allowed to report its expected bucket-size error.
    trace_log = dest/'trace-work.txt'
    try:
        commands.append(command([BIN/'trace-receipt', program, seed, cycles], trace_log))
    except RuntimeError:
        if label != 'gate':
            raise
    trace = json.loads(trace_log.read_text().splitlines()[0])
    (dest/'trace.json').write_text(json.dumps(trace, indent=2)+'\n')
    assert trace['active_fraction'] > 0.5
    if label != 'gate':
        assert trace['records'] == cycles == 2**20
    commands.append(command([BIN/'magnetar-preprocess', '--program', program, '--vk', dest/'vk.bin'], dest/'preprocess.log'))
    assert (dest/'vk.bin').stat().st_size <= 4096
    argv = [sys.executable, ROOT/'benches/prover-profile/native-j.py', '--out', dest/'native',
            '--identity', program, '--identity', seed, '--identity', OUT/'freeze.json', '--',
            BIN/'magnetar-prove', '--program', program, '--input', seed, '--cycles', cycles,
            '--proof', dest/'proof.bin', '--public', dest/'public.json']
    commands.append(command(argv, dest/'controller.log'))
    # Cwd has only verification inputs; this is not an OS-denial jail.
    verify = dest/'verify-inputs'
    verify.mkdir()
    for name in ('vk.bin', 'proof.bin', 'public.json'):
        shutil.copyfile(dest/name, verify/name)
    commands.append(command([BIN/'magnetar-verify', '--vk', 'vk.bin', '--cycles', cycles,
                             '--proof', 'proof.bin', '--public', 'public.json'], dest/'verify.log', verify))
    public = json.loads((dest/'public.json').read_text())
    assert public['output'] == trace['output']
    assert public['input'] == seed.read_bytes().hex()
    if label != 'gate':
        commands.append(command([sys.executable, ROOT/'benches/prover-profile/reconcile_j.py',
                                 dest/'native', '--trace', dest/'trace.json', '--source', frozen['source_commit']], dest/'stages.json'))
    else:
        import importlib.util
        spec = importlib.util.spec_from_file_location('ruler', ROOT/'benches/prover-profile/reconcile_j.py')
        ruler = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(ruler)
        events = [json.loads(x) for x in (dest/'native/events.jsonl').read_text().splitlines()]
        marks = [m[1] for x in events if (m := ruler.MARK.match(x['line'])) and m[1] in ruler.STAGES]
        assert marks == ruler.STAGES
    final = json.loads((dest/'native/final.json').read_text())
    assert final['complete'] and final['exit_code'] == 0
    receipt = {'status': 'NATIVE_HONEST_DIAGNOSTIC_COMPLETE', 'label': label,
               'source': frozen['source_commit'], 'commands': commands, 'trace': trace, 'native': final,
               'files': {name: {'bytes': (dest/name).stat().st_size, 'sha256': sha(dest/name)}
                         for name in ('proof.bin', 'public.json', 'vk.bin')},
               'scope': 'required gaps open; established security 0 bits; no promotion or normalized comparison'}
    (dest/'receipt.json').write_text(json.dumps(receipt, indent=2)+'\n')
    print('NATIVE_HONEST_DIAGNOSTIC_COMPLETE', label, flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('action', choices=['freeze', 'run'])
    p.add_argument('--label')
    p.add_argument('--program', type=Path)
    p.add_argument('--cycles', type=int)
    p.add_argument('--out', type=Path, default=OUT)
    p.add_argument('--target', type=Path, default=TARGET)
    a = p.parse_args()
    OUT = a.out.resolve()
    BIN = OUT / 'frozen-bin'
    TARGET = a.target.resolve()
    if a.action == 'freeze':
        freeze()
    else:
        run(a.label, a.program, a.cycles)
