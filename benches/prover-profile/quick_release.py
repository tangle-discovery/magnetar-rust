#!/usr/bin/env python3
"""A source-frozen 2^16 native stage profile, with honest/rejection controls.

Uses existing release binaries and a trace probe; never rebuilds a live binary.
Raw output remains in the fresh result directory. Source identity refers to the
production crates tree; scripts/notes can differ from the compiled source step.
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
HELPERS = Path(__file__).resolve().parent


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    global ROOT
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--source-root', type=Path, default=ROOT,
                    help='exact production checkout; measurement helpers remain bound to this script')
    ap.add_argument('--program', type=Path, default=ROOT / 'guests/scale/bin/fibonacci-scale.e16.elf')
    ap.add_argument('--input', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    ap.add_argument('--bin-dir', type=Path, required=True)
    ap.add_argument('--probe', type=Path, required=True)
    ap.add_argument('--other-program', type=Path, default=ROOT / 'guests/stream-copy.elf',
                    help='different program for the cross-key rejection control')
    ap.add_argument('--freeze', type=Path, required=True, help='verified source/binary freeze receipt')
    ap.add_argument('--cycles', type=int, default=65536)
    ap.add_argument('--protocol', choices=['terminal-v4', 'totalpcs-v5'], default='terminal-v4')
    ap.add_argument('--tape-mode', choices=['auto', 'legacy', 'contracted'], default='auto',
                    help='explicit matched construction arm; auto uses the compiled default')
    ap.add_argument('--paper-rate', type=float, default=7_200_000,
                    help='whole-prover comparison rate in cycles/s')
    ap.add_argument('--resume', action='store_true', help='finalize an existing completed native run without reproving')
    args = ap.parse_args()
    ROOT = args.source_root.resolve()
    out = args.out.resolve()
    if not args.resume:
        out.mkdir(parents=True, exist_ok=False)
    program, seed, bins = args.program.resolve(), args.input.resolve(), args.bin_dir.resolve()
    baseline = json.loads(args.freeze.read_text())
    for name, expected in baseline['source_files'].items():
        if name.startswith(('crates/', 'vendor/', '.cargo/')) or name in ['Cargo.toml', 'Cargo.lock']:
            assert sha(ROOT / name) == expected, 'production source changed: ' + name
    # The selected workload is bound separately; unrelated guest/evidence edits
    # do not change the frozen native executable's production source.
    logical_program = str(program.relative_to(ROOT))
    assert sha(program) == baseline['source_files'][logical_program]
    assert args.cycles in [65536, 1048576]
    frozen = out / 'frozen-bin'
    frozen.mkdir(exist_ok=args.resume)
    for name in ['magnetar-preprocess', 'magnetar-prove', 'magnetar-verify']:
        assert sha(bins / name) == baseline['frozen_binaries'][name]
        if args.resume:
            assert sha(frozen / name) == baseline['frozen_binaries'][name]
        else:
            shutil.copyfile(bins / name, frozen / name)
            (frozen / name).chmod(0o555)
    assert sha(args.probe) == baseline['probe']['binary_sha256']
    if not args.resume:
        shutil.copyfile(args.probe, frozen / 'trace-receipt')
        (frozen / 'trace-receipt').chmod(0o555)
    identity = {'source': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
        'crates_tree': subprocess.check_output(['git', 'rev-parse', 'HEAD:crates'], cwd=ROOT, text=True).strip(),
        'binary_hashes': {p.name: sha(p) for p in frozen.iterdir()},
        'elf_sha256': sha(program), 'input_sha256': sha(seed), 'cycles': args.cycles,
        'protocol': args.protocol, 'tape_mode': args.tape_mode,
        'profiler_files': {str(HELPERS / name): sha(HELPERS / name) for name in
                           ['quick_release.py', 'native-j.py', 'reconcile_j.py', 'core_costs.py']}}
    if args.resume:
        identity = json.loads((out / 'identity.json').read_text())
        assert identity['elf_sha256'] == sha(program) and identity['input_sha256'] == sha(seed)
        assert identity['cycles'] == args.cycles
        assert identity.get('protocol', 'terminal-v4') == args.protocol
        assert identity.get('tape_mode', 'auto') == args.tape_mode
    else:
        (out / 'identity.json').write_text(json.dumps(identity, indent=2) + '\n')
    env = dict(os.environ, MAGNETAR_THREADS='8', RAYON_NUM_THREADS='8', MAGNETAR_TIMING='1', MAGNETAR_RSS='1')
    env.pop('MAGNETAR_TAPE_LEGACY', None)
    if args.tape_mode == 'legacy':
        env['MAGNETAR_TAPE_LEGACY'] = '1'

    def run(argv, name, cwd=ROOT, reject=False):
        with (out / name).open('w') as log:
            p = subprocess.run([str(x) for x in argv], cwd=cwd, env=env, stdout=log, stderr=subprocess.STDOUT)
        assert p.returncode > 0 if reject else p.returncode == 0, (name, p.returncode)
        return (out / name).read_text()

    if not args.resume:
        text = run([frozen / 'trace-receipt', program, seed, args.cycles], 'trace-work.txt')
        trace = json.loads(text.splitlines()[0])
        (out / 'trace.json').write_text(json.dumps(trace, indent=2) + '\n')
        run([frozen / 'magnetar-preprocess', '--program', program, '--vk', out / 'vk.bin'], 'preprocess.log')
        run([sys.executable, HELPERS / 'native-j.py', '--out', out / 'native',
             '--identity', program, '--identity', seed, '--identity', out / 'identity.json', '--',
             frozen / 'magnetar-prove', '--program', program, '--input', seed, '--cycles', args.cycles,
             '--proof', out / 'proof.bin', '--public', out / 'public.json'], 'prove.log')
    final = json.loads((out / 'native/final.json').read_text())
    assert final['complete'] and final['exit_code'] == 0
    run([sys.executable, HELPERS / 'reconcile_j.py', out / 'native',
         '--trace', out / 'trace.json', '--source', identity['source'],
         '--log-t', args.cycles.bit_length() - 1, '--protocol', args.protocol], 'stages.json')
    jail = out / 'verify-inputs'
    jail.mkdir(exist_ok=args.resume)
    for name in ['proof.bin', 'vk.bin', 'public.json']:
        shutil.copyfile(out / name, jail / name)
    verify = [frozen / 'magnetar-verify', '--vk', jail / 'vk.bin', '--cycles', args.cycles,
              '--proof', jail / 'proof.bin', '--public', jail / 'public.json']
    assert ' ACCEPT' in run(verify, 'honest.log', jail)
    public = json.loads((out / 'public.json').read_text())
    trace = json.loads((out / 'trace.json').read_text())
    assert public['input'] == seed.read_bytes().hex()
    assert public['output'] == trace['output'], 'public output differs from the execution receipt'
    assert (out / 'vk.bin').stat().st_size <= 4096
    raw = bytearray((out / 'proof.bin').read_bytes())
    raw[len(raw) // 2] ^= 1
    (jail / 'changed.bin').write_bytes(raw)
    changed = verify.copy()
    changed[changed.index('--proof') + 1] = jail / 'changed.bin'
    assert 'magnetar-verify: REJECT' in run(changed, 'changed-proof.log', jail, True)
    changed = verify.copy()
    changed[changed.index('--cycles') + 1] = args.cycles - 1
    assert 'magnetar-verify: REJECT' in run(changed, 'changed-request.log', jail, True)
    output = bytearray.fromhex(public['output'])
    assert output, 'changed-output control requires an output byte'
    output[0] ^= 1
    public['output'] = output.hex()
    (jail / 'changed-public.json').write_text(json.dumps(public) + '\n')
    changed = verify.copy()
    changed[changed.index('--public') + 1] = jail / 'changed-public.json'
    assert 'magnetar-verify: REJECT' in run(changed, 'changed-output.log', jail, True)
    other = args.other_program.resolve()
    assert sha(other) != sha(program), 'cross-key control requires a different program'
    run([frozen / 'magnetar-preprocess', '--program', other, '--vk', jail / 'other-vk.bin'],
        'other-preprocess.log')
    assert (jail / 'other-vk.bin').read_bytes() != (jail / 'vk.bin').read_bytes()
    changed = verify.copy()
    changed[changed.index('--vk') + 1] = jail / 'other-vk.bin'
    assert 'magnetar-verify: REJECT' in run(changed, 'changed-key.log', jail, True)
    run([sys.executable, HELPERS / 'core_costs.py', out / 'stages.json',
         '--out', out / 'core-costs.json', '--paper-rate', args.paper_rate], 'core-costs.log')
    print('QUICK_RELEASE_PROFILE_PASS', out)


if __name__ == '__main__':
    main()
