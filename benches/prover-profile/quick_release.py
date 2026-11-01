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


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--program', type=Path, default=ROOT / 'guests/scale/bin/fibonacci-scale.e16.elf')
    ap.add_argument('--input', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    ap.add_argument('--bin-dir', type=Path, required=True)
    ap.add_argument('--probe', type=Path, required=True)
    ap.add_argument('--cycles', type=int, default=65536)
    args = ap.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    program, seed, bins = args.program.resolve(), args.input.resolve(), args.bin_dir.resolve()
    frozen = out / 'frozen-bin'
    frozen.mkdir()
    for name in ['magnetar-preprocess', 'magnetar-prove', 'magnetar-verify']:
        shutil.copyfile(bins / name, frozen / name)
        (frozen / name).chmod(0o555)
    shutil.copyfile(args.probe, frozen / 'trace-receipt')
    (frozen / 'trace-receipt').chmod(0o555)
    identity = {'source': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
        'crates_tree': subprocess.check_output(['git', 'rev-parse', 'HEAD:crates'], cwd=ROOT, text=True).strip(),
        'binary_hashes': {p.name: sha(p) for p in frozen.iterdir()},
        'elf_sha256': sha(program), 'input_sha256': sha(seed), 'cycles': args.cycles}
    (out / 'identity.json').write_text(json.dumps(identity, indent=2) + '\n')
    env = dict(os.environ, MAGNETAR_THREADS='8', RAYON_NUM_THREADS='8', MAGNETAR_TIMING='1', MAGNETAR_RSS='1')

    def run(argv, name, cwd=ROOT, reject=False):
        with (out / name).open('w') as log:
            p = subprocess.run([str(x) for x in argv], cwd=cwd, env=env, stdout=log, stderr=subprocess.STDOUT)
        assert p.returncode > 0 if reject else p.returncode == 0, (name, p.returncode)
        return (out / name).read_text()

    text = run([frozen / 'trace-receipt', program, seed, args.cycles], 'trace-work.txt')
    trace = json.loads(text.splitlines()[0])
    (out / 'trace.json').write_text(json.dumps(trace, indent=2) + '\n')
    run([frozen / 'magnetar-preprocess', '--program', program, '--vk', out / 'vk.bin'], 'preprocess.log')
    run([sys.executable, ROOT / 'benches/prover-profile/native-j.py', '--out', out / 'native',
         '--identity', program, '--identity', seed, '--identity', out / 'identity.json', '--',
         frozen / 'magnetar-prove', '--program', program, '--input', seed, '--cycles', args.cycles,
         '--proof', out / 'proof.bin', '--public', out / 'public.json'], 'prove.log')
    run([sys.executable, ROOT / 'benches/prover-profile/reconcile_j.py', out / 'native',
         '--trace', out / 'trace.json', '--source', identity['source']], 'stages.json')
    jail = out / 'verify-inputs'
    jail.mkdir()
    for name in ['proof.bin', 'vk.bin', 'public.json']:
        shutil.copyfile(out / name, jail / name)
    verify = [frozen / 'magnetar-verify', '--vk', jail / 'vk.bin', '--cycles', args.cycles,
              '--proof', jail / 'proof.bin', '--public', jail / 'public.json']
    assert ' ACCEPT' in run(verify, 'honest.log', jail)
    raw = bytearray((out / 'proof.bin').read_bytes())
    raw[len(raw) // 2] ^= 1
    (jail / 'changed.bin').write_bytes(raw)
    changed = verify.copy()
    changed[changed.index('--proof') + 1] = jail / 'changed.bin'
    assert 'magnetar-verify: REJECT' in run(changed, 'changed-proof.log', jail, True)
    changed = verify.copy()
    changed[changed.index('--cycles') + 1] = args.cycles - 1
    assert 'magnetar-verify: REJECT' in run(changed, 'changed-request.log', jail, True)
    run([sys.executable, ROOT / 'benches/prover-profile/core_costs.py', out / 'stages.json',
         '--out', out / 'core-costs.json'], 'core-costs.log')
    print('QUICK_RELEASE_PROFILE_PASS', out)


if __name__ == '__main__':
    main()
