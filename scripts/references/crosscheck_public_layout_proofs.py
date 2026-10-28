#!/usr/bin/env python3
"""Verify completed baseline scale proofs on independent correctness candidates."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import time


def sha(p): return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--receipt', type=Path, required=True)
    ap.add_argument('--cycle', type=Path, required=True)
    ap.add_argument('--query', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    args = ap.parse_args(); out = args.out.resolve(); out.mkdir(parents=True, exist_ok=True)
    source = json.loads(args.receipt.read_text())
    env = dict(os.environ, MAGNETAR_THREADS='4', RAYON_NUM_THREADS='4')
    record = {'host': platform.node(), 'receipt_sha256': sha(args.receipt), 'sources': {}, 'commands': [], 'pass': True}
    for name in ['cycle', 'query']:
        src = getattr(args, name).resolve(); binary = src / 'target/release/magnetar-verify'
        record['sources'][name] = {'commit': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=src, text=True).strip(),
                                   'binary': str(binary), 'binary_sha256': sha(binary)}
    def run(label, name, jail, budget, proof, public, expect):
        argv = ['taskset', '-c', '0-3', record['sources'][name]['binary'], '--vk', 'vk.bin', '--cycles', str(budget),
                '--proof', str(proof), '--public', str(public)]
        t = time.monotonic_ns(); p = subprocess.run(argv, cwd=jail, env=env, capture_output=True, text=True)
        row = {'label': label, 'argv': argv, 'cwd': str(jail), 'exit': p.returncode, 'expected_success': expect,
               'stdout': p.stdout, 'stderr': p.stderr, 'wall_ns_diagnostic': time.monotonic_ns() - t,
               'proof_sha256': sha(jail / proof), 'vk_sha256': sha(jail / 'vk.bin'), 'public_sha256': sha(jail / public)}
        row['pass'] = (p.returncode == 0) == expect
        record['pass'] &= row['pass']; record['commands'].append(row)
        (out / 'receipt.json').write_text(json.dumps(record, indent=2) + '\n')
    for point in source['points']:
        assert point['status'] == 'CHECKED'
        e, n = point['exponent'], point['retired']
        jail = args.receipt.resolve().parent / f'e{e}/key-only'
        proof = (jail / 'proof.bin').read_bytes()
        assert sha(jail / 'proof.bin') == point['hashes']['proof.bin']
        assert not list(jail.glob('*.elf'))
        run(f'e{e}/cycle-exact-retirement', 'cycle', jail, n, 'proof.bin', 'public.json', True)
        run(f'e{e}/cycle-one-below', 'cycle', jail, n - 1, 'proof.bin', 'public.json', False)
        run(f'e{e}/cycle-above-proof-T', 'cycle', jail, (1 << e) + 17, 'proof.bin', 'public.json', True)
        lowered = bytearray(proof); lowered[12:16] = (n - 1).to_bytes(4, 'little')
        (jail / 'header-lowered.bin').write_bytes(lowered)
        run(f'e{e}/cycle-lowered-header', 'cycle', jail, n - 1, 'header-lowered.bin', 'public.json', False)
        run(f'e{e}/query-honest', 'query', jail, 1 << e, 'proof.bin', 'public.json', True)
        flipped = bytearray(proof); flipped[len(proof) // 2] ^= 1
        (jail / 'crosscheck-flip.bin').write_bytes(flipped)
        run(f'e{e}/query-flip', 'query', jail, 1 << e, 'crosscheck-flip.bin', 'public.json', False)
    print('LARGE_PROOF_CROSSCHECK_PASS' if record['pass'] else 'LARGE_PROOF_CROSSCHECK_FAIL', 'decisions=' + str(len(record['commands'])))
    return 0 if record['pass'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
