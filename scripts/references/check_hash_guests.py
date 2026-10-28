#!/usr/bin/env python3
"""Run delivered guest ELFs against external hash vectors, optionally proving them.

The fixture contains a NIST CAVP SHA-256 response and the Keccak creators'
zero-permutation vector. Merkle-path outputs use the platform's OpenSSL-backed
hashlib, anchored to that same NIST response. This is output conformance evidence,
not a substitute for protocol soundness or a CAVP certification.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prove', action='store_true')
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--bin-dir', type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    bins = (args.bin_dir or root / 'target/release').resolve()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    fixture_path = root / 'docs/references/hash-kats.json'
    fixture = json.loads(fixture_path.read_text())
    cases = list(fixture['cases'])
    kat = cases[0]
    assert hashlib.sha256(bytes.fromhex(kat['seed'])).hexdigest() == kat['output']
    for seed in (bytes.fromhex(kat['seed']), bytes(range(32)), bytes(32)):
        h = hashlib.sha256(seed).digest()
        a = int.from_bytes(seed[:8], 'little')
        for i in range(2):
            sibling = hashlib.sha256(seed + bytes([i])).digest()
            h = hashlib.sha256(sibling + h if (a >> i) & 1 else h + sibling).digest()
        cases.append({'id': 'merkle-' + seed.hex()[:16], 'guest': 'sha256-merkle-path',
                      'seed': seed.hex(), 'output': h.hex()})

    commands = []
    def run(argv, log):
        argv = [str(x) for x in argv]
        proc = subprocess.run(argv, cwd=root, capture_output=True, text=True, timeout=600)
        commands.append({'argv': argv, 'exit': proc.returncode})
        (out / (log + '.stdout')).write_text(proc.stdout)
        (out / (log + '.stderr')).write_text(proc.stderr)
        if proc.returncode:
            raise RuntimeError(f'{log}: exit {proc.returncode}: {proc.stderr[-400:]}')
        return proc.stdout.strip()

    rows = []
    for case in cases:
        name, guest, seed = case['id'], case['guest'], bytes.fromhex(case['seed'])
        elf = root / 'guests' / (guest + '.elf')
        actual = run([bins / 'rvrun', elf, seed.hex(), '--cycles', '10000000'], name + '-exec')
        assert actual == case['output'], (name, actual, case['output'])
        row = dict(case, elf_sha256=hashlib.sha256(elf.read_bytes()).hexdigest(),
                   interpreter_agrees=True, proof_agrees=None)
        if args.prove:
            work = out / name
            work.mkdir(exist_ok=True)
            (work / 'seed.bin').write_bytes(seed)
            run([bins / 'magnetar-preprocess', '--program', elf, '--vk', work / 'vk.bin'], name+'-pp')
            run([bins / 'magnetar-prove', '--program', elf, '--input', work / 'seed.bin',
                 '--cycles', '65536', '--proof', work / 'proof.bin', '--public', work / 'public.json'], name+'-prove')
            public = json.loads((work / 'public.json').read_text())
            assert public['input'] == seed.hex() and public['output'] == case['output'], name
            run([bins / 'magnetar-verify', '--vk', work / 'vk.bin', '--cycles', '65536',
                 '--proof', work / 'proof.bin', '--public', work / 'public.json'], name+'-verify')
            row.update(proof_agrees=True, proof_bytes=(work / 'proof.bin').stat().st_size,
                       proof_sha256=hashlib.sha256((work / 'proof.bin').read_bytes()).hexdigest(),
                       vk_bytes=(work / 'vk.bin').stat().st_size)
        rows.append(row)
        print(f"HASH_REFERENCE_OK {name} guest={guest} prove={args.prove}", flush=True)
    metadata = {'schema': 1, 'source_commit': run(['git', 'rev-parse', 'HEAD'], 'git'),
                'fixture_sha256': hashlib.sha256(fixture_path.read_bytes()).hexdigest(),
                'sources': fixture['sources'], 'rows': rows, 'commands': commands,
                'binaries': {p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                             for p in (bins / n for n in ['rvrun', 'magnetar-preprocess',
                                      'magnetar-prove', 'magnetar-verify']) if p.exists()}}
    (out / 'results.json').write_text(json.dumps(metadata, indent=2) + '\n')
    print(f'HASH_REFERENCE_PASS cases={len(rows)} prove={args.prove}')


if __name__ == '__main__':
    try:
        main()
    except (AssertionError, RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
        print(f'HASH_REFERENCE_FAIL {exc}', file=sys.stderr)
        sys.exit(1)
