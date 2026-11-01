#!/usr/bin/env python3
"""Recheck preserved proof bytes from Knowledge code pages, offline.

Run from the Knowledge store root after extracting this file's fenced block.
This repeats file-byte accounting. It does not replace native verification or
certify any unproved extraction, reduction or Fiat-Shamir premise.
"""
import argparse
import base64
import copy
import json
from pathlib import Path

PREFIX = Path('pages/magnetar-rust-sandbox')


def page(path):
    text = path.read_text()
    start = text.index('\n') + 1
    if not text.startswith('```'):
        raise ValueError('expected one fenced code block: ' + str(path))
    end = text.rindex('```')
    return text[start:end]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run', choices=['e16', 'e20'], default='e16')
    parser.add_argument('--composition', action='store_true')
    parser.add_argument('--merkle-version', type=int, choices=[1, 2], default=1)
    args = parser.parse_args()
    data = PREFIX / ('artifacts/proof-size/e/native-' + args.run)
    code = page(PREFIX / 'benches/proof-size-e/account.py.md')
    namespace = {'__name__': 'accounting_artifact'}
    exec(compile(code, 'account.py', 'exec'), namespace)
    report = json.loads(page(data / 'account.json.md'))
    encoded = ''.join(page(data / f'proof.bin.part{i:02d}.base64.md').strip() for i in range(4))
    proof = base64.b64decode(encoded, validate=True)
    key = base64.b64decode(page(data / 'vk.bin.base64.md').strip(), validate=True)
    seed = base64.b64decode(page(data / 'input.bin.base64.md').strip(), validate=True)
    public = page(data / 'public.json.md').encode()
    audit = namespace['audit']
    audit(report, proof, key, public)
    if len(seed) != 32 or seed.hex() != json.loads(public)['input']:
        raise ValueError('seed/public mismatch')
    degraded = copy.deepcopy(report)
    degraded['mosaic_spans'].pop(-2)
    try:
        audit(degraded, proof, key, public)
    except ValueError:
        pass
    else:
        raise ValueError('missing bottom oracle was accepted')
    print(f'{args.run.upper()}_NATIVE_ARTIFACT_BYTE_CONSERVATION_PASS total={len(proof)} mosaic={report["sections"][-1]["bytes"]} key={len(key)} public={len(public)}')
    if args.composition:
        codec = {'__name__': 'composition_artifact'}
        exec(compile(page(PREFIX / 'benches/proof-size-e/compose.py.md'), 'compose.py', 'exec'), codec)
        variant = 'composition' if args.merkle_version == 1 else 'composition-v2'
        measured = json.loads(page(data / variant / 'account.json.md'))
        if measured['original_sha256'] != report['proof_sha256']:
            raise ValueError('composition source mismatch')
        flags = {'baseline': (False, False), 'shout': (True, False),
                 'merkle': (False, True), 'both': (True, True)}
        if [r['name'] for r in measured['variants']] != list(flags):
            raise ValueError('missing or reordered composition arm')
        for row in measured['variants']:
            shout, merkle = flags[row['name']]
            encoded = codec['transform'](proof, report, shout, merkle, merkle_version=args.merkle_version)
            restored = codec['transform'](encoded, report, shout, merkle, decode=True, merkle_version=args.merkle_version)
            if restored != proof or len(encoded) != row['proof_bytes']:
                raise ValueError('composition byte identity')
            if namespace['sha'](encoded) != row['sha256']:
                raise ValueError('composition output digest')
            _, sections = codec['outer'](encoded)
            if row['sections'] != {n: len(v) for n, v in sections.items()}:
                raise ValueError('composition section accounting')
            if sum(map(len, sections.values())) + 60 != len(encoded):
                raise ValueError('composition full-file accounting')
        print(f'{args.run.upper()}_LOSSLESS_COMPOSITION_ARTIFACT_PASS total={measured["variants"][-1]["proof_bytes"]}')


if __name__ == '__main__':
    main()
