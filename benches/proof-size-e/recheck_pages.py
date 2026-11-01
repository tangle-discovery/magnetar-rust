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


if __name__ == '__main__':
    main()
