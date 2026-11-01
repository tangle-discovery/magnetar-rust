#!/usr/bin/env python3
"""Recheck preserved proof bytes from Knowledge code pages, offline.

Run from the Knowledge store root after extracting this file's fenced block.
This repeats file-byte accounting. It does not replace native verification or
certify any unproved extraction, reduction or Fiat-Shamir premise.
"""
import base64
import copy
import json
from pathlib import Path

PREFIX = Path('pages/magnetar-rust-sandbox')
DATA = PREFIX / 'artifacts/proof-size/e/native-e16'


def page(path):
    text = path.read_text()
    start = text.index('\n') + 1
    if not text.startswith('```'):
        raise ValueError('expected one fenced code block: ' + str(path))
    end = text.rindex('```')
    return text[start:end]


def main():
    code = page(PREFIX / 'benches/proof-size-e/account.py.md')
    namespace = {'__name__': 'accounting_artifact'}
    exec(compile(code, 'account.py', 'exec'), namespace)
    report = json.loads(page(DATA / 'account.json.md'))
    encoded = ''.join(page(DATA / f'proof.bin.part{i:02d}.base64.md').strip() for i in range(4))
    proof = base64.b64decode(encoded, validate=True)
    key = base64.b64decode(page(DATA / 'vk.bin.base64.md').strip(), validate=True)
    seed = base64.b64decode(page(DATA / 'input.bin.base64.md').strip(), validate=True)
    public = page(DATA / 'public.json.md').encode()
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
    print(f'E16_NATIVE_ARTIFACT_BYTE_CONSERVATION_PASS total={len(proof)} mosaic={report["sections"][-1]["bytes"]} key={len(key)} public={len(public)}')


if __name__ == '__main__':
    main()
