#!/usr/bin/env python3
"""Verify the exact native binary evidence encoded in Knowledge pages."""
import base64
import gzip
import hashlib
import json
from pathlib import Path

BASE = Path('pages/magnetar-rust-sandbox/artifacts/proof-size-d/shout')


def block(path):
    return Path(path).read_text().split('\n', 1)[1].rsplit('```', 1)[0]


def main():
    manifest = json.loads(block(BASE/'binary-evidence.json.md'))
    restored = {}
    for name, item in manifest.items():
        if item['encoding'].startswith('base64'):
            data = gzip.decompress(base64.b64decode(block(item['page'])))
        else:
            patch = json.loads(block(item['page']))
            data = bytearray(restored[patch['base']])
            for index, value in patch['edits']:
                data[index] = value
            data = bytes(data)
        assert len(data) == item['bytes'], name
        assert hashlib.sha256(data).hexdigest() == item['sha256'], name
        restored[name] = data
    receipt = json.loads(block(BASE/'current-binding/receipt.json.md'))
    for name, data in restored.items():
        basename = Path(name).name
        if basename in receipt['hashes']:
            assert hashlib.sha256(data).hexdigest() == receipt['hashes'][basename]
    print('SHOUT_D_BINARY_EVIDENCE_PASS exact_proof_mutant_key_input_ELF=5')


if __name__ == '__main__':
    main()
