#!/usr/bin/env python3
"""Decode and verify the retained native evidence, including exact mutant."""
import base64
import hashlib
import json
from pathlib import Path
import zlib

BASE = Path('pages/magnetar-rust-sandbox/artifacts/proof-size-d/shout/terminal-review/final-check')


def block(name, lang):
    return (BASE/(name+'.md')).read_text().split('```'+lang+'\n', 1)[1].rsplit('```', 1)[0]


def main():
    manifest = json.loads(block('binary-evidence.json', 'json'))
    decoded = {}
    for name, record in manifest.items():
        raw = zlib.decompress(base64.b64decode(block(record['file'], 'text')))
        assert len(raw) == record['bytes']
        assert hashlib.sha256(raw).hexdigest() == record['sha256']
        decoded[name] = raw
    patch = json.loads(block('modified.patch.json', 'json'))
    original = decoded['proof.bin']
    assert hashlib.sha256(original).hexdigest() == patch['base_sha256']
    modified = bytearray(original)
    assert len(patch['edits']) == 65
    assert len({i for i, _ in patch['edits']}) == 65
    for i, b in patch['edits']:
        assert modified[i] != b
        modified[i] = b
    assert hashlib.sha256(modified).hexdigest() == patch['result_sha256']
    public = json.loads(block('current-binding/public.json', 'json'))
    assert public['input'] == decoded['input.bin'].hex()
    assert public['program'] == hashlib.sha256(decoded['fibonacci.elf']).hexdigest()
    assert len(decoded['vk.bin']) == 155 and len(original) == 460020
    print('TERMINAL_RETAINED_EVIDENCE_PASS proof_mutant_key_input_ELF=5 edits=65')


if __name__ == '__main__':
    main()
