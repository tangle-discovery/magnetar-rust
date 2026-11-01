#!/usr/bin/env python3
"""Verify or restore a capsule, accepting either raw files or Knowledge pages."""
import argparse
import base64
import gzip
import hashlib
import json
from pathlib import Path


def read(path):
    if path.exists():
        return path.read_text()
    text = Path(str(path) + '.md').read_text()
    return text.split('\n', 1)[1].rsplit('```', 1)[0].rstrip('\n')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--capsule', type=Path, required=True)
    ap.add_argument('--restore', type=Path)
    a = ap.parse_args()
    index = json.loads(read(a.capsule / 'index.json'))
    compressed = base64.b64decode(''.join(read(a.capsule / n).strip() for n in index['parts']))
    assert hashlib.sha256(compressed).hexdigest() == index['compressed_sha256']
    raw = gzip.decompress(compressed)
    assert hashlib.sha256(raw).hexdigest() == index['payload_sha256']
    capsule = json.loads(raw)
    assert capsule['files'] == index['files']
    for name, meta in capsule['files'].items():
        path = Path(name)
        assert not path.is_absolute() and '..' not in path.parts
        data = base64.b64decode(capsule['blobs'][meta['sha256']])
        assert len(data) == meta['size'] and hashlib.sha256(data).hexdigest() == meta['sha256']
        if a.restore:
            dest = a.restore / path
            assert not dest.exists(), dest
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            dest.chmod(meta['mode'])
    print('BINDING_EVIDENCE_CAPSULE_PASS files=' + str(len(capsule['files'])))


if __name__ == '__main__':
    main()
