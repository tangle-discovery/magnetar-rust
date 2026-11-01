#!/usr/bin/env python3
"""Restore the committed evidence archive and verify every raw digest."""
import argparse
import base64
import gzip
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT/'artifacts/prover-rate/d/profile'


def main():
    manifest = json.loads((OUT/'encoded/manifest.json').read_text())
    for item in manifest['files']:
        encoded = (ROOT/item['encoded_path']).read_bytes()
        assert hashlib.sha256(encoded).hexdigest() == item['base64_sha256']
        compressed = base64.decodebytes(encoded)
        assert hashlib.sha256(compressed).hexdigest() == item['gzip_sha256']
        raw = gzip.decompress(compressed)
        assert len(raw) == item['raw_bytes'] and hashlib.sha256(raw).hexdigest() == item['raw_sha256']
        dest = ROOT/item['path']
        assert dest.resolve().is_relative_to(ROOT)
        if dest.exists():
            assert dest.read_bytes() == raw, 'existing evidence differs: ' + str(dest)
        else:
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(raw)
        if item['executable']:
            dest.chmod(0o555)
    print('EVIDENCE_RESTORE_PASS')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=OUT)
    args = parser.parse_args()
    OUT = args.out.resolve()
    main()
