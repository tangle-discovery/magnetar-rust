#!/usr/bin/env python3
"""Preserve large/binary evidence as deterministic gzip/base64 Knowledge files.

Run after the native profile and honest assessment have completed. Each encoded
file has its own raw/compressed digests and exact reconstruction path.
"""
import argparse
import base64
import gzip
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT/'artifacts/prover-rate/d/profile'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def main():
    assert json.loads((OUT/'e20/assessment.json').read_text())['status'] == 'SOURCE_BOUND_HONEST_DIAGNOSTIC_VALID'
    paths = [OUT/'e20/native/samples.jsonl', OUT/'e20/proof.bin', OUT/'e20/vk.bin',
             OUT/'input.bin', OUT/'gate/proof.bin', OUT/'gate/vk.bin',
             ROOT/'guests/scale/bin/fibonacci-scale.e20.elf', ROOT/'guests/scale/bin/fibonacci-scale.e12.elf']
    paths += sorted((OUT/'frozen-bin').iterdir())
    dest = OUT/'encoded'
    dest.mkdir(exist_ok=True)
    manifest = []
    for p in paths:
        raw = p.read_bytes()
        compressed = gzip.compress(raw, compresslevel=9, mtime=0)
        encoded = base64.encodebytes(compressed)
        rel = p.relative_to(OUT) if p.is_relative_to(OUT) else p.relative_to(ROOT)
        name = str(rel).replace('/', '__')+'.gz.b64'
        (dest/name).write_bytes(encoded)
        assert gzip.decompress(base64.decodebytes(encoded)) == raw
        manifest.append({'path': str(p.relative_to(ROOT)), 'encoded_path': str((dest/name).relative_to(ROOT)),
                         'raw_bytes': len(raw), 'raw_sha256': digest(raw),
                         'gzip_sha256': digest(compressed), 'base64_sha256': digest(encoded),
                         'executable': p.parent.name == 'frozen-bin'})
    (dest/'manifest.json').write_text(json.dumps({'format':'gzip-mtime0/base64',
        'decode':'gzip.decompress(base64.decodebytes(encoded_file_bytes))', 'files':manifest},indent=2)+'\n')
    print('ENCODED_EVIDENCE_ROUNDTRIP_PASS')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, default=OUT)
    args = parser.parse_args()
    OUT = args.out.resolve()
    main()
