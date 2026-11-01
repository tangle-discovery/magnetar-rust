#!/usr/bin/env python3
"""Restore the exact native/proof/ELF bytes from Knowledge code-page chunks.

Use --encoded <directory of encoded/*.md pages> --out <materialized task dir>.
Raw extracted chunk/manifest files are also accepted. Does not execute them.
"""
import argparse
import base64
import gzip
import hashlib
import io
import json
from pathlib import Path
import tarfile


def sha(b):
    return hashlib.sha256(b).hexdigest()


def page(path):
    if not path.exists():
        path = Path(str(path) + '.md')
    text = path.read_text()
    if text.startswith('```'):
        lines = text.splitlines()
        assert lines[-1] == '```'
        return '\n'.join(lines[1:-1]) + '\n'
    return text


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--encoded', type=Path, default=Path(__file__).resolve().parent / 'encoded')
    parser.add_argument('--out', type=Path, default=Path(__file__).resolve().parent)
    args = parser.parse_args()
    outer = json.loads(page(args.encoded / 'manifest.json'))
    chunks = []
    for item in outer['chunks']:
        text = page(args.encoded / item['path'])
        assert sha(text.encode()) == item['sha256'] and len(text.encode()) == item['bytes']
        chunks.append(text.strip())
    data = base64.b64decode(''.join(chunks), validate=True)
    assert sha(data) == outer['archive_sha256'] and len(data) == outer['archive_bytes']
    with tarfile.open(fileobj=io.BytesIO(gzip.decompress(data))) as archive:
        manifest = json.load(archive.extractfile('manifest.json'))
        for item in manifest['files']:
            rel = Path(item['path'])
            assert not rel.is_absolute() and '..' not in rel.parts
            if 'patch' in item:
                original = archive.extractfile('objects/' + item['base_sha256']).read()
                assert sha(original) == item['base_sha256']
                buf = bytearray(original)
                for index, value in item['patch']:
                    buf[index] = value
                payload = bytes(buf)
            else:
                payload = archive.extractfile('objects/' + item['sha256']).read()
            assert sha(payload) == item['sha256'] and len(payload) == item['bytes']
            dest = args.out / rel
            dest.parent.mkdir(exist_ok=True, parents=True)
            dest.write_bytes(payload)
            dest.chmod(item['mode'])
    print(f'BINARY_PACKET_RESTORE_PASS files={len(manifest["files"])} archive_sha256={sha(data)}')


if __name__ == '__main__':
    main()
