#!/usr/bin/env python3
"""Preserve exact binary evidence as deduplicated, SHA256-checked page chunks."""
import base64
import gzip
import hashlib
import io
import json
from pathlib import Path
import tarfile

BASE = Path(__file__).resolve().parent


def sha(b):
    return hashlib.sha256(b).hexdigest()


def main():
    objects, files = {}, []
    for p in sorted(BASE.rglob('*')):
        if not p.is_file() or 'encoded' in p.parts or '__pycache__' in p.parts or p.suffix == '.gz':
            continue
        data = p.read_bytes()
        try:
            data.decode('utf8')
            binary = '\0' in data.decode('utf8')
        except UnicodeDecodeError:
            binary = True
        if not binary:
            continue
        digest = sha(data)
        item = {'path': str(p.relative_to(BASE)), 'sha256': digest,
                'bytes': len(data), 'mode': p.stat().st_mode & 0o777}
        original = p.parent / 'proof.bin'
        if p.name in ['modified-proof.bin', 'modified.bin'] and original.exists():
            source = original.read_bytes()
            if len(source) == len(data):
                patch = [[i, b] for i, (a, b) in enumerate(zip(source, data)) if a != b]
                if len(patch) < 4096:
                    objects[sha(source)] = source
                    item.update(base_sha256=sha(source), patch=patch)
        if 'patch' not in item:
            objects[digest] = data
        files.append(item)
    manifest = {'format': 'sha256-objects-and-byte-patches-v1', 'files': files}
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode='w') as archive:
        items = [('manifest.json', (json.dumps(manifest, sort_keys=True) + '\n').encode())]
        items += [('objects/' + digest, data) for digest, data in sorted(objects.items())]
        for name, data in items:
            info = tarfile.TarInfo(name)
            info.size, info.mtime, info.mode = len(data), 0, 0o644
            archive.addfile(info, io.BytesIO(data))
    packet = gzip.compress(raw.getvalue(), mtime=0)
    encoded = BASE / 'encoded'
    encoded.mkdir(exist_ok=True)
    b64 = base64.b64encode(packet).decode()
    chunks = []
    for i, pos in enumerate(range(0, len(b64), 600000)):
        text = b64[pos:pos+600000] + '\n'
        name = f'packet.part{i:03}.b64'
        (encoded / name).write_text(text)
        chunks.append({'path': name, 'sha256': sha(text.encode()), 'bytes': len(text)})
    outer = {'archive_sha256': sha(packet), 'archive_bytes': len(packet),
             'binary_files': len(files), 'unique_objects': len(objects), 'chunks': chunks}
    (encoded / 'manifest.json').write_text(json.dumps(outer, indent=2) + '\n')
    print(json.dumps(outer, indent=2))


if __name__ == '__main__':
    main()
