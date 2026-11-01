#!/usr/bin/env python3
"""Persist all binding deliverables losslessly as Knowledge-sized capsule parts."""
import base64
import gzip
import hashlib
import json
from pathlib import Path


def main():
    base = Path(__file__).resolve().parent
    dest = base / 'evidence'
    dest.mkdir(exist_ok=True)
    files, blobs = {}, {}
    for path in sorted(base.rglob('*')):
        if not path.is_file() or dest in path.parents or path.name in ['capsule-pack.log', 'capsule-check.log']:
            continue
        raw = path.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        files[str(path.relative_to(base))] = dict(sha256=digest, size=len(raw), mode=path.stat().st_mode & 0o777)
        blobs.setdefault(digest, base64.b64encode(raw).decode())
    payload = json.dumps(dict(files=files, blobs=blobs), sort_keys=True, separators=(',', ':')).encode()
    compressed = gzip.compress(payload, mtime=0)
    encoded = base64.b64encode(compressed).decode()
    parts = []
    for old in dest.glob('part-*.b64'):
        old.unlink()
    for i, start in enumerate(range(0, len(encoded), 300000)):
        name = f'part-{i:03d}.b64'
        (dest / name).write_text(encoded[start:start + 300000] + '\n')
        parts.append(name)
    index = dict(encoding='base64(gzip(json(files,sha256-keyed-base64-blobs)))',
                 payload_sha256=hashlib.sha256(payload).hexdigest(),
                 compressed_sha256=hashlib.sha256(compressed).hexdigest(), files=files, parts=parts)
    (dest / 'index.json').write_text(json.dumps(index, indent=2) + '\n')
    print(f'EVIDENCE_CAPSULE_PACKED files={len(files)} unique={len(blobs)} compressed={len(compressed)} parts={len(parts)}')


if __name__ == '__main__':
    main()
