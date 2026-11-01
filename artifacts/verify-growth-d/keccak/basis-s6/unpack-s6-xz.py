#!/usr/bin/env python3
"""Restore and SHA256-check the final compact source/evidence capsule."""
import base64,hashlib,io,json,pathlib,tarfile
D=pathlib.Path(__file__).resolve().parent;R=D.parents[3]
m=json.loads((D/'evidence-manifest-xz.json').read_text());chunks=[]
for item in m['parts']:
    p=R/item['path'];raw=p.read_bytes().strip()
    assert hashlib.sha256(raw).hexdigest()==item['sha256'],str(p)
    chunks.append(base64.b64decode(raw,validate=True))
data=b''.join(chunks)
assert len(data)==m['archive_bytes'] and hashlib.sha256(data).hexdigest()==m['archive_sha256']
with tarfile.open(fileobj=io.BytesIO(data),mode='r:xz') as t:t.extractall(R,filter='data')
for p,h in m['file_sha256'].items():
    assert hashlib.sha256((R/p).read_bytes()).hexdigest()==h,p
print(f'KECCAK_S6_EVIDENCE_PASS files={len(m["file_sha256"])} archive_sha256={m["archive_sha256"]}')
