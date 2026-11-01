#!/usr/bin/env python3
"""Restore the immutable native/QEMU/proof evidence from the published parts."""
import base64,hashlib,json,pathlib,tarfile,io
D=pathlib.Path(__file__).resolve().parent;R=D.parents[3]
m=json.loads((D/'evidence-manifest-v2.json').read_text());b=bytearray()
for p in m['parts']:
 raw=(R/p['path']).read_bytes();assert hashlib.sha256(raw).hexdigest()==p['sha256'];b.extend(base64.b64decode(raw))
assert len(b)==m['archive_bytes'] and hashlib.sha256(b).hexdigest()==m['archive_sha256']
with tarfile.open(fileobj=io.BytesIO(b),mode='r:gz') as t:t.extractall(R,filter='data')
for p,h in m['file_sha256'].items():assert hashlib.sha256((R/p).read_bytes()).hexdigest()==h,p
print(f'KECCAK_EVIDENCE_PASS files={len(m["file_sha256"])} archive_sha256={m["archive_sha256"]}')
