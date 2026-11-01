#!/usr/bin/env python3
"""Materialize this packet from Knowledge file pages with exact-byte checks."""
import argparse,base64,hashlib,io,json,pathlib,re,tarfile
ap=argparse.ArgumentParser();ap.add_argument('store',type=pathlib.Path);ap.add_argument('destination',type=pathlib.Path);a=ap.parse_args()
src=a.store/'pages/magnetar-rust-sandbox/artifacts/prover-rate/b/virtual'
dest=a.destination.resolve();dest.mkdir(parents=True,exist_ok=True)
for p in src.rglob('*.md'):
    text=p.read_text();match=re.search(r'(?m)^(`{3,})[^\n]*\n',text)
    if not match:continue
    meta=text[:match.start()];n=re.search(r'(?m)^source_bytes: (\d+)$',meta);h=re.search(r'(?m)^source_sha256: ([0-9a-f]{64})$',meta)
    if not n or not h:continue
    data=text[match.end():].encode()[:int(n[1])]
    assert hashlib.sha256(data).hexdigest()==h[1],p
    rel=p.relative_to(src).as_posix()[:-3];target=dest/'artifacts/prover-rate/b/virtual'/rel
    target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(data)
root=dest/'artifacts/prover-rate/b/virtual';manifest=json.loads((root/'native-capsule/manifest.json').read_text())
packed=b''
for part in manifest['parts']:
    data=(dest/part['path']).read_bytes();assert hashlib.sha256(data).hexdigest()==part['sha256'];packed+=base64.b64decode(data,validate=False)
assert hashlib.sha256(packed).hexdigest()==manifest['sha256']
with tarfile.open(fileobj=io.BytesIO(packed),mode='r:xz')as archive:
    for member in archive.getmembers():
        assert member.isfile()and member.name in manifest['files']
        target=(dest/member.name).resolve();assert dest in target.parents
        data=archive.extractfile(member).read();spec=manifest['files'][member.name]
        assert len(data)==spec['bytes']and hashlib.sha256(data).hexdigest()==spec['sha256']
        target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(data)
print('MATERIALIZED_NATIVE_AND_SOURCE_BYTES_PASS')
