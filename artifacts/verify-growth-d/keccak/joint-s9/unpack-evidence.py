#!/usr/bin/env python3
"""Verify capsule bytes and restore files to a fresh directory."""
import argparse,base64,hashlib,io,json,pathlib,tarfile
D=pathlib.Path(__file__).resolve().parent
ap=argparse.ArgumentParser();ap.add_argument('--out',type=pathlib.Path,required=True);a=ap.parse_args();a.out.mkdir(parents=True,exist_ok=False)
m=json.loads((D/'native-manifest.json').read_text());parts=[]
for p in m['parts']:
    data=(D/p['path']).read_bytes().strip();assert hashlib.sha256(data).hexdigest()==p['sha256'];parts.append(data)
b=base64.b64decode(b''.join(parts),validate=True);assert len(b)==m['archive_bytes'] and hashlib.sha256(b).hexdigest()==m['archive_sha256']
with tarfile.open(fileobj=io.BytesIO(b),mode='r:xz') as t:t.extractall(a.out,filter='data')
for p,h in m['files'].items():assert hashlib.sha256((a.out/p).read_bytes()).hexdigest()==h,p
print(f'KECCAK_S9_CAPSULE_PASS files={len(m["files"])} sha256={m["archive_sha256"]}')
