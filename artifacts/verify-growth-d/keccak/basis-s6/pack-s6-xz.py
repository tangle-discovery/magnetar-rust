#!/usr/bin/env python3
"""Make the compact final evidence packet, retaining all finite search rows."""
import base64,hashlib,io,json,pathlib,tarfile
D=pathlib.Path(__file__).resolve().parent;R=D.parents[3]
old=json.loads((D/'evidence-manifest-s6.json').read_text())
files={R/p for p in old['file_sha256']}
for p in D.rglob('*.json'):
    if 'publication' in p.parts or p.name.startswith('evidence-manifest'):continue
    files.add(p)
files.update([D/'unpack-s6-xz.py',D/'pack-s6-xz.py'])
stream=io.BytesIO()
with tarfile.open(fileobj=stream,mode='w:xz',preset=6) as t:
    for p in sorted(files):t.add(p,arcname=str(p.relative_to(R)),recursive=False)
data=stream.getvalue();parts=[]
for i,start in enumerate(range(0,len(data),270000)):
    p=D/f'evidence.xz.{i:02d}.b64';p.write_bytes(base64.b64encode(data[start:start+270000]))
    parts.append({'path':str(p.relative_to(R)),'sha256':hashlib.sha256(p.read_bytes()).hexdigest()})
out={'archive_format':'tar.xz','archive_sha256':hashlib.sha256(data).hexdigest(),'archive_bytes':len(data),'parts':parts,
    'file_sha256':{str(p.relative_to(R)):hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(files)},
    'normalization':'Base64 file outer whitespace is stripped before part hash and decode; archive file hashes are exact.',
    'scope':'Checked partial evidence;4096fit FAIL; universal feasibility UNKNOWN. Includes all finite search rows, both honest935480B proof arms, raw QEMU logs and native receipts.',
    'rerun':'python3 artifacts/verify-growth-d/keccak/basis-s6/unpack-s6-xz.py'}
(D/'evidence-manifest-xz.json').write_text(json.dumps(out,indent=2)+'\n')
print(f'PACK_S6_XZ files={len(files)} archive_bytes={len(data)} parts={len(parts)}')
