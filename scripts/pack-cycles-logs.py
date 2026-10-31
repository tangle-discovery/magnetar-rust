#!/usr/bin/env python3
"""Package complete native logs/JSON receipts as lossless Knowledge code pages."""
import base64, hashlib, io, json, lzma, tarfile
from pathlib import Path
root=Path(__file__).resolve().parents[1]
base=root/'artifacts/verify-growth/cycles'
dest=base/'log-capsule';dest.mkdir(exist_ok=True)
files=sorted(p for p in base.rglob('*') if p.is_file() and p.suffix in ['.json','.log'] and dest not in p.parents)
stream=io.BytesIO();manifest={'format':'tar+xz+base64-v1','files':{},'parts':[]}
with tarfile.open(fileobj=stream,mode='w',format=tarfile.USTAR_FORMAT) as archive:
    for path in files:
        data=path.read_bytes();name=str(path.relative_to(root));info=tarfile.TarInfo(name)
        info.size=len(data);info.mtime=0;info.mode=0o644;archive.addfile(info,io.BytesIO(data))
        manifest['files'][name]={'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest()}
raw=stream.getvalue();payload=lzma.compress(raw,preset=6)
manifest['tar_sha256']=hashlib.sha256(raw).hexdigest();manifest['xz_sha256']=hashlib.sha256(payload).hexdigest()
encoded=base64.b64encode(payload).decode()
for old in dest.glob('part-*.b64'):old.unlink()
for i,start in enumerate(range(0,len(encoded),32768)):
    part=encoded[start:start+32768]+'\n';name=f'part-{i:03}.b64';(dest/name).write_text(part)
    manifest['parts'].append({'path':name,'sha256':hashlib.sha256(part.encode()).hexdigest()})
(dest/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
print(f'NATIVE_LOG_CAPSULE_CREATED files={len(files)} parts={len(manifest["parts"])} xz_bytes={len(payload)}')
