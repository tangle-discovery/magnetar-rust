#!/usr/bin/env python3
"""Compact exact native4712 proof/output/control packet, no inherited rewrites."""
import base64,hashlib,io,json,lzma,pathlib,tarfile
D=pathlib.Path(__file__).resolve().parent;files=[]
for folder in ['matched-sparse-proof','sparse-counts']:
    files.extend(sorted(p for p in (D/folder).rglob('*') if p.is_file()))
for name in ['sparse-main.rs','sparse-main.json','sparse.elf','sparse-symbolic.json','sparse-symbolic.log','sparse-generation.log','sparse-build.log','sparse-counts.log','matched-sparse.log','final-summary.json','final-evidence-manifest.json','elf-audit.json','sparse-fips-final.json','sparse-selfcheck.log','sparse-workloads.log','sparse-final-build.log','sparse-final-binding.log','replay-final.log','seeds.json']:
    files.append(D/name)
buf=io.BytesIO()
with tarfile.open(fileobj=buf,mode='w',format=tarfile.PAX_FORMAT) as t:
    for p in files:
        info=t.gettarinfo(str(p),str(p.relative_to(D)));info.uid=info.gid=0;info.uname=info.gname='';info.mtime=0;t.addfile(info,io.BytesIO(p.read_bytes()))
data=lzma.compress(buf.getvalue(),preset=6);encoded=base64.b64encode(data).decode();parts=[]
for n,start in enumerate(range(0,len(encoded),48000)):
    p=D/f'final-native-capsule.{n:02}.b64';p.write_text(encoded[start:start+48000]+'\n');parts.append({'path':p.name,'sha256':hashlib.sha256(p.read_bytes().strip()).hexdigest()})
m={'files':{str(p.relative_to(D)):hashlib.sha256(p.read_bytes()).hexdigest() for p in files},'archive_sha256':hashlib.sha256(data).hexdigest(),'archive_bytes':len(data),'parts':parts,'scope':'Exact final4712 source/ELF, fullmatchednativeproofbytes,18independentQEMU/count traces, sourcecertificate andgates. Requested8192 isdiagnosticonly;4096fails;universalfeasibilityUNKNOWN.'}
(D/'final-native-manifest.json').write_text(json.dumps(m,indent=2)+'\n')
print(f'FINAL_NATIVE_PACK files={len(files)} bytes={len(data)} parts={len(parts)} sha256={m["archive_sha256"]}')
