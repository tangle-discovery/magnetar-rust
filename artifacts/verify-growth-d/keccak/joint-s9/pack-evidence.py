#!/usr/bin/env python3
"""Publishable compact capsule of exact native proof/count/control evidence."""
import base64,hashlib,io,json,lzma,pathlib,tarfile
D=pathlib.Path(__file__).resolve().parent
names=['matched-before-proof','matched-after-proof','candidate-counts-fixed','final-binding']
files=[]
for name in names:files.extend(sorted(p for p in (D/name).rglob('*') if p.is_file()))
for name in ['seeds.json','candidate-main.rs','candidate-main.json','candidate.elf','baseline-main.rs','baseline.elf','search-frozen.json','checked-summary.json','symbolic.json','calibration137.json','identity.json','sandbox-profile.json','offline-build.log','final-build.log','final-selfcheck.log','final-binding.log','workloads.log','fips-final.json','root-qemu.log','wrong-inverse.log','generation.log','symbolic.log','candidate-counts.log','candidate-counts-fixed.log','matched-before.log','matched-after.log','search-frozen.log','first-search-binding.json','wrong-dependency.rs','wrong-output.rs']:
    p=D/name
    if p.exists():files.append(p)
buf=io.BytesIO()
with tarfile.open(fileobj=buf,mode='w',format=tarfile.PAX_FORMAT) as t:
    for p in files:
        info=t.gettarinfo(str(p),str(p.relative_to(D)));info.uid=info.gid=0;info.uname=info.gname='';info.mtime=0
        t.addfile(info,io.BytesIO(p.read_bytes()))
packed=lzma.compress(buf.getvalue(),preset=6);enc=base64.b64encode(packed).decode();parts=[]
for n,start in enumerate(range(0,len(enc),48000)):
    p=D/f'native-capsule.{n:02}.b64';p.write_text(enc[start:start+48000]+'\n');parts.append({'path':p.name,'sha256':hashlib.sha256(p.read_bytes().strip()).hexdigest()})
manifest={'files':{str(p.relative_to(D)):hashlib.sha256(p.read_bytes()).hexdigest() for p in files},'archive_sha256':hashlib.sha256(packed).hexdigest(),'archive_bytes':len(packed),'parts':parts,'scope':'Exact current-session matched native proof bytes, independentQEMU/count traces, actual source/ELF, controls and gates. Larger8192requests diagnostic only.'}
(D/'native-manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
print(f'KECCAK_S9_PACK files={len(files)} bytes={len(packed)} parts={len(parts)} sha256={manifest["archive_sha256"]}')
