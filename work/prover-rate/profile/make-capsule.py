#!/usr/bin/env python3
"""Pack raw native proof, observations and rerunnable scripts for Knowledge."""
from pathlib import Path
import base64,gzip,hashlib,io,json,tarfile
P=Path(__file__).resolve().parent; R=P.parents[2]; A=P/'artifacts'
excluded={'trace-geometry','trace-geometry-v2','proof-work','tape-support','rustup-init.sh','capsule.tar.gz','capsule-manifest.json'}
files=[]
for p in P.rglob('*'):
 if not p.is_file() or p.name in excluded or '__pycache__' in p.parts or 'transport' in p.parts:continue
 if 'current-binding' in p.parts and p.name in ['proof.bin','modified.bin','check-binding']:continue
 files.append(p)
raw=io.BytesIO()
with tarfile.open(fileobj=raw,mode='w') as tar:
 for p in sorted(files):
  data=p.read_bytes();info=tarfile.TarInfo(str(p.relative_to(R)));info.size=len(data);info.mtime=0
  tar.addfile(info,io.BytesIO(data))
packed=gzip.compress(raw.getvalue(),mtime=0)
(A/'capsule.tar.gz').write_bytes(packed)
b64=base64.b64encode(packed).decode(); dest=A/'transport';dest.mkdir(exist_ok=True)
parts=[]
for i,start in enumerate(range(0,len(b64),32000)):
 name=f'capsule.part-{i:03}.b64'; text=b64[start:start+32000]+'\n'; (dest/name).write_text(text)
 parts.append({'name':name,'page':f'pages/magnetar-rust-sandbox/work/prover-rate/profile/artifacts/transport/{name}.md','sha256_text':hashlib.sha256(text.encode()).hexdigest()})
manifest={'archive_sha256':hashlib.sha256(packed).hexdigest(),'archive_bytes':len(packed),'encoding':'Concatenate fenced base64 payloads in listed order, ignoring whitespace, then standard base64-decode; bytes are gzip-compressed tar.',
 'parts':parts,'files':{str(p.relative_to(R)):{'bytes':p.stat().st_size,'sha256':hashlib.sha256(p.read_bytes()).hexdigest()} for p in files},
 'exclusions':'Compiled diagnostic binaries/rustup bootstrap and temporary Python caches excluded. Current-binding proof/control executable excluded; its logs, receipt and unchanged source checker reproduce it. Exact timed native proof/key/input/public and all raw samples/events/meta/finals included.'}
(A/'capsule-manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
print(json.dumps({'archive_bytes':len(packed),'parts':len(parts),'files':len(files),'sha256':manifest['archive_sha256']}))
