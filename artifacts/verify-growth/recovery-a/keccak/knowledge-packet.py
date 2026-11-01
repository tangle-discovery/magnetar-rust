#!/usr/bin/env python3
"""Serialize exact files for Knowledge; large native proofs use exact transport.
Run from workspace root, then knowledge_record each produced proposal with CAS
page digests from knowledge_read. This helper never sends artifacts by itself.
"""
from pathlib import Path
import base64,hashlib,json,re
ROOT=Path(__file__).resolve().parents[4];HERE=Path(__file__).resolve().parent
files=sorted(p for p in HERE.rglob('*') if p.is_file() and '__pycache__' not in p.parts)
manifest={str(p.relative_to(ROOT)):{'bytes':p.stat().st_size,'sha256':hashlib.sha256(p.read_bytes()).hexdigest()} for p in files if p.name!='evidence-manifest.json'}
(HERE/'evidence-manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
files=sorted(p for p in HERE.rglob('*') if p.is_file() and '__pycache__' not in p.parts)
files += [ROOT/'guests/src/keccak-f1600/main.rs', ROOT/'guests/keccak-f1600.elf',ROOT/'guests/bin/keccak-f1600.elf',ROOT/'work/verify-growth/recovery-a-keccak.md']
blocks=[];index=json.loads((HERE/'transport/proof-index.json').read_text())
for p in files:
 name=str(p.relative_to(ROOT));raw=p.read_bytes();path='pages/magnetar-rust-sandbox/'+name+('.md' if name!='work/verify-growth/recovery-a-keccak.md' else '')
 if p==ROOT/'work/verify-growth/recovery-a-keccak.md':body=raw.decode()
 else:
  if p==HERE/'cli-controls/honest.proof':body=json.dumps(index,indent=2);lang='json'
  elif p==HERE/'cli-controls/wrong.proof':
   base=(HERE/'cli-controls/honest.proof').read_bytes();delta=[{'offset':i,'xor':a^b} for i,(a,b) in enumerate(zip(base,raw)) if a!=b]
   body=json.dumps({'format':'xor-patch','base':'artifacts/verify-growth/recovery-a/keccak/cli-controls/honest.proof','bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'patch':delta},indent=2);lang='json'
  else:
   try:body=raw.decode('utf-8');assert '\x00' not in body;lang=p.suffix.lstrip('.')
   except (UnicodeError,AssertionError):body=base64.b64encode(raw).decode();lang='base64'
  fence='`'*max(3,max([len(x) for x in re.findall('`+',body)]+[0])+1)
  body=fence+lang+'\n'+body+('' if not body or body.endswith('\n') else '\n')+fence+'\n'
 blocks.append({'path':path,'content':body})
# Bound native tool stdout and individual Knowledge proposals.
out=ROOT.parent/'.knowledge-publish';out.mkdir(exist_ok=True)
batches=[];batch=[];size=0
for b in blocks:
 if batch and size+len(b['content'])>185000:
  batches.append(batch);batch=[];size=0
 batch.append(b);size+=len(b['content'])
if batch:batches.append(batch)
for i,batch in enumerate(batches):(out/(str(i)+'.json')).write_text(json.dumps(batch))
(out/'index.json').write_text(json.dumps({'batches':len(batches),'files':len(blocks),'paths':[b['path'] for b in blocks]},indent=2)+'\n')
print('KNOWLEDGE_PACKET',len(blocks),'files',len(batches),'batches')
