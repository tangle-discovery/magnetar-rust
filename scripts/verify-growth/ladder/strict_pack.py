#!/usr/bin/env python3
"""Lossless xz packet; all mutated proofs retained, with content deduplication."""
import base64,hashlib,io,json,pathlib,tarfile,textwrap
R=pathlib.Path(__file__).resolve().parents[3];O=R/'benches/verify-growth/ladder/strict';P='pages/magnetar-rust-sandbox/artifacts/verify-growth/ladder/strict/'
assert (O/'assessment.json').exists()
files=[p for p in O.rglob('*') if p.is_file() and 'knowledge-export' not in p.parts and p.name not in ['packet.tar.xz']]
files += [R/'scripts/verify-growth/ladder'/n for n in ['strict.py','strict_assess.py','strict_replay.py','strict_pack.py','audit.py','jail.py']]
files += [R/n for n in ['crates/mprove/src/bin/magnetar-prove.rs','crates/mprove/src/bin/magnetar-verify.rs']]
files += [R/'benches/verify-growth/ladder/e20'/n for n in ['program.elf','input.bin','vk.bin','public.json','proof.bin','independent.json']]
files += [R/'target/release'/n for n in ['magnetar-prove','magnetar-verify','magnetar-preprocess','rvrun']]
files=sorted(set(files));buf=io.BytesIO()
with tarfile.open(fileobj=buf,mode='w:xz',preset=6) as tar:
 for p in files:tar.add(p,arcname=str(p.relative_to(R)),recursive=False)
raw=buf.getvalue();(O/'packet.tar.xz').write_bytes(raw);encoded=base64.b64encode(raw).decode();out=O/'knowledge-export';out.mkdir(exist_ok=True);chunks=[]
for n,start in enumerate(range(0,len(encoded),48000)):
 data=encoded[start:start+48000];name=f'bundle-{n:03d}.b64.md';path=P+name
 (out/name).write_text('---\nkind: evidence\n---\n\n```base64\n'+textwrap.fill(data,120)+'\n```\n');chunks.append({'page':path,'sha256_base64':hashlib.sha256(data.encode()).hexdigest()})
index={'archive_sha256':hashlib.sha256(raw).hexdigest(),'archive_bytes':len(raw),'encoding':'concatenated base64 chunks of xz tar; all native inputs/logs/mutants and binaries retained','chunks':chunks,'files':{str(p.relative_to(R)):{'sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'bytes':p.stat().st_size} for p in files}}
(out/'bundle-index.json.md').write_text('---\nkind: evidence\n---\n\n```json\n'+json.dumps(index,indent=2)+'\n```\n')
print('STRICT PACKED',len(files),'files',len(raw),'bytes',len(chunks),'chunks')
