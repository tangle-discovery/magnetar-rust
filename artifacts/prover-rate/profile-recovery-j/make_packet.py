#!/usr/bin/env python3
"""Prepare exact-byte native evidence archive and Knowledge code pages."""
import base64,gzip,hashlib,io,json,shutil,tarfile
from pathlib import Path

r=Path(__file__).resolve().parent
packet=r/'packet';packet.mkdir(exist_ok=True)
files=['native-j.py','reconcile_j.py','calibrate_reconcile_j.py','trace_receipt.rs','independent_trace.py','verify_receipt.py','make_packet.py','trace-receipt','proof.bin','public.json','vk.bin','seed.bin','compiler.txt','binary-linkage.txt','build.log','rustup-install.log','rustup-init.sh','selfcheck.log','initial-identity.json','completion-identity.json','source-files.git-ls-tree.txt','trace-build-argv.json','trace.json','independent-trace.json','calibration.json','accounting.json','meta.compact.json','meta.json.gz.b64','initial-manifest.json','magnetar-prove.original']
for name in files:shutil.copy2(r/name,packet/name)
for name in ['native-e20','native-verify']:shutil.copytree(r/name,packet/name,dirs_exist_ok=True)
repo=r.parent/'repo'
shutil.copy2(repo/'target/release/magnetar-verify',packet/'magnetar-verify.original')
shutil.copy2(repo/'guests/scale/bin/fibonacci-scale.e20.elf',packet/'guest.elf')
mounted={str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in [*Path('/home/agent/inputs').glob('*.md'),Path('/home/agent/inputs/claims.json'),*Path('/home/agent/workspace/.codex/skills').glob('*/SKILL.md')]}
(packet/'mounted-inputs-sha256.json').write_text(json.dumps(mounted,indent=2)+'\n')
manifest={str(p.relative_to(packet)):{'bytes':p.stat().st_size,'sha256':hashlib.sha256(p.read_bytes()).hexdigest()} for p in sorted(packet.rglob('*')) if p.is_file() and p.name!='manifest.json'}
(packet/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
raw=io.BytesIO()
with tarfile.open(fileobj=raw,mode='w') as tar:
    for p in sorted(packet.rglob('*')):
        if p.is_file():
            info=tar.gettarinfo(str(p),str(p.relative_to(packet)));info.uid=info.gid=info.mtime=0;info.uname=info.gname=''
            tar.addfile(info,io.BytesIO(p.read_bytes()))
compressed=gzip.compress(raw.getvalue(),mtime=0)
assert gzip.decompress(compressed)==raw.getvalue()
b64=base64.b64encode(compressed).decode()
prefix=Path('pages/magnetar-rust-sandbox/artifacts/prover-rate/profile-recovery-j')
pages=r.parent/prefix;pages.mkdir(parents=True,exist_ok=True)
parts=[]
for i,start in enumerate(range(0,len(b64),48000)):
    name=f'packet.part{i:03d}.b64.md';s=b64[start:start+48000]
    (pages/name).write_text('```text\n'+s+'\n```\n');parts.append(name)
index={'archive':'packet.tar.gz','bytes':len(compressed),'sha256':hashlib.sha256(compressed).hexdigest(),'parts':parts,'part_encoding':'base64 of contiguous gzip archive bytes; concatenate fenced content before decoding','manifest_sha256':hashlib.sha256((packet/'manifest.json').read_bytes()).hexdigest(),'scope':'unsafe-baseline native evidence; no full-system security conclusion'}
(pages/'packet-index.json.md').write_text('```json\n'+json.dumps(index,indent=2)+'\n```\n')
for name in ['native-j.py','reconcile_j.py','calibrate_reconcile_j.py','trace_receipt.rs','independent_trace.py','verify_receipt.py','make_packet.py']:
    lang='rust' if name.endswith('.rs') else 'python';(pages/(name+'.md')).write_text('```'+lang+'\n'+(r/name).read_text().rstrip()+'\n```\n')
for name in ['manifest.json','trace.json','independent-trace.json','accounting.json','completion-identity.json','meta.compact.json','compiler.txt','selfcheck.log','calibration.json']:
    p=packet/name;lang='json' if name.endswith('.json') else 'text';(pages/(name+'.md')).write_text('```'+lang+'\n'+p.read_text().rstrip()+'\n```\n')
for name in ['final.json','events.jsonl','meta.json']:
    p=packet/'native-e20'/name
    if name!='meta.json': (pages/('native-'+name+'.md')).write_text('```json\n'+p.read_text().rstrip()+'\n```\n')
(r/'packet.tar.gz').write_bytes(compressed)
print(json.dumps({'archive_bytes':len(compressed),'base64_bytes':len(b64),'parts':len(parts),'page_files':len(list(pages.glob('*.md'))),'sha256':index['sha256']}))
