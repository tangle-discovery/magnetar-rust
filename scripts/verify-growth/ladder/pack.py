#!/usr/bin/env python3
"""Create lossless artifact archive and fenced Knowledge proposal fragments."""
import base64,hashlib,io,json,pathlib,tarfile,textwrap
R=pathlib.Path(__file__).resolve().parents[3];O=R/'benches/verify-growth/ladder';P='pages/magnetar-rust-sandbox/artifacts/verify-growth/ladder/'
assert (O/'summary.json').exists(),'complete native ladder before packaging'
files=list((R/'scripts/verify-growth/ladder').glob('*.py'))
for p in O.rglob('*'):
    if not p.is_file() or 'knowledge-export' in p.parts or 'replay-' in str(p) or p.name=='rustup-init.sh':continue
    if p.name.startswith('bad-') or p.name in ['floor1.bin','floor1.json']:continue # exact deterministic transformations in audit.py
    files.append(p)
files=sorted(set(files)); buf=io.BytesIO()
with tarfile.open(fileobj=buf,mode='w:gz') as tar:
    for p in files:tar.add(p,arcname=str(p.relative_to(R)),recursive=False)
raw=buf.getvalue();enc=base64.b64encode(raw).decode();out=O/'knowledge-export';out.mkdir(exist_ok=True)
chunks=[]
for n,start in enumerate(range(0,len(enc),24000)):
    data=enc[start:start+24000];name=f'bundle-{n:03d}.b64.md';path=P+name
    (out/name).write_text('```base64\n'+textwrap.fill(data,120)+'\n```\n')
    chunks.append({'page':path,'sha256_fenced_data':hashlib.sha256(data.encode()).hexdigest()})
index={'archive_sha256':hashlib.sha256(raw).hexdigest(),'archive_bytes':len(raw),'chunks':chunks,'files':{str(p.relative_to(R)):{'sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'bytes':p.stat().st_size} for p in files},'encoding':'concatenated base64 chunks of gzip tar; fence blocks are literal files'}
(out/'bundle-index.json.md').write_text('```json\n'+json.dumps(index,indent=2)+'\n```\n')
print('PACKED',len(files),'files',len(raw),'archive bytes',len(chunks),'Knowledge chunk pages')
