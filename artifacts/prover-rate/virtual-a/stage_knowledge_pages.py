#!/usr/bin/env python3
"""Stage full-file Knowledge pages locally. This script DOES NOT publish.

Each existing remote page must be read to acquire its current digest before
knowledge_record. No absent tool or unknown digest is treated as permission to
overwrite a page. Raw binary artifacts are encoded as inert base64 data.
"""
import base64
import hashlib
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[3]
OUT=ROOT/'artifacts/prover-rate/virtual-a'
DEST=ROOT.parent/'knowledge-proposals'
code=[ROOT/p for p in ['crates/mprove/src/lib.rs','crates/mprove/src/memwire256.rs',
      'crates/mprove/src/memwire_stages256.rs','crates/mprove/src/virtual_discharge.rs',
      'crates/mprove/src/virtual_pullback.rs','crates/mprove/examples/virtual-consumer-probe.rs',
      'crates/mprove/examples/virtual-trace-probe.rs','crates/mprove/examples/virtual-vs-probe.rs']]
files=code+[p for p in OUT.iterdir() if p.is_file()]+[p for p in (OUT/'checked').iterdir() if p.is_file()]
manifest=[]
for p in sorted(files):
    relative=p.relative_to(ROOT)
    if p in code:
        path=Path('pages/magnetar-rust-sandbox/artifacts/prover-rate/virtual-a/code')/Path(str(relative)+'.md')
    else:
        path=Path('pages/magnetar-rust-sandbox')/Path(str(relative) if p.suffix=='.md' else str(relative)+'.md')
    data=p.read_bytes();digest=hashlib.sha256(data).hexdigest()
    try:
        if b'\x00' in data:raise UnicodeError('binary data')
        body=data.decode('utf-8');language={'.rs':'rust','.py':'python','.json':'json','.sh':'sh','.patch':'diff'}.get(p.suffix,'text')
        if '```' in body:language='text';fence='````'
        else:fence='```'
    except UnicodeError:
        body=base64.b64encode(data).decode();language='base64';fence='```'
    page=(body if body.startswith('---\n') else '---\nkind: evidence\n---\n\n'+body) if p.suffix=='.md' else f'---\nkind: evidence\nsource_sha256: {digest}\nsource_bytes: {len(data)}\n---\n\n{fence}{language}\n{body}\n{fence}\n'
    dest=DEST/path;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_text(page)
    page_id=str(path)[len('pages/'):-len('.md')].replace('/','-').replace('_','-')
    manifest.append({'path':str(path),'page_id':page_id,'sha256':hashlib.sha256(page.encode()).hexdigest(),
                     'source_sha256':digest,'expected_remote_digest':None,'requires_live_read':True})
work=ROOT/'work/prover-rate/virtual-a.md';path=Path('pages/magnetar-rust-sandbox/work/prover-rate/virtual-a.md')
dest=DEST/path;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(work.read_bytes())
manifest.append({'path':str(path),'page_id':'magnetar-rust-sandbox-work-prover-rate-virtual-a',
                 'sha256':hashlib.sha256(work.read_bytes()).hexdigest(),'expected_remote_digest':None,'requires_live_read':True})
(DEST/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
print('KNOWLEDGE_PAGES_STAGED_NOT_PUBLISHED',len(manifest),str(DEST))
