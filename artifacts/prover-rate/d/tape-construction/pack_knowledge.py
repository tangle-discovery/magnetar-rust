#!/usr/bin/env python3
"""Create exact page proposals; never submits or retries a Knowledge write."""
import base64,gzip,hashlib,json,pathlib,datetime
ROOT=pathlib.Path(__file__).resolve().parents[4]
BASE=ROOT/'artifacts/prover-rate/d/tape-construction'
PREFIX='pages/magnetar-rust-sandbox/'
OUT=BASE/'knowledge-final-batches';OUT.mkdir(exist_ok=False)
pages=[];index=[]
def add(path,content,logical,raw,encoding='utf8'):
    assert path.startswith(PREFIX)
    assert len(content.encode())<4*1024*1024,(path,len(content))
    pages.append({'path':path,'content':content})
    index.append({'logical_path':logical,'page_path':path,'encoding':encoding,'raw_bytes':len(raw),'raw_sha256':hashlib.sha256(raw).hexdigest(),'page_sha256':hashlib.sha256(content.encode()).hexdigest()})
def fenced(raw,language):
    text=raw.decode('utf-8');return '````'+language+'\n'+text+('' if text.endswith('\n') else '\n')+'````\n'
report=(BASE/'report.md').read_bytes();add(PREFIX+'work/prover-rate-d/tape-construction.md',report.decode(),'work/prover-rate-d/tape-construction.md',report)
source=[ROOT/'crates/mprove/src/tape_construction.rs',ROOT/'crates/mprove/src/tape_construction/routed.rs',ROOT/'crates/mprove/src/lib.rs',ROOT/'crates/mprove/src/memstages.rs']
priority=['root-handoff.json','integration.patch','paired-final/results.json','paired-final/freeze.json','tape-heavy-parallel/results.json','audit-final-contracted.json','failure-ledger.json','rerun-parallel/selfcheck.log','rerun-parallel/current-binding.log','rerun-parallel/native.log','rerun-parallel.log','rerun.sh','reader-status.json']
ordered=source+[BASE/p for p in priority]+sorted(BASE.rglob('*'))
seen=set()
for p in ordered:
    if not p.is_file() or p in seen:continue
    seen.add(p)
    if OUT in p.parents or p.name.startswith('knowledge') or p.name=='report.md':continue
    if p.name in ['check-binding','rejection-probe'] or p.suffix=='.o':continue
    raw=p.read_bytes();logical=str(p.relative_to(ROOT))
    try:raw.decode('utf-8');textual=b'\0' not in raw
    except UnicodeDecodeError:textual=False
    if textual:
        language={'.rs':'rust','.py':'python','.json':'json','.sh':'bash','.patch':'diff'}.get(p.suffix,'text')
        page_path=PREFIX+logical+'.md'
        if p in source[2:]: page_path=PREFIX+'artifacts/prover-rate/d/tape-construction/snapshots/'+p.name+'.md'
        add(page_path,fenced(raw,language),logical,raw)
    else:
        encoded=base64.b64encode(gzip.compress(raw,mtime=0)).decode()
        encoded='\n'.join(encoded[i:i+76] for i in range(0,len(encoded),76))+'\n'
        path=PREFIX+'artifacts/prover-rate/d/tape-construction/encoded/'+str(p.relative_to(BASE)).replace('/','__')+'.gz.b64.md'
        add(path,fenced(encoded.encode(),'text'),logical,raw,'gzip-base64')
idx=json.dumps({'pages':index,'binary_decode':'base64 decode then gzip decompress; check raw_sha256','source_commit_scope':'see root-handoff and matched freeze','publication':'NOT_SENT: Runtime tools unserved'},indent=2)+'\n'
(BASE/'knowledge-artifact-index.json').write_text(idx)
add(PREFIX+'artifacts/prover-rate/d/tape-construction/knowledge-artifact-index.json.md',fenced(idx.encode(),'json'),'artifacts/prover-rate/d/tape-construction/knowledge-artifact-index.json',idx.encode())
batches=[];pending=[];size=0
for page in pages:
    n=len(json.dumps(page).encode())
    if pending and size+n>1800000:
        batches.append(pending);pending=[];size=0
    pending.append(page);size+=n
if pending:batches.append(pending)
manifest={'knowledge_prefix':PREFIX,'canonical_work_page':PREFIX+'work/prover-rate-d/tape-construction.md','total_pages':len(pages),'delivery':'NOT_SENT','reason':'knowledge_record not served; no calls made; no unresolved write was duplicated','batches':[]}
receipts=[]
for i,batch in enumerate(batches):
    name=f'batch-{i:03d}.json';raw=(json.dumps({'proposals':batch},ensure_ascii=False,indent=2)+'\n').encode();(OUT/name).write_bytes(raw)
    manifest['batches'].append({'file':name,'pages':len(batch),'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'page_paths':[p['path'] for p in batch]})
    receipts.append({'batch':name,'state':'NOT_SENT','receipt':None,'reason':'tool unavailable; exact proposal retained; root submits once'})
(OUT/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
(OUT/'receipts.json').write_text(json.dumps(receipts,indent=2)+'\n')
print('KNOWLEDGE_PROPOSALS_SAVED',len(pages),'pages',len(batches),'batches','NOT_SENT')
