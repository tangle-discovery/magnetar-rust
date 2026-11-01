#!/usr/bin/env python3
"""Publish remaining new owned artifact pages, disjoint from initial proposal."""
import argparse
import json
from pathlib import Path
from publish import page, HERE
from runtime_client import call

initial={'native-receipt.json','freeze.json','first-small.json','measurement.json',
         'commands.partial.json','measure.py','run_small.py','landlock.c','runtime_client.py',
         'publish.py','f1b9-build.log','read-denial-canary.log',
         'changed-encoded-request-and-flag.log'}
skip={'remaining-driver.log','remaining-knowledge-record.json','batch-driver.log'}
files=[p for p in HERE.rglob('*') if p.is_file() and p.name not in skip and
       not p.name.startswith('batch-') and
       '__pycache__' not in p.parts and p.relative_to(HERE).as_posix() not in initial]
blocks=[page(p) for p in sorted(files)]
ap=argparse.ArgumentParser();ap.add_argument('--batch',type=int)
ap.add_argument('--prepare',action='store_true');args=ap.parse_args()
batches=[];batch=[];size=0
for p,s in blocks:
    b='---FILE: '+p+'---\n'+s+'---END FILE---\n'
    if batch and size+len(b.encode())>1500000:
        batches.append(batch);batch=[];size=0
    batch.append(b);size+=len(b.encode())
if batch:batches.append(batch)
manifest=[{'batch':i,'bytes':sum(len(b.encode()) for b in group),'pages':len(group)}
          for i,group in enumerate(batches)]
print(json.dumps(manifest),flush=True)
if args.prepare:
    dest=HERE.parents[2]/'target/knowledge-b-ladder'
    dest.mkdir(parents=True,exist_ok=False)
    for i,group in enumerate(batches):
        (dest/f'batch-{i}.json').write_text(json.dumps({'proposal':'\n'.join(group)}))
    (dest/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
if args.batch is not None:
    result=call('knowledge_record',{'proposal':'\n'.join(batches[args.batch])})
    (HERE/f'batch-{args.batch}-knowledge-record.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result))
