#!/usr/bin/env python3
"""Bound FILE proposals below command-output/transport limits; no writes online.

Always compare the full source digest before splitting. Preserve an uncertain
online attempt separately; this helper does not authorize repeating it.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('proposal',type=Path);p.add_argument('--sha256',required=True);p.add_argument('--out',type=Path,required=True);p.add_argument('--max-bytes',type=int,default=500000);a=p.parse_args()
    raw=a.proposal.read_bytes();assert hashlib.sha256(raw).hexdigest()==a.sha256,'source proposal digest mismatch'
    text=raw.decode();blocks=re.findall(r'^---FILE: [^\n]+---\n.*?^---END FILE---\n',text,re.M|re.S)
    assert ''.join(blocks)==text,'incomplete or malformed FILE blocks'
    paths=[re.match(r'^---FILE: (.+)---\n',x)[1] for x in blocks]
    assert len(paths)==len(set(paths)) and all(x.startswith('pages/magnetar-rust-sandbox/') for x in paths)
    assert 0<a.max_bytes<=500000
    batches=[];current=''
    for block in blocks:
        assert len(block.encode())<=a.max_bytes,'single page exceeds safe batch; encode/split the artifact first'
        if current and len((current+block).encode())>a.max_bytes:batches.append(current);current=''
        current+=block
    if current:batches.append(current)
    assert ''.join(batches)==text
    a.out.mkdir(parents=True,exist_ok=False);manifest=[]
    for i,batch in enumerate(batches):
        dest=a.out/f'{i:03d}.txt';dest.write_text(batch);b=dest.read_bytes()
        assert len(b)<=a.max_bytes
        manifest.append({'file':dest.name,'bytes':len(b),'unicode_characters':len(batch),'sha256':hashlib.sha256(b).hexdigest(),'pages':batch.count('---FILE: ')})
    (a.out/'manifest.json').write_text(json.dumps({'source_sha256':a.sha256,'source_pages':len(paths),'batches':manifest,'status':'BOUNDED_EXACT_ROUNDTRIP_PASS','online_attempts':0},indent=2)+'\n')
    print('BOUNDED_EXACT_ROUNDTRIP_PASS',len(paths),len(batches))
if __name__=='__main__':main()
