#!/usr/bin/env python3
"""Emit bounded source/count and archive Knowledge batches for the root run."""
import hashlib
import importlib.util
import json
from pathlib import Path

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
OUT=ROOT/'artifacts/prover-rate/d/field-accounting/root-6d6a'
PREFIX='pages/magnetar-rust-sandbox/artifacts/prover-rate/d/field-accounting/root-6d6a/'

def module(name,file):
    spec=importlib.util.spec_from_file_location(name,HERE/file);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
def main():
    pack=module('field_pack','field_pack.py');pack.OUT=OUT;pack.main()
    page=module('field_pages','field_pages.py')
    encoded={x['path'] for x in json.loads((OUT/'encoded/manifest.json').read_text())['files']}
    priority=[];archive=[];index=[]
    for p in sorted(OUT.rglob('*')):
        if not p.is_file():continue
        rel=str(p.relative_to(OUT))
        if rel in encoded or p.name.startswith(('knowledge-','pages-','evidence-')) or p.name=='page-index.json':continue
        data=p.read_bytes();body=page.code_page(data,p.suffix);path=PREFIX+rel+'.md'
        if 'encoded/' in rel or '/native/' in rel or rel.startswith('native/'):
            archive.append((path,body))
        else:priority.append((path,body))
        index.append({'raw_path':rel,'page_path':path,'sha256':hashlib.sha256(data).hexdigest(),'bytes':len(data)})
    canonical='pages/magnetar-rust-sandbox/work/prover-rate-d/field-accounting-root-6d6a.md'
    priority.append((canonical,(OUT/'summary.md').read_text()))
    # Page-index is deliberately outside its own hash list.
    index_data=(json.dumps({'files':index},indent=2)+'\n').encode()
    (OUT/'page-index.json').write_bytes(index_data)
    priority.append((PREFIX+'page-index.json.md',page.code_page(index_data,'.json')))
    staging=ROOT.parent/'root-field-knowledge'
    for path,body in priority+archive:
        p=staging/path;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(body)
    batch=[]
    for name,values in [('priority',priority),('archive',archive)]:
        text=''.join('---FILE: '+path+'---\n'+body+'---END FILE---\n' for path,body in values)
        p=OUT/('knowledge-'+name+'-proposal.txt');p.write_text(text)
        batch.append({'name':name,'pages':len(values),'bytes':p.stat().st_size,'sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'proposal':p.name})
    (OUT/'knowledge-batches.json').write_text(json.dumps({'batches':batch,'canonical':canonical},indent=2)+'\n')
    print('ROOT_FIELD_CODE_PAGES_READY',json.dumps(batch))

if __name__=='__main__':main()
