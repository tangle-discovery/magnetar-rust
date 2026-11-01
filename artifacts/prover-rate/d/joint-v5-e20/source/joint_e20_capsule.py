#!/usr/bin/env python3
"""Build/restore exact one-fence pages with deduplicated binary raw chunks."""
import argparse
import base64
import gzip
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil

def sha(b):return hashlib.sha256(b).hexdigest()
def decode(p):
    lines=p.read_text().splitlines(keepends=True);start=next(i for i,x in enumerate(lines) if re.match(r'^`{3,}[^`\n]*\n$',x));fence=re.match(r'^(`+)',lines[start])[1]
    end=next(i for i in range(start+1,len(lines)) if lines[i].strip()==fence);head=''.join(lines[:start]);raw=''.join(lines[start+1:end]).encode()
    if 'file_trailing_newline: false' in head:raw=raw[:-1]
    assert sha(raw)==re.search(r'^file_sha256: ([0-9a-f]{64})$',head,re.M)[1]
    return raw
def restore(pages,dest):
    index=json.loads(decode(pages/'capsule-index.json.md'));dest.mkdir(parents=True,exist_ok=False)
    for row in index['files']:
        if row['chunks'] or row.get('encoding')=='chunks':
            pieces=[]
            for ch in row['chunks']:
                block=decode(pages/(ch['page']+'.md'));encoded=block[ch.get('offset',0):ch.get('offset',0)+ch.get('length',len(block))]
                zipped=base64.decodebytes(encoded);assert sha(zipped)==ch['gzip_sha256']
                raw=gzip.decompress(zipped);assert sha(raw)==ch['sha256'];pieces.append(raw)
            raw=b''.join(pieces)
        else:raw=decode(pages/(row['path']+'.md'))
        assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
        path=dest/row['path'];path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw);path.chmod(row['mode'])
    print('JOINT_E20_CODE_PAGE_CAPSULE_RESTORED')
def build():
    root=Path(__file__).resolve().parents[2];out=root/'artifacts/prover-rate/d/joint-v5-e20';src=root.parent/'joint-v5-e20-src'
    sources=out/'source';sources.mkdir(exist_ok=True)
    for name in ['joint_e20.py','joint_profile_controls.rs','joint_e20_report.py','joint_e20_capsule.py','joint_e20_verify.py','e928_count_adapter.py','packed_vs_counts.py']:
        shutil.copyfile(root/'benches/prover-profile'/name,sources/name)
    for name in ['core_costs.py','reconcile_j.py','calibrate_d.py','quick_release.py','native-j.py']:
        shutil.copyfile(src/'benches/prover-profile'/name,sources/name)
    shutil.copyfile(src/'guests/scale/bin/fibonacci-scale.e20.elf',out/'program.elf')
    spec=importlib.util.spec_from_file_location('page',root/'benches/prover-profile/field_pages.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    prefix='pages/magnetar-rust-sandbox/artifacts/prover-rate/d/joint-v5-e20/'
    priority={};archive={};files=[];seen={};blocks=[bytearray()]
    paths=[p for p in sorted(out.rglob('*')) if p.is_file() and not any(x in p.relative_to(out).parts for x in ['encoded-chunks','encoded-blocks']) and not p.name.startswith(('knowledge-','pages-','capsule-'))]
    kept={'freeze.json','receipt.json','geometry.json','proof-anatomy.json','core-costs.json','recheck.json','preflight-trace.json','e20/stages.json','e20/native/meta.json','e20/native/final.json','root-e16/identity.json'}
    for p in paths:
        rel=str(p.relative_to(out));raw=p.read_bytes()
        try:raw.decode('utf8');binary=False
        except UnicodeDecodeError:binary=True
        binary=binary or p.suffix in ['.bin','.elf'] or (p.stat().st_mode&0o111 and p.suffix not in ['.py','.sh'])
        row={'path':rel,'bytes':len(raw),'sha256':sha(raw),'mode':p.stat().st_mode&0o777,'chunks':[]}
        if binary or len(raw)>400000 or (p.suffix not in ['.py','.rs'] and rel not in kept):
            row['encoding']='chunks'
            for i in range(0,len(raw),65536):
                chunk=raw[i:i+65536];digest=sha(chunk)
                if digest not in seen:
                    zipped=gzip.compress(chunk,compresslevel=6,mtime=0);encoded=base64.encodebytes(zipped)
                    if len(blocks[-1])+len(encoded)>240000:blocks.append(bytearray())
                    page='encoded-blocks/'+str(len(blocks)-1).zfill(3)+'.b64';offset=len(blocks[-1]);blocks[-1].extend(encoded)
                    seen[digest]={'page':page,'offset':offset,'length':len(encoded),'sha256':digest,'gzip_sha256':sha(zipped)}
                row['chunks'].append(seen[digest])
        else:priority[prefix+rel+'.md']=m.code_page(raw,p.suffix)
        files.append(row)
    for i,block in enumerate(blocks):
        rel='encoded-blocks/'+str(i).zfill(3)+'.b64';path=out/rel;path.parent.mkdir(exist_ok=True);path.write_bytes(bytes(block));archive[prefix+rel+'.md']=m.code_page(bytes(block),'.b64')
    index=(json.dumps({'format':'raw65536/dedup-sha256/gzip/base64-block-offsets','files':files},indent=2)+'\n').encode()
    (out/'capsule-index.json').write_bytes(index);priority[prefix+'capsule-index.json.md']=m.code_page(index,'.json')
    priority['pages/magnetar-rust-sandbox/work/prover-rate-d/joint-v5-e20-result.md']=(out/'report.md').read_text()
    staging=root.parent/'joint-e20-knowledge'
    batches=[]
    for label,values in [('priority',priority),('archive',archive)]:
        for path,body in values.items():
            p=staging/path;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(body)
        text=''.join('---FILE: '+p+'---\n'+body+'---END FILE---\n' for p,body in values.items())
        proposal=out/('knowledge-'+label+'-proposal.txt');proposal.write_text(text)
        batches.append({'batch':label,'pages':len(values),'proposal':proposal.name,'sha256':sha(proposal.read_bytes()),'bytes':proposal.stat().st_size})
    (out/'knowledge-batches.json').write_text(json.dumps({'batches':batches},indent=2)+'\n');print('JOINT_E20_CODE_PAGES_READY',json.dumps(batches))
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action',choices=['build','restore']);p.add_argument('--pages',type=Path);p.add_argument('--out',type=Path);a=p.parse_args()
    build() if a.action=='build' else restore(a.pages,a.out)
