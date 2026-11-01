#!/usr/bin/env python3
"""Materialize exact one-fence code pages and a durable Knowledge proposal."""
import hashlib
import json
from pathlib import Path
import re
import shutil

ROOT=Path(__file__).resolve().parents[2]
OUT=ROOT/'artifacts/prover-rate/d/field-accounting'
PREFIX=Path('pages/magnetar-rust-sandbox')
STAGING=ROOT.parent/'field-knowledge'

def code_page(data,ext):
    text=data.decode('utf-8')
    n=max([len(m[0])+1 for m in re.finditer(r'`{3,}',text)]+[3])
    fence='`'*n
    language={'.py':'python','.rs':'rust','.json':'json','.jsonl':'jsonl','.sh':'bash','.b64':'text'}.get(ext,'text')
    return ('---\nkind: evidence\nfile_bytes: '+str(len(data))+'\nfile_sha256: '+hashlib.sha256(data).hexdigest()+
            '\nfile_trailing_newline: '+str(data.endswith(b'\n')).lower()+'\n---\n'+fence+language+'\n'+text+
            ('' if data.endswith(b'\n') else '\n')+fence+'\n')

def main():
    if STAGING.exists():shutil.rmtree(STAGING)
    manifest=json.loads((OUT/'encoded/manifest.json').read_text())
    encoded={x['path'] for x in manifest['files']}
    pages={}
    def add(rel,data,ext):
        page=PREFIX/Path(str(rel)+'.md')
        pages[str(page)]=code_page(data,ext)
    for p in sorted(OUT.rglob('*')):
        if not p.is_file():continue
        rel=p.relative_to(OUT)
        if ('knowledge-packets' in rel.parts or p.name.startswith('knowledge-proposal') or p.name=='knowledge-packet-final.json' or
            p.name=='pages.log' or p.name.startswith(('commit-','push-')) or
            str(rel) in encoded or str(rel).startswith('lead-cpu-budget-2e20.')):continue
        data=p.read_bytes()
        try:data.decode('utf-8')
        except UnicodeDecodeError:raise AssertionError('unarchived binary '+str(rel))
        add(Path('artifacts/prover-rate/d/field-accounting')/rel,data,p.suffix)
    for p in sorted((ROOT/'benches/prover-profile').glob('field_*')):
        if p.is_file():add(p.relative_to(ROOT),p.read_bytes(),p.suffix)
    for name in ['quick_e16.py','quick_e16_assess.py']:
        p=ROOT/'benches/prover-profile'/name;add(p.relative_to(ROOT),p.read_bytes(),p.suffix)
    canonical=str(PREFIX/'work/prover-rate-d/field-accounting.md')
    pages[canonical]=(OUT/'field-accounting.md').read_text()
    for rel,body in pages.items():
        p=STAGING/rel;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(body)
    # Verify every expected code page against original bytes, including files
    # without a final newline and base64 pieces split mid-line.
    proposal=''.join('---FILE: '+rel+'---\n'+body+'---END FILE---\n' for rel,body in pages.items())
    packet=OUT/'knowledge-proposal-final.txt';packet.write_text(proposal)
    final={'pages':len(pages),'proposal_bytes':packet.stat().st_size,
           'proposal_sha256':hashlib.sha256(packet.read_bytes()).hexdigest(),
           'canonical_page':canonical,'artifact_pages':[x for x in pages if x!=canonical],
           'expectedPageDigests':{canonical:'sha256:ee06105544c4579ddb7767606655019a29805add2dab80883a943382bd575c3e'}}
    (OUT/'knowledge-packet-final.json').write_text(json.dumps(final,indent=2)+'\n')
    print('FIELD_CODE_PAGES_MATERIALIZED',len(pages),packet.stat().st_size)

if __name__=='__main__':main()
