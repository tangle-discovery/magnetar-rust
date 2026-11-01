#!/usr/bin/env python3
"""Publish exact owned files as fenced Knowledge pages. No credential files."""
import argparse
import base64
import gzip
import hashlib
import json
from pathlib import Path
import textwrap
from runtime_client import call

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
PREFIX='pages/magnetar-rust-sandbox/'


def page(path):
    path=path.resolve()
    data=path.read_bytes()
    rel=path.relative_to(ROOT).as_posix()
    try:
        text=data.decode('utf-8')
        if '\0' in text:raise UnicodeError()
        lang=path.suffix.lstrip('.') or 'text'
        content=text
        encoding='utf-8'
    except UnicodeError:
        content='\n'.join(textwrap.wrap(base64.b64encode(gzip.compress(data,mtime=0)).decode(),100))
        lang='base64';encoding='gzip+base64'
    fence='`'*max(3,max((len(x) for x in __import__('re').findall(r'`+',content)),default=0)+1)
    return PREFIX+rel+'.md', ('---\nkind: evidence\nfile_encoding: '+encoding+'\nfile_sha256: '+hashlib.sha256(data).hexdigest()+
        '\nfile_bytes: '+str(len(data))+'\nfile_executable: '+str(bool(path.stat().st_mode&0o111)).lower()+
        '\n---\n'+fence+lang+'\n'+content+('' if content.endswith('\n') else '\n')+fence+'\n')


def main():
    ap=argparse.ArgumentParser();ap.add_argument('--initial',action='store_true');args=ap.parse_args()
    report=ROOT/'pages/magnetar-rust-sandbox/work/verify-growth/b-ladder.md'
    files=[HERE/n for n in ['native-receipt.json','freeze.json','first-small.json','measurement.json',
           'commands.partial.json','measure.py','run_small.py','landlock.c','runtime_client.py','publish.py',
           'f1b9-build.log','read-denial-canary.log','changed-encoded-request-and-flag.log']]
    blocks=[(PREFIX+'work/verify-growth/b-ladder.md',report.read_text())]
    blocks.extend(page(p) for p in files if p.exists())
    proposal='\n'.join('---FILE: '+p+'---\n'+s+'---END FILE---' for p,s in blocks)
    # First call only creates new paths. Updates must read each page's digest.
    result=call('knowledge_record',{'proposal':proposal})
    (HERE/'initial-knowledge-record.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result))


if __name__=='__main__':main()
