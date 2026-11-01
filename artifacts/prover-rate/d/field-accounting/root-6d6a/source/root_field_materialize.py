#!/usr/bin/env python3
"""Restore only this checked field packet from one-fence Knowledge pages."""
import argparse
import base64
import gzip
import hashlib
import json
from pathlib import Path
import re
import shutil

def decode(page):
    lines=page.read_text().splitlines(keepends=True)
    start=next(i for i,x in enumerate(lines) if re.match(r'^`{3,}[^`\n]*\n$',x))
    fence=re.match(r'^(`+)',lines[start])[1]
    end=next(i for i in range(start+1,len(lines)) if lines[i].strip()==fence)
    header=''.join(lines[:start]);raw=''.join(lines[start+1:end]).encode()
    if 'file_trailing_newline: false' in header:raw=raw[:-1]
    digest=re.search(r'^file_sha256: ([0-9a-f]{64})$',header,re.M)[1]
    assert hashlib.sha256(raw).hexdigest()==digest
    return raw
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--pages',type=Path,required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    data=lambda name:decode(a.pages/(name+'.md'))
    dest=a.out/'artifacts/prover-rate/d/field-accounting/root-6d6a';dest.mkdir(parents=True,exist_ok=False)
    for row in json.loads(data('page-index.json'))['files']:
        raw=data(row['raw_path']);assert hashlib.sha256(raw).hexdigest()==row['sha256']
        path=dest/row['raw_path'];path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
    manifest=json.loads((dest/'encoded/manifest.json').read_text())
    for row in manifest['files']:
        zipped=base64.decodebytes(b''.join((dest/x).read_bytes() for x in row['chunks']))
        assert hashlib.sha256(zipped).hexdigest()==row['gzip_sha256']
        raw=gzip.decompress(zipped);assert hashlib.sha256(raw).hexdigest()==row['raw_sha256']
        path=dest/row['path'];path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
        if row['executable']:path.chmod(0o700)
    benches=a.out/'benches/prover-profile';benches.mkdir(parents=True)
    for source in (dest/'source').glob('*'):shutil.copyfile(source,benches/source.name)
    print('ROOT_FIELD_CODE_PAGES_MATERIALIZED')

if __name__=='__main__':main()
