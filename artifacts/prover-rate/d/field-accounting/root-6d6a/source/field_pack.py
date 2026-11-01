#!/usr/bin/env python3
"""Deterministic gzip/base64 pieces and a manifest for binary/large evidence."""
import base64
import gzip
import hashlib
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[2]
OUT=ROOT/'artifacts/prover-rate/d/field-accounting'

def main():
    files=[];seen={}
    encoded=OUT/'encoded'
    if encoded.exists():
        for p in encoded.iterdir():
            if p.is_file():p.unlink()
    for p in sorted(OUT.rglob('*')):
        if not p.is_file() or 'encoded' in p.relative_to(OUT).parts or p.name.startswith('knowledge-') or 'knowledge-packets' in p.parts:continue
        raw=p.read_bytes()
        try:raw.decode('utf-8');binary=False
        except UnicodeDecodeError:binary=True
        if not binary and len(raw)<=400000:continue
        digest=hashlib.sha256(raw).hexdigest()
        if digest in seen:
            zipped,chunks=seen[digest]
        else:
            zipped=gzip.compress(raw,compresslevel=9,mtime=0);b64=base64.encodebytes(zipped)
            name=str(p.relative_to(OUT)).replace('/','__');chunks=[]
            for i,offset in enumerate(range(0,len(b64),240000)):
                rel='encoded/'+name+f'.part{i:03d}.b64';part=OUT/rel;part.parent.mkdir(exist_ok=True)
                part.write_bytes(b64[offset:offset+240000]);chunks.append(rel)
            seen[digest]=(zipped,chunks)
        assert gzip.decompress(base64.decodebytes(b''.join((OUT/x).read_bytes() for x in chunks)))==raw
        files.append({'path':str(p.relative_to(OUT)),'chunks':chunks,'raw_bytes':len(raw),
                      'raw_sha256':hashlib.sha256(raw).hexdigest(),'gzip_sha256':hashlib.sha256(zipped).hexdigest(),
                      'executable':bool(p.stat().st_mode&0o111)})
    (OUT/'encoded/manifest.json').write_text(json.dumps({'format':'gzip-mtime0/base64; concatenated pieces','files':files},indent=2)+'\n')
    print('FIELD_ARCHIVE_ROUNDTRIP_PASS',len(files))

if __name__=='__main__':main()
