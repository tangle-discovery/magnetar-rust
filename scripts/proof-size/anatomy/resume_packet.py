#!/usr/bin/env python3
"""Pack/unpack new anatomy evidence as bounded, hash-checked Knowledge pages.

pack reads the explicit file list on stdin; unpack reads every packet page
named on argv and reconstructs files under --root without executing them.
"""
import argparse
import base64
import gzip
import hashlib
import json
from pathlib import Path
import sys

PREFIX = 'scripts/proof-size/anatomy/'


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('mode', choices=['pack','unpack'])
    ap.add_argument('pages', nargs='*', type=Path)
    ap.add_argument('--root', type=Path, default=Path('.'))
    a = ap.parse_args()
    root = a.root.resolve()
    if a.mode == 'pack':
        entries=[]
        for name in json.load(sys.stdin):
            assert name.startswith(PREFIX) and '..' not in Path(name).parts
            data=(root/name).read_bytes()
            entries.append(dict(path=name,bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),
                                gzip_base64=base64.b64encode(gzip.compress(data,mtime=0)).decode()))
        blob=json.dumps(dict(schema='anatomy-resume-packet-v1',files=entries),sort_keys=True,separators=(',',':')).encode()
        encoded=base64.b64encode(gzip.compress(blob,mtime=0)).decode()
        chunks=[encoded[i:i+60000] for i in range(0,len(encoded),60000)]
        for i,s in enumerate(chunks):
            part=dict(part=i,parts=len(chunks),archive_sha256=hashlib.sha256(blob).hexdigest(),data=s)
            path=root/PREFIX/('artifacts/resume-packet-'+str(i).zfill(3)+'.json.md')
            path.write_text('---\nkind: evidence\n---\n```json\n'+json.dumps(part,separators=(',',':'))+'\n```\n')
        print('RESUME PACKET CREATED parts='+str(len(chunks))+' files='+str(len(entries)))
    else:
        parts=[]
        for page in a.pages:
            text=page.read_text()
            assert text.count('```json\n')==1
            parts.append(json.loads(text.split('```json\n')[1].split('\n```')[0]))
        parts.sort(key=lambda p:p['part'])
        assert [p['part'] for p in parts]==list(range(len(parts)))
        assert all(p['parts']==len(parts) and p['archive_sha256']==parts[0]['archive_sha256'] for p in parts)
        blob=gzip.decompress(base64.b64decode(''.join(p['data'] for p in parts),validate=True))
        assert hashlib.sha256(blob).hexdigest()==parts[0]['archive_sha256']
        packet=json.loads(blob)
        assert packet['schema']=='anatomy-resume-packet-v1'
        for f in packet['files']:
            name=f['path']; assert name.startswith(PREFIX) and '..' not in Path(name).parts
            p=root/name; assert p.resolve().is_relative_to(root)
            data=gzip.decompress(base64.b64decode(f['gzip_base64'],validate=True))
            assert len(data)==f['bytes'] and hashlib.sha256(data).hexdigest()==f['sha256']
            p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data)
        print('RESUME PACKET HASH REPLAY PASS files='+str(len(packet['files'])))


if __name__=='__main__':
    main()
