#!/usr/bin/env python3
"""Restore a native evidence archive from Knowledge one-fence artifact pages."""
import argparse
import base64
import hashlib
import io
import json
from pathlib import Path
import re
import tarfile


def body(path):
    text=Path(path).read_text()
    matches=re.findall(r'^```[^\n]*\n(.*?)^```\s*$',text,re.M|re.S)
    if len(matches)!=1:raise ValueError(f'expected exactly one fenced file: {path}')
    return matches[0].strip()


def restore(artifacts,manifest,destination):
    artifacts=Path(artifacts);destination=Path(destination)
    m=json.loads(body(artifacts/(manifest+'.json.md')))
    b=base64.b64decode(''.join(body(artifacts/(p+'.md')) for p in m['chunks']),validate=True)
    if len(b)!=m['bytes'] or hashlib.sha256(b).hexdigest()!=m['sha256']:
        raise ValueError('archive integrity mismatch')
    with tarfile.open(fileobj=io.BytesIO(b),mode='r:gz') as t:
        # Archive carries data/executables but never symlinks or absolute paths.
        for entry in t.getmembers():
            p=Path(entry.name)
            if p.is_absolute() or '..' in p.parts or not(entry.isdir() or entry.isfile()):
                raise ValueError('unsafe archive member: '+entry.name)
        t.extractall(destination,filter='data')
    print('ARCHIVE_SHA256_OK '+m['sha256'])


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('artifacts');p.add_argument('manifest');p.add_argument('destination')
    a=p.parse_args();restore(a.artifacts,a.manifest,a.destination)
