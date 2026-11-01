#!/usr/bin/env python3
"""Lossless Knowledge transport for retained native ELF/proof evidence."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import zlib

ap=argparse.ArgumentParser()
ap.add_argument('mode',choices=['pack','unpack'])
ap.add_argument('source',type=Path)
ap.add_argument('destination',type=Path)
a=ap.parse_args()
if a.mode=='pack':
    raw=a.source.read_bytes()
    value=dict(encoding='zlib+base64',source=str(a.source),bytes=len(raw),
        sha256=hashlib.sha256(raw).hexdigest(),data=base64.b64encode(zlib.compress(raw,9)).decode())
    a.destination.write_text(json.dumps(value)+'\n')
else:
    value=json.loads(a.source.read_text());assert value['encoding']=='zlib+base64'
    raw=zlib.decompress(base64.b64decode(value['data'],validate=True))
    assert len(raw)==value['bytes'] and hashlib.sha256(raw).hexdigest()==value['sha256']
    a.destination.write_bytes(raw)
print('NATIVE_PACKET_'+a.mode.upper()+'_PASS')
