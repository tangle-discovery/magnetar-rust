#!/usr/bin/env python3
"""Reconstruct the assessor's inputs from the three published JSON packets."""
import argparse
import base64
import gzip
import hashlib
import json
from pathlib import Path

ap=argparse.ArgumentParser(description=__doc__)
ap.add_argument('--packets',type=Path,default=Path(__file__).resolve().parent/'evidence')
ap.add_argument('--destination',type=Path,required=True)
args=ap.parse_args()
dest=args.destination.resolve()


def write(rel,data):
    p=(dest/rel).resolve()
    assert p.is_relative_to(dest),rel
    if p.exists():
        assert p.read_bytes()==data,('existing file differs',p)
        return
    p.parent.mkdir(parents=True,exist_ok=True)
    p.write_bytes(data)


commands=json.loads((args.packets/'native-evidence.json').read_text())['commands']
for row in commands:
    row=dict(row);prefix=row['name']
    for stream in ('stdout','stderr'):
        b=row.pop('native_'+stream).encode()
        assert hashlib.sha256(b).hexdigest()==row[stream+'_sha256']
        write(prefix+'.'+stream,b)
    write(prefix+'.receipt.json',(json.dumps(row,indent=2,allow_nan=False)+'\n').encode())
for item in json.loads((args.packets/'exact-inputs.json').read_text()):
    b=bytes.fromhex(item['hex'])
    assert len(b)==item['bytes'] and hashlib.sha256(b).hexdigest()==item['sha256']
    write(str(Path(item['path']).relative_to('evidence')),b)
for item in json.loads((args.packets/'honest-proofs.json').read_text()):
    b=gzip.decompress(base64.b64decode(item['data']))
    assert len(b)==item['bytes'] and hashlib.sha256(b).hexdigest()==item['sha256']
    rel=Path(item['path']).relative_to('evidence')
    write(str(rel),b)
    for budget in (1,8):write(str(rel.parent/f'p-{budget}.bin'),b)
write('independent-parameters.json',(args.packets/'independent-parameters.json').read_bytes())
print(f'RESTORED_NATIVE_EVIDENCE commands={len(commands)} proofs=2; SHA256 validated')
