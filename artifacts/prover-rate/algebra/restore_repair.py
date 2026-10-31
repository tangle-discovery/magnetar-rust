#!/usr/bin/env python3
"""Restore and hash-check the published C3 evidence bundle or its code pages."""
import argparse, base64, hashlib, io, json, tarfile
from pathlib import Path

def read_payload(path):
    if not path.exists(): path=Path(str(path)+'.md')
    raw=path.read_bytes()
    if raw.startswith(b'```'):
        lines=raw.decode().splitlines()
        end=next(i for i in range(1,len(lines)) if lines[i]=='```')
        raw=('\n'.join(lines[1:end])+'\n').encode()
    return raw

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--parts-dir',type=Path,required=True)
    ap.add_argument('--out',type=Path,required=True)
    args=ap.parse_args()
    manifest=json.loads(read_payload(args.parts_dir/'manifest.json'))
    encoded=[]
    for part in manifest['parts']:
        raw=read_payload(args.parts_dir/part['name'])
        if len(raw)!=part['bytes'] or hashlib.sha256(raw).hexdigest()!=part['sha256']:
            raise ValueError('part digest mismatch '+part['name'])
        encoded.append(raw.strip())
    archive=base64.b64decode(b''.join(encoded),validate=True)
    if len(archive)!=manifest['archive_bytes'] or hashlib.sha256(archive).hexdigest()!=manifest['archive_sha256']:
        raise ValueError('archive digest mismatch')
    dest=args.out.resolve();dest.mkdir(parents=True,exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(archive),mode='r:gz') as tf:
        for member in tf.getmembers():
            target=(dest/member.name).resolve()
            if dest not in target.parents or not member.isfile():
                raise ValueError('unsafe archive member '+member.name)
        tf.extractall(dest,filter='data')
    base=dest/'artifacts/prover-rate/algebra'
    for name in ['repair-cli','repair-cli-empty']:
        receipt=json.loads((base/name/'receipt.json').read_text())
        if hashlib.sha256((base/name/'proof.bin').read_bytes()).hexdigest()!=receipt['proof_sha256']:
            raise ValueError('proof digest mismatch '+name)
    print('REPAIR_BUNDLE_RESTORED honest_proofs=2 source='+manifest['source_code_commit'])

if __name__=='__main__': main()
