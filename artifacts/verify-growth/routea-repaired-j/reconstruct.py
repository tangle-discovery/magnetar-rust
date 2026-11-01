#!/usr/bin/env python3
"""Reconstruct exact archived evidence from one-fence Knowledge code pages."""
import argparse
import base64
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile

PREFIX='pages/magnetar-rust-sandbox/artifacts/verify-growth/routea-repaired-j/'


def unfence(path,lang):
    text=path.read_text()
    assert text.count('```')==2,path
    return text.split('```'+lang+'\n',1)[1].rsplit('```',1)[0].strip()


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--store-root',type=Path,default=Path.cwd())
    p.add_argument('--out',type=Path,required=True)
    a=p.parse_args()
    index=json.loads(unfence(a.store_root/(PREFIX+'final-evidence-index.json.md'),'json'))
    chunks=[]
    for row in index['parts']:
        raw=base64.b64decode(unfence(a.store_root/row['page'],'base64'),validate=True)
        assert len(raw)==row['bytes'] and hashlib.sha256(raw).hexdigest()==row['sha256']
        chunks.append(raw)
    archive=b''.join(chunks)
    assert len(archive)==index['bytes'] and hashlib.sha256(archive).hexdigest()==index['sha256']
    a.out.mkdir(parents=True,exist_ok=False)
    with tarfile.open(fileobj=io.BytesIO(archive),mode='r:xz') as tar:
        for member in tar.getmembers():
            assert not member.name.startswith('/') and '..' not in Path(member.name).parts
            assert member.isfile() or member.isdir()
        tar.extractall(a.out,filter='data')
    receipt=json.loads((a.out/'evidence/recovery/pair.json').read_text())
    native=a.out/'native/magnetar-verify'
    assert hashlib.sha256(native.read_bytes()).hexdigest()==receipt['hashes']['target/release/magnetar-verify']
    subprocess.run([sys.executable,str(a.out/'evidence/capsule-replay.py'),str(a.out)],check=True)
    subprocess.run([sys.executable,str(a.out/'evidence/assess.py'),'--calibrate','--require-pair'],check=True)
    print('REPAIRED_CAPSULE_RECONSTRUCTED_AND_REPLAYED')


if __name__=='__main__':main()
