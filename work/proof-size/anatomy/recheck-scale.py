#!/usr/bin/env python3
"""Recompute the fresh e20 byte ledger from immutable git input bytes."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

REV='49795c7c7994bb468074471096fdff4d82fe56b2'
URL='https://github.com/tangle-discovery/magnetar-rust.git'


def main():
    code=Path(sys.argv[2]).read_text().split('```python\n',1)[1].rsplit('```',1)[0]
    ns={'__name__':'scale_byte_parser'}
    exec(compile(code,sys.argv[2],'exec'),ns)
    with tempfile.TemporaryDirectory(prefix='anatomy-scale-',dir='.') as tmp:
        repo=Path('repo')
        cp=subprocess.run(['git','-C',str(repo),'cat-file','-e',REV],capture_output=True)
        if cp.returncode:
            repo=Path(tmp)/'repo'
            subprocess.run(['git','init','-q',str(repo)],check=True)
            subprocess.run(['git','-C',str(repo),'fetch','-q','--depth=1',URL,REV],check=True)
        def blob(name):
            path='work/proof-size/anatomy/artifacts/fresh-e20/'+name
            return subprocess.check_output(['git','-C',str(repo),'show',REV+':'+path])
        proof,vk=blob('proof.bin'),blob('vk.bin')
        public=json.loads(blob('public.json'))
        if hashlib.sha256(proof).hexdigest()!='7eb043514b6f33c43a4637e7be142ebf758b896df18bacc0eceb492c8cd8cc37':
            raise RuntimeError('proof digest mismatch')
        n=len(bytes.fromhex(public['output']))
        ledger=ns['parse'](proof,vk,n)
        if ledger['categorized_bytes']!=958808 or ledger['serialized_bytes']!=958808:
            raise RuntimeError('byte accounting mismatch')
        if ledger['sections'][-1]['bytes']!=595112 or ledger['retired']!=732652 or ledger['padded_T']!=1048576:
            raise RuntimeError('shape mismatch')
        scenarios=ns['scenarios'](proof,vk,n)
        if scenarios['rejected']!=2226:
            raise RuntimeError('scenario coverage mismatch')
        print('ANATOMY_SCALE_RECHECK_PASS bytes=958808 mosaic=595112 malformed=2226')


if __name__=='__main__':
    main()
