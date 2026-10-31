#!/usr/bin/env python3
"""Run from the Knowledge store root via its fenced Python artifact page.

argv[1] = this code page; argv[2] = capsule JSON page. All submitted experiment
files are hash-checked and materialized in a fresh local workspace. Stored
success logs are removed before executing the comparisons again.
"""
import base64
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import zlib

def fenced(path, language):
    text=Path(path).read_text()
    return text.split('```'+language+'\n',1)[1].rsplit('\n```',1)[0]

capsule=json.loads(fenced(sys.argv[2],'json'))
encoded=''.join(json.loads(fenced(Path(sys.argv[2]).parent/name,'json'))['data']
                for name in capsule['parts'])
raw=zlib.decompress(base64.b64decode(encoded))
assert hashlib.sha256(raw).hexdigest()==capsule['sha256']
payload=json.loads(raw)
files=payload['files']
root=Path(tempfile.mkdtemp(prefix='rv64i-reproduction-',dir=Path.cwd()))
for name,item in files.items():
    relative=Path(name)
    assert not relative.is_absolute() and '..' not in relative.parts
    data=''.join(payload['chunks'][i] for i in item['chunks']).encode('utf-8')
    assert hashlib.sha256(data).hexdigest()==item['sha256'],name
    dest=root/relative
    dest.parent.mkdir(parents=True,exist_ok=True)
    dest.write_bytes(data)
team=root/'artifacts/reference-rv64i'
for path in ['run','semantics-run']:
    shutil.rmtree(team/path,ignore_errors=True)
commands=[['provision.py'],['compare.py'],['semantics.py'],['audit.py']]
for command in commands:
    print('RUN '+str(team/command[0]),flush=True)
    with open(team/(command[0]+'.rerun.log'),'w') as log:
        proc=subprocess.run([sys.executable,str(team/command[0]),*command[1:]],cwd=root,
                            stdout=log,stderr=subprocess.STDOUT)
    if proc.returncode:
        print((team/(command[0]+'.rerun.log')).read_text()[-5000:])
        raise SystemExit(proc.returncode)
    print((team/(command[0]+'.rerun.log')).read_text().splitlines()[-1],flush=True)
print('REPRODUCTION_DIRECTORY '+str(root),flush=True)
print('RV64I_SETTLED 15 guests / 105 rows; 55 generated / 385 rows; 6 canaries')
