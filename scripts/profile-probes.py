#!/usr/bin/env python3
"""Fresh native honest/adversarial probes on a completed profile artifact.

Runs verifier from a directory containing only key/proof/public. This is an
isolated working directory, NOT a filesystem jail; the root owns the real gate.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--bin',required=True);p.add_argument('--proof',required=True)
p.add_argument('--public',required=True);p.add_argument('--program',required=True)
p.add_argument('--other-program',required=True);p.add_argument('--cycles',type=int,required=True)
p.add_argument('--out',required=True)
a=p.parse_args();binary=Path(a.bin).resolve();out=Path(a.out).resolve();out.mkdir(parents=True,exist_ok=False)
rows=[]
def run(label,argv,expected,cwd=None):
    start=time.monotonic();r=subprocess.run(list(map(str,argv)),cwd=cwd,capture_output=True,text=True)
    rows.append(dict(label=label,argv=list(map(str,argv)),returncode=r.returncode,
                     wall_s=time.monotonic()-start,stdout=r.stdout,stderr=r.stderr,
                     expected_accept=expected,passed=(r.returncode==0)==expected))
    (out/'probes.json').write_text(json.dumps(rows,indent=2)+'\n')
    assert rows[-1]['passed'],label

run('preprocess',[binary/'magnetar-preprocess','--program',Path(a.program).resolve(),'--vk',out/'vk.bin'],True)
run('preprocess-other',[binary/'magnetar-preprocess','--program',Path(a.other_program).resolve(),'--vk',out/'other-vk.bin'],True)
assert (out/'vk.bin').read_bytes() != (out/'other-vk.bin').read_bytes()
assert (out/'vk.bin').stat().st_size <= 4096
with tempfile.TemporaryDirectory(dir=out) as tmp:
    work=Path(tmp)
    shutil.copy(out/'vk.bin',work/'vk.bin');shutil.copy(a.proof,work/'proof.bin');shutil.copy(a.public,work/'public.json')
    base=[binary/'magnetar-verify','--vk','vk.bin','--cycles',str(a.cycles),'--proof','proof.bin','--public','public.json']
    run('honest',base,True,work)
    proof=(work/'proof.bin').read_bytes()
    public=json.loads((work/'public.json').read_text())
    for i,pos in enumerate(sorted(set([0,8,12,len(proof)-1]+[len(proof)*i//16 for i in range(16)]))):
        bad=bytearray(proof);bad[pos]^=1;(work/'proof.bin').write_bytes(bad)
        run('flip-byte-'+str(pos),base,False,work)
        rows[-1]['proof_sha256']=hashlib.sha256(bad).hexdigest()
    (work/'proof.bin').write_bytes(proof)
    for field in ['output','input']:
        bad=dict(public);data=bytearray.fromhex(bad[field]);assert data;data[0]^=1;bad[field]=data.hex()
        (work/'public.json').write_text(json.dumps(bad)+'\n');run('tamper-'+field,base,False,work)
    (work/'public.json').write_text(json.dumps(public)+'\n')
    shutil.copy(out/'other-vk.bin',work/'vk.bin');run('cross-key',base,False,work)
(out/'probes.json').write_text(json.dumps(rows,indent=2)+'\n')
print('PROBES PASS',len(rows),'commands; honest accepted; corruptions rejected')
