#!/usr/bin/env python3
"""Freeze the tested root patch and exact complete source files, not a sketch."""
from pathlib import Path
import hashlib,json,shutil,subprocess
ROOT=Path(__file__).resolve().parents[4]
OUT=ROOT/'artifacts/prover-rate/b/virtual'
TREE=ROOT.parent/'validation-virtual'
def git(*args,ok=(0,)):
    r=subprocess.run(['git','-C',str(TREE),*args],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    assert r.returncode in ok,r.stderr.decode();return r.stdout
tracked=git('diff','--name-only','HEAD').decode().splitlines()
new=git('ls-files','--others','--exclude-standard').decode().splitlines()
files=sorted(set(tracked+new))
patch=git('diff','--binary','HEAD')
for rel in new:patch+=git('diff','--no-index','--','/dev/null',rel,ok=(0,1))
(OUT/'integration.patch').write_bytes(patch)
sources={}
for rel in files:
    p=TREE/rel
    if not p.is_file():continue
    q=OUT/'code'/rel;q.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(p,q)
    sources[rel]={'sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'bytes':p.stat().st_size}
for rel in ['crates/mprove/src/virtual_queue.rs','crates/mprove/src/virtual_discharge.rs',
            'crates/mprove/src/virtual_pullback.rs','crates/mprove/src/memwire256.rs',
            'crates/mprove/src/memwire_stages256.rs','crates/mprove/src/lib.rs']:
    p=ROOT/rel;q=OUT/'code'/rel;q.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(p,q)
    sources[rel]={'sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'bytes':p.stat().st_size}
receipt={'status':'checked integration artifact, root alone applies',
         'patch_base':git('rev-parse','HEAD').decode().strip(),
         'canonical_joint_source':'02f274e1df31ea12564da80c41e1b078440b2a51',
         'patch_sha256':hashlib.sha256(patch).hexdigest(),'sources':sources,
         'security_bits':0,'full_ni_bound':'UNKNOWN',
         'binaries':{p.name:hashlib.sha256(p.read_bytes()).hexdigest()for p in (ROOT.parent/'virtual-target/release').glob('magnetar-*')if p.is_file() and p.suffix!='.d'}}
(OUT/'integration-source.json').write_text(json.dumps(receipt,indent=2)+'\n')
assert hashlib.sha256((ROOT/'crates/mprove/src/c3.rs').read_bytes()).hexdigest()==(OUT/'c3-original.sha256').read_text().strip()
print('FROZEN_INTEGRATION_PATCH',len(patch),'bytes; production C3 unchanged')
