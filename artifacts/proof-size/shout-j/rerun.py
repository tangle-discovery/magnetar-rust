#!/usr/bin/env python3
"""Rebuild the two isolated refs and rerun only local defensive controls."""
import json, os, pathlib, shutil, subprocess
BASE='45a8a1bee89840bc8cd7dff1facc6e694cf45b65'
REPAIR='416b8545635ec6f1584d1d2d4b94ea11ac4beac0'
workspace=pathlib.Path.cwd()
work=workspace/'artifacts/proof-size/shout-j/isolated-rerun'
clone=work/'repo'
work.mkdir(parents=True,exist_ok=True)
source=str(workspace/'repo') if (workspace/'repo/.git').exists() else 'https://github.com/tangle-discovery/magnetar-rust.git'
env=dict(os.environ,RUSTC_WRAPPER='')
def run(argv,cwd,log):
    p=subprocess.run(argv,cwd=cwd,env=env,capture_output=True,text=True)
    (work/(log+'.log')).write_text(p.stdout+p.stderr)
    assert p.returncode==0,(argv,p.returncode,(p.stdout+p.stderr)[-3000:])
    return p.stdout+p.stderr
if not clone.exists(): run(['git','clone','--no-checkout',source,str(clone)],workspace,'clone')
if source.startswith('https:'):
    run(['git','fetch','origin','+refs/disco/magnetar-rust-sandbox-20261031j/*:refs/disco/magnetar-rust-sandbox-20261031j/*'],clone,'fetch')
receipts={}
for label,commit,filter_,expected in [('baseline',BASE,'shout_j_legacy_multihot','LEGACY_GAP:'),('repaired',REPAIR,'shout_j_','SHOUT_EXACT_ONE_CONTROLS_PASS')]:
    run(['git','checkout','--detach',commit],clone,label+'-checkout')
    run(['cargo','build','--release','--offline','--locked'],clone,label+'-build')
    text=run(['cargo','test','--release','--offline','--locked','-p','mprove','--lib',filter_,'--','--nocapture'],clone,label+'-tests')
    assert expected in text
    text=run(['python3','artifacts/proof-size/shout-j/native_controls.py','isolated-'+label],clone,label+'-native')
    assert 'HONEST_ACCEPT_MODIFIED_REJECT' in text
    r=json.loads((clone/'artifacts/proof-size/shout-j'/('isolated-'+label)/'receipt.json').read_text())
    assert r['source']==commit and not r['worktree_dirty']
    receipts[label]=r
assert receipts['baseline']['proof_bytes']==462812
assert receipts['repaired']['proof_bytes']==457188
assert receipts['baseline']['sections'][8]['bytes']==9796
assert receipts['repaired']['sections'][8]['bytes']==4172
assert [x['bytes'] for i,x in enumerate(receipts['baseline']['sections']) if i!=8]==[x['bytes'] for i,x in enumerate(receipts['repaired']['sections']) if i!=8]
(work/'receipt.json').write_text(json.dumps(receipts,indent=2)+'\n')
print('SHOUT_J_REPAIR_REPRODUCED baseline=462812/9796 repaired=457188/4172 delta=-5624')
