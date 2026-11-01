#!/usr/bin/env python3
"""Prepare one exact nonbinary Knowledge proposal; do not replay a pending write."""
from pathlib import Path
import hashlib,json,re,subprocess
R=Path(__file__).resolve().parents[2];A=R/'artifacts/ram-address-d';source='2bffde58b6e330266dd2cb6ede39ae9fa2a0bef2';prefix='pages/magnetar-rust-sandbox/artifacts/ram-address-d/checked-2bff/'
blocks=[];expected={};index=[]
def add(path,body,digest=None):
    assert '\n---END FILE---\n' not in body
    blocks.append('---FILE: '+path+'---\n'+body.rstrip('\n')+'\n---END FILE---');expected[path]=digest;index.append({'path':path,'bytes':len(body.encode()),'sha256':hashlib.sha256(body.encode()).hexdigest()})
def code(rel,target):
    path=R/rel;data=path.read_text();h=hashlib.sha256(path.read_bytes()).hexdigest();lang={'.rs':'rust','.py':'python','.json':'json','.patch':'diff','.jsonl':'jsonl'}.get(path.suffix,'text')
    fence='`'*max(3,1+max([len(x) for x in re.findall(r'`+',data)]+[0]))
    body=f'---\nkind: evidence\nsource_commit: "{source}"\nrepository_path: "{rel}"\nsha256: "{h}"\n---\n# {rel}\n\n'+fence+lang+'\n'+data+('' if data.endswith('\n') else '\n')+fence+'\n'
    add(target,body)
files=subprocess.check_output(['git','diff','--name-only','bf01850d',source,'--','crates','guests','scripts/check-current-binding.rs'],cwd=R,text=True).splitlines()
shared={'crates/mprove/src/c3.rs','crates/mprove/src/pcs.rs','crates/mprove/src/pcs/total/tests.rs','crates/mprove/src/protocol3.rs','crates/mprove/src/wire.rs','scripts/check-current-binding.rs'}
# Root-owned integration is delivered only as the narrow reviewed patch.
files=[p for p in files if p not in shared]
for rel in files:code(rel,prefix+'source/'+rel+'.md')
artifacts=['account.py','cost.py','reference.py','scenarios.py','checked-summary.json','checked-geometry-native.jsonl','checked-layout-native.jsonl','final-workspace-tests.log','clean-offline-build.log','clean-native-receipt.json','cost-probe/receipt.json','root-bf-scenarios/receipt.json','checked-scenarios/receipt.json','checked-reference/receipt.json','checked-native-gates/gates-receipt.json','checked-native-gates/gate-1.log','checked-native-gates/gate-2.log','checked-native-gates/fips.json','checked-native-gates/current-binding/receipt.json','root-integration.patch','memory-source.patch','publication-state.json','own-profile-provenance.json','account.log']
for rel in artifacts:code('artifacts/ram-address-d/'+rel,prefix+rel+'.md')
work=(R/'work/ram-address-d.md').read_text();work=re.sub(r'\]\(\.\./artifacts/ram-address-d/([^\)]+)\)',r'](../artifacts/ram-address-d/checked-2bff/\1.md)',work)
add('pages/magnetar-rust-sandbox/work/ram-address-d.md',work,'sha256:d68c9bb2c8ed17c4d75f65130f308e2533b4dcccb29592f407daeb6872d0503e')
add(prefix+'rebuild.md','---\nkind: process\n---\n'+(A/'rebuild.md').read_text())
summary='''---
kind: check
---
# Checked full32 RAM proposal:2bffde58

Source2bffde58 on restricted worker sandbox-42b839020e3e retains root bf01850d terminal-v5 joint PCS. It repairs all29 real word-address bits, separates inactive word2^29 from address0, authenticates padding/sentinel against execution columns, and reduces compact sparse initial addresses/values to trusted cm_RAM0. Out-of-range effective addresses fault and their upper32 bits are constrained; the key stays155 bytes.

585 workspace tests, offline release/selfcheck/binding/FIPS and a fresh-checkout build pass. Four high-address honest cases agree with QEMU/model and reject16 changed-proof/output/key/request controls.48 current-guest QEMU/model/native comparisons pass. Native proofs pass14 cases (13 delivered guests plus high-code); existing Keccak4759/Merkle32653 instruction gates remain open at4096.

The matched top-word proof grows478140->523164 bytes (+45024: RAM36608, joint PCS8416). At2^20 rows address tables fall384->256MiB. Allowed source-degree RAM budget is5120/2^256+192/(2^256-2), conditional;13156 supported parameter triples retain149 queries at1/8 rate, at most six joint partial levels (~121.096 conditional query bits). These are not full-system security bits: established0,target120.

Root owns adoption and consumer/C3/PCS/VK/domain integration. All inherited extraction/NI/virtual/ISA gaps remain. Dense initializer extremes and paper-scale new-source performance are unmeasured. Raw binary archives are deferred. Full source files, narrow root patch, exact receipts and rerun instructions accompany this page. No release or promotion was made.
'''
add('pages/magnetar-rust-sandbox/work/ram-address-d-checked-2bff.md',summary)
args={'expectedPageDigests':expected,'proposal':'\n'.join(blocks)+'\n'}
(A/'knowledge-final-proposal.json').write_text(json.dumps(args,ensure_ascii=True)+'\n');(A/'knowledge-final-index.json').write_text(json.dumps(index,indent=2)+'\n')
print(json.dumps({'pages':len(index),'bytes':(A/'knowledge-final-proposal.json').stat().st_size,'source_pages':len(files),'proposal_sha256':hashlib.sha256((A/'knowledge-final-proposal.json').read_bytes()).hexdigest()}))
