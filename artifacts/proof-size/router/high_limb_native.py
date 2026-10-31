#!/usr/bin/env python3
"""Native coordinated-high-limb controls on an already measured C3 proof."""
import hashlib,json,pathlib,struct,subprocess
root=pathlib.Path(__file__).resolve().parents[3]
fixture=root/'artifacts/proof-size/router/after'
binary=root/'target/release/magnetar-verify'
original=(fixture/'proof.bin').read_bytes()
pos=16;spans=[]
while pos<len(original):
    n=struct.unpack_from('<I',original,pos)[0];spans.append((pos+4,pos+4+n));pos+=4+n
assert pos==len(original) and len(spans)==10
state=spans[5][0]
assert struct.unpack_from('<I',original,state)[0]==1
old=state+8
nr=struct.unpack_from('<I',original,old)[0]
bits=old+4+64*nr+4
assert struct.unpack_from('<I',original,bits-4)[0]==33
rows=[]
for name,changes in [
 ('state-coordinated-high-limbs',[(bits+16,2),(bits+32+16,1)]),
 ('shift-output-high-limb',[(spans[6][0]+16,1)]),
 ('store-round-high-limb',[(spans[7][0]+8+16,1)]),
 ('state-round-high-limb',[(old+4+16,1)]),
]:
    data=bytearray(original)
    for off,mask in changes:data[off]^=mask
    path=fixture/(name+'.bin');path.write_bytes(data)
    argv=[str(binary),'--vk',str(fixture/'vk.bin'),'--cycles','4096','--proof',str(path),'--public',str(fixture/'public.json')]
    p=subprocess.run(argv,cwd=fixture,capture_output=True)
    row={'name':name,'offsets':changes,'argv':argv,'exit':p.returncode,'stderr':p.stderr.decode(errors='replace'),'proof_sha256':hashlib.sha256(data).hexdigest()}
    rows.append(row)
    assert p.returncode!=0, name+' ACCEPTED'
result={'source':subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip(),'verifier_sha256':hashlib.sha256(binary.read_bytes()).hexdigest(),'honest_proof_sha256':hashlib.sha256(original).hexdigest(),'controls':rows}
(root/'artifacts/proof-size/router/high-limb-native.json').write_text(json.dumps(result,indent=2)+'\n')
print('ROUTER_HIGH_LIMB_NATIVE_PASS 4 rejected')
