#!/usr/bin/env python3
"""Independent native CLI replay; a reproduced cycle defect is not a correctness pass."""
import argparse,hashlib,json,os,pathlib,secrets,subprocess
ROOT=pathlib.Path(__file__).resolve().parents[3]
BASE=pathlib.Path(__file__).resolve().parent
OUT=BASE/'native'
OUT.mkdir(exist_ok=True)
p=argparse.ArgumentParser();p.add_argument('--seed-hex');a=p.parse_args()
seed=bytes.fromhex(a.seed_hex) if a.seed_hex else secrets.token_bytes(32)
assert len(seed)==32
(OUT/'seed.bin').write_bytes(seed)
bin=ROOT/'target/release'
def sha(path): return hashlib.sha256(path.read_bytes()).hexdigest()
commands=[]
def run(argv):
 q=subprocess.run([str(v) for v in argv],cwd=ROOT,text=True,capture_output=True)
 commands.append({'argv':[str(v.relative_to(ROOT)) if isinstance(v,pathlib.Path) and v.is_relative_to(ROOT) else str(v) for v in argv],'exit':q.returncode,'stdout':q.stdout,'stderr':q.stderr})
 return q.returncode
elf=ROOT/'guests/fibonacci.elf'; other=ROOT/'guests/hot-cell-increment.elf'
assert elf.exists() and other.exists()
assert run([bin/'magnetar-preprocess','--program',elf,'--vk',OUT/'vk.bin'])==0
assert run([bin/'magnetar-preprocess','--program',other,'--vk',OUT/'other-vk.bin'])==0
assert run([bin/'magnetar-prove','--program',elf,'--input',OUT/'seed.bin','--cycles','4096','--proof',OUT/'proof.bin','--public',OUT/'public.json'])==0
public=json.loads((OUT/'public.json').read_text())
a0,b,c,d=[int.from_bytes(seed[i:i+8],'little') for i in range(0,32,8)]
x,y=b,c
for _ in range(16+(a0&31)): x,y=y,(x+y)&((1<<64)-1)
assert public['input']==seed.hex() and public['output']==x.to_bytes(8,'little').hex()
def verify(proof='proof.bin',public='public.json',vk='vk.bin',cycles=4096):
 return run([bin/'magnetar-verify','--vk',OUT/vk,'--cycles',str(cycles),'--proof',OUT/proof,'--public',OUT/public])
assert verify()==0
raw=(OUT/'proof.bin').read_bytes();rejects=[]
for at in sorted(set([0,1,8,31,len(raw)//4,len(raw)//2,3*len(raw)//4,len(raw)-1])):
 bad=bytearray(raw);bad[at]^=1;(OUT/'bad-proof.bin').write_bytes(bad)
 ok=verify(proof='bad-proof.bin')!=0;assert ok;rejects.append({'kind':'proof-flip','offset':at,'rejected':ok})
for field in ['input','output']:
 bad=dict(public);v=bytearray.fromhex(bad[field]);v[0]^=1;bad[field]=v.hex();(OUT/'bad-public.json').write_text(json.dumps(bad))
 ok=verify(public='bad-public.json')!=0;assert ok;rejects.append({'kind':field,'rejected':ok})
assert verify(vk='other-vk.bin')!=0;rejects.append({'kind':'cross-key','rejected':True})
cycles={str(n):verify(cycles=n) for n in [0,1,4096,1048576]}
meta={'source':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),'source_crate_diff_from_a19cd9f':subprocess.check_output(['git','diff','a19cd9f','--','crates','Cargo.toml','Cargo.lock','.cargo'],cwd=ROOT,text=True),'sandbox_branch':subprocess.check_output(['git','branch','--show-current'],cwd=ROOT,text=True).strip(),'seed_hex':seed.hex(),'seed_sha256':sha(OUT/'seed.bin'),'program_sha256':sha(elf),'proof_sha256':sha(OUT/'proof.bin'),'proof_bytes':len(raw),'vk_bytes':(OUT/'vk.bin').stat().st_size,'public':public,'binary_sha256':{n:sha(bin/n) for n in ['magnetar-preprocess','magnetar-prove','magnetar-verify']},'honest':True,'rejections':rejects,'cycle_exit':cycles,'cycle_contract':'FAIL' if cycles['1']==0 else 'REJECTION_OBSERVED','commands':commands}
(OUT/'receipt.json').write_text(json.dumps(meta,indent=2)+'\n')
print('PROBE: honest=1 rejections='+str(len(rejects))+' cycle_contract='+meta['cycle_contract'])
