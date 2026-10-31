#!/usr/bin/env python3
"""Bind native proof bytes to exact binaries, source, guest and input."""
import hashlib,json,os,pathlib,subprocess,sys,time,platform
root=pathlib.Path(__file__).resolve().parents[3]
phase=sys.argv[1]
out=root/'artifacts/proof-size/router'/phase
out.mkdir(parents=True,exist_ok=True)
h=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
seed=out/'seed.bin';seed.write_bytes(bytes(32))
binroot=root/'target/release'
commands=[['magnetar-preprocess','--program',str(root/'guests/fibonacci.elf'),'--vk',str(out/'vk.bin')],['magnetar-prove','--program',str(root/'guests/fibonacci.elf'),'--input',str(seed),'--cycles','4096','--proof',str(out/'proof.bin'),'--public',str(out/'public.json')],['magnetar-verify','--vk',str(out/'vk.bin'),'--cycles','4096','--proof',str(out/'proof.bin'),'--public',str(out/'public.json')]]
receipt={'phase':phase,'source':subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip(),'dirty':subprocess.check_output(['git','status','--short'],cwd=root,text=True),'guest_sha256':h(root/'guests/fibonacci.elf'),'seed_sha256':h(seed),'cycles_argument':4096,'machine':platform.uname()._asdict(),'binaries':{x[0]:h(binroot/x[0]) for x in commands},'commands':[]}
for cmd in commands:
    argv=[str(binroot/cmd[0]),*cmd[1:]];t=time.time();p=subprocess.run(argv,cwd=root,env={**os.environ,'MAGNETAR_THREADS':'4'},capture_output=True)
    (out/(cmd[0]+'.stdout')).write_bytes(p.stdout);(out/(cmd[0]+'.stderr')).write_bytes(p.stderr)
    receipt['commands'].append({'argv':argv,'exit':p.returncode,'wall_s':time.time()-t})
    if p.returncode:break
if (out/'proof.bin').exists():
    data=(out/'proof.bin').read_bytes();off=16;sections={}
    for name in ['vs','regs','ram','tape','scan','state','shift','store','shout','mosaic','output']:
        if off+4>len(data):break
        n=int.from_bytes(data[off:off+4],'little');off+=4;sections[name]=n;off+=n
    receipt.update(proof_bytes=len(data),proof_sha256=h(out/'proof.bin'),sections=sections,log_t=int.from_bytes(data[8:12],'little'),retired=int.from_bytes(data[12:16],'little'),parsed_end=off)
(out/'receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
print(json.dumps(receipt,indent=2))
sys.exit(0 if all(c['exit']==0 for c in receipt['commands']) and len(receipt['commands'])==3 else 1)
