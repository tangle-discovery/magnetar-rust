#!/usr/bin/env python3
"""Bind exact native proof bytes and serialized section sizes to source/workload."""
import argparse, hashlib, json, os, pathlib, platform, struct, subprocess, time
p=argparse.ArgumentParser();p.add_argument('--repo',required=True);p.add_argument('--out',required=True);p.add_argument('--cycles',type=int,default=4096)
a=p.parse_args();repo=pathlib.Path(a.repo).resolve();out=pathlib.Path(a.out).resolve();out.mkdir(parents=True,exist_ok=True)
def digest(p):return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
def run(argv,cwd):
    start=time.monotonic();r=subprocess.run([str(x) for x in argv],cwd=cwd,capture_output=True)
    result={'argv':[str(x) for x in argv],'cwd':str(cwd),'exit':r.returncode,'elapsed_s':time.monotonic()-start,'stdout':r.stdout.decode(errors='replace'),'stderr':r.stderr.decode(errors='replace')}
    return result
source=subprocess.check_output(['git','rev-parse','HEAD'],cwd=repo,text=True).strip()
diff=subprocess.check_output(['git','diff','--binary','HEAD'],cwd=repo)
files=subprocess.check_output(['git','ls-files','-co','--exclude-standard','--','Cargo.toml','Cargo.lock','.cargo/config.toml','crates'],cwd=repo,text=True).splitlines()
source_files={f:digest(repo/f) for f in sorted(set(files)) if (repo/f).is_file()}
source_tree_sha256=hashlib.sha256(json.dumps(source_files,sort_keys=True,separators=(',',':')).encode()).hexdigest()
seed=out/'seed.bin';seed.write_bytes(bytes(32));guest=repo/'guests/fibonacci.elf';bins={n:repo/'target/release'/('magnetar-'+n) for n in ['preprocess','prove','verify']}
receipt={'source':source,'source_files':source_files,'source_tree_sha256':source_tree_sha256,'tracked_diff_sha256':hashlib.sha256(diff).hexdigest(),'tracked_dirty':bool(diff),'cycles':a.cycles,'workload':'fibonacci','seed_hex':seed.read_bytes().hex(),'guest_sha256':digest(guest),'binaries':{n:{'path':str(f),'sha256':digest(f)} for n,f in bins.items()},'platform':platform.platform(),'machine':platform.machine(),'commands':[]}
commands=[([bins['preprocess'],'--program',guest,'--vk',out/'vk.bin'],repo),([bins['prove'],'--program',guest,'--input',seed,'--cycles',a.cycles,'--proof',out/'proof.bin','--public',out/'public.json'],repo),([bins['verify'],'--vk',out/'vk.bin','--cycles',a.cycles,'--proof',out/'proof.bin','--public',out/'public.json'],out)]
for argv,cwd in commands:
    r=run(argv,cwd);receipt['commands'].append(r)
    if r['exit']:break
receipt['pass']=len(receipt['commands'])==3 and all(x['exit']==0 for x in receipt['commands'])
if (out/'proof.bin').exists():
    b=(out/'proof.bin').read_bytes();receipt.update(proof_bytes=len(b),proof_sha256=hashlib.sha256(b).hexdigest())
    assert b[:4]==b'MAGP';_,log_t,retired=struct.unpack_from('<III',b,4);pos=16;sections={}
    for name in ['virtual-spartan','twist-registers','twist-ram','tape','scan','state','router-shift','router-store','shout','mosaic-rom-ram0']:
        n=struct.unpack_from('<I',b,pos)[0];pos+=4;assert pos+n<=len(b);sections[name]={'payload_bytes':n,'sha256':hashlib.sha256(b[pos:pos+n]).hexdigest()};pos+=n
    assert pos==len(b);receipt.update(log_t=log_t,retired=retired,section_payloads=sections,framing_bytes=56)
for name in ['vk.bin','public.json']:
    f=out/name
    if f.exists():receipt[name]={'bytes':f.stat().st_size,'sha256':digest(f)}
(out/'receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
print(json.dumps({k:receipt[k] for k in ['source','pass','cycles','proof_bytes','proof_sha256'] if k in receipt},sort_keys=True))
raise SystemExit(0 if receipt['pass'] else 1)
