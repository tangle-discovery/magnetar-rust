#!/usr/bin/env python3
"""Reproduce existing native controls and retain source/hardware/binary receipts."""
import hashlib,json,os,pathlib,platform,resource,socket,subprocess,time
root=pathlib.Path(__file__).resolve().parents[2]
out=root/'artifacts/root-h'
env=os.environ.copy()
env.update(PATH='/home/agent/.cargo/bin:'+env.get('PATH',''),CARGO_HOME='/home/agent/.cargo',RUSTUP_HOME='/home/agent/.rustup',RUSTC_WRAPPER='',GUEST_ELF=str(root/'guests/fibonacci.elf'))
receipt={'kind':'evidence','source_commit':subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip(),'hostname':socket.gethostname(),'platform':platform.platform(),'cpu_model':next((l.split(':',1)[1].strip() for l in pathlib.Path('/proc/cpuinfo').read_text().splitlines() if l.startswith('model name')),None),'quota':pathlib.Path('/sys/fs/cgroup/cpu.max').read_text().strip(),'memory_max':pathlib.Path('/sys/fs/cgroup/memory.max').read_text().strip(),'scope':'Existing short halted-guest gates. Not true-trace scaling, OS read-denial jail, or full-system security certification.','commands':[],'sha256':{}}
commands=[['cargo','build','--release','--offline','--locked'],['bash','scripts/selfcheck.sh'],['python3','scripts/check-current-binding.py','--out','artifacts/root-h/current-binding','--seed','0b0746ef2d8f4ec170dab83f29239154118d2a8c76291025ae7c7ef8f10a6071'],['python3','scripts/reference-fips.py','--out','artifacts/root-h/fips.json']]
for i,cmd in enumerate(commands):
    log=out/f'gate-{i}.log'
    before=resource.getrusage(resource.RUSAGE_CHILDREN)
    start=time.monotonic()
    with log.open('w') as f: result=subprocess.run(cmd,cwd=root,env=env,stdout=f,stderr=subprocess.STDOUT)
    after=resource.getrusage(resource.RUSAGE_CHILDREN)
    row={'argv':cmd,'exit':result.returncode,'wall_s':time.monotonic()-start,'cpu_s':after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,'lifetime_children_peak_kib':after.ru_maxrss,'log':str(log.relative_to(root))}
    receipt['commands'].append(row)
    (out/'gates-receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
    print(json.dumps(row),flush=True)
    if result.returncode: raise SystemExit(result.returncode)
for name in ['magnetar-preprocess','magnetar-prove','magnetar-verify','rvrun']:
    f=root/'target/release'/name
    if f.exists():receipt['sha256'][str(f.relative_to(root))]=hashlib.sha256(f.read_bytes()).hexdigest()
for name in ['magnetar.json','Cargo.lock','Cargo.toml','guests/fibonacci.elf','scripts/selfcheck.sh','scripts/check-current-binding.py','scripts/check-current-binding.rs','artifacts/root-h/run-gates.py']:
    receipt['sha256'][name]=hashlib.sha256((root/name).read_bytes()).hexdigest()
receipt['verdict']='Existing gates PASS; full commission remains OPEN'
(out/'gates-receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
print('ROOT_H_GATES_PASS',flush=True)
