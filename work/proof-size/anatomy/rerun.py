#!/usr/bin/env python3
"""Bound fresh C3 calibration / scale reproduction; no protocol changes."""
import hashlib
import json
import os
from pathlib import Path
import resource
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[3]
OUT = Path(__file__).resolve().parent / 'artifacts'
OUT.mkdir(parents=True, exist_ok=True)


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def run(argv, name, expected=0, env=None):
    start=time.time()
    before=resource.getrusage(resource.RUSAGE_CHILDREN)
    with (OUT/(name+'.stdout')).open('w') as so, (OUT/(name+'.stderr')).open('w') as se:
        cp=subprocess.run([str(x) for x in argv],cwd=ROOT,stdout=so,stderr=se,env=env)
    after=resource.getrusage(resource.RUSAGE_CHILDREN)
    rec=dict(argv=[str(x) for x in argv],source=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
             wall_s=time.time()-start,cpu_user_s=after.ru_utime-before.ru_utime,
             cpu_system_s=after.ru_stime-before.ru_stime,
             children_cumulative_maxrss_kib=after.ru_maxrss,exit=cp.returncode)
    (OUT/(name+'.receipt.json')).write_text(json.dumps(rec,indent=2)+'\n')
    if cp.returncode!=expected:
        raise RuntimeError((name,rec))
    return rec


def main():
    k=int(sys.argv[1]) if len(sys.argv)>1 else 12
    workload=sys.argv[2] if len(sys.argv)>2 else 'fibonacci-scale'
    name=f'fresh-e{k}' if workload=='fibonacci-scale' else f'fresh-{workload}-e{k}'
    run(['cargo','build','--release','--offline','--locked'],name+'-rebuild')
    d=OUT/name
    d.mkdir(exist_ok=True)
    seed=d/'seed.bin'
    if not seed.exists():
        seed.write_bytes(os.urandom(32))
    guest=ROOT/f'guests/scale/bin/{workload}.e{k}.elf'
    b=ROOT/'target/release'
    receipt=dict(source=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
                 workload=workload,cycles_flag=1<<k,seed_hex=seed.read_bytes().hex(),
                 seed_sha256=sha(seed),elf_sha256=sha(guest),
                 binaries={x:sha(b/x) for x in ('magnetar-prove','magnetar-verify','magnetar-preprocess','rvrun')},
                 hardware_cpu=next(x.strip() for x in Path('/proc/cpuinfo').read_text().splitlines() if x.startswith('model name')),
                 cpu_affinity=sorted(os.sched_getaffinity(0)),
                 cgroup={x:Path('/sys/fs/cgroup',x).read_text().strip() for x in ('memory.max','cpu.max','cpuset.cpus.effective')},
                 security_parameters=json.loads((ROOT/'magnetar.json').read_text())['parameters'],
                 composed_security='UNKNOWN; independent PCS audit pending',
                 build_argv=['cargo','build','--release','--offline','--locked'])
    (d/'binding.json').write_text(json.dumps(receipt,indent=2)+'\n')
    run([b/'rvrun',guest,seed.read_bytes().hex(),'--cycles',1<<k],name+'-rvrun')
    run([b/'magnetar-preprocess','--program',guest,'--vk',d/'vk.bin'],name+'-preprocess')
    env=os.environ.copy()
    env['MAGNETAR_TIMING']='1'
    run([b/'magnetar-prove','--program',guest,'--input',seed,'--cycles',1<<k,
         '--proof',d/'proof.bin','--public',d/'public.json'],name+'-prove',env=env)
    args=[b/'magnetar-verify','--vk',d/'vk.bin','--cycles',1<<k,'--proof',d/'proof.bin','--public',d/'public.json']
    run(args,name+'-verify')
    public=json.loads((d/'public.json').read_text())
    if public['output']!=(OUT/(name+'-rvrun.stdout')).read_text().strip():
        raise RuntimeError('output mismatch')
    if public['input']!=seed.read_bytes().hex():
        raise RuntimeError('input mismatch')
    run(['python3',ROOT/'scripts/proof-anatomy.py',d/'proof.bin','--vk',d/'vk.bin','--public',d/'public.json','--ranges'],name+'-anatomy')
    run(['python3',ROOT/'scripts/proof-anatomy.py',d/'proof.bin','--vk',d/'vk.bin','--public',d/'public.json','--self-test'],name+'-scenarios')
    if k==12:
        bad=bytearray((d/'proof.bin').read_bytes()); bad[-1]^=1
        (d/'tampered.bin').write_bytes(bad)
        badargs=args.copy(); badargs[badargs.index('--proof')+1]=d/'tampered.bin'
        run(badargs,name+'-tamper',1)
        public['output']=('00' if public['output'][:2]!='00' else '01')+public['output'][2:]
        (d/'bad-public.json').write_text(json.dumps(public))
        badargs=args.copy(); badargs[-1]=d/'bad-public.json'
        run(badargs,name+'-wrong-output',1)
        run([b/'magnetar-preprocess','--program',ROOT/'guests/committed/hot-cell-increment.elf','--vk',d/'other-vk.bin'],name+'-other-key')
        badargs=args.copy(); badargs[2]=d/'other-vk.bin'
        run(badargs,name+'-cross-key',1)
    receipt['proof_sha256']=sha(d/'proof.bin')
    receipt['proof_bytes']=(d/'proof.bin').stat().st_size
    receipt['public_sha256']=sha(d/'public.json')
    receipt['vk_sha256']=sha(d/'vk.bin')
    receipt['result']='HONEST_ACCEPTED_OUTPUT_MATCHED_STRUCTURAL_SCENARIOS_PASS'
    (d/'binding.json').write_text(json.dumps(receipt,indent=2)+'\n')
    print('ANATOMY_FRESH_PASS',name,receipt['proof_bytes'],flush=True)


if __name__=='__main__':
    main()
