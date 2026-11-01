#!/usr/bin/env python3
"""Frozen incumbent versus emitted routes, native exact retirement boundaries."""
from pathlib import Path
import argparse
import datetime
import hashlib
import json
import os
import platform
import secrets
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
parser = argparse.ArgumentParser()
parser.add_argument('stage')
parser.add_argument('routes',nargs='*',default=['inherited','shared','shared-pair'])
args = parser.parse_args()
dest = HERE/args.stage
dest.mkdir(exist_ok=False)
seedsfile=HERE/'seeds.json'
if not seedsfile.exists():
    seeds=json.loads((HERE/'inherited/seeds.json').read_text())
    for i in range(4):
        for j in range(2):
            seed=bytearray(secrets.token_bytes(32)); seed[0]=(seed[0]&252)|i
            seeds[f'recovery-fresh-order-{i}-{j}']=seed.hex()
    seedsfile.write_text(json.dumps(seeds,indent=2)+'\n')
seeds=json.loads(seedsfile.read_text())

def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()

def model(s):
    assert len(s)==32
    h=hashlib.sha256(s).digest()
    for i in range(2):
        sibling=hashlib.sha256(s+bytes([i])).digest()
        h=hashlib.sha256(sibling+h if (s[0]>>i)&1 else h+sibling).digest()
    return h.hex()

runner=HERE/'native-run'
report=dict(utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),argv=sys.argv,cwd=str(ROOT),
    host=platform.node(),platform=platform.platform(),source_commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
    status=subprocess.check_output(['git','status','--short'],cwd=ROOT,text=True),
    cgroup={n:Path('/sys/fs/cgroup',n).read_text().strip() for n in ['cpu.max','memory.max','cpuset.cpus.effective']},
    cpu=subprocess.check_output(['lscpu'],text=True),hashes={},rows=[],invalid_seed_rejections=[],
    scope='native guest output and retirement diagnostics; no security, proof, official QEMU or budget acceptance inferred')
for p in [__file__,HERE/'gen-shared.py',HERE/'build.py',HERE/'native-run.rs',runner,
          ROOT/'target/release/libmvm.rlib',ROOT/'target/release/normalize',ROOT/'guests/link.ld',HERE/'common/mod.rs',seedsfile,HERE/'identity.json']:
    report['hashes'][str(Path(p).relative_to(ROOT))]=sha(p)

assert sha(HERE/'inherited/built.elf')==sha(HERE/'inherited/sha256-merkle-path.elf'), 'exact incumbent rebuild differs'
def save():
    (dest/'receipt.json').write_text(json.dumps(report,indent=2)+'\n')

for route in args.routes:
    elf=HERE/route/'built.elf'
    for p in [elf,HERE/route/'main.rs']:
        report['hashes'][str(p.relative_to(ROOT))]=sha(p)
    for label, seed in seeds.items():
        expected=model(bytes.fromhex(seed))
        row=dict(route=route,seed_label=label,seed_hex=seed,order=int(seed[:2],16)&3,expected_root=expected,runs=[])
        def run(budget):
            argv=[str(runner.relative_to(ROOT)),str(elf.relative_to(ROOT)),seed,str(budget)]
            proc=subprocess.run(argv,cwd=ROOT,text=True,capture_output=True)
            attempt=dict(argv=argv,exit_code=proc.returncode,stdout=proc.stdout,stderr=proc.stderr)
            row['runs'].append(attempt)
            assert proc.returncode==0,attempt
            attempt['result']=json.loads(proc.stdout)
            return attempt['result']
        full=run(1<<20)
        assert full['halted'] and full['output']==expected and len(full['output'])==64,row
        n=full['retired']; row['retired']=n
        assert run(n)==full,row
        previous=run(n-1)
        assert not previous['halted'] and previous['retired']==n-1,row
        limited=run(4096)
        assert limited['halted']==(n<=4096) and limited['retired']==min(n,4096),row
        if n>4096:
            assert limited['output']=='',row
        row['output_pass']=True;row['boundary_pass']=True;row['within_4096']=n<=4096
        report['rows'].append(row);save()
        print(route,label,n,'ROOT_AND_BOUNDARIES_PASS',flush=True)

for seed in ['', '00'*31, '00'*33, 'gg'*32]:
    argv=[str(runner.relative_to(ROOT)),str((HERE/'inherited/built.elf').relative_to(ROOT)),seed,'4096']
    proc=subprocess.run(argv,cwd=ROOT,text=True,capture_output=True)
    report['invalid_seed_rejections'].append(dict(argv=argv,exit_code=proc.returncode,stdout=proc.stdout,stderr=proc.stderr))
    assert proc.returncode==2 and proc.stdout=='',report['invalid_seed_rejections'][-1]
report['summary']={r:dict(cases=sum(x['route']==r for x in report['rows']),
    min_retired=min(x['retired'] for x in report['rows'] if x['route']==r),
    max_retired=max(x['retired'] for x in report['rows'] if x['route']==r)) for r in args.routes}
report['all_output_boundary_controls_pass']=True
report['all_within_4096']=all(r['within_4096'] for r in report['rows'])
save()
print('MERKLE_NATIVE_MATRIX_PASS',json.dumps(report['summary'],sort_keys=True))
print('MERKLE_WITHIN_4096='+str(report['all_within_4096']))
