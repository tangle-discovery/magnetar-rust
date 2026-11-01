#!/usr/bin/env python3
"""Continuation: check every actual VS virtual instance on real executions."""
from pathlib import Path
import hashlib
import json
import os
import subprocess
import time

ROOT=Path(__file__).resolve().parents[3];OUT=ROOT/'artifacts/prover-rate/virtual-a/checked'
env=dict(os.environ,PATH='/home/agent/.cargo/bin:/usr/local/bin:/usr/bin:/bin',CARGO_HOME='/home/agent/.cargo',RUSTUP_HOME='/home/agent/.rustup',MAGNETAR_THREADS='8',RAYON_NUM_THREADS='8')
env.pop('RUSTC_WRAPPER',None)
old=json.loads((OUT/'provenance.json').read_text())
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
for p,h in old['source_hashes'].items():
    if sha(ROOT/p)!=h:raise ValueError('production source changed since checked kit: '+p)
rows=[]
def run(name,argv):
    start=time.monotonic();stdout=OUT/(name+'.stdout');stderr=OUT/(name+'.stderr')
    with stdout.open('wb') as so,stderr.open('wb') as se:
        child=subprocess.Popen([str(a) for a in argv],cwd=ROOT,env=env,stdout=so,stderr=se)
        _,status,usage=os.wait4(child.pid,0);child.returncode=os.waitstatus_to_exitcode(status)
    row={'name':name,'argv':[str(a) for a in argv],'cwd':str(ROOT),'exit':child.returncode,'wall_seconds':time.monotonic()-start,
         'cpu_seconds':usage.ru_utime+usage.ru_stime,'peak_rss_kib':usage.ru_maxrss,'stdout_sha256':sha(stdout),'stderr_sha256':sha(stderr)}
    rows.append(row);(OUT/'vs-commands.json').write_text(json.dumps(rows,indent=2)+'\n');print(json.dumps(row),flush=True)
    if child.returncode:raise SystemExit(child.returncode)
run('vs-build',['cargo','build','--release','--offline','--locked','-p','mprove','--example','virtual-vs-probe'])
guests={'fibonacci':'guests/committed/fibonacci.elf','hot-cell-increment':'guests/committed/hot-cell-increment.elf','shiftimm-64':'guests/wide/w-shiftimm-64.elf'}
for name,guest in guests.items():
    run('vs-'+name,['target/release/examples/virtual-vs-probe',guest,OUT/'seed.bin'])
    run('vs-'+name+'-score',['python3','artifacts/prover-rate/virtual-a/score_vs.py',OUT/('vs-'+name+'.stdout')])
receipt={'production_source_matches_prior_capsule':True,'production_source_binding':'../checked-commit-binding.json',
         'continuation_source_commit':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
         'probe_source_sha256':sha(ROOT/'crates/mprove/examples/virtual-vs-probe.rs'),
         'probe_binary_sha256':sha(ROOT/'target/release/examples/virtual-vs-probe'),
         'guest_sha256':{p:sha(ROOT/p) for p in guests.values()},'seed_sha256':sha(OUT/'seed.bin'),
         'observed_geometries':{name:(OUT/('vs-'+name+'.stderr')).read_text().strip() for name in guests},
         'environment':{k:env[k] for k in ['MAGNETAR_THREADS','RAYON_NUM_THREADS','CARGO_HOME','RUSTUP_HOME']},
         'hardware':{k:old[k] for k in ['hostname','hardware','affinity','cpu_max','memory_max','rustc','sandbox_id','profile_materialization','provider_model_subscription_route']},
         'scope':'actual VS point/value compatibility for all11 virtual segments; global C3/PCS composition pending','virtual_discharge':'UNKNOWN'}
(OUT/'vs-provenance.json').write_text(json.dumps(receipt,indent=2)+'\n')
print('ACTUAL_VS_CONSUMER_COMPATIBILITY_COMPLETE; global_virtual_discharge=UNKNOWN')
