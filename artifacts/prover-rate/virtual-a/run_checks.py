#!/usr/bin/env python3
"""Reproducible source/binary-bound check kit; no protocol verdict is inferred."""
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parents[3]
OUT=ROOT/'artifacts/prover-rate/virtual-a/checked'
OUT.mkdir(exist_ok=True)
ENV=dict(os.environ,PATH='/home/agent/.cargo/bin:/usr/local/bin:/usr/bin:/bin',
         CARGO_HOME='/home/agent/.cargo',RUSTUP_HOME='/home/agent/.rustup',MAGNETAR_THREADS='8',RAYON_NUM_THREADS='8')
ENV.pop('RUSTC_WRAPPER',None)
rows=[]
prior=json.loads((OUT/'commands.json').read_text()) if '--resume' in sys.argv and (OUT/'commands.json').exists() else []
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def run(name,argv):
    stdout=OUT/(name+'.stdout');stderr=OUT/(name+'.stderr')
    old=next((r for r in prior if r['name']==name),None)
    if old and old['exit']==0 and old['argv']==[str(a) for a in argv] and sha(stdout)==old['stdout_sha256'] and sha(stderr)==old['stderr_sha256']:
        rows.append(old);print('REUSED_FROZEN_OUTPUT '+name,flush=True);return
    start=time.monotonic()
    with stdout.open('wb') as so,stderr.open('wb') as se:
        child=subprocess.Popen([str(a) for a in argv],cwd=ROOT,env=ENV,stdout=so,stderr=se)
        _,status,usage=os.wait4(child.pid,0)
        child.returncode=os.waitstatus_to_exitcode(status)
    row={'name':name,'argv':[str(a) for a in argv],'cwd':str(ROOT),'exit':child.returncode,
         'wall_seconds':time.monotonic()-start,'cpu_seconds':usage.ru_utime+usage.ru_stime,'peak_rss_kib':usage.ru_maxrss,
         'stdout_sha256':sha(stdout),'stderr_sha256':sha(stderr)}
    rows.append(row);(OUT/'commands.json').write_text(json.dumps(rows,indent=2)+'\n')
    print(json.dumps(row),flush=True)
    if child.returncode!=0:raise SystemExit(child.returncode)

run('build',['cargo','build','--release','--offline','--locked'])
run('mspartan',['cargo','test','--release','--offline','--locked','-p','mspartan'])
run('examples-build',['cargo','build','--release','--offline','--locked','-p','mprove','--example','virtual-consumer-probe','--example','virtual-trace-probe'])
run('consumer',['target/release/examples/virtual-consumer-probe'])
run('consumer-score',['python3','artifacts/prover-rate/virtual-a/score_probe.py',OUT/'consumer.stdout'])
seed=ROOT/'artifacts/prover-rate/virtual-a/checked/seed.bin'
seed.write_bytes(bytes(range(32)))
for name in ['fibonacci','hot-cell-increment','stream-copy']:
    guest=ROOT/'guests/committed'/ (name+'.elf')
    if not guest.exists():guest=ROOT/'guests'/ (name+'.elf')
    run('trace-'+name,['target/release/examples/virtual-trace-probe',guest,seed])
    run('trace-'+name+'-score',['python3','artifacts/prover-rate/virtual-a/score_trace.py',OUT/('trace-'+name+'.stdout')])
run('native-c3',['python3','artifacts/prover-rate/virtual-a/native_c3_probe.py','--repo',ROOT,'--out','artifacts/prover-rate/virtual-a/checked/native-c3'])
run('native-c3-score',['python3','artifacts/prover-rate/virtual-a/score_c3.py',OUT/'native-c3'])
run('selfcheck',['bash','scripts/selfcheck.sh'])
text=(OUT/'selfcheck.stdout').read_text()
if 'PASS=14 FAIL=0 SKIP=0' not in text:raise ValueError('incomplete native selfcheck')
initial=json.loads((ROOT/'artifacts/prover-rate/virtual-a/provenance-initial.json').read_text())
if initial['c3_sha256']!=sha(ROOT/'crates/mprove/src/c3.rs'):raise ValueError('upstream-only c3.rs changed')
sources=sorted(set(list((ROOT/'crates').rglob('*.rs'))+list((ROOT/'crates').rglob('Cargo.toml'))+
    [ROOT/'Cargo.toml',ROOT/'Cargo.lock',ROOT/'.cargo/config.toml']))
meta={'source_commit':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
      'branch':subprocess.check_output(['git','branch','--show-current'],cwd=ROOT,text=True).strip(),
      'source_hashes':{str(p.relative_to(ROOT)):sha(p) for p in sources},
      'worktree_status':subprocess.check_output(['git','status','--short'],cwd=ROOT,text=True),
      'binaries':{str(p.relative_to(ROOT)):sha(p) for p in [ROOT/'target/release/magnetar-prove',ROOT/'target/release/magnetar-preprocess',ROOT/'target/release/magnetar-verify',ROOT/'target/release/examples/virtual-consumer-probe',ROOT/'target/release/examples/virtual-trace-probe']},
      'guest_sha256':{str(p.relative_to(ROOT)):sha(p) for p in [ROOT/'guests/committed/fibonacci.elf',ROOT/'guests/committed/hot-cell-increment.elf',ROOT/'guests/stream-copy.elf']},
      'seed_hex':seed.read_bytes().hex(),'seed_sha256':sha(seed),'hostname':platform.node(),
      'hardware':subprocess.check_output(['lscpu'],text=True),'affinity':sorted(os.sched_getaffinity(0)),
      'cpu_max':Path('/sys/fs/cgroup/cpu.max').read_text().strip(),'memory_max':Path('/sys/fs/cgroup/memory.max').read_text().strip(),
      'rustc':subprocess.check_output(['rustc','-vV'],env=ENV,text=True),'environment':{k:ENV[k] for k in ['PATH','CARGO_HOME','RUSTUP_HOME','MAGNETAR_THREADS','RAYON_NUM_THREADS']},
      'sandbox_id':'sandbox-f22a43e3f3f5','profile_materialization':'CLI reports bare sandbox; no profile materialized',
      'provider_model_subscription_route':'UNKNOWN','c3_unchanged':True,'virtual_discharge':'UNKNOWN','security_bits_established':0,
      'scope':'checked consumer primitives; active C3 still commits virtual segments and retains three PCS arguments'}
(OUT/'provenance.json').write_text(json.dumps(meta,indent=2)+'\n')
print('VIRTUAL_CONSUMER_CHECK_KIT_COMPLETE; active_C3_discharge=UNKNOWN',flush=True)
