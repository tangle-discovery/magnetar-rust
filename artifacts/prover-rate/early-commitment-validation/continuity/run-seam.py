#!/usr/bin/env python3
"""Independent isolated native module/PCS seam check, without production edits."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time

HERE=Path(__file__).resolve().parent
a=argparse.ArgumentParser(description=__doc__)
a.add_argument('--out',type=Path,required=True)
args=a.parse_args()
if args.out.exists():a.error('output must be fresh')
args.out.mkdir(parents=True)
def digest(data):return hashlib.sha256(data).hexdigest()
sources={}
for file,ref,path in [('state-continuity-1de9f93.rs','1de9f93','crates/mprove/src/state_continuity.rs'),
                      ('pcs-d6ce20b.rs','d6ce20b','crates/mprove/src/pcs.rs')]:
    resolved=subprocess.check_output(['git','rev-parse',ref+'^{commit}'],text=True).strip()
    original=subprocess.check_output(['git','show',resolved+':'+path])
    local=(HERE/file).read_bytes()
    if local!=original:raise ValueError('owner source snapshot modified: '+file)
    sources[file]=dict(commit=resolved,path=path,sha256=digest(original),bytes=len(original))
deps=Path('target/release/deps')
binary=args.out/'seam'
argv=['rustc','--edition=2021','-O','-C','panic=abort','-Awarnings','-L','dependency='+str(deps),str(HERE/'seam.rs'),'-o',str(binary)]
libraries={}
for name in ['mprove','marith','mfield','mhash','msumcheck','mpoly','mpcs','mspartan']:
    files=list(deps.glob('lib'+name+'-*.rlib'))
    if len(files)!=1:raise ValueError('ambiguous/missing compiled library: '+name)
    argv+=['--extern',name+'='+str(files[0])]
    libraries[name]=dict(path=str(files[0]),sha256=digest(files[0].read_bytes()))
cases=['honest','wrong_point_order','broken_input','broken_output','wrong_initial','tamper_high_limb','omitted_auth_control']
registration=dict(created_utc=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),cases=cases,
    sources=sources,compile_argv=argv,libraries=libraries,
    harness_sha256=digest((HERE/'seam.rs').read_bytes()),runner_sha256=digest(Path(__file__).read_bytes()),
    scope='Isolated actual owner modules, default shared primitives, diagnostic timing adapter only. Not integrated C3 or hidden acceptance.')
(args.out/'registration.json').write_text(json.dumps(registration,indent=2)+'\n')
p=subprocess.run(argv,capture_output=True,text=True)
(args.out/'compile.json').write_text(json.dumps(dict(argv=argv,exit=p.returncode,stdout=p.stdout,stderr=p.stderr),indent=2)+'\n')
if p.returncode:raise ValueError('rustc failed; see compile.json')
rows=[]
for case in cases:
    t0=time.monotonic_ns()
    p=subprocess.run([str(binary.resolve()),case],capture_output=True,text=True)
    row=dict(case=case,argv=[str(binary.resolve()),case],exit=p.returncode,elapsed_ns=time.monotonic_ns()-t0,stdout=p.stdout,stderr=p.stderr)
    if p.returncode==0:
        try:row['observations']=json.loads(p.stdout)
        except ValueError:row['observations']=None
    rows.append(row)
    (args.out/(case+'.json')).write_text(json.dumps(row,indent=2)+'\n')
faults=[]
for r in rows:
    o=r.get('observations')
    if r['exit']!=0 or not isinstance(o,dict):faults.append(r['case']+': no native observations');continue
    expected_accept=r['case'] in ('honest','omitted_auth_control')
    if o['accepted']!=expected_accept:faults.append(r['case']+': unexpected authenticated verdict')
    if r['case'] in ('broken_input','broken_output','omitted_auth_control') and not o['direct_broken_trace_rejected']:
        faults.append(r['case']+': broken-chain prover guard failed')
    if o['width']!=39 or o['trusted_entry']!=17 or not o['high_limbs_nonzero']:
        faults.append(r['case']+': geometry/high-limb evidence')
report=dict(registration=registration,rows=rows,faults=faults,passed=not faults,binary_sha256=digest(binary.read_bytes()))
(args.out/'report.json').write_text(json.dumps(report,indent=2)+'\n')
for r in rows:print(json.dumps({k:v for k,v in r.items() if k in ('case','exit','observations')}))
print('ISOLATED_CONTINUITY_PCS_SEAM_PASS' if not faults else 'ISOLATED_CONTINUITY_PCS_SEAM_FAIL')
raise SystemExit(1 if faults else 0)
