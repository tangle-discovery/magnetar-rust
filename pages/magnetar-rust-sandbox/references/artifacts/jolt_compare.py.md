```python
#!/usr/bin/env python3
"""Execute/prove byte-preserving ABI envelopes with the pinned upstream Jolt host."""
import argparse,hashlib,json,os,pathlib,resource,subprocess,time,shutil
from qemu_compare import ROOT,seeds,sha
ENGINE='8800b6ed9aff48f365efa15729f53261d6514f82'
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--mode',choices=['execute','prove'],required=True);ap.add_argument('--guest');ap.add_argument('--seed-index',type=int);ap.add_argument('--timeout',type=float,default=300);ap.add_argument('--stack-policy',choices=['small','full','skip'],default='small');a=ap.parse_args()
    qemu=json.loads((ROOT/'references/rv64/evidence/qemu-comparison.json').read_text())
    cases=[r for r in qemu['rows'] if (not a.guest or r['guest']==a.guest) and (a.seed_index is None or r['seed_hex']==seeds()[a.seed_index].hex())]
    stack_guests={'lz4-decode','sha256','keccak-f1600','sha256-merkle-path','erc20-transfer-from','erc20-mixed-block','evm-erc20-transfer'}
    if a.stack_policy=='skip':cases=[r for r in cases if r['guest'] not in stack_guests]
    assert cases
    exe=ROOT/'references/rv64/upstream/jolt-current/target/release/examples/magnetar_reference'
    pinned=ROOT/'references/rv64/work'/('jolt-host-'+sha(exe))
    if not pinned.exists():shutil.copy2(exe,pinned)
    assert sha(pinned)==sha(exe)
    exe=pinned
    folder=ROOT/f'references/rv64/evidence/jolt-{a.mode}';folder.mkdir(exist_ok=True)
    env=os.environ.copy();env.update(RAYON_NUM_THREADS='4',JOLT_TRACER_CAPACITY_ROWS='65536')
    report={'engine_commit':ENGINE,'host_sha256':sha(exe),'host_source_sha256':sha(ROOT/'references/rv64/jolt_host.rs'),'memory_patch_sha256':sha(ROOT/'references/rv64/jolt-memory-base.patch'),'bridge_asm_sha256':sha(ROOT/'references/rv64/jolt_bridge.S'),'bridge_binary_sha256':sha(ROOT/'references/rv64/work/jolt_bridge.bin'),'mode':a.mode,'environment':{'RAYON_NUM_THREADS':'4','JOLT_TRACER_CAPACITY_ROWS':'65536'},'rows':[]}
    identities={r['source_sha256']:r for r in json.loads((ROOT/'references/rv64/evidence/jolt-envelope-identities.json').read_text())}
    report['envelope_identities_sha256']=sha(ROOT/'references/rv64/evidence/jolt-envelope-identities.json')
    report['stack_policy']=a.stack_policy
    start=time.monotonic()
    for case in cases:
        guest=case['guest'];seed=case['seed_hex'];idx=[x.hex() for x in seeds()].index(seed)
        prefix=folder/f'{guest}-{idx}'
        elf=ROOT/f'references/rv64/work/envelopes/{guest}.elf'
        case_env=env.copy()
        if a.stack_policy=='full' and guest in stack_guests:case_env['JOLT_FULL_RAM']='1'
        argv=[str(exe),str(elf),seed,str(prefix),a.mode]
        before=resource.getrusage(resource.RUSAGE_CHILDREN);t=time.monotonic()
        with prefix.with_suffix('.log').open('w') as log:
            try:r=subprocess.run(argv,cwd=ROOT,env=case_env,stdout=log,stderr=log,timeout=a.timeout);code=r.returncode
            except subprocess.TimeoutExpired:code='TIMEOUT'
        after=resource.getrusage(resource.RUSAGE_CHILDREN)
        row={'guest':guest,'guest_sha256':case['guest_sha256'],'envelope_sha256':sha(elf),'seed_hex':seed,'engine_commit':ENGINE,'argv':argv,'returncode':code,'environment':{k:v for k,v in case_env.items() if k in ['RAYON_NUM_THREADS','JOLT_TRACER_CAPACITY_ROWS','JOLT_FULL_RAM','JOLT_MAX_PADDED','JOLT_PAD_TRACE_TO_RAM','JOLT_REFERENCE_KERNELS']},'bridge_sha256':identities[case['guest_sha256']]['bridge_sha256'],'wall_seconds':time.monotonic()-t,'child_user_seconds':after.ru_utime-before.ru_utime,'child_system_seconds':after.ru_stime-before.ru_stime,'log':str(prefix.with_suffix('.log').relative_to(ROOT)),'magnetar_output_hex':case['magnetar_output_hex'],'qemu_output_hex':case['output_hex'],'agree':False,'proved':False,'verified':False}
        receipt=pathlib.Path(str(prefix)+'.receipt.json')
        if code==0 and receipt.exists():
            rec=json.loads(receipt.read_text());row.update(rec);row['receipt']=str(receipt.relative_to(ROOT));row['agree']=rec['output_hex']==case['magnetar_output_hex']==case['output_hex']
            for ext in ['proof.bin','verifier.bin','public.json']:
                p=pathlib.Path(str(prefix)+'.'+ext)
                if p.is_file():
                    # Deduplicate equal verifier preprocessing across inputs.
                    if ext=='verifier.bin':
                        key=sha(p);dest=folder/(key+'.verifier.bin')
                        if dest.exists():assert sha(dest)==key;p.unlink()
                        else:p.rename(dest)
                        p=dest
                    row[ext.replace('.','_')+'_path']=str(p.relative_to(ROOT));row[ext.replace('.','_')+'_sha256']=sha(p)
        else:row['error']=prefix.with_suffix('.log').read_text()[-5000:]
        report['rows'].append(row)
        cost=resource.getrusage(resource.RUSAGE_CHILDREN)
        report['cost']={'wall_seconds':time.monotonic()-start,'child_user_seconds':cost.ru_utime,'child_system_seconds':cost.ru_stime,'max_child_rss_kib':cost.ru_maxrss,'scope':'all Jolt child processes, largest child RSS high-water'}
        (ROOT/f'references/rv64/evidence/jolt-{a.mode}-comparison.json').write_text(json.dumps(report,indent=2)+'\n')
        print(f'{guest} seed={idx} exit={code} agree={row["agree"]} proved={row["proved"]} verified={row["verified"]}',flush=True)
    agreed=sum(r['agree'] for r in report['rows']);proved=sum(r['proved'] and r['verified'] for r in report['rows'])
    print(f'JOLT_{a.mode.upper()} agree={agreed}/{len(cases)} proved_verified={proved}/{len(cases)}',flush=True)
    assert agreed==len(cases)
    if a.mode=='prove':assert proved==len(cases)
if __name__=='__main__':main()
```
