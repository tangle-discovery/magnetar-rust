```python
#!/usr/bin/env python3
"""Try the same pinned RV64 Jolt with its fp128 Akita backend; never credit execution alone."""
import json,os,pathlib,resource,shutil,subprocess,time
from qemu_compare import ROOT,sha

def main():
    exe=ROOT/'references/rv64/upstream/jolt-current/target/release/examples/magnetar_akita_reference';assert exe.exists(),'build --features akita --example magnetar_akita_reference'
    pinned=ROOT/'references/rv64/work'/('jolt-akita-'+sha(exe))
    if not pinned.exists():shutil.copy2(exe,pinned)
    report={'engine_commit':'8800b6ed9aff48f365efa15729f53261d6514f82','host_sha256':sha(pinned),'host_source_sha256':sha(ROOT/'references/rv64/jolt_akita_host.rs'),'rows':[]}
    env=os.environ.copy();env.update(RAYON_NUM_THREADS='4',JOLT_TRACER_CAPACITY_ROWS='65536')
    limit_bytes=14*1024**3
    def limit():resource.setrlimit(resource.RLIMIT_AS,(limit_bytes,limit_bytes))
    for guest in ['fibonacci','lz4-decode']:
        case_env=env.copy()
        if guest=='lz4-decode':case_env['JOLT_FULL_RAM']='1'
        prefix=ROOT/f'references/rv64/evidence/jolt-akita-{guest}';elf=ROOT/f'references/rv64/work/envelopes/{guest}.elf'
        argv=[str(pinned),str(elf),'00'*32,str(prefix),'prove'];start=time.monotonic();before=resource.getrusage(resource.RUSAGE_CHILDREN)
        row={'guest':guest,'argv':argv,'environment':{k:v for k,v in case_env.items() if k in ['RAYON_NUM_THREADS','JOLT_TRACER_CAPACITY_ROWS','JOLT_FULL_RAM']},'rlimit_as_bytes':limit_bytes,'status':'RUNNING'}
        report['rows'].append(row);(ROOT/'references/rv64/evidence/jolt-akita-attempts.json').write_text(json.dumps(report,indent=2)+'\n')
        with prefix.with_suffix('.log').open('w') as log:
            try:r=subprocess.run(argv,cwd=ROOT,env=case_env,stdout=log,stderr=log,preexec_fn=limit,timeout=600);code=r.returncode
            except subprocess.TimeoutExpired:code='TIMEOUT'
        after=resource.getrusage(resource.RUSAGE_CHILDREN);row.update(returncode=code,status='COMPLETE',wall_seconds=time.monotonic()-start,child_user_seconds=after.ru_utime-before.ru_utime,child_system_seconds=after.ru_stime-before.ru_stime,max_child_rss_kib_so_far=after.ru_maxrss,log=str(prefix.with_suffix('.log').relative_to(ROOT)))
        receipt=pathlib.Path(str(prefix)+'.receipt.json')
        if code==0 and receipt.exists():
            row['receipt']=json.loads(receipt.read_text());assert row['receipt']['proved'] and row['receipt']['verified']
            assert row['receipt']['output_hex']==('00'*8 if guest=='fibonacci' else '00'*32)
        else:row['error']=prefix.with_suffix('.log').read_text()[-6000:]
        (ROOT/'references/rv64/evidence/jolt-akita-attempts.json').write_text(json.dumps(report,indent=2)+'\n')
        print(f'JOLT_AKITA {guest} exit={code} verified={row.get("receipt",{}).get("verified",False)}',flush=True)
        if code!=0:break
if __name__=='__main__':main()
```
