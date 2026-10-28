```python
#!/usr/bin/env python3
"""Run actual full-RAM Jolt proof attempts with an explicit user-space memory cap."""
import argparse,json,os,pathlib,resource,subprocess,time,shutil
from qemu_compare import ROOT,sha
GUESTS=['lz4-decode','sha256','keccak-f1600','sha256-merkle-path','erc20-transfer-from','erc20-mixed-block','evm-erc20-transfer']
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--address-space-gib',type=int,default=12);a=ap.parse_args()
    exe=ROOT/'references/rv64/upstream/jolt-current/target/release/examples/magnetar_reference'
    pinned=ROOT/'references/rv64/work'/('jolt-host-'+sha(exe))
    if not pinned.exists():shutil.copy2(exe,pinned)
    assert sha(pinned)==sha(exe)
    folder=ROOT/'references/rv64/evidence/jolt-memory-attempts';folder.mkdir(exist_ok=True)
    env=os.environ.copy();env.update(JOLT_FULL_RAM='1',RAYON_NUM_THREADS='4',JOLT_TRACER_CAPACITY_ROWS='65536')
    limit_bytes=a.address_space_gib*1024**3
    def limit():resource.setrlimit(resource.RLIMIT_AS,(limit_bytes,limit_bytes))
    report={'host_sha256':sha(pinned),'host_source_sha256':sha(ROOT/'references/rv64/jolt_host.rs'),'rlimit_as_bytes':limit_bytes,'rows':[]}
    qemu={r['guest']:r for r in json.loads((ROOT/'references/rv64/evidence/qemu-comparison.json').read_text())['rows'] if r['seed_hex']=='00'*32}
    for guest in GUESTS:
        prefix=folder/guest;elf=ROOT/f'references/rv64/work/envelopes/{guest}.elf'
        argv=[str(pinned),str(elf),'00'*32,str(prefix),'prove']
        t=time.monotonic();before=resource.getrusage(resource.RUSAGE_CHILDREN)
        with prefix.with_suffix('.log').open('w') as log:
            try:r=subprocess.run(argv,cwd=ROOT,env=env,stdout=log,stderr=log,preexec_fn=limit,timeout=180);code=r.returncode
            except subprocess.TimeoutExpired:code='TIMEOUT'
        after=resource.getrusage(resource.RUSAGE_CHILDREN);error=prefix.with_suffix('.log').read_text()
        row={'guest':guest,'guest_sha256':qemu[guest]['guest_sha256'],'envelope_sha256':sha(elf),'seed_hex':'00'*32,'argv':argv,'environment':{'JOLT_FULL_RAM':'1','RAYON_NUM_THREADS':'4','JOLT_TRACER_CAPACITY_ROWS':'65536'},'returncode':code,'wall_seconds':time.monotonic()-t,'child_user_seconds':after.ru_utime-before.ru_utime,'child_system_seconds':after.ru_stime-before.ru_stime,'max_child_rss_kib_so_far':after.ru_maxrss,'log':str(prefix.with_suffix('.log').relative_to(ROOT)),'output_hex':None,'proved':False,'verified':False,'error':error[-5000:]}
        # Output is taken from the upstream tracer log, even when proving aborts later.
        for line in error.splitlines():
            if line.startswith('JOLT_TRACE '):row['output_hex']=line.split('output=',1)[1]
        row['execution_agrees']=row['output_hex']==qemu[guest]['output_hex']
        report['rows'].append(row)
        (ROOT/'references/rv64/evidence/jolt-memory-attempts.json').write_text(json.dumps(report,indent=2)+'\n')
        print(f'{guest} exit={code} execution_agrees={row["execution_agrees"]} memory_failure={"memory allocation of 17179869184 bytes failed" in error}',flush=True)
    print('JOLT_HIGH_STACK_PROOF_ATTEMPTS',len(report['rows']))
if __name__=='__main__':main()
```
