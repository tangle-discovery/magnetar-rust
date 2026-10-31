#!/usr/bin/env python3
"""Serial native measurements, full hashes, explicit scope and literal argv."""
import hashlib,json,os,pathlib,platform,re,shutil,struct,subprocess,time,datetime
from landlock import restrict

ROOT=pathlib.Path(__file__).resolve().parents[3]
HERE=pathlib.Path(__file__).resolve().parent
def sha(p): return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
def textcmd(a): return subprocess.check_output(a,cwd=ROOT,text=True).strip()
def run(name,argv,env,cwd=ROOT):
    argv=list(map(str,argv)); out=HERE/(name+'.stdout'); err=HERE/(name+'.stderr')
    with out.open('wb') as o,err.open('wb') as e:
        jailed=pathlib.Path(argv[0]).name=='magnetar-verify'
        pre=(lambda:restrict(cwd,argv[0],ROOT/'guests/scale/bin/fibonacci-scale.e12.elf')) if jailed else None
        t=time.perf_counter_ns(); p=subprocess.Popen(argv,cwd=cwd,env=env,stdout=o,stderr=e,preexec_fn=pre)
        _,status,r=os.wait4(p.pid,0); wall=(time.perf_counter_ns()-t)/1e6
        p.returncode=os.waitstatus_to_exitcode(status)
    row=dict(name=name,argv=argv,cwd=str(cwd),exit=p.returncode,cold_ms=wall,
             cpu_ms=(r.ru_utime+r.ru_stime)*1000,user_ms=r.ru_utime*1000,
             system_ms=r.ru_stime*1000,peak_rss_kib=r.ru_maxrss,
             stdout=out.name,stderr=err.name,landlock=jailed)
    with (HERE/'commands.jsonl').open('a') as f:f.write(json.dumps(row)+'\n')
    print(name,p.returncode,round(wall,3),flush=True)
    return row
def main():
    env=os.environ.copy();env.update(MAGNETAR_THREADS='2',RAYON_NUM_THREADS='2',MAGNETAR_COMMIT_THREADS='2')
    env['PATH']='/opt/cache/cargo/bin:'+env['PATH'];env['RUSTC_WRAPPER']='';env['RUSTUP_TOOLCHAIN']='1.90.0'
    mode=os.environ.get('AUDIT_RUN_LABEL','baseline'); folder=HERE/mode;folder.mkdir(exist_ok=True)
    guest=ROOT/'guests/scale/bin/fibonacci-scale.e12.elf'
    seed=HERE/'seed.bin'
    if not seed.exists():seed.write_bytes(os.urandom(32))
    for file in ['seed.bin']: shutil.copy2(HERE/file,folder/file)
    bins={name:ROOT/('target/release/magnetar-'+name) for name in ['preprocess','prove','verify']}
    program=folder/'program.elf';shutil.copy2(guest,program)
    other=ROOT/'guests/committed/hot-cell-increment.elf'
    meta=dict(source=textcmd(['git','rev-parse','HEAD']),tree=textcmd(['git','rev-parse','HEAD^{tree}']),
              measured_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
              diff_sha256=hashlib.sha256(subprocess.check_output(['git','diff'],cwd=ROOT)).hexdigest(),
              rustc=textcmd(['/opt/cache/cargo/bin/rustc','-Vv']),cargo=textcmd(['/opt/cache/cargo/bin/cargo','-V']),
              uname=platform.uname()._asdict(),affinity=sorted(os.sched_getaffinity(0)),
              cpuinfo=pathlib.Path('/proc/cpuinfo').read_text(),
              cgroup=pathlib.Path('/proc/self/cgroup').read_text(),
              limits=pathlib.Path('/proc/self/limits').read_text(),
              environment={k:v for k,v in env.items() if k.startswith(('MAGNETAR_','RAYON_','RUST','CARGO_','OMP_','OPENBLAS_','MKL_'))},
              profile=(ROOT/'Cargo.toml').read_text(),binary_hashes={n:sha(p) for n,p in bins.items()},
              program_sha256=sha(program),input_sha256=sha(seed),run_label=mode)
    meta['source_files_sha256']={str(p.relative_to(ROOT)):sha(p) for p in sorted((ROOT/'crates').rglob('*.rs'))}
    for k in ['cpu.max','cpu.stat','memory.max','memory.peak','memory.current','cpuset.cpus.effective']:
        p=pathlib.Path('/sys/fs/cgroup')/k
        if p.exists():meta[k]=p.read_text()
    (folder/'environment.json').write_text(json.dumps(meta,indent=2))
    vk=folder/'vk.bin';proof=folder/'proof.bin';public=folder/'public.json'
    if not proof.exists():
        assert run(mode+'-preprocess',[bins['preprocess'],'--program',program,'--vk',vk],env)['exit']==0
        assert run(mode+'-prove',[bins['prove'],'--program',program,'--input',seed,'--cycles',4096,'--proof',proof,'--public',public],env)['exit']==0
    # The verifier's working directory contains no program; argv grants no program.
    jail=folder/'jail';jail.mkdir(exist_ok=True)
    for p in [vk,proof,public]:shutil.copy2(p,jail/p.name)
    argv=[bins['verify'],'--vk','vk.bin','--cycles',4096,'--proof','proof.bin','--public','public.json']
    trials=[run(mode+f'-cold-{i}',argv,env,jail) for i in range(3)]
    assert all(r['exit']==0 for r in trials)
    warmenv=env|{'MAGNETAR_VERIFY_REPEAT':'4','MAGNETAR_AUDIT_METRICS':'1'}
    warm=run(mode+'-warm',argv,warmenv,jail);assert warm['exit']==0
    warmms=[float(x) for x in re.findall(r'\[verify-warm\] run \d+/\d+ ([\d.]+) ms ACCEPT',(HERE/warm['stderr']).read_text())]
    pj=json.loads(public.read_text());pj['output']=('01' if pj['output'][:2]!='01' else '00')+pj['output'][2:]
    (jail/'bad-public.json').write_text(json.dumps(pj))
    bad=bytearray(proof.read_bytes());bad[len(bad)//2]^=1;(jail/'bad-proof.bin').write_bytes(bad)
    assert run(mode+'-other-key',[bins['preprocess'],'--program',other,'--vk',jail/'other-vk.bin'],env)['exit']==0
    rejects={}
    for name,flag,val in [('wrong-output','--public','bad-public.json'),('byte-tamper','--proof','bad-proof.bin'),('cross-program','--vk','other-vk.bin')]:
        av=argv.copy();av[av.index(flag)+1]=val;rr=run(mode+'-'+name,av,env,jail);rejects[name]=rr['exit']!=0
    magic,ver,lt,retired=struct.unpack('<4sIII',proof.read_bytes()[:16])
    row=dict(source=meta['source'],input_sha256=sha(seed),T=1<<lt,retired=retired,proof_bytes=proof.stat().st_size,
             cold_ms=sorted(r['cold_ms'] for r in trials)[1],cpu_ms=sorted(r['cpu_ms'] for r in trials)[1],
             warm_ms=sorted(warmms[1:])[len(warmms[1:])//2],rejects=rejects,cold_trials=trials,warm_trial=warm,
             warm_compute_ms=warmms,hashes={p.name:sha(p) for p in [program,seed,proof,public,vk]},
             binary_hashes=meta['binary_hashes'])
    (folder/'summary.json').write_text(json.dumps(row,indent=2))
    (folder/'resource-after.json').write_text(json.dumps({k:(pathlib.Path('/sys/fs/cgroup')/k).read_text() for k in ['cpu.stat','memory.peak','memory.current']}))
    print('source | input_sha256 | T | retired | proof_bytes | cold_ms | cpu_ms | warm_ms | rejects')
    print(' | '.join(str(row[k]) for k in ['source','input_sha256','T','retired','proof_bytes','cold_ms','cpu_ms','warm_ms','rejects']))
    assert all(rejects.values())
    print('SMALL_HONEST_REJECTIONS_OK')
if __name__=='__main__':main()
