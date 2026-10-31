#!/usr/bin/env python3
"""Fresh production C3 attack/rejection ladder; no guest is readable by verify.

No PASS is emitted if the bridge integration/build or the source-bound transcript
prefix is missing. Cold subprocess wall, process CPU and warm compute are distinct.
"""
import datetime,hashlib,json,os,pathlib,platform,re,shutil,statistics,struct,subprocess,sys,time
HERE=pathlib.Path(__file__).resolve().parent
BASE=HERE.parent
ROOT=HERE.parents[3]
sys.path.insert(0,str(BASE))
from landlock import restrict
OUT=HERE/'fresh';OUT.mkdir(exist_ok=True)
ENV=os.environ.copy();ENV.update(MAGNETAR_THREADS='2',RAYON_NUM_THREADS='2',MAGNETAR_COMMIT_THREADS='2',RUSTC_WRAPPER='',RUSTUP_TOOLCHAIN='1.90.0')
ENV['PATH']='/home/agent/.cargo/bin:/opt/cache/cargo/bin:'+ENV['PATH']
def sha(path):return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()
def text(argv):return subprocess.check_output(argv,cwd=ROOT,env=ENV,text=True).strip()
def run(name,argv,cwd=ROOT,jailed=False,env=None):
    argv=list(map(str,argv));stdout=OUT/(name+'.stdout');stderr=OUT/(name+'.stderr')
    pre=(lambda:restrict(cwd,argv[0],BASE/'baseline/program.elf')) if jailed else None
    with stdout.open('wb') as o,stderr.open('wb') as e:
        start=time.perf_counter_ns();p=subprocess.Popen(argv,cwd=cwd,env=env or ENV,stdout=o,stderr=e,preexec_fn=pre)
        _,status,r=os.wait4(p.pid,0);p.returncode=os.waitstatus_to_exitcode(status)
        row=dict(name=name,argv=argv,cwd=str(cwd),exit=p.returncode,cold_ms=(time.perf_counter_ns()-start)/1e6,
                 cpu_ms=1000*(r.ru_utime+r.ru_stime),peak_rss_kib=r.ru_maxrss,landlock=jailed,
                 stdout=stdout.name,stdout_sha256=sha(stdout),stderr=stderr.name,stderr_sha256=sha(stderr))
    with (OUT/'commands.jsonl').open('a') as f:f.write(json.dumps(row)+'\n')
    print(name,p.returncode,flush=True);return row

def main():
    bins={n:ROOT/'target/release'/('magnetar-'+n) for n in ['preprocess','prove','verify']}
    program=BASE/'baseline/program.elf';seed=BASE/'baseline/seed.bin'
    vk=OUT/'vk.bin';proof=OUT/'proof.bin';public=OUT/'public.json'
    meta=dict(source=text(['git','rev-parse','HEAD']),tree=text(['git','rev-parse','HEAD^{tree}']),
        diff_sha256=hashlib.sha256(subprocess.check_output(['git','diff','HEAD'],cwd=ROOT)).hexdigest(),
        compiler=text(['rustc','-Vv']),cargo=text(['cargo','-V']),profile=(ROOT/'Cargo.toml').read_text(),
        time_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),uname=platform.uname()._asdict(),
        affinity=sorted(os.sched_getaffinity(0)),cpuinfo=pathlib.Path('/proc/cpuinfo').read_text(),
        limits=pathlib.Path('/proc/self/limits').read_text(),cgroup=pathlib.Path('/proc/self/cgroup').read_text(),
        environment={k:v for k,v in ENV.items() if k.startswith(('MAGNETAR_','RAYON_','RUST','CARGO_','OMP_')) and not any(word in k for word in ['TOKEN','SECRET','PASSWORD','CREDENTIAL','KEY'])},
        binary_sha256={n:sha(p) for n,p in bins.items()},program_sha256=sha(program),input_sha256=sha(seed),
        source_files_sha256={str(p.relative_to(ROOT)):sha(p) for p in sorted((ROOT/'crates').rglob('*.rs'))},
        frozen_mutant_sha256=sha(BASE/'baseline/mutated.bin'))
    for n in ['cpu.max','cpu.stat','memory.max','memory.peak','memory.current','cpuset.cpus.effective']:
        p=pathlib.Path('/sys/fs/cgroup')/n
        if p.exists():meta[n]=p.read_text()
    (OUT/'environment.json').write_text(json.dumps(meta,indent=2))
    assert run('preprocess',[bins['preprocess'],'--program',program,'--vk',vk])['exit']==0
    assert run('prove',[bins['prove'],'--program',program,'--input',seed,'--cycles',4096,'--proof',proof,'--public',public])['exit']==0
    jail=OUT/'jail';jail.mkdir(exist_ok=True)
    for p in [vk,proof,public]:shutil.copy2(p,jail/p.name)
    argv=[bins['verify'],'--vk','vk.bin','--proof','proof.bin','--public','public.json','--cycles',4096]
    cold=[run('cold-'+str(i),argv,jail,True) for i in range(3)]
    assert all(r['exit']==0 for r in cold), 'fresh honest must accept'
    warm=run('warm',argv,jail,True,ENV|{'MAGNETAR_VERIFY_REPEAT':'4'})
    assert warm['exit']==0
    warmms=[float(v) for v in re.findall(r'\[verify-warm\] run \d+/\d+ ([\d.]+) ms ACCEPT',(OUT/'warm.stderr').read_text())]
    assert len(warmms)==4,'warm scope must be measured explicitly'
    data=json.loads(public.read_text())
    for key,label in [('output','wrong-output'),('input','wrong-input')]:
        bad=data.copy();bad[key]=('01' if bad[key][:2]!='01' else '00')+bad[key][2:]
        (jail/(label+'.json')).write_text(json.dumps(bad))
    bad=bytearray(proof.read_bytes());bad[len(bad)//2]^=1;(jail/'byte-tamper.bin').write_bytes(bad)
    shutil.copy2(BASE/'baseline/mutated.bin',jail/'frozen-mutant.bin')
    assert run('other-key',[bins['preprocess'],'--program',ROOT/'guests/committed/hot-cell-increment.elf','--vk',jail/'other-vk.bin'])['exit']==0
    rejects={}
    for label,flag,value in [('wrong-output','--public','wrong-output.json'),('wrong-input','--public','wrong-input.json'),('cross-program','--vk','other-vk.bin'),('byte-tamper','--proof','byte-tamper.bin'),('frozen-mutant','--proof','frozen-mutant.bin')]:
        av=argv.copy();av[av.index(flag)+1]=value
        row=run(label,av,jail,True);rejects[label]=row['exit']>0
        assert rejects[label],label+' accepted or terminated by signal'
    assert run('build-fresh-probe',['bash',HERE/'build_fresh_probe.sh'])['exit']==0
    probe=run('fresh-adaptive-probe',[HERE/'fresh_probe','vk.bin','public.json','proof.bin','fresh-mutant.bin'],jail,True)
    assert probe['exit']==0 and 'FRESH_VS_ATTACK_REJECTED' in (OUT/'fresh-adaptive-probe.stdout').read_text()
    av=argv.copy();av[av.index('--proof')+1]='fresh-mutant.bin'
    row=run('fresh-adaptive-cli',av,jail,True);rejects['fresh-adaptive']=row['exit']>0
    assert rejects['fresh-adaptive']
    magic,version,log_t,retired=struct.unpack('<4sIII',proof.read_bytes()[:16])
    row=dict(source=meta['source'],input_sha256=sha(seed),T=1<<log_t,retired=retired,proof_bytes=proof.stat().st_size,
        cold_ms=statistics.median(r['cold_ms'] for r in cold),cpu_ms=statistics.median(r['cpu_ms'] for r in cold),
        warm_ms=statistics.median(warmms[1:]),rejects=rejects,cold_trials=cold,warm_ms_trials=warmms,
        hashes={str(p.relative_to(BASE)):sha(p) for p in [program,seed,proof,public,vk,jail/'frozen-mutant.bin',jail/'fresh-mutant.bin']},
        source_sha256=meta['source_files_sha256'],binary_sha256=meta['binary_sha256'])
    (OUT/'summary.json').write_text(json.dumps(row,indent=2))
    columns=['source','input_sha256','T','retired','proof_bytes','cold_ms','cpu_ms','warm_ms','rejects']
    print(' | '.join(columns));print(' | '.join(str(row[n]) for n in columns))
    print('SPARTAN_C3_FRESH_FROZEN_ATTACK_LADDER_PASS')
if __name__=='__main__':main()
