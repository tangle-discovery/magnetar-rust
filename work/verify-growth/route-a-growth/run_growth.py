#!/usr/bin/env python3
"""Fresh, matched-source/input/host verifier ladder. No protocol mutations.
Run from the repository root. Default reuses ONLY this run's preserved seeds.
"""
import argparse, datetime, hashlib, json, os, pathlib, re, resource
import statistics, struct, subprocess, sys, time

ROOT = pathlib.Path(__file__).resolve().parents[3]
ARM = ROOT / 'work/verify-growth/route-a-growth'
NATIVE = ARM / 'native'
SOURCES = {'main': ('a19cd9f35a8602ae5b0e06485a71b82483afcb20',ROOT.parent/'route-a-exact-main'),
           'rc3': ('112c26573e242ca91f60ab1f885e1ca956c6faac',ROOT.parent/'route-a-rc3')}
ENV = {**os.environ,'CARGO_HOME':'/home/agent/.cargo','RUSTUP_HOME':'/home/agent/.rustup',
       'PATH':'/home/agent/.cargo/bin:'+os.environ['PATH'],'RUSTC_WRAPPER':'',
       'RUSTC_WORKSPACE_WRAPPER':'','MAGNETAR_THREADS':'6','RAYON_NUM_THREADS':'6'}
for key in ['RUSTFLAGS','CARGO_ENCODED_RUSTFLAGS','MAGNETAR_VERIFY_REPEAT','MAGNETAR_TIMING']:
    ENV.pop(key,None)
def sha(p): return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
def save(p,obj):
    pathlib.Path(p).write_text(json.dumps(obj,indent=2,sort_keys=True)+'\n')
def run(argv, stem, cwd=ROOT, extra=None, expected=0):
    """Actual process wall and wait4 per-child resource usage; raw streams retained."""
    stem = pathlib.Path(stem); stem.parent.mkdir(parents=True,exist_ok=True)
    argv = [str(x) for x in argv]
    env = {**ENV,**(extra or {})}
    start=time.perf_counter_ns()
    with open(str(stem)+'.stdout','wb') as out, open(str(stem)+'.stderr','wb') as err:
        p=subprocess.Popen(argv,cwd=cwd,env=env,stdout=out,stderr=err)
        _,status,usage=os.wait4(p.pid,0)
        p.returncode=os.waitstatus_to_exitcode(status)
    elapsed=time.perf_counter_ns()-start
    receipt={'argv':argv,'cwd':str(cwd),'env':{k:env[k] for k in [
        'CARGO_HOME','RUSTUP_HOME','RUSTC_WRAPPER','RUSTC_WORKSPACE_WRAPPER',
        'MAGNETAR_THREADS','RAYON_NUM_THREADS']},'extra_env':extra or {},
        'timestamp_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'exit_code':p.returncode,'wall_ms':elapsed/1e6,'user_s':usage.ru_utime,
        'system_s':usage.ru_stime,'peak_rss_kib':usage.ru_maxrss,
        'stdout_sha256':sha(str(stem)+'.stdout'),'stderr_sha256':sha(str(stem)+'.stderr')}
    save(str(stem)+'.receipt.json',receipt)
    if expected is not None and p.returncode != expected:
        raise RuntimeError(f'{argv[0]} exit={p.returncode}: {stem}.stderr')
    return receipt
def hardware():
    run(['lscpu'],NATIVE/'hardware-lscpu')
    run(['uname','-a'],NATIVE/'hardware-uname')
    snap={'affinity':sorted(os.sched_getaffinity(0)),'platform':sys.platform,
          'time_utc':datetime.datetime.now(datetime.timezone.utc).isoformat()}
    for name in ['cpu.max','cpu.stat','cpuset.cpus.effective','memory.max',
                 'memory.current','memory.events','memory.peak','memory.swap.max',
                 'cpu.pressure','memory.pressure','io.pressure']:
        p=pathlib.Path('/sys/fs/cgroup')/name
        if p.exists(): snap[name]=p.read_text()
    snap['proc_meminfo']=pathlib.Path('/proc/meminfo').read_text()
    save(NATIVE/'hardware.json',snap)
def build():
    for side,(commit,source) in SOURCES.items():
        head=subprocess.check_output(['git','rev-parse','HEAD'],cwd=source,text=True).strip()
        assert head==commit,(head,commit)
        assert not subprocess.check_output(['git','diff','--name-only'],cwd=source)
        run(['cargo','build','--release','--offline','--locked'],NATIVE/(side+'-build-confirm'),source)
        run(['rustc','-vV'],NATIVE/(side+'-rustc'),source)
        receipt={'source':head,'branch':'detached','worktree':str(source),
                 'Cargo.toml_sha256':sha(source/'Cargo.toml'),
                 'Cargo.lock_sha256':sha(source/'Cargo.lock'),
                 'binaries':{x:sha(source/'target/release'/x) for x in [
                     'magnetar-preprocess','magnetar-prove','magnetar-verify','rvrun','normalize']}}
        save(NATIVE/(side+'-source.json'),receipt)
    source=SOURCES['main'][1]
    lib=list((source/'target/release/deps').glob('libmvm-*.rlib'))
    assert len(lib)==1,lib
    run(['rustc','--edition=2021','-O','-C','panic=abort',ARM/'count_trace.rs','--extern',f'mvm={lib[0]}',
         '-L',f'dependency={source}/target/release/deps','-o',ARM/'count_trace'],NATIVE/'count-build')
def reference(elf,seed,n,iterations,stem):
    sys.path.insert(0,str(SOURCES['main'][1]/'scripts/referee'))
    from rvref import VM
    data=elf.read_bytes()
    assert data[:7]==b'\x7fELF\x02\x01\x01'
    assert struct.unpack_from('<HH',data,16)==(2,243)
    assert struct.unpack_from('<I',data,48)[0]==0
    entry,phoff=struct.unpack_from('<QQ',data,24)
    entsize,num=struct.unpack_from('<HH',data,54); assert entsize==56
    segs=[]
    for i in range(num):
        typ,flags,off,addr,_,filesz,memsz,_=struct.unpack_from('<IIQQQQQQ',data,phoff+i*entsize)
        if typ==1: segs.append((addr,flags,data[off:off+filesz],memsz))
    vm=VM(segs,entry,max_cycles=n)
    output=vm.run(seed)
    _,x,y,_=struct.unpack('<QQQQ',seed)
    for _ in range(iterations): x,y=y,(x+y)&((1<<64)-1)
    expected=struct.pack('<Q',x)
    assert output==expected,(output.hex(),expected.hex())
    result={'independent_python_RV64I_cycles':vm.cycles,'output':output.hex(),
            'model_output':expected.hex(),'iterations':iterations,
            'rvref_sha256':sha(SOURCES['main'][1]/'scripts/referee/rvref.py')}
    save(stem,result)
    return result
def prepare(points):
    source=SOURCES['main'][1]
    seedpath=NATIVE/'seed.bin'
    if not seedpath.exists(): seedpath.write_bytes(os.urandom(32))
    seed=seedpath.read_bytes(); assert len(seed)==32
    # Same source and baseline loop calibration, freshly compiled. Every final
    # point must independently confirm both retired and virtual count buckets.
    for k in points:
        d=NATIVE/f'alu-e{k}'; d.mkdir(exist_ok=True)
        iters=int((0.98*(1<<k)+361)/7.015625)
        for attempt in range(5):
            elf=d/'guest.elf'; raw=d/'guest.raw.elf'
            argv=['rustc','--edition','2021','-C','opt-level=3','-C',
                'target-feature=-m,-a,-c,-zmmul,-zaamo,-zalrsc,-zca,+zbb,-zbb',
                '-C','panic=abort','-C','code-model=small','--target','riscv64imac-unknown-none-elf',
                '-C',f'link-arg=-T{source}/guests/link.ld','-C','link-arg=--build-id=none',
                source/'guests/scale/src/fibonacci-scale/main.rs','-o',raw]
            run(argv,d/f'compile-{attempt}',source,{'SCALE_ITERS':str(iters)})
            run([source/'target/release/normalize',raw,elf],d/f'normalize-{attempt}')
            run([ARM/'count_trace',elf,seedpath,1<<k],d/f'trace-{attempt}')
            trace=json.loads((d/f'trace-{attempt}.stdout').read_text())
            if trace['padded_T']==1<<k and 1<<(k-1)<trace['retired']<=1<<k: break
            iters=max(1,int(iters*(0.75*(1<<k))/max(trace['virtual_executed'],trace['retired'])))
        else: raise RuntimeError(f'calibration failed at {k}')
        ref=reference(elf,seed,1<<k,iters,d/'independent-reference.json')
        assert ref['independent_python_RV64I_cycles']==trace['retired']
        assert ref['output']==trace['output']
        save(d/'workload.json',{**trace,'iterations':iters,'shape':'ALU fibonacci-scale',
             'guest_source_sha256':sha(source/'guests/scale/src/fibonacci-scale/main.rs'),
             'ELF_sha256':sha(elf),'seed_hex':seed.hex(),'seed_sha256':sha(seedpath),
             'trace_scope':'virtual_executed excludes HALT padding; padded_T includes first HALT record'})
        print(f'prepared e{k}: {trace}',flush=True)
def measure(points):
    for k in points:
        d=NATIVE/f'alu-e{k}'; w=json.loads((d/'workload.json').read_text()); n=1<<k
        for side,(commit,source) in SOURCES.items():
            out=d/side; out.mkdir(exist_ok=True)
            binary=source/'target/release'
            run([binary/'magnetar-preprocess','--program',d/'guest.elf','--vk',out/'vk.bin'],out/'preprocess')
            print(f'start prove {side} e{k}',flush=True)
            run([binary/'magnetar-prove','--program',d/'guest.elf','--input',NATIVE/'seed.bin',
                 '--cycles',n,'--proof',out/'proof.bin','--public',out/'public.json'],out/'prove',
                extra={'MAGNETAR_TIMING':'1'})
            proof=(out/'proof.bin').read_bytes(); public=json.loads((out/'public.json').read_text())
            _,_,lt,retired=struct.unpack_from('<IIII',proof)
            assert 1<<lt==w['padded_T'] and retired==w['retired']
            assert public['input']==w['seed_hex'] and public['output']==w['output']
            assert (out/'vk.bin').stat().st_size<=4096
            cmd=[binary/'magnetar-verify','--vk',out/'vk.bin','--cycles',n,
                 '--proof',out/'proof.bin','--public',out/'public.json']
            # One process-start warmup followed by 5 fresh processes: parse,
            # file I/O, startup and compute all included in perf_counter wall.
            run(cmd,out/'process-warmup')
            process=[run(cmd,out/f'process-{i}')['wall_ms'] for i in range(1,6)]
            run(cmd,out/'compute-repeat',extra={'MAGNETAR_VERIFY_REPEAT':'6'})
            log=(out/'compute-repeat.stderr').read_text()
            warm=[float(v) for v in re.findall(r'\[verify-warm\] run \d+/6 ([0-9.]+) ms ACCEPT',log)]
            assert len(warm)==6,log
            # Scoped timing breakdown is a separate diagnostic process.
            run(cmd,out/'verify-stage',extra={'MAGNETAR_TIMING':'1'})
            bad=bytearray(proof); bad[len(bad)//2]^=1; (out/'proof.bad.bin').write_bytes(bad)
            badpublic=dict(public); badpublic['output']=bytes([bytes.fromhex(public['output'])[0]^1]).hex()+public['output'][2:]
            save(out/'public.bad.json',badpublic)
            wrong=out/'wrong-vk.bin'
            run([binary/'magnetar-preprocess','--program',NATIVE/'alu-e12/guest.elf',
                 '--vk',wrong],out/'cross-preprocess') if k!=12 else run([
                 binary/'magnetar-preprocess','--program',source/'guests/stream-copy.elf',
                 '--vk',wrong],out/'cross-preprocess')
            for name,old,new in [('proof','--proof',out/'proof.bad.bin'),
                                  ('output','--public',out/'public.bad.json'),
                                  ('crosskey','--vk',wrong)]:
                altered=list(cmd); altered[altered.index(old)+1]=new
                receipt=run(altered,out/('reject-'+name),expected=None)
                assert receipt['exit_code']!=0,f'{name} accepted'
            result={**w,'source':commit,'side':side,'proof_bytes':len(proof),
                'proof_sha256':sha(out/'proof.bin'),'public_sha256':sha(out/'public.json'),
                'vk_sha256':sha(out/'vk.bin'),'vk_bytes':(out/'vk.bin').stat().st_size,
                'process_start_ms':process,'process_start_median_ms':statistics.median(process),
                'compute_runs_ms_including_warmup':warm,'compute_median_ms':statistics.median(warm[1:]),
                'assessment':'observed; independent same-host rerun pending'}
            save(out/'result.json',result)
            print(f'complete {side} e{k}: process={result["process_start_median_ms"]:.3f}ms compute={result["compute_median_ms"]:.3f}ms bytes={len(proof)}',flush=True)
        summarize()
def summarize():
    results=[]
    for p in sorted(NATIVE.glob('alu-e*/main/result.json'))+sorted(NATIVE.glob('alu-e*/rc3/result.json')):
        results.append(json.loads(p.read_text()))
    growth={}
    for side in SOURCES:
        rows={r['requested_cycles']:r for r in results if r['side']==side}
        growth[side]={'result':'UNKNOWN','reason':'fresh e12/e20 pair incomplete'}
        if 4096 in rows and 1048576 in rows:
            growth[side]={scope:rows[1048576][scope]/rows[4096][scope] for scope in [
                'process_start_median_ms','compute_median_ms']}
            growth[side]['observed_le_8x']=all(x<=8 for x in growth[side].values())
            growth[side]['independent_remeasurement']='PENDING'
    save(NATIVE/'summary.json',{'rows':results,'growth':growth})
    print('GROWTH '+json.dumps(growth,sort_keys=True),flush=True)
if __name__=='__main__':
    ap=argparse.ArgumentParser(); ap.add_argument('mode',choices=['prepare','measure','summary','build','hardware','all'])
    ap.add_argument('--points',nargs='+',type=int,default=[12,14,16,18,20]); args=ap.parse_args()
    NATIVE.mkdir(parents=True,exist_ok=True)
    if args.mode in ['all','hardware']: hardware()
    if args.mode in ['all','build']: build()
    if args.mode in ['all','prepare']: prepare(args.points)
    if args.mode in ['all','measure']: measure(args.points)
    if args.mode=='summary': summarize()
