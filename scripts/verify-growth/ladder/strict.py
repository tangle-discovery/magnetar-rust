#!/usr/bin/env python3
"""Strict CLI controls. Never regenerates completed baseline large proofs."""
import argparse, hashlib, json, os, pathlib, re, shutil, struct, subprocess, sys, time
import jail
R = pathlib.Path(__file__).resolve().parents[3]
O = R / 'benches/verify-growth/ladder/strict'
B = R / 'target/release'
ENV = {k:v for k,v in os.environ.items() if not k.startswith('MAGNETAR_')}
ENV.update(MAGNETAR_THREADS='8', RAYON_NUM_THREADS='8', RUSTC_WRAPPER='')
ENV['PATH']='/opt/cache/cargo/bin:'+ENV['PATH']
os.sched_setaffinity(0,set(range(8)))
O.mkdir(parents=True,exist_ok=True)
def sha(p): return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
def save(p,v): pathlib.Path(p).write_text(json.dumps(v,indent=2)+'\n')
def capture(argv): return subprocess.check_output(argv,cwd=R,env=ENV,text=True,stderr=subprocess.STDOUT).strip()
def run(label,argv,expected=None,jailed=False,env=None,forbidden=None):
    argv=list(map(str,argv)); dest=O/label; dest.parent.mkdir(parents=True,exist_ok=True)
    artifacts={}
    for i,a in enumerate(argv[:-1]):
        if a in ['--program','--input','--vk','--proof','--public']:
            p=pathlib.Path(argv[i+1])
            if p.is_file(): artifacts[str(p)]={'sha256':sha(p),'bytes':p.stat().st_size}
    exe=pathlib.Path(argv[0]); binary_sha=sha(exe) if exe.is_file() else None
    preexec=None; isolation=None
    if jailed:
        allowed=[argv[i+1] for i,a in enumerate(argv[:-1]) if a in ['--vk','--proof','--public']]
        forbidden=forbidden or [R/'guests/fibonacci.elf',R/'crates/mprove/src/bin/magnetar-verify.rs']
        isolation={'allowed':allowed,'forbidden':list(map(str,forbidden)),'method':'Landlock read/execute allowlist; assert EACCES'}
        preexec=lambda:jail.restrict(argv[0],allowed,forbidden,True)
    started=time.time(); t=time.perf_counter_ns()
    with open(str(dest)+'.stdout','wb') as out,open(str(dest)+'.stderr','wb') as err:
        p=subprocess.Popen(argv,cwd=R,env=env or ENV,stdout=out,stderr=err,preexec_fn=preexec)
        _,status,ru=os.wait4(p.pid,0); p.returncode=os.waitstatus_to_exitcode(status)
    rec={'argv':argv,'cwd':str(R),'exit':p.returncode,'started_unix':started,'cold_ms':(time.perf_counter_ns()-t)/1e6,
        'user_ms':ru.ru_utime*1000,'system_ms':ru.ru_stime*1000,'cpu_ms':(ru.ru_utime+ru.ru_stime)*1000,'maxrss_kib':ru.ru_maxrss,
        'input_artifacts':artifacts,'executable_sha256':binary_sha,'stdout_sha256':sha(str(dest)+'.stdout'),'stderr_sha256':sha(str(dest)+'.stderr'),
        'source_commit':capture(['git','rev-parse','HEAD']),'snapshot_sha256':sha(O/'snapshot.json') if (O/'snapshot.json').exists() else None,
        'affinity':sorted(os.sched_getaffinity(0)),'settings':{k:v for k,v in (env or ENV).items() if k.startswith('MAGNETAR_') or k in ['RAYON_NUM_THREADS','RUSTFLAGS','RUSTC_WRAPPER']},'isolation':isolation}
    save(str(dest)+'.json',rec)
    print(label,'exit',rec['exit'],'wall_ms',round(rec['cold_ms'],3),flush=True)
    if expected is not None: assert rec['exit']==expected,(label,rec['exit'],pathlib.Path(str(dest)+'.stderr').read_text()[-2000:])
    return rec

def snapshot():
    ws=R.parent
    files=[p for base in [ws/'inputs',ws/'skills'] for p in sorted(base.rglob('*')) if p.is_file()]
    src=[p for base in [R/'crates',R/'vendor',R/'.cargo'] for p in sorted(base.rglob('*')) if p.is_file()]
    src += [R/n for n in ['Cargo.toml','Cargo.lock','magnetar.json']]
    data={'utc':capture(['date','-u','+%FT%TZ']),'hostname':capture(['hostname']),'workspace':str(ws),'branch':capture(['git','branch','--show-current']),
        'commit':capture(['git','rev-parse','HEAD']),'tree':capture(['git','rev-parse','HEAD^{tree}']),
        'declared_model':{'harness':'codex','provider':'openai','model':'gpt-6.1-sol','reasoningEffort':'xhigh','credentialSource':'subscription'},
        'effective_provider_receipt':'UNKNOWN','cost':'UNKNOWN','tokens':'UNKNOWN','physical_host_identity':'UNKNOWN','fleet_live_boxes':'UNKNOWN; one executing container observed',
        'mounts':{str(p.relative_to(ws)):{'sha256':sha(p),'bytes':p.stat().st_size} for p in files},
        'source':{str(p.relative_to(R)):sha(p) for p in src},'compiler':capture(['rustc','-Vv']),'cargo':capture(['cargo','-V']),
        'lscpu':capture(['lscpu']),'uname':capture(['uname','-a']),'limits':pathlib.Path('/proc/self/limits').read_text(),
        'cgroup':{n:(pathlib.Path('/sys/fs/cgroup')/n).read_text() for n in ['cpu.max','memory.max','memory.events','cpuset.cpus.effective']},
        'affinity':sorted(os.sched_getaffinity(0)),'settings':{k:v for k,v in ENV.items() if k.startswith('MAGNETAR_') or k in ['RAYON_NUM_THREADS','RUSTFLAGS','RUSTC_WRAPPER']},
        'profile':(R/'Cargo.toml').read_text(),'binary':{str(p.relative_to(R)):sha(p) for p in [B/n for n in ['magnetar-preprocess','magnetar-prove','magnetar-verify','rvrun']] if p.exists()}}
    save(O/'snapshot.json',data)

def controls():
    d=O/'control'; d.mkdir(exist_ok=True)
    for name in ['magnetar-prove','magnetar-verify']:
        source=d/(name+'.rs'); source.write_text(capture(['git','show','c02cc07:crates/mprove/src/bin/'+name+'.rs'])+'\n')
        argv=['/opt/cache/cargo/bin/rustc','--edition=2021',source,'--crate-name',name.replace('-','_'),'-C','opt-level=3','-C','lto=thin','-C','codegen-units=4','-C','panic=abort','-L','dependency='+str(B/'deps')]
        for dep in ['mprove','mvm','libc','mpcs']:
            paths=list((B/'deps').glob('lib'+dep+'-*.rlib')); assert len(paths)==1,(dep,paths)
            argv+=['--extern',dep+'='+str(paths[0])]
        argv+=['-o',d/name]; run('control/build-'+name,argv,0)

def verify(label,d,n,proof=None,public=None,vk=None,binary=None,warm=None,expected=None):
    argv=[binary or B/'magnetar-verify','--vk',vk or d/'vk.bin','--cycles',n,'--proof',proof or d/'proof.bin','--public',public or d/'public.json']
    env=dict(ENV)
    if warm:env['MAGNETAR_VERIFY_REPEAT']=str(warm)
    return run(label,argv,expected,jailed=True,env=env,forbidden=[d/'program.elf',R/'crates/mprove/src/bin/magnetar-verify.rs'])
def prove(label,d,n,proof=None,public=None,binary=None,expected=0):
    return run(label,[binary or B/'magnetar-prove','--program',d/'program.elf','--input',d/'input.bin','--cycles',n,'--proof',proof or d/'proof.bin','--public',public or d/'public.json'],expected)
def pp(label,d):return run(label,[B/'magnetar-preprocess','--program',d/'program.elf','--vk',d/'vk.bin'],0)
def header(p):
    magic,version,lt,ret=struct.unpack_from('<4sIII',p.read_bytes());assert magic==b'MAGP'
    return {'T':1<<lt,'retired':ret,'proof_bytes':p.stat().st_size,'proof_sha256':sha(p),'version':version}
def outputs(d,n):
    p=json.loads((d/'public.json').read_text()); h=header(d/'proof.bin')
    assert h['retired']==n and p['input']==(d/'input.bin').read_bytes().hex()
    return p,h

def ladder():
    import audit
    rows=[]
    for k in [12,14]:
        d=O/f'fresh-e{k}';d.mkdir(exist_ok=True)
        if not (d/'input.bin').exists():audit.guest(k,d)
        ind=json.loads((d/'independent.json').read_text());n=ind['retired'];pp(f'fresh-e{k}/pp',d)
        prove(f'fresh-e{k}/prove-at-retired',d,n);pub,h=outputs(d,n);assert pub['output']==ind['output']
        for v in [n-1,1,0,n,n+1,h['T'],h['T']+1,2*h['T'],4294967295]:
            verify(f'fresh-e{k}/verify-{v}',d,v,expected=0 if v>=n else 1)
        for v in [n-1,1,0]:
            p=d/f'over-{v}.bin';j=d/f'over-{v}.json';assert not p.exists() and not j.exists()
            prove(f'fresh-e{k}/prove-reject-{v}',d,v,p,j,expected=1);assert not p.exists() and not j.exists()
        # A loose upper bound must not force a huge padded trace allocation.
        prove(f'fresh-e{k}/prove-loose',d,4294967295,d/'loose.bin',d/'loose.json')
        assert (d/'loose.bin').read_bytes()==(d/'proof.bin').read_bytes()
        rejects=0
        for field in ['input','output','program']:
            bad=dict(pub);v=bytearray.fromhex(bad[field]);v[0]^=1;bad[field]=v.hex();p=d/f'bad-{field}.json';save(p,bad)
            verify(f'fresh-e{k}/mutate-{field}',d,n,public=p,expected=1);rejects+=1
        data=(d/'proof.bin').read_bytes();positions=set([0,4,8,12,15,16,len(data)//2,len(data)-1]);off=16
        while off<len(data):
            size=struct.unpack_from('<I',data,off)[0];assert size>0 and off+4+size<=len(data)
            positions.update([off,off+4,off+3+size]);off+=4+size
        assert off==len(data)
        for pos in sorted(positions):
            b=bytearray(data);b[pos]^=1;p=d/f'bad-byte-{pos}.bin';p.write_bytes(b)
            verify(f'fresh-e{k}/mutate-byte-{pos}',d,n,proof=p,expected=1);rejects+=1
        # Header retired forged down to1 must be rejected even at N=1.
        b=bytearray(data);struct.pack_into('<I',b,12,1);p=d/'retired-one.bin';p.write_bytes(b)
        verify(f'fresh-e{k}/mutate-retired-one',d,1,proof=p,expected=1);rejects+=1
        samples=[verify(f'fresh-e{k}/cold-{i}',d,n,expected=0) for i in range(3)]
        warm=verify(f'fresh-e{k}/warm',d,n,warm=4,expected=0)
        rows.append(dict(source=capture(['git','rev-parse','HEAD']),input_sha256=sha(d/'input.bin'),**h,rejects=rejects,cold_ms=[r['cold_ms'] for r in samples],cpu_ms=[r['cpu_ms'] for r in samples],warm_log=f'fresh-e{k}/warm.stderr'))
    for k,other in [(12,14),(14,12)]:
        d=O/f'fresh-e{k}';x=O/f'fresh-e{other}';n=header(d/'proof.bin')['retired']
        verify(f'fresh-e{k}/cross-program',d,n,vk=x/'vk.bin',expected=1)
        bad=json.loads((d/'public.json').read_text());bad['program']=json.loads((x/'public.json').read_text())['program'];p=d/'cross-matching.json';save(p,bad)
        verify(f'fresh-e{k}/cross-program-matching',d,n,vk=x/'vk.bin',public=p,expected=1)
    # Reuse retained large proof only; never reprove completed e20 baseline.
    d=O.parent/'e20';n=header(d/'proof.bin')['retired'];t=header(d/'proof.bin')['T']
    for v in [0,1,n-1,n,t,t+1]:verify(f'retained-e20/verify-{v}',d,v,expected=0 if v>=n else 1)
    save(O/'ladder-summary.json',rows)
    print('STRICT LADDER PASS',flush=True)


def isolation_recheck():
    # Replay verifier controls only; retain already completed fresh proofs.
    records=sorted([p for pat in ['fresh-e12/*.json','fresh-e14/*.json','retained-e20/*.json'] for p in O.glob(pat)])
    count=0
    for p in records:
        rec=json.loads(p.read_text())
        if not isinstance(rec,dict) or not rec.get('isolation'):continue
        argv=rec['argv']; d=O.parent/'e20' if p.parent.name=='retained-e20' else p.parent
        run('isolation-fixed/'+str(p.relative_to(O).with_suffix('')),argv,rec['exit'],True,
            dict(ENV,**({'MAGNETAR_VERIFY_REPEAT':'4'} if p.stem=='warm' else {})),
            [d/'program.elf',R/'crates/mprove/src/bin/magnetar-verify.rs'])
        count+=1
    print('EXACT PROGRAM EACCES RECHECK',count,flush=True)

def matrix():
    guests=json.loads((R/'magnetar.json').read_text())['guests'];assert len(guests)==15
    rows=[]
    for name,path in guests.items():
        d=O/'matrix'/name;d.mkdir(parents=True,exist_ok=True)
        if not (d/'program.elf').exists():shutil.copyfile(R/path,d/'program.elf')
        if not (d/'input.bin').exists():(d/'input.bin').write_bytes(os.urandom(32))
        ref=run(f'matrix/{name}/reference',[B/'rvrun',d/'program.elf',(d/'input.bin').read_bytes().hex(),'--cycles',20000000],0)
        n=int(re.search(r'cycles: (\d+)',(d/'reference.stderr').read_text()).group(1));refout=(d/'reference.stdout').read_text().strip()
        pp(f'matrix/{name}/pp',d)
        # Native original CLI control, on the SAME retained fresh seed.
        old=prove(f'matrix/{name}/original-4096',d,4096,d/'original-proof.bin',d/'original-public.json',O/'control/magnetar-prove')
        oldh=header(d/'original-proof.bin');oldpub=json.loads((d/'original-public.json').read_text());assert oldh['retired']==n and oldpub['output']==refout
        verify(f'matrix/{name}/original-verify-4096',d,4096,d/'original-proof.bin',d/'original-public.json',binary=O/'control/magnetar-verify',expected=0)
        strict=prove(f'matrix/{name}/strict-4096',d,4096,expected=0 if n<=4096 else 1)
        if n>4096:
            assert not (d/'proof.bin').exists() and not (d/'public.json').exists()
            verify(f'matrix/{name}/strict-original-proof-4096',d,4096,d/'original-proof.bin',d/'original-public.json',expected=1)
            prove(f'matrix/{name}/strict-at-retired',d,n)
        pub,h=outputs(d,n);assert pub['output']==refout
        verify(f'matrix/{name}/strict-verify-at-retired',d,n,expected=0)
        verify(f'matrix/{name}/strict-verify-below-retired',d,n-1,expected=1)
        rows.append({'guest':name,'program_sha256':sha(d/'program.elf'),'input_sha256':sha(d/'input.bin'),'retired':n,'T':h['T'],'output':pub['output'],'proof_bytes':h['proof_bytes'],
            'proof_sha256':h['proof_sha256'],'vk_sha256':sha(d/'vk.bin'),'public_sha256':sha(d/'public.json'),'original4096_exit':old['exit'],'original_proof':oldh,
            'strict4096_exit':strict['exit'],'strict_at_retired_exit':0,'strict_verify_at_retired':0,'strict_verify_below_retired':1})
        save(O/'matrix-summary.json',rows)
    print('STRICT MATRIX COMPLETE 15',flush=True)

def gates():
    run('required-build',['/opt/cache/cargo/bin/cargo','build','--release','--offline','--locked'],0)
    # Preserve exact default selfcheck outcome; no GUEST/ceiling/check edit.
    rec=run('selfcheck',['/bin/bash','scripts/selfcheck.sh'])
    print('SELFCHECK EXIT',rec['exit'],flush=True)

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('stage',choices=['snapshot','controls','ladder','isolation_recheck','matrix','gates']);a=ap.parse_args();globals()[a.stage]()
