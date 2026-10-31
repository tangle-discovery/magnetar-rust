#!/usr/bin/env python3
"""Source-bound true-trace audit. No protocol implementation; native CLIs only."""
import argparse, ctypes, errno, hashlib, json, os, pathlib, re, statistics, struct, subprocess, sys, time
R = pathlib.Path(__file__).resolve().parents[3]
B = R / 'target/release'
O = R / 'benches/verify-growth/ladder'
ENV = dict(os.environ, MAGNETAR_THREADS='8', RAYON_NUM_THREADS='8', RUSTC_WRAPPER='')
for k in list(ENV):
    if k.startswith('MAGNETAR_') and k != 'MAGNETAR_THREADS': ENV.pop(k)
os.sched_setaffinity(0, set(range(8)))
O.mkdir(parents=True, exist_ok=True)
def digest(p): return hashlib.sha256(pathlib.Path(p).read_bytes()).hexdigest()
def save(p,v): pathlib.Path(p).write_text(json.dumps(v,indent=2)+'\n')
def run(label, argv, env=None, jail_info=None):
    # Identity checks happen outside CLI timing; only launch-to-wait is timed.
    input_artifacts={}
    for n,arg in enumerate(argv[:-1]):
        if str(arg) in ['--program','--input','--proof','--public','--vk']:
            path=pathlib.Path(argv[n+1])
            if path.is_file():input_artifacts[str(path)]={'sha256':digest(path),'bytes':path.stat().st_size}
    binary=pathlib.Path(argv[0]);binary_sha=digest(binary) if binary.is_file() else None
    t=time.perf_counter_ns()
    with open(O/(label+'.stdout'),'wb') as out, open(O/(label+'.stderr'),'wb') as err:
        preexec=None
        if jail_info:
            import jail
            preexec=lambda: jail.restrict(str(argv[0]),jail_info['allowed_files'],jail_info['forbidden_files'],True)
        p=subprocess.Popen(list(map(str,argv)),cwd=R,env=env or ENV,stdout=out,stderr=err,preexec_fn=preexec)
        _,status,ru=os.wait4(p.pid,0)
        p.returncode=os.waitstatus_to_exitcode(status)
    rec={'argv':list(map(str,argv)), 'cwd':str(R),'exit':p.returncode,'cold_ms':(time.perf_counter_ns()-t)/1e6,
         'user_ms':ru.ru_utime*1000,'system_ms':ru.ru_stime*1000,'cpu_ms':(ru.ru_utime+ru.ru_stime)*1000,'maxrss_kib':ru.ru_maxrss,
         'affinity':sorted(os.sched_getaffinity(0)),'settings':{k:ENV[k] for k in ('MAGNETAR_THREADS','RAYON_NUM_THREADS','RUSTC_WRAPPER')}}
    rec['input_artifacts']=input_artifacts
    rec['executable_sha256']=binary_sha
    rec['stdout_sha256']=digest(O/(label+'.stdout'))
    rec['stderr_sha256']=digest(O/(label+'.stderr'))
    rec['effective_settings']={k:v for k,v in (env or ENV).items() if k.startswith('MAGNETAR_') or k in ['RAYON_NUM_THREADS','RUSTC_WRAPPER']}
    rec['isolation']=jail_info or 'none'
    save(O/(label+'.json'),rec)
    print(label,json.dumps(rec),flush=True)
    return rec

def i(rd,rs,imm): return ((imm&4095)<<20)|(rs<<15)|(rd<<7)|0x13
def lui(rd,imm): return ((imm&0xfffff)<<12)|(rd<<7)|0x37
def add(rd,a,b): return (b<<20)|(a<<15)|(rd<<7)|0x33
def bne(a,b,n):
    n &=8191
    return ((n>>12)<<31)|(((n>>5)&63)<<25)|(b<<20)|(a<<15)|(1<<12)|(((n>>1)&15)<<8)|(((n>>11)&1)<<7)|0x63

def guest(k,d):
    # 16+5*n retired; no data-dependent loop bound. Input seeds Fibonacci.
    n=(3*(1<<k)//4-16)//5
    hi=(n+2048)>>12; lo=n-(hi<<12)
    ws=[i(17,0,2),i(10,0,8),0x73,i(9,10,0),i(10,0,16),0x73,i(18,10,0),lui(5,hi),i(5,5,lo),
        add(6,9,18),i(9,18,0),i(18,6,0),i(5,5,-1),bne(5,0,-16),i(10,9,0),i(11,0,8),i(17,0,3),0x73,i(10,0,0),i(17,0,93),0x73]
    code=struct.pack('<'+'I'*len(ws),*ws)
    eh=struct.pack('<16sHHIQQQIHHHHHH',b'\x7fELF\x02\x01\x01'+bytes(9),2,243,1,0x1000,64,0,0,64,56,1,0,0,0)
    ph=struct.pack('<IIQQQQQQ',1,5,120,0x1000,0x1000,len(code),len(code),4)
    (d/'program.elf').write_bytes(eh+ph+code)
    seed=os.urandom(32); (d/'input.bin').write_bytes(seed)
    # Independent interpreter for every instruction in this generated program.
    regs=[0]*32; regs[2]=0xfffff000; pc=0x1000; retired=0; out=bytearray()
    while True:
        w=ws[(pc-0x1000)//4]; pc+=4; retired+=1
        op=w&127; rd=w>>7&31; a=w>>15&31; b=w>>20&31
        imm=w>>20; imm-=4096 if imm&2048 else 0
        if op==0x13: regs[rd]=(regs[a]+imm)&((1<<64)-1)
        elif op==0x37: regs[rd]=(w&0xfffff000) if w<2**31 else ((w&0xfffff000)-2**32)&((1<<64)-1)
        elif op==0x33: regs[rd]=(regs[a]+regs[b])&((1<<64)-1)
        elif op==0x63:
            off=((w>>31)<<12)|(((w>>7)&1)<<11)|(((w>>25)&63)<<5)|(((w>>8)&15)<<1)
            if off&4096:off-=8192
            if regs[a]!=regs[b]:pc=pc-4+off
        elif w==0x73:
            if regs[17]==2: regs[10]=int.from_bytes(seed[regs[10]:regs[10]+8].ljust(8,b'\0'),'little')
            elif regs[17]==3:out+=regs[10].to_bytes(8,'little')[:regs[11]]
            elif regs[17]==93:
                assert regs[10]==0
                break
            else:raise ValueError('bad ecall')
        else:raise ValueError('bad opcode')
        regs[0]=0
    assert retired==16+5*n and 2**(k-1)<retired<=2**k
    x=int.from_bytes(seed[8:16],'little');y=int.from_bytes(seed[16:24],'little')
    for _ in range(n):x,y=y,(x+y)&((1<<64)-1)
    assert out==x.to_bytes(8,'little')
    save(d/'independent.json',{'iterations':n,'retired':retired,'output':out.hex(),'input_sha256':digest(d/'input.bin'),'program_sha256':digest(d/'program.elf'),'k':k})
    return retired

def prepare(k):
    d=O/f'e{k}';d.mkdir(exist_ok=True)
    if not (d/'independent.json').exists():guest(k,d)
    r=run(f'e{k}-rvrun',[B/'rvrun',d/'program.elf',(d/'input.bin').read_bytes().hex(),'--cycles',1<<k]);assert r['exit']==0
    independent=json.loads((d/'independent.json').read_text())
    assert (O/f'e{k}-rvrun.stdout').read_text().strip()==independent['output']
    assert f"cycles: {independent['retired']}" in (O/f'e{k}-rvrun.stderr').read_text()
    r=run(f'e{k}-preprocess',[B/'magnetar-preprocess','--program',d/'program.elf','--vk',d/'vk.bin']);assert r['exit']==0
    assert (d/'vk.bin').stat().st_size<=4096

def prove(k,cycles=None):
    d=O/f'e{k}'
    r=run(f'e{k}-prove',[B/'magnetar-prove','--program',d/'program.elf','--input',d/'input.bin','--cycles',cycles if cycles is not None else 1<<k,'--proof',d/'proof.bin','--public',d/'public.json'],dict(ENV,MAGNETAR_TIMING='1',MAGNETAR_RSS='1'))
    assert r['exit']==0
    data=(d/'proof.bin').read_bytes(); magic,ver,lt,ret=struct.unpack_from('<4sIII',data)
    ind=json.loads((d/'independent.json').read_text());pub=json.loads((d/'public.json').read_text())
    assert magic==b'MAGP' and (1<<lt)==1<<k and ret==ind['retired'] and pub['output']==ind['output']
    assert pub['input']==(d/'input.bin').read_bytes().hex()
    save(d/'identities.json',{'proof_T':1<<lt,'retired':ret,'version':ver,'proof_bytes':len(data),'files':{p.name:{'sha256':digest(p),'bytes':p.stat().st_size} for p in d.iterdir() if p.is_file() and p.name!='identities.json'}})

def verify(k,cycles=None,name='honest',proof=None,public=None,vk=None,warm=None,jail=True):
    d=O/f'e{k}';argv=[B/'magnetar-verify','--vk',vk or d/'vk.bin','--cycles',cycles if cycles is not None else 1<<k,'--proof',proof or d/'proof.bin','--public',public or d/'public.json']
    jail_info={'kind':'Landlock ABI4 read/execute allowlist', 'allowed_files':list(map(str,[vk or d/'vk.bin',proof or d/'proof.bin',public or d/'public.json'])), 'forbidden_files':list(map(str,[d/'program.elf',R/'crates/mprove/src/bin/magnetar-verify.rs']))} if jail else None
    env=dict(ENV)
    if warm:env['MAGNETAR_VERIFY_REPEAT']=str(warm)
    return run(f'e{k}-verify-{name}',argv,env,jail_info)

def probes(k):
    d=O/f'e{k}'; ind=json.loads((d/'independent.json').read_text())
    for c in [0,1,ind['retired']-1,ind['retired'],1<<k,(1<<k)+1,1<<(k+1)]:verify(k,cycles=c,name=f'cycles-{c}')
    for field in ['input','output','program']:
        pub=json.loads((d/'public.json').read_text());v=bytearray.fromhex(pub[field]);v[0]^=1;pub[field]=v.hex();f=d/f'bad-{field}.json';save(f,pub)
        assert verify(k,name=f'bad-{field}',public=f)['exit']!=0
    proof=bytearray((d/'proof.bin').read_bytes()); positions=set([0,8,12,16,len(proof)//4,len(proof)//2,len(proof)-1])
    section=16
    while section<len(proof):
        length=struct.unpack_from('<I',proof,section)[0]
        assert length>0 and section+4+length<=len(proof)
        positions.update([section,section+4,section+3+length])
        section+=4+length
    assert section==len(proof)
    positions=sorted(positions)
    for pos in positions:
        bad=bytearray(proof);bad[pos]^=1;f=d/f'bad-byte-{pos}.bin';f.write_bytes(bad)
        assert verify(k,name=f'byte-{pos}',proof=f)['exit']!=0
    other=O/'e12'/'vk.bin' if k!=12 else O/'e14'/'vk.bin'
    assert verify(k,name='cross-key',vk=other)['exit']!=0
    pub=json.loads((d/'public.json').read_text()); otherbytes=other.read_bytes()
    # Program digest occupies bytes 11..43 of version-1 Vk (wire.rs).
    from_off=11
    pub['program']=otherbytes[from_off:from_off+32].hex();f=d/'cross-identity.json';save(f,pub)
    assert verify(k,name='cross-key-matching-identity',vk=other,public=f)['exit']!=0

def floor(k):
    d=O/f'e{k}'
    r=run(f'e{k}-floor1',[B/'magnetar-prove','--program',d/'program.elf','--input',d/'input.bin','--cycles',1,'--proof',d/'floor1.bin','--public',d/'floor1.json'])
    assert r['exit']==0 and (d/'floor1.bin').read_bytes()==(d/'proof.bin').read_bytes()
    assert (d/'floor1.json').read_bytes()==(d/'public.json').read_bytes()
    print('FLOOR1 BYTE IDENTICAL',digest(d/'floor1.bin'),flush=True)

def measure(k):
    assert verify(k,name='jail',jail=True)['exit']==0
    for n in range(3):assert verify(k,name=f'cold-{n}')['exit']==0
    assert verify(k,name='warm',warm=4)['exit']==0

def snapshot():
    paths=sorted([p for p in R.rglob('*') if p.is_file() and (p.relative_to(R).parts[0] in ('crates','vendor','.cargo') or p.name in ('Cargo.toml','Cargo.lock','magnetar.json'))])
    save(O/'source-files.json',{str(p.relative_to(R)):digest(p) for p in paths})
    save(O/'binary-files.json',{str(p.relative_to(R)):digest(p) for p in [B/'magnetar-preprocess',B/'magnetar-prove',B/'magnetar-verify',B/'rvrun']})
    commands=[['git','rev-parse','HEAD'],['git','rev-parse','HEAD^{tree}'],['rustc','-Vv'],['cargo','-V'],['uname','-a'],['lscpu'],['ldd',str(B/'magnetar-verify')]]
    for n,c in enumerate(commands):run(f'environment-{n}',c)
    save(O/'limits.json',{'affinity':sorted(os.sched_getaffinity(0)), 'cgroups':{n:(pathlib.Path('/sys/fs/cgroup')/n).read_text() for n in ['memory.max','memory.current','memory.events','cpu.max','cpu.stat','cpuset.cpus.effective']},'profile':(R/'Cargo.toml').read_text(),'input_packet':{str(p):digest(p) for p in pathlib.Path('/home/agent/inputs').rglob('*') if p.is_file()}})

if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('stage',choices=['snapshot','prepare','prove','probes','measure','binding','floor']);a.add_argument('k',type=int,nargs='?',default=12);v=a.parse_args()
    if v.stage=='snapshot':snapshot()
    elif v.stage=='prepare':prepare(v.k)
    elif v.stage=='prove':prove(v.k)
    elif v.stage=='binding':prove(v.k,1);probes(v.k)
    elif v.stage=='floor':floor(v.k)
    elif v.stage=='probes':probes(v.k)
    elif v.stage=='measure':measure(v.k)
