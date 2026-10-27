#!/usr/bin/env python3
"""Fresh native spot checks; independent Python output formulas, no gate edits."""
import hashlib, json, os, pathlib, platform, resource, struct, subprocess, time
root=pathlib.Path(__file__).resolve().parents[3]
os.chdir(root)
arm=pathlib.Path('work/verify-growth/verifier-source-audit')
dest=arm/'artifacts/cli'
dest.mkdir(parents=True,exist_ok=True)
seed_path=dest/'seed.bin'
if not seed_path.exists():
    frozen=dest/'seed.hex'
    seed_path.write_bytes(bytes.fromhex(frozen.read_text().strip()) if frozen.exists() else os.urandom(32))
seed=seed_path.read_bytes()
assert len(seed)==32
(dest/'seed.hex').write_text(seed.hex()+'\n')
commands=[]
env=dict(os.environ,MAGNETAR_THREADS='8')
def run(argv,label,expected=0,extra=None,cwd=None):
    e=env|dict(extra or {})
    t=time.perf_counter();before=resource.getrusage(resource.RUSAGE_CHILDREN)
    p=subprocess.run([str(x) for x in argv],env=e,capture_output=True,cwd=cwd)
    after=resource.getrusage(resource.RUSAGE_CHILDREN)
    row={'label':label,'argv':[str(x) for x in argv],'cwd':str(cwd or root),'env_overrides':{'MAGNETAR_THREADS':'8'}|dict(extra or {}),'rc':p.returncode,'wall_s':time.perf_counter()-t,'child_cpu_s':after.ru_utime+after.ru_stime-before.ru_utime-before.ru_stime,'stdout':p.stdout.decode(errors='replace'),'stderr':p.stderr.decode(errors='replace')}
    commands.append(row)
    (dest/(label+'.log')).write_text(json.dumps(row,indent=2)+'\n')
    assert (p.returncode==0)==(expected==0),row
    return p
def addi(rd,rs,imm):return (imm&4095)<<20|rs<<15|rd<<7|0x13
words=[]
for offset in [0,8,16,24]:
    words += [addi(10,0,offset),addi(17,0,2),0x73,addi(11,0,8),addi(17,0,3),0x73]
words += [addi(10,0,0),addi(17,0,93),0x73]
code=b''.join(struct.pack('<I',w) for w in words)
elf=bytearray(0x1000+len(code))
elf[:64]=struct.pack('<16sHHIQQQIHHHHHH',b'\x7fELF\x02\x01\x01'+bytes(9),2,243,1,0x10000,64,0,0,64,56,1,0,0,0)
elf[64:120]=struct.pack('<IIQQQQQQ',1,5,0x1000,0x10000,0x10000,len(code),len(code),0x1000)
elf[0x1000:]=code
fresh=dest/'fresh-seed-echo.elf';fresh.write_bytes(elf)
a,b,c,d=struct.unpack('<4Q',seed)
x,y=b,c
for _ in range(16+(a&31)):x,y=y,(x+y)&((1<<64)-1)
references={'fibonacci':struct.pack('<Q',x),'fresh-seed-echo':seed}
programs={'fibonacci':pathlib.Path('guests/fibonacci.elf'),'fresh-seed-echo':fresh}
bins={k:(root/'target/release'/('magnetar-'+k)) for k in ['preprocess','prove','verify']}
cases=[]
for name,program in programs.items():
    case=dest/name;case.mkdir(exist_ok=True)
    vk=case/'vk.bin';proof=case/'proof.bin';public=case/'public.json'
    run([bins['preprocess'],'--program',program,'--vk',vk],name+'-preprocess')
    run([bins['prove'],'--program',program,'--input',seed_path,'--cycles','4096','--proof',proof,'--public',public],name+'-prove')
    actual=json.loads(public.read_text())
    assert actual['input']==seed.hex()
    assert bytes.fromhex(actual['output'])==references[name]
    rv=run([root/'target/release/rvrun',program,seed.hex(),'--cycles','4096'],name+'-rvrun')
    assert rv.stdout.decode().strip()==references[name].hex()
    trace=json.loads(run([root/arm/'artifacts/trace-audit',program,seed_path],name+'-trace').stdout)
    wire=proof.read_bytes();trace['proof_header_log2T']=struct.unpack_from('<I',wire,8)[0]
    assert trace['padded_rows']==1<<trace['proof_header_log2T']
    args=[bins['verify'],'--vk',vk.resolve(),'--cycles','4096','--proof',proof.resolve(),'--public',public.resolve()]
    # Program-absent working directory only; this is not an OS filesystem jail.
    isolated=case/'no-program';isolated.mkdir(exist_ok=True)
    run(args,name+'-honest-profile',extra={'MAGNETAR_TIMING':'1','MAGNETAR_VERIFY_REPEAT':'4'},cwd=isolated.resolve())
    for field in ['input','output','program']:
        data=dict(actual);bs=bytearray(bytes.fromhex(data[field]));bs[0]^=1;data[field]=bs.hex()
        bad=case/('bad-'+field+'.json');bad.write_text(json.dumps(data)+'\n')
        changed=args.copy();changed[-1]=bad.resolve();run(changed,name+'-bad-'+field,expected=1)
    badproof=case/'bad-proof.bin';raw=bytearray(wire);raw[-1]^=1;badproof.write_bytes(raw)
    changed=args.copy();changed[-3]=badproof.resolve();run(changed,name+'-bad-proof',expected=1)
    retired=bytearray(wire);retired[12]^=1;(case/'bad-retired.bin').write_bytes(retired)
    changed=args.copy();changed[-3]=(case/'bad-retired.bin').resolve();run(changed,name+'-bad-retired',expected=1)
    for cycles in [0,1,2**20,2**32-1]:
        changed=args.copy();changed[4]=str(cycles)
        run(changed,name+'-cycles-'+str(cycles),expected=1 if cycles==0 else 0)
    cases.append({'name':name,'trace':trace,'reference_output':references[name].hex(),'vk_bytes':vk.stat().st_size,'proof_bytes':len(wire),'public':actual})
for i in range(2):
    c=dest/cases[i]['name'];other=dest/cases[1-i]['name']
    run([bins['verify'],'--vk',other/'vk.bin','--cycles','4096','--proof',c/'proof.bin','--public',c/'public.json'],cases[i]['name']+'-cross-key',expected=1)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
bound={str(p):sha(p) for p in dest.rglob('*') if p.is_file() and p.suffix in ['.bin','.elf','.json']}
bound.update({str(p):sha(p) for p in bins.values()})
bound.update({str(p):sha(p) for p in programs.values()})
bound[str(root/'target/release/rvrun')]=sha(root/'target/release/rvrun')
bound[str(root/arm/'artifacts/trace-audit')]=sha(root/arm/'artifacts/trace-audit')
receipt={'status':'OBSERVED_OPEN_CYCLE_BINDING','source':subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip(),'hardware':{'uname':platform.uname()._asdict(),'cpuinfo':pathlib.Path('/proc/cpuinfo').read_text(),'cpu.max':pathlib.Path('/sys/fs/cgroup/cpu.max').read_text(),'memory.max':pathlib.Path('/sys/fs/cgroup/memory.max').read_text(),'affinity':sorted(os.sched_getaffinity(0))},'seed_hex':seed.hex(),'cases':cases,'sha256':bound,'commands':commands,'scope':'Fresh independent formula outputs plus internal rvrun comparison; does not settle external reference-* claims or full soundness. No actual 2^20 prove, no 8x growth claim.'}
(dest/'receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
print('NATIVE_SPOTS_PASS honest=2 mutation_rejections=12 independent_formula_outputs=2; CYCLE_BINDING_OPEN positive_flags_all_accept')
