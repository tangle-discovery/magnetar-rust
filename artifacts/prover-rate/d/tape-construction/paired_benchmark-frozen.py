#!/usr/bin/env python3
"""Matched legacy/new driver, same frozen release binary. Never runs 2^20."""
import hashlib,json,os,pathlib,platform,struct,subprocess,sys,time
ROOT=pathlib.Path(__file__).resolve().parents[4];HERE=pathlib.Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'scripts/referee'))
from rvasm import asm,write_elf
OUT=HERE/(sys.argv[1] if len(sys.argv)>1 else 'paired');OUT.mkdir(exist_ok=False)
BIN=ROOT/'target-tape-source/release';COUNT=ROOT/'target-tape-count/trace-receipt'
ENV=os.environ|{'PATH':'/opt/cache/cargo/bin:'+os.environ['PATH'],'MAGNETAR_THREADS':'4','MAGNETAR_TIMING':'1','MAGNETAR_TAPE_CONSTRUCTION_REPORT':'1'}
ENV.pop('RUSTC_WRAPPER',None)
commands=[]
def run(name,argv,env=ENV,check=True):
    argv=list(map(str,argv));begin=time.monotonic()
    with (OUT/(name+'.log')).open('w') as f:
        p=subprocess.Popen(argv,cwd=ROOT,env=env,stdout=f,stderr=subprocess.STDOUT)
        _,status,r=os.wait4(p.pid,0);p.returncode=os.waitstatus_to_exitcode(status)
    d={'name':name,'argv':argv,'exit':p.returncode,'wall_s':time.monotonic()-begin,'user_s':r.ru_utime,'system_s':r.ru_stime,'cpu_s':r.ru_utime+r.ru_stime,'maxrss_kib':r.ru_maxrss}
    commands.append(d);(OUT/'commands.json').write_text(json.dumps(commands,indent=2)+'\n')
    if check:assert p.returncode==0,d
    return d

def read_trace(name,program,cycles):
    d=run(name,[COUNT,program,HERE/'native/input.bin',str(cycles)],check=False)
    lines=(OUT/(name+'.log')).read_text().splitlines()
    return json.loads(next(l for l in lines if l.startswith('{')))

def make_loop(iterations):
    def li(reg,x):
        hi=(x+2048)>>12;lo=x-(hi<<12)
        return [asm('lui',reg,hi),asm('addi',reg,reg,lo)]
    w=[asm('addi','a0','zero',0),asm('addi','a7','zero',2),asm('ecall'),asm('addi','s1','a0',0)]+li('t0',iterations)
    w += [asm('addi','s1','s1',1),asm('addi','t0','t0',-1),asm('bne','t0','zero',-8)]
    w += [asm('addi','a0','s1',0),asm('addi','a1','zero',8),asm('addi','a7','zero',3),asm('ecall'),asm('addi','a0','zero',0),asm('addi','a7','zero',93),asm('ecall')]
    path=OUT/('genuine-e16-'+str(iterations)+'.elf')
    write_elf(path,[{'vaddr':0x10000,'flags':5,'data':b''.join(struct.pack('<I',x) for x in w)}],0x10000)
    return path
program=make_loop(14000);trace=read_trace('count-14000',program,65536)
if trace['log_t']!=16:
    it=int(14000*49000/trace['active_micro_rows'])
    program=make_loop(it);trace=read_trace('count-adjusted',program,65536)
assert trace['log_t']==16 and trace['active_micro_rows']>32768,trace
files=[BIN/x for x in ['magnetar-prove','magnetar-verify','magnetar-preprocess']]+[COUNT,program,HERE/'native/input.bin']
files += list((ROOT/'crates').rglob('*.rs'))+[ROOT/'Cargo.lock',ROOT/'Cargo.toml',ROOT/'.cargo/config.toml']
hashes={str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in files if p.exists()}
freeze={'source_commit':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),'source_status':subprocess.check_output(['git','status','--porcelain','--','crates'],cwd=ROOT,text=True),'hashes':hashes,'rustc':subprocess.check_output(['/opt/cache/cargo/bin/rustc','-Vv'],text=True),'host':platform.uname()._asdict(),'cpuinfo':pathlib.Path('/proc/cpuinfo').read_text(),'cpu_max':pathlib.Path('/sys/fs/cgroup/cpu.max').read_text(),'cpuset':pathlib.Path('/sys/fs/cgroup/cpuset.cpus.effective').read_text(),'memory_max':pathlib.Path('/sys/fs/cgroup/memory.max').read_text(),'threads':4,'seed_hex':(HERE/'native/input.bin').read_bytes().hex(),'genuine_e16_trace':trace,'scope':'single paired construction experiment; no paper normalization; no independent speedup confirmation'}
(OUT/'freeze.json').write_text(json.dumps(freeze,indent=2)+'\n')
results=[]
workloads=[(x,HERE/'native'/(x+'.elf'),4096) for x in ['no-io','read-boundaries-order','all-write-lengths']]+[('genuine-e16',program,65536)]
for name,program,cycles in workloads:
    vk=OUT/(name+'.vk');run(name+'-pp',[BIN/'magnetar-preprocess','--program',program,'--vk',vk])
    row={'name':name,'cycles_request':cycles,'program':str(program.relative_to(ROOT)),'runs':{},'trace':read_trace(name+'-trace',program,cycles)}
    for mode in ['legacy','contracted']:
        env=ENV.copy()
        if mode=='legacy':env['MAGNETAR_TAPE_LEGACY']='1'
        else:env.pop('MAGNETAR_TAPE_LEGACY',None)
        proof=OUT/(name+'-'+mode+'.proof');public=OUT/(name+'-'+mode+'.json')
        row['runs'][mode]=run(name+'-'+mode,[BIN/'magnetar-prove','--program',program,'--input',HERE/'native/input.bin','--cycles',str(cycles),'--proof',proof,'--public',public],env)
        run(name+'-'+mode+'-verify',[BIN/'magnetar-verify','--vk',vk,'--cycles',str(cycles),'--proof',proof,'--public',public])
        log=(OUT/(name+'-'+mode+'.log')).read_text().splitlines()
        # Each timing marker names the elapsed slice since the previous marker.
        # Sum tape submarkers including terminal D1..D4; exclude scan stage.
        tape_s=0.0
        for l in log:
            words=l.split()
            if l.startswith('[c3-timing]') and (words[1].startswith('tp:') or words[1]=='tape'):
                tape_s+=float(words[2])
        row['runs'][mode]['tape_wall_markers_s']=tape_s
        row['runs'][mode]['proof_bytes']=proof.stat().st_size
        row['runs'][mode]['vk_bytes']=vk.stat().st_size
        row['runs'][mode]['proof_sha256']=hashlib.sha256(proof.read_bytes()).hexdigest()
    old,new=(OUT/(name+'-'+m+'.proof') for m in ['legacy','contracted'])
    assert old.read_bytes()==new.read_bytes(),name+' proof byte mismatch'
    assert (OUT/(name+'-legacy.json')).read_bytes()==(OUT/(name+'-contracted.json')).read_bytes()
    row['byte_identical']=True
    results.append(row);(OUT/'results.json').write_text(json.dumps(results,indent=2)+'\n')
for path,digest in hashes.items():assert hashlib.sha256((ROOT/path).read_bytes()).hexdigest()==digest,path
print('TAPE_PAIRED_BENCHMARK_PASS',len(results))
