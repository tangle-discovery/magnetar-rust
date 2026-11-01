#!/usr/bin/env python3
"""Additional bounded native case: 5000 public output bytes, same frozen binaries."""
import hashlib,json,os,pathlib,struct,sys,subprocess,time
ROOT=pathlib.Path(__file__).resolve().parents[4];HERE=pathlib.Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'scripts/referee'))
from rvasm import asm,write_elf
OUT=HERE/(sys.argv[1] if len(sys.argv)>1 else 'tape-heavy');OUT.mkdir(exist_ok=False);BIN=ROOT/'target-tape-source/release'
ENV=os.environ|{'MAGNETAR_THREADS':'4','MAGNETAR_TIMING':'1','MAGNETAR_TAPE_CONSTRUCTION_REPORT':'1'}
commands=[]
def run(name,argv,env=ENV):
    start=time.monotonic()
    with (OUT/(name+'.log')).open('w') as f:
        p=subprocess.Popen(list(map(str,argv)),cwd=ROOT,env=env,stdout=f,stderr=subprocess.STDOUT)
        _,status,r=os.wait4(p.pid,0);p.returncode=os.waitstatus_to_exitcode(status)
    d={'name':name,'argv':list(map(str,argv)),'exit':p.returncode,'wall_s':time.monotonic()-start,'cpu_s':r.ru_utime+r.ru_stime,'maxrss_kib':r.ru_maxrss};commands.append(d);(OUT/'commands.json').write_text(json.dumps(commands,indent=2)+'\n');assert p.returncode==0,d;return d
w=[asm('addi','a0','zero',0),asm('addi','a7','zero',2),asm('ecall'),asm('addi','s1','a0',0),asm('addi','a1','zero',8),asm('addi','a7','zero',3),asm('addi','t0','zero',625)]
w += [asm('addi','a0','s1',0),asm('ecall'),asm('addi','s1','s1',1),asm('addi','t0','t0',-1),asm('bne','t0','zero',-16)]
w += [asm('addi','a0','zero',0),asm('addi','a7','zero',93),asm('ecall')]
program=OUT/'tape-heavy.elf';write_elf(program,[{'vaddr':0x10000,'flags':5,'data':b''.join(struct.pack('<I',x) for x in w)}],0x10000)
seed=HERE/'native/input.bin';word=int.from_bytes(seed.read_bytes()[:8],'little');expected=b''.join(((word+i)%(1<<64)).to_bytes(8,'little') for i in range(625))
freeze={'binary_hashes':{x:hashlib.sha256((BIN/x).read_bytes()).hexdigest() for x in ['magnetar-prove','magnetar-verify','magnetar-preprocess']},'program_sha256':hashlib.sha256(program.read_bytes()).hexdigest(),'seed_sha256':hashlib.sha256(seed.read_bytes()).hexdigest(),'source_commit':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),'source_files':{str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in (ROOT/'crates').rglob('*.rs')},'workers':4,'request':8192,'host_metadata':'../paired-routed/freeze.json','driver_sha256':hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest()};(OUT/'freeze.json').write_text(json.dumps(freeze,indent=2)+'\n')
vk=OUT/'vk.bin';run('pp',[BIN/'magnetar-preprocess','--program',program,'--vk',vk])
result={}
for mode in ['legacy','contracted']:
    env=ENV.copy()
    if mode=='legacy':env['MAGNETAR_TAPE_LEGACY']='1'
    else:env.pop('MAGNETAR_TAPE_LEGACY',None)
    proof=OUT/(mode+'.proof');public=OUT/(mode+'.json')
    d=run(mode,[BIN/'magnetar-prove','--program',program,'--input',seed,'--cycles','8192','--proof',proof,'--public',public],env)
    run(mode+'-verify',[BIN/'magnetar-verify','--vk',vk,'--cycles','8192','--proof',proof,'--public',public])
    assert bytes.fromhex(json.loads(public.read_text())['output'])==expected
    d['proof_bytes']=proof.stat().st_size;d['vk_bytes']=vk.stat().st_size
    d['tape_wall_markers_s']=sum(float(l.split()[2]) for l in (OUT/(mode+'.log')).read_text().splitlines() if l.startswith('[c3-timing]') and (l.split()[1].startswith('tp:') or l.split()[1]=='tape'))
    result[mode]=d;(OUT/'results.json').write_text(json.dumps(result,indent=2)+'\n')
assert (OUT/'legacy.proof').read_bytes()==(OUT/'contracted.proof').read_bytes()
assert (OUT/'legacy.json').read_bytes()==(OUT/'contracted.json').read_bytes()
for x,digest in freeze['binary_hashes'].items():assert hashlib.sha256((BIN/x).read_bytes()).hexdigest()==digest
for x,digest in freeze['source_files'].items():assert hashlib.sha256((ROOT/x).read_bytes()).hexdigest()==digest
run('codec-audit',[ROOT/'target-tape-count/audit-tape',OUT/'contracted.proof',OUT/'contracted.json'])
print('TAPE_HEAVY_NATIVE_PASS byte_identical=true output_bytes=5000')
