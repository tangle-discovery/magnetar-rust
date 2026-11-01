#!/usr/bin/env python3
"""Source gates and bounded native public I/O scenarios; all receipts retained."""
import hashlib,json,os,pathlib,struct,subprocess,sys,time
ROOT=pathlib.Path(__file__).resolve().parents[4]
HERE=pathlib.Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'scripts/referee'))
from rvasm import asm,write_elf
TARGET=pathlib.Path(os.environ.get('TAPE_TARGET_DIR',ROOT/'target-tape-source')).resolve()
BIN=TARGET/'release'
ENV=os.environ|{'PATH':'/opt/cache/cargo/bin:'+os.environ['PATH'],'CARGO_TARGET_DIR':str(TARGET),'MAGNETAR_THREADS':'4','MAGNETAR_TAPE_CONSTRUCTION_REPORT':'1'}
ENV.pop('RUSTC_WRAPPER',None)
OUT=HERE/(sys.argv[1] if len(sys.argv)>1 else 'native');OUT.mkdir(exist_ok=False)
receipts=[]
def run(name,argv,success=True,env=ENV):
    begin=time.monotonic()
    with (OUT/(name+'.log')).open('w') as f:
        p=subprocess.Popen([str(x) for x in argv],cwd=ROOT,env=env,stdout=f,stderr=subprocess.STDOUT)
        _,status,r=os.wait4(p.pid,0);p.returncode=os.waitstatus_to_exitcode(status)
    row={'name':name,'argv':[str(x) for x in argv],'exit':p.returncode,'wall_s':time.monotonic()-begin,'user_s':r.ru_utime,'system_s':r.ru_stime,'maxrss_kib':r.ru_maxrss}
    receipts.append(row);(OUT/'commands.json').write_text(json.dumps(receipts,indent=2)+'\n')
    assert (p.returncode==0)==success,row
    return row

def elf(name,words):
    path=OUT/(name+'.elf');code=b''.join(struct.pack('<I',w) for w in words)
    write_elf(path,[{'vaddr':0x10000,'data':code,'flags':5}],0x10000)
    return path

def exit0():return [asm('addi','a0','zero',0),asm('addi','a7','zero',93),asm('ecall')]
def emit(n):return [asm('addi','a1','zero',n),asm('addi','a7','zero',3),asm('ecall')]
seed=bytes(range(32));(OUT/'input.bin').write_bytes(seed)
# Fresh bounded programs exercise read windows, exact lengths, output order,
# zero output, and output sizes that require public zero padding.
programs=[('no-io',exit0(),b'')]
words=[asm('addi','a7','zero',1),asm('ecall')]+emit(1);expected=bytes([32])
for i,(offset,width) in enumerate([(0,8),(25,8),(31,7),(32,8),(-1,5)]):
    words += [asm('addi','a0','zero',offset),asm('addi','a7','zero',2),asm('ecall')]+emit(width)
    val=seed[offset:offset+8].ljust(8,b'\0') if 0<=offset<32 else bytes(8)
    expected += val[:width]
programs.append(('read-boundaries-order',words+exit0(),expected))
words=[];expected=b''
for width in range(1,9):
    words += [asm('addi','a0','zero',0x50+width)]+emit(width)
    expected += (0x50+width).to_bytes(8,'little')[:width]
programs.append(('all-write-lengths',words+exit0(),expected))
for name,words,expected in programs:
    program=elf(name,words);vk=OUT/(name+'.vk');proof=OUT/(name+'.proof');public=OUT/(name+'.json')
    run(name+'-pp',[BIN/'magnetar-preprocess','--program',program,'--vk',vk])
    run(name+'-prove',[BIN/'magnetar-prove','--program',program,'--input',OUT/'input.bin','--cycles','4096','--proof',proof,'--public',public])
    run(name+'-verify',[BIN/'magnetar-verify','--vk',vk,'--cycles','4096','--proof',proof,'--public',public])
    actual=json.loads(public.read_text());assert bytes.fromhex(actual['output'])==expected,(name,actual,expected.hex())
    assert actual['input']==seed.hex();assert vk.stat().st_size<=4096
    run(name+'-reductions',[pathlib.Path(os.environ.get('TAPE_REJECTION_PROBE',HERE/'rejection-probe')),vk,public,proof])
    if OUT.name!='native':
        assert proof.read_bytes()==(HERE/'native'/(name+'.proof')).read_bytes(),name+' differs from frozen incumbent'
for length in [0,9]:
    program=elf('invalid-write-'+str(length),[asm('addi','a0','zero',1)]+emit(length)+exit0())
    run('invalid-write-'+str(length),[BIN/'magnetar-prove','--program',program,'--input',OUT/'input.bin','--cycles','4096','--proof',OUT/'invalid.proof','--public',OUT/'invalid.json'],False)
for length in [31,33]:
    path=OUT/('input-'+str(length)+'.bin');path.write_bytes(bytes(length))
    run('invalid-input-'+str(length),[BIN/'magnetar-prove','--program',OUT/'no-io.elf','--input',path,'--cycles','4096','--proof',OUT/'invalid.proof','--public',OUT/'invalid.json'],False)
(OUT/'hashes.json').write_text(json.dumps({str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in list(OUT.iterdir())+list(BIN.glob('magnetar-*')) if p.is_file()},indent=2)+'\n')
print('TAPE_NATIVE_SCENARIOS_PASS',len(receipts))
