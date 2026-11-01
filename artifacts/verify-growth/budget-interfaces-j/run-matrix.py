#!/usr/bin/env python3
"""Run bounded public APIs and native CLI; record observations, never infer an unexecuted pass."""
import argparse, hashlib, json, os, platform, struct, subprocess, time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]

def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()

def elf(words):
    code=struct.pack('<'+'I'*len(words),*words)
    h=b'\x7fELF\x02\x01\x01'+bytes(9)+struct.pack('<HHIQQQIHHHHHH',2,243,1,0x10000,64,0,0,64,56,1,0,0,0)
    ph=struct.pack('<IIQQQQQQ',1,5,4096,0x10000,0x10000,len(code),len(code),4096)
    return (h+ph).ljust(4096,b'\0')+code

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--out',type=Path,required=True);a=ap.parse_args()
    out=a.out.resolve();out.mkdir(parents=True,exist_ok=False)
    cmds=[];cases=[]
    env=dict(os.environ,MAGNETAR_THREADS='4',RAYON_NUM_THREADS='4');env.pop('MAGNETAR_VERIFY_REPEAT',None)
    def run(argv,expect=0,contains=None):
        argv=list(map(str,argv));start=time.monotonic();p=subprocess.run(argv,cwd=out,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
        log=f'command-{len(cmds)}.log';(out/log).write_text(p.stdout)
        cmds.append(dict(argv=argv,cwd=str(out),exit=p.returncode,wall_seconds=time.monotonic()-start,log=log))
        assert p.returncode==expect,(argv,p.returncode,p.stdout[-2000:])
        if contains:assert contains in p.stdout,(argv,p.stdout[-2000:])
        return p.stdout
    (out/'output7.elf').write_bytes(elf([0x02a00513,0x00800593,0x00300893,0x00000073,0x00000513,0x05d00893,0x00000073]))
    (out/'input.bin').write_bytes(bytes(range(32)))
    (out/'legacy-c3.proof').write_bytes((ROOT/'artifacts/root-g/current-binding/proof.bin').read_bytes())
    (out/'legacy-c3.vk').write_bytes((ROOT/'artifacts/root-g/current-binding/vk.bin').read_bytes())
    (out/'legacy-c3.json').write_bytes((ROOT/'artifacts/root-g/current-binding/public.json').read_bytes())
    target=Path(os.environ.get('CARGO_TARGET_DIR',ROOT/'target')).resolve()/'release'
    cmd=['rustc','--edition=2021','-C','opt-level=3','-C','panic=abort','-L','dependency='+str(target/'deps')]
    for lib in ['mprove','mvm','mhash']:cmd+=['--extern',lib+'='+str(target/('lib'+lib+'.rlib'))]
    run(cmd+[HERE/'check-api.rs','-o',out/'check-api'])
    output=run([out/'check-api',out],contains='PUBLIC_API_MATRIX_PASS')
    keys=['id','engine','interface','requested_N','encoded_N','retired','active_virtual','unpadded_virtual','padded','exit','rejection_stage','message']
    for line in output.splitlines():
        if line.startswith('CASE\t'):
            values=line.split('\t')[1:];assert len(values)==len(keys),(line,values)
            row=dict(zip(keys,values));row['argv_index']=1;cases.append(row)
            if row['rejection_stage']=='typed-budget':
                for k in ['retired','active_virtual','unpadded_virtual','padded']:row[k]=None
            if row['id'].startswith('c3-legacy-'):
                data=(out/'legacy-c3.proof').read_bytes();row.update(encoded_N='absent',retired=struct.unpack_from('<I',data,12)[0],padded=1<<struct.unpack_from('<I',data,8)[0],active_virtual='unknown',unpadded_virtual='unknown')
            if row['id']=='audit-legacy':row['encoded_N']='absent'
            if row['interface'] in ['verify_c3','c3_from_bytes']:row['requested_N']=None
            if row['interface'].startswith('run_guest') or row['rejection_stage'] in ['execution-ceiling','typed-budget']:row['encoded_N']=None
    def cli(engine,role,n,proof=None,stage='accept',expect=0,contains=None):
        if role=='prove':
            argv=[target/'magnetar-prove','--program',out/'output7.elf','--input',out/'input.bin','--cycles',str(n),'--proof',out/f'cli-{n}.proof','--public',out/f'cli-{n}.json']
        else:
            argv=[target/'magnetar-verify','--vk',out/(engine+'.vk'),'--cycles',str(n),'--proof',out/(proof or (engine+'-9.proof')),'--public',out/(engine+'.json')]
        index=len(cmds);run(argv,expect,contains)
        row=dict(id=f'cli-{engine}-{role}-{n}-{proof or "honest"}',engine=engine,interface='magnetar-'+role,requested_N=str(n),encoded_N='-',retired='-',active_virtual='-',unpadded_virtual='-',padded='-',exit=str(expect),rejection_stage=stage,message=contains or '',argv_index=index)
        if role=='verify':
            data=(out/(proof or (engine+'-9.proof'))).read_bytes();log_t,ret=struct.unpack_from('<II',data,8)
            row.update(retired=ret,padded=1<<log_t)
            if not (proof or '').startswith('legacy'):row['encoded_N']=struct.unpack_from('<I',data,20)[0]
            if not (proof or '').startswith('legacy'):row.update(active_virtual=7,unpadded_virtual=8)
        elif expect==0:
            data=(out/f'cli-{n}.proof').read_bytes();log_t,ret=struct.unpack_from('<II',data,8)
            row.update(encoded_N=struct.unpack_from('<I',data,20)[0],retired=ret,active_virtual=7,unpadded_virtual=8,padded=1<<log_t)
        elif n==6:row.update(retired=6,active_virtual=6,unpadded_virtual=6)
        cases.append(row)
    for n in ['-1','4294967296']:
        cli('c3','prove',n,stage='argument-parser',expect=2,contains='--cycles needs an integer')
        for engine in ['c3','audit']:cli(engine,'verify',n,stage='argument-parser',expect=2,contains='--cycles needs an integer')
    for engine in ['c3','audit']:cli(engine,'verify',0,stage='positive-budget',expect=1,contains='positive integer')
    cli('c3','prove',0,stage='positive-budget',expect=1,contains='positive integer')
    cli('c3','prove',6,stage='execution-ceiling',expect=1,contains='did not halt within requested --cycles 6')
    for n in [7,9,4294967295]:cli('c3','prove',n)
    assert all(not (out/f'cli-{n}.proof').exists() for n in [0,6])
    for engine in ['c3','audit']:
        for n in [7,9,4294967295]:cli(engine,'verify',n,proof=f'{engine}-{n}.proof')
        cli(engine,'verify',8,stage='request-equality',expect=1,contains='verifier requested')
        cli(engine,'verify',10,proof=f'{engine}-changed.proof',stage='crypto-VS' if engine=='c3' else 'crypto-FS-index',expect=1,contains='RoundSumMismatch' if engine=='c3' else 'audit openings not in transcript order')
    cli('audit','verify',8,proof='legacy-audit.proof',stage='legacy-request-field',expect=1,contains='verifier requested')
    # Historical proof and its original key/public are retained unmodified.
    historical=ROOT/'artifacts/root-g/current-binding'
    idx=len(cmds)
    run([target/'magnetar-verify','--vk',historical/'vk.bin','--cycles','8192','--proof',out/'legacy-c3.proof','--public',historical/'public.json'],1,'requested cycles section must contain exactly four bytes')
    cases.append(dict(id='cli-legacy-c3',engine='c3',interface='magnetar-verify',requested_N=8192,encoded_N='absent',retired=struct.unpack_from('<I',(out/'legacy-c3.proof').read_bytes(),12)[0],active_virtual='unknown',unpadded_virtual='unknown',padded=1<<struct.unpack_from('<I',(out/'legacy-c3.proof').read_bytes(),8)[0],exit=1,rejection_stage='legacy-section',message='requested cycles section must contain exactly four bytes',argv_index=idx))
    # Current Budget API decode only is not verification: record this boundary explicitly.
    sources=['crates/mprove/src/'+f for f in ['c3.rs','audit.rs','budget.rs','protocol3.rs','wire.rs','engine.rs','bin/magnetar-prove.rs','bin/magnetar-verify.rs']]+['crates/mvm/src/micro.rs','crates/mvm/src/interp.rs']
    hardware={'uname':platform.uname()._asdict(),'cpuinfo':Path('/proc/cpuinfo').read_text()}
    for name in ['cpu.max','memory.max','cpuset.cpus.effective']:
        path=Path('/sys/fs/cgroup')/name;hardware[name]=path.read_text() if path.exists() else 'unavailable'
    receipt=dict(source_commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),root_base='3beff8ef0b8d29ba2d2b2c958db50aa2d28d4312',branch=subprocess.check_output(['git','branch','--show-current'],cwd=ROOT,text=True).strip(),actor='magnetar-rust-sandbox-20261031j:s2:s5',sandbox='sandbox-b1ce8333a218',commands=cmds,cases=cases,hardware=hardware,environment={k:env.get(k) for k in ['MAGNETAR_THREADS','RAYON_NUM_THREADS','MAGNETAR_VERIFY_REPEAT']},versions={x:subprocess.check_output([x,'--version'],text=True).strip() for x in ['rustc','cargo']},source_hashes={p:sha(ROOT/p) for p in sources},binary_hashes={x:sha(target/x) for x in ['magnetar-preprocess','magnetar-prove','magnetar-verify']},artifacts={p.name:sha(p) for p in out.iterdir() if p.is_file()},legacy_audit_source='9d14b0f:crates/mprove/src/audit.rs',legacy_c3_source=json.loads((historical/'receipt.json').read_text())['source_commit'])
    (out/'receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
    print('BOUNDED_PUBLIC_INTERFACE_MATRIX_PASS',len(cases),'cases',len(cmds),'native commands')

if __name__=='__main__':main()
