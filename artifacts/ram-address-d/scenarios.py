#!/usr/bin/env python3
"""Legitimate high-address RAM scenarios under the unchanged commission ABI.

Assemble ordinary RV64I ELFs; compare the independent byte-map interpreter
and pinned QEMU; optionally run the native preprocess/prove/verify CLIs and
modified-proof/output/key/request rejection controls. No proof construction
outside the honest native prover is performed.
"""
import argparse, hashlib, json, os, struct, subprocess, sys, time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
REF=ROOT/'artifacts/reference-rv64i'
sys.path.insert(0,str(REF)); sys.path.insert(0,str(REF/'frozen'))
from rvasm import asm,write_elf
from qemu_abi import execute,elf
sys.path.insert(0,str(REF/'corrected'))
from rvref import VM

def li32(reg,value):
    value&=0xffffffff
    low=value&0xfff
    if low>=0x800:low-=0x1000
    return [asm('lui',reg,((value-low)>>12)&0xfffff),asm('addi',reg,reg,low),
            asm('slli',reg,reg,32),asm('srli',reg,reg,32)]
def emit(reg='a0'):
    return ([asm('addi','a0',reg,0)] if reg!='a0' else [])+[
        asm('addi','a7','zero',3),asm('addi','a1','zero',8),asm('ecall')]
HALT=[asm('addi','a7','zero',93),asm('addi','a0','zero',0),asm('ecall')]

def cases():
    out={};body=[]
    for i,a in enumerate([0x2000,0x40002000,0x80002000,0xc0002000]):
        body+=li32('t0',a)+[asm('addi','t1','zero',i+1),asm('sd','t1',0,'t0')]
    for a in [0x2000,0x40002000,0x80002000,0xc0002000]:
        body+=li32('t0',a)+[asm('ld','a0',0,'t0')]+emit()
    out['distinct-quarters']=(body,[])
    body=[asm('addi','t1','zero',17),asm('sd','t1',-16,'sp')]
    body+=li32('t0',0x3fffeff0)+[asm('addi','t1','zero',34),asm('sd','t1',0,'t0'),asm('ld','a0',-16,'sp')]+emit()
    body+=[asm('ld','a0',0,'t0')]+emit();out['stack-versus-low']=(body,[])
    body=li32('t0',0xfffffff8)+[asm('addi','t1','zero',-128),asm('sd','t1',0,'t0')]
    for op,offset in [('lb',0),('lbu',0),('lh',0),('lhu',0),('lw',0),('lwu',0),('ld',0)]:
        body+=[asm(op,'a0',offset,'t0')]+emit()
    for op,offset in [('sb',7),('sh',6),('sw',4)]:
        body+=[asm(op,'t1',offset,'t0'),asm('ld','a0',0,'t0')]+emit()
    out['top-word-widths']=(body,[])
    segs=[{'vaddr':0,'flags':6,'data':b'\x81','memsz':8},
          {'vaddr':0x40002001,'flags':6,'data':b'\x11'},
          {'vaddr':0x40002004,'flags':6,'data':b'\x22'},
          {'vaddr':0x80002003,'flags':6,'data':bytes([1,2,3,4,5,6]),'memsz':29},
          {'vaddr':0xffffff00,'flags':6,'data':bytes(248)+bytes([10,20,30,40,50,60,70,80]),'memsz':256}]
    body=[]
    for a in [0,0x40002000,0x80002000,0x80002008,0x80002018,0xfffffff8]:
        body+=li32('t0',a)+[asm('ld','a0',0,'t0')]+emit()
    body+=[asm('addi','t1','zero',65),asm('sd','t1',0,'zero'),asm('ld','a0',0,'zero')]+emit()
    out['sparse-initial-zero-bss-high']=(body,segs)
    return out

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--out',type=Path,required=True)
    ap.add_argument('--bin',type=Path);ap.add_argument('--qemu',action='store_true');ap.add_argument('--source-repo',type=Path,default=ROOT);args=ap.parse_args()
    dest=args.out.resolve();dest.mkdir(parents=True,exist_ok=True)
    seed=bytes.fromhex('00112233445566778899aabbccddeeff'*2);(dest/'seed.bin').write_bytes(seed)
    source_repo=args.source_repo.resolve()
    receipt={'source':subprocess.check_output(['git','rev-parse','HEAD'],cwd=source_repo,text=True).strip(),
             'diff_sha256':hashlib.sha256(subprocess.check_output(['git','diff','--','crates','Cargo.toml','Cargo.lock'],cwd=source_repo)).hexdigest(),
             'runner_source':subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
             'binary_sha256':({name:hashlib.sha256((args.bin.resolve()/name).read_bytes()).hexdigest() for name in ['magnetar-preprocess','magnetar-prove','magnetar-verify']} if args.bin else {}),
             'seed':seed.hex(),'scope':'legitimate honest executions and rejection controls; no security certificate','cases':[]}
    def run(argv,path):
        start=time.monotonic()
        result=subprocess.run([str(x) for x in argv],cwd=dest,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
        path.write_bytes(result.stdout)
        return {'argv':[str(x) for x in argv],'exit':result.returncode,'seconds':time.monotonic()-start,'log':path.name}
    for name,(body,segs) in cases().items():
        code=b''.join(struct.pack('<I',w) for w in body+HALT);guest=dest/(name+'.elf')
        write_elf(guest,[{'vaddr':0x10000,'flags':5,'data':code},*segs],0x10000)
        raw,entry,segments=elf(guest);vm=VM(segments,entry);expected=vm.run(seed)
        row={'case':name,'elf_sha256':hashlib.sha256(raw).hexdigest(),'expected':expected.hex(),'model_cycles':vm.cycles}
        if args.qemu:
            observed,n=execute(guest,seed,dest/(name+'.qemu.jsonl'))
            row.update(qemu=observed.hex(),qemu_ecalls=n,qemu_match=observed==expected)
            assert observed==expected,name
        if args.bin:
            bins=args.bin.resolve();vk=dest/(name+'.vk');proof=dest/(name+'.proof');pub=dest/(name+'.json')
            commands=[[bins/'magnetar-preprocess','--program',guest,'--vk',vk],
                      [bins/'magnetar-prove','--program',guest,'--input',dest/'seed.bin','--cycles',4096,'--proof',proof,'--public',pub]]
            row['commands']=[]
            for i,cmd in enumerate(commands):
                result=run(cmd,dest/f'{name}.native{i}.log');row['commands'].append(result)
                if result['exit']:break
            row['honest']=False
            if all(c['exit']==0 for c in row['commands']) and len(row['commands'])==2:
                assert json.loads(pub.read_text())['output']==expected.hex(),name
                verify=[bins/'magnetar-verify','--vk',vk,'--cycles',4096,'--proof',proof,'--public',pub]
                result=run(verify,dest/f'{name}.verify.log');row['commands'].append(result)
                row.update(honest=result['exit']==0,proof_bytes=proof.stat().st_size,vk_bytes=vk.stat().st_size)
                # Ordinary rejection controls preserve the honest statement
                # except for the one named field/byte/request/key.
                badproof=bytearray(proof.read_bytes());badproof[len(badproof)//2]^=1
                modified=dest/(name+'.modified');modified.write_bytes(badproof)
                wrongpub=json.loads(pub.read_text());wrongpub['output']=('00' if expected[0] else '01')+expected.hex()[2:]
                badpub=dest/(name+'.wrong-output.json');badpub.write_text(json.dumps(wrongpub))
                probes={}
                for label,old,new in [('proof',proof,modified),('output',pub,badpub),('request',4096,4095)]:
                    cmd=[new if x==old else x for x in verify]
                    checked=run(cmd,dest/f'{name}.reject-{label}.log');probes[label]=checked
                    assert checked['exit']!=0,(name,label)
                cross=dest/'other.vk'
                check=run([bins/'magnetar-preprocess','--program',ROOT/'guests/fibonacci.elf','--vk',cross],dest/f'{name}.other-key.log')
                assert check['exit']==0
                check=run([cross if x==vk else x for x in verify],dest/f'{name}.reject-key.log');probes['key']=check
                assert check['exit']!=0,(name,'key')
                row['rejections']=probes
        receipt['cases'].append(row);print(json.dumps(row),flush=True)
        (dest/'receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
    print('RAM_SCENARIOS_PASS' if not args.bin or all(r['honest'] for r in receipt['cases']) else 'RAM_SCENARIOS_INCOMPLETE',flush=True)
    return bool(args.bin and not all(r['honest'] for r in receipt['cases']))
if __name__=='__main__':sys.exit(main())
