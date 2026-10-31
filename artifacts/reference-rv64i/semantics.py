#!/usr/bin/env python3
"""Generated RV64I scenarios: every ordinary base opcode plus ABI boundaries.

The assembler only encodes instructions; QEMU independently executes them.
No QEMU output is used as input to Python or vice versa.
"""
import json
from pathlib import Path
import struct
import sys
from qemu_abi import HERE, elf, execute, sha
sys.path.insert(0,str(HERE/'frozen'))
from rvasm import asm, write_elf
sys.path.insert(0,str(HERE/'corrected'))
# rvasm does not import rvref; corrected precedes frozen for this import.
from rvref import VM

def pack(words):
    return b''.join(struct.pack('<I',w) for w in words)

def li(r,n): return asm('addi',r,'zero',n)
HALT = [li('a7',93),li('a0',0),asm('ecall')]
EMIT = [li('a7',3),li('a1',8),asm('ecall')]
PREFIX = [li('a7',2),li('a0',0),asm('ecall'),asm('addi','s0','a0',0),
          li('a0',8),asm('ecall'),asm('addi','s1','a0',0)]

def generated():
    cases={}
    for op in ['add','sub','sll','slt','sltu','xor','srl','sra','or','and',
               'addw','subw','sllw','srlw','sraw']:
        cases[op]=[asm(op,'a0','s0','s1')]
    for op,n in [('addi',-1),('slti',-1),('sltiu',-1),('xori',-1),('ori',0x155),
                 ('andi',-17),('slli',63),('srli',63),('srai',63),('addiw',-1),
                 ('slliw',31),('srliw',31),('sraiw',31)]:
        cases[op]=[asm(op,'a0','s0',n)]
    cases['lui']=[asm('lui','a0',0x80000)]
    cases['auipc']=[asm('auipc','a0',0xfffff)]
    cases['jal']=[asm('jal','a0',8),li('a0',-1)]
    cases['jalr']=[asm('auipc','t0',0),asm('addi','t0','t0',13),
                   asm('jalr_i','a0','t0',0),asm('addi','a0','a0',0)]
    for op in ['beq','bne','blt','bge','bltu','bgeu']:
        cases[op]=[asm(op,'s0','s1',12),li('a0',0),asm('jal','zero',8),li('a0',1)]
    for op in ['lb','lh','lw','ld','lbu','lhu','lwu']:
        cases[op]=[asm('lui','t0',0x30),asm(op,'a0',0,'t0')]
    for op in ['sb','sh','sw','sd']:
        cases[op]=[asm(op,'s0',-16,'sp'),asm('ld','a0',-16,'sp')]
    cases['fence']=[asm('fence'),li('a0',0x67)]
    cases['x0-write-discard']=[li('zero',7),asm('add','zero','s0','s1'),asm('addi','a0','zero',0)]
    cases['flat-zero-ram']=[asm('lui','t0',0x40),asm('ld','a0',0,'t0')]
    cases['load-address-wrap']=[li('t0',-8),asm('ld','a0',8,'t0')]
    # Word shifts read only low five bits of rs2, even when rs2[5] is one.
    cases['word-shift-mask']=[li('t0',32),asm('sllw','a0','s0','t0')]
    # ABI offsets and every legal emission width. Preserve each result in s2.
    abi=[]
    for off in [0,1,7,8,24,25,31,32,33,2047]:
        abi += [li('a7',2),li('a0',off),asm('ecall')]+EMIT
    abi += [li('a7',1),asm('ecall')]+EMIT
    abi += [li('a7',2),li('a0',0),asm('ecall'),asm('addi','s2','a0',0)]
    for n in range(1,9):
        abi += [asm('addi','a0','s2',0),li('a7',3),li('a1',n),asm('ecall')]
    cases['ecall-abi']=abi
    return cases


def main():
    outdir=HERE/'semantics-run'
    (outdir/'logs').mkdir(parents=True,exist_ok=True)
    seeds=json.loads((HERE/'seeds.json').read_text())
    fixtures={}
    results=[]
    print('guest | elf_sha256 | seed_hex | reference_engine | expected_hex | observed_hex | pass',flush=True)
    for name,body in generated().items():
        path=outdir/(name+'.elf')
        code=pack(PREFIX+body+([] if name=='ecall-abi' else EMIT)+HALT)
        write_elf(path,[{'vaddr':0x10000,'flags':5,'data':code},
                        {'vaddr':0x30000,'flags':6,'data':bytes.fromhex('80fffefffdffffff'),'memsz':32}],0x10000)
        image,entry,segs=elf(path)
        fixtures[name]={'elf_sha256':sha(image),'elf_hex':image.hex()}
        for sn,sh in seeds.items():
            seed=bytes.fromhex(sh)
            vm=VM(segs,entry)
            expected=vm.run(seed)
            observed,n=execute(path,seed,outdir/'logs'/f'{name}.{sn}.jsonl')
            row={'guest':name,'elf_sha256':sha(image),'seed_hex':sh,'reference_engine':'QEMU rv64i 10.0.13',
                 'expected_hex':expected.hex(),'observed_hex':observed.hex(),'pass':expected==observed,
                 'python_cycles':vm.cycles,'qemu_ecalls':n}
            results.append(row)
            print(' | '.join(str(row[k]) for k in ['guest','elf_sha256','seed_hex','reference_engine',
                                                  'expected_hex','observed_hex','pass']),flush=True)
    (outdir/'fixtures.json').write_text(json.dumps(fixtures,indent=2)+'\n')
    (outdir/'results.json').write_text(json.dumps(results,indent=2)+'\n')
    bad=sum(not r['pass'] for r in results)
    print(f'RV64I_SEMANTICS {len(results)-bad}/{len(results)} PASS; {bad} failures',flush=True)
    return bool(bad)

if __name__=='__main__':sys.exit(main())
