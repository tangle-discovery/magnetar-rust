#!/usr/bin/env python3
"""Exact runtime high-nine-bit carry correction at first divergent state.

For x1=x0+0x80800000 and x2=x0+0x81800000 modulo2^32,
x0 and xi share low23 bits. Table index is actual xi>>23; the table
contains Sigma(xi XOR x0), including EVERY carry, not runtime outputs.
"""
from pathlib import Path
import argparse, hashlib, json
from importlib.machinery import SourceFileLoader
HERE=Path(__file__).resolve().parent; ROOT=HERE.parents[3]
ap=argparse.ArgumentParser(); ap.add_argument('--out',type=Path,required=True);ap.add_argument('--corrupt',action='store_true');a=ap.parse_args();a.out.mkdir(parents=True,exist_ok=False)
src=ROOT/'guests/src/sha256-merkle-path'
asm=(src/'pair.S').read_text();head,tail=asm.split('merkle_seed_registers:\n',1)
tail=tail.replace('addi sp, sp, -160','addi sp, sp, -176').replace('addi sp, sp, 160','addi sp, sp, 176')
pre,rest=tail.split('# fixed public message-metadata mode 0\n',1);stages=[]
for mode in range(3):
    if mode<2: stage,rest=rest.split(f'# fixed public message-metadata mode {mode+1}\n',1)
    else: stage=rest
    stages.append(stage)
p1='''slli x3, x26, 26
srliw x4, x26, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4'''
p0='''slli x3, x22, 30
srliw x4, x22, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4'''
for mode in range(3):
    bef,chunk=stages[mode].split('# seed round 9\n',1);chunk,aft=chunk.split('# seed round 10\n',1)
    assert chunk.count(p1)==chunk.count(p0)==1
    if mode==0:
        chunk=chunk.replace(p1,p1+'\nsw x1, 160(sp)').replace(p0,p0+'\nsw x30, 164(sp)')
    else:
        for reg,dest,old,offset,slot in [('x26','x1',p1,768+8*(mode-1)+4,160),('x22','x30',p0,768+8*(mode-1),164)]:
            new=f'srliw x3, {reg}, 23\nslli x3, x3, 4\nlw {dest}, {offset}(x3)\nlw x3, {slot}(sp)\nxor {dest}, {dest}, x3'
            chunk=chunk.replace(old,new)
    stages[mode]=bef+'# seed round 9\n'+chunk+'# seed round 10\n'+aft
def ror(x,n):return ((x>>n)|(x<<(32-n)))&0xffffffff
def sigma(x,ss):return ror(x,ss[0])^ror(x,ss[1])^ror(x,ss[2])
table=[]
for y in range(512):
    row=[]
    for offset in [257,259]:
        delta=(y^((y-offset)&511))<<23
        row.extend([sigma(delta,(2,13,22)),sigma(delta,(6,11,25))])
    if a.corrupt:row[0]^=1
    table.append(row)
tableasm='\n.section .rodata.merkle_diff,"a",@progbits\n.balign 4\nmerkle_carry_corrections:\n'+''.join('.word '+','.join(f'0x{x:08x}' for x in row)+'\n' for row in table)
(a.out/'pair.S').write_text(head+'merkle_seed_registers:\n'+pre+''.join(f'# fixed public message-metadata mode {i}\n'+s for i,s in enumerate(stages))+tableasm)
for name in ['main.rs','words.rs']:
    txt=(src/name).read_text()
    if name=='main.rs':txt=txt.replace('../common/mod.rs','../../../../../guests/src/common/mod.rs')
    (a.out/name).write_text(txt)
link=(src/'link.ld').read_text().replace(' .rodata : ALIGN(8)', ' .merkle_carry_corrections : ALIGN(4) { KEEP(*(.rodata.merkle_diff)) } :data\n ASSERT(ADDR(.merkle_carry_corrections) == 0x300, "carry correction address changed")\n ASSERT(SIZEOF(.merkle_carry_corrections) == 8192, "carry correction size changed")\n .rodata : ALIGN(8)')
(a.out/'link.ld').write_text(link)
(a.out/'generation.json').write_text(json.dumps(dict(family='runtime high9 carry sigma corrections',runtime_outputs_precomputed=False,table_bytes=8192,corrupt=a.corrupt,algebra='xi=x0+(offset<<23) mod2^32; Sigma(xi)=Sigma(x0) XOR Sigma((yi XOR ((yi-offset)&511))<<23)',table=table,source_hashes={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in src.iterdir() if p.is_file()}),indent=2)+'\n')
