#!/usr/bin/env python3
"""Bounded alternative: joint runtime modular-sum/Ch/Maj/sigma round9.

Hoist common f XOR g, b XOR c, and h+K9; retain independent sigma,
nonlinear Boolean functions and all modular sums, then include scratch traffic.
"""
from pathlib import Path
import argparse,json
HERE=Path(__file__).resolve().parent;ROOT=HERE.parents[3]
ap=argparse.ArgumentParser();ap.add_argument('--out',type=Path,required=True);a=ap.parse_args();a.out.mkdir(parents=True,exist_ok=False)
src=ROOT/'guests/src/sha256-merkle-path'
asm=(src/'pair.S').read_text();head,tail=asm.split('merkle_seed_registers:\n',1)
tail=tail.replace('addi sp, sp, -160','addi sp, sp, -192').replace('addi sp, sp, 160','addi sp, sp, 192')
pre,rest=tail.split('# fixed public message-metadata mode 0\n',1);stages=[]
for mode in range(3):
    if mode<2:stage,rest=rest.split(f'# fixed public message-metadata mode {mode+1}\n',1)
    else:stage=rest
    before,chunk=stage.split('# seed round 9\n',1);chunk,after=chunk.split('# seed round 10\n',1)
    if mode==0:
        s1=chunk[:chunk.index('xor x3, x27, x28')].strip().replace('x26','x7')
        start=chunk.index('slli x3, x22, 30');end=chunk.index('xor x31, x22, x23')
        s0=chunk[start:end].strip().replace('x22','x6')
    new=f'lw x25, {164+8*mode}(sp)\nlw x29, {160+8*mode}(sp)\nxor x31, x22, x23\n'
    stages.append(before+'# seed round 9\n'+new+'# seed round 10\n'+after)
joint=['# Joint runtime state round9, all conversions/traffic included','ld a2, 152(sp)']
joint += [f'lw x{22+i}, {4*i}(a2)' for i in range(8)]
joint += ['xor x10, x23, x24','xor x31, x27, x28','lw x5, 292(x0)','addw x5, x5, x29']
for mode,offset in enumerate([0x80000000,0x00800000,0x01800000]):
    joint += [f'li x8, 0x{offset:08x}','addw x6, x22, x8','addw x7, x26, x8',s1,
        'and x3, x31, x7','xor x3, x3, x28','addw x1, x1, x3','addw x1, x1, x5',
        'addw x3, x25, x1',f'sw x3, {164+8*mode}(sp)',s0,
        'xor x3, x6, x23','and x3, x3, x10','xor x3, x3, x23',
        'addw x30, x30, x3','addw x1, x1, x30',f'sw x1, {160+8*mode}(sp)']
for name in ['main.rs','words.rs']:
    txt=(src/name).read_text()
    if name=='main.rs':txt=txt.replace('../common/mod.rs','../../../../../guests/src/common/mod.rs')
    (a.out/name).write_text(txt)
(a.out/'pair.S').write_text(head+'merkle_seed_registers:\n'+pre+'\n'.join(joint)+'\n'+''.join(f'# fixed public message-metadata mode {i}\n'+s for i,s in enumerate(stages)))
(a.out/'generation.json').write_text(json.dumps(dict(family='joint full runtime modular-sum Ch Maj sigma round9',expected='measure full guest; reject if extra loads/stores exceed common-dataflow savings',runtime_outputs_precomputed=False,scratch_bytes=24),indent=2)+'\n')
