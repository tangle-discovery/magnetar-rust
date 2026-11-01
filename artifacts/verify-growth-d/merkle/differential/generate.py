#!/usr/bin/env python3
"""Carry-preserving runtime XOR-differential sharing, finite seed-tail family.

Only sibling1 reuses sibling0 intermediates. Deltas are computed from actual
modularly added runtime state, never assumed equal to the message difference.
"""
from pathlib import Path
import argparse, hashlib, json, re

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[3]
ap=argparse.ArgumentParser()
ap.add_argument('--out',type=Path,required=True)
ap.add_argument('--rounds',type=int,choices=[1,2,3,4],default=1)
ap.add_argument('--corrupt',action='store_true')
a=ap.parse_args(); a.out.mkdir(parents=True,exist_ok=False)
source=ROOT/'guests/src/sha256-merkle-path'
asm=(source/'pair.S').read_text()
head,tail=asm.split('merkle_seed_registers:\n',1)
tail=tail.replace('addi sp, sp, -160','addi sp, sp, -352').replace('addi sp, sp, 160','addi sp, sp, 352')
pre,rest=tail.split('# fixed public message-metadata mode 0\n',1)
stages=[]
for mode in range(3):
    if mode<2: stage,rest=rest.split(f'# fixed public message-metadata mode {mode+1}\n',1)
    else: stage=rest
    stages.append(stage)

def sig1(reg):
    return f'''slli x3, {reg}, 26
srliw x4, {reg}, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4'''
def sig0(reg):
    return f'''slli x3, {reg}, 30
srliw x4, {reg}, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4'''

certificate=[]
for j in range(a.rounds):
    rnd=9+j
    # Register names rotate without state moves in the original assembly.
    state=[22,23,24,25,26,27,28,29]
    for k in range(j): state=[state[-1]]+state[:-1]
    ar,br,cr,dr,er,fr,gr,hr=[f'x{x}' for x in state]
    # Two actual state words and both linear intermediates are cached.
    slot=160+40*j
    for mode in [1,2]:
        bef,chunk=stages[mode].split(f'# seed round {rnd}\n',1)
        chunk,aft=chunk.split(f'# seed round {rnd+1}\n',1)
        p1,p0=sig1(er),sig0(ar)
        assert chunk.count(p1)==chunk.count(p0)==1
        if mode==1:
            chunk=chunk.replace(p1,f'sw {er}, {slot}(sp)\nsw {ar}, {slot+4}(sp)\n'+p1+f'\nsw x1, {slot+8}(sp)')
            chunk=chunk.replace(p0,p0+f'\nsw x30, {slot+12}(sp)')
        else:
            # XOR differences retain every addition carry through the actual
            # state. Sigma is F2-linear; Ch/Maj remain evaluated on actual state.
            d1=f'lw x3, {slot}(sp)\nxor x3, x3, {er}'
            d0=f'lw x3, {slot+4}(sp)\nxor x3, x3, {ar}'
            if a.corrupt and j==0: d1=f'lw x3, {slot}(sp)\naddi x3, x0, 0'
            q1=sig1('x3')
            q0=sig0('x3')
            # First instruction overwrites x3 only after reading its old value;
            # srliw needs the original delta, held in x4 instead.
            q1=q1.replace('slli x3, x3, 26\nsrliw x4, x3, 6','srliw x4, x3, 6\nslli x3, x3, 26')
            q0=q0.replace('slli x3, x3, 30\nsrliw x4, x3, 2','srliw x4, x3, 2\nslli x3, x3, 30')
            chunk=chunk.replace(p1,d1+'\n'+q1+f'\nlw x3, {slot+8}(sp)\nxor x1, x1, x3')
            chunk=chunk.replace(p0,d0+'\n'+q0+f'\nlw x3, {slot+12}(sp)\nxor x30, x30, x3')
        stages[mode]=bef+f'# seed round {rnd}\n'+chunk+f'# seed round {rnd+1}\n'+aft
    certificate.append(dict(round=rnd,a=ar,e=er,slot=slot,delta='actual_sibling1 XOR actual_sibling0; includes all modular carries'))
for name in ['main.rs','words.rs']:
    txt=(source/name).read_text()
    if name=='main.rs': txt=txt.replace('../common/mod.rs','../../../../../guests/src/common/mod.rs')
    (a.out/name).write_text(txt)
(a.out/'pair.S').write_text(head+'merkle_seed_registers:\n'+pre+''.join(f'# fixed public message-metadata mode {i}\n'+s for i,s in enumerate(stages)))
(a.out/'generation.json').write_text(json.dumps(dict(family='runtime XOR-differential state sigma sharing',rounds=a.rounds,corrupt=a.corrupt,certificate=certificate,source_hashes={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in source.iterdir() if p.is_file()}),indent=2)+'\n')
