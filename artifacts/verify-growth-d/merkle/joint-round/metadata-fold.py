#!/usr/bin/env python3
"""Fold fixed SHA padding metadata and avoid its repeated-word conversions.

Runtime seed-derived schedule words and state stay runtime. Once a metadata
register is overwritten by a variable schedule result, its old conversion
and sigma sequence remain unchanged.
"""
from pathlib import Path
import argparse
import json

HERE = Path(__file__).resolve().parent
MASK = (1 << 32)-1
def ror(x,n): return ((x>>n)|(x<<(32-n)))&MASK
def small(x,s): return ror(x,s[0])^ror(x,s[1])^(x>>s[2])
def pattern(reg,s):
    return f'srli x1, {reg}, {s[0]}\nsrli x4, {reg}, {s[1]}\nxor x1, x1, x4\nsrliw x4, {reg}, {s[2]}\nxor x1, x1, x4'

ap=argparse.ArgumentParser()
ap.add_argument('--out',type=Path,required=True)
ap.add_argument('--corrupt',action='store_true')
a=ap.parse_args();a.out.mkdir(parents=True,exist_ok=False)
source=HERE/'unrolled-batch'
asm=(source/'pair.S').read_text()
head, rest=asm.split('# fixed public message-metadata mode 0\n',1)
stages=[];cert=[]
for i,(word8,bitlen) in enumerate([(0x80000000,256),(0x00800000,264),(0x01800000,264)]):
    if i < 2:
        stage,rest=rest.split(f'# fixed public message-metadata mode {i+1}\n',1)
    else: stage=rest
    init, tail=stage.split('# seed round 9\n',1)
    for reg in ['x14','x21']:
        conversion=f'slli x3, {reg}, 32\nsrli x4, x3, 32\nor {reg}, x3, x4\n'
        assert init.count(conversion)==1
        init=init.replace(conversion,'')
    stage=init+'# seed round 9\n'+tail
    for t,reg,value,shifts in [(17,'x21',bitlen,(17,19,10)),(23,'x14',word8,(7,18,3)),(30,'x21',bitlen,(7,18,3))]:
        before, chunk=stage.split(f'# seed round {t}\n',1)
        chunk, after=chunk.split(f'# seed round {t+1}\n',1)
        old=pattern(reg,shifts);assert chunk.count(old)==1
        result=small(value,shifts)
        cert.append({'mode':i,'round':t,'register':reg,'fixed_input':value,'sigma':result})
        if a.corrupt and i==0 and t==17:result^=1
        chunk=chunk.replace(old,f'li x1, 0x{result:08x}')
        stage=before+f'# seed round {t}\n'+chunk+f'# seed round {t+1}\n'+after
    stages.append(f'# fixed public message-metadata mode {i}\n'+stage)
for name in ['main.rs','words.rs']:(a.out/name).write_text((source/name).read_text())
(a.out/'pair.S').write_text(head+''.join(stages))
(a.out/'generation.json').write_text(json.dumps({'route':'fixed metadata conversion/sigma folding inside joint cached-state batch','constant_sites':cert,'corrupt':a.corrupt,'runtime_seed_or_output_precomputed':False},indent=2)+'\n')
