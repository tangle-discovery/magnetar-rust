#!/usr/bin/env python3
"""Compact fixed metadata table, retaining one joint seed-tail code body."""
from pathlib import Path
import argparse,json

HERE=Path(__file__).resolve().parent
M=(1<<32)-1
def ror(x,n):return ((x>>n)|(x<<(32-n)))&M
def sigma(x,s):return ror(x,s[0])^ror(x,s[1])^(x>>s[2])
def pattern(r,s):return f'srli x1, {r}, {s[0]}\nsrli x4, {r}, {s[1]}\nxor x1, x1, x4\nsrliw x4, {r}, {s[2]}\nxor x1, x1, x4'
ap=argparse.ArgumentParser();ap.add_argument('--out',type=Path,required=True);ap.add_argument('--corrupt',action='store_true');a=ap.parse_args();a.out.mkdir(parents=True,exist_ok=False)
src=HERE/'batch-inline';asm=(src/'pair.S').read_text();head,seed=asm.split('merkle_seed_registers:\n',1)
old='li a3, 0x80000000\nsd a3, 128(sp)\naddi a4, x0, 256\nsd a4, 136(sp)'
assert seed.count(old)==1;seed=seed.replace(old,'lla a3, merkle_metadata\nsd a3, 128(sp)')
seed=seed.replace('lw a3, 128(sp)','ld x31, 128(sp)\nlw a3, 0(x31)')
seed=seed.replace('lw x14, 128(sp)','lw x14, 0(x31)').replace('lw x21, 136(sp)','lw x21, 4(x31)')
init,tail=seed.split('# seed round 9\n',1)
for r in ['x14','x21']:
    conv=f'slli x3, {r}, 32\nsrli x4, x3, 32\nor {r}, x3, x4\n'
    assert init.count(conv)==1;init=init.replace(conv,'')
seed=init+'# seed round 9\n'+tail
for t,r,shifts,off in [(17,'x21',(17,19,10),8),(23,'x14',(7,18,3),12),(30,'x21',(7,18,3),16)]:
    before,tail=seed.split(f'# seed round {t}\n',1);chunk,after=tail.split(f'# seed round {t+1}\n',1)
    old=pattern(r,shifts);assert chunk.count(old)==1
    chunk=chunk.replace(old,f'ld x4, 128(sp)\nlw x1, {off}(x4)')
    seed=before+f'# seed round {t}\n'+chunk+f'# seed round {t+1}\n'+after
before,tail=seed.split('ld a3, 128(sp)\nli a4, 0x01800000',1)
footer=tail.split('.Lbatchseed_done:\n',1)[1]
seed=before+'''ld a3, 128(sp)
addi a3, a3, 20
sd a3, 128(sp)
addi a0, a0, 32
sd a0, 120(sp)
lla a4, merkle_metadata_end
bne a3, a4, .Lbatchseed_loop
'''+footer
table=[]
for i,(w,b) in enumerate([(0x80000000,256),(0x00800000,264),(0x01800000,264)]):
    row=[w,b,sigma(b,(17,19,10)),sigma(w,(7,18,3)),sigma(b,(7,18,3))]
    if a.corrupt and i==0:row[2]^=1
    table.append(row)
data='\n.pushsection .rodata.merkle_metadata,"a",@progbits\n.balign 4\nmerkle_metadata:\n'+'\n'.join('.word '+','.join(f'0x{x:08x}' for x in row) for row in table)+'\nmerkle_metadata_end:\n.popsection\n'
for n in ['main.rs','words.rs']:(a.out/n).write_text((src/n).read_text())
(a.out/'pair.S').write_text(head+'merkle_seed_registers:\n'+seed+data)
(a.out/'generation.json').write_text(json.dumps({'route':'fixed metadata conversion/sigma table in one joint round/state body','table':table,'runtime_seed_or_output_precomputed':False,'corrupt':a.corrupt},indent=2)+'\n')
