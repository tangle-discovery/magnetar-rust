#!/usr/bin/env python3
"""Unroll the three fixed metadata modes, preserving runtime seed/state words."""
from pathlib import Path
import argparse
import json

HERE = Path(__file__).resolve().parent
ap = argparse.ArgumentParser()
ap.add_argument('--out', type=Path, required=True)
ap.add_argument('--corrupt-length', action='store_true')
a = ap.parse_args()
a.out.mkdir(parents=True, exist_ok=False)
source = HERE/'batch-inline'
asm = (source/'pair.S').read_text()
head, seed = asm.split('merkle_seed_registers:\n',1)
prologue, loop = seed.split('.Lbatchseed_loop:\n',1)
prologue = prologue[:prologue.index('li a3, 0x80000000')]
loop, footer = loop.split('ld a3, 128(sp)\nli a4, 0x01800000',1)
footer = footer.split('.Lbatchseed_done:\n',1)[1]
stages = []
for i, (word8, bitlen) in enumerate([(0x80000000,256),(0x00800000,264),(0x01800000,264)]):
    text = loop.replace('lw a3, 128(sp)',f'li a3, 0x{word8:08x}')
    assert text.count('lw x14, 128(sp)') == 1
    assert text.count('lw x21, 136(sp)') == 1
    text = text.replace('lw x14, 128(sp)',f'li x14, 0x{word8:08x}')
    text = text.replace('lw x21, 136(sp)',f'addi x21, x0, {256 if a.corrupt_length else bitlen}')
    if i:
        text = text.replace('ld a0, 120(sp)',f'ld a0, 120(sp)\naddi a0, a0, {32*i}')
    stages.append(f'# fixed public message-metadata mode {i}\n'+text)
for name in ['main.rs','words.rs']:
    (a.out/name).write_text((source/name).read_text())
(a.out/'pair.S').write_text(head+'merkle_seed_registers:\n'+prologue+''.join(stages)+footer)
(a.out/'generation.json').write_text(json.dumps({'route':'unroll joint seed-tail frame by fixed message metadata','runtime_seed':True,'precomputed_seed_or_output':False,'corrupt_length':a.corrupt_length,'scope':'one measured metadata specialization; not packed or shared schedule'},indent=2)+'\n')
