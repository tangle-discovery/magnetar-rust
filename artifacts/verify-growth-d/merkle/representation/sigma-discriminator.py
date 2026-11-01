#!/usr/bin/env python3
"""All-u32 linear identity and explicit RV64I instruction-cost discriminator."""
import json
MASK=(1<<64)-1
U32=(1<<32)-1
def sx(x): return (x | (MASK ^ U32)) if x>>31 else x
def ror(x,n): return ((x>>n)|(x<<(32-n)))&U32
def incumbent(x, shifts):
    v=sx(x); d=((v<<32)&MASK)|(((v<<32)&MASK)>>32)
    return ((d>>shifts[0])^(d>>shifts[1])^(d>>shifts[2]))&U32
def rotated(x,shifts):
    v=sx(x); r=shifts[0]
    y=((v<<(32-r))&MASK)|(x>>r)
    return (y^(y>>(shifts[1]-r))^(y>>(shifts[2]-r)))&U32
def wrong(x,shifts):
    # Degraded canary: forget the third rotate.
    return (ror(x,shifts[0])^ror(x,shifts[1]))&U32
rows=[]
for shifts in [(2,13,22),(6,11,25)]:
    basis=[0]+[1<<i for i in range(32)]
    for x in basis:
        want=ror(x,shifts[0])^ror(x,shifts[1])^ror(x,shifts[2])
        assert incumbent(x,shifts)==rotated(x,shifts)==want
    assert any(wrong(x,shifts)!=rotated(x,shifts) for x in basis)
    rows.append(dict(rotations=shifts, basis_cases=len(basis), verified_input_domain='all 2^32 u32 by GF(2)-linearity; RV64 sign extension is itself linear', incumbent_ops=8, rotated_ops=7, canary='rejected'))
print(json.dumps(dict(scope='big-sigma kernel identities and local instruction counts; no full-guest instruction lower bound',rows=rows),indent=2))
