#!/usr/bin/env python3
"""Carry-correct packed-add kernels: exact reduced-width coverage + RV64 cases."""
import json,random

def packed(a,b,n):
    m=(1<<(2*n))-1;raw=(a+b)&m
    carry=(a^b^raw)&(1<<n)
    return (raw-carry)&m

def expected(a,b,n):
    lane=(1<<n)-1
    return ((a+b)&lane) | (((((a>>n)+(b>>n))&lane))<<n)
rows=[]
for n in range(1,6):
    count=0
    for a in range(1<<(2*n)):
        for b in range(1<<(2*n)):
            assert packed(a,b,n)==expected(a,b,n)
            count+=1
    rows.append(dict(lane_bits=n,pairs=count))
r=random.Random(0x4d45524b4c45)
vals=[0,1,0xffffffff,0x100000000,0xffffffffffffffff,0x8000000080000000,0x7fffffff7fffffff]
pairs=[(a,b) for a in vals for b in vals]+[(r.getrandbits(64),r.getrandbits(64)) for _ in range(10000)]
for a,b in pairs:assert packed(a,b,32)==expected(a,b,32)
assert any(((a+b)&((1<<64)-1))!=expected(a,b,32) for a,b in pairs)
print(json.dumps(dict(scope='reduced-width exhaustive validation and finite RV64 cases; algebraic identity follows because bitN of a^b^sum is carry into bitN',reduced_width=rows,rv64_pairs=len(pairs),degraded_uncorrected_canary='REJECTED',rv64_instruction_sequence=['add','xor','xor','and','sub'],mask='0x0000000100000000'),indent=2))
