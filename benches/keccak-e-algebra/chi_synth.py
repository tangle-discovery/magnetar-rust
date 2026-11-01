#!/usr/bin/env python3
"""Exact5bit chi truth-table circuit synthesis for XOR/AND/OR (RV64I).

Complemented input/output representation p -> chi(p) makes each target zero
preserving. Constants0/ones model x0/XORI immediate, each gate costs1instruction.
This is an arithmetic-circuit search, with no register or ABI gain credited.
SAT candidates need all24round representation propagation and native gates.
UNKNOWN or a restricted UNSAT is never a general4096impossibility result.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import time
sys.path.insert(0,'/home/agent/.pip-packages')
import z3


MASK=(1<<32)-1


def chi(x):
    return sum((((x>>i)&1) ^ (((~x>>(i+1)%5)&1) & ((x>>(i+2)%5)&1))) << i for i in range(5))


def target_tables(p):
    return [sum(((chi(x^p)^chi(p))>>i&1)<<x for x in range(32)) for i in range(5)]


def solve(p,k,timeout_ms,witness=None):
    initial=[sum(((x>>i)&1)<<x for x in range(32)) for i in range(5)]+[MASK,0]
    targets=target_tables(p);s=z3.Solver();s.set(timeout=timeout_ms)
    vals=[z3.BitVecVal(v,32) for v in initial];choices=[]
    def select(index):
        v=vals[-1]
        for j in reversed(range(len(vals)-1)):v=z3.If(index==j,vals[j],v)
        return v
    for i in range(k):
        a,b,op=z3.Ints(f'a{i} b{i} op{i}');v=z3.BitVec(f'v{i}',32)
        s.add(a>=0,a<b,b<len(vals),op>=0,op<=2)
        av,bv=select(a),select(b)
        s.add(v==z3.If(op==0,av^bv,z3.If(op==1,av&bv,av|bv)))
        if witness is not None:
            aa,bb,oo=witness[i];s.add(a==aa,b==bb,op==oo)
        choices.append((a,b,op));vals.append(v)
    for t in targets:s.add(z3.Or([v==t for v in vals]))
    start=time.monotonic();status=s.check()
    r=dict(input_mask=p,output_mask=chi(p),gates=k,status=str(status),elapsed_s=time.monotonic()-start,
           timeout_ms=timeout_ms)
    if status==z3.unknown:r['reason_unknown']=s.reason_unknown()
    if status==z3.sat:
        model=s.model();gates=[[model[a].as_long(),model[b].as_long(),model[o].as_long()] for a,b,o in choices]
        actual=list(initial)
        for a,b,o in gates:actual.append(actual[a]^actual[b] if o==0 else actual[a]&actual[b] if o==1 else actual[a]|actual[b])
        assert all(t in actual for t in targets)
        roots=[actual.index(t) for t in targets]
        # Independent direct5bit evaluation on every truth-table input.
        for x in range(32):
            bits=[(x>>i)&1 for i in range(5)]+[1,0]
            for a,b,o in gates:bits.append(bits[a]^bits[b] if o==0 else bits[a]&bits[b] if o==1 else bits[a]|bits[b])
            value=sum(bits[root]<<i for i,root in enumerate(roots))
            assert value==chi(x^p)^chi(p)
        r.update(circuit=gates,roots=roots,truth_table_inputs_checked=32)
    return r


def main():
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True)
    p.add_argument('--mask',type=int,default=20);p.add_argument('--gates',type=int,default=10)
    p.add_argument('--timeout-ms',type=int,default=30000);a=p.parse_args()
    # Keccak implementation overview3.2's nonadjacent2lane pattern, in our
    # XOR/AND/OR encoding. Fixed witness calibration must reproduce11gates.
    witness=[[1,2,2],[0,7,0],[2,3,1],[1,9,0],[3,4,2],[2,11,0],
             [0,4,1],[3,13,0],[0,5,0],[1,15,1],[4,16,0]]
    calibration=solve(20,11,10000,witness=witness)
    assert calibration['status']=='sat' and calibration['truth_table_inputs_checked']==32
    result=solve(a.mask,a.gates,a.timeout_ms)
    report=dict(source_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                solver=z3.get_version_string(),scope='stated5bit mask and XOR/AND/OR gate bound only',
                calibration=calibration,search=result)
    a.out.write_text(json.dumps(report,indent=2)+'\n')
    print(f'CHI_SYNTHESIS status={result["status"]} mask={a.mask} gates={a.gates} '
          f'calibration=sat11/truth32 reason={result.get("reason_unknown","")}')


if __name__=='__main__':main()
