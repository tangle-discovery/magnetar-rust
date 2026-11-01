#!/usr/bin/env python3
"""CEGIS for raw RV64I XOR/OR/AND/SLLI/SRLI on the two-lane cut.

This fresh grammar goes beyond whole-word rotate gates. Every slot is one
instruction; shifts use the listed immediates. Exact64bit SMT equivalence,
including nonlinear OR/AND, validates extracted candidates, not basis tests.
All SAT/UNSAT/UNKNOWN results retain finite grammar/node/timeout scope.
"""
import argparse
import hashlib
import json
from pathlib import Path
import random
import sys
import time
sys.path.insert(0,'/home/agent/.pip-packages')
import z3
from algebra import MASK,rol


def target(x):
    d=x[2]^rol(x[3],1)
    return [rol(x[0]^d,3),rol(x[1]^d,36)]


def circuit_values(c,inputs,symbolic=False):
    v=list(inputs)+[z3.BitVecVal(MASK,64)if symbolic else MASK]
    for op,a,b,r in c['gates']:
        aa,bb=v[a],v[b]
        if op==0:w=aa^bb
        elif op==1:w=aa|bb
        elif op==2:w=aa&bb
        elif op==3:w=aa<<r
        else:w=z3.LShR(aa,r)if symbolic else aa>>r
        v.append(w if symbolic else w&MASK)
    return [v[i]for i in c['outputs']]


def equivalence(c,timeout_ms=15000):
    x=[z3.BitVec(f'x{i}',64)for i in range(4)]
    actual=circuit_values(c,x,True)
    d=x[2]^z3.RotateLeft(x[3],1)
    wanted=[z3.RotateLeft(x[0]^d,3),z3.RotateLeft(x[1]^d,36)]
    s=z3.Solver();s.set(timeout=timeout_ms);s.add(z3.Or([a!=b for a,b in zip(actual,wanted)]))
    result=s.check()
    if result==z3.sat:
        m=s.model();return dict(status='counterexample',input=[m.eval(v,model_completion=True).as_long()for v in x])
    return dict(status='equivalent'if result==z3.unsat else 'unknown',reason=s.reason_unknown()if result==z3.unknown else None)


def solve(gates,amounts,timeout_ms,witness=None):
    s=z3.Solver();s.set(random_seed=20261101);choices=[]
    for i in range(gates):
        op,a,b,r=z3.Ints(f'op{i} a{i} b{i} r{i}')
        s.add(op>=0,op<5,a>=0,a<5+i,b>=0,b<5+i,
              z3.Or([r==j for j in amounts]),z3.Implies(op<3,a<b))
        if witness:
            for v,w in zip((op,a,b,r),witness['gates'][i]):s.add(v==w)
        choices.append((op,a,b,r))
    outputs=[z3.Int('out0'),z3.Int('out1')]
    for v in outputs:s.add(v>=0,v<5+gates)
    if witness:
        for v,w in zip(outputs,witness['outputs']):s.add(v==w)
    def select(i,vals):
        v=vals[-1]
        for j in reversed(range(len(vals)-1)):v=z3.If(i==j,vals[j],v)
        return v
    examples=[]
    def add(xs):
        values=[z3.BitVecVal(v,64)for v in xs+[MASK]]
        for i,(op,a,b,r)in enumerate(choices):
            aa,bb=select(a,values),select(b,values);shift=z3.Int2BV(r,64)
            v=z3.BitVec(f'case{len(examples)}v{i}',64)
            s.add(v==z3.If(op==0,aa^bb,z3.If(op==1,aa|bb,z3.If(op==2,aa&bb,z3.If(op==3,aa<<shift,z3.LShR(aa,shift))))));values.append(v)
        for o,w in zip(outputs,target(xs)):s.add(select(o,values)==w)
        examples.append(xs)
    rng=random.Random(20261101)
    for _ in range(2):add([rng.getrandbits(64)for _ in range(4)])
    started=time.monotonic();iterations=0
    while True:
        remaining=timeout_ms-int(1000*(time.monotonic()-started))
        if remaining<=0:status='unknown';reason='overall CEGIS time limit';break
        s.set(timeout=remaining);ans=s.check();iterations+=1
        if ans!=z3.sat:status=str(ans);reason=s.reason_unknown()if ans==z3.unknown else None;break
        m=s.model();c=dict(gates=[[m[v].as_long()for v in g]for g in choices],outputs=[m[v].as_long()for v in outputs])
        validation=equivalence(c,min(15000,remaining))
        if validation['status']=='equivalent':
            return dict(status='sat',gates=gates,amounts=amounts,circuit=c,validation=validation,
                        examples=examples,iterations=iterations,elapsed_s=time.monotonic()-started)
        if validation['status']=='unknown':status='unknown';reason='candidate equivalence UNKNOWN';break
        add(validation['input'])
    return dict(status=status,reason_unknown=reason,gates=gates,amounts=amounts,
                examples=examples,iterations=iterations,elapsed_s=time.monotonic()-started)


def main():
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True)
    p.add_argument('--timeout-ms',type=int,default=180000);a=p.parse_args()
    # Independent exact-miter controls: known12 and a one-bit shift mutation.
    w=dict(gates=[[3,3,0,1],[4,3,0,63],[1,5,6,1],[0,2,7,1],[0,0,8,1],
                  [3,9,0,3],[4,9,0,61],[1,10,11,1],[0,1,8,1],
                  [3,13,0,36],[4,13,0,28],[1,14,15,1]],outputs=[12,16])
    good=equivalence(w);assert good['status']=='equivalent'
    bad=json.loads(json.dumps(w));bad['gates'][0][3]=2
    broken=equivalence(bad);assert broken['status']=='counterexample'
    amounts=[1,3,4,27,28,36,37,60,61,63]
    fixed=solve(12,amounts,15000,w);assert fixed['status']=='sat'
    actual=solve(11,amounts,a.timeout_ms)
    report=dict(source_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),solver=z3.get_version_string(),
                scope='4independent words,11raw XOR/OR/AND/SLLI/SRLI nodes, listed10immediates, all64bit inputs via exact equivalence miter',
                calibration_equivalent=good,calibration_mutation=broken,known12=fixed,search=actual)
    a.out.write_text(json.dumps(report,indent=2)+'\n')
    print(f'RAW_CUT_CEGIS status={actual["status"]} budget=11 calibration=equivalent12/mutation-rejected reason={actual.get("reason_unknown")}')


if __name__=='__main__':main()
