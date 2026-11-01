#!/usr/bin/env python3
"""Bounded CEGIS for joint XOR/rotation circuits, without a fixed prefix.

Each XOR costs1; each nonzero immediate64-bit rotate costs3. NOP is only a
free wire alias. A SAT model is independently checked on every input basis bit;
counterexamples extend the solver. UNSAT concerns only max_nodes/budget and the
listed rotate amounts. UNKNOWN is preserved. This local-cut search supplies no
general Keccak lower bound and grants no register/ABI savings.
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
from algebra import rol


def target(xs,amounts):
    # Two actual theta/rho lanes with shared neighboring column parities.
    a,b,p,q=xs;d=p^rol(q,1)
    return [rol(a^d,amounts[0]),rol(b^d,amounts[1])]


def execute(c,xs):
    vals=list(xs)
    for g in c['gates']:
        op,a,b,r=g
        vals.append(vals[a] if op==0 else vals[a]^vals[b] if op==1 else rol(vals[a],r))
    return [vals[o] for o in c['outputs']]


def solve(ninputs,fun,max_nodes,budget,rotations,timeout_ms,witness=None):
    solver=z3.Solver();solver.set(timeout=timeout_ms,random_seed=20261101)
    choices=[]
    for k in range(max_nodes):
        op,a,b,r=z3.Ints(f'op{k} a{k} b{k} r{k}')
        solver.add(op>=0,op<=2,a>=0,a<ninputs+k,b>=0,b<ninputs+k,
                   z3.Implies(op==1,a<b),z3.Or([r==v for v in rotations]),
                   z3.Implies(op!=2,r==rotations[0]))
        if witness is not None:
            for v,w in zip((op,a,b,r),witness['gates'][k]):solver.add(v==w)
        choices.append((op,a,b,r))
    solver.add(z3.Sum([z3.If(op==0,0,z3.If(op==1,1,3)) for op,a,b,r in choices])<=budget)
    noutputs=len(fun([0]*ninputs));outs=[z3.Int(f'out{i}') for i in range(noutputs)]
    for o in outs:solver.add(o>=0,o<ninputs+max_nodes)
    if witness is not None:
        for v,w in zip(outs,witness['outputs']):solver.add(v==w)
    def select(i,values):
        v=values[-1]
        for j in reversed(range(len(values)-1)):v=z3.If(i==j,values[j],v)
        return v
    examples=[]
    def add(xs):
        row=len(examples);values=[z3.BitVecVal(x,64) for x in xs]
        for k,(op,a,b,r) in enumerate(choices):
            aa=select(a,values);bb=select(b,values)
            rotated=rol_z3(aa,r,rotations)
            v=z3.BitVec(f'example{row}v{k}',64)
            solver.add(v==z3.If(op==0,aa,z3.If(op==1,aa^bb,rotated)));values.append(v)
        for o,w in zip(outs,fun(xs)):solver.add(select(o,values)==w)
        examples.append(xs)
    rng=random.Random(20261101)
    add([rng.getrandbits(64) for _ in range(ninputs)])
    started=time.monotonic();iterations=0
    while True:
        remaining=timeout_ms-int(1000*(time.monotonic()-started))
        if remaining<=0:status='unknown';reason='overall CEGIS time limit';break
        solver.set(timeout=remaining);answer=solver.check();iterations+=1
        if answer!=z3.sat:
            status=str(answer);reason=solver.reason_unknown() if answer==z3.unknown else None;break
        m=solver.model();c=dict(gates=[[m[x].as_long() for x in g] for g in choices],outputs=[m[x].as_long() for x in outs])
        counterexample=None
        for bit in range(ninputs*64):
            xs=[0]*ninputs;xs[bit//64]=1<<(bit%64)
            if execute(c,xs)!=fun(xs):counterexample=xs;break
        if counterexample is None:
            return dict(status='sat',circuit=c,basis_bits=ninputs*64,examples=examples,
                        iterations=iterations,elapsed_s=time.monotonic()-started,budget=budget,
                        cost=sum(0 if g[0]==0 else 1 if g[0]==1 else 3 for g in c['gates']),
                        max_nodes=max_nodes,rotations=rotations)
        add(counterexample)
    return dict(status=status,reason_unknown=reason,examples=examples,iterations=iterations,
                elapsed_s=time.monotonic()-started,budget=budget,max_nodes=max_nodes,rotations=rotations)


def rol_z3(v,r,rotations):
    result=z3.RotateLeft(v,rotations[-1])
    for j in reversed(rotations[:-1]):result=z3.If(r==j,z3.RotateLeft(v,j),result)
    return result


def main():
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True)
    p.add_argument('--timeout-ms',type=int,default=120000);a=p.parse_args()
    rotations=[1,3,36]
    good=solve(2,lambda x:[rol(x[0]^x[1],3)],2,4,[3],15000)
    bad=solve(2,lambda x:[rol(x[0]^x[1],3)],2,3,[3],15000)
    assert good['status']=='sat' and bad['status']=='unsat',(good,bad)
    # Known12instruction implementation, but no fixed prefix in the search.
    witness=dict(gates=[[2,3,0,1],[1,2,4,1],[1,0,5,1],[2,6,0,3],[1,1,5,1],[2,8,0,36]],outputs=[7,9])
    known=solve(4,lambda x:target(x,(3,36)),6,12,rotations,15000,witness)
    assert known['status']=='sat' and known['cost']==12
    search=solve(4,lambda x:target(x,(3,36)),7,11,rotations,a.timeout_ms)
    report=dict(source_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),solver=z3.get_version_string(),
                scope='two full theta/rho outputs given two independent lane inputs and two independent neighbor column parities; arbitrary prefix within7XOR/rotate/alias nodes; rotations1,3,36; cost<=11',
                calibration_good=good,calibration_bad=bad,known=known,search=search)
    a.out.write_text(json.dumps(report,indent=2)+'\n')
    print(f'JOINT_CEGIS status={search["status"]} calibration=sat4/unsat3 known=sat12 basis=256 search_budget=11 max_nodes=7 reason={search.get("reason_unknown")}')


if __name__=='__main__':main()
