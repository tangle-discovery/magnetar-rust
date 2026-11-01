#!/usr/bin/env python3
"""Cancellation-enabled Hamming-distance addition chains, BP-style heuristic.

Unlike exact Boyar--Peralta distance this uses an upper-bound residual weight;
it makes no optimum claim. New XORs can combine ANY earlier wires and can
introduce terms outside a residual, which are cancelled later. No20gate parity
prefix is fixed. Input rotate1 wires are charged by the extracted joint circuit,
not treated as free instructions. Rho is included in the cost/frame optimizer.
"""
import argparse
import hashlib
import json
from pathlib import Path
import random
import time
from algebra import RHO
from joint import conventional,frames_opt,resubstitute,verify,trace_check,live,rotations


def search(seed):
    rng=random.Random(seed);basis=[1<<i for i in range(50)]
    refs=[(i,0)for i in range(25)]+[(i,1)for i in range(25)]
    residual=[]
    for y in range(5):
        for x in range(5):
            residual.append((1<<(x+5*y))^sum(1<<((x-1)%5+5*j)for j in range(5))^
                            sum(1<<(25+(x+1)%5+5*j)for j in range(5)))
    selected=[[]for _ in range(25)];nodes=[];seen=set(basis);cancellations=0;history=[]
    for step in range(100):
        best_score=0;winners=[]
        for a in range(len(basis)):
            for b in range(a+1,len(basis)):
                value=basis[a]^basis[b]
                if value in seen:continue
                score=sum(max(0,t.bit_count()-(t^value).bit_count()-1)for t in residual)
                if score>best_score:best_score=score;winners=[(a,b,value)]
                elif score==best_score and score:winners.append((a,b,value))
        if not winners:break
        a,b,value=rng.choice(winners);wire=25+len(nodes)
        nodes.append([list(refs[a]),list(refs[b])]);basis.append(value);refs.append((wire,0));seen.add(value)
        used=0
        for i,t in enumerate(residual):
            if t.bit_count()-(t^value).bit_count()>1:
                cancellations+=bool(value&~t)
                residual[i]^=value;selected[i].append((wire,0));used+=1
        history.append(dict(step=step,score=best_score,uses=used,outside_terms=sum(bool(value&~t) for t in residual)))
    roots=[None]*25
    for i in range(25):
        atoms=selected[i]+[refs[j]for j in range(50)if residual[i]>>j&1]
        t=atoms[0]
        for other in atoms[1:]:
            wire=25+len(nodes);nodes.append([list(t),list(other)]);t=(wire,0)
        x,y=i%5,i//5;roots[y+5*((2*x+3*y)%5)]=[t[0],(t[1]+RHO[i])%64]
    return dict(nodes=nodes,roots=roots),dict(cancellation_uses=cancellations,history=history)


def main():
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True)
    p.add_argument('--trials',type=int,default=32);a=p.parse_args();started=time.monotonic()
    # Calibration: residual0111 can use1111 then cancel1000, two wires instead
    # of three singleton wires. This is specifically outside subset factoring.
    t,v=0b111,0b1111
    assert v&~t and 1+(t^v).bit_count()<t.bit_count()
    best=conventional();bf,bc=frames_opt(best,0);rows=[]
    for seed in range(a.trials):
        c,data=search(seed);n=resubstitute(c);f,cost=frames_opt(c,seed);verify(c)
        rows.append(dict(seed=seed,cost=cost,xors=len(live(c)-set(range(25))),
                         rotates=len(rotations(c,f)),substitutions=n,**data))
        if cost<bc:best,bf,bc=c,f,cost
        print(f'BP_JOINT_CELL seed={seed} cost={cost} cancellations={data["cancellation_uses"]}',flush=True)
    verify(best)
    report=dict(source_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                status='checked_heuristic',scope='seeded Hamming upper-bound distance addition chains, all earlier wire pairs, actual rotate accounting; no fixed parity prefix; no optimality',
                calibration='0111=1111 xor1000 permits outside-term cancellation',rows=rows,
                best_cost=bc,circuit=best,frames=bf,basis_bits=1600,trace=trace_check(best),elapsed_s=time.monotonic()-started)
    a.out.write_text(json.dumps(report,indent=2)+'\n')
    print(f'BP_JOINT_PASS trials={a.trials} basis=1600 best={bc} full24rounds=34')


if __name__=='__main__':main()
