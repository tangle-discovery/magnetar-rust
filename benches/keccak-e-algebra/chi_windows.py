#!/usr/bin/env python3
"""Exact two-gate resynthesis of contiguous3node cuts in known11gate chi.

Gate truth tables are32bit exact maps on all5inputs. The search exhausts XOR,
AND,OR of every available earlier wire, then every possible second gate. It is
complete for <=2new gates at each stated cut, not for arbitrary10gate chi.
"""
import argparse
import hashlib
import json
from pathlib import Path

ONES=(1<<32)-1
KNOWN=[[1,2,2],[0,7,0],[2,3,1],[1,9,0],[3,4,2],[2,11,0],
       [0,4,1],[3,13,0],[0,5,0],[1,15,1],[4,16,0]]


def op(a,b,k):return a^b if k==0 else a&b if k==1 else a|b
def initial():return [sum((x>>i&1)<<x for x in range(32))for i in range(5)]+[ONES,0]
def target():
    def chi(x):return sum(((x>>i&1)^((1^(x>>((i+1)%5)&1))&(x>>((i+2)%5)&1)))<<i for i in range(5))
    return [sum(((chi(x^20)^chi(20))>>i&1)<<x for x in range(32))for i in range(5)]


def one_gate(available,target):
    index={v:i for i,v in enumerate(available)}
    for a in range(len(available)):
        for b in range(a+1,len(available)):
            for k in range(3):
                if op(available[a],available[b],k)==target:return [a,b,k]
    return None


def exact_two(available,targets):
    missing=set(targets)-set(available)
    if not missing:return dict(status='sat',gates=[],first_gate_values=0)
    if len(missing)>2:return dict(status='unsat',reason='more than2new distinct boundary functions',first_gate_values=0)
    if len(missing)==1:
        g=one_gate(available,next(iter(missing)))
        if g:return dict(status='sat',gates=[g],first_gate_values=0)
    generated={}
    for a in range(len(available)):
        for b in range(a+1,len(available)):
            for k in range(3):generated.setdefault(op(available[a],available[b],k),[a,b,k])
    for value,g in generated.items():
        left=missing-{value}
        if not left:return dict(status='sat',gates=[g],first_gate_values=len(generated))
        if len(left)>1:continue
        h=one_gate(available+[value],next(iter(left)))
        if h:return dict(status='sat',gates=[g,h],first_gate_values=len(generated))
    return dict(status='unsat',first_gate_values=len(generated),reason='complete two-gate enumeration')


def resynthesize(gates,roots):
    """Extract complete circuits after successful cuts and recheck all outputs."""
    expected=None;history=[]
    while True:
        vals=initial()
        for a,b,k in gates:vals.append(op(vals[a],vals[b],k))
        wanted=[vals[i]for i in roots]
        if expected is None:expected=wanted
        assert wanted==expected
        winner=None
        for start in range(len(gates)-2):
            first,last=7+start,10+start
            boundary={r for r in roots if first<=r<last}
            for a,b,k in gates[start+3:]:boundary|={x for x in (a,b)if first<=x<last}
            r=exact_two(vals[:first],[vals[i]for i in sorted(boundary)])
            if r['status']!='sat':continue
            new=gates[:start]+r['gates'];actual=initial()
            for a,b,k in new:actual.append(op(actual[a],actual[b],k))
            index={v:i for i,v in enumerate(actual)}
            for a,b,k in gates[start+3:]:
                aa,bb=index[vals[a]],index[vals[b]];v=op(actual[aa],actual[bb],k)
                if v not in index:
                    new.append([aa,bb,k]);index[v]=len(actual);actual.append(v)
            rr=[index[t]for t in wanted]
            assert [actual[i]for i in rr]==expected
            if len(new)<len(gates)and(winner is None or len(new)<len(winner[0])):winner=(new,rr,start)
        if winner is None:break
        history.append(dict(before=len(gates),after=len(winner[0]),window=winner[2]));gates,roots=winner[:2]
    return dict(gates=gates,roots=roots,history=history,truth_inputs=32)


def run():
    vals=initial()
    for a,b,k in KNOWN:vals.append(op(vals[a],vals[b],k))
    roots=[vals.index(t)for t in target()];assert len(set(roots))==5
    # Same kernel must cancel overlapping XOR cones in one gate.
    cal=exact_two(initial(),[initial()[0]^initial()[2]])
    assert cal['status']=='sat'and len(cal['gates'])==1
    rows=[]
    for start in range(len(KNOWN)-2):
        first,last=7+start,7+start+3
        boundary={r for r in roots if first<=r<last}
        for a,b,k in KNOWN[start+3:]:boundary|={x for x in (a,b)if first<=x<last}
        targets=[vals[i]for i in sorted(boundary)]
        r=exact_two(vals[:first],targets)
        if r['status']=='sat':
            actual=vals[:first]
            for a,b,k in r['gates']:actual.append(op(actual[a],actual[b],k))
            assert set(targets)<=set(actual)
        rows.append(dict(start=start,removed_nodes=list(range(first,last)),
                         available_count=first,boundary_nodes=sorted(boundary),
                         boundary_truth_tables=targets,**r))
    extracted=resynthesize(KNOWN,roots)
    assert len(extracted['gates'])<=10
    return dict(source_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                scope='all9contiguous3gate windows of the exact11gate known chi witness; each <=2replacement gates XOR/AND/OR, all earlier wires and constants; no full Boolean lower bound',
                calibration=cal,known_witness=KNOWN,roots=roots,truth_inputs=32,rows=rows,extracted=extracted)


def main():
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True);a=p.parse_args();r=run()
    a.out.write_text(json.dumps(r,indent=2)+'\n')
    print('CHI_WINDOWS_PASS cells=9 truth_inputs=32 calibration=sat1 extracted='+str(len(r['extracted']['gates']))+' statuses='+','.join(x['status']for x in r['rows']))


if __name__=='__main__':main()
