#!/usr/bin/env python3
"""Run exact mask-path DP, then independently check24round propagation."""
import argparse
import hashlib
import json
from pathlib import Path
import random
import subprocess
from algebra import MASK,RC,reference
from joint import linear_ref
from mask_dynamics import chi,linear_mask
from chi_windows import initial,op,run


def main():
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    here=Path(__file__).resolve().parent;binary=a.out.with_suffix('.bin')
    compile=subprocess.run(['g++','-O3','-mpopcnt','-std=c++17',str(here/'mask_path.cpp'),'-o',str(binary)],capture_output=True,text=True);assert compile.returncode==0,compile.stderr
    result=subprocess.run([str(binary.resolve())],capture_output=True,text=True);assert result.returncode==0,result.stderr
    data=json.loads(result.stdout);path=data['path'];cost=path[0]['k'].bit_count()+path[-1]['chi_p'].bit_count()
    for i,r in enumerate(path):
        assert linear_mask(r['k'])==r['p']
        assert all((r['p']>>(5*y)&31)in (5,9,10,18,20)for y in range(5))
        assert r['chi_p']==sum(chi(r['p']>>(5*y)&31)<<(5*y)for y in range(5))
        if i<23:
            expected=(r['chi_p']^path[i+1]['k']).bit_count();assert r['correction_to_next']==expected;cost+=expected
    assert cost==data['mask_cost']
    base=run()['extracted'];circuits={}
    for shift in range(5):
        mask=((20<<shift)|(20>>(5-shift)))&31 if shift else 20
        gates=[[(aa+shift)%5 if aa<5 else aa,(bb+shift)%5 if bb<5 else bb,k]for aa,bb,k in base['gates']]
        roots=[0]*5
        for i,r in enumerate(base['roots']):roots[(i+shift)%5]=r
        circuits[mask]=(gates,roots)
    def evalrow(bits,mask):
        gates,roots=circuits[mask];v=list(bits)+[MASK,0]
        for aa,bb,k in gates:v.append(op(v[aa],v[bb],k))
        return [v[i]for i in roots]
    rng=random.Random(20261101);states=[[0]*25,[MASK]*4+[0]*21]+[[rng.getrandbits(64)for _ in range(4)]+[0]*21 for _ in range(32)]
    for state in states:
        encoded=[x^(MASK if path[0]['k']>>i&1 else 0)for i,x in enumerate(state)]
        for rnd,r in enumerate(path):
            b=linear_ref(encoded);encoded=sum([evalrow(b[5*y:5*y+5],r['p']>>(5*y)&31)for y in range(5)],[])
            encoded[0]^=RC[rnd]
            q=path[rnd+1]['k']if rnd<23 else r['chi_p']
            correction=q^r['chi_p']
            encoded=[x^(MASK if correction>>i&1 else 0)for i,x in enumerate(encoded)]
            actual=[x^(MASK if q>>i&1 else 0)for i,x in enumerate(encoded)]
            assert actual==reference(state,rnd+1)
    data.update(cpp_sha256=hashlib.sha256((here/'mask_path.cpp').read_bytes()).hexdigest(),
                python_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                trace_states=34,round_boundaries=816,chi_gates_per_row=10,
                conditional_guest_count=4659-24*5+cost,
                caveat='component model only; retains4659 non-chi costs and subtracts55->50per round; exact baseline complement-boundary charges and changed register schedule require source emission/native gating; not an integration candidate')
    a.out.write_text(json.dumps(data,indent=2)+'\n')
    print(f'MASK_PATH_PASS states=3125 rounds=24 mask_cost={cost} chi=1200 conditional_guest={data["conditional_guest_count"]} traces=34 boundaries=816')


if __name__=='__main__':main()
