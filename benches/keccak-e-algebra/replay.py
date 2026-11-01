#!/usr/bin/env python3
"""Recompute the bounded algebra findings, including from fenced Knowledge pages.

No compiler, repository, network, package install or expected-answer injection is
needed for these component diagnostics. Full guest/proof replay uses check.py.
"""
import argparse
import hashlib
import importlib.util
from pathlib import Path
import random
import sys
import types


def main():
    p=argparse.ArgumentParser();p.add_argument('--knowledge',action='store_true')
    p.add_argument('--full',action='store_true');a=p.parse_args()
    prefix=Path('pages/magnetar-rust-sandbox/benches/keccak-e-algebra') if a.knowledge else Path(__file__).resolve().parent
    def source(name,lang='python'):
        path=prefix/(name+'.md' if a.knowledge else name)
        text=path.read_text()
        if a.knowledge:text=text.split('```'+lang+'\n',1)[1].rsplit('```',1)[0]
        return path,text
    def module(name):
        path,text=source(name+'.py');m=types.ModuleType(name);m.__file__=str(path)
        sys.modules[name]=m;exec(compile(text,str(path),'exec'),m.__dict__);return m
    alg=module('algebra');lin=module('linear');quad=module('quadratic');orb=module('orbits');rew=module('rewrite')
    cse=alg.cse_experiment();assert cse['rows'][-1]['arithmetic']==5066
    frames=alg.frame_experiment();assert min(r['rho_rotations'] for r in frames['rows'])==24
    cal=lin.greedy([7,11,19],5,0);assert cal['count']==4
    costs=[]
    for seed in range(256):
        circuit=lin.greedy(lin.targets(),30,seed);lin.component_verify(circuit);costs.append(circuit['count'])
    assert min(costs)==max(costs)==50
    polys=quad.sparse_round();monomials={};vectors=[]
    for lane in polys:
        for r in range(64):
            indices=[]
            for mon in quad.rot(lane,r):
                if len(mon)!=2:continue
                if mon not in monomials:monomials[mon]=len(monomials)
                indices.append(monomials[mon])
            vectors.append(sum(1<<i for i in indices))
    dimension,relations=quad.rank(vectors);assert dimension==1600 and not relations
    assert quad.rank([1,2,3])[0]==2
    rng=random.Random(0xB20261101)
    for words in [[0]*4,[alg.MASK]*4]+[[rng.getrandbits(64) for _ in range(4)] for _ in range(64)]:
        assert quad.evaluate(polys,words)==alg.reference(words+[0]*21,1)
    cal=orb.Orbit();x,y=cal.var(0),cal.var(1);xy=cal.product(x,y)
    assert cal.product(cal.rot(x,7),cal.rot(y,7))==cal.rot(xy,7)
    assert cal.hits['product_orbit_cse']==1
    rounds=24 if a.full else 4
    g,roots,rows=orb.build(rounds);assert len(g.products)==25*rounds and not g.hits['product_orbit_cse']
    rng=random.Random(0xA20261101)
    for words in [[0]*4,[alg.MASK]*4]+[[rng.getrandbits(64) for _ in range(4)] for _ in range(64)]:
        assert g.evaluate(roots,words)==alg.reference(words+[0]*21,rounds)
    _,candidate=source('candidate.rs','rust')
    assert hashlib.sha256(candidate.encode()).hexdigest()=='44ed1944790a7cecab976543c243a4b7634267ac525cd3790a53dac810807215'
    assert rew.calibration_check()==2
    result,report=rew.transform(candidate);assert result==candidate and report['changes']==[]
    print(f'DIAGNOSTIC_REPLAY_PASS cse_replacements=0 theta=65 quadratic_rank=1600 orbit_shared{rounds}=0 global_frame=24')


if __name__=='__main__':main()
