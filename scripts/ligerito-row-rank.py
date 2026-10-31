#!/usr/bin/env python3
"""Measure lossless GF(2) row dependence; no production representation changes."""
import argparse,collections,hashlib,importlib.util,json,pathlib

def factor(fields):
    basis=[];pivots={};coeffs=[]
    for raw in fields:
        x=int.from_bytes(raw,'little');mask=0
        while x:
            pivot=x.bit_length()-1
            if pivot in pivots:
                i=pivots[pivot];x^=basis[i];mask^=1<<i
            else:
                i=len(basis);pivots[pivot]=i;basis.append(x);mask^=1<<i;break
        coeffs.append(mask)
    for raw,c in zip(fields,coeffs):
        x=0
        for i,b in enumerate(basis):
            if c>>i&1:x^=b
        assert x.to_bytes(16,'little')==raw,'row reconstruction mismatch'
    return len(basis)

def analyze(proof,vk):
    p=pathlib.Path(__file__).with_name('ligerito-anatomy.py')
    s=importlib.util.spec_from_file_location('anatomy',p);m=importlib.util.module_from_spec(s);s.loader.exec_module(m)
    a=m.analyze(proof,vk);mos=proof[a['sections'][-1]['offset']:]
    offsets={'G':0,'ROM':a['G']['total_bytes']+4,'RAM0':a['G']['total_bytes']+4+a['ROM']['total_bytes']}
    out={}
    for name,start in offsets.items():
        o=a[name];l=o['l'];c=o['ligerito']
        off=(32 if name=='G' else 0)+l*32+32+4+l*96+4+8192+(l-8)*96+32+4
        lig=mos[start+off:start+o['total_bytes']]
        assert hashlib.sha256(lig).hexdigest()==c['sha256']
        r=m.Reader(lig);r.take(c['roots_bytes']);levels=[]
        for lev in c['levels']:
            cols=lev['columns'];counts=collections.Counter();candidate=0
            for _ in range(lev['queries']):
                fields=[r.take(16) for _ in range(cols)]
                rank=factor(fields);counts[rank]+=1
                # Conservative complete basis, bit-packed coordinates, rank byte.
                candidate+=1+16*rank+(cols*rank+7)//8
            levels.append(dict(level=lev['level'],rows=lev['queries'],columns=cols,
                               row_bytes=lev['row_bytes'],rank_histogram=dict(sorted(counts.items())),
                               modeled_basis_bytes=candidate,
                               modeled_delta_bytes=candidate-lev['row_bytes']))
        out[name]=levels
    return out

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--proof',type=pathlib.Path,required=True);ap.add_argument('--vk',type=pathlib.Path,required=True);ap.add_argument('--output',type=pathlib.Path,required=True)
    x=ap.parse_args()
    assert factor([n.to_bytes(16,'little') for n in [0,1,2,3]])==2
    assert factor([bytes(16)]*64)==0
    data=analyze(x.proof.read_bytes(),x.vk.read_bytes())
    x.output.write_text(json.dumps(data,indent=2)+'\n')
    print('ROW_RECONSTRUCTION_EXACT',json.dumps(data,sort_keys=True))

