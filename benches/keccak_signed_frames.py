#!/usr/bin/env python3
"""Joint rotation/polarity construction with shared explicit conversions.

Unlike a fixed lane complement, each internal wire chooses its representation.
Normalize OR by De Morgan and collapse NOT/rotation into signed edge offsets.
XOR chooses either input polarity split; AND uses its De Morgan dual when its
stored output is complemented. Emit and price every cached NOT/rotation,
constant, register and ABI conversion. No graph saving is a retired-count gain.
"""
import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import random
import subprocess

from keccak_diag import MASK, ROOT, host, reference, rol, sha
from keccak_rotation_frames import price, verify


def normalize(original, outputs):
    nodes=[];aliases={};initial=[]
    for n in original:
        j=n['id'];op=n['op']
        if op in ('mv','rol') or op=='xori' and n['constant']==MASK:
            a,k,p=aliases[n['args'][0]]
            if op=='rol':k=(k+n['shift']) % 64
            if op=='xori':p^=1
            aliases[j]=(a,k,p);continue
        q=dict(n);q['id']=len(nodes);q['args']=[aliases[a] for a in n['args']]
        polarity=0
        if op=='or':
            q['op']='and';q['args']=[(a,k,p^1) for a,k,p in q['args']];polarity=1
        nodes.append(q);initial.append(polarity);aliases[j]=(q['id'],0,polarity)
    return nodes,[aliases[a] for a in outputs],initial


def goals(n,frames,signs,splits):
    j=n['id'];op=n['op'];f=frames[j];p=signs[j]
    if op=='xor':
        t=splits[j]
        return [(a,(f+k) % 64,e^t^(p if pos else 0)) for pos,(a,k,e) in enumerate(n['args'])]
    return [(a,(f+k) % 64,e^p) for a,k,e in n['args']]


def requests(nodes,roots,frames,signs,splits):
    req=defaultdict(set)
    for n in nodes:
        for a,f,p in goals(n,frames,signs,splits):req[a].add((f,p))
    for a,k,p in roots:req[a].add((k,p))
    return req


def wirecost(req,f,p):
    byframe=defaultdict(set)
    for ff,pp in req:byframe[ff].add(pp)
    remote={ff:ps for ff,ps in byframe.items() if ff!=f}
    # Either complement once at the base and share it across all rotations,
    # or complement individual rotated words. Both strategies are realizable.
    post=int(p^1 in byframe.get(f,set()))+sum(p^1 in ps for ps in remote.values())
    pre=1+sum(len(ps)==2 for ps in remote.values())
    return 3*len(remote)+min(post,pre)


def optimize(nodes,roots,frames,signs,splits,rng,sweeps,joint):
    f=frames[:];p=signs[:];t=splits[:]
    uses=defaultdict(set)
    for n in nodes:
        for a,k,e in n['args']:uses[a].add(n['id'])
    rootgoals=defaultdict(set)
    for a,k,e in roots:rootgoals[a].add((k,e))
    req=requests(nodes,roots,f,p,t)
    def refresh(a):
        req[a]=rootgoals[a]|{(ff,pp) for j in uses[a] for aa,ff,pp in goals(nodes[j],f,p,t) if aa==a}
    def local(ids):return sum(wirecost(req[a],f[a],p[a]) for a in ids)
    ids=[n['id'] for n in nodes if n['op'] not in ('seed','li','ld')]
    for sweep in range(sweeps):
        changes=0;rng.shuffle(ids)
        for j in ids:
            parents={a for a,k,e in nodes[j]['args']};affected=parents|{j}
            old=(f[j],p[j],t[j]);best=old;val=local(affected)
            phases={f[j]}
            if joint:
                phases|={ff for ff,pp in req[j]}
                for a,k,e in nodes[j]['args']:phases.add((f[a]-k) % 64)
            for ff in sorted(phases):
                for pp in (0,1):
                    for tt in ((0,1) if nodes[j]['op']=='xor' else (0,)):
                        f[j],p[j],t[j]=ff,pp,tt
                        for a in parents:refresh(a)
                        score=local(affected)
                        if score<val:best,val=(ff,pp,tt),score
            f[j],p[j],t[j]=best
            for a in parents:refresh(a)
            changes+=best!=old
        if not changes:break
    return f,p,t,sum(wirecost(req[a],f[a],p[a]) for a in req),sweep+1


def emit(nodes,roots,frames,signs,splits):
    req=requests(nodes,roots,frames,signs,splits)
    out=[];base={};cache={};preflip={}
    def add(op,args,**kw):
        j=len(out);out.append(dict(id=j,op=op,args=args,**kw));return j
    def convert(a,f,p):
        key=(a,f,p)
        if key in cache:return cache[key]
        bf,bp=frames[a],signs[a]
        if (f,p)==(bf,bp):return base[a]
        opposite=(a,bf,bp^1)
        if preflip[a] and opposite not in cache:cache[opposite]=add('xori',[base[a]],constant=MASK,cost=1)
        if f==bf:
            if key not in cache:cache[key]=add('xori',[base[a]],constant=MASK,cost=1)
        else:
            # Use a requested polarity directly when a shared base NOT exists;
            # otherwise rotate the native word once, then complement it.
            native=(a,f,bp)
            if preflip[a] and (a,f,p^1) not in cache:
                src=base[a] if p==bp else cache[opposite]
                cache[key]=add('rol',[src],shift=(f-bf) % 64,cost=3)
            else:
                if native not in cache:cache[native]=add('rol',[base[a]],shift=(f-bf) % 64,cost=3)
                if p==bp:cache[key]=cache[native]
                else:cache[key]=add('xori',[cache[native]],constant=MASK,cost=1)
        return cache[key]
    for n in nodes:
        j=n['id'];op=n['op'];f,p=frames[j],signs[j]
        byframe=defaultdict(set)
        for ff,pp in req[j]:byframe[ff].add(pp)
        remote={ff:ps for ff,ps in byframe.items() if ff!=f}
        post=int(p^1 in byframe.get(f,set()))+sum(p^1 in ps for ps in remote.values())
        pre=1+sum(len(ps)==2 for ps in remote.values())
        preflip[j]=pre<post
        deps=[convert(a,ff,pp) for a,ff,pp in goals(n,frames,signs,splits)]
        if op=='seed':
            assert f==p==0
            base[j]=add('seed',[],word=n['word'],cost=0)
        elif op in ('li','ld'):
            base[j]=add('constant',[],constant=rol(n['constant'],f)^(MASK if p else 0),cost=1)
        elif op=='xori':base[j]=add('xori',deps,constant=rol(n['constant'],f),cost=1)
        else:base[j]=add('or' if op=='and' and p else op,deps,cost=1)
    return out,[convert(a,k,p) for a,k,p in roots]


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--dag',type=Path,required=True);ap.add_argument('--finding',type=Path,required=True)
    ap.add_argument('--out',type=Path,required=True);ap.add_argument('--arms',type=int,default=12)
    ap.add_argument('--sweeps',type=int,default=12);args=ap.parse_args();args.out.mkdir(parents=True,exist_ok=False)
    old=json.loads(args.dag.read_text());finding=json.loads(args.finding.read_text())
    nodes,roots,p0=normalize(old,finding['dag']['outputs']);f0=[0]*len(nodes);t0=[0]*len(nodes)
    # A live NOT shared by two remote rotations costs1+3+3, not4+4.
    assert wirecost({(1,1),(2,1)},0,0)==7
    assert wirecost({(1,0),(1,1)},0,0)==4
    seeds=[bytes(32),b'\xff'*32]+[hashlib.sha256(b'keccak-signed-frame:v1:'+bytes([j])).digest() for j in range(8)]
    control,cr=emit(nodes,roots,f0,p0,t0)
    for seed in seeds:assert verify(control,cr,seed)==reference(seed)
    rows=[];best=None
    for arm in range(args.arms):
        rng=random.Random(0xC001+arm)
        p=p0[:] if arm%3==0 else [rng.randrange(2) if n['op'] not in ('seed','li','ld') else p0[n['id']] for n in nodes]
        t=t0[:] if arm%2==0 else [rng.randrange(2) if n['op']=='xor' else 0 for n in nodes]
        f,p,t,c,sweeps=optimize(nodes,roots,f0,p,t,rng,args.sweeps,joint=arm%2==1)
        circ,rr=emit(nodes,roots,f,p,t)
        for seed in seeds:assert verify(circ,rr,seed)==reference(seed)
        priced=price(circ,rr)
        row=dict(arm=arm,conversion_cost=c,sweeps=sweeps,joint_frames=bool(arm%2),price=priced,frames=f,polarities=p,xor_splits=t)
        rows.append(row)
        if best is None or priced['instructions_before_output_moves_or_spills']<best['price']['instructions_before_output_moves_or_spills']:best=row
        print('KECCAK_SIGNED_ARM',arm,'price='+str(priced['instructions_before_output_moves_or_spills']),'peak='+str(priced['peak_with_rotation_scratch']),flush=True)
    circ,rr=emit(nodes,roots,best['frames'],best['polarities'],best['xor_splits'])
    (args.out/'best-circuit.json').write_text(json.dumps(dict(nodes=circ,roots=rr),indent=2)+'\n')
    report=dict(status='CHECKED_JOINT_ROTATION_POLARITY_CONSTRUCTION_PRICING',scope=__doc__,host=host(),
        commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),benchmark_sha256=sha(Path(__file__).read_bytes()),
        source_sha256=finding['source_sha256'],elf_sha256=finding['elf_sha256'],actual_retired=finding['actual_retired'],requested=8192,
        dag_sha256=sha(args.dag.read_bytes()),control=price(control,cr),best=best,arms=args.arms,seeds_per_arm=len(seeds),rows=rows,
        commands=[['python3','benches/keccak_signed_frames.py','--dag',str(args.dag),'--finding',str(args.finding),'--out',str(args.out),'--arms',str(args.arms),'--sweeps',str(args.sweeps)]],
        next='Production lowering only after full register/ABI pricing; next construction is carry-aware nonlinear cut superoptimization if signed frames plateau.')
    (args.out/'finding.json').write_text(json.dumps(report,indent=2)+'\n')
    print('KECCAK_SIGNED_FRAMES_PASS','control='+str(report['control']['instructions_before_output_moves_or_spills']),'best='+str(best['price']['instructions_before_output_moves_or_spills']))


if __name__=='__main__':main()
