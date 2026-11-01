#!/usr/bin/env python3
"""Construct and price a persistent rotation frame for each Boolean DAG wire.

This family changes representations across all24rounds. It neither resynthesizes
whole theta nor searches row bases. A rotated Boolean operation commutes with
XOR/AND/OR. Each distinct required frame of a source wire costs a real 3-op
RV64I rotate; shared conversions, constants, registers and output alignment
must be counted. A graph saving alone is never a guest instruction gain.
"""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import random
import subprocess

from keccak_diag import MASK, ROOT, host, reference, rol, sha


def graph(nodes, roots):
    """Eliminate explicit rotation nodes, preserving an offset on every edge."""
    aliases={}; result=[]
    for old in nodes:
        op=old['op'];j=old['id']
        if op=='rol':
            a,k=aliases[old['args'][0]];aliases[j]=(a,(k+old['shift']) % 64)
        elif op=='mv':aliases[j]=aliases[old['args'][0]]
        else:
            q=dict(old);q['id']=len(result);q['args']=[aliases[d] for d in old['args']]
            aliases[j]=(q['id'],0);result.append(q)
    return result,[aliases[r] for r in roots]


def requests(nodes, roots, phases):
    req=defaultdict(set)
    for n in nodes:
        for a,k in n['args']:req[a].add((phases[n['id']]+k) % 64)
    for a,k in roots:req[a].add(k)
    return req


def cost(nodes, roots, phases):
    req=requests(nodes,roots,phases)
    return sum(len(frames-{phases[a]}) for a,frames in req.items())


def optimize(nodes, roots, initial, rng, sweeps):
    phases=initial[:]
    uses=defaultdict(list)
    req=requests(nodes,roots,phases)
    for n in nodes:
        for a,k in n['args']:uses[a].append((n['id'],k))
    for a,k in roots:uses[a].append((-1,k))
    ids=[n['id'] for n in nodes if n['op'] not in ('seed','li','ld')]
    def affected_cost(ids):
        return sum(len(req[a]-{phases[a]}) for a in ids)
    for sweep in range(sweeps):
        changes=0;rng.shuffle(ids)
        for j in ids:
            parents={a for a,k in nodes[j]['args']}
            affected=parents|{j}
            before=affected_cost(affected);old=phases[j];best=old;best_cost=before
            # All breakpoints of this piecewise constant local objective.
            candidates=set(req[j])
            for a,k in nodes[j]['args']:
                candidates.add((phases[a]-k) % 64)
                candidates.update((v-k) % 64 for v in req[a])
            for v in sorted(candidates):
                if v==old:continue
                phases[j]=v
                for a in parents:req[a]={((phases[t]+k) % 64) if t>=0 else k for t,k in uses[a]}
                c=affected_cost(affected)
                if c<best_cost:best,best_cost=v,c
            phases[j]=best
            for a in parents:req[a]={((phases[t]+k) % 64) if t>=0 else k for t,k in uses[a]}
            changes+=best!=old
        if not changes:break
    return phases,cost(nodes,roots,phases),sweep+1


def optimize_clusters(nodes, roots, initial, rng, trials):
    """Finite grouped wire-frame moves, including moves local descent misses."""
    phases=initial[:]
    uses=defaultdict(list)
    neighbors=defaultdict(set)
    for n in nodes:
        for a,k in n['args']:
            uses[a].append((n['id'],k))
            neighbors[a].add(n['id']);neighbors[n['id']].add(a)
    for a,k in roots:uses[a].append((-1,k))
    req=requests(nodes,roots,phases)
    allowed={n['id'] for n in nodes if n['op'] not in ('seed','li','ld')}
    ids=sorted(allowed);accepted=[]
    def local(affected):
        return sum(len(req[a]-{phases[a]}) for a in affected)
    for trial in range(trials):
        start=rng.choice(ids);size=rng.choice((2,3,5,8,13,21,34,55,89))
        group={start};fringe=[start]
        while fringe and len(group)<size:
            j=fringe.pop(rng.randrange(len(fringe)))
            adj=sorted(neighbors[j] & allowed - group);rng.shuffle(adj)
            for a in adj[:rng.randrange(1,min(4,len(adj))+1) if adj else 0]:
                group.add(a);fringe.append(a)
                if len(group)==size:break
        affected=group|{a for j in group for a,k in nodes[j]['args']}
        before=local(affected);old={j:phases[j] for j in group}
        deltas=set()
        for j in group:
            for frame in req[j]:deltas.add((frame-phases[j]) % 64)
            for a,k in nodes[j]['args']:
                if a not in group:deltas.add((phases[a]-k-phases[j]) % 64)
        best=0;bestcost=before
        for delta in sorted(deltas-{0}):
            for j in group:phases[j]=(old[j]+delta) % 64
            for a in affected:req[a]={((phases[t]+k) % 64) if t>=0 else k for t,k in uses[a]}
            value=local(affected)
            if value<bestcost:best,bestcost=delta,value
        for j in group:phases[j]=(old[j]+best) % 64
        for a in affected:req[a]={((phases[t]+k) % 64) if t>=0 else k for t,k in uses[a]}
        if best:accepted.append(dict(trial=trial,size=len(group),delta=best,saving=before-bestcost))
    return phases,cost(nodes,roots,phases),accepted


def emit(nodes, roots, phases):
    """Build an explicit SSA circuit containing every required conversion."""
    out=[];mapping={};conversions={}
    def add(op,args,**kw):
        j=len(out);out.append(dict(id=j,op=op,args=args,**kw));return j
    def convert(a,frame):
        key=(a,frame)
        if key not in conversions:
            base=mapping[a];shift=(frame-phases[a]) % 64
            conversions[key]=add('rol',[base],shift=shift,cost=3) if shift else base
        return conversions[key]
    for n in nodes:
        j=n['id'];op=n['op'];frame=phases[j]
        deps=[convert(a,(frame+k) % 64) for a,k in n['args']]
        if op in ('li','ld'):
            mapping[j]=add('constant',[],constant=rol(n['constant'],frame),cost=1)
        elif op=='seed':
            assert frame==0
            mapping[j]=add('seed',[],word=n['word'],cost=0)
        elif op=='xori':
            mapping[j]=add('xori',deps,constant=rol(n['constant'],frame),cost=1)
        else:mapping[j]=add(op,deps,cost=1)
    outputs=[convert(a,k) for a,k in roots]
    return out,outputs


def verify(circuit,roots,seed):
    vals=[]
    for n in circuit:
        op=n['op'];d=[vals[a] for a in n['args']]
        if op=='seed':v=int.from_bytes(seed[n['word']*8:n['word']*8+8],'little')
        elif op=='constant':v=n['constant']
        elif op=='rol':v=rol(d[0],n['shift'])
        elif op=='xor':v=d[0]^d[1]
        elif op=='and':v=d[0]&d[1]
        elif op=='or':v=d[0]|d[1]
        elif op=='xori':v=d[0]^n['constant']
        else:raise ValueError(n)
        vals.append(v)
    return b''.join(vals[a].to_bytes(8,'little') for a in roots)


def price(circuit, roots):
    """Schedule in fixed topological order; count live values and real ABI costs.

    This deliberately retains all conversions until their last uses. A peak
    above31requires spill/recomputation work and is reported without a gain.
    Rotates need a second scratch register; if no operand dies, two free
    registers are needed. Count a transient register for that scratch.
    """
    reachable=set();pending=list(roots)
    while pending:
        j=pending.pop()
        if j in reachable:continue
        reachable.add(j);pending.extend(circuit[j]['args'])
    uses=Counter(roots)
    for j in reachable:uses.update(circuit[j]['args'])
    live=set();peak=0;ops=Counter();overflow=0
    constants=set()
    for j in sorted(reachable):
        n=circuit[j];op=n['op'];deps=n['args']
        dying={a for a in deps if uses[a]==deps.count(a)}
        # Both destination and rotate scratch coexist with all live sources.
        transient=len(live)+(0 if dying else 1)+(1 if op=='rol' else 0)
        peak=max(peak,transient)
        overflow=max(overflow,transient-31)
        for a in deps:
            uses[a]-=1
            if not uses[a]:live.discard(a)
        if uses[j]:live.add(j)
        if op=='constant':
            v=n['constant']
            # A one-op ADDI is possible only for a sign-extended12-bit value.
            if v<2048 or v>=MASK-2046:ops['immediate_constant']+=1
            else:ops['pool_load']+=1;constants.add(v)
        elif op=='xori':
            v=n['constant']
            if v<2048 or v>=MASK-2046:ops['xori']+=1
            else:
                ops['pool_load']+=1;ops['xor']+=1;constants.add(v)
        elif op=='rol':ops['rotation_instructions']+=3
        elif op!='seed':ops[op]+=1
    # ABI lower envelope: existing11seed instructions,25output ECALLs,
    # two output-service setup instructions,3halt instructions. Destination
    # moves and evacuation of x11/x17 are not free; report them unresolved.
    base=sum(ops.values())+41
    return dict(core_instruction_counts=dict(ops),priced_core=sum(ops.values()),
                abi_lower_envelope=41,instructions_before_output_moves_or_spills=base,
                peak_with_rotation_scratch=peak,register_overflow=overflow,
                distinct_pool_constants=len(constants),pool_bytes=8*len(constants),
                missing_costs=['physical output-register moves','x11/x17 evacuation','spills/recomputation when overflow>0'],
                exact_physical_guest_count='UNMEASURED')


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--dag',type=Path,required=True)
    ap.add_argument('--finding',type=Path,required=True)
    ap.add_argument('--out',type=Path,required=True)
    ap.add_argument('--arms',type=int,default=16)
    ap.add_argument('--sweeps',type=int,default=8)
    ap.add_argument('--cluster-trials',type=int,default=0)
    ap.add_argument('--baseline-only',action='store_true')
    args=ap.parse_args();args.out.mkdir(parents=True,exist_ok=False)
    original=json.loads(args.dag.read_text());finding=json.loads(args.finding.read_text())
    nodes,roots=graph(original,finding['dag']['outputs'])
    baseline=[0]*len(nodes)
    # Control is exactly the old source DAG expressed with explicit conversions.
    controls,controlroots=emit(nodes,roots,baseline)
    control_price=price(controls,controlroots)
    # Calibration: a common rotation can move through an AND to save one rotate.
    mini=[dict(id=0,op='seed',args=[],word=0),dict(id=1,op='seed',args=[],word=1),dict(id=2,op='and',args=[(0,7),(1,7)])]
    assert cost(mini,[(2,0)],[0,0,0])==2
    pp,cc,_=optimize(mini,[(2,0)],[0,0,0],random.Random(0),4)
    assert cc==1 and pp[2]==57
    seeds=[bytes(32),b'\xff'*32]+[__import__('hashlib').sha256(b'keccak-frame:v1:'+bytes([j])).digest() for j in range(8)]
    rows=[];best=(cost(nodes,roots,baseline),baseline)
    for arm in range(args.arms):
        rng=random.Random(0xF1600+arm)
        initial=baseline[:]
        if not args.baseline_only and arm % 3 == 1:
            initial=[rng.randrange(64) if n['op'] not in ('seed','li','ld') else 0 for n in nodes]
        elif not args.baseline_only and arm % 3 == 2:
            for n in nodes:
                if n['args']:
                    a,k=rng.choice(n['args']);initial[n['id']]=(initial[a]-k) % 64
        phases,c,sweeps=optimize(nodes,roots,initial,rng,args.sweeps)
        phases,c,accepted=optimize_clusters(nodes,roots,phases,rng,args.cluster_trials)
        circ,rr=emit(nodes,roots,phases)
        for seed in seeds:assert verify(circ,rr,seed)==reference(seed)
        row=dict(arm=arm,accepted_cluster_moves=accepted,rotation_conversions=c,sweeps=sweeps,price=price(circ,rr),phases=phases)
        rows.append(row)
        if c<best[0]:best=(c,phases)
        print('KECCAK_FRAME_ARM',arm,'rotations='+str(c),'price='+str(row['price']['instructions_before_output_moves_or_spills']),'peak='+str(row['price']['peak_with_rotation_scratch']),flush=True)
    circ,rr=emit(nodes,roots,best[1])
    (args.out/'best-circuit.json').write_text(json.dumps(dict(nodes=circ,roots=rr),indent=2)+'\n')
    report=dict(status='CHECKED_ROTATION_FRAME_CONSTRUCTION_PRICING',scope=__doc__,host=host(),
        exact_commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
        benchmark_sha256=sha(Path(__file__).read_bytes()),dag_sha256=sha(args.dag.read_bytes()),
        source_sha256=finding['source_sha256'],elf_sha256=finding['elf_sha256'],input_sha256=finding['input_sha256'],actual_retired=finding['actual_retired'],requested=8192,
        control=dict(rotations=cost(nodes,roots,baseline),price=control_price),
        best=dict(rotations=best[0],price=price(circ,rr)),baseline_only=args.baseline_only,cluster_trials=args.cluster_trials,arms=args.arms,seeds_per_arm=len(seeds),rows=rows,
        commands=[['python3','benches/keccak_rotation_frames.py','--dag',str(args.dag),'--finding',str(args.finding),'--out',str(args.out),'--arms',str(args.arms),'--sweeps',str(args.sweeps),'--cluster-trials',str(args.cluster_trials)]+(['--baseline-only'] if args.baseline_only else [])],
        next='If frames fail, test packed bit-plane/row representations with full transpose and RV64I shift costs; do not infer a global lower bound.')
    (args.out/'finding.json').write_text(json.dumps(report,indent=2)+'\n')
    print('KECCAK_FRAMES_PASS','control='+str(report['control']['rotations']),'best='+str(best[0]))


if __name__=='__main__':main()
