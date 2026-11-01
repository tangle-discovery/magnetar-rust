#!/usr/bin/env python3
"""Exact sparse two-round Boolean DAG audit and full source-budget diagnostic.

Word ANF monomials contain seed bits relative to each output bit; coefficients
are 64-bit masks. Rotating a polynomial rotates both offsets and coefficients.
This preserves constants/iota and x*x=x, and permits exact OR/AND distribution.
The finite family fixes the suffix after round 1: it cannot alone meet 4096.
No rank or failed search is used as a circuit lower bound.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import subprocess

from keccak_diag import MASK, R, RC, ROOT, host, reference, rol, sha, trace


def xor(a, b):
    c = a.copy()
    for m, v in b.items():
        v ^= c.get(m, 0)
        if v:
            c[m] = v
        else:
            c.pop(m, None)
    return c


def mul(a, b):
    c = {}
    for m, v in a.items():
        for n, w in b.items():
            t = v & w
            if t:
                k = m | n  # Boolean quotient: x*x=x.
                c[k] = c.get(k, 0) ^ t
    return {m: v for m, v in c.items() if v}


def rmono(m, n):
    n %= 64
    out = 0
    for lane in range(4):
        out |= rol((m >> (64*lane)) & MASK, n) << (64*lane)
    return out


def rotate(a, n):
    return {rmono(m, n): rol(v, n) for m, v in a.items()}


def evaluate(a, seed):
    out = 0
    for m, v in a.items():
        z = v
        while m:
            t = m & -m
            bit = t.bit_length()-1
            z &= rol(seed[bit//64], bit % 64)
            m ^= t
        out ^= z
    return out


def digest(a):
    return sha(json.dumps(sorted(a.items()), separators=(',', ':')).encode())


def stats(a):
    d = Counter(m.bit_count() for m in a)
    return dict(monomials=len(a), degrees=dict(sorted(d.items())), sha256=digest(a))


def ref_round(a, rnd):
    c = []
    for x in range(5):
        v = {}
        for y in range(5):
            v = xor(v, a[x+5*y])
        c.append(v)
    d = [xor(c[(x-1) % 5], rotate(c[(x+1) % 5], 1)) for x in range(5)]
    b = [{} for _ in range(25)]
    for y in range(5):
        for x in range(5):
            b[y+5*((2*x+3*y) % 5)] = rotate(xor(a[x+5*y], d[x]), R[x+5*y])
    out = [xor(b[x+5*y], mul(xor(b[(x+1) % 5+5*y], {0: MASK}), b[(x+2) % 5+5*y]))
           for y in range(5) for x in range(5)]
    out[0] = xor(out[0], {0: RC[rnd]})
    return out, b


def parse(source):
    asm = source.read_text().split('_start:\n', 1)[1].split('.section .rodata', 1)[0]
    return [l.strip() for l in asm.splitlines() if l.strip() and not l.startswith('#')]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--source', type=Path, default=ROOT/'guests/src/keccak-f1600/main.rs')
    ap.add_argument('--program', type=Path, default=ROOT/'guests/keccak-f1600.elf')
    ap.add_argument('--out', type=Path, required=True)
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=False)
    lines = parse(args.source)
    stages = {}
    sample = hashlib.sha256(b'keccak-sparse-exact-dag:v1').digest()
    reference(sample, stages)
    tr, got = trace(args.program, sample)
    assert got == reference(sample) and len(tr) == len(lines)
    # Full source SSA, with rotations recognized exactly, independent of values.
    nodes = []
    reg = [None]*32
    outputs = []
    ecalls = []
    i = 0
    while i < len(lines):
        line = lines[i]
        p = line.replace(',', '').split()
        op = p[0]
        if op == 'ecall':
            service = tr[i]['before'][-1]
            ecalls.append(dict(instruction=i, service=service, offset=tr[i]['before'][0] if service == 2 else None))
            if service == 2:
                node = dict(op='seed', args=[], word=tr[i]['before'][0]//8, cost=1, instruction=i, reg=10)
                reg[10] = len(nodes); nodes.append(node)
            elif service == 3:
                outputs.append(reg[10])
            i += 1
            continue
        rd = int(p[1][1:])
        if op in ('slli', 'srli') and i+2 < len(lines):
            aa, bb, cc = [s.replace(',', '').split() for s in lines[i:i+3]]
            if (aa[0], bb[0], cc[0]) == ('srli', 'slli', 'or') and aa[2] == bb[2] and set(cc[2:]) == {aa[1], bb[1]} and int(aa[3])+int(bb[3]) == 64:
                assert aa[1] != aa[2] and bb[1] != aa[1]
                src = reg[int(aa[2][1:])]
                node = dict(op='rol', args=[src], shift=int(bb[3]), cost=3, instruction=i, reg=int(cc[1][1:]))
                # Scratch's partial value is dead before its next definition.
                scratch = int(aa[1][1:]); reg[scratch] = None
                reg[node['reg']] = len(nodes); nodes.append(node)
                i += 3
                continue
        if op == 'mv':
            deps = [reg[int(p[2][1:])]]
        elif op in ('xor', 'and', 'or'):
            deps = [reg[int(x[1:])] for x in p[2:]]
        elif op == 'xori':
            deps = [reg[int(p[2][1:])]]
        else:
            deps = []
        node = dict(op=op, args=deps, cost=1, instruction=i, reg=rd)
        if op in ('xori', 'li'):
            node['constant'] = int(p[-1], 0) & MASK
        if op == 'ld':
            # Decode the actual public memory rather than assume pool order.
            node['constant'] = tr[i]['value']
        assert all(d is not None for d in deps), (i, line, deps)
        reg[rd] = len(nodes); nodes.append(node)
        i += 1
    assert len(outputs) == 25
    assert sum(n['cost'] for n in nodes)+sum(e['service'] != 2 for e in ecalls)==len(lines)
    for j, node in enumerate(nodes):
        node['id'] = j
    # Numeric interpreter calibration of lifted DAG, including every output.
    def run_nodes(seed):
        values=[]
        for node in nodes:
            op=node['op']; v=[values[d] for d in node['args']]
            if op == 'seed': out=int.from_bytes(seed[8*node['word']:8*node['word']+8], 'little')
            elif op in ('li','ld'): out=node['constant']
            elif op == 'mv': out=v[0]
            elif op == 'rol': out=rol(v[0],node['shift'])
            elif op == 'xor': out=v[0]^v[1]
            elif op == 'xori': out=v[0]^node['constant']
            elif op == 'and': out=v[0]&v[1]
            elif op == 'or': out=v[0]|v[1]
            else: raise ValueError(node)
            values.append(out)
        return values
    for seed in (bytes(32), b'\xff'*32, sample):
        values=run_nodes(seed)
        assert b''.join(values[j].to_bytes(8,'little') for j in outputs) == reference(seed)
    # Independent exact sparse reference, including iota masks.
    a = [{1 << (64*j): MASK} for j in range(4)]+[{} for _ in range(21)]
    a0,b0=ref_round(a,0)
    a1,b1=ref_round(a0,1)
    targets={}
    for rnd, state in enumerate((b0,a0,b1,a1)):
        for lane,p in enumerate(state):
            for complement in (False,True):
                q=xor(p,{0:MASK}) if complement else p
                targets.setdefault(digest(q),[]).append((rnd,lane,complement))
    for seed in (bytes(32), b'\xff'*32, sample):
        words=[int.from_bytes(seed[j:j+8],'little') for j in range(0,32,8)]
        st={};reference(seed,st)
        for rnd, ps in enumerate((a0,a1)):
            assert [evaluate(p,words) for p in ps] == st[rnd+1,'input']
    # Lift actual early source to exact ANF until the third chi would exceed degree4.
    polynomials={}; matches={}; hit={}; products=[]; product_polys={}; limit=None
    for node in nodes:
        op=node['op']; deps=node['args']; j=node['id']
        if op=='seed': p={1 << (64*node['word']):MASK}
        elif op in ('li','ld'): p={0:node['constant']} if node['constant'] else {}
        elif op=='mv': p=polynomials[deps[0]]
        elif op=='rol': p=rotate(polynomials[deps[0]],node['shift'])
        elif op=='xori': p=xor(polynomials[deps[0]],{0:node['constant']})
        elif op=='xor': p=xor(polynomials[deps[0]],polynomials[deps[1]])
        elif op in ('and','or'):
            aa,bb=[polynomials[d] for d in deps]
            da=max((m.bit_count() for m in aa),default=0); db=max((m.bit_count() for m in bb),default=0)
            if da+db>4:
                limit=node['instruction'];break
            p=mul(aa,bb)
            product_polys[j]=p
            products.append(dict(node=j,instruction=node['instruction'],left=stats(aa),right=stats(bb),product=stats(p)))
            if op=='or':p=xor(xor(p,aa),bb)
        else:raise ValueError(node)
        polynomials[j]=p
        # Match only relevant exact degrees to avoid repeated large hashing.
        h=digest(p)
        if h in targets:
            matches[j]=targets[h]
            for key in targets[h]:hit.setdefault((key[0],key[1]),(j,key[2]))
    assert all((rnd,lane) in hit for rnd in range(4) for lane in range(25)), sorted(set((r,l) for r in range(4) for l in range(25))-hit.keys())
    # Exact complement vector at each observed state, no guessed lane transform.
    complement_masks={str(rnd):[hit[rnd,lane][1] for lane in range(25)] for rnd in range(4)}
    def cone(roots):
        seen=set()
        def add(j):
            if j in seen:return
            seen.add(j)
            for d in nodes[j]['args']:add(d)
        for j in roots:add(j)
        return seen
    reachable=cone(outputs)
    uses=Counter(outputs)
    for j in reachable: uses.update(nodes[j]['args'])
    live=set(); peak=0
    for j in sorted(reachable):
        for d in nodes[j]['args']:
            uses[d]-=1
            if not uses[d]: live.discard(d)
        if uses[j]:live.add(j)
        peak=max(peak,len(live))
    prefix=cone([hit[3,lane][0] for lane in range(25)])
    first_two_cost=sum(nodes[j]['cost'] for j in prefix if nodes[j]['op'] not in ('seed','li','mv'))
    suffix_cost=len(tr)-first_two_cost
    # Exact cross-boundary sharing screen: equality of actual polynomial nodes,
    # and products modulo simultaneous rotation, including bit-dependent constants.
    groups={}
    for j,p in polynomials.items():
        if len(p)<=1:continue
        groups.setdefault(digest(p),[]).append(j)
    duplicate_groups=[g for g in groups.values() if len(g)>1]
    product_groups={}
    for p in products:
        product_groups.setdefault(p['product']['sha256'],[]).append(p['node'])
    # Complete64-rotation product equality, allowing a full-word complement.
    # These are exact Boolean polynomials, including idempotence/cancellations;
    # this screen goes beyond opaque AND-node or affine-only normalization.
    orbit_groups={}
    for j,p in product_polys.items():
        choices=[]
        for k in range(64):
            q=rotate(p,k)
            flip=bool(q.get(0,0)&1)
            if flip:q=xor(q,{0:MASK})
            choices.append((digest(q),k,flip))
        h,k,flip=min(choices)
        orbit_groups.setdefault(h,[]).append(dict(node=j,canonical_rotation=k,complement=flip))
    duplicate_orbits=[g for g in orbit_groups.values() if len(g)>1]
    # Hash the complete ANF evidence, retain each output as machine-readable data.
    anf={f'round{rnd}-lane{lane}':[[hex(m),hex(v)] for m,v in sorted(p.items())]
         for rnd,state in enumerate((b0,a0,b1,a1)) for lane,p in enumerate(state)}
    anf_path=args.out/'two-round-anf.json';anf_path.write_text(json.dumps(anf,sort_keys=True)+'\n')
    report=dict(status='EXACT_SPARSE_TWO_ROUND_DAG_CHECKED_FIXED_SUFFIX_INSUFFICIENT',scope=__doc__,
        exact_commit=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
        source_sha256=sha(args.source.read_bytes()),elf_sha256=sha(args.program.read_bytes()),
        input_sha256=sha(sample),seed_hex=sample.hex(),actual_retired=len(tr),requested=8192,
        host=host(),benchmark_sha256=sha(Path(__file__).read_bytes()),anf_sha256=sha(anf_path.read_bytes()),
        commands=[['python3','benches/keccak_sparse_fusion.py','--out',str(args.out)]],
        dag=dict(nodes=len(nodes),reachable_peak_live_values=peak,state_spills=0,conversion_instructions=0,rotations=sum(n['op']=='rol' for n in nodes),outputs=outputs,ecalls=ecalls),
        exact_symbolic_stop_instruction=limit,exact_polynomial_nodes=len(polynomials),
        state_complement_masks=complement_masks,first_two_ancestor_instructions=first_two_cost,
        hypothetical_zero_cost_first_two_residual=suffix_cost,remaining_over4096_after_zero_cost_first_two=suffix_cost-4096,
        fixed_suffix_condition='Preserve the existing remaining22round DAG/ABI; even zero cost for every first-two ancestor fails. No statement about other suffix algorithms.',
        duplicate_exact_nodes=duplicate_groups,duplicate_products=[g for g in product_groups.values() if len(g)>1],
        product_orbit_cells=len(product_polys)*64,duplicate_rotated_or_complemented_products=duplicate_orbits,nonlinear_products=products,round0=[stats(p) for p in a0],round1=[stats(p) for p in a1],
        roots={f'{rnd},{lane}':dict(node=hit[rnd,lane][0],complement=hit[rnd,lane][1]) for rnd in range(4) for lane in range(25)},
        next='Persistent lane rotation frames with mixed shifted Boolean products; fuse the tail shifts instead of optimizing theta/basis owned by s3:s5.')
    (args.out/'dag.json').write_text(json.dumps(nodes,indent=2)+'\n')
    (args.out/'finding.json').write_text(json.dumps(report,indent=2)+'\n')
    print('KECCAK_SPARSE_DAG_PASS', 'retired='+str(len(tr)), 'prefix='+str(first_two_cost), 'residual='+str(suffix_cost), 'polynomial_nodes='+str(len(polynomials)), 'duplicate_products='+str(len(report['duplicate_products'])), 'duplicate_product_orbits='+str(len(duplicate_orbits)))


if __name__=='__main__':main()
