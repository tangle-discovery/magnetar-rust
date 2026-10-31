#!/usr/bin/env python3
"""Independent exact arithmetic audit; no security verdict inferred from a CLI pass."""
import argparse, fractions, hashlib, json, math, pathlib, re

def schedules(n):
    out = []
    def extend(d):
        for nu in range(3, 6):
            mu = d[-1][0] - nu
            nd = d + [(mu, nu)]
            if mu <= 15:
                out.append(nd)
            else:
                extend(nd)
    for nu in range(6, min(8,n)+1):
        d = [(n-nu,nu)]
        if n-nu <= 12:
            out.append(d)
        else:
            extend(d)
    return [d for d in out if len(d) <= (4 if n >= 34 else 3)]

def census(d, s=149, e=3):
    levels = []
    for i,(mu,nu) in enumerate(d):
        q = min(s, 1 << (mu+e))
        cols = 1 << (nu+(i>0))
        levels.append(dict(level=i,mu=mu,nu=nu,codeword_rows=1<<(mu+e),queries=q,
                           columns=cols,row_bytes=q*cols*16,path_bytes=q*(mu+e)*32,
                           serialized_index_bytes=0,final_array_bytes=0,
                           sampler_u32_safe=(1<<(mu+e)) <= (1<<32)-1))
    return dict(levels=levels,roots_bytes=(len(d)-1)*32,
                sumcheck_bytes=d[0][0]*96,terminal_bytes=32,
                total_bytes=sum(x['row_bytes']+x['path_bytes'] for x in levels)+(len(d)-1)*32+d[0][0]*96+32)

def chosen(n):
    # Selection model intentionally retains S paths even for fully revealed levels.
    return min(schedules(n),key=lambda d:(sum(149*((1<<(nu+(i>0)))*16+(mu+3)*32) for i,(mu,nu) in enumerate(d))+96*d[0][0]+32*len(d), d))

def audit(repo):
    p=repo/'crates/mpcs/src/params.rs'
    txt=p.read_text()
    assert re.search(r'pub const QUERIES: usize = 149;',txt)
    assert re.search(r'pub const LOG_INV_RATE: u32 = 3;',txt)
    assert re.search(r'pub const MAX_LOG_LEN: u32 = 36;',txt)
    q=fractions.Fraction(9,16)**149
    assert 10*q < fractions.Fraction(1,1<<120)
    # Calibrate exact ruler: a degraded S must fail at the same envelope.
    assert 10*fractions.Fraction(9,16)**148 > fractions.Fraction(1,1<<120)
    rows=[]
    for n in range(6,37):
        c=census(chosen(n))
        rows.append(dict(n=n,dims=chosen(n),**c))
    return dict(source_sha256=hashlib.sha256(p.read_bytes()).hexdigest(),
                S=149,rate='1/8',per_level_bits=-math.log2(float(q)),
                ten_level_bits=-math.log2(float(10*q)),
                three_level_bits=-math.log2(float(3*q)),
                remaining_budget_fraction=str(1-10*q*(1<<120)),
                exact_query_union_pass=True,degraded_S148_rejected=True,
                field_and_hash_composition='CONDITIONAL: requires concrete FS/QROM reduction and adversary budget',
                u32_sampler_hazard_n=[r['n'] for r in rows if any(not l['sampler_u32_safe'] for l in r['levels'])],
                schedules=rows)

if __name__=='__main__':
    ap=argparse.ArgumentParser()
    ap.add_argument('--repo',type=pathlib.Path,required=True)
    ap.add_argument('--output',type=pathlib.Path)
    a=ap.parse_args()
    data=audit(a.repo)
    s=json.dumps(data,indent=2)+'\n'
    if a.output:a.output.write_text(s)
    print('EXACT_RS_UNION_OK S148_CANARY_REJECTED sampler_hazard_n='+str(data['u32_sampler_hazard_n']))
    if not a.output:print(s)

