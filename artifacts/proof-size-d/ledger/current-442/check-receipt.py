#!/usr/bin/env python3
"""Independent receipt checker. Does not import the producing ledger."""
import copy, hashlib, json, math, re, sys
from pathlib import Path
from fractions import Fraction
Q=1<<256

def read(p):
    if not p.exists(): p=Path(str(p)+'.md')
    s=p.read_text()
    if p.suffix=='.md':
        m=re.fullmatch(r'(`{3,})[^\n]*\n(.*)\n\1\s*',s,re.S)
        if not m: raise ValueError('invalid code page')
        s=m[2]
    return s

def fraction(x): return Fraction(int(x['numerator']),int(x['denominator']))

def check(data):
    if data['established_bits']!=0 or data['target_bits']!=120 or data['complete_system_bound']!='UNKNOWN': raise ValueError('global claim')
    for g in data['geometries']:
        rows=g['algebra_rows'];levels=sum(len(o['levels']) for o in g['PCS_openings'])
        if len(rows)!=87+2*levels or len({r['id'] for r in rows})!=len(rows): raise ValueError('row count/identity')
        total=Fraction(0)
        for r in rows:
            if r.get('arithmetic_field')!='GF(2^256)': raise ValueError('missing or changed field')
            support=Q-2 if 'collision_address' in r['id'] else Q-1 if r['id']=='Shout.alpha0_batch' else Q
            if r.get('challenge_support')!=str(support): raise ValueError('missing or changed support')
            if r['round_degrees'] is not None and (sum(r['round_degrees'])!=r['degree'] or len(r['round_degrees'])!=r['round_count']): raise ValueError('round schedule')
            error=Fraction(r['degree']*r['multiplicity'],support)
            if error!=fraction(r['error']): raise ValueError('error arithmetic')
            if not r.get('source_refs'): raise ValueError('missing source references')
            for ref in r['source_refs']:
                if data['source_hashes'][ref['file']]!=ref['sha256'] or ref['line']<=0: raise ValueError('source reference')
            total+=error
        if total!=fraction(g['algebra_subtotal_conditional']): raise ValueError('sum')
        n,h=g['geometry']['log_t'],g['geometry']['log_output'];weight=9*n+3*h+69
        if fraction(g['tape_weighting'])!=Fraction(weight,Q): raise ValueError('tape weight')
        partial=0
        for o in g['PCS_openings']:
            for i,l in enumerate(o['levels']):
                if l['codeword_rows']!=1<<(l['mu']+3) or l['queries']!=min(149,l['codeword_rows']): raise ValueError('query dimensions')
                if l['alpha_degree']!=l['queries']-1 or l['alpha_support']!=str(Q): raise ValueError('powers batching')
                near=l['conditional_near_oracle_without_replacement']; N=l['codeword_rows']; k=1<<l['mu']; t=(N-k)//2; agreements=k-1+t; sample=l['queries']
                expected=Fraction(math.comb(agreements,sample),math.comb(N,sample)) if sample<=agreements else Fraction(0)
                if fraction(near['miss'])!=expected or expected>Fraction(9,16)**sample: raise ValueError('without replacement arithmetic')
                partial+=l['queries']<l['codeword_rows']
        if fraction(g['PCS_proximity_union_conditional'])!=partial*Fraction(9,16)**149: raise ValueError('proximity union')
        if g['interactive_composition']['status']!='UNKNOWN' or len(g['unresolved_terms'])!=6: raise ValueError('unknown propagation')
        if any(x['error'] is not None for x in g['unresolved_terms']): raise ValueError('invented unresolved cost')
    return len(data['geometries'])

def main():
    path=Path(sys.argv[1]);data=json.loads(read(path));count=check(data)
    bundle=Path(__file__).resolve().parent
    inputs=json.loads(read(bundle/'inputs.json'))
    if data['source_hashes']!=inputs['source_hashes']: raise ValueError('input/source binding mismatch')
    for name,expected in data['source_hashes'].items():
        if hashlib.sha256(read(bundle/'source'/name).encode()).hexdigest()!=expected: raise ValueError('source bytes differ')
    if data['script_sha256']!=hashlib.sha256(read(bundle/'security-ledger-d.py').encode()).hexdigest(): raise ValueError('producer script differs')
    controls=[]
    for label,mutate in [
        ('missing-field',lambda x:x['geometries'][0]['algebra_rows'][0].pop('arithmetic_field')),
        ('missing-term',lambda x:x['geometries'][0]['algebra_rows'].pop()),
        ('zeroed-output',lambda x:x['geometries'][0]['algebra_subtotal_conditional'].update(numerator='0')),
        ('unsupported-120',lambda x:x.update(established_bits=120)),
        ('missing-unknown',lambda x:x['geometries'][0]['unresolved_terms'].pop()),
        ('wrong-support',lambda x:x['geometries'][0]['algebra_rows'][0].update(challenge_support=str(1<<128))),
    ]:
        bad=copy.deepcopy(data);mutate(bad)
        try: check(bad)
        except (ValueError,KeyError,TypeError): controls.append(label)
        else: raise ValueError('degraded receipt accepted '+label)
    if 10*Fraction(9,16)**148<=Fraction(1,1<<120) or 10*Fraction(9,16)**149>Fraction(1,1<<120): raise ValueError('query boundary')
    print('INDEPENDENT_RECEIPT_PASS; geometries=%d; degraded_rejected=%d; complete_system=UNKNOWN'%(count,len(controls)))
if __name__=='__main__': main()
