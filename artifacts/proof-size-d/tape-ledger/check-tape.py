#!/usr/bin/env python3
"""Separate Tape receipt checker. Does not import or execute the producer."""
import copy
import json
import sys
from pathlib import Path

Q=1<<256
NAMES=['S1v','S1c','S1t','S2n','S3n','S4b','S4c','S6','S7']
EXCLUDED=['scan_execution_binding','public_input_consumer','virtual_Tape_consumer',
          'PCS_batch_ring_proximity_binding_extraction','interactive_knowledge_composition',
          'NI_compiler_extractor_applicability']

def validate(r):
    assert r['field']=='GF(2^256)' and r['support']==str(Q)
    assert r['complete_security_bits']==0 and r['target_bits']==120
    assert r['full_interactive']==r['concrete_NI']=='UNKNOWN'
    assert r['unresolved']==EXCLUDED and len(r['cases'])>=1
    assert r['proposed_relation']['numerator'] is None
    assert r['proposed_relation']['status']=='DESIGN'
    for d in r['design_lookup_candidates']:
        n,h=d['n'],d['h']
        assert d['status']=='DESIGN_CONDITIONAL_LOOKUP_ONLY' and d['support']==str(Q)
        assert d['round_degrees']==[h+3]*(n+3)+[2]*(h+3)
        assert d['rounds']==len(d['round_degrees'])==n+6+h
        assert d['sumcheck_degree']==sum(d['round_degrees'])==n*(h+3)+5*h+15
        assert d['fresh_weight_degree']==n+6
        assert d['local_numerator']==n*(h+4)+5*h+21
        assert d['base_factor_occurrences']=={'E':2,'V':1,'A_k':2*h}
        assert d['complete_reduction_error'] is None and len(d['excluded'])==6
    for c in r['cases']:
        n,h,a=c['n'],c['h'],c['tape_alloc']
        assert h==(max(1,c['output_bytes'])-1).bit_length()
        assert c['denominator']==str(Q) and c['input_bytes']==32
        assert c['excluded']==EXCLUDED and c['full_interactive']==c['concrete_NI']=='UNKNOWN'
        # Closed forms independently reduced from the source coordinate groups.
        expected=[2*n+10,3*n+35,2*n+15+3*a,n*(h+1)+5*h+11,
                  n*(h+3)+6*h+23,2*n+23-int(h==0),3*n+44,3*n+18,2*n+12]
        leaves=[4,10,3,h+1,2*h+4,h+2,8,6,6]
        rounds=[n+5,n+10,n+5+a,n+7+h,n+10+h,n+9,n+13,n+9,n+6]
        assert [s['name'] for s in c['stages']]==NAMES
        got_leaves={}
        for s,ds,lc,rd in zip(c['stages'],expected,leaves,rounds):
            assert s['field']=='GF(2^256)' and s['support']==str(Q)
            assert s['excluded_challenge_elements']==0 and s['rounds']==rd
            assert len(s['round_degrees'])==rd and sum(s['round_degrees'])==ds==s['sum_degree']
            assert s['base_claim_occurrences']==lc
            # Recompute pointwise degrees from actual product factors as well.
            counts=[]; public_count=0; base_count=0
            for p in s['products']:
                v=[0]*rd
                for f in p:
                    assert f['kind'] in ['public','base'] and f['coordinate_degree']==1
                    assert len(set(f['positions']))==len(f['positions'])
                    for i in f['positions']:
                        assert type(i)==int and 0<=i<rd
                        v[i]+=1
                    if f['kind']=='base':
                        base_count+=1
                        got_leaves[f['component']]=got_leaves.get(f['component'],0)+1
                    else:public_count+=1
                counts.append(v)
            assert [max(1,max(p[i] for p in counts)) for i in range(rd)]==s['round_degrees']
            assert public_count==s['public_final_checks'] and base_count==lc
        assert [e['name'] for e in c['endpoints']]==['D1','D2','D3','D4']
        assert [e['claims'] for e in c['endpoints']]==[['Q8'],['OFF'],['OFFS'],['PB8','W.Tape']]
        assert [e['random_dimensions'] for e in c['endpoints']]==[h+3,5,5,n+6]
        assert [e['fixed_dimensions'] for e in c['endpoints']]==[0,n,n,a-6]
        for e in c['endpoints']:
            for comp in e['claims']:got_leaves[comp]=got_leaves.get(comp,0)+1
        assert c['leaf_occurrences']==got_leaves
        assert c['total_leaf_occurrences']==sum(got_leaves.values())==49+4*h
        assert c['sumcheck_numerator']==sum(expected)
        assert c['fresh_direct_numerator']==9*n+3*h+a+62==sum(c['fresh_direct_degrees'])
        assert c['local_conditional_numerator']==sum(expected)+9*n+3*h+a+62
        assert c['public_output_table_bits']==8*(1<<h)
        assert sum(c['aux_component_bits'].values())==(592+16*h)*(1<<n)+8*(1<<h)
        scan=c['execution_scan_local_rows']
        assert [s['name'] for s in scan]==['prior_weights','I2_I3','I1','collision_address','collision_cycle','collision_sumcheck','nonempty_cycle','nonempty_sumcheck','bitbind_cycle','bitbind_independent_gamma','bitbind_sumcheck']
        assert all(s['multiplicity']==2 for s in scan)
        assert [s['degree'] for s in scan]==[n+6,2+3*n,2+3*n,3,n,4*n,n,1+2*n,n,1,2*(n+1)]
        assert [s['support'] for s in scan]==[str(Q)]*3+[str(Q-2)]+[str(Q)]*7
        assert sum(s['degree']*s['multiplicity'] for s in scan if s['support']==str(Q))==36*n+28
        assert c['execution_scan_local_budget']['q_numerator']==36*n+28
        assert c['execution_scan_local_budget']['q_minus_2_numerator']==6
        assert c['Tape_plus_scan_local_budget']=={'q_numerator':c['local_conditional_numerator']+36*n+28,'q_minus_2_numerator':6}

def main():
    p=Path(sys.argv[1])
    def load(p):
        if not p.exists():p=Path(str(p)+'.md')
        s=p.read_text()
        if p.suffix=='.md':s=''.join(s.splitlines(keepends=True)[1:-1])
        return json.loads(s)
    if p.is_dir():
        r=load(p/'summary.json');r['cases']=[load(p/f) for f in r.pop('case_files')]
    else:r=load(p)
    validate(r)
    mutators={
        'missing_field':lambda x:x.pop('field'),
        'missing_term':lambda x:x['cases'][0]['stages'].pop(),
        'missing_support':lambda x:x['cases'][0]['stages'][0].pop('support'),
        'wrong_degree':lambda x:x['cases'][0]['stages'][3]['round_degrees'].__setitem__(0,0),
        'missing_repeated_leaf':lambda x:x['cases'][0]['stages'][7]['products'][0].pop(),
        'omitted_unknown':lambda x:x['unresolved'].pop(),
        'invented120':lambda x:x.__setitem__('complete_security_bits',120),
        'redesign_transplant309':lambda x:x['proposed_relation'].__setitem__('numerator',309),
        'missing_execution_binding':lambda x:x['cases'][0].pop('execution_scan_local_rows'),
    }
    rejected=[]
    for name,mutate in mutators.items():
        x=copy.deepcopy(r);mutate(x)
        try:validate(x)
        except (AssertionError,KeyError,ValueError,TypeError):rejected.append(name)
        else:raise AssertionError('accepted degraded control '+name)
    assert len(rejected)==9
    output={'checked_cases':len(r['cases']),'degraded_rejected':rejected,'complete_security_bits':0,
            'proposed':'DESIGN','full_interactive':'UNKNOWN','concrete_NI':'UNKNOWN'}
    print(json.dumps(output,sort_keys=True))
    print('TAPE_CHECK_PASS; complete='+str(len(r['cases']))+'; degraded_rejected=9; missing=UNKNOWN; complete_bits=0; target=120')
if __name__=='__main__':main()
