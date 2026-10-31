#!/usr/bin/env python3
"""Exact rational security arithmetic; never converts missing proofs into bits."""
import hashlib, itertools, json, math, pathlib, re
from fractions import Fraction as F
BASE=pathlib.Path(__file__).resolve().parent
ROOT=BASE.parents[2]
def bits(x):return math.log2(x.denominator)-math.log2(x.numerator)
def record(x):return {'numerator':str(x.numerator),'denominator':str(x.denominator),'bits':bits(x),'le_2^-120':x<=F(1,2**120)}
def schedules(n):
    def descend(s):
        if s[-1][0]<=15:yield s;return
        for nu in range(3,6):yield from descend(s+[(s[-1][0]-nu,nu)])
    for nu in range(6,9):
        if nu>n:continue
        s=[(n-nu,nu)]
        for t in ([s] if n-nu<=12 else descend(s)):
            if len(t)<=(4 if n>=34 else 3):yield t
def model(d,s=149,e=3):
    return sum(s*(2**(nu+(i>0))*16+(mu+e)*32) for i,(mu,nu) in enumerate(d))+96*d[0][0]+32*(len(d)-1)+32
def params(n):return min(schedules(n),key=lambda d:(model(d),d))
def inventory(ns,s=149,e=3):
    ds=[params(n) for n in ns];rows=sum(min(s,2**(mu+e)) for d in ds for mu,nu in d)
    paths=sum(min(s,2**(mu+e))*(mu+e) for d in ds for mu,nu in d)
    levels=sum(s<2**(mu+e) for d in ds for mu,nu in d)
    # Every opening includes batching + ring switching, not just G. Printed
    # Ligerito Eq17 additionally has m_i*k'_i/|F|; component split conservatively
    # adds one to nu. This is arithmetic under an applicability assumption.
    batch=sum(2*(n+7)+1 for n in ns)
    ring=sum(2*(n-1)+2 for n in ns)
    lig=sum(2*d[0][0]+s*len(d)+len(d)+1 for d in ds)
    proximity_field=sum(2**(mu+e)*(nu+(i>0)) for d in ds for i,(mu,nu) in enumerate(d))
    return {'n':ns,'dims':ds,'partial_levels':levels,'opened_rows_including_full':rows,
            'all_base_and_recursive_commitments':sum(len(d) for d in ds),
            'path_equations':paths,'leaf_equations':rows,'all_authentication_equations':paths+rows,
            'batch_units_F256':batch,'ringswitch_units_F256':ring,
            'evalarg_units_F256_as_ledger':lig,'paper_matrix_proximity_field_units_F256':proximity_field}
def nominal(inv,field128=0,other256=0,s=149,e=3):
    q=F(2**e+1,2**(e+1))**s*inv['partial_levels']
    f=F(inv['batch_units_F256']+inv['ringswitch_units_F256']+inv['evalarg_units_F256_as_ledger']+inv['paper_matrix_proximity_field_units_F256']+other256,2**256)
    h=F(inv['all_authentication_equations'],2**256)
    return {'proximity':record(q),'field256':record(f),'field128_known_rounds':record(F(field128,2**128)) if field128 else None,
            'hash_under_fixed_digest_equation_assumption':record(h),'sum_of_named_terms':record(q+f+h+F(field128,2**128))}
source=(ROOT/'crates/mpcs/src/params.rs').read_text()
assert re.search(r'pub const QUERIES: usize = 149;',source)
assert re.search(r'pub const LOG_INV_RATE: u32 = 3;',source)
assert F(10)*F(9,16)**149<=F(1,2**120)
assert F(10)*F(9,16)**148>F(1,2**120)
assert F(10)*F(5,8)**149>F(1,2**120)
assert F(10)*F(5,8)**182<=F(1,2**120)
assert F(10)*F(17,32)**136<=F(1,2**120)
measured=json.loads((BASE/'artifacts/report.json').read_text())
actual_ns=[int(x) for x in re.findall(r'^OPEN \w+ n=(\d+)',measured['harness_output'],re.M)]
actual_degrees=int(re.search(r'FIELD128_SC_DEGREES .*subtotal=(\d+)',measured['harness_output']).group(1))
assert actual_ns==[13,7,6] and actual_degrees==2054, 'Bound workload changed: re-audit the measured fixture.'
actual=inventory(actual_ns);corner=inventory([36,31,33])
assert corner['partial_levels']==10
assert corner['all_authentication_equations']==37250
report={'method':'exact Fraction arithmetic; conditional on theorem applicability and hash/FS assumptions; UNKNOWN is never numeric zero',
        'S':149,'rate':'1/8','unique_decoding_radius':'d/(2m) = (m-k+1)/(2m), strict; conservatively >=7/16',
        'known_sampler_limit':'n=35 and 36 abort; cannot certify shipped MAX_LOG_LEN=36 envelope',
        'actual_inventory':actual,'corner_inventory':corner,
        'actual_named_terms_only':nominal(actual,actual_degrees),
        'corner_hypothetical_all_fields_repaired_to_F256':nominal(corner,0,6948),
        'rejected_changes':{'S148_rate1/8_ten_levels':record(F(10)*F(9,16)**148),
                            'S149_rate1/4_ten_levels':record(F(10)*F(5,8)**149)},
        'full_end_to_end_bound':'UNKNOWN / NOT ESTABLISHED',
        'missing_terms_or_hypotheses':['cm_G absorbed before first VS/memory challenge (currently false)',
            'actual GF(2^128) Twist/State/Router failure terms beyond measured sumcheck degrees',
            'source-to-theorem proof of component split, batch/glue, proximity-field loss',
            'Fiat-Shamir/QROM theorem and adversary oracle-query/attempt budget',
            'Merkle binding for adversarial roots in ROM/QROM; fixed digest equation 2^-256 is not a collision theorem'],
        'calibration':'149/8/10 passes exact proximity; 148/8/10 and 149/4/10 fail; 182/4/10 and 136/16/10 pass proximity only',
        'all_schedules':[{'n':n,'dims':params(n),'model_bytes':model(params(n)),'rows':2**(params(n)[0][0]+3),'u32_sampler_ok':params(n)[0][0]+3<32} for n in range(6,37)]}
(BASE/'artifacts/ledger.json').write_text(json.dumps(report,indent=2)+'\n')
print('actual known SC units /2^128:',actual_degrees,'named sum bits',report['actual_named_terms_only']['sum_of_named_terms']['bits'])
print('corner conditional proximity bits:',report['corner_hypothetical_all_fields_repaired_to_F256']['proximity']['bits'])
print('all-auth equations incl leaves:',corner['all_authentication_equations'])
print('FULL_BOUND UNKNOWN; UNSAFE_PARAMETER_CHANGES REJECTED; LEDGER_REPRODUCED')
