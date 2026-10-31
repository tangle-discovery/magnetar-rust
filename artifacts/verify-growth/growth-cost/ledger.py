#!/usr/bin/env python3
"""Exact rational query budget and source-structure SC degree arithmetic.

This recalculates the stated theorem union, not an attack success probability.
Missing FS binding prevents treating these sums as an end-to-end soundness proof.
"""
from fractions import Fraction
import json,math,pathlib
def twist(a,d,p,n):
    assert a%d==0
    w=a//d
    return {'identities':(2*p+2)*((d+1)*a+(d+2)*n),
            'onehot_sc':(p+1)*d*4*n,
            'nonempty_sc':(p+1)*d*(w+2*n),
            'bitbind_sc':(p+1)*(d+1)*(a+n)}
def main():
    per=Fraction(9,16)**149
    result={'RS_per_level_exact':str(per),'RS_per_level_bits':-math.log2(per),
            'RS_union10_exact':str(10*per),'RS_union10_bits':-math.log2(10*per),
            'RS_union10_pass':10*per<=Fraction(1,2**120),
            'digest_equations':149*(102+69+69),
            'digest_union_classical_ROM_bits':256-math.log2(149*(102+69+69)),
            'warning':'ROM/QROM theorem applicability and message binding remain open; these are conditional ledger prices.',
            'sc_degrees':{}}
    for n in [12,20,24]:
        groups={name:twist(a,d,p,n) for name,a,d,p in [('regs',6,2,2),('ram',27,3,1),('scan',1,1,1)]}
        for v in groups.values():v['total']=sum(v.values());v['priced_bits']=128-math.log2(v['total'])
        # Shift: 21 public block coords degree2; cycle degree4.
        # Store: 12 block coords degree2; cycle X,G,Wb0,Wb1,Ab0..2,eq = 8.
        other={'state_sc':n,'shift_sc':42+4*n,'store_sc':24+8*n}
        total=sum(v['total'] for v in groups.values())+sum(other.values())
        result['sc_degrees'][n]={'groups':groups,'other':other,'F128_SC_units_only':total,
            'F128_SC_priced_bits':128-math.log2(total),
            'over_2^-120_budget':total>256,
            'excluded':'initial random-polynomial detection, one-hot r choice, batching/compression, tape/Shout/VS/PCS/hash/FS; all would add terms'}
    assert result['RS_union10_pass']
    assert all(x['over_2^-120_budget'] for x in result['sc_degrees'].values())
    out=pathlib.Path(__file__).with_name('ledger.json');out.write_text(json.dumps(result,indent=2))
    print(json.dumps(result,indent=2));print('CONDITIONAL_LEDGER_RECOMPUTED_REQUIRED_GAPS_OPEN')
if __name__=='__main__':main()
