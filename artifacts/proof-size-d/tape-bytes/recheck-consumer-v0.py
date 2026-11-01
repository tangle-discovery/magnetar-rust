#!/usr/bin/env python3
"""Replay numerical Consumer-v0 hypotheses; refuse omitted contract fields."""
import copy
import json
from pathlib import Path
import sys
import types

ROOT=Path(sys.argv[1]) if len(sys.argv)>1 else Path(__file__).resolve().parent
def read(name):
    p=ROOT/name
    if p.is_file():return p.read_text()
    s=Path(str(p)+'.md').read_text()
    return s.split('\n```',1)[1].split('\n',1)[1].rsplit('\n```',1)[0]
m=types.ModuleType('consumer_price');m.__file__=str(ROOT/'price-consumer-v0.py')
sys.argv=[m.__file__,str(ROOT)]
exec(compile(read('price-consumer-v0.py'),m.__file__,'exec'),m.__dict__)
source=json.loads(read('consumer-v0-input.json'))
observed=json.loads(read('consumer-v0-prices.json'))
assert observed==m.price(source)
# Independent arithmetic from role widths and the saved current G group map.
base=json.loads(read('geometry-e16.json'))
roles=source['roles'];semantic=sum(r['bits'] for r in roles)
dyadic=sum(1<<(r['bits']-1).bit_length() for r in roles)
assert semantic==305 and dyadic==327
assert sum(base['group_volume_bits'].values())==455082048
remaining=base['component_volume_bits']-base['group_volume_bits']['tape']-base['group_volume_bits']['scan']
assert remaining==408682496==6236*65536
assert observed['public_table']['table_volume_bits']==512
assert observed['public_table']['active_rows']==40
assert observed['public_table']['padding_rows']==24
assert observed['current_G_PCS_container_MODEL']['total_bytes']==537676
assert observed['current_G_PCS_container_MODEL']['F128_packed_log_bits']==22
assert observed['current_G_PCS_container_MODEL']['F256_ring_switch_rounds']==21
for s in observed['scenarios']:
    role_columns={'ten_roles_each_dyadic':327,
                  'three_flags_grouped_rest_dyadic':328,'one_padded_record':512}[s['name']]
    n=remaining+role_columns*65536+512*s['public_table_inside_G']
    assert s['modeled_component_bits']==n
    assert (1<<28)<n<=(1<<29)
    assert s['modeled_G_log_bits']==29
    assert s['modeled_G_opening_bytes']==523648
    assert s['modeled_G_PCS_container_bytes']==537676
    assert s['modeled_G_opening_delta']==0
    assert s['full_new_proof_bytes'].startswith('UNKNOWN')
    assert s['omitted_costs_are_unknown_not_zero']
assert remaining-808*65536==355729408>(1<<28)
example=observed['design_registry_example']
assert len(example)==54
assert sum(c['volume_bits'] for c in example)==430113280
intervals=sorted((c['block_start'],c['block_end']) for c in example)
assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
assert all(c['suffix']<<c['log_len']==c['block_start'] for c in example)
assert all(c['code']=='UNASSIGNED' for c in example if c['baseline_index'] is None)
# Calibrate the full container codec against all9 saved real openings,
# using each proof's own Ligerito bytes/schedule. This is independent of
# the new Consumer allocation axes and does not create another proof.
for name in ['before','after','inherited-e20']:
    real=json.loads(read('baseline/'+name+'-stages.json'))
    for op in real['PCS_openings']:
        predicted=m.pcs_container(op['log_bits'],op['ligerito_bytes'],op['label']=='G')
        assert predicted['total_bytes']==op['bytes']
        assert (predicted['codec_bytes']['ring_switch_s_F256']+
                predicted['codec_bytes']['ring_switch_rounds_F256']+
                predicted['codec_bytes']['ring_switch_final_F256'])==op['ring_switch_bytes']
bad=[]
z=copy.deepcopy(source);z['roles']=z['roles'][:-1];bad.append(z)
z=copy.deepcopy(source);z['roles'][0]['bits']=0;bad.append(z)
z=copy.deepcopy(source);z['output_bytes']=(1<<20)+1;bad.append(z)
z=copy.deepcopy(source);z['output_bytes']=float('nan');bad.append(z)
z=copy.deepcopy(source);z['unallocated_and_unpriced']=[];bad.append(z)
for z in bad:
    try:m.price(z)
    except ValueError:pass
    else:raise AssertionError('degraded Consumer contract accepted')
for length in [0,8,65,1<<20]:
    z=copy.deepcopy(source);z['output_bytes']=length;p=m.price(z)['public_table']
    assert p['active_rows']==32+length
    assert p['padded_direction_address_rows']>=p['active_rows']
    assert p['padding_rows']>=0
print('CONSUMER_V0_GEOMETRY_PASS semantic_bits=305 dyadic_bits=327 scenarios=6 G_log=29 opening_MODEL=523648 degraded=5')
print('SCOPE omitted_binding_costs=UNKNOWN new_Tape_codec=UNKNOWN actual_e16_pair=UNKNOWN established_bits=0 target=120')
