#!/usr/bin/env python3
"""Replay Consumer v1 artifact binding, dimensions and exact terminal bytes."""
import copy
import hashlib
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
binding=json.loads(read('consumer-v1-source/binding.json'))
assert binding['source_commit']=='f75bddf18339884609b53a88a31cf062841f3c46'
for r in binding['artifacts']:
    raw=read('consumer-v1-source/'+r['path']).encode()
    assert hashlib.sha256(raw).hexdigest()==r['sha256'] and len(raw)==r['bytes']
source=json.loads(read('consumer-v1-source/current-leaves.json'))
kinds=read('consumer-v1-source/current-kinds.rs');start=kinds.index('fn tape_sc_kinds(');end=kinds.index('\n}\n',start)+2
assert hashlib.sha256(kinds[start:end].encode()).hexdigest()==source['function_sha256']
m=types.ModuleType('price_consumer_v1');m.__file__=str(ROOT/'price-consumer-v1.py')
sys.argv=[m.__file__,str(ROOT)]
exec(compile(read('price-consumer-v1.py'),m.__file__,'exec'),m.__dict__)
out=json.loads(read('consumer-v1-prices.json'));assert m.price()==out
old=out['current_terminal_anatomy'];rows=old['terminal_wire_rows']
assert len(rows)==170 and len({r['tape_offset'] for r in rows})==170
assert sum(r['bytes'] for r in rows if r['kind']=='Base')==1792
assert sum(r['bytes'] for r in rows if r['kind']=='Public')==3648
assert old['e16_source_codec_breakdown']==dict(
    classification='Source-derived e16 old-Tape MODEL; terminal categories calibrated against frozen e20 real bytes',
    round_coefficients=29056,Base_finals=1792,Public_finals=3648,D4=32,framing_metadata=1036)
assert len(old['direct_claim_occurrences'])==5
g=out['new_geometry'];assert g['public_input_table_bits']==256 and g['public_output_table_bits']==64
assert g['public_tables_G_bits']==0
expect=[('affine_core_only',208,50,422313984),
    ('affine_core_and_lane_sums_carries',848,54,464257024),
    ('affine_core_lanes_and_both_byte_copies',976,56,472645632),
    ('committed_matches_core_only',240,56,424411136)]
for scenario,(name,per,comps,vol) in zip(g['scenarios'],expect):
    assert scenario['name']==name and scenario['new_named_bits_per_cycle']==per
    assert scenario['component_count']==comps and scenario['component_bits']==vol
    assert scenario['G_log_bits']==29 and scenario['Ligerito_evaluation_argument_bytes']==523648
    assert all(c['code']=='UNASSIGNED' for c in scenario['new_components'])
    assert scenario['unpriced']
lookup={(r['direction'],r['retain_match_plus_A_finals']):r for r in out['lookup_codec_hypotheses']}
assert [lookup[k]['total_bytes'] for k in [('input',False),('input',True),('output',False),('output',True)]]==[6072,6232,4592,4688]
for r in lookup.values():
    assert r['total_bytes']==r['framing_bytes']+r['coefficient_bytes']+r['final_value_bytes']
assert len(out['A_alias_point_maps'])==8
for r in out['A_alias_point_maps']:
    a=5 if r['direction']=='input' else 3;k=r['address_slice']
    assert r['affine_q_position']==3+k
    assert len(r['A_forwarded_kernel_positions'])==19
    assert r['G_component_log_len']==19+len(r['G_fixed_selector_bits_LSB'])
assert out['counter_leaves']['successor_value_bytes_if_each_explicit']==1344
assert out['counter_leaves']['boundary_extra_value_bytes_if_verifier_derived']==0
# Calibrated anti-omission controls for this data contract, no theorem score.
def complete(candidate):
    if candidate!=m.price():raise ValueError('source/byte/point contract mismatch')
bad=[]
z=copy.deepcopy(out);z['current_terminal_anatomy']['terminal_wire_rows'].pop();bad.append(z)
z=copy.deepcopy(out);z['A_alias_point_maps'][0]['G_fixed_selector_bits_LSB']=[];bad.append(z)
z=copy.deepcopy(out);z['new_geometry']['scenarios'][0]['unpriced']='';bad.append(z)
z=copy.deepcopy(out);z['new_Tape_codec_and_full_proof']='0';bad.append(z)
for z in bad:
    try:complete(z)
    except ValueError:pass
    else:raise AssertionError('incomplete artifact accepted')
print('CONSUMER_V1_BYTES_PASS Base=56 Public=114 direct=5 Tape_e16_MODEL=35564 named_G_scenarios=4 G_log=29 affine_A_maps=8 degraded=4')
print('SCOPE lookup_codec_hypotheses_only new_full_Tape=UNKNOWN actual_owner_pair=UNKNOWN established_bits=0 target=120 dispute=OPEN')
