#!/usr/bin/env python3
"""Exact source geometry and explicitly modeled work, without timing tuning."""
from pathlib import Path
import hashlib,json
A=Path(__file__).resolve().parent/'artifacts'
g=json.loads((A/'trace-geometry-v2.json').read_text())
t=g['trace_rows']; lq=g['log_l2']; lt=t.bit_length()-1
for c in g['tape_components']:
    c['legacy_minimum_packed_bytes']=c.pop('packed_bytes')
    c['logical_minimum_bytes']=(c['bits']+7)//8
    c['packed_storage_bytes']=((c['bits']+127)//128)*16
aux=sum(c['packed_storage_bytes'] for c in g['tape_components'])
assert aux==((592+16*lq)*t)//8+max(16,(1<<lq))
relations=[]
for r in g['relations']:
    # sum_{i=0}^{lt-1} T/2^(i+1) = T-1 pairs per engine.
    relations.append(dict(r, instance_round_pair_union_visits_model=r['union_rows']*(t-1)))
vs={'relations':relations,'instance_rounds':lt,'row_rounds_each_relation':g['relations'][0]['log_m'],
 'instance_pair_union_visits_model':sum(r['union_rows'] for r in g['relations'])*(t-1),
 'later_instance_original_witness_row_visits_model':(lt-1)*t,
 'later_instance_original_witness_64bit_word_loads_model':(lt-1)*t*(g['w_vars']//64),
 'scope':'Loop/cardinality model from sparse_outer.rs::round_polynomial_pair and accum_blocks; not runtime instruction, field-op or hardware counters. Zero eq weights may skip rows. Excludes row-round, inner, segment and other scans.'}
tape={'components':g['tape_components'],'aux_component_count':len(g['tape_components']),
 'aux_logical_bits':sum(c['bits'] for c in g['tape_components']),
 'aux_packed_bytes':aux,'aux_byte_per_bit_counterfactual_bytes':sum(c['bits'] for c in g['tape_components']),
 'field_table_K_entries':12*t,'field_table_bytes':12*t*16,
 'W_tape_packed_bytes':t*g['tape_alloc_bits_per_row']//8,
 'clone_into_pcs_extra_payload_bytes':aux,
 'output_bytes':g['output_bytes'],'emit_payload_bytes_per_row_capacity':8,
 'S2_logical_cube_variables':lt+7+lq,'S2_logical_cube_assignments':1<<(lt+7+lq),
 'S3_logical_cube_variables':lt+10+lq,'S3_logical_cube_assignments':1<<(lt+10+lq),
 'scope':'Exact logical lengths and word-rounded payload byte counts, excluding Vec/Arc/allocator overhead and compact-engine scratch. Legacy trace-geometry-v2 packed_bytes means minimum bit-packing bytes, not BitTab Vec<u128> storage. Q8 has64logical bits but16storage bytes; this corrects the initial8byte undercount. f_off/f_offs/f_lf/f_rl have T K entries each; f_rj has8T. W tape allocation is128 bits/row. C3 clones aux bits into extra while TapeTables remains live; lifetime overlap is source-derived, not continuous RSS measurement. Router support avoids dense cube enumeration; logical cube assignments are not actual loop/operation counts.'}
out={'trace':{k:v for k,v in g.items() if k not in ['relations','tape_components']},'virtual_spartan':vs,'tape':tape,
 'source_commit':'948144a2d4f84455742c330318a9c770932569dc',
 'source_files':{p:hashlib.sha256((Path(__file__).resolve().parents[3]/p).read_bytes()).hexdigest() for p in ['crates/mprove/src/memstages.rs','crates/mprove/src/c3.rs','crates/mspartan/src/sparse_outer.rs','crates/mspartan/src/zbits.rs','crates/msumcheck/src/compact.rs']}}
(A/'representation.json').write_text(json.dumps(out,indent=2)+'\n')
print('SOURCE_REPRESENTATION_COUNTS_CHECKED')
