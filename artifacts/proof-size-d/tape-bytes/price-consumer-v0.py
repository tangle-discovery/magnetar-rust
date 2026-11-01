#!/usr/bin/env python3
"""Price explicit G allocation hypotheses for Consumer DESIGN v0 only.

No producer/consumer relation is implemented here. The unallocated carry,
match and execution-discharge leaves remain unknown and are never credited
as omitted witness or omitted proof bytes.
"""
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

def load_model():
    m=types.ModuleType('consumer_v0_source_model');m.__file__=str(ROOT/'model.py')
    exec(compile(read('model.py'),m.__file__,'exec'),m.__dict__);return m

def pcs_container(log_bits,ligerito_bytes,root_included):
    # Source constants are distinct: F128 packing removes7 coordinates
    # before the PCS, while the F256 ring-switch pair view removes8.
    d=dict(commitment_root=32 if root_included else 0,
           batch_point_F256=32*log_bits,batch_value_F256=32,
           batch_round_count_u32=4,batch_round_messages_F256=96*log_bits,
           ring_switch_length_u32=4,ring_switch_s_F256=256*32,
           ring_switch_rounds_F256=96*(log_bits-8),ring_switch_final_F256=32,
           ligerito_length_u32=4,ligerito_evaluation_argument=ligerito_bytes)
    return dict(log_bits=log_bits,F128_packed_log_bits=log_bits-7,
                F256_ring_switch_rounds=log_bits-8,codec_bytes=d,
                total_bytes=sum(d.values()))

def price(x):
    expected_roles=[('read_flag',1),('write_flag',1),('halt_flag',1),
        ('a0',64),('a1',64),('read_result',64),('write_len',4),
        ('write_bytes',64),('out_before',21),('out_after',21)]
    if [(r.get('name'),r.get('bits')) for r in x['roles']]!=expected_roles:
        raise ValueError('Consumer DESIGN v0 roles/widths/order changed; rebind source contract first')
    if type(x['input_bytes']) is not int or x['input_bytes']!=32:
        raise ValueError('Consumer input length must be32')
    if type(x['output_bytes']) is not int or not 0<=x['output_bytes']<=1<<20:
        raise ValueError('output length outside Consumer ABI bound')
    if not x['unallocated_and_unpriced']:
        raise ValueError('unpriced bindings must remain explicit, never zero')
    model=load_model();lt=x['log_t'];t=1<<lt
    lq=model.ceil_log(x['output_bytes'])
    base=model.registry(lt,lq,x['a_rom'])
    old_tape=[c for c in base['components'] if c['origin']=='tape']
    old_scan=[c for c in base['components'] if c['origin']=='scan']
    removed=old_tape+old_scan
    remain=[c for c in base['components'] if c['origin'] not in {'tape','scan'}]
    remaining_bits=sum(c['volume_bits'] for c in remain)
    semantic=sum(r['bits'] for r in x['roles'])
    padded=sum(1<<model.ceil_log(r['bits']) for r in x['roles'])
    # A direction bit and a common address cube give one unambiguous
    # table. Logical row order [address low, direction high]; byte bits
    # follow those row coordinates. Separate public MLEs need no G leaf.
    address_vars=max(model.ceil_log(x['input_bytes']),lq)
    rows=2 << address_vars
    pub=dict(input_rows=x['input_bytes'],output_rows=x['output_bytes'],
             padded_direction_address_rows=rows,byte_bits=8,
             table_volume_bits=rows*8,table_log_bits=address_vars+1+3,
             address_vars=address_vars,direction_vars=1,byte_bit_vars=3,
             active_rows=x['input_bytes']+x['output_bytes'],
             padding_rows=rows-x['input_bytes']-x['output_bytes'],
             coordinates_LSB_first=['address','direction','byte_bit'],
             index='address + (direction << address_vars) + (byte_bit << (address_vars+1))',
             placement='verifier-computable public MLE or conditional single G leaf; producer choice UNKNOWN')
    scenarios=[]
    # Fresh allocation bounds deliberately duplicate the existing W.
    # They are arithmetic axes, not instructions to duplicate production
    # columns or evidence that no other binding leaf is needed.
    allocations=[('ten_roles_each_dyadic',[(r['name'],model.ceil_log(r['bits'])) for r in x['roles']]),
                 ('three_flags_grouped_rest_dyadic',[('flags',2)]+[(r['name'],model.ceil_log(r['bits'])) for r in x['roles'] if not r['name'].endswith('_flag')]),
                 ('one_padded_record',[('event_record',model.ceil_log(semantic))])]
    for name,cols in allocations:
        role_bits=t*sum(1<<ll for _,ll in cols)
        for commit_public in [False,True]:
            added=role_bits+(pub['table_volume_bits'] if commit_public else 0)
            volume=remaining_bits+added
            l=max(lt+model.ceil_log(base['W_total_columns']),
                  max(c['log_len'] for c in remain),model.ceil_log(volume),
                  max(lt+ll for _,ll in cols))
            if commit_public:l=max(l,pub['table_log_bits'])
            opening=model.params(l-7)
            scenarios.append(dict(name=name,public_table_inside_G=commit_public,
                classification='DESIGN/MODEL; incomplete allocation hypothesis, not an implemented relation',
                retained_W=True,removed_old_tape_scan_bits=sum(c['volume_bits'] for c in removed),
                assumed_new_role_components=len(cols),assumed_new_role_bits=role_bits,
                assumed_component_count=len(remain)+len(cols)+int(commit_public),
                public_table_G_bits=pub['table_volume_bits'] if commit_public else 0,
                modeled_component_bits=volume,modeled_G_log_bits=l,
                modeled_G_capacity_bits=1<<l,modeled_G_padding_bits=(1<<l)-volume,
                interpretation='Unpriced binding leaves may consume this padding or increase G and its schedule; zero omitted cost is not assumed.',
                modeled_G_opening_bytes=opening['total_bytes'],
                modeled_ligerito_evaluation_argument_bytes=opening['total_bytes'],
                modeled_G_PCS_container_bytes=pcs_container(l,opening['total_bytes'],True)['total_bytes'],
                modeled_G_opening_dims=opening['dims'],
                modeled_G_opening_delta=opening['total_bytes']-base['G_opening']['total_bytes'],
                literal_new_Tape_section_bytes='UNKNOWN; new protocol/codec absent',
                full_new_proof_bytes='UNKNOWN; owner pair absent',
                native_honest_rejection_gate='UNKNOWN; owner pair absent',
                omitted_costs_are_unknown_not_zero=x['unallocated_and_unpriced']))
    # The committed virtual W columns are independently identifiable in
    # the registry. Removing them here is a hypothetical deletion bound,
    # never a proposed implementation of Virtual Spartan discharge.
    virtual_columns=sum(s['owned_columns'] for s in base['segments'] if s['virtual'])
    deletion=dict(remaining_after_tape_scan_bits=remaining_bits,
                  remaining_after_tape_scan_bits_per_cycle=remaining_bits//t,
                  old_virtual_W_columns=virtual_columns,
                  hypothetical_remaining_also_without_virtual_W_bits=remaining_bits-virtual_columns*t,
                  next_smaller_cube_bits=1<<(base['G_log_bits']-1),
                  additional_non_tape_deletion_needed_even_with_no_new_leaves=remaining_bits-(1<<(base['G_log_bits']-1)),
                  classification='DESIGN/MODEL deletion bound; every removed binding still needs a faithful consumer')
    # One exact placement example: retain all W/non-Tape/scan components,
    # append ten fresh dyadic role components, then the public table.
    # New codes remain UNASSIGNED; production placement is not approved.
    example=[dict(name=c['name'],baseline_index=c['component_index'],
                  code=c['code'],log_len=c['log_len'],
                  coordinates='unchanged current local coordinates') for c in remain]
    example += [dict(name='DESIGN_'+r['name'],baseline_index=None,code='UNASSIGNED',
                     log_len=lt+model.ceil_log(r['bits']),
                     coordinates='field_bit low, then cycle') for r in x['roles']]
    example.append(dict(name='DESIGN_public_direction_address_byte_bits',
                        baseline_index=None,code='UNASSIGNED',
                        log_len=pub['table_log_bits'],
                        coordinates='address low, then direction, then byte_bit'))
    example_l=max(lt+model.ceil_log(base['W_total_columns']),
                  model.ceil_log(sum(1<<r['log_len'] for r in example)))
    cursor=0
    for i in sorted(range(len(example)),key=lambda i:(-example[i]['log_len'],i)):
        r=example[i];ll=r['log_len'];assert cursor % (1<<ll)==0
        r.update(design_index=i,volume_bits=1<<ll,block_start=cursor,
                 block_end=cursor+(1<<ll),suffix=cursor>>ll,suffix_len=example_l-ll)
        cursor+=1<<ll
    return dict(classification='DESIGN/MODEL only; no size or runtime gain',
                input=x,semantic_role_bits_per_row=semantic,
                individually_padded_role_bits_per_row=padded,
                grouped_flags_padded_bits_per_row=padded+1,
                single_record_padded_bits_per_row=1<<model.ceil_log(semantic),
                current_Tape_section_model=model.tape_shape(lt,lq)['total_bytes'],
                current_G_opening_model=base['G_opening']['total_bytes'],
                opening_model_scope='523648 counts the Ligerito evaluation argument only; full G PCS container is537676 including commitment, batch, ring switching and nested framing.',
                current_G_PCS_container_MODEL=pcs_container(base['G_log_bits'],base['G_opening']['total_bytes'],True),
                public_table=pub,deletion_bound=deletion,scenarios=scenarios,
                design_registry_example=example,
                design_registry_scope='Fresh ten-role/public-G allocation example only; codes UNASSIGNED, omitted binding costs UNKNOWN, no production leaf registry approved.')

if __name__=='__main__':
    d=price(json.loads(read('consumer-v0-input.json')))
    print(json.dumps(d,indent=2))
