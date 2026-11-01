#!/usr/bin/env python3
"""Source-bound Consumer v1 leaf/geometry and conditional codec accounting.

This implements no proof relation. It keeps existing W, leaves all new
component codes UNASSIGNED, and prices named allocation scenarios only.
"""
import base64
import csv
import gzip
import hashlib
import io
import json
from pathlib import Path
import struct
import sys
import types

ROOT=Path(sys.argv[1]) if len(sys.argv)>1 else Path(__file__).resolve().parent
def read(name):
    p=ROOT/name
    if p.is_file():return p.read_text()
    s=Path(str(p)+'.md').read_text()
    return s.split('\n```',1)[1].split('\n',1)[1].rsplit('\n```',1)[0]
def module(name):
    m=types.ModuleType(name);m.__file__=str(ROOT/(name+'.py'))
    exec(compile(read(name+'.py'),m.__file__,'exec'),m.__dict__);return m

def lookup_codec(fixture,retain_match_finals):
    n,a=fixture['n'],fixture['a'];degs=fixture['round_degrees']
    nr=len(degs);nf=5+a+(a if retain_match_finals else 0)
    # Exact current ScProof layout, conditional on a producer explicitly
    # adopting it. One outer u32 SC length, round count/lengths, finals
    # count; F256 coefficients/finals. New caller framing stays unknown.
    frame=12+4*nr;coeffs=sum(d+1 for d in degs)
    return dict(classification='DESIGN/MODEL current-ScProof-codec hypothesis only',
        n=n,a=a,rounds=nr,degree_sum=sum(degs),coefficients=coeffs,
        final_values=nf,framing_bytes=frame,coefficient_bytes=32*coeffs,
        final_value_bytes=32*nf,total_bytes=frame+32*(coeffs+nf),
        retain_match_plus_A_finals=retain_match_finals,
        closure='match_final=1+rho_qk+A_final and forward A at(t,j,k_selector) to G; substitute A for match slot or retain both explicitly',
        exclusions='CPU/local/carry/counter/virtual-Tape consumer/caller messages and full proof remain UNKNOWN')

def named_geometry(model,n,a):
    t=1<<n;base=model.registry(n,a)
    retained=[c for c in base['components'] if c['origin'] not in {'tape','scan'}]
    addr_selector=max(1,a);addr_selector_log=model.ceil_log(addr_selector)
    core=[('mask.in',n+3),('mask.out',n+3),('addr.in',n+6),
          ('addr.out',n+3+addr_selector_log),('counter.before',n+5),
          ('counter.after',n+5),('counter.carry',n+5)]
    lanes=[('lane.input.sum',n+6),('lane.input.carry',n+6),
           ('lane.output.sum',n+8),('lane.output.carry',n+8)]
    copies=[('bytes.in',n+6),('bytes.out',n+6)]
    matches=[('mask.in',n+3),('mask.out',n+3)]+[
        (f'match.in.{k}',n+4) for k in range(5)]+[
        (f'match.out.{k}',n+4) for k in range(a)]+[
        ('counter.before',n+5),('counter.after',n+5),('counter.carry',n+5)]
    scenarios=[]
    for name,items in [('affine_core_only',core),('affine_core_and_lane_sums_carries',core+lanes),
                       ('affine_core_lanes_and_both_byte_copies',core+lanes+copies),
                       ('committed_matches_core_only',matches)]:
        volume=sum(c['volume_bits'] for c in retained)+sum(1<<ll for _,ll in items)
        l=max(n+model.ceil_log(base['W_total_columns']),model.ceil_log(volume),
              max(c['log_len'] for c in retained),max(ll for _,ll in items))
        scenarios.append(dict(name=name,classification='DESIGN/MODEL incomplete allocation hypothesis',
            retained_W=True,new_components=[dict(name=label,code='UNASSIGNED',log_len=ll,
                volume_bits=1<<ll,coordinates='cycle low, then lane if present, then selector') for label,ll in items],
            new_named_bits=sum(1<<ll for _,ll in items),new_named_bits_per_cycle=sum((1<<ll)//t for _,ll in items),
            component_count=len(retained)+len(items),component_bits=volume,
            G_log_bits=l,G_padding_bits=(1<<l)-volume,
            Ligerito_evaluation_argument_bytes=model.params(l-7)['total_bytes'],
            unpriced='CPU aliases/new copies, high-offset/decode/product intermediates, all actual local residual factors, any additional carry families or match pinning, and new codec are UNKNOWN; padding may be consumed and G may grow'))
    return dict(n=n,a=a,current_old_tape_aux_bits=(592+16*a)*t+8*(1<<a),
        public_input_table_bits=256,public_output_table_bits=8*(1<<a),
        public_tables_G_bits=0,public_tables_scope='Separate q[a_d],b[3] verifier-computable MLEs per Consumer v1; direction selected by authenticated consumer, no sequential input counter',
        mask_dimension=n+3,input_address_component_dimension=n+6,
        output_address_component_dimension=n+3+addr_selector_log,
        counter_component_dimension=n+5,
        input_address_meaningful_bits=5*8*t,input_address_padded_bits=64*t,
        output_address_meaningful_bits=a*8*t,
        output_address_padded_bits=8*(1<<addr_selector_log)*t,
        scenarios=scenarios)

def old_terminal_map(model):
    leaf=json.loads(read('consumer-v1-source/current-leaves.json'))
    tape=gzip.decompress(base64.b64decode(read('baseline/inherited-tape.bin.gz.b64')))
    binding=json.loads(read('baseline/inherited-tape-binding.json'))
    assert hashlib.sha256(tape).hexdigest()==binding['tape_sha256']
    assert leaf['source_sha256']==json.loads(read('freeze.json'))['source_files']['crates/mprove/src/memstages.rs']['sha256']
    counts=[[3,3,3,3],[3,3,4,4,4,4],[3,3,3],[6,3],[9,9],
            [3]*12,[3,3,4,4,4,4],[4,3,3,4,4,4],[3,4,3,3,4,3]]
    registry=model.registry(20,3)['components'];point_map={}
    for c in registry:
        if c['origin']!='segment' or c['code']==15:
            key=(c['code'],c['log_len']);assert key not in point_map;point_map[key]=c
    pos=36;rows=[];stage_totals=[]
    for i,stage in enumerate(leaf['stages']):
        length=struct.unpack_from('<I',tape,pos)[0];pos+=4;end=pos+length
        nr=struct.unpack_from('<I',tape,pos)[0];pos+=4
        for _ in range(nr):
            nc=struct.unpack_from('<I',tape,pos)[0];pos+=4+32*nc
        nf=struct.unpack_from('<I',tape,pos)[0];pos+=4
        assert nf==sum(counts[i])
        bases={sum(counts[i][:r['product']])+r['factor']:r for r in stage['base_occurrences']}
        assert len(bases)==len(stage['base_occurrences'])
        for j in range(nf):
            b=bases.get(j);offset=pos+32*j
            row=dict(stage=stage['name'],flat_final_index=j,tape_offset=offset,
                     parent_proof_offset=binding['tape_offset']+offset,bytes=32,
                     kind='Base' if b else 'Public')
            if b:
                c=point_map[(b['component'],len(b['positions']))]
                row.update(component_code=b['component'],component_index=c['component_index'],
                           point_positions=b['positions'],component_log_len=c['log_len'])
            rows.append(row)
        nb=len(bases);stage_totals.append(dict(stage=stage['name'],Base_finals=nb,
            Public_finals=nf-nb,Base_final_bytes=32*nb,Public_final_bytes=32*(nf-nb)))
        assert nf-nb==stage['public_finals'];pos+=32*nf;assert pos==end
    assert pos==len(tape)==40316
    assert sum(r['kind']=='Base' for r in rows)==56
    assert sum(r['kind']=='Public' for r in rows)==114
    shape=model.tape_shape(16,3)
    breakdown=dict(classification='Source-derived e16 old-Tape MODEL; terminal categories calibrated against frozen e20 real bytes',
        round_coefficients=32*sum(s['coefficients'] for s in shape['sumchecks']),
        Base_finals=56*32,Public_finals=114*32,D4=32,
        framing_metadata=shape['framing_bytes'])
    assert sum(v for k,v in breakdown.items() if type(v) is int)==35564
    return dict(frozen_parent_proof_sha256=binding['parent_proof_sha256'],
        frozen_tape_sha256=binding['tape_sha256'],stage_totals=stage_totals,
        total_Base_final_bytes=1792,total_Public_final_bytes=3648,
        direct_claim_occurrences=leaf['direct_checks'],
        direct_claim_wire_scope='Five returned direct claims, but only one32-byte d4 scalar is separately encoded; other direct values are public or reuse d4.',
        e16_source_codec_breakdown=breakdown,terminal_wire_rows=rows)

def price():
    model=module('model')
    fixtures=json.loads(read('consumer-v1-source/design-schedules.json'))
    assert len(fixtures)==20
    for f in fixtures:
        assert f['round_degrees']==[2]*(3+f['a'])+[f['a']+2]*(f['n']+3)
    by={(f['n'],f['a']):f for f in fixtures}
    lookups=[]
    for direction,a in [('input',5),('output',3)]:
        for retain in [False,True]:
            lookups.append(dict(direction=direction,**lookup_codec(by[(16,a)],retain)))
    # Exact point-position contract for masked A aliases in packed G.
    maps=[]
    for direction,a in [('input',5),('output',3)]:
        f=by[(16,a)];n=f['n'];selector_bits=model.ceil_log(max(1,a))
        for k in range(a):
            fac=next(t for t in f['factors'] if t['name']==f'match[{k}]')
            maps.append(dict(direction=direction,address_slice=k,
                match_final_positions=fac['positions'],
                affine_q_position=3+k,
                A_forwarded_kernel_positions=list(range(6+a,6+a+n))+list(range(3+a,6+a)),
                G_component_coordinates=['cycle[16]','lane[3]',f'selector[{selector_bits}]'],
                G_fixed_selector_bits_LSB=[(k>>b)&1 for b in range(selector_bits)],
                G_component_log_len=16+3+selector_bits,
                discharge='Rebuild affine match final and forward this A evaluation to common G; Derived label alone does not authenticate.'))
    return dict(classification='DESIGN/MODEL for new relation; exact frozen old-byte anatomy',
        consumer_source_commit='f75bddf18339884609b53a88a31cf062841f3c46',
        consumer_contract_sha256='a96e7c488a78d3435549331c1c1e968a0913fa022b0d78f9000be8cedc281fcc',
        current_source='017746a9ffdcb19e0018a2963940618de987879d',
        current_terminal_anatomy=old_terminal_map(model),
        new_geometry=named_geometry(model,16,3),
        lookup_codec_hypotheses=lookups,A_alias_point_maps=maps,
        counter_leaves=dict(successor_before=21,successor_after=21,boundary_before=21,boundary_after=21,
            successor_value_bytes_if_each_explicit=42*32,
            boundary_extra_value_bytes_if_verifier_derived=0,
            boundary_scope='42 exact Boolean point/value claims are derived from public0/L; no new proof values required for this literal construction, but PCS binding still applies.',
            counter_codec='UNKNOWN; exact producer factorization/caller framing absent'),
        full_virtual_Tape_consumer='Must consume incoming128-column claim:64 byte subcube plus4 len bits and valid flag at the exact producer point; old D4 alone is insufficient.',
        new_Tape_codec_and_full_proof='UNKNOWN; no actual producer before/after proof pair',
        established_security_bits=0,target_security_bits=120,dispute='c309bb08b9af open')

if __name__=='__main__':print(json.dumps(price(),separators=(',',':')))
