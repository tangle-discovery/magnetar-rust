#!/usr/bin/env python3
"""Independent exact arithmetic/continuity check; never a full security certificate.

Frozen 442 prices stay explicitly historical. Current joint-v5 local algebra is
reassembled from its actual top oracle list and shared terminal schedule.
"""
from pathlib import Path
from fractions import Fraction as F
import argparse, hashlib, json, math, re, subprocess
Q=1<<256
PRIOR='4f33fa4d1bf53e28f7e08793d0dda220c7624a9f'
CONTRACT='f75bddf18339884609b53a88a31cf062841f3c46'
BASE='bf01850de806d007c7bc2cdd07e66c94d24aa57e'
NONPCS=['crates/mprove/src/memstages.rs','crates/mprove/src/memwire256.rs',
 'crates/mprove/src/memshape256.rs','crates/mprove/src/memwire_stages256.rs',
 'crates/mprove/src/shout_stage.rs','crates/mprove/src/state_continuity.rs',
 'crates/mspartan/src/virtual.rs','crates/mspartan/src/lib.rs','crates/msumcheck/src/lib.rs',
 'crates/msumcheck/src/compact.rs','crates/mhash/src/transcript.rs','crates/marith/src/layout.rs',
 'crates/mpcs/src/mosaic.rs','crates/mpcs/src/ringswitch.rs','crates/mpcs/src/params.rs']
CURRENT=['crates/mprove/src/c3.rs','crates/mprove/src/pcs.rs','crates/mprove/src/pcs/total.rs',
 'crates/mpcs/src/evalarg/total.rs','crates/mpcs/src/evalarg.rs','magnetar.json']
UNKNOWN=['mask_bitness_range_lane_and_inactive_zero_constraints_to_G',
 'integer_counter_carry_no_wrap_successor_and_exact_boundaries_to_G',
 'CPU_decode_flags_halt_a0_a1_result_aliases_same_authenticated_W',
 'ECIN_read_mask_change_vs_existing_off_read_constraints_CPU_bind',
 'every_affine_match_final_rebuilt_from_A_final_at_exact_point',
 'full_virtual_Tape_byte_len_valid_claim_consumed_at_producer_point',
 'all_local_auxiliary_and_forwarded_leaves_in_common_early_G',
 'joint_multi_oracle_proximity_folding_and_terminal_extraction',
 'Merkle_binding_and_commitment_extraction',
 'adaptive_prefix_and_interactive_knowledge_composition',
 'root_NI_compiler_theorem_and_extractor_applicability',
 'required_roots_and_full_RV64I_semantics_ABI32_vs_proof30']

def sha(x):return hashlib.sha256(x).hexdigest()
def git(root, ref, path):return subprocess.check_output(['git','show',ref+':'+path],cwd=root)
def val(row):
    if row['arithmetic_field']!='GF(2^256)':raise ValueError('wrong/missing field')
    d=row['degree'];m=row['multiplicity'];s=int(row['challenge_support'])
    if type(d)!=int or d<0 or type(m)!=int or m<1 or s not in (Q,Q-1,Q-2):raise ValueError('bad degree/support')
    if row.get('round_degrees') is not None and sum(row['round_degrees'])!=d:raise ValueError('degree array mismatch')
    result=F(d*m,s)
    if result!=F(int(row['error']['numerator']),int(row['error']['denominator'])):raise ValueError('bad rational')
    return result

def exact(x):return {'numerator':str(x.numerator),'denominator':str(x.denominator)}
def supports(n,a):
    # Independent coordinate incidence, not the closed-form schedule.
    b=set(range(3));q=set(range(3,3+a));j=set(range(3+a,6+a));t=set(range(6+a,6+a+n))
    factors=[b,j,t,j|t,q|b]+[{3+k}|j|t for k in range(a)]
    return [sum(i in factor for factor in factors) for i in range(n+a+6)]

def schedules(n):
    out=[]
    def extend(s):
        for nu in range(3,6):
            mu=s[-1][0]-nu;nxt=s+[(mu,nu)]
            if mu<=15:out.append(nxt)
            else:extend(nxt)
    for nu in range(6,9):
        if nu>n:continue
        s=[(n-nu,nu)]
        if n-nu<=12:out.append(s)
        else:extend(s)
    return [s for s in out if len(s)<=(4 if n>=34 else 3)]
def model(dims):
    return sum(min(149,1<<(m+3))*((1<<(n+(i>0)))*16+(m+3)*32) for i,(m,n) in enumerate(dims))+96*dims[0][0]+32*(len(dims)-1)+32+(32<<dims[-1][0])
def params(n):return min(schedules(n),key=lambda s:(model(s),s))
def near(mu):
    N=1<<(mu+3);s=min(149,N);k=1<<mu;agreements=k-1+(N-k)//2
    miss=F(math.comb(agreements,s),math.comb(N,s)) if s<=agreements else F(0)
    assert miss <= (F(9,16)**149 if s<N else F(0))
    return {'mu':mu,'N':N,'query_count':s,'partial':s<N,
      'near_fixed_incorrect_successor_miss':{'zero':s>agreements,'numerator_binomial':[agreements,s],'denominator_binomial':[N,s]}}

def assess(rows, unknown):
    if not rows or len({r['id'] for r in rows})!=len(rows):raise ValueError('missing/duplicate rows')
    for r in rows:val(r)
    if set(unknown)!=set(UNKNOWN):raise ValueError('omitted obligation')
    return 'COMPLETE_SYSTEM_UNKNOWN'

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--repo',type=Path,default=Path(__file__).resolve().parents[3]);args=ap.parse_args()
    root=args.repo.resolve();out=root/'artifacts/proof-size-d/tape-qfold'
    prior_path='artifacts/proof-size-d/ledger/current-442/receipt.json'
    old_bytes=git(root,PRIOR,prior_path);old=json.loads(old_bytes)
    # Source continuity allows non-PCS arithmetic to be retained. C3 and PCS
    # changes are audited separately; old complete totals are never reused.
    continuity={}
    for p in NONPCS:
        current=(root/p).read_bytes();historical=git(root,'442edfac066b3a0321770fbd220f60770e9b51fd',p)
        if current!=historical:raise ValueError('non-PCS continuity broke '+p)
        continuity[p]=sha(current)
    source_hashes={p:sha((root/p).read_bytes()) for p in NONPCS+CURRENT+['benches/tape-publicio-qfold.rs']}
    tr=(root/'crates/mhash/src/transcript.rs').read_text()
    assert 'F256::from_canonical_bytes(h)' in tr and 'challenge_field256' in tr
    manifest=json.loads((root/'magnetar.json').read_text());assert manifest['security_bits']==0 and manifest['security_bits_target']==120
    total=(root/'crates/mpcs/src/evalarg/total.rs').read_text()
    assert all(x in total for x in ['let alpha = tr.challenge_field256','let lambda = tr.challenge_field256','let gamma = tr.challenge_field256','let terminal = LigeritoProver::with_matrix'])
    assert total.count('let terminal = LigeritoProver::with_matrix')==1
    assert 'params_for_log_len((ml.l() + 1) as u32)' in total
    c3=(root/'crates/mprove/src/c3.rs').read_text();assert 'totalpcs-terminal-v5' in c3 and 'crate::pcs::total::verify(' in c3
    geometry=[]
    for g in old['geometries']:
        # Preserve every non-PCS row and all three Mosaic/ring reductions.
        kept=[r for r in g['algebra_rows'] if r['id'].split('.')[0] not in ['G','ROM','RAM0'] or '.mosaic' in r['id'] or '.ring' in r['id']]
        old_pcs=g['PCS_openings'];top=[near(o['dims'][0][0]) for o in old_pcs]
        mus=[x['mu'] for x in top];lh=max(5,max(mus),(sum(1<<m for m in mus)-1).bit_length())
        td=params(lh+1);terminal=[near(m) for m,n in td]
        # Current actual top oracle powers and lambda glues; independent
        # gamma_i combining all fixed statements adds one batch charge.
        new=[('joint.top.alpha_powers',sum(x['query_count']-1 for x in top)),
             ('joint.top.lambda_glue',len(top)),('joint.independent_gamma_batch',1),
             ('joint.sumcheck',2*lh),('shared_terminal.sumcheck',2*td[0][0]),
             ('shared_terminal.alpha_powers',sum(x['query_count']-1 for x in terminal)),
             ('shared_terminal.lambda_beta_glue',len(terminal))]
        new_rows=[{'id':name,'arithmetic_field':'GF(2^256)','degree':degree,'multiplicity':1,'challenge_support':str(Q),'error':exact(F(degree,Q))} for name,degree in new]
        rows=kept+new_rows;assess(rows,UNKNOWN)
        grouped={}
        for row in rows:
            support=row['challenge_support'];grouped[support]=grouped.get(support,0)+row['degree']*row['multiplicity']
        levels=sum(x['partial'] for x in top+terminal)
        geometry.append({'geometry':g['geometry'],'retained_non_PCS_Mosaic_ring_rows':len(kept),
          'retained_algebra':exact(sum((val(r) for r in kept),F(0))),
          'local_algebra_grouped_numerators':{str(Q-int(k)):v for k,v in grouped.items()},'current_joint_top':top,'joint_H_log':lh,'shared_terminal_dims':td,'shared_terminal_levels':terminal,
          'current_joint_local_rows':[{'id':r['id'],'degree':r['degree'],'multiplicity':r['multiplicity'],'support_delta':0} for r in new_rows],'current_known_local_algebra':exact(sum((val(r) for r in rows),F(0))),
          'query_partial_levels':levels,'conditional_query_union':exact(levels*F(9,16)**149),
          'frozen_442_total_as_comparator_only':g['algebra_subtotal_conditional'],
          'complete_interactive_bound':None})
    proposed=[]
    binary=root/'target/release/tape-publicio-qfold'
    for n in [12,16,20,22]:
        for a in [0,3,5,8,20]:
            native=json.loads(subprocess.check_output([str(binary),'--ledger','--log-rows',str(n),'--output-bits',str(a)],text=True))
            for name,bits in [('input',5),('output',a)]:
                ds=supports(n,bits)
                assert ds==native[name+'_lookup_degrees'] and sum(ds)==6+2*bits+(bits+2)*(n+3)
                assert sum(ds)==native[name+'_lookup_sum']
            assert native['q_kernel_degree_sum']==2*a and native['q_kernel_round_degrees']==[2]*a
            assert native['lookup_leaf_occurrences']==7+a and native['local_leaf_occurrences'] is None
            assert native['accounted_design_subtotal']==native['input_lookup_sum']+native['output_lookup_sum']+4*n+1+6*n+1
            proposed.append({'n':n,'output_address_bits':a,'input_lookup_SC':native['input_lookup_sum'],
              'output_lookup_SC':native['output_lookup_sum'],'q_kernel_SC':2*a,
              'local_if_implemented':4*n+1,'counter_successor_if_implemented':6*n+1,
              'accounted_design_subtotal_only':native['accounted_design_subtotal'],
              'denominator':str(Q),'lookup_leaves':7+a,'counter_successor_leaves':42,'counter_boundary_leaves':42,
              'full_Tape_length_valid_leaves':5,'local_leaves':None,'complete_price':None})
    a=next(x for x in proposed if x['n']==20 and x['output_address_bits']==20)
    assert (a['input_lookup_SC'],a['output_lookup_SC'],a['accounted_design_subtotal_only'])==(177,552,931)
    frozen=next(g for g in old['geometries'] if g['geometry'].get('log_t')==20 and g['geometry'].get('log_output')==20 and g['geometry'].get('a_rom')==6)
    tape_weight=[r for r in frozen['algebra_rows'] if r['id'].startswith('tape.') and '.sumcheck.' not in r['id']]
    tape_sc=[r for r in frozen['algebra_rows'] if r['id'].startswith('tape.sumcheck.')]
    scan=[r for r in frozen['algebra_rows'] if r['id'].startswith('scan.')]
    assert sum(r['degree']*r['multiplicity'] for r in tape_weight)==309
    assert sum(r['degree']*r['multiplicity'] for r in tape_sc)==1652
    assert sum((val(r) for r in scan),F(0))==F(748,Q)+F(6,Q-2)
    gaps=json.loads((root/'gaps.json').read_text())
    gap_ids=[g['id'] for g in gaps]
    # Degraded data cannot turn an omitted term or wrong support into a bound.
    sample=[{'id':'calibration','arithmetic_field':'GF(2^256)','degree':2,'multiplicity':1,'challenge_support':str(Q),'error':exact(F(2,Q))}]
    assert assess(sample,UNKNOWN)=='COMPLETE_SYSTEM_UNKNOWN'
    controls=[]
    for name,rows,unknown in [('missing-field',[dict(sample[0],arithmetic_field=None)],UNKNOWN),
      ('wrong-support',[dict(sample[0],challenge_support=str(1<<128))],UNKNOWN),
      ('wrong-degree',[dict(sample[0],degree=1)],UNKNOWN),('missing-obligation',sample,UNKNOWN[:-1]),
      ('duplicate-row',sample+sample,UNKNOWN)]:
        try:assess(rows,unknown)
        except (ValueError,KeyError):controls.append(name)
        else:raise AssertionError('degraded passed '+name)
    receipt={'kind':'evidence','schema':'qfold.current-joint-v5-and-design-ledger.v1','base_source':BASE,
      'prior_source':PRIOR,'prior_receipt_sha256':sha(old_bytes),'contract_source':CONTRACT,
      'source_sha256':source_hashes,'nonPCS_source_continuity_to_442':continuity,
      'field_supports':{'general':'2^256 including zero/one, under ideal independent public coins',
        'one_hot_collision':'2^256-2 (exclude roots of 1+r+r^2)',
        'Shout_alpha0':'2^256-1; other coefficients independent full support',
        'PCS_queries':'uniform distinct row indices, support 2^(mu+3); embedded K code domain does not restrict scalar draws',
        'pair_fold_coordinate':'fixed public embedding, not a random challenge'},
      'batching':{'VS_Mosaic_ring_and_joint_gamma':'independent coefficients, conditional1/Q each batch',
        'actual_joint_top_and_canonical_PCS_rows':'powers of one alpha: (s-1)/Q per level, never1/Q',
        'proposed_lookup_multiple_incoming_claims':'1/Q for independent coefficients only if all bound first; otherwise powers priced by degree'},
      'paper_per_round_parameter_scope':{'per_partial_level':exact(F(9,16)**149),'ten_partial_levels':exact(10*F(9,16)**149)},
      'current_joint_geometries':geometry,'proposed_relation_scenarios':proposed,
      'old_tape_frozen_comparator':{'source':'442edfac066b3a0321770fbd220f60770e9b51fd; Tape52c1519',
         'fresh_direct_n20_h20':309,'nine_SC_n20_h20':1652,'scan_Q_n20':748,'scan_collision':{'numerator':6,'denominator':str(Q-2)},
         'full_old_Tape_scan_Q_numerator':2709,'scope':'separate old-source subtotal; not transplanted into publicIO or current joint PCS'},
      'old_338_design_lookup':'obsolete v0 lookup-only comparator; not a complete Tape price',
      'unknown_obligations':UNKNOWN,'required_and_declared_gap_ids_preserved':gap_ids,'negative_controls_rejected':controls,
      'interactive_bound':'epsilon_I <= accounted_local_algebra + conditional_query_union + epsilon_far + epsilon_Merkle/extraction + epsilon_prefix/composition; UNKNOWN premises remain',
      'NI':{'owner':'root','bound':'L_Theta(A,source,schedule)*epsilon_I + Delta_Theta(A,H,source)',
        'scenarios':['classical oracle adversary','quantum oracle adversary','multiple adaptive proofs per key'],
        'adversary_resources':'symbolic inputs, no imposed ceiling','finite_bound':None},
      'established_bits':0,'target_bits':120,'open_dispute':'c309bb08b9af','complete_system_bound':None}
    (out/'ledger-receipt.json').write_text(json.dumps(receipt,separators=(',',':'))+'\n')
    print('QFOLD_LEDGER_PASS; native_schedule_cases=20; frozen_nonPCS_continuity=15; current_joint_geometries='+str(len(geometry))+'; full_system=UNKNOWN; established0 target120')
if __name__=='__main__':main()
