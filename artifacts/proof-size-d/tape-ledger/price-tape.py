#!/usr/bin/env python3
"""Independent source-bound Tape inventory; local statistical budgets only."""
import argparse
import hashlib
import json
from pathlib import Path

Q = 1 << 256
LABELS = ['S1v', 'S1c', 'S1t', 'S2n', 'S3n', 'S4b', 'S4c', 'S6', 'S7']
UNKNOWN = ['scan_execution_binding', 'public_input_consumer', 'virtual_Tape_consumer',
           'PCS_batch_ring_proximity_binding_extraction', 'interactive_knowledge_composition',
           'NI_compiler_extractor_applicability']

def read_file(p):
    if not p.exists():
        p = Path(str(p) + '.md')
    s = p.read_text()
    if p.suffix == '.md':
        lines = s.splitlines(keepends=True)
        # Code pages have exactly one fenced file; retain its final newline.
        if not lines[0].startswith('```') or not lines[-1].startswith('```'):
            raise ValueError('expected one fenced file: ' + str(p))
        return ''.join(lines[1:-1])
    return s

def inventory(n, h, alloc=7):
    """All factor occurrences, including repeated Base factors, in wire order.

    Positions are transcribed from tape_sc_kinds and tape_sc_tabs; code/hash
    binding refuses a different source. Public MLE factors are multilinear.
    """
    seq = lambda a, b: list(range(a, b))
    U, I, IP = seq(0,n), seq(n,n+5), seq(n+5,n+10)
    def fac(name, pos, public=False):
        return {'component': name, 'positions': pos, 'kind': 'public' if public else 'base', 'coordinate_degree': 1}
    def P(pos): return fac('public', pos, True)
    def B(name, pos): return fac(name, pos)
    stages=[]
    def stage(cube, products):
        degree=[max(1,max(sum(v in f['positions'] for f in p) for p in products)) for v in range(cube)]
        stages.append({'name':LABELS[len(stages)], 'field':'GF(2^256)', 'support':str(Q),
                       'excluded_challenge_elements':0, 'rounds':cube,
                       'products':products, 'round_degrees':degree,
                       'sum_degree':sum(degree),
                       'base_claim_occurrences':sum(f['kind']=='base' for p in products for f in p),
                       'public_final_checks':sum(f['kind']=='public' for p in products for f in p)})
    stage(n+5,[[P(U),P(I),B(x,U+I)] for x in ['OFF','LF5','OFFS','CL']])
    A=seq(0,n+10); C=I+IP
    stage(n+10,[[P(A),P(C),B('CL',U+IP)],[P(A),P(C),B('CL',U+I)]]+
          [[P(A),P(C),B(a,U+I),B(b,U+I)] for a,b in [('OFF','LF5'),('OFF','CL'),('LF5','CL'),('OFF','CL')]])
    cube=n+5+alloc; cc=seq(n+5,cube); A=seq(0,cube)
    stage(cube,[[P(A),P(I+cc),B('W.Tape',cc+U)],
                [P(A),P(I+cc),B('LF5',U+I)],[P(A),P(I+cc),B('LF5',U+I)]])
    cube=n+7+h; qs=seq(0,h); j=seq(h,h+3); u=seq(h+3,h+3+n); l=seq(h+3+n,cube)
    eqms=[B('EQM'+str(k),u+j+[k]) for k in range(h)]
    stage(cube,[[P(qs),B('LH',u+l),P(j+l)]+eqms,[P(qs),P(j+u+l),P(qs)]])
    cube=n+10+h; b=seq(h,h+3); j=seq(h+3,h+6); u=seq(h+6,h+6+n); l=seq(h+6+n,cube)
    common=[P(u+j),P(qs),P(b),B('LH',u+l),P(j+l)]
    eqms=[B('EQM'+str(k),u+j+[k]) for k in range(h)]
    stage(cube,[common+[B('Q8',qs+b)]+eqms,common+[B('PB8',u+b+j)]+eqms])
    cube=n+9; j=seq(n,n+3); qt=[n+3]; k=seq(n+4,cube); A=seq(0,cube)
    products=[]
    for idx in range(h):
        products += [[P(A),P(k),B('EQM'+str(idx),U+j+qt)],
                     [P(A),P(k),P([])],[P(A),P(k),P(qt)]]
    products += [[P(A),P(k),B('OFF',U+k)],[P(A),P(k),P(j+k)],
                 [P(A),P(k),B('CJ',U+j+k)]]
    stage(cube,products)
    cube=n+13; j=seq(n,n+3); i=seq(n+3,n+8); ip=seq(n+8,cube); A=seq(0,cube); C=i+ip
    cj=U+j+i; cj2=U+j+ip; off=U+i; jb=j+i
    stage(cube,[[P(A),P(C),B('CJ',cj2)],[P(A),P(C),B('CJ',cj)],
                [P(A),P(C),B('OFF',off),P(jb)],
                [P(A),P(C),B('OFF',off),B('CJ',cj)],
                [P(A),P(C),P(jb),B('CJ',cj)],
                [P(A),P(C),B('OFF',off),B('CJ',cj)]])
    cube=n+9; l=seq(n,n+4); i=seq(n+4,cube); lh=U+l
    stage(cube,[[P(U),P(i),B('LH',lh),B('LH',lh)],
                [P(U),P(i),B('LH',lh)],[P(U),P(i),B('LH',lh)],
                [P(U),P(l),P(i),P([])],
                [P(U),P(i),B('LH',lh),P(l)],
                [P(U),P(l),P(i),B('LF5',U+i)]])
    cube=n+6; i=seq(n,cube); hi=[n+5]; off=U+seq(n,n+5); wide=U+i
    stage(cube,[[P(U),P(i),B('OFFW',wide)],
                [P(U),P(i),P(hi),B('OFF',off)],
                [P(U),P(i),B('OFFW',wide)],
                [P(U),P(i),B('OFFSW',wide)],
                [P(U),P(i),P(hi),B('OFFS',off)],
                [P(U),P(i),B('OFFSW',wide)]])
    return stages

def price(n, out_len, alloc=7):
    if type(n)!=int or type(out_len)!=int or not 0<=n<=24 or not 0<=out_len<=min(1<<20,8*(1<<n)):
        raise ValueError('dimension/cap')
    h=(max(1,out_len)-1).bit_length()
    stages=inventory(n,h,alloc)
    fresh=[n,n+10,n+5+alloc,h,n+h+6,n+9,n+13,n,n,h+3,5,5,n+6]
    components=[('OFF',n+5),('OFFS',n+5),('LF5',n+5),('CL',n+5),
                ('PB8',n+6),('Q8',h+3),('LH',n+4),('CJ',n+8),('OFFW',n+6),('OFFSW',n+6)]
    components += [('EQM'+str(k),n+4) for k in range(h)]
    endpoints=[{'name':'D1','claims':['Q8'],'random_dimensions':h+3,'fixed_dimensions':0,'expected':'deterministic public padded output MLE'},
               {'name':'D2','claims':['OFF'],'random_dimensions':5,'fixed_dimensions':n,'expected':'zero at execution row0'},
               {'name':'D3','claims':['OFFS'],'random_dimensions':5,'fixed_dimensions':n,'expected':'public output length bits at final execution row'},
               {'name':'D4','claims':['PB8','W.Tape'],'random_dimensions':n+6,'fixed_dimensions':alloc-6,'expected':'same full-field proof value; W point column-first, extra column coordinates zero'}]
    leaves={}
    for st in stages:
        for prod in st['products']:
            for f in prod:
                if f['kind']=='base':leaves[f['component']]=leaves.get(f['component'],0)+1
    for e in endpoints:
        for component in e['claims']: leaves[component]=leaves.get(component,0)+1
    scan=[{'name':name,'degree':degree,'multiplicity':count,'support':str(support)} for name,degree,count,support in [
        ('prior_weights',n+6,2,Q),('I2_I3',2+3*n,2,Q),('I1',2+3*n,2,Q),
        ('collision_address',3,2,Q-2),('collision_cycle',n,2,Q),('collision_sumcheck',4*n,2,Q),
        ('nonempty_cycle',n,2,Q),('nonempty_sumcheck',1+2*n,2,Q),
        ('bitbind_cycle',n,2,Q),('bitbind_independent_gamma',1,2,Q),('bitbind_sumcheck',2*(n+1),2,Q)]]
    return {'n':n,'output_bytes':out_len,'h':h,'input_bytes':32,
            'input_scope':'separate s1 ECALL consumer; not priced by output Tape subtotal',
            'tape_alloc':alloc,'stages':stages,'fresh_direct_degrees':fresh,
            'fresh_direct_numerator':sum(fresh),'sumcheck_numerator':sum(x['sum_degree'] for x in stages),
            'local_conditional_numerator':sum(fresh)+sum(x['sum_degree'] for x in stages),
            'execution_scan_local_rows':scan,
            'execution_scan_local_budget':{'q_numerator':36*n+28,'q_minus_2_numerator':6,
                'parameters':{'a':1,'d':1,'p':1,'n':n,'prior_row_low':True},
                'scope':'conditional local scan algebra; common OFFW/OFFSW/IncScan PCS discharge and consumer composition remain required'},
            'Tape_plus_scan_local_budget':{'q_numerator':sum(fresh)+sum(x['sum_degree'] for x in stages)+36*n+28,
                                         'q_minus_2_numerator':6},
            'denominator':str(Q),'endpoints':endpoints,'leaf_occurrences':leaves,
            'total_leaf_occurrences':sum(leaves.values()),
            'aux_component_bits':{name:1<<log for name,log in components},
            'public_output_table_bits':8*(1<<h),
            'sampling':'independent F256 public coins, each support q, zero excluded values; no local powers batching',
            'public_checks_error':0,'public_checks_premise':'arithmetic and correct deterministic public MLE evaluation',
            'local_premises':['tables Boolean and fixed before challenges','every terminal occurrence commonly discharged','integer carry/range/scan ties sound'],
            'full_interactive':'UNKNOWN','concrete_NI':'UNKNOWN','excluded':UNKNOWN}

def design_lookup(n,h):
    """DESIGN only: E,V,A_k must already be authenticated multilinear factors.

    Sum eq(tau,u,j,b)*E(u,j)*(B(q,b)+V(u,j,b))*product_k
    (1+q_k+A_k(u,j)) over (u,j,b,q). Address bits must be Boolean.
    This intentionally excludes E/address construction, counter, range and
    virtual-evaluation consumption. It cannot stand in for a full reduction.
    """
    return {'status':'DESIGN_CONDITIONAL_LOOKUP_ONLY','n':n,'h':h,
            'factor_positions':{'eq_tau':['u','j:3','b:3'],'E':['u','j:3'],
              'B_public':['q:h','b:3'],'V':['u','j:3','b:3'],
              'match_k':['u','j:3','q_k']},
            'products':[['eq_tau','E','B_public','match_0..h-1'],
                        ['eq_tau','E','V','match_0..h-1']],
            'match_final':'1+rho_q_k+A_k(rho_u,rho_j), using an authenticated address-bit evaluation',
            'round_degrees':[h+3]*(n+3)+[2]*3+[2]*h,
            'round_order':['u:n','j:3','b:3','q:h'],'rounds':n+6+h,
            'fresh_weight_degree':n+6,'sumcheck_degree':n*(h+3)+5*h+15,
            'local_numerator':n*(h+4)+5*h+21,'support':str(Q),
            'base_factor_occurrences':{'E':2,'V':1,'A_k':2*h},
            'excluded':['active/range/direction/CPU binding','address bits and high-offset/no-wrap checks',
                        'out-of-range input zero-byte relation','counter carry/continuity/endpoints',
                        'virtual Tape requested evaluation consumption','batching/PCS/knowledge/NI'],
            'complete_reduction_error':None}

def main():
    a=argparse.ArgumentParser();a.add_argument('--root',default='repo');a.add_argument('--output',required=True);a.add_argument('--split-dir');a.add_argument('--case',action='append');args=a.parse_args()
    root=Path(args.root);here=Path(__file__).resolve().parent
    manifest=json.loads(read_file(here/'materialization.json'))
    bindings=json.loads(read_file(here/'source-bindings.json'))
    if not manifest['source_hashes'].items() <= bindings.items():
        raise ValueError('lost admission source bindings')
    manifest['source_hashes']=bindings
    for path,want in manifest['source_hashes'].items():
        if hashlib.sha256(read_file(root/path).encode()).hexdigest()!=want:
            raise ValueError('source drift: '+path)
    dimensions=[tuple(map(int,s.split(':'))) for s in args.case] if args.case else [(16,0),(16,8),(16,40),(16,65536),(20,1<<20)]
    cases=[price(n,L) for n,L in dimensions]
    report={'schema':'tape-ledger.v1','source_commit':manifest['protocol_source'],
            'source_hashes':manifest['source_hashes'],'field':'GF(2^256)','support':str(Q),
            'cases':cases,'proposed_relation':{'status':'DESIGN','consumer_page':'magnetar-rust-sandbox-work-proof-size-d-tape-consumer',
            'consumer_digest':'sha256:b980701ef3e99b5f8dac79b65994fd5b80e7f9684641ddffff3bed5cb1ce47da',
            'candidate_public_table_bits':'8*(ceil_pow2(32)+ceil_pow2(max(1,L)))',
            'candidate_execution_event_slots':'8*T input lanes + 8*T output lanes; flags derive from CPU decode',
            'candidate_lookup_degree':'d_r = max_p sum_factor coordinate_degree(f,r), after actual factor-position contract',
            'candidate_local_error':'(sum_fresh d + sum_SC_round d + batch_degree + endpoint_degrees)/q; each support explicit',
            'numerator':None,'missing':['producer source/hash and proposed API','exact factors/positions/round order and repeated leaves','input offset high-bits/range/no-wrap','integer output counters/carry/scan and endpoints','Virtual Spartan Tape consumption if virtual','common pre-challenge commitment leaf map','matched source/binary/ELF/seed/cycles/hardware/counter receipts']},
            'design_lookup_candidates':[design_lookup(16,h) for h in [0,3,5,6,16]],
            'complete_security_bits':0,'target_bits':120,'full_interactive':'UNKNOWN','concrete_NI':'UNKNOWN','unresolved':UNKNOWN}
    Path(args.output).write_text(json.dumps(report,separators=(',',':'))+'\n')
    if args.split_dir:
        split=Path(args.split_dir);split.mkdir(parents=True,exist_ok=True)
        manifest={k:v for k,v in report.items() if k!='cases'}
        manifest['case_files']=[]
        for c in cases:
            name='case-n'+str(c['n'])+'-output'+str(c['output_bytes'])+'.json'
            manifest['case_files'].append(name)
            (split/name).write_text(json.dumps(c,separators=(',',':'))+'\n')
        (split/'summary.json').write_text(json.dumps(manifest,separators=(',',':'))+'\n')
    print('TAPE_INVENTORY_PASS; cases='+str(len(cases))+'; proposed=DESIGN; interactive=UNKNOWN; complete_bits=0; target=120')
if __name__=='__main__':main()
