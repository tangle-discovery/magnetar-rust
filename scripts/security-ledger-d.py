#!/usr/bin/env python3
"""Independent source-bound conditional ledger. Audit PASS is never certification.

No imports from security-ledger-a.py; rational arithmetic decides every comparison.
Can read raw files or Knowledge pages containing one fenced file block.
"""
import argparse, ast, hashlib, json, math, re, sys
from pathlib import Path
from fractions import Fraction as F

PREFIX = Path('artifacts/proof-size-d/ledger/current-442')
Q = 1 << 256
TARGET = F(1, 1 << 120)
UNRESOLVED = [
    'far_oracle_tensor_proximity_and_component_split_mapping',
    'Merkle_binding_and_commitment_extraction',
    'adaptive_prefix_and_round_by_round_knowledge_composition',
    'virtual_segment_discharge_as_required_by_Construction3',
    'literal_one_total_PCS_evaluation_argument',
    'source_compatible_NI_compiler_and_extractor_applicability',
]

def read(p):
    page = p if p.is_file() else Path(str(p) + '.md')
    data = page.read_text()
    if page.suffix != '.md': return data
    m = re.fullmatch(r'(`{3,})[^\n]*\n(.*)\n\1\s*', data, re.S)
    if not m: raise ValueError('not a single fenced file: ' + str(page))
    return m[2]

def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()

def integer(x, lo=0, hi=100000):
    if type(x) is not int or not lo <= x <= hi:
        raise ValueError('invalid integer: ' + repr(x))
    return x

def expr(s, names):
    s = s.replace('st.lt','lt').replace('st.lq','lq').replace(' as usize','')
    def go(n):
        if isinstance(n, ast.Constant) and type(n.value) is int: return n.value
        if isinstance(n, ast.Name) and n.id in names: return names[n.id]
        if isinstance(n, ast.BinOp):
            a,b=go(n.left),go(n.right)
            if isinstance(n.op,ast.Add): return a+b
            if isinstance(n.op,ast.Sub): return a-b
            if isinstance(n.op,ast.Mult): return a*b
        raise ValueError('unrecognized source expression: '+s)
    return go(ast.parse(s.strip(),mode='eval').body)

def fn(s, name):
    m=re.search(r'\bfn '+re.escape(name)+r'\s*(?:<[^>]*>)?\s*\(', s)
    if not m: raise ValueError('missing function '+name)
    start=s.index('{',m.end()); d=1; i=start+1
    while d:
        d+=(s[i]=='{')-(s[i]=='}'); i+=1
    return s[start+1:i-1]

def const(s,name):
    ms=re.findall(r'^pub const '+name+r'\s*:\s*\w+\s*=\s*(\d+)\s*;',s,re.M)
    if len(ms)!=1: raise ValueError('constant missing/ambiguous '+name)
    return int(ms[0])

def exact(x):
    return {'numerator':str(x.numerator),'denominator':str(x.denominator),
            'bits':None if x==0 else math.log2(x.denominator)-math.log2(x.numerator),
            'le_2^-120':x<=TARGET}

def degrees(products,n):
    # A product is a list of multilinear factor-position lists, with repeats.
    return [max(1,max(sum(i in f for f in p) for p in products)) for i in range(n)]

def make_row(name, ds=None, degree=0, support=Q, count=1, note=''):
    integer(count,1); integer(degree)
    if ds is not None:
        for d in ds: integer(d)
        degree=sum(ds)
    if support is not None: integer(support,1,1<<512)
    return {'id':name,'arithmetic_field':'GF(2^256)',
            'challenge_support':None if support is None else str(support),
            'degree':degree,'round_count':0 if ds is None else len(ds),
            'round_degrees':ds,'multiplicity':count,'note':note,
            'error':None if support is None else exact(F(degree*count,support))}

def value(row):
    if row.get('arithmetic_field') is None or row.get('challenge_support') is None or row.get('error') is None:
        return None
    degree=integer(row.get('degree')); count=integer(row.get('multiplicity'),1)
    support=int(row['challenge_support']); integer(support,1,1<<512)
    calculated=F(degree*count,support)
    if exact(calculated)!=row['error']: raise ValueError('inconsistent supplied error: '+row['id'])
    return calculated

def compose(rows, expected, premises):
    ids=[r['id'] for r in rows]
    if len(ids)!=len(set(ids)) or set(ids)!=set(expected): return {'status':'UNKNOWN','reason':'missing/duplicate reduction'}
    vs=[value(r) for r in rows]
    if any(v is None for v in vs): return {'status':'UNKNOWN','reason':'missing field/support/error'}
    if any(v<0 for v in vs): raise ValueError('negative term')
    if not all(premises.values()): return {'status':'UNKNOWN','reason':'unresolved premise'}
    return {'status':'CONDITIONAL','bound':exact(sum(vs,F(0)))}

def layout_geometry(source,a,n):
    ls=source['crates/marith/src/layout.rs']
    names={k:const(ls,k) for k in ['FETCH_FIXED_W','ALU_WIDTH','FLAGS_WIDTH']}
    names.update(a_rom=a,a_ram=30)
    order=re.findall(r'SegId::(\w+)',re.search(r'pub const ORDER: \[SegId; 17\] = \[(.*?)\];',ls,re.S)[1])
    widths={}
    for arm,ex in re.findall(r'((?:\s*\|?\s*SegId::\w+)+)\s*=>\s*([^,]+),',fn(ls,'exact_width')):
        for key in re.findall(r'SegId::(\w+)',arm): widths[key]=expr(ex,names)
    pinned=set(re.findall(r'SegId::(\w+)',fn(ls,'is_pinned')))
    if set(order)!=set(widths): raise ValueError('layout width coverage')
    cursor=0; seg=[]; lens=[]
    for key in order:
        width=widths[key]; alloc=1<<(width-1).bit_length()
        gran=alloc if key in pinned or alloc<=128 else 128
        base=(cursor+gran-1)//gran*gran; span=alloc if key in pinned else width
        seg.append({'segment':key,'base':base,'width':width,'alloc':alloc})
        c=base; end=base+span
        while c<end:
            k=0
            while c%(1<<(k+1))==0 and c+(1<<(k+1))<=end: k+=1
            lens.append(n+k); c+=1<<k
        cursor=end
    total=1<<(cursor-1).bit_length()
    return {'segments':seg,'total_columns':total,'log_m':total.bit_length(),
            'segment_component_lens':lens,'pc_alloc':(widths['Pc']-1).bit_length(),
            'fetch_alloc':(widths['Fetch']-1).bit_length(),'tape_alloc':7}

def tape_weight_rows(source,n,h,alloc):
    s=source['crates/mprove/src/memstages.rs']; names={'lt':n,'lq':h,'tape_alloc':alloc}
    tabs=fn(s,'tape_sc_tabs')
    for name,ex in re.findall(r'let (\w+) = ([^;]+);',tabs.split('let pts:')[0]):
        if name not in names: names[name]=expr(ex,names)
    branches=re.findall(r'(\d+|_) => vec!\[(.*?)\],',tabs.split('let pts:')[1].split('let mut tabs:')[0],re.S)
    labels=['S1v','S1c','S1t','S2n','S3n','S4b','S4c','S6','S7']
    if [b[0] for b in branches]!=list(map(str,range(8)))+['_']: raise ValueError('tape branch coverage')
    out=[]
    for label,(_,body) in zip(labels,branches):
        ds=[expr(x,names) for x in re.findall(r'fresh_point256\(([^,]+), ts\)',body)]
        if not ds: raise ValueError('tape challenge support not F256')
        out.append(make_row('tape.weight.'+label,degree=sum(ds),note='fresh dimensions='+repr(ds)))
    ds=[expr(x,names) for x in re.findall(r'fresh_point256\(([^,]+), ts\)',fn(s,'verify_tape'))]
    if len(ds)!=4: raise ValueError('tape direct check coverage')
    out += [make_row('tape.D'+str(i+1),degree=d) for i,d in enumerate(ds)]
    if 'ts.challenge_field256(dom::TWIST)' not in fn(s,'fresh_point256'): raise ValueError('tape field drift')
    return out

def tape_schedules(n,h,alloc):
    # Independently transcribed factor-position geometry from tape_sc_kinds/tabs.
    r=lambda a,b:list(range(a,b)); cat=lambda *xs:sum(xs,[])
    U=r(0,n); I=r(n,n+5); Ip=r(n+5,n+10)
    p=[]
    p.append((n+5,[[U,I,cat(U,I)]]*4))
    allc=r(0,n+10); ic=cat(I,Ip)
    p.append((n+10,[[allc,ic,cat(U,Ip)],[allc,ic,cat(U,I)]]+[[allc,ic,cat(U,I),cat(U,I)]]*4))
    cube=n+5+alloc; cc=r(n+5,cube); allv=r(0,cube); ib=cat(I,cc)
    p.append((cube,[[allv,ib,cat(cc,U)],[allv,ib,cat(U,I)],[allv,ib,cat(U,I)]]))
    cube=n+7+h; qs=r(0,h); j=r(h,h+3); u=r(h+3,h+3+n); l=r(h+3+n,cube)
    eqms=[cat(u,j,[k]) for k in range(h)]
    p.append((cube,[[qs,cat(u,l),cat(j,l)]+eqms,[qs,cat(j,u,l),qs]]))
    cube=n+10+h; b=r(h,h+3); j=r(h+3,h+6); u=r(h+6,h+6+n); l=r(h+6+n,cube)
    eqms=[cat(u,j,[k]) for k in range(h)]
    common=[cat(u,j),qs,b,cat(u,l),cat(j,l)]
    p.append((cube,[common+[cat(qs,b)]+eqms,common+[cat(u,b,j)]+eqms]))
    cube=n+9; j=r(n,n+3); qt=[n+3]; k=r(n+4,cube); allv=r(0,cube)
    prods=[]
    for _ in range(h): prods.extend([[allv,k,cat(U,j,qt)],[allv,k,[]],[allv,k,qt]])
    prods.extend([[allv,k,cat(U,k)],[allv,k,cat(j,k)],[allv,k,cat(U,j,k)]])
    p.append((cube,prods))
    cube=n+13; j=r(n,n+3); i=r(n+3,n+8); ip=r(n+8,cube); allv=r(0,cube); ic=cat(i,ip)
    cj=cat(U,j,i); cj2=cat(U,j,ip); off=cat(U,i); jb=cat(j,i)
    p.append((cube,[[allv,ic,cj2],[allv,ic,cj],[allv,ic,off,jb],[allv,ic,off,cj],[allv,ic,jb,cj],[allv,ic,off,cj]]))
    cube=n+9; l=r(n,n+4); i=r(n+4,cube); lh=cat(U,l)
    p.append((cube,[[U,i,lh,lh],[U,i,lh],[U,i,lh],[U,l,i,[]],[U,i,lh,l],[U,l,i,cat(U,i)]]))
    cube=n+6; i=r(n,cube); hi=[n+5]; off=cat(U,r(n,n+5)); wide=cat(U,i)
    p.append((cube,[[U,i,wide],[U,i,hi,off],[U,i,wide],[U,i,wide],[U,i,hi,off],[U,i,wide]]))
    return [degrees(prods,cube) for cube,prods in p]

def twist_rows(name,a,d,n,p,regs):
    if a%d: raise ValueError('nonintegral chunks')
    w=a//d; out=[]
    out.append(make_row(name+'.prior_weights',degree=n+6,count=p+1,note='conservative union over fixed vector residuals'))
    ds=[d+1]*a+[d+2]*n
    out.append(make_row(name+'.I2_I3',ds,count=p+1))
    out.append(make_row(name+'.I1',ds,count=p+1))
    out.append(make_row(name+'.collision_address',degree=3*w,support=Q-2,count=(p+1)*d,note='r coordinates reject both roots of x²+x+1'))
    out.append(make_row(name+'.collision_cycle',degree=n,count=(p+1)*d))
    out.append(make_row(name+'.collision_sumcheck',[4]*n,count=(p+1)*d))
    out.append(make_row(name+'.nonempty_cycle',degree=n,count=(p+1)*d))
    out.append(make_row(name+'.nonempty_sumcheck',[1]*w+[2]*n,count=(p+1)*d))
    out.append(make_row(name+'.bitbind_cycle',degree=n,count=p+1))
    out.append(make_row(name+'.bitbind_gamma',degree=1,count=p+1,note='independent coefficients, not powers'))
    out.append(make_row(name+'.bitbind_sumcheck',[d+1]*(a+n),count=p+1))
    if not regs and name=='RAM': out.append(make_row(name+'.fresh_increment_link',degree=n+6,note='fixed increment/router residual; point shared with RouterStore for RAM'))
    return out

def schedules(n):
    out=[]
    def extend(s):
        for nu in range(3,6):
            mu=s[-1][0]-nu; nxt=s+[(mu,nu)]
            if mu<=15: out.append(nxt)
            else: extend(nxt)
    for nu in range(6,9):
        if nu>n: continue
        s=[(n-nu,nu)]
        if n-nu<=12: out.append(s)
        else: extend(s)
    return [s for s in out if len(s)<=(4 if n>=34 else 3)]

def model(s,S,e):
    b=sum(min(S,1<<(mu+e))*((1<<(nu+(i>0)))*16+(mu+e)*32) for i,(mu,nu) in enumerate(s))
    return b+96*s[0][0]+32*(len(s)-1)+32+(32<<s[-1][0])

def pcs_price(n,S,e,label):
    integer(n,6,36)
    dims=min(schedules(n),key=lambda s:(model(s,S,e),s)); rows=[]; levels=[]
    l=n+7
    rows += [make_row(label+'.mosaic_batch',degree=1,note='independent alpha per claim; count does not multiply error'),make_row(label+'.mosaic_sc',[2]*l),
             make_row(label+'.ring_batch',degree=1,note='256 independent alpha; exact low-coordinate and pair-fold identities add zero'),make_row(label+'.ring_sc',[2]*(l-8)),
             make_row(label+'.eval_sc',[2]*dims[0][0])]
    for i,(mu,nu) in enumerate(dims):
        N=1<<(mu+e); s=min(S,N); partial=s<N
        rows += [make_row(label+f'.level{i}.alpha_powers',degree=s-1),make_row(label+f'.level{i}.glue',degree=1)]
        k=1<<mu; distance=N-k+1; radius=(N-k)//2; agreements=N-distance+radius
        miss=F(math.comb(agreements,s), math.comb(N,s)) if s<=agreements else F(0)
        theta=nu if i else nu-1
        levels.append({'far_oracle_formal_substitution_only':{'status':'UNRESOLVED applicability; excluded from known subtotal','theta':theta,'N':N,'full_E':exact(F(theta*N,Q)),'embedded_K':exact(F(theta*N,1<<128))},'conditional_near_oracle_without_replacement':{'message_dimension':k,'minimum_distance':distance,'unique_radius':radius,'max_agreements':agreements,'miss':exact(miss),'premise':'entire fixed oracle within unique radius of a recovered codeword and incorrect successor fixed before queries; not the far-oracle theorem'},'level':i,'mu':mu,'nu':nu,'codeword_rows':N,'queries':s,'partial':partial,
                       'query_support':'uniform distinct subset of row indices',
                       'RS_domain_field':'embedded GF(2^128)','query_error':exact(F((1<<e)+1,1<<(e+1))**S) if partial else exact(F(0)),
                       'alpha_support':str(Q),'alpha_degree':s-1,'tensor_fold_coordinates':nu if i else dims[0][1]-1,
                       'far_oracle_term':'UNKNOWN; theta*N/|E| only after root settles theorem mapping',
                       'fixed_pair_coordinate':'public c=1+tau/MU; injective pair map, zero random entropy'})
    return {'opening':label,'committed_table_log':n,'bit_cube_log':l,'dims':dims,'levels':levels,
            'conditional_near_oracle_hypergeometric_union':exact(sum((F(int(x['conditional_near_oracle_without_replacement']['miss']['numerator']),int(x['conditional_near_oracle_without_replacement']['miss']['denominator'])) for x in levels),F(0))),'partial_levels':sum(x['partial'] for x in levels),'modeled_bytes':model(dims,S,e),
            'rows':rows,'proximity':exact(sum((F(int(x['query_error']['numerator']),int(x['query_error']['denominator'])) for x in levels),F(0)))}

def input_sources(bundle,root,data):
    if not data.get('source_hashes'): raise ValueError('missing source bindings')
    out={}
    for path,expected in data['source_hashes'].items():
        raw=read((root if root else bundle/'source')/path)
        if sha(raw)!=expected: raise ValueError('source drift '+path)
        out[path]=raw
    return out

def row_sources(name,source):
    family=name.split('.')[0]
    mapping={
      'VS':('crates/mspartan/src/virtual.rs',['virtual_spartan_verify']),
      'regs':('crates/mprove/src/memwire256.rs',['twist_stage_verify','i2_inst_v','i3_inst_v','i1_inst_v','bitbind_inst_v']),
      'RAM':('crates/mprove/src/memwire256.rs',['twist_stage_verify','i2_inst_v','i3_inst_v','i1_inst_v','bitbind_inst_v']),
      'scan':('crates/mprove/src/memwire256.rs',['twist_stage_verify']),
      'tape':('crates/mprove/src/memstages.rs',['tape_sc_tabs','tape_sc_kinds','tape_sc_num_vars','sc_round_degs','verify_tape','fresh_point256']),
      'state':('crates/mprove/src/state_continuity.rs',['points','verify']),
      'shift':('crates/mprove/src/memwire_stages256.rs',['shift_stage_verify']),
      'store':('crates/mprove/src/memwire_stages256.rs',['store_stage_verify']),
      'Shout':('crates/mprove/src/shout_stage.rs',['collision_points','collision_spec','lookup_spec','verify_shout']),
    }
    if family in ['G','ROM','RAM0']:
        if '.mosaic' in name: p,fs='crates/mpcs/src/mosaic.rs',['verify_batch']
        elif '.ring' in name: p,fs='crates/mpcs/src/ringswitch.rs',['check_ringswitch']
        else: p,fs='crates/mpcs/src/evalarg.rs',['verify','enforced_from_rows','enforced_from_rows_paired']
    else: p,fs=mapping[family]
    if name=='state.final': p,fs='crates/mprove/src/memwire_stages256.rs',['state_stage_verify']
    refs=[]
    for f in fs:
        m=re.search(r'\bfn '+re.escape(f)+r'\s*(?:<[^>]*>)?\s*\(',source[p])
        if not m: raise ValueError('missing source reference '+f)
        refs.append({'file':p,'sha256':sha(source[p]),'line':source[p][:m.start()].count('\n')+1,'function':f})
    if family in ['regs','RAM','scan'] and ('collision' in name or 'nonempty' in name):
        p='crates/mprove/src/memshape256.rs'; f='delta_params' if 'collision' in name else 'nonempty_verify'
        m=re.search(r'\bfn '+f+r'\(',source[p]);refs.append({'file':p,'sha256':sha(source[p]),'line':source[p][:m.start()].count('\n')+1,'function':f})
    if family=='VS':
        p='crates/mspartan/src/lib.rs'
        for marker in ['impl ChallengeSource for mhash::Transcript', 'impl<S: ChallengeSource + ?Sized> msumcheck::ChallengeSource for ScBridge']:
            start=source[p].index(marker);refs.append({'file':p,'sha256':sha(source[p]),'line':source[p][:start].count('\n')+1,'function':marker})
    return refs

def audit(bundle,root):
    data=json.loads(read(bundle/'inputs.json')); source=input_sources(bundle,root,data)
    ps=source['crates/mpcs/src/params.rs']; S=const(ps,'QUERIES'); e=const(ps,'LOG_INV_RATE')
    adapter=source['crates/mspartan/src/lib.rs']
    if 'mhash::Transcript::challenge_field256(self, dom)' not in adapter or 'self.inner.challenge_field256(dom)' not in adapter: raise ValueError('active Spartan adapter support drift')
    manifest=json.loads(source['magnetar.json'])
    if type(manifest['parameters']['queries']) is not int: raise ValueError('invalid query type')
    if S!=manifest['parameters']['queries'] or F(str(manifest['parameters']['rate']))!=F(1,1<<e): raise ValueError('parameter drift')
    if manifest['security_bits']!=0 or manifest['security_bits_target']!=120: raise ValueError('established declaration drift')
    if not data.get('geometries'): raise ValueError('missing geometry cases')
    result=[]
    for geom in data['geometries']:
        n=integer(geom['log_t'],0,24); h=integer(geom['log_output'],0,20); a=integer(geom['a_rom'],1,30); ram=integer(geom['log_words_ram'],7,34)
        g=layout_geometry(source,a,n); m=g['log_m']; rows=[]
        rows += [make_row('VS.tau',degree=2*(n+m)),make_row('VS.outer',[3]*(n+m),count=2),make_row('VS.alpha',degree=1),make_row('VS.inner',[2]*m)]
        ms=source['crates/mprove/src/memwire256.rs']
        rows+=twist_rows('regs',const(ms,'REGS_A'),const(ms,'REGS_D'),n,2,True)
        rows+=twist_rows('RAM',const(ms,'RAM_A'),const(ms,'RAM_D'),n,1,False)
        rows+=twist_rows('scan',1,1,n,1,False)
        weights=tape_weight_rows(source,n,h,g['tape_alloc']); rows+=weights
        tds=tape_schedules(n,h,g['tape_alloc'])
        rows += [make_row('tape.sumcheck.'+label,ds) for label,ds in zip(['S1v','S1c','S1t','S2n','S3n','S4b','S4c','S6','S7'],tds)]
        rows += [make_row('state.final',[1]*n),make_row('state.continuity_weight',degree=n+(a+32).bit_length()),make_row('state.continuity_sc',[2]*n)]
        rows += [make_row('shift.weight',degree=n+6),make_row('shift.sc',[2]*21+[4]*n),make_row('store.sc',[2]*12+[8]*n)]
        lw=g['fetch_alloc']
        rows += [make_row('Shout.collision_address',degree=3*a,support=Q-2),make_row('Shout.collision_cycle',degree=n),make_row('Shout.collision_sc',[4]*n),
                 make_row('Shout.alpha0_batch',degree=1,support=Q-1,note='alpha0 nonzero, all other coefficients independent full support'),make_row('Shout.lookup_weight',degree=n),
                 make_row('Shout.lookup_sc',[2]*(n+a+lw))]
        # G mosaic: dyadic components; every aligned power-of-two placement fits iff volume fits.
        extra=[n+5]*4+[n+6,h+3,n+4,n+8,n+6,n+6]+[n+4]*h+[n+a]+[n+3]*6+[n+6]+[n+9]*6+[n+6]+[n+1]*2+[n+6]
        comp=g['segment_component_lens']+extra
        l=max(n+g['total_columns'].bit_length()-1,max(comp),(sum(1<<x for x in comp)-1).bit_length())
        openings=[pcs_price(l-7,S,e,'G'),pcs_price(max(a+lw,13)-7,S,e,'ROM'),pcs_price(ram-1,S,e,'RAM0')]
        for o in openings: rows+=o['rows']
        for row in rows:
            row['source_refs']=row_sources(row['id'],source)
            support=int(row['challenge_support']); embedded=(1<<128)-(Q-support)
            row['hypothetical_embedded_K_challenges']=exact(F(row['degree']*row['multiplicity'],embedded))
        subtotal=sum((value(r) for r in rows),F(0)); prox=sum((F(int(o['proximity']['numerator']),int(o['proximity']['denominator'])) for o in openings),F(0))
        missing=[{'id':u,'arithmetic_field':None,'challenge_support':None,'error':None} for u in UNRESOLVED]
        composed=compose(rows+missing,[r['id'] for r in rows]+UNRESOLVED,{u:False for u in UNRESOLVED})
        result.append({'geometry':geom,'derived_layout':g,'G_bit_cube_log':l, 'G_component_count':len(comp),'tape_weighting':exact(sum((value(r) for r in weights),F(0))), 'tape_weight_degree':sum(r['degree'] for r in weights),
                       'tape_sumcheck_degrees':[sum(x) for x in tds], 'tape_sumcheck_total':sum(map(sum,tds)),
                       'algebra_rows':rows,'algebra_subtotal_conditional':exact(subtotal), 'hypothetical_embedded_K_algebra':exact(sum((F(int(r['hypothetical_embedded_K_challenges']['numerator']),int(r['hypothetical_embedded_K_challenges']['denominator'])) for r in rows),F(0))), 'PCS_openings':openings,
                       'PCS_near_oracle_hypergeometric_union_conditional':exact(sum((F(int(o['conditional_near_oracle_hypergeometric_union']['numerator']),int(o['conditional_near_oracle_hypergeometric_union']['denominator'])) for o in openings),F(0))), 'PCS_proximity_union_conditional':exact(prox),'known_algebra_plus_proximity_conditional':exact(subtotal+prox),
                       'interactive_composition':composed,'unresolved_terms':missing,
                       'symbolic_bound':'epsilon_I <= algebra + query_union + epsilon_far + epsilon_binding + epsilon_prefix; construction and extraction premises must hold',
                       'full_support_vs_embedded_tape_weight':{'actual_F256':exact(sum((value(r) for r in weights),F(0))), 'hypothetical_embedded_F128':exact(F(sum(r['degree'] for r in weights),1<<128))}})
    controls=calibrate(source)
    return {'schema':'magnetar.security-ledger-d.v1','source_commit':data['source_commit'],'script_sha256':sha(read(Path(__file__))),
            'source_hashes':data['source_hashes'],'premises':data['premises'],'geometries':result,'controls':controls,
            'paper_target':{'scope':'per-round statistical configuration, not composed source AoK','per_level':exact(F((1<<e)+1,1<<(e+1))**S),'ten_partial_levels':exact(10*F((1<<e)+1,1<<(e+1))**S),
                            'minimum_queries_one_level':next(s for s in range(1,1000) if F((1<<e)+1,1<<(e+1))**s<=TARGET),
                            'minimum_queries_ten_levels':next(s for s in range(1,1000) if 10*F((1<<e)+1,1<<(e+1))**s<=TARGET)},
            'NI':{'status':'UNKNOWN','owner':'root','bound':'L_Theta(A, source, round_schedule)*epsilon_I + Delta_Theta(A, H, source); Theta/applicability/extractor unresolved',
                  'adversary_query_ceiling':None,'concrete_adversary_status':'NOT_SPECIFIED; no finite noninteractive security claim','scenarios':[{'regime':regime,'Q_H':'symbolic input','time_A':'symbolic input','instance_adaptivity':'unresolved','compiler_loss':'UNKNOWN','extractor_guarantee':'UNKNOWN','finite_bound':'UNKNOWN'} for regime in ['classical oracle adversary','quantum oracle adversary','multiple adaptive proofs under one preprocessing key']]},
            'established_bits':0,'target_bits':120,'complete_system_bound':'UNKNOWN','open_dispute':'c309bb08b9af'}

def calibrate(source):
    toy=[make_row('a',degree=1,support=16),make_row('b',[2,1],support=16)]
    good=compose(toy,['a','b'],{'fixed':True})
    if good['status']!='CONDITIONAL' or good['bound']!=exact(F(1,4)): raise ValueError('complete control')
    negatives=[]
    for label,bad,expected,premises in [
        ('missing_term',toy[:1],['a','b'],{'fixed':True}),
        ('missing_premise',toy,['a','b'],{'fixed':False}),
        ('missing_field',[dict(toy[0],arithmetic_field=None),toy[1]],['a','b'],{'fixed':True}),
        ('missing_support',[dict(toy[0],challenge_support=None),toy[1]],['a','b'],{'fixed':True}),
        ('missing_error',[dict(toy[0],error=None),toy[1]],['a','b'],{'fixed':True}),
        ('duplicate_term',toy+[toy[0]],['a','b'],{'fixed':True})]:
        if compose(bad,expected,premises)['status']!='UNKNOWN': raise ValueError('degraded accepted '+label)
        negatives.append(label)
    if [sum(x) for x in tape_schedules(20,20,7)] != [50,95,76,531,603,63,104,78,52]: raise ValueError('source schedule pin')
    for n in [0,6,12,20,24]:
        for h in [0,3,7,20]:
            got=sum(r['degree'] for r in tape_weight_rows(source,n,h,7))
            if got!=9*n+3*h+69: raise ValueError('tape dynamic geometry control')
    # Independent simple position fixture, not a canned verdict.
    if degrees([[[0,1],[1,2]],[[0,2]]],3)!=[1,2,1]: raise ValueError('degree control')
    if model([(0,6)],149,3)!=8*64*16+8*3*32+32+32: raise ValueError('full reveal clamp')
    if F(9,16)**148*10<=TARGET or F(9,16)**149*10>TARGET: raise ValueError('149 boundary')
    if pcs_price(36,149,3,'x')['dims']!=[(29,7),(24,5),(19,5),(14,5)]: raise ValueError('active terminal schedule')
    return {'complete_fixture_bound':exact(F(1,4)),'degraded_controls_UNKNOWN':negatives,'dynamic_tape_controls':20,'source_tape_degree_pin':1652,
            'full_reveal_clamp':'PASS','query_boundary':'148 fails union,149 passes','degree_position_control':'PASS'}

def main():
    ap=argparse.ArgumentParser(description=__doc__); ap.add_argument('--bundle',type=Path); ap.add_argument('--root',type=Path); ap.add_argument('--receipt',type=Path); ap.add_argument('--require-full',action='store_true')
    args=ap.parse_args(); bundle=args.bundle or Path(__file__).resolve().parents[1]/PREFIX
    try:
        out=audit(bundle,args.root)
        if args.receipt: args.receipt.write_text(json.dumps(out,separators=(',',':'),allow_nan=False)+'\n')
        p=out['paper_target']; print('paper_per_level_bits=%.12f; ten_level_bits=%.12f'%(p['per_level']['bits'],p['ten_partial_levels']['bits']))
        for g in out['geometries']:
            print('geometry='+json.dumps(g['geometry'],sort_keys=True)+'; tape_weight_degree='+str(g['tape_weight_degree'])+'; tape_sc='+str(g['tape_sumcheck_total'])+'; partial_levels='+str(sum(o['partial_levels'] for o in g['PCS_openings']))+'; interactive=UNKNOWN')
        print('Complete established security remains 0 bits; target 120 bits.')
        print('LEDGER_D_AUDIT_PASS; COMPLETE_SYSTEM_UNKNOWN; controls=complete/degraded/missing-field')
        return 1 if args.require_full else 0
    except (ValueError,KeyError,TypeError,OSError,IndexError) as ex:
        print('LEDGER_D_REJECT: '+str(ex),file=sys.stderr); return 2
if __name__=='__main__': sys.exit(main())
