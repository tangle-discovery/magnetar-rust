#!/usr/bin/env python3
"""Compile production-linked extraction and keep ECOUT authentication fail closed.

This is an evidence gate. --require-authentication exits 2 on current source.
Local matrix/host checks and register reductions never establish a PCS/NI claim.
"""
from collections import Counter
from copy import deepcopy
from fractions import Fraction
from pathlib import Path
import argparse, hashlib, json, os, platform, re, shutil, struct, subprocess, sys

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'artifacts/proof-size-d/ecout-field-ledger'
PRIOR='eeab4e3454f45019fcc68b04259174fda73e0e9b'
CONSUMER='fc8ca5477187638a8a49a6c2b8af8bffaadad3e5'
FIXED_READ='0d24c6263c8ac5f21033648100163287fb8858c9'
ROOT_ACTIVATION='7f403ca540e152127e816026129b9dec921f5fc9'
REPAIR=OUT/'repair-v1'
Q=1<<256
SOURCES=['crates/marith/src/'+x+'.rs' for x in ['s1','s2','trace','layout','cols','visa','r1cs']]+[
 'crates/mvm/src/'+x+'.rs' for x in ['micro','interp','virt','rom','abi']]+[
 'crates/mprove/src/'+x+'.rs' for x in ['memwire256','memshape256','memstages','c3','protocol3','pcs','pcs/total','budget']]+[
 'crates/mpcs/src/'+x+'.rs' for x in ['params','evalarg','evalarg/total','mosaic','ringswitch']]+[
 'crates/mhash/src/transcript.rs','crates/mspartan/src/virtual.rs','magnetar.json','gaps.json']
def digest(b):return hashlib.sha256(b).hexdigest()
def dump(name,x): (OUT/name).write_text(json.dumps(x,indent=2)+'\n')
def git(*argv):return subprocess.check_output(['git','-C',str(ROOT),*argv])
def fraction(x):return dict(numerator=str(x.numerator),denominator=str(x.denominator))
def rust_function(text,name):
    # Selected functions contain no brace literals or unbalanced braces in
    # comments. Validate the complete emitted slice against its source hash.
    m=re.search(r'(?m)^(?:pub(?:\([^)]*\))? )?fn '+name+r'\b',text);assert m,name
    start=text.index('{',m.end());i=start+1;depth=1
    while depth:
        depth+=(text[i]=='{')-(text[i]=='}');i+=1
    return text[m.start():i]
def extract_registry():
    mw=(ROOT/'crates/mprove/src/memwire256.rs').read_text();ms=(ROOT/'crates/mprove/src/memshape256.rs').read_text()
    items=[('crates/mprove/src/memwire256.rs',n,rust_function(mw,n)) for n in ['ph_expand','ph_j','i2_inst_v','i3_inst_v','i1_inst_v','bitbind_inst_v']]
    items.append(('crates/mprove/src/memshape256.rs','round_degree',rust_function(ms,'round_degree')))
    wrappers=[]
    for name,start,signature in [('onehot_verify','    let ph0 =','fn onehot_spec(n: usize, proof: &OnehotSc) -> SumcheckInstance'),('nonempty_verify','    let inst =','fn nonempty_spec(w: usize, n: usize) -> SumcheckInstance')]:
        f=rust_function(ms,name);snippet=f[f.index(start):f.index('    let got =')]
        items.append(('crates/mprove/src/memshape256.rs',name+'::instance',snippet))
        wrappers.append(signature+' {\n    let rho=vec![K::ZERO;n];\n'+snippet+'    inst\n}')
    generated='// Exact source extraction; values of random rho do not affect degree support.\n'+'\n\n'.join(t for p,n,t in items[:7])+ '\n\n'+'\n\n'.join(wrappers)+'\n'
    (OUT/'source-registry.rs').write_text(generated)
    dump('source-extraction.json',dict(items=[dict(path=p,selector=n,sha256=digest(t.encode()),slice=t) for p,n,t in items],generated_sha256=digest(generated.encode()),scope='actual verifier factor supports and degree function; no manually recited degree schedule'))
def extract_repair_sources():
    REPAIR.mkdir(parents=True,exist_ok=True);(REPAIR/'source').mkdir(exist_ok=True)
    sources={}
    for p in ['crates/marith/src/ecout_constraints.rs','crates/mprove/src/ecout_third_read.rs']:
        b=git('show',FIXED_READ+':'+p);sources[p]=dict(sha256=digest(b),bytes=len(b))
        (REPAIR/'source'/Path(p).name).write_bytes(b)
    original=(REPAIR/'source/ecout_third_read.rs').read_text()
    body='\n'.join('//'+l[3:] if l.startswith('//!') else l for l in original.splitlines())+'\n'
    (REPAIR/'source-read.rs').write_text(body)
    prove=rust_function(original,'prove');verify=rust_function(original,'verify')
    initializer=next(l for l in prove.splitlines() if 'let mut factors:' in l)
    product=prove[prove.index('    let pos: Vec<_>'):prove.index('    let mut recorder =')]
    caps=re.search(r'&vec!\[(\d+); n\]',verify).group(0)[1:]
    generated='pub fn audit_source_product(n:usize)->Vec<CFactor>{\n    let t=1usize<<n;\n'+initializer+'\n'+product+'    product\n}\n'+'pub fn audit_source_caps(n:usize)->Vec<usize>{'+caps+'}\n'
    (REPAIR/'source-factors.rs').write_text(generated)
    (REPAIR/'source-binding.json').write_text(json.dumps(dict(source=FIXED_READ,original_sources=sources,derived_body_doc_change_only=True,factor_initializer=initializer,factor_constructor=product,verifier_caps_expression=caps,generated_factor_sha256=digest(generated.encode())),indent=2)+'\n')

def validate_repair(data):
    summary=next(r for r in data if r['type']=='repair_summary')
    assert summary['cryptographic_gate']=='REJECT_UNINTEGRATED'
    assert (summary['added_rows'],summary['leaves'],summary['new_read_ports'],summary['new_columns'],summary['new_trace_rows'])==(61,67,0,0,0)
    leaves=[r for r in data if r['type']=='repair_leaf'];assert [r['occurrence'] for r in leaves]==list(range(67))
    paths=[r for r in data if r['type']=='repair_a1_path'];assert [r['bit'] for r in paths]==list(range(64))
    for p in paths:
        assert p['fixed_read_occurrence']==p['bit'] and p['register']==11 and p['initial_value']==0
        assert p['CPU_rows'] and leaves[p['bit']]['component'] in leaves[p['bit']]['code_length_candidates']
    rows=[r for r in data if r['type']=='repair_row'];assert len(rows)==61
    assert Counter(r['name'] for r in rows)=={'ecout.full.high_zero':60,'ecout.full.range_1_8':1}
    ds=next(r for r in data if r['type']=='repair_degree_support')
    assert ds['arithmetic_field']=='GF(2^256)' and ds['factor_degrees']==ds['verifier_caps']
    assert len(ds['verifier_caps'])==summary['log_t']==ds['cycle_coordinates']
    assert ds['bit_coordinates']==6 and all(type(d)==int and d>0 for d in ds['verifier_caps'])
    geom=next(r for r in data if r['type']=='repair_CPU_geometry')
    assert geom['after_rows']-geom['before_rows']==61 and geom['before_log_m']==geom['after_log_m']
    return summary,ds

def repair_audit_driver(binary,rlibs,rustc,require):
    image,want,retired=fixture();(OUT/'fixture.elf').write_bytes(image)
    dump('input-images.json',dict(elf_hex=image.hex(),elf_sha256=digest(image),seed_hex=bytes(range(32)).hex(),expected_output_hex=want.hex(),retired=retired,scope='source/geometry audit; no VM proof or reduction proof generated'))
    raw=run([binary,OUT/'fixture.elf','--repair-ledger'],'native')
    data=[json.loads(l) for l in raw.decode().splitlines() if l.startswith('{')]
    summary,ds=validate_repair(data);assert summary['retired']==retired and summary['out_bytes']==len(want)
    delta=Fraction(ds['cycle_coordinates']+ds['bit_coordinates']+sum(ds['verifier_caps']),Q)
    controls=[]
    for typ in ['repair_row','repair_leaf','repair_a1_path','repair_degree_support','repair_CPU_geometry']:
        bad=deepcopy(data);bad.pop(next(i for i,r in enumerate(bad) if r['type']==typ))
        try:validate_repair(bad)
        except (AssertionError,StopIteration):controls.append('missing-'+typ)
        else:raise AssertionError('incomplete repair evidence accepted')
    old=json.loads(git('show','5166d07feb88803cb10c2511401086c245bba683:artifacts/proof-size-d/ecout-field-ledger/current-joint-ledger.json'))
    geometries=[]
    for i,g in enumerate(old['geometries']):
        v=g['geometry'];gr=[json.loads(l) for l in run([binary,'--repair-geometry',v['a_rom'],v['log_t'],v['log_output'],v['log_words_ram']-1],f'geometry-{i}').decode().splitlines() if l.startswith('{')]
        cpu=next(r for r in gr if r['type']=='repair_CPU_geometry')
        assert cpu['after_rows']-cpu['before_rows']==61 and cpu['before_log_m']==cpu['after_log_m']
        pcs=[r for r in gr if r['type']!='repair_CPU_geometry']
        assert pcs==g['actual_native_geometry'],'new-column/PCS geometry drift'
        nn=v['log_t'];local_delta=Fraction(nn+ds['bit_coordinates']+nn*ds['verifier_caps'][0],Q)
        accounted=Fraction(int(g['current_known_local_algebra']['numerator']),int(g['current_known_local_algebra']['denominator']))
        geometries.append(dict(geometry=v,actual=gr,fixed_read_error_if_activated=fraction(local_delta),prior_accounted_local=fraction(accounted),accounted_local_if_same_joint_batch=fraction(accounted+local_delta),new_independent_batch_error_added=0,PCS_query_delta_if_same_existing_layout=0,terminal_geometry_delta=0,condition='all67 explicit indices enter the SAME existing prebound Mosaic batch; no activation asserted',complete_bound=None))
    activation=[]
    for p in ['crates/marith/src/s1.rs','crates/marith/src/lib.rs','crates/mprove/src/c3.rs','crates/mprove/src/lib.rs','crates/mprove/src/pcs.rs','crates/mprove/src/pcs/total.rs']:
        b=git('show',ROOT_ACTIVATION+':'+p);s=b.decode()
        activation.append(dict(path=p,source=ROOT_ACTIVATION,sha256=digest(b),ecout_occurrences=[dict(line=i+1,text=l) for i,l in enumerate(s.splitlines()) if 'ecout' in l.lower()]))
    assert all(not r['ecout_occurrences'] for r in activation),'root source changed: inspect real hooks'
    unsafe=rust_function(git('show',ROOT_ACTIVATION+':crates/mprove/src/pcs.rs').decode(),'stage_claim_to_component')
    assert '.position(' in unsafe
    dump('activation.json',dict(root_source=ROOT_ACTIVATION,sources=activation,canonical_s1_hook=False,C3_section=False,explicit_index_adapter=False,first_match_mapper=unsafe,cryptographic_gate='REJECT_UNINTEGRATED'))
    dump('ledger.json',dict(source=FIXED_READ,summary=summary,degree_support=ds,conditional_reduction_error=fraction(delta),conditional_symbolic='(5n+6)/q from n cycle coordinates +6 bit-batch coordinates +n degree4 history rounds',support=str(Q),nonsumcheck_collision_exclusions='no q-2 sampler added; existing Regs one-hotness charges unchanged',native_geometry_cases=geometries,guarded_range='61 additional rows inside existing VS, same log_m in measured geometry cases; no separate local batch is charged',leaf_inventory='64 CPU a1 column claims at r; two write-address chunk claims at fixed11 selectors and rho; one IncRegs claim at q||rho. Public LT final exact and contributes no leaf.',root_activation='OPEN',hypothetical_p3_delta_applied=False,expanded_row_delta_applied=False,full_Tape_bridge='Consumer12-owned, not implemented or priced here',static_full_mode='Root architecture34f75f3c is separate; no implementation source supplied here. Old fully revealed static row miss0 is retained; packing/basis/root/MLE/reduction/NI/extraction remain obligations.',full_system=0,target=120,complete_interactive_bound=None,NI=None,dispute='c309bb08b9af OPEN'))
    peer=json.loads(git('show','9239b91d73af5dbf1180e9488e19ae55485ed44a:artifacts/proof-size-d/tape-consumer/endpoint-audit/ecout-repair/deep-receipt.json'))
    dump('inherited-peer.json',dict(scope='retained only; suite not rerun',receipt_source='9239b91d73af5dbf1180e9488e19ae55485ed44a',peer=peer,parent_qfold_source='50a9c2720f89573d34f95ad7d8fc6b37e9667003',parent_qfold=dict(cases=421,rounds=1051,altered_comparisons=3265,status='parent steer receipt; not rerun')))
    compiler=run([rustc,'-vV'],'rustc').decode();hw=run(['lscpu'],'hardware').decode()
    dump('receipt.json',dict(kind='evidence',source_parent=git('rev-parse','HEAD').decode().strip(),bench_sources={p:digest((ROOT/p).read_bytes()) for p in ['benches/ecout-field-ledger.rs','benches/ecout-field-ledger.py']},repair_sources=json.loads((OUT/'source-binding.json').read_text()),binary_sha256=digest(binary.read_bytes()),compiler=compiler,rlibs=rlibs,hardware=hw,cpu_max=Path('/sys/fs/cgroup/cpu.max').read_text(),native_casecounts=dict(range_rows=61,a1_paths=64,explicit_G_leaves=67,existing_write_components=2,existing_increment_components=1,geometry_cases=len(geometries),evidence_controls=len(controls),new_cryptographic_proofs=0),controls_rejected=controls,summary=summary,cryptographic_gate='REJECT_UNINTEGRATED',source_read_proof_scope='No prove/verify/Mosaic/PCS proof call executed; source factor and leaf-occurrence extraction only',performance=None))
    print(f'ECOUT_FIXED_READ_LEDGER_PASS rows61 bits64 leaves67 geometries{len(geometries)}; delta=(5n+6)/q CONDITIONAL; activation=OPEN; full_system=0/120')
    if require:
        print('ECOUT_AUTHENTICATION_REQUIRED_REJECT: canonical s1/C3 section/explicit-index common PCS integration absent');return 2
    return 0
def run(argv,log,cwd=ROOT):
    argv=list(map(str,argv)); env=dict(os.environ,RUSTC_WRAPPER='',MAGNETAR_THREADS='2')
    p=subprocess.run(argv,cwd=cwd,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
    (OUT/(log+'.stdout')).write_bytes(p.stdout);(OUT/(log+'.stderr')).write_bytes(p.stderr)
    commands.append(dict(argv=argv,cwd=str(cwd),exit=p.returncode,stdout=log+'.stdout',stderr=log+'.stderr'))
    dump('commands.json',commands)
    if p.returncode:raise RuntimeError(f'{log}: exit {p.returncode}; see retained stderr')
    return p.stdout
def elf(words):
    code=b''.join(struct.pack('<I',w) for w in words)
    h=bytearray(120);h[:16]=b'\x7fELF\x02\x01\x01'+bytes(9)
    struct.pack_into('<HHIQQQIHHHHHH',h,16,2,243,1,0x10000,64,0,0,64,56,1,0,0,0)
    struct.pack_into('<IIQQQQQQ',h,64,1,5,120,0x10000,0x10000,len(code),len(code),4)
    return bytes(h)+code
def setr(words,rd,value):words.append(((value&4095)<<20)|(rd<<7)|0x13)
def call(words,kind):setr(words,17,kind);words.append(0x73)
def fixture():
    w=[];want=bytearray();seed=bytes(range(32));call(w,1)
    for off in [8,0,31,32,-1,8]:
        setr(w,10,off);call(w,2);setr(w,11,8);call(w,3)
        want+=(seed[off:off+8] if 0<=off<32 else b'').ljust(8,b'\0')
    for n in range(1,9):
        setr(w,10,0x321+n);setr(w,11,n);call(w,3)
        want+=(0x321+n).to_bytes(8,'little')[:n]
    setr(w,10,0);call(w,93)
    return elf(w),bytes(want),len(w)
def validate(data):
    summaries=[r for r in data if r['type']=='summary']; assert len(summaries)==1
    s=summaries[0]; cols=next(r for r in data if r['type']=='columns')
    rows=[r for r in data if r['type']=='matrix_row']
    assert Counter(r['relation'] for r in rows)=={'s1':s['s1_rows'],'s2':s['s2_rows']}
    assert len({(r['relation'],r['id']) for r in rows})==len(rows)
    bits=[r for r in data if r['type']=='a1_bit'];assert [r['bit'] for r in bits]==list(range(64))
    for r in bits:
        assert r['column']==cols['a1']+r['bit']
        for rel in ['s1','s2']:
            ids=[m['id'] for m in rows if m['relation']==rel and any(c==r['column'] for side in ['a','b','c'] for c,k in m[side] if int(k,16))]
            assert ids==r[rel+'_rows'],'matrix incidence differs'
    leaves=[r for r in data if r['type']=='register_leaf']; lifts=[r for r in data if r['type']=='register_G_lift']
    assert len(leaves)==len(lifts)==s['register_leaves']
    assert [r['occurrence'] for r in leaves]==[r['occurrence'] for r in lifts]==list(range(s['register_leaves']))
    for a,b in zip(leaves,lifts):
        assert a['code']==b['code'] and len(a['point'])==b['local_vars'] and b['suffix_len']+b['local_vars']==b['G_vars']
    for family,width in [('EC_A1',64),('Tape128',128)]:
        maps=[r for r in data if r['type']=='CPU_G_column' and r['family']==family]
        assert [r['bit'] for r in maps]==list(range(width))
        assert all(r['local_vars']+r['suffix_len']==r['G_vars'] for r in maps)
    assert any(r['type']=='parameter_control' and r['p']==3 and r['rejected'] and r['reason']=='unsupported Twist geometry' for r in data)
    sc=[r for r in data if r['type']=='register_sumcheck'];assert len(sc)==21
    for r in sc:
        assert r['arithmetic_field']=='GF(2^256)'
        ds=r['verifier_degree_caps'];honest=r['honest_coefficient_degrees']
        assert len(ds)==len(honest) and all(type(d)==int and d>=0 for d in ds)
        assert all(type(x)==int and 0<=x<=d for x,d in zip(honest,ds))
    ns=[r for r in data if r['type']=='register_nonSC']
    assert {r['name'] for r in ns}=={'prior_weights','collision_address','collision_cycle','nonempty_cycle','bitbind_cycle','bitbind_independent_gamma'} and len(ns)==6
    for r in ns:
        assert r['arithmetic_field']=='GF(2^256)' and type(r['degree'])==int and r['degree']>=0
        assert type(r['multiplicity'])==int and r['multiplicity']>0 and r['support_delta'] in [0,2]
    assert s['cryptographic_gate']=='OPEN'
    return s,bits,rows,leaves
def source_occurrences():
    needles=['EC_A1','tape.len','tape.byte','tape.zero','tape.valid','ecall.window','ecall.zero','p > 2',
      'StageClaim {','claims.push(','challenge_field256','challenge_vec(','sample_point(',
      'sample_collision','onehot_verify','params_for_log_len(','params_for_log_len_lagrange(',
      'crate::pcs::total::verify','let gamma','let alpha','let lambda','LigeritoProver::with_matrix',
      'prior_codes','AUX_EQM','AUX_LH','proof.d4','stage_extra_lens','consumer_for_seg',
      'retired','off >= 32','off < 32','wrapping_add','TAPE','Tape =>','log_words_ram']
    found=[]
    for path in SOURCES:
        for line,text in enumerate((ROOT/path).read_text().splitlines(),1):
            matches=[n for n in needles if n in text]
            if matches:found.append(dict(path=path,line=line,source=text,needles=matches))
    return found
commands=[]
def main():
    global OUT
    ap=argparse.ArgumentParser();ap.add_argument('--skip-build',action='store_true');ap.add_argument('--require-authentication',action='store_true');ap.add_argument('--repair-only',action='store_true');args=ap.parse_args()
    if args.repair_only:OUT=REPAIR
    OUT.mkdir(parents=True,exist_ok=True)
    extract_registry()
    extract_repair_sources()
    rustc=shutil.which('rustc') or '/opt/cache/cargo/bin/rustc';cargo=shutil.which('cargo') or str(Path(rustc).with_name('cargo'))
    if not args.skip_build:run([cargo,'build','--release','--offline','--locked','-p','mprove'],'build')
    argv=[rustc,'--edition=2021','-C','opt-level=3','-C','panic=abort',ROOT/'benches/ecout-field-ledger.rs','-L','dependency='+str(ROOT/'target/release/deps'),'-o',OUT/'native.bin']
    rlibs={}
    for lib in ['marith','mvm','mprove','mfield','mhash','mpcs','mpoly','msumcheck','mspartan']:
        files=list((ROOT/'target/release/deps').glob('lib'+lib+'-*.rlib'));assert len(files)==1
        argv+=['--extern',lib+'='+str(files[0])];rlibs[lib]=digest(files[0].read_bytes())
    run(argv,'native-build')
    if args.repair_only:return repair_audit_driver(OUT/'native.bin',rlibs,rustc,args.require_authentication)
    image,want,retired=fixture();(OUT/'fixture.elf').write_bytes(image);(OUT/'seed.bin').write_bytes(bytes(range(32)))
    dump('input-images.json',dict(elf_hex=image.hex(),seed_hex=bytes(range(32)).hex(),expected_output_hex=want.hex(),expected_retired=retired,requested_retired_ceiling=256,virtual_cap=4096))
    raw=run([OUT/'native.bin',OUT/'fixture.elf'],'native')
    data=[json.loads(l) for l in raw.decode().splitlines() if l.startswith('{')]
    summary,bits,rows,leaves=validate(data)
    assert summary['retired']==retired and summary['output_hex']==want.hex()
    # Calibrate the EVIDENCE validator; no synthetic fixture can close the
    # authentication gate or stand in for a cryptographic rejection.
    controls=[]
    for name,typ in [('missing-a1-bit','a1_bit'),('missing-matrix-row','matrix_row'),('missing-register-leaf','register_leaf'),('missing-G-lift','register_G_lift'),('missing-p3-control','parameter_control'),('missing-sumcheck','register_sumcheck'),('missing-nonSC','register_nonSC')]:
        bad=deepcopy(data);bad.pop(next(i for i,r in enumerate(bad) if r['type']==typ))
        try:validate(bad)
        except (AssertionError,StopIteration):controls.append(name)
        else:raise AssertionError('degraded evidence accepted '+name)
    for family in ['EC_A1','Tape128']:
        bad=deepcopy(data);bad.pop(next(i for i,r in enumerate(bad) if r['type']=='CPU_G_column' and r['family']==family))
        try:validate(bad)
        except AssertionError:controls.append('missing-'+family+'-G-column')
        else:raise AssertionError('degraded CPU placement accepted')
    for name,key,value,typ in [('wrong-field','arithmetic_field','GF(2^128)','register_sumcheck'),('wrong-degree','verifier_degree_caps',[],'register_sumcheck'),('wrong-support','support_delta',128,'register_nonSC')]:
        bad=deepcopy(data);next(r for r in bad if r['type']==typ)[key]=value
        try:validate(bad)
        except AssertionError:controls.append(name)
        else:raise AssertionError('degraded arithmetic accepted')
    semantic=[]
    def execute(name,w,expect,cap=256):
        path=OUT/(name+'.elf');path.write_bytes(elf(w))
        got=json.loads(run([OUT/'native.bin',path,'--execute',str(cap)],name))
        assert got['outcome']==expect,(name,got)
        semantic.append(dict(name=name,expected=expect,actual=got,elf_sha256=digest(path.read_bytes()),ceiling=cap))
    execute('honest-random-access',list(struct.unpack('<'+'I'*retired,image[120:])),'halted')
    w=[];setr(w,10,0);call(w,93);execute('strict-retired-cap',w,'not_halted',len(w)-1)
    for n in [0,9,-1]:
        w=[];setr(w,10,1);setr(w,11,n);call(w,3);execute('fault-length-'+str(n),w,'fault')
    for bit in [4,32,63]:
        w=[];setr(w,11,1);w.append((bit<<20)|(11<<15)|(1<<12)|(11<<7)|0x13);setr(w,10,1);call(w,3)
        execute('fault-high-length-bit-'+str(bit),w,'fault')
    w=[];setr(w,10,1);call(w,93);execute('fault-nonzero-exit',w,'fault')
    w=[];call(w,4);execute('fault-unknown-ecall',w,'fault')
    dump('semantic-controls.json',semantic)
    native_sc=[r for r in data if r['type']=='register_sumcheck']
    nonsc=[r for r in data if r['type']=='register_nonSC']
    cap_degree=sum(sum(r['verifier_degree_caps']) for r in native_sc)
    nonsc_price=sum((Fraction(r['degree']*r['multiplicity'],Q-r['support_delta']) for r in nonsc),Fraction())
    dump('register-schedules.json',dict(scope='actual verifier caps from exact extracted source, distinct from honest coefficient lengths; not whole-system bound',sumchecks=native_sc,degree_sum=cap_degree,honest_coefficient_degree_sum=sum(sum(r['honest_coefficient_degrees']) for r in native_sc),non_sumcheck_rows=nonsc,conditional_register_subtotal=fraction(Fraction(cap_degree,Q)+nonsc_price),challenge_support=str(Q),support_premise='ideal fresh independent public coins and polynomials fixed before corresponding challenge; conditional source/knowledge composition; transcript application owned by root'))
    low=[r['bit'] for r in bits if r['s1_rows'] or r['s2_rows']]
    # Freeze this diagnostic's expected status. A source repair requires a new
    # reviewed adapter graph. Presence of a variable name/row never earns PASS.
    assert low==list(range(4)) and all(not r['s2_rows'] for r in bits)
    assert all(next(m for m in rows if m['id']==r['s1_rows'][0])['name']=='tape.len' for r in bits[:4])
    placements={r['bit']:r for r in data if r['type']=='CPU_G_column' and r['family']=='EC_A1'}
    missing=[dict(bit=r['bit'],authenticated_register_prestate_path=None,full_width_range_path=None,committed_Alu_placement=placements[r['bit']],incidence=r) for r in bits]
    counts=Counter(r['name'] for r in rows)
    dump('CPU-G-columns.json',[r for r in data if r['type']=='CPU_G_column'])
    dump('required-links.json',dict(status='OPEN; no host check or hypothetical predicate is accepted as cryptographic evidence',
      actual=dict(register_claim_occurrences=len(leaves),register_G_lifts=len(leaves),EC_A1_direct_G_columns=64,Tape_G_columns=128,new_repair_local_predicates_implemented=0,new_read_adapter_claims_implemented=0),
      a1=dict(required='all64 bits equal authenticated architectural register11 BEFORE the ECALL write; full-width unsigned 1<=a1<=8',current='EC_A1 is committed in Alu but only low4 enter tape.len; no authenticated-register equality',row_path='crates/marith/src/s1.rs::tape.len',range_path=None,read_adapter_path=None),
      tape=dict(required='consume complete incoming Tape69/alloc128 claim at its actual producer point: bytes64, len4, valid1, padding59=0',current_D4='two same-value byte-block claims on AUX_PB8 and Tape at column high coordinates zero; this alone does not consume len/valid/padding',new_consumer=None),
      affine=dict(required='reconstruct each affine match as 1+rho_qk+A_final at the SAME final t,j point; A_final forwarded into common early G',current_new_consumer=None),
      input=dict(required='32-byte random access with repeated/backward offsets; range check unsigned64 offset BEFORE addition; preserve current off-read ECIN equations',actual_s1_window_rows=counts['ecall.window']+counts['ecall.window0']+counts['ecall.zero'],new_mask_bridge=None),
      counter=dict(required='sequential outputs, 21-bit integer counters, carry/no-wrap, exact initial0/final output length, inactive/halted row masking',successor_leaf_occurrences_if_added=42,boundary_leaf_occurrences_if_added=42,new_source_bound_predicates=None),
      register_and_CPU=dict(required='same authenticated W, ROM decode, ECALL selector, a0/a1/result aliases; full32bit HarvardABI and exact retired ceiling/faults',new_bridge=None),
      composition=dict(required='every adapter/local/register/CPU leaf has unique code, exact point, source evaluation, deterministic early G identity and one actual residual route into joint PCS',actual_current_register_leaf_file='native.stdout',new_repair_complete_inventory=None),
      regimes=dict(p3='fixed-n hypothetical only; source rejects parameter3',p2_expansion='actual expanded row count, ROM, bridges, matrices and every affected reduction/PCS must be measured from final implementation; no p3 delta is added')))
    counts=Counter(r['name'] for r in rows)
    dump('a1-paths.json',dict(all_64_bits=missing,current_referenced_bits=low,unreferenced_bits=list(range(4,64)),full_a1_authenticated=False,full_width_range_1_8=False,cryptographic_gate='OPEN',host_validation_closes_gate=False,
      current_output_constraints={k:v for k,v in counts.items() if k.startswith(('tape.','tapeoh.','ecall.window','ecall.zero'))},
      output_range_missing='No enforced membership sum(TAPEOH)=emit3 and no EC_A1 high-zero/authenticated-register equality in these matrices. Decode and masked bytes alone do not prove full-width 1..8.'))
    dump('source-occurrences.json',source_occurrences())
    inherited=[]
    for path in git('ls-tree','-r','--name-only',PRIOR,'--','artifacts/proof-size-d/tape-qfold','benches/tape-publicio-qfold.rs').decode().splitlines():
        b=git('show',PRIOR+':'+path);inherited.append(dict(path=path,bytes=len(b),sha256=digest(b)))
    old=json.loads(git('show',PRIOR+':artifacts/proof-size-d/tape-qfold/ledger-receipt.json'))
    continuity={}
    for p,h in old['root_source_sha256'].items():
        before=git('show',old['actual_root_source']+':'+p)
        assert digest(before)==h and (ROOT/p).read_bytes()==before,'retained ledger source changed: '+p
        continuity[p]=h
    dump('source-continuity.json',dict(reference=old['actual_root_source'],checked_whole_files=continuity,scope='exact retained current-joint algebra, not a completed construction or security certificate'))
    current_joint=[]
    for i,g in enumerate(old['current_joint_geometries']):
        v=g['geometry'];rawg=run([OUT/'native.bin','--geometry',v['a_rom'],v['log_t'],v['log_output'],v['log_words_ram']-1],f'geometry-{i}')
        gr=[json.loads(x) for x in rawg.decode().splitlines() if x.startswith('{')]
        tops=[r for r in gr if r['type']=='joint_top'];terminal=next(r for r in gr if r['type']=='joint_terminal')
        topcounts=[min(t['queries'],1<<(t['dims'][0][0]+t['log_inv_rate'])) for t in tops]
        terminalcounts=[min(terminal['queries'],1<<(mu+terminal['log_inv_rate'])) for mu,nu in terminal['dims']]
        # Source's joint geometry uses terminal packed log H+1. This relation
        # is authenticated by the exact whole-file comparison above.
        H=sum(terminal['dims'][0])-1
        freshrows=[('joint.top.alpha_powers',sum(s-1 for s in topcounts)),
          ('joint.top.lambda_glue',len(tops)),('joint.independent_gamma_batch',1),
          ('joint.sumcheck',2*H),('shared_terminal.sumcheck',2*terminal['dims'][0][0]),
          ('shared_terminal.alpha_powers',sum(s-1 for s in terminalcounts)),
          ('shared_terminal.lambda_beta_glue',len(terminalcounts))]
        assert [(x['id'],x['degree']) for x in g['current_joint_local_rows']]==freshrows
        assert terminal['dims']==g['shared_terminal_dims'] and H==g['joint_H_log']
        partial=sum(s<(1<<(t['dims'][0][0]+t['log_inv_rate'])) for s,t in zip(topcounts,tops))
        partial+=sum(s<(1<<(mu+terminal['log_inv_rate'])) for s,(mu,nu) in zip(terminalcounts,terminal['dims']))
        assert partial==g['query_partial_levels']==terminal['partial_levels_total']
        retained=Fraction(int(g['retained_algebra']['numerator']),int(g['retained_algebra']['denominator']))
        algebra=retained+sum((Fraction(d,Q) for name,d in freshrows),Fraction())
        assert fraction(algebra)==g['current_known_local_algebra']
        assert fraction(partial*Fraction(9,16)**149)==g['conditional_query_union']
        current_joint.append(dict(geometry=v,actual_native_geometry=gr,current_known_local_algebra=fraction(algebra),query_partial_levels=partial,conditional_query_union=fraction(partial*Fraction(9,16)**149),new_joint_rows=[dict(id=name,degree=d,support=str(Q)) for name,d in freshrows],retained_nonPCS_Mosaic_ring_scope='source identical; all prior exclusions remain',complete_interactive_bound=None))
    dump('current-joint-ledger.json',dict(geometries=current_joint,source_continuity='source-continuity.json',full_system=0,target=120))
    dump('inherited-evidence.json',dict(source=PRIOR,native_sandbox='sandbox-6d446924fa27',files=inherited,
      frozen_tape=old['old_tape_frozen_comparator'],obsolete_lookup338=old['old_338_design_lookup'],prior_unknown=old['unknown_obligations'],
      q_kernel='actual degree2 per q coordinate; all exact q-fold evidence preserved at immutable source; no rerun/no speed or byte claim',
      optimized_tape=dict(source=['61bb34e1','b776cd79'],receipt='7a3b293b',polynomials='unchanged',e16_proof_bytes=957404,measurement='inherited root receipt; not remeasured')))
    dump('scenario-ledger.json',dict(current_source=git('rev-parse','HEAD').decode().strip(),actual=summary,
      hypothetical_fixed_n_p3=dict(status='NOT IMPLEMENTED; current verifier rejects p3 parameter',additional_stage_claim_occurrences=14,local_separate_predicates=125,local_forwarded_unrolled_evaluations=137,delta='(29n+67)/q+18/(q-2) for register extrapolation ONLY; excludes read adapter and local range/bind block',complete_price=None),
      hypothetical_expanded_rows_p2=dict(status='NO REPAIR AVAILABLE AT INSPECTED ENDPOINT',consumer_ref=CONSUMER,expanded_trace_rows=None,expanded_rom_rows=None,delta=None,required='Re-execute expansion to obtain n/a_rom; rebuild FULL matrices, bridges, all stage leaves, early G geometry and actual joint PCS. Never add p3 delta to p2 expansion.'),
      supports=dict(general=str(Q),collision=str(Q-2),shout_alpha0=str(Q-1),row_queries='distinct unbiased integer indices in actual 2^(mu+3) domain; not field draws'),
      exclusions=['ECOUT authentication/full-width range','CPU aliases and mask/counter constraints to common G','all local auxiliary and forwarded leaves rooted before independent batch','full Tape69/alloc128 producer-point consumption including length/valid/zero padding','affine match rebuilt from same A final at same point rooted in common G','multi-oracle far/proximity and terminal knowledge extraction','Merkle binding/extraction','adaptive prefix and interactive composition','root NI/compiler/extractor applicability','ABI32vsproof30','all 14 required gaps including correctness-stream-copy'],
      paper_per_round=dict(queries=149,rate='1/8',single_partial=fraction(Fraction(9,16)**149),ten_partial=fraction(10*Fraction(9,16)**149)),
      interactive_bound=None,noninteractive_bound=None,established_bits=0,target_bits=120,dispute='c309bb08b9af OPEN',RC5='b8dc4a934c62acc9bc0d963743b202cfc35027ef NOT SOLVED; Keccak4096 not halted, retired4096 virtualcap16777216; metrics unmeasured'))
    source_hashes={p:digest((ROOT/p).read_bytes()) for p in SOURCES+['benches/ecout-field-ledger.rs','benches/ecout-field-ledger.py']}
    canonical=json.loads((OUT/'mounts/inputs/claims.json').read_text())
    required={c['id'] for c in canonical['claims'] if c['required']}
    declared=json.loads((ROOT/'gaps.json').read_text())
    affected=sorted({c for g in declared for c in g['claims']} & required)
    assert len(affected)==14 and 'correctness-stream-copy' in affected
    dump('required-claims.json',dict(required_affected_claims=affected,count=len(affected),all_current_gaps_preserved=declared,complete_system_bound=None))
    compiler=run([rustc,'-vV'],'rustc').decode();hw=run(['lscpu'],'hardware').decode()
    dump('receipt.json',dict(kind='evidence',source_commit=git('rev-parse','HEAD').decode().strip(),configured_branch=git('branch','--show-current').decode().strip(),original_native_sandbox='sandbox-6d446924fa27',source_sha256=source_hashes,native_binary_sha256=digest((OUT/'native.bin').read_bytes()),native_elf_machine=struct.unpack_from('<H',(OUT/'native.bin').read_bytes(),18)[0],rlibs=rlibs,compiler=compiler,hardware=hw,platform=platform.platform(),cpu_max=Path('/sys/fs/cgroup/cpu.max').read_text(),summary=summary,
      native_casecounts=dict(a1_bits=64,matrix_rows=len(rows),register_leaf_occurrences=len(leaves),register_G_lifts=len(leaves),CPU_G_columns=192,register_sumchecks=len(native_sc),unsupported_p3_controls=1,semantic_host_cases=len(semantic),evidence_degradation_controls=len(controls),native_geometry_cases=len(current_joint)),evidence_controls_rejected=controls,cryptographic_gate='OPEN',performance_measurements=None,proof_bytes_measured=None))
    print(f'ECOUT_FIELD_LEDGER_EXTRACTION_PASS a1_bits=64 current_bound_bits=0 register_leaves={len(leaves)} semantic_host_cases={len(semantic)} evidence_controls={len(controls)}; cryptographic_gate=OPEN; full_system=0/120')
    if args.require_authentication:
        print('ECOUT_AUTHENTICATION_REQUIRED_REJECT: full a1 prestate/range and source-bound repair absent');return 2
    return 0
if __name__=='__main__':
    try:sys.exit(main())
    except Exception as e:
        OUT.mkdir(parents=True,exist_ok=True);dump('process-error.json',dict(error=repr(e),next_route='Inspect retained command stderr, repair disjoint diagnostic, rerun; no construction gate relaxation'))
        raise
