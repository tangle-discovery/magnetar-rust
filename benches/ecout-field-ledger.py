#!/usr/bin/env python3
"""Compile production-linked extraction and keep ECOUT authentication fail closed.

This is an evidence gate. --require-authentication exits 2 on current source.
Local matrix/host checks and register reductions never establish a PCS/NI claim.
"""
from collections import Counter
from copy import deepcopy
from fractions import Fraction
from pathlib import Path
import argparse, hashlib, json, os, platform, shutil, struct, subprocess, sys

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'artifacts/proof-size-d/ecout-field-ledger'
PRIOR='eeab4e3454f45019fcc68b04259174fda73e0e9b'
CONSUMER='fc8ca5477187638a8a49a6c2b8af8bffaadad3e5'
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
    assert any(r['type']=='parameter_control' and r['p']==3 and r['rejected'] and r['reason']=='unsupported Twist geometry' for r in data)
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
    ap=argparse.ArgumentParser();ap.add_argument('--skip-build',action='store_true');ap.add_argument('--require-authentication',action='store_true');args=ap.parse_args()
    OUT.mkdir(parents=True,exist_ok=True)
    rustc=shutil.which('rustc') or '/opt/cache/cargo/bin/rustc';cargo=shutil.which('cargo') or str(Path(rustc).with_name('cargo'))
    if not args.skip_build:run([cargo,'build','--release','--offline','--locked','-p','mprove'],'build')
    argv=[rustc,'--edition=2021','-C','opt-level=3','-C','panic=abort',ROOT/'benches/ecout-field-ledger.rs','-L','dependency='+str(ROOT/'target/release/deps'),'-o',OUT/'native.bin']
    rlibs={}
    for lib in ['marith','mvm','mprove','mfield','mhash','mpcs']:
        files=list((ROOT/'target/release/deps').glob('lib'+lib+'-*.rlib'));assert len(files)==1
        argv+=['--extern',lib+'='+str(files[0])];rlibs[lib]=digest(files[0].read_bytes())
    run(argv,'native-build')
    image,want,retired=fixture();(OUT/'fixture.elf').write_bytes(image);(OUT/'seed.bin').write_bytes(bytes(range(32)))
    dump('input-images.json',dict(elf_hex=image.hex(),seed_hex=bytes(range(32)).hex(),expected_output_hex=want.hex(),expected_retired=retired,requested_retired_ceiling=256,virtual_cap=4096))
    raw=run([OUT/'native.bin',OUT/'fixture.elf'],'native')
    data=[json.loads(l) for l in raw.decode().splitlines() if l.startswith('{')]
    summary,bits,rows,leaves=validate(data)
    assert summary['retired']==retired and summary['output_hex']==want.hex()
    # Calibrate the EVIDENCE validator; no synthetic fixture can close the
    # authentication gate or stand in for a cryptographic rejection.
    controls=[]
    for name,typ in [('missing-a1-bit','a1_bit'),('missing-matrix-row','matrix_row'),('missing-register-leaf','register_leaf'),('missing-G-lift','register_G_lift'),('missing-p3-control','parameter_control')]:
        bad=deepcopy(data);bad.pop(next(i for i,r in enumerate(bad) if r['type']==typ))
        try:validate(bad)
        except (AssertionError,StopIteration):controls.append(name)
        else:raise AssertionError('degraded evidence accepted '+name)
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
    dump('register-schedules.json',dict(scope='verified current small p2 register stage; not whole-system bound',sumchecks=native_sc,degree_sum=sum(sum(r['round_degrees']) for r in native_sc),challenge_support=str(Q),support_premise='ideal fresh independent public coins, transcript application owned by root'))
    low=[r['bit'] for r in bits if r['s1_rows'] or r['s2_rows']]
    # Freeze this diagnostic's expected status. A source repair requires a new
    # reviewed adapter graph. Presence of a variable name/row never earns PASS.
    assert low==list(range(4)) and all(not r['s2_rows'] for r in bits)
    assert all(next(m for m in rows if m['id']==r['s1_rows'][0])['name']=='tape.len' for r in bits[:4])
    missing=[dict(bit=r['bit'],authenticated_register_prestate_path=None,full_width_range_path=None,incidence=r) for r in bits]
    counts=Counter(r['name'] for r in rows)
    dump('a1-paths.json',dict(all_64_bits=missing,current_referenced_bits=low,unreferenced_bits=list(range(4,64)),full_a1_authenticated=False,full_width_range_1_8=False,cryptographic_gate='OPEN',host_validation_closes_gate=False,
      current_output_constraints={k:v for k,v in counts.items() if k.startswith(('tape.','tapeoh.','ecall.window','ecall.zero'))},
      output_range_missing='No enforced membership sum(TAPEOH)=emit3 and no EC_A1 high-zero/authenticated-register equality in these matrices. Decode and masked bytes alone do not prove full-width 1..8.'))
    dump('source-occurrences.json',source_occurrences())
    inherited=[]
    for path in git('ls-tree','-r','--name-only',PRIOR,'--','artifacts/proof-size-d/tape-qfold','benches/tape-publicio-qfold.rs').decode().splitlines():
        b=git('show',PRIOR+':'+path);inherited.append(dict(path=path,bytes=len(b),sha256=digest(b)))
    old=json.loads(git('show',PRIOR+':artifacts/proof-size-d/tape-qfold/ledger-receipt.json'))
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
    compiler=run([rustc,'-vV'],'rustc').decode();hw=run(['lscpu'],'hardware').decode()
    dump('receipt.json',dict(kind='evidence',source_commit=git('rev-parse','HEAD').decode().strip(),source_sha256=source_hashes,native_binary_sha256=digest((OUT/'native.bin').read_bytes()),native_elf_machine=struct.unpack_from('<H',(OUT/'native.bin').read_bytes(),18)[0],rlibs=rlibs,compiler=compiler,hardware=hw,platform=platform.platform(),cpu_max=Path('/sys/fs/cgroup/cpu.max').read_text(),summary=summary,
      native_casecounts=dict(a1_bits=64,matrix_rows=len(rows),register_leaf_occurrences=len(leaves),register_G_lifts=len(leaves),register_sumchecks=len(native_sc),unsupported_p3_controls=1,semantic_host_cases=len(semantic),evidence_degradation_controls=len(controls)),evidence_controls_rejected=controls,cryptographic_gate='OPEN',performance_measurements=None,proof_bytes_measured=None))
    print(f'ECOUT_FIELD_LEDGER_EXTRACTION_PASS a1_bits=64 current_bound_bits=0 register_leaves={len(leaves)} semantic_host_cases={len(semantic)} evidence_controls={len(controls)}; cryptographic_gate=OPEN; full_system=0/120')
    if args.require_authentication:
        print('ECOUT_AUTHENTICATION_REQUIRED_REJECT: full a1 prestate/range and source-bound repair absent');return 2
    return 0
if __name__=='__main__':
    try:sys.exit(main())
    except Exception as e:
        OUT.mkdir(parents=True,exist_ok=True);dump('process-error.json',dict(error=repr(e),next_route='Inspect retained command stderr, repair disjoint diagnostic, rerun; no construction gate relaxation'))
        raise
