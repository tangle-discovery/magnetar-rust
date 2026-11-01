#!/usr/bin/env python3
"""Frozen ECOUT codec/geometry gate. Never starts a prover or guest counter.

Native source diagnostics, conditional full-proof models, raw proof partitions,
and owner-attributed measurements have separate output fields.
"""
import argparse
import ast
import base64
import gzip
import hashlib
import importlib.util
import io
import json
import os
import platform
import struct
import subprocess
import tarfile
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
ART = REPO / 'artifacts/proof-size-d/ecout-bytes'
CONSUMER = '639e2c3ef5d939587879670f1eec17d82c9abce5'
RETAINED = '4d866292fad1886f7dcf5bcbf526026cb3f28d65'
ROOT_SOURCE = '61bb34e166db5547b8b552f0b1f8ac85460f258a'
GAPS_SOURCE = '7f403ca540e152127e816026129b9dec921f5fc9'
MODULES = ['crates/marith/src/ecout_constraints.rs',
           'crates/mprove/src/ecout_third_read.rs']

def require(ok, message):
    if not ok:
        raise ValueError(message)

def sha(b):
    return hashlib.sha256(b).hexdigest()

def git(ref, path):
    return subprocess.check_output(['git', '-C', str(REPO), 'show', ref+':'+path])

def jswrite(path, value):
    Path(path).write_text(json.dumps(value, separators=(',', ':'), sort_keys=True)+'\n')

def load_tape():
    spec=importlib.util.spec_from_file_location('tape_bytes', REPO/'benches/tape-publicio-bytes.py')
    m=importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m

def source_binding(tape):
    anchors={}
    for path in MODULES:
        raw=git(CONSUMER,path)
        require((ART/'source'/Path(path).name).read_bytes()==raw,'frozen ECOUT source differs')
        anchors[path]={'source':CONSUMER,'sha256':sha(raw),'bytes':len(raw)}
    # These exact files determine the interpretation of the native geometry.
    for path in ['crates/marith/src/layout.rs','crates/marith/src/cols.rs',
                 'crates/marith/src/s1.rs','crates/mprove/src/protocol3.rs',
                 'crates/mprove/src/pcs.rs','crates/mprove/src/memwire256.rs',
                 'crates/mpcs/src/params.rs','crates/mpcs/src/mosaic.rs',
                 'crates/mspartan/src/virtual.rs','crates/mprove/src/wire.rs']:
        raw=git(CONSUMER,path)
        root=git(ROOT_SOURCE,path)
        anchors[path]={'source':CONSUMER,'sha256':sha(raw),
                      'root_sha256':sha(root),'same_as_root_source':raw==root}
    require(all(anchors[p]['same_as_root_source'] for p in [
        'crates/marith/src/layout.rs','crates/marith/src/cols.rs',
        'crates/marith/src/s1.rs','crates/mprove/src/protocol3.rs',
        'crates/mpcs/src/params.rs','crates/mpcs/src/mosaic.rs',
        'crates/mspartan/src/virtual.rs']), 'source geometry changed: re-audit before pricing')
    read=git(CONSUMER,MODULES[1]).decode()
    for literal in ['bytes.len() != 8 + 32 * (64 + 5 * log_t + 4)',
                    'Vec::with_capacity(67)', 'self.leaves',
                    '(c.component, c.point.clone(), c.value)',
                    'proof.sumcheck.rounds.iter().any(|r| r.len() != 5)']:
        require(literal in read,'source shape anchor absent: '+literal)
    constraints=git(CONSUMER,MODULES[0]).decode()
    require('for bit in 4..64' in constraints and 'ecout.full.range_1_8' in constraints,
            'constraint source changed')
    return {'consumer':CONSUMER,'retained':RETAINED,'root_geometry':ROOT_SOURCE,
            'crates_tree':subprocess.check_output(['git','-C',str(REPO),'rev-parse',CONSUMER+':crates']).decode().strip(),
            'anchors':anchors,'root_tape_geometry':tape.bind_source(REPO,ROOT_SOURCE)}

def invoke(argv, log, cwd=None, env=None):
    begin=time.monotonic()
    p=subprocess.run([str(x) for x in argv],cwd=cwd,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    Path(log).write_bytes(p.stdout)
    receipt={'argv':[str(x) for x in argv],'cwd':str(cwd or REPO),'exit_code':p.returncode,
             'log_sha256':sha(p.stdout),'elapsed_seconds':time.monotonic()-begin}
    require(p.returncode==0, 'command failed; see '+str(log))
    return receipt

def native(tape, rustc, cargo, log_dir):
    log_dir.mkdir(parents=True,exist_ok=True)
    build=ART/'.build'; build.mkdir(exist_ok=True)
    prod=build/'production'
    raw=subprocess.check_output(['git','-C',str(REPO),'archive',CONSUMER,
        'Cargo.toml','Cargo.lock','.cargo','vendor','crates','guests/tools/normalize'])
    if not (prod/'Cargo.toml').exists():
        prod.mkdir(exist_ok=True)
        with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
            archive.extractall(prod,filter='data')
    with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
        for member in archive:
            if member.isfile():
                require((prod/member.name).read_bytes()==archive.extractfile(member).read(),
                        'native build source changed: '+member.name)
    env=dict(os.environ,RUSTC=str(rustc),RUSTC_WRAPPER='')
    receipts=[invoke([cargo,'build','--release','--offline','--locked','-p','mprove','--lib'],
                     log_dir/'build-native.log',prod,env)]
    raw_log=(log_dir/'build-native.log').read_bytes()
    (log_dir/'build-native.log.gz.b64').write_bytes(base64.b64encode(gzip.compress(raw_log,mtime=0))+b'\n')
    # Instrument only visibility: the entire original module is an unchanged prefix.
    extra='''
pub fn ledger_leaves(l: &marith::layout::Layout, m: &MosaicLayout, c: &[u32],
 r: &[F256], q: &[F256], h: &[F256], v: &[F256], f: &[F256])
 -> Result<Vec<GLeaf>,String> { leaves(l,m,c,r,q,h,v,f) }
'''
    original=git(CONSUMER,MODULES[1])
    (build/'ecout_instrumented.rs').write_bytes(original+extra.encode())
    deps=prod/'target/release/deps'
    argv=[rustc,'--edition=2021','-C','opt-level=3','-C','panic=abort',ART/'native-ledger.rs',
          '-L','dependency='+str(deps),'-o',build/'native-ledger.bin']
    libs={}
    for name in ['mfield','mhash','mprove','mvm','marith','msumcheck','mpoly','mpcs','mspartan']:
        matches=list(deps.glob('lib'+name+'-*.rlib'))
        require(len(matches)==1,'ambiguous native dependency '+name)
        argv.extend(['--extern',name+'='+str(matches[0])]);libs[name]=sha(matches[0].read_bytes())
    receipts.append(invoke(argv,log_dir/'compile-native.log',REPO,env))
    raw_compile=(log_dir/'compile-native.log').read_bytes()
    (log_dir/'compile-native.log.gz.b64').write_bytes(base64.b64encode(gzip.compress(raw_compile,mtime=0))+b'\n')
    extras=tape.model.extra_lens(16,3,6)
    (build/'extra-lens.tsv').write_text(''.join(f'{code}\t{ll}\n' for _,code,ll,_ in extras))
    receipts.append(invoke([build/'native-ledger.bin',build,build/'extra-lens.tsv'],log_dir/'native.log',REPO,env))
    version=subprocess.check_output([rustc,'-Vv']).decode()
    lines=(log_dir/'native.log').read_text().splitlines()
    require(lines[-1]=='ECOUT_SOURCE_NATIVE_PASS codec_shapes=24 r1cs_shapes=16 leaves=67 production_activation=UNKNOWN',
            'incomplete native diagnostic')
    codec=[]; rows=[]; leaves=[]; geometry=None; rejected=None; vs=None; params=[]
    for line in lines:
        tag,*args=line.split()
        if tag=='CODEC':
            n,size=map(int,args);raw=(build/f'read-{n}.bin').read_bytes()
            require(len(raw)==size==8+32*(64+5*n+4),'native codec sum differs')
            require(raw[:4]==b'ECA1' and struct.unpack_from('<I',raw,4)[0]==n,'native header differs')
            # Independent byte builder checks order and both F256 halves, not just length.
            indices=list(range(64))+list(range(100,100+5*n))+list(range(300,304))
            expected=b'ECA1'+struct.pack('<I',n)+b''.join(
                x.to_bytes(16,'little')+(x<<64).to_bytes(16,'little') for x in indices)
            require(raw==expected,'native scalar order/full F256 encoding differs')
            codec.append({'log_t':n,'standalone_bytes':size,'sha256':sha(raw),
                          'header':8,'a1_F256':2048,'round_coefficients_F256':160*n,'finals_F256':128})
        elif tag=='R1CS':
            a,b,c,f,w,lm,m=map(int,args)
            require(c-b==61 and c<=m==2*w==1<<lm,'R1CS capacity/row accounting differs')
            rows.append({'a_rom':a,'s1_before':b,'s1_after':c,'s2_rows':f,'W_columns':w,
                         'm':m,'log_m':lm,'slack_after':m-c,'dimension_delta':0})
        elif tag=='LEAF':
            i,comp,code,ll,suffix,sl=map(int,args)
            leaves.append({'occurrence':i,'component_index':comp,'code':code,'log_len':ll,
                           'suffix':suffix,'suffix_len':sl})
        elif tag=='GEOMETRY': geometry=list(map(int,args))
        elif tag=='CODEC_REJECT': rejected=int(args[0])
        elif tag=='VS_SIZE': vs=list(map(int,args))
        elif tag=='PARAM':
            n,s,e=map(int,args[:3]);dims=[list(d) for d in ast.literal_eval(' '.join(args[3:]))]
            expected=tape.model.params(n)
            require((s,e,dims)==(expected['queries'],expected['log_inv_rate'],expected['dims']),
                    'native parameter schedule differs from model')
            params.append({'packed_log':n,'queries':s,'log_inv_rate':e,'dims':dims})
    require(len(codec)==24 and len(rows)==16 and len(leaves)==67 and rejected==312,
            'native coverage missing')
    return {'classification':'SOURCE_EXACT native codec and geometry; no VM/proof generation',
            'compiler_version':version,'compiler_sha256':sha(Path(rustc).read_bytes()),
            'cargo_sha256':sha(Path(cargo).read_bytes()),'rlib_sha256':libs,
            'diagnostic_binary_sha256':sha((build/'native-ledger.bin').read_bytes()),
            'source_archive_sha256':sha(raw),'source_archive_all_files_checked':True,
            'rustflags_env':env.get('RUSTFLAGS',''),'rustc_wrapper':'',
            'instrumentation_suffix_sha256':sha(extra.encode()),'commands':receipts,
            'codec':codec,'structural_rejections':rejected,'R1CS':rows,'leaves':leaves,'geometry':geometry,
            'VS_bytes':vs[0],'VS_segment_values':vs[1],'native_parameter_shapes':params,
            'codec_accepts_scalar_mutation':True,'cryptographic_verifier_gate':'NOT RUN here; Consumer8 owns it',
            'ELF':'N/A: no guest execution','seed':'N/A: deterministic codec scalars, source in native-ledger.rs',
            'workload':'codec n1..24 and relation construction a_rom1..16, not a prove benchmark',
            'cycles':'N/A: no guest counter; geometry logT16 does not execute 2^16 rows'}

def models(tape, observed):
    reg=tape.model.registry(16,3)
    require(observed['geometry'][:2]==[reg['components_count'],reg['G_log_bits']], 'native/Python G mismatch')
    a1_start=observed['geometry'][3]
    for x in observed['leaves']:
        c=reg['components'][x['component_index']]
        require(all(x[k]==c[k] for k in ['code','log_len','suffix','suffix_len']), 'explicit G leaf differs')
        if x['occurrence']<64:
            col=a1_start+x['occurrence']
            require(c['W_first_column']<=col<c['W_first_column']+(1<<(c['log_len']-16)), 'wrong Alu physical subcube')
    joint=tape.joint_geometry([reg['G_log_bits']-7,7,6])
    # More claims change the batching arithmetic, not the batch proof shape.
    require(joint['Mosaic_bytes']==662384,'frozen joint geometry changed')
    lm=next(x['log_m'] for x in observed['R1CS'] if x['a_rom']==6)
    owner=tape.owner_receipts(REPO,'7a3b293b')
    old=owner['joint_transition']['after']
    stages=[dict(name=s['name'],before=s['bytes'],after_scenario=s['bytes'],delta=0)
            for s in old['sections']]
    stages.append(dict(name='ECOUT fixed read',before=0,after_scenario=4744,delta=4744))
    require(sum(s['before'] for s in stages)+60==957404,'owner section conservation')
    require(sum(s['after_scenario'] for s in stages)+64==962152,'modeled section conservation')
    return {'classification':'MODELED_FULLPROOF: unchanged source inventory plus candidate append; activation UNKNOWN',
        'assumptions':['root installs extend_s1 before key/VS construction',
            'root appends all 67 verifier-reconstructed explicit-index leaves to existing common G batch',
            'all existing sections/claims retained; no new committed component; geometry remains frozen',
            'root defines new transcript/version and canonical section framing and reruns native gates'],
        'log_t':16,'a_rom':6,'output_bytes':8,'log_output':3,
        'R1CS':next(x for x in observed['R1CS'] if x['a_rom']==6),
        'VS':{'m':1<<lm,'log_m':lm,'outer_rounds_each_before':16+lm,
              'outer_rounds_each_after':16+lm,'outer_coefficients_per_round':4,
              'inner_rounds_before':lm,'inner_rounds_after':lm,'inner_coefficients_per_round':3,
              'source_shape_bytes_before':observed['VS_bytes'],
              'source_shape_bytes_after':observed['VS_bytes'],
              'segment_values':observed['VS_segment_values'],
              'wire_delta':0,'new_columns':0,'new_retirements':0,'new_virtual_rows':0},
        'G':{'components_before':reg['components_count'],'components_after':reg['components_count'],
             'component_volume_bits':reg['component_volume_bits'],'G_log_bits':reg['G_log_bits'],
             'capacity_bits':reg['G_capacity_bits'],'padding_bits':reg['G_zero_padding_bits'],
             'packed_log_G':reg['G_log_bits']-7,'added_claims':67,'added_components':0,
             'explicit_index_required':True,'Alu_alias_pairs':observed['geometry'][2]},
        'Tape':{'before':tape.model.tape_shape(16,3),'after':tape.model.tape_shape(16,3),'delta':0},
        'joint':joint,'joint_delta':{'rounds':0,'schedule':0,'terminal':0,'literal_bytes':0},
        'leaf_serialization_bytes':0,'leaf_serialization_scope':'PendingRead is in-memory; indices/points derived, not serialized by ReadProof',
        'standalone_new_ReadProof':4744,'outer_frame_before':60,
        'section_scenario':stages,'before_section_scope':'ROOT ATTRIBUTED receipt7a3b293b, not raw remeasurement',
        'wire_before':{'magic':'MAGP','outer_version':1,'sections':11,
                       'outer_header':16,'u32_section_lengths':44,
                       'Mosaic_section_tag':'MPC3T001','joint_evaluation_tag':'MTPCSv01'},
        'new_root_outer_frame':'UNKNOWN','new_root_transcript_version':'UNKNOWN',
        'new_root_section_version':'UNKNOWN','new_root_section_placement':'UNKNOWN',
        'conditional_new_u32_section':{'extra_frame':4,'outer_frame_after':64,'delta':4748,
            'root_attributed_baseline':957404,'conditional_total':962152,
            'classification':'SCENARIO ONLY; assumes zero other changes and no extra version bytes'},
        'conditional_merged_existing_section':{'extra_frame':0,'delta':4744,'conditional_total':962148},
        'measured_actual_fullproof_before':'UNKNOWN: root pair raw absent',
        'measured_actual_fullproof_after':'UNKNOWN: root C3 integration and raw proof absent',
        'fullproof_exact_total':'UNKNOWN','599_KiB_result':'UNKNOWN; no size win certified'}

def retained_small(tape):
    vk=git(RETAINED,'artifacts/root-d/totalpcs-matched-binding-native/vk.bin')
    before=git(RETAINED,'artifacts/root-d/post-terminal/matched-binding/proof.bin')
    after=git(RETAINED,'artifacts/root-d/totalpcs-matched-binding-native/proof.bin')
    d=tape.decode(after,vk,8)
    c=tape.summarize_legacy(tape.decode_legacy(before,vk,d['G']['G_log_bits'],
        {str(n):tape.model.params(n) for n in range(6,37)},True))
    require((len(before),len(after))==(504564,680412),'retained small pair changed')
    require(c['requested_cycles']==d['requested_cycles'] and
            c['retired_rv64i']==d['retired_rows'] and
            c['padded_micro_rows']==d['padded_rows'],'retained comparator workload differs')
    require(d['outer_frame_bytes']+sum(s['bytes'] for s in d['stages'])==len(after),'after byte conservation')
    require(60+sum(s['bytes'] for s in c['sections'])==len(before),'before byte conservation')
    delta={a['name']:a['bytes']-b['bytes'] for a,b in zip(d['stages'],c['sections'])}
    require(sum(delta.values())==delta['Mosaic']==175848,'non-Mosaic delta')
    rejected=tape.controls(after,vk,8,d)
    section=next(s for s in d['stages'] if s['name']=='tape')
    small_tape=after[section['offset']:section['offset']+section['bytes']]
    part=tape.decode_tape_slice(small_tape,9,3)
    for bad in [small_tape[:-1],small_tape+b'\0']:
        try: tape.decode_tape_slice(bad,9,3)
        except ValueError: pass
        else: raise ValueError('degraded compact Tape section accepted')
    return {'classification':'MEASURED_ACTUALFULLPROOF historical small v4->v5; not ECOUT-integrated',
            'source_of_raw':RETAINED,'before_bytes':len(before),'after_bytes':len(after),
            'before_sha256':sha(before),'after_sha256':sha(after),'stage_delta':delta,
            'after_sections':[{k:s[k] for k in ['name','offset','bytes']} for s in d['stages']],
            'before_sections':[{k:s[k] for k in ['name','offset','bytes']} for s in c['sections']],
            'outer_frame_bytes':60,'conservation':True,'structural_rejections':rejected,
            'compact_Tape_decoder_control':{'scope':'historical logT9, not root e16',
                'bytes':part['bytes'],'sha256':part['sha256'],'degraded_rejections':2},
            'producer_receipt':json.loads(git(RETAINED,'artifacts/root-d/totalpcs-matched-binding-native/receipt.json')),
            'native_crypto_gate':'inherited producer receipt; not rerun by byte parser'}

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--out',type=Path,default=ART/'report.json')
    ap.add_argument('--rustc',type=Path,default=ART/'.build/toolchain/bin/rustc')
    ap.add_argument('--cargo',type=Path,default=ART/'.build/toolchain/bin/cargo')
    ap.add_argument('--root-tape-slice',type=Path)
    ap.add_argument('--root-proof',type=Path)
    ap.add_argument('--root-vk',type=Path)
    ap.add_argument('--root-compare-proof',type=Path)
    a=ap.parse_args();tape=load_tape();binding=source_binding(tape)
    obs=native(tape,a.rustc,a.cargo,a.out.resolve().parent)
    result={'source_binding':binding,'standalone_source_exact':obs,'modeled_fullproof':models(tape,obs),
            'measured_actualfullproof':retained_small(tape),
            'root_e16':{'classification':'ROOT ATTRIBUTED until raw slice/pair arrives',
                'source':ROOT_SOURCE,'receipt_commit':'7a3b293b','pair_bytes':[957404,957404],
                'owner_receipts':tape.owner_receipts(REPO,'7a3b293b'),
                'raw_available':False,'request':'first frozen35564B Tape slice, then pair proof/key/public plus producer identities',
                'duplicate_prove_or_counter':False},
            'historical_comparators':{'0c973d9bff0a250616cb5f790130dd659797caa3':'retained historical comparator only','raw905332':
                json.loads(git(RETAINED,'artifacts/proof-size-d/tape-bytes/baseline/inherited-tape-binding.json'))},
            'required_consumer_links':{k:'UNKNOWN production integration; Consumer8 owns independent executable gates' for k in [
                'full64_a1_authenticated_regread_and_1_through_8_range','random_repeated_backward_input_offsets',
                'sequential_output','offread_ECIN_current_constraints','full_Tape69_alloc128_byte_4len_valid_padding',
                'same_point_affine_A_and_common_G']},
            'known_open':['multi-oracle extractor','NI compiler/extractor applicability',
                'ABI32 versus proof30','c309bb08b9af','all14 required open claims including correctness-stream-copy'],
            'required_gap_source':GAPS_SOURCE,
            'required_open_claim_ids':sorted({c for g in json.loads(git(GAPS_SOURCE,'gaps.json'))
                for c in g['claims']} - {'rate-table3','rate-opt-table8','proof-verify-table2','outside-soundness-review'}),
            'established_security_bits':0,'target_security_bits':120,
            'security_scope':'paper per-round statistical, interactive composition, concrete-adversary NI scenarios remain distinct; field ledger s2:s10/root own bounds',
            'RC5b8dc4a9_strictKeccak4096':'FAILED inherited; candidate metrics UNMEASURED',
            'host':{'hostname':platform.node(),'platform':platform.platform(),
                'cpuinfo':Path('/proc/cpuinfo').read_text().split('\n\n')[0],
                'affinity':sorted(os.sched_getaffinity(0)),
                'cpu_max':Path('/sys/fs/cgroup/cpu.max').read_text().strip(),
                'memory_max':Path('/sys/fs/cgroup/memory.max').read_text().strip()},
            'full_proof_gain_certified':False,'production_files_edited':False}
    require(bool(a.root_proof)==bool(a.root_vk),'root proof and VK must be supplied together')
    require(a.root_proof or not a.root_compare_proof,'root comparator requires main proof')
    if a.root_tape_slice:
        raw=a.root_tape_slice.read_bytes()
        part=tape.decode_tape_slice(raw,16,3);part.pop('leaves')
        part['producer_binding']='UNKNOWN until matched to frozen full proof/source receipt'
        result['measured_root_tape_section']=part
        result['root_e16']['slice_available']=True
    if a.root_proof:
        raw=a.root_proof.read_bytes();vk=a.root_vk.read_bytes();d=tape.decode(raw,vk,8)
        require(d['proof_sha256']==result['root_e16']['owner_receipts']['pair']['arms']['contracted']['proof_sha256'],
                'root proof digest differs; do not reuse frozen source geometry')
        d.pop('leaves');result['measured_root_e16_before']=d
        result['root_e16']['raw_available']=True
        if a.root_tape_slice:
            section=next(s for s in d['stages'] if s['name']=='tape')
            require(raw[section['offset']:section['offset']+section['bytes']]==a.root_tape_slice.read_bytes(),
                    'compact Tape slice differs from full proof')
            result['measured_root_tape_section']['producer_binding']='matches exact frozen parent proof digest'
        if a.root_compare_proof:
            compare=a.root_compare_proof.read_bytes();c=tape.decode(compare,vk,8);c.pop('leaves')
            require(compare==raw,'frozen legacy/contracted raw pair differs from owner equality')
            result['measured_root_e16_comparator']=c
            result['root_e16']['raw_pair_identical']=True
    jswrite(a.out,result)
    a.out.with_name(a.out.name+'.gz.b64').write_bytes(base64.b64encode(gzip.compress(a.out.read_bytes(),mtime=0))+b'\n')
    print('ECOUT_BYTE_LEDGER_PASS standalone_n16=4744 leaves=67 added_s1=61 VS_delta=0 G_delta=0 modeled_append_delta=4748 actual_after=UNKNOWN security=0/120')

if __name__=='__main__':
    main()
