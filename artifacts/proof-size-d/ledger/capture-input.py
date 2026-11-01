#!/usr/bin/env python3
"""Capture source provenance and shape evidence, without modifying the protocol."""
import hashlib
import json
from pathlib import Path
import platform
import runpy
import subprocess
import re

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
ns=runpy.run_path(str(HERE/'collect-native.py'))
function=ns['function']
extra={
 'crates/mprove/src/memstages.rs':['verify_tape','fresh_point256','sc_verify'],
 'crates/mprove/src/memshape256.rs':['delta_params','onehot_verify','nonempty_verify','sc_verify_bound','challenge_fld'],
 'crates/mprove/src/memwire256.rs':['twist_stage_verify','challenge_fld'],
 'crates/mprove/src/memwire_stages256.rs':['state_stage_verify'],
 'crates/mprove/src/shout_stage.rs':['collision_points','collision_spec','lookup_spec','verify_shout','shout_point','shout_nonzero'],
 'crates/mspartan/src/virtual.rs':['virtual_spartan_verify'],
 'crates/mprove/src/state_continuity.rs':['points','verify'],
 'crates/mpcs/src/params.rs':['params_for_log_len','admissible_schedules','extend_schedule','partial_levels','modeled_bytes_per_opening'],
 'crates/mpcs/src/mosaic.rs':['verify_batch'],
 'crates/mpcs/src/ringswitch.rs':['check_ringswitch','pair_fold_claim'],
 'crates/mpcs/src/evalarg.rs':['verify','sample_queries','sample_queries_capped','round_eval','enforced_from_rows','enforced_from_rows_paired'],
 'crates/mhash/src/transcript.rs':['challenge_field','challenge_field256','challenge_u32','challenge_u64'],
 'crates/mprove/src/c3.rs':['bind_c3_statement','stage_extra_lens'],
 'crates/mprove/src/pcs.rs':['mosaic_layout_for','open_bit_table_claims','verify_bit_table_claims'],
}
for p,names in extra.items():
 for n in names: function(p,n)
excerpts=ns['EXCERPTS']
all_paths=set(extra)|{x['path'] for x in excerpts.values()}|{
 'Cargo.lock','Cargo.toml','.cargo/config.toml','magnetar.json','gaps.json',
 'review/open-blockers.json','scripts/security-ledger-a.py',
 'crates/mfield/src/tower256.rs','crates/mfield/src/lib.rs',
 'crates/mspartan/src/lib.rs','crates/mhash/src/dom.rs','crates/mprove/src/wire.rs',
 'crates/marith/src/layout.rs','crates/mprove/src/protocol3.rs','crates/mprove/src/preprocess.rs',
 'crates/msumcheck/src/lib.rs','crates/msumcheck/src/compact.rs',
 'crates/mpcs/src/commit.rs','crates/mpcs/src/rs.rs','crates/mpcs/src/tower.rs',
}
digests={p:hashlib.sha256((ROOT/p).read_bytes()).hexdigest() for p in sorted(all_paths)}
domains={
 'full':{'arithmetic_field':'GF(2^256)','support_bits':256,'excluded_values':0,
         'source_refs':['crates/mhash/src/transcript.rs::challenge_field256'],
         'condition':'ideal independent public coins; FS applicability remains root-owned'},
 'collision':{'arithmetic_field':'GF(2^256)','support_bits':256,'excluded_values':2,
         'source_refs':['crates/mprove/src/memshape256.rs::delta_params','crates/mprove/src/shout_stage.rs::collision_points'],
         'condition':'1+x+x^2 has exactly two roots since F4 is a subfield; accepted coordinates uniform over Q-2'},
 'nonzero':{'arithmetic_field':'GF(2^256)','support_bits':256,'excluded_values':1,
         'source_refs':['crates/mprove/src/shout_stage.rs::shout_nonzero'],
         'condition':'alpha0 uniform over nonzero F256'},
}
def cmd(argv): return subprocess.check_output(argv,cwd=ROOT,text=True).strip()
manifest=json.loads((ROOT/'magnetar.json').read_text())
assert manifest['parameters']=={'queries':149,'rate':0.125}
param_source=(ROOT/'crates/mpcs/src/params.rs').read_text()
constants={name:int(re.search(r'^pub const '+name+r'\s*:\s*\w+\s*=\s*(\d+)',param_source,re.M).group(1))
           for name in ['QUERIES','LOG_INV_RATE','MAX_PARTIAL_LEVELS','MAX_LOG_LEN']}
assert constants=={'QUERIES':149,'LOG_INV_RATE':3,'MAX_PARTIAL_LEVELS':10,'MAX_LOG_LEN':36}
cpu=Path('/proc/cpuinfo').read_text()
metadata={
 'nativeSandboxID':'sandbox-00f2243fea8c','branch':cmd(['git','branch','--show-current']),
 'source_commit':json.loads((HERE/'materialization.json').read_text())['base'],
 'recording_head':cmd(['git','rev-parse','HEAD']),
 'compiler':cmd([str(Path.home()/'.cargo/bin/rustc'),'-Vv']),
 'python':platform.python_version(),'machine':platform.machine(),
 'cpu_model':next(l.split(':',1)[1].strip() for l in cpu.splitlines() if l.startswith('model name')),
 'cpu_max':Path('/sys/fs/cgroup/cpu.max').read_text().strip(),
 'memory_max':Path('/sys/fs/cgroup/memory.max').read_text().strip(),
 'kernel':platform.release(),'affinity':cmd(['taskset','-pc',str(__import__('os').getpid())]),
 'seed':'Transcript::new("ledger-d-shape-only")',
 'workload':'source-derived verifier geometry, eight synthetic dimension cases; no proof or VM execution',
 'cycles':'log_t is virtual cube dimension; no retired instructions measured',
 'ELF':'shape-probe native x86_64 diagnostic; guest ELF not applicable',
 'binary_sha256':hashlib.sha256((HERE/'shape-probe').read_bytes()).hexdigest(),
 'binary_bytes':(HERE/'shape-probe').stat().st_size,
 'build_argv':['env','RUSTC_WRAPPER=',str(Path.home()/'.cargo/bin/cargo'),'build','--release','--offline','--locked'],
 'probe_compiler_argv':json.loads((HERE/'probe-compile-argv.json').read_text()),
}
for p,digest in digests.items():
 baseline=subprocess.check_output(['git','show',metadata['source_commit']+':'+p],cwd=ROOT)
 assert hashlib.sha256(baseline).hexdigest()==digest, 'protocol source changed since materialized base: '+p
unknown=['current_source_RoK_and_virtual_discharge','PCS_proximity_and_extraction',
         'Merkle_binding_in_declared_oracle_model','NI_compiler_and_knowledge_extractor']
data={'schema':'magnetar.interactive-ledger.d.v1','source_commit':metadata['source_commit'],
 'source_sha256':digests,'excerpts':excerpts,'native_shapes':json.loads((HERE/'native-shapes.json').read_text()),
 'parameters':{'queries':149,'log_inv_rate':3},'field_domains':domains,'unknown_terms':unknown,
 'source_constants':constants,
 'established_bits':0,'target_bits':120,
 'required_gaps':json.loads((ROOT/'gaps.json').read_text()),'measurement_metadata':metadata}
(HERE/'input-data.json').write_text(json.dumps(data,indent=2)+'\n')
(HERE/'source-excerpts.json').write_text(json.dumps(excerpts,indent=2)+'\n')
(HERE/'measurement-metadata.json').write_text(json.dumps(metadata,indent=2)+'\n')
# Persist each source excerpt collection as its own file/page, with immutable
# parent-file hashes and original line positions, separately from arithmetic.
dest=HERE/'sources';dest.mkdir(exist_ok=True)
for p in sorted({e['path'] for e in excerpts.values()}):
 rows=[e for e in excerpts.values() if e['path']==p]
 body='\n\n'.join(f"// ORIGINAL {p}:{e['line']}..{e['end_line']} file_sha256={e['file_sha256']}\n{e['text']}" for e in sorted(rows,key=lambda e:e['line']))
 (dest/(p.replace('/','--')+'.txt')).write_text(body+'\n')
print('INPUT_CAPTURE_OK files=%d functions=%d'% (len(digests),len(excerpts)))
