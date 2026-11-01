#!/usr/bin/env python3
"""Instrument the VS author's exact paired baseline/candidate; no timing gain."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
ROOT=Path(__file__).resolve().parents[2]
OUT=ROOT/'artifacts/prover-rate/d/packed-vs-counts'
ENV=dict(os.environ,PATH='/opt/cache/cargo/bin:'+os.environ['PATH'],MAGNETAR_THREADS='8',RAYON_NUM_THREADS='8')
ENV.pop('RUSTC_WRAPPER',None)
PAIR={'base':('86f390bf07225840b4fa70e6985431fddb2fab26','packed-vs-count-base','packed-vs-base-target'),
      'candidate':('3e0f34ec0496178c0e060a452ba9029037cdb5ae','packed-vs-count-candidate','packed-vs-candidate-target')}
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def read(p):return json.loads(p.read_text())
def command(argv,log,cwd=ROOT,env=ENV):
    with (OUT/log).open('w') as f:p=subprocess.run([str(x) for x in argv],cwd=cwd,env=env,stdout=f,stderr=subprocess.STDOUT)
    assert p.returncode==0,(argv,log,p.returncode)
def main():
    source=subprocess.check_output(['git','show',PAIR['candidate'][0]+':artifacts/prover-rate/d/virtual/engine-s6/bench-vs.rs'],cwd=ROOT,text=True)
    for old,new in [
      ('let mut tp=start();','mfield::field_counter::snapshot("build_trace_witness");let mut tp=start();'),
      ('let prove_seconds=proving.elapsed().as_secs_f64();','let prove_seconds=proving.elapsed().as_secs_f64();mfield::field_counter::snapshot("prove_vs");'),
      ('let bytes=protocol3::vs_proof_to_bytes(&proof);','mfield::field_counter::snapshot("verify_vs");let bytes=protocol3::vs_proof_to_bytes(&proof);'),
      ('let metadata=format!','mfield::field_counter::snapshot("rejection_controls");let metadata=format!'),
      ('println!("VS_ENGINE_NATIVE_PASS','mfield::field_counter::snapshot("cli_exit");println!("VS_ENGINE_NATIVE_PASS'),
    ]:
        assert source.count(old)==1,old;source=source.replace(old,new)
    (OUT/'instrumented-vs.rs').write_text(source)
    original=Path('artifacts/prover-rate/d/virtual/engine-s6')
    (OUT/'input.bin').write_bytes(subprocess.check_output(['git','show',PAIR['candidate'][0]+':'+str(original/'input.bin')],cwd=ROOT))
    (OUT/'program.elf').write_bytes(subprocess.check_output(['git','show',PAIR['candidate'][0]+':guests/scale/bin/fibonacci-scale.e16.elf'],cwd=ROOT))
    spec=importlib.util.spec_from_file_location('counter',ROOT/'benches/prover-profile/field_count_assess.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
    results={}
    for name,(commit,checkout,targetdir) in PAIR.items():
        checkout=ROOT.parent/checkout;target=ROOT.parent/targetdir
        assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=checkout,text=True).strip()==commit
        out=OUT/name;out.mkdir(exist_ok=False)
        argv=['rustc','--edition=2021','-C','opt-level=3','-C','panic=abort','-L','dependency='+str(target/'release/deps')]
        for cr in ['mprove','mvm','mspartan','msumcheck','mfield','mhash','mpoly','mpcs','marith','mmem']:
            argv+=['--extern',cr+'='+str(target/('release/lib'+cr+'.rlib'))]
        binary=out/'vs-count';command(argv+[OUT/'instrumented-vs.rs','-o',binary],name+'/compile.log')
        binary.chmod(0o555)
        freeze={'production_source':commit,'crates_tree':subprocess.check_output(['git','rev-parse','HEAD:crates'],cwd=checkout,text=True).strip(),
                'binary_sha256':sha(binary),'counter_sha256':sha(checkout/'crates/mfield/src/field_counter.rs'),
                'bench_source_sha256':sha(OUT/'instrumented-vs.rs'),'program_sha256':sha(OUT/'program.elf'),'input_sha256':sha(OUT/'input.bin'),
                'overlay':read(OUT/(name+'-overlay.json')),'workers':8,'scope':'separate instrumented VS stage; no PCS, no release timing'}
        (out/'freeze.json').write_text(json.dumps(freeze,indent=2)+'\n')
        command([binary,OUT/'program.elf',OUT/'input.bin','65536',out/'result'],name+'/run.log',cwd=checkout,env=dict(ENV,MAGNETAR_FIELD_COUNTS=str(out/'counts.jsonl')))
        assert sha(binary)==freeze['binary_sha256']
        rows=[json.loads(x) for x in (out/'counts.jsonl').read_text().splitlines()]
        result=m.reconcile(rows,['build_trace_witness','prove_vs','verify_vs','rejection_controls','cli_exit'])
        (out/'counts.json').write_text(json.dumps(result,indent=2)+'\n')
        meta=read(out/'result.json');assert meta['padded_rows']==65536 and meta['retired']==46057 and meta['rejection_controls']==4
        results[name]={'source':commit,'prove_vs':next(x['counts'] for x in result['stages'] if x['stage']=='prove_vs'),
                       'vs_proof_sha256':sha(out/'result.vs.bin'),'claims_sha256':sha(out/'result.claims.bin'),'metadata':meta}
    assert results['base']['vs_proof_sha256']==results['candidate']['vs_proof_sha256']
    assert results['base']['claims_sha256']==results['candidate']['claims_sha256']
    for row in results.values():
        v=row['prove_vs'];v['base_backend_generic_products_inclusive']=sum(v[k] for k in ['backend_pclmul_products','backend_portable_products','backend_pmull_products'])+v['arith_generic_products'];v['backend_nontrivial_products']=v['backend_arg_other']+v['arith_generic_products']-v['arith_unit_operand_generic']
    comparison={k:{'base':results['base']['prove_vs'][k],'candidate':results['candidate']['prove_vs'][k],
                   'delta_candidate_minus_base':results['candidate']['prove_vs'][k]-results['base']['prove_vs'][k]} for k in results['base']['prove_vs']}
    (OUT/'comparison.json').write_text(json.dumps({'status':'PACKED_VS_EXACT_SOURCE_COUNTS_AND_IDENTICAL_PROOF_PASS','stages':'VS only',
          'baseline':results['base'],'candidate':results['candidate'],'comparison':comparison,
          'timing':'instrumented times are not release speed; frozen fullE20 binary and author timing binaries remain untouched',
          'hierarchies':'F256, inclusiveK, backend categories must not be added','security':'0 established/120target; required claims OPEN'},indent=2)+'\n')
    print('PACKED_VS_EXACT_SOURCE_COUNTS_AND_IDENTICAL_PROOF_PASS')
if __name__=='__main__':main()
