#!/usr/bin/env python3
"""Stage only a diagnostic test in an existing detached retained checkout.

No checkout/branch/ref/production source mutation and no root primitive fork.
Usage from repo root: python3 artifacts/prover-rate/d/fetch-s12/run-recursive-check.py ../retained-check
"""
import json,os,pathlib,subprocess,sys
root=pathlib.Path.cwd().resolve()
retained=pathlib.Path(sys.argv[1]).resolve()
tip=subprocess.check_output(['git','-C',str(retained),'rev-parse','HEAD'],text=True).strip()
assert tip=='3ddd1e1970d409f3d807eaa2a67f301c0d675061',tip
source=root/'crates/mprove/src/fetch_consumer.rs'
case=root/'artifacts/prover-rate/d/fetch-s12/recursive-check.rs'
test=retained/'crates/mprove/tests/fetch_recursive_diagnostic.rs'
test.write_text('#[path='+json.dumps(str(source))+'] mod fetch_consumer;\nmod wire { pub use mprove::wire::Vk; }\n'+case.read_text())
bundle=root/'artifacts/prover-rate/d/fetch-s12/program-free-bundle'
env=dict(os.environ,RUSTC_WRAPPER='',MAGNETAR_THREADS='2',CARGO_TARGET_DIR=str(root/'target/fetch-retained'),FETCH_BUNDLE_DIR=str(bundle))
cmd=[str(pathlib.Path('/opt/cache/cargo/bin/cargo')),'test','--offline','--locked','-p','mprove','--test','fetch_recursive_diagnostic','--','--nocapture']
print('RETAINED_SOURCE',tip,flush=True)
r=subprocess.call(cmd,cwd=retained,env=env)
if r:sys.exit(r)
env.pop('FETCH_BUNDLE_DIR')
env['FETCH_VERIFY_ONLY_DIR']=str(bundle)
sys.exit(subprocess.call(cmd+['--exact','uncommitted_fetch_to_computing_pc_to_incstate_and_original_rom'],cwd=retained,env=env))
