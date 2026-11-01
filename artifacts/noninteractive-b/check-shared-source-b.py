#!/usr/bin/env python3
"""Read-only boundary continuation for root's canonical tape-F256 integration.

Reads committed git objects without changing the frozen working tree or binary.
This is a conditional tape-degree/source-interface audit, never a full theorem.
"""
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
from fractions import Fraction

ROOT=Path(__file__).resolve().parents[2]
OUT=ROOT/'artifacts/noninteractive-b'
REV='52c15195e372abcd736577d2a987f2ce7631dbd6'

def load(path,name):
    spec=importlib.util.spec_from_file_location(name,ROOT/path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    return module

def read(path):
    return subprocess.check_output(['git','show',REV+':'+path],cwd=ROOT)

def tape(source,A):
    fresh=A.rust_function(source,'fresh_point256')
    if 'ts.challenge_field256(dom::TWIST)' not in fresh or 'ts.challenge_field(' in fresh:
        raise ValueError('canonical full-field tape sampler missing')
    names={'lt':20,'lq':20,'tape_alloc':7}
    tabs=A.rust_function(source,'tape_sc_tabs')
    for name,expr in re.findall(r'let (\w+) = ([^;]+);',tabs.split('let pts:')[0]):
        if name not in names:names[name]=A.safe_sum(expr,names)
    branches=re.findall(r'(\d+|_) => vec!\[(.*?)\],',tabs.split('let pts:')[1].split('let mut tabs:')[0],re.S)
    if [b[0] for b in branches]!=[str(i) for i in range(8)]+['_']:
        raise ValueError('tape branch geometry changed')
    rows=[]
    for label,(_,body) in zip(['S1v','S1c','S1t','S2n','S3n','S4b','S4c','S6','S7'],branches):
        dims=[A.safe_sum(e,names) for e in re.findall(r'fresh_point256\(([^,]+), ts\)',body)]
        if not dims or re.search(r'fresh_point\(',body):raise ValueError('mixed tape sampling field')
        rows.append({'id':label,'dimensions':dims,'degree':sum(dims)})
    verify=A.rust_function(source,'verify_tape')
    dims=[A.safe_sum(e,names) for e in re.findall(r'fresh_point256\(([^,]+), ts\)',verify)]
    if len(dims)!=4 or re.search(r'fresh_point\(|embed_point\(|F256::from_k\(proof.d4\)',verify):
        raise ValueError('direct tape consumer not canonical F256')
    rows += [{'id':'D'+str(i+1),'dimensions':[d],'degree':d} for i,d in enumerate(dims)]
    if 'pub d4: F256,' not in source or 'let d4 = sr.field256()' not in source:
        raise ValueError('canonical D4 field/codec missing')
    if 'PubTab::EqAt256' not in tabs:raise ValueError('full-field equality consumer missing')
    degree=sum(r['degree'] for r in rows)
    value=Fraction(degree,1<<256)
    return {'log_t':20,'log_output':20,'tape_alloc':7,'rows':rows,
            'degree':degree,'sampling_field_bits':256,
            'conditional_error':{'numerator':str(value.numerator),'denominator':str(value.denominator)},
            'scope':'fresh equality weights and direct checks only; fixed residual and sound terminal consumers required'}

def main():
    A=load('scripts/security-ledger-a.py','inherited_a')
    terminal=load('artifacts/noninteractive-b/check-terminal-b.py','terminal_b')
    bindings=json.loads((ROOT/'artifacts/noninteractive-a/source-bindings.json').read_text())['files']
    observed={f:hashlib.sha256(read(f)).hexdigest() for f in bindings}
    changed={f:{'frozen_f1b9fcf_sha256':h,'canonical_root_sha256':observed[f]}
             for f,h in bindings.items() if observed[f]!=h}
    expected={'crates/mprove/src/c3.rs','crates/mprove/src/memstages.rs','crates/msumcheck/src/compact.rs'}
    if set(changed)!=expected:raise ValueError('unexpected audited production boundary drift')
    if json.loads(read('magnetar.json'))['security_bits']!=0:raise ValueError('unsupported security declaration')
    source=read('crates/mprove/src/memstages.rs').decode()
    result=tape(source,A)
    if result['degree']!=309:raise ValueError('unexpected tape degree')
    for degraded in [source.replace('ts.challenge_field256(dom::TWIST)','ts.challenge_field(dom::TWIST)'),
                     source.replace('pub d4: F256,','pub d4: K,')]:
        try:tape(degraded,A)
        except ValueError:pass
        else:raise ValueError('degraded full-field premise accepted')
    out={'schema':'magnetar.shared-source-continuation-b.v1','canonical_root_commit':REV,
         'frozen_local_protocol_source':'f1b9fcf','working_tree_rebased':False,
         'method':'read-only git objects; separate source snapshots, no primitive fork',
         'root_source_files_sha256':observed,'changed_audited_files':changed,
         'tape_weighting':result,'degraded_sampler_and_codec_refusals':2,
         'terminal_interface':terminal.source_premise(read('crates/mpcs/src/evalarg.rs').decode()),
         'terminal_proposal_source_compatibility':'mpcs, mhash and mfield dependencies unchanged',
         'compiler_and_quantum_row_extractor':'UNKNOWN','complete_bound':'UNKNOWN'}
    (OUT/'shared-source-delta.json').write_text(json.dumps(out,indent=2)+'\n')
    print('SHARED_BOUNDARY_PASS; canonical_root=52c1519; audited_production_deltas=3')
    print('conditional_tape_weighting=309/2^256; degraded_refusals=2; terminal_premise=MISSING')
    print('complete bound=UNKNOWN; frozen local protocol files unchanged')

if __name__=='__main__':main()
