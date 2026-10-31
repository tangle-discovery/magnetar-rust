#!/usr/bin/env python3
"""Immutable source excerpts for human order review; no semantic pass verdict."""
import argparse
import hashlib
import json
import subprocess

a=argparse.ArgumentParser()
a.add_argument('--c3-ref', required=True)
a.add_argument('--pcs-ref', required=True)
args=a.parse_args()
queries={
 'crates/mprove/src/c3.rs': (args.c3_ref, ['pub const C3_TRANSCRIPT', 'pub fn bind_c3_statement',
    'pub fn prove_c3_with_records', 'let retired =', 'build_twist_aux(trace, params)',
    'let prepared = prepare_pcs', 'let mut ts = Transcript::new', 'bind_c3_statement(',
    'let (vs_proof, _) = prove_vs', 'let mut tv = Transcript::new',
    'verify_vs(sys.a_rom', 'pub fn verify_c3', 'p.log_l2 = output_log_l2',
    'let cm_g:', 'let claims = verify_vs', 'tmark("v_verify_vs")']),
 'crates/mprove/src/pcs.rs': (args.pcs_ref, ['pub struct PreparedPcs', 'pub fn prepare_pcs',
    'pub fn open_prepared_pcs', 'pub fn prove_pcs', 'pub fn verify_pcs_after_commit',
    'pub fn verify_pcs(', 'mpcs::commit::commit(', 'LigeritoProver::with_matrix',
    'ts.absorb_bytes(dom::PCS'])}
out={}
for path, (ref, needles) in queries.items():
    resolved=subprocess.check_output(['git','rev-parse',ref+'^{commit}'],text=True).strip()
    data=subprocess.check_output(['git','show',resolved+':'+path])
    lines=data.decode().splitlines()
    hits=[]
    for needle in needles:
        matches=[dict(line=i+1, excerpt='\n'.join(lines[max(0,i-2):min(len(lines),i+5)])) for i,l in enumerate(lines) if needle in l]
        hits.append(dict(needle=needle,matches=matches))
    out[path]=dict(commit=resolved,sha256=hashlib.sha256(data).hexdigest(),bytes=len(data),hits=hits)
out['scope']='Source navigation/order observations only. Missing deterministic helper and native integration checks remain open.'
print(json.dumps(out,indent=2))
