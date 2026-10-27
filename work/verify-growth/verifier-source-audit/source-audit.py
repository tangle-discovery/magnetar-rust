#!/usr/bin/env python3
"""Freeze source receipts and narrowly test audited order/omission facts."""
import hashlib,json,pathlib,subprocess
root=pathlib.Path(__file__).resolve().parents[3]
def git(*a):return subprocess.check_output(['git','-C',str(root),*a],text=True)
base='112c26573e242ca91f60ab1f885e1ca956c6faac'
current='a19cd9f35a8602ae5b0e06485a71b82483afcb20'
files=['crates/mprove/src/c3.rs','crates/mprove/src/protocol3.rs','crates/mprove/src/memstages.rs','crates/mprove/src/bin/magnetar-verify.rs','crates/mspartan/src/virtual.rs','crates/msumcheck/src/lib.rs','crates/mpcs/src/rs.rs','crates/mpcs/src/evalarg.rs','crates/mprove/src/pcs.rs','crates/mprove/src/preprocess.rs','crates/mhash/src/transcript.rs']
source={sha:{p:git('show',sha+':'+p) for p in files} for sha in [base,current]}
facts=[]
for sha,src in source.items():
    c3=src[files[0]];v=src['crates/mspartan/src/virtual.rs'];s=src['crates/msumcheck/src/lib.rs'];t=src['crates/mprove/src/memstages.rs'];cli=src['crates/mprove/src/bin/magnetar-verify.rs']
    assert c3.index('let mut ts = Transcript::new(C3_TRANSCRIPT)')<c3.index('prove_vs(')<c3.index('prove_pcs(')
    fn=s[s.index('pub fn round_with<'):s.index('/// Check one round polynomial WITHOUT')]
    assert 'absorb' not in fn and 'self.verify_sum' in fn and 'ts.challenge_field256' in fn
    vf=v[v.index('pub fn virtual_spartan_verify<'):v.index('// Re-export the shared SIMD')]
    assert 'absorb' not in vf and 'VS_ALPHA' in vf
    # Narrow to the function body before its next top-level declaration.
    sc=t[t.index('pub fn sc_verify('):t.index('\npub fn ',t.index('pub fn sc_verify(')+1)]
    assert 'msumcheck::verify(' in sc and 'absorb' not in sc
    c3cli=cli[cli.index('mprove::engine::Scheme::Construction3 =>'):]
    assert 'verify_c3(&vk, &input, &output, &proof_bytes)' in c3cli
    assert 'if cycles' not in c3cli
    facts.append({'source':sha,'observed':['commitment_late_vs_before_prove_pcs','VS_rounds_and_terminals_not_absorbed','generic_sumcheck_rounds_not_absorbed','tape_shout_sc_verify_no_message_absorbs','C3_cycles_not_passed_to_verify_c3']})
assert git('diff','--name-only',current,'HEAD','--','crates').strip()==''
r={'status':'SOURCE_ORDER_OMISSIONS_OBSERVED','baseline':base,'route_A_current':current,'compiled_head':git('rev-parse','HEAD').strip(),'compiled_crates_tree':git('rev-parse','HEAD:crates').strip(),'current_crates_tree':git('rev-parse',current+':crates').strip(),'changed_crate_files_rc3_to_current':git('diff','--name-only',base,current,'--','crates').splitlines(),'facts':facts,'source_sha256':{sha:{p:hashlib.sha256(body.encode()).hexdigest() for p,body in src.items()} for sha,src in source.items()},'scope':'Source facts, not full-system forgery. No production edits. Full soundness/root remediation UNKNOWN.'}
out=root/'work/verify-growth/verifier-source-audit/artifacts/source-receipt.json'
out.write_text(json.dumps(r,indent=2)+'\n')
print('SOURCE_ORDER_AUDIT_PASS inherited_in_rc3_and_a19cd9f compiled_crates_identical')
