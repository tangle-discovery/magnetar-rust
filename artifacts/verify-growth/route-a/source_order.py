#!/usr/bin/env python3
"""Reproduce the inherited commitment-before-challenges contract mismatch.
This certifies source order; it does not claim an executable forged proof.
"""
import hashlib, json, pathlib, subprocess
REVISIONS = ['112c26573e242ca91f60ab1f885e1ca956c6faac',
             '2adaf6dbf3970e26cab0708dea9020fa56364544',
             '9a945f651e3b2f2e1b1e78901c497ea10b9872e5']
PATHS = ['crates/mprove/src/c3.rs','crates/mprove/src/protocol3.rs',
         'crates/mspartan/src/virtual.rs','crates/mprove/src/pcs.rs']
out = []
for rev in REVISIONS:
    sources = {p:subprocess.check_output(['git','show',rev+':'+p]).decode() for p in PATHS}
    c3, protocol, vs, pcs = [sources[p] for p in PATHS]
    first_ts = c3.index('let mut ts = Transcript::new(C3_TRANSCRIPT)')
    first_vs = c3.index('prove_vs(&sys, input, &mut ts)', first_ts)
    first_pcs = c3.index('let pcs = prove_pcs(', first_vs)
    assert first_ts < first_vs < first_pcs
    assert 'commit::commit' not in c3[:first_pcs]
    prover = protocol.split('pub fn prove_vs(',1)[1].split('/// Recompute',1)[0]
    assert 'virtual_spartan_prove(' in prover and 'commit' not in prover
    vs_body = vs.split('pub fn virtual_spartan_prove',1)[1].split('let mut engines',1)[0]
    assert 'challenge_field256(dom::VS_TAU_BIN)' in vs_body
    assert 'challenge_field256(dom::VS_TAU_FLD)' in vs_body
    assert 'absorb' not in vs
    pcs_body = pcs.split('pub fn prove_pcs(',1)[1]
    commit = pcs_body.index('let (cm_g, matrix) = mpcs::commit::commit(')
    absorb = pcs_body.index('ts.absorb_bytes(dom::PCS, &cm_g)')
    assert commit < absorb
    def at(s, marker):
        pos=s.index(marker)
        return {'line':s[:pos].count('\n')+1,'text':s.splitlines()[s[:pos].count('\n')]}
    out.append(dict(source_commit=rev,
                    source_tree=subprocess.check_output(['git','rev-parse',rev+'^{tree}'],text=True).strip(),
                    source_sha256={p:hashlib.sha256(s.encode()).hexdigest() for p,s in sources.items()},
                    call_flow=[dict(file=PATHS[0],**at(c3,'let mut ts = Transcript::new(C3_TRANSCRIPT)')),
                               dict(file=PATHS[0],**at(c3,'prove_vs(&sys, input, &mut ts)')),
                               dict(file=PATHS[1],**at(protocol,'let proof = virtual_spartan_prove(')),
                               dict(file=PATHS[2],**at(vs,'.map(|_| ts.challenge_field256(dom::VS_TAU_BIN))')),
                               dict(file=PATHS[0],**at(c3,'let pcs = prove_pcs(')),
                               dict(file=PATHS[3],**at(pcs,'let (cm_g, matrix) = mpcs::commit::commit(')),
                               dict(file=PATHS[3],**at(pcs,'ts.absorb_bytes(dom::PCS, &cm_g)'))],
                    verdict='COMMITMENT_AFTER_CHALLENGES',
                    additional_gap='VS round polynomials and terminal values never absorbed in virtual.rs'))
dest=pathlib.Path('artifacts/verify-growth/route-a/source-order.json')
dest.write_text(json.dumps(out,indent=2)+'\n')
print(json.dumps(out,indent=2))
print('COMMITMENT_AFTER_CHALLENGES: rc3 rc4 current-main')
