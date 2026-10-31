#!/usr/bin/env python3
"""Reproduce narrow source observations; no forgery or security verdict."""
from pathlib import Path
import hashlib
import json
import subprocess

base = '9a945f651e3b2f2e1b1e78901c497ea10b9872e5'
paths = ['crates/mprove/src/c3.rs', 'crates/mprove/src/pcs.rs',
         'crates/mprove/src/memwire.rs']
sources = {p: subprocess.check_output(['git', 'show', base + ':' + p]) for p in paths}
c3, pcs, mem = (sources[p].decode() for p in paths)
observations = {
    'prover_vs_call_precedes_pcs_call': c3.index('let (vs_proof, _) = prove_vs(') < c3.index('let pcs = prove_pcs('),
    'pcs_commit_precedes_cm_absorb_in_pcs_only': pcs.index('let (cm_g, matrix) = mpcs::commit::commit(') < pcs.index('ts.absorb_bytes(dom::PCS, &cm_g);'),
    'c3_has_no_cm_g_transcript_absorb': 'ts.absorb_bytes(dom::PCS, &cm_g)' not in c3,
    'memory_K_alias_is_u128': 'pub(crate) type K = u128;' in mem,
    'memory_challenge_draw_is_128_bit_field': 'tr.challenge_field(d).0' in mem,
    'memory_to_f256_uses_subfield_embedding': 'F256::from_k(FK(x))' in mem,
}
needles = {'crates/mprove/src/c3.rs': ['let mut ts = Transcript::new', 'let (vs_proof, _) = prove_vs(', 'let pcs = prove_pcs(', 'let claims = verify_vs('],
           'crates/mprove/src/pcs.rs': ['let (cm_g, matrix) = mpcs::commit::commit(', 'ts.absorb_bytes(dom::PCS, &cm_g);'],
           'crates/mprove/src/memwire.rs': ['type K =', 'F256::from_k', 'tr.challenge_field(d).0', 'tr.absorb_fields(d, &owned)']}
report = {'kind': 'evidence', 'source_commit': base, 'observations': observations,
          'sources': [{'path': p, 'sha256': hashlib.sha256(b).hexdigest(),
                       'lines': [{'line': i + 1, 'text': l} for i, l in enumerate(b.decode().splitlines())
                                 if any(n in l for n in needles[p])]} for p, b in sources.items()],
          'scope': 'Static source observations only. Does not demonstrate an accepting forgery or derive total error. Paper Construction 3 early-commit premise and actual field terms require root adjudication.'}
print(json.dumps(report, indent=2))
print('SOURCE_GATE_CANDIDATES_OBSERVED' if all(observations.values()) else 'SOURCE_GATE_OBSERVATIONS_CHANGED_OR_UNASSESSED')
