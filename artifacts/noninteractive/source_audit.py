#!/usr/bin/env python3
"""Audit the actual source; counts are call sites, never runtime oracle budgets."""
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PATHS = [
    'crates/mhash/src/transcript.rs', 'crates/mhash/src/merkle.rs',
    'crates/mhash/src/keccak.rs', 'crates/mpcs/src/params.rs',
    'crates/mpcs/src/commit.rs', 'crates/mpcs/src/evalarg.rs',
    'crates/mpcs/src/ringswitch.rs', 'crates/mpcs/src/mosaic.rs',
    'crates/mprove/src/c3.rs', 'crates/mprove/src/wire.rs',
    'crates/mprove/src/pcs.rs', 'crates/mprove/src/memstages_stages.rs',
    'crates/mfield/src/tower256.rs'
]
sources = {p: (ROOT/p).read_text() for p in PATHS}
t = sources[PATHS[0]]
assert 'state: [u8; 32]' in t
assert 'counter: u32' in t and 'counter.wrapping_add(1)' in t
assert 'use crate::sha2::sha256;' in t
assert 'Challenges never modify `state`' in t
assert 'F256::from_canonical_bytes(h)' in t
params = sources['crates/mpcs/src/params.rs']
queries = int(re.search(r'pub const QUERIES: usize = (\d+);', params)[1])
log_rate = int(re.search(r'pub const LOG_INV_RATE: u32 = (\d+);', params)[1])
assert queries == 149 and log_rate == 3
wire = sources['crates/mprove/src/wire.rs']
assert 'pub const VK_SERIALIZED_LEN: usize = 155;' in wire
assert 'pub const VK_VERSION: u32 = 1;' in wire
assert 'pub const PROOF_VERSION: u32 = 1;' in wire
manifest = json.loads((ROOT/'magnetar.json').read_text())
assert manifest['security_bits'] == 0
assert manifest['parameters'] == {'queries': queries, 'rate': 2**-log_rate}
out = {
    'scope': 'source observations, not RBR proof or dynamic hash budget',
    'active': {'transcript_state_bytes': 32, 'counter_bits': 32,
               'challenge_field_bytes': 16, 'challenge_field256_bytes': 32,
               'merkle_root_and_sibling_bytes': 32, 'vk_bytes': 155,
               'queries': queries, 'log_inverse_rate': log_rate},
    'preserved': {}, 'source_sha256': {}, 'call_sites_before_first_test_module': {}
}
for path, source in sources.items():
    out['source_sha256'][path] = hashlib.sha256(source.encode()).hexdigest()
    code = source.split('#[cfg(test)]', 1)[0]
    out['call_sites_before_first_test_module'][path] = {
        name: len(re.findall(r'\.'+name+r'\(', code))
        for name in ['challenge_field', 'challenge_field256', 'challenge_u32',
                     'challenge_u64', 'absorb_bytes', 'absorb_field256']
    }
c3 = sources['crates/mprove/src/c3.rs']
for label, needle in {
    'full_vk_prefix': 'ts.absorb_bytes(dom::PROOF_INIT, &vk.to_bytes())',
    'parameter_prefix': 'mpcs::params::QUERIES as u32',
    'geometry_prefix': 'ts.absorb_bytes(dom::PROOF_INIT, &geometry)',
    'public_input_prefix': 'ts.absorb_bytes(dom::PROOF_INIT, input)',
    'public_output_prefix': 'ts.absorb_bytes(dom::PROOF_INIT, output)',
    'header_prefix': 'ProofWriter::new(log_t, retired).finish()',
    'early_commitment_prefix': 'ts.absorb_bytes(dom::PCS, cm_g)',
    'adjacent_state_argument': 'state_continuity',
}.items():
    assert needle in c3, (label, 'missing')
    out['preserved'][label] = True
out['unbounded_draws_observation'] = (
    'u32/u64 rejection and distinct-query loops lack a finite retry cap; '
    'sample_queries_capped only checks s<=n. No actual verifier V cap established.'
)
out['verdict'] = 'SOURCE_AUDIT_OK: active SHA256/S149; full_system_security_bits=0'
print(json.dumps(out, indent=2))
