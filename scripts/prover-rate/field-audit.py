#!/usr/bin/env python3
"""Bind source observations about C3 challenge fields; not a soundness verdict."""
import argparse
import hashlib
import json
import math
from pathlib import Path
import re
import subprocess


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--repo', type=Path, required=True)
    ap.add_argument('--rev', default='9a945f651e3b2f2e1b1e78901c497ea10b9872e5')
    ap.add_argument('--out', type=Path, required=True)
    args = ap.parse_args()
    def git(*argv):
        return subprocess.check_output(['git', '-C', str(args.repo), *argv])
    names = [
        'crates/mprove/src/memwire.rs',
        'crates/mprove/src/memstages_stages.rs',
        'crates/mmem/src/dep/field.rs',
        'crates/mmem/src/dep/transcript.rs',
        'crates/mprove/src/c3.rs',
        'crates/msumcheck/src/lib.rs',
        'crates/msumcheck/src/compact.rs',
    ]
    blobs = {n: git('show', args.rev + ':' + n) for n in names}
    src = {n: b.decode() for n, b in blobs.items()}
    mw, ms = src[names[0]], src[names[1]]
    observations = []
    for name, text in ((names[0], mw), (names[1], ms)):
        alias = re.search(r'(?m)^.*\btype K\s*=\s*u128\s*;.*$', text)
        draw = re.search(r'(?ms)^(?:pub\(crate\) )?fn challenge_fld\([^\n]*\n[^}]*}', text)
        assert alias and draw and 'tr.challenge_field(d).0' in draw.group(), name
        embed = re.search(r'(?ms)^(?:pub )?fn fk256\([^\n]*\n[^}]*}', text)
        assert embed and 'F256::from_k(FK(x))' in embed.group(), name
        observations.append({
            'file': name, 'arithmetic_alias': alias.group().strip(),
            'challenge_function': draw.group(), 'challenge_support_bits': 128,
            'ledger_embedding': embed.group(),
            'embedding_increases_entropy': False,
            'narrowing_to_k_occurrences': text.count('.to_k()'),
        })
    assert 'pub type K = u128;' in src[names[2]]
    assert 'fn challenge_field(&mut self) -> u128;' in src[names[3]]
    assert 'twist_stage_prove(' in src[names[4]]
    assert 'challenge_field256' in src[names[5]]
    compact_eq = re.search(r'(?s)\bEq \{\s*pt: Vec<K>,.*?\n    \}', src[names[6]])
    assert compact_eq, 'compact Eq constructor representation changed'
    rs_level_error = (9 / 16) ** 149
    rs_units = 10 * rs_level_error * 2 ** 128
    result = {
        'kind': 'source-observation',
        'source_commit': git('rev-parse', args.rev).decode().strip(),
        'source_tree': git('rev-parse', args.rev + '^{tree}').decode().strip(),
        'source_sha256': {n: hashlib.sha256(b).hexdigest() for n, b in blobs.items()},
        'observations': observations,
        'legacy_mmem_challenge_trait': 'fn challenge_field(&mut self) -> u128',
        'separate_f256_sumcheck_engine_available': True,
        'compact_eq_factor_uses_k_coordinates': compact_eq.group(),
        'rs_only': {
            'queries': 149, 'rate': 0.125, 'levels': 10,
            'bits': -math.log2(10 * rs_level_error),
            'error_units_of_2^-128': rs_units,
            'remaining_units_before_other_losses': 256 - rs_units,
        },
        'composed_security_bits': 'UNKNOWN',
        'reason': 'Challenge support differs from inherited 256-bit ledger; exact mixed-field degree ledger and FS/QROM reduction remain unproved.',
        'repair_status': 'UNIMPLEMENTED',
        'scope_limit': 'Textual production-call/type/sampler evidence, not a compiler proof, forgery, lower bound on actual security, or external review.',
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    print('FIELD_AUDIT_OBSERVATION challenge_bits=128 priced_bits=256 composed_bits=UNKNOWN repair=UNIMPLEMENTED')


if __name__ == '__main__':
    main()
