#!/usr/bin/env python3
"""Structural guard for this repair, with degraded-source negative controls.
This is an implementation check, not a soundness proof or acceptance oracle.
"""
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[3]
SOURCE = ROOT / 'crates/mprove/src/pcs.rs'

def body(source, name):
    match = re.search(r'^pub fn ' + name + r'\(', source, re.M)
    assert match, name
    stop = re.search(r'^pub fn ', source[match.end():], re.M)
    return source[match.start():match.end() + stop.start()] if stop else source[match.start():]

def check(source):
    prep = body(source, 'prepare_pcs')
    opening = body(source, 'open_prepared_pcs')
    verification = body(source, 'verify_pcs_after_commit')
    wrapper = body(source, 'prove_pcs')
    vwrapper = body(source, 'verify_pcs')
    # Ignore prose when looking for actual forbidden operations.
    clean = lambda s: re.sub(r'//[^\n]*', '', s)
    prep, opening, verification, wrapper, vwrapper = map(clean, [prep, opening, verification, wrapper, vwrapper])
    assert 'Transcript' not in prep and 'vs_claims' not in prep and 'stage_claims' not in prep
    assert 'challenge_' not in prep and 'sample_' not in prep and 'absorb_' not in prep
    assert prep.count('mpcs::commit::commit(') == 1
    assert prep.index('build_g_direct(') < prep.index('mpcs::commit::commit(')
    assert 'commit::commit(' not in opening and 'build_g_direct(' not in opening
    assert 'absorb_bytes(dom::PCS' not in opening
    assert 'LigeritoProver::with_matrix(params, g, matrix)' in opening
    assert 'absorb_bytes(dom::PCS' not in verification
    assert wrapper.index('prepare_pcs(') < wrapper.index('ts.absorb_bytes(dom::PCS') < wrapper.index('open_prepared_pcs(')
    assert vwrapper.index('ts.absorb_bytes(dom::PCS') < vwrapper.index('verify_pcs_after_commit(')

source = SOURCE.read_text()
check(source)
controls = [
    source.replace('let lens: Vec<(u32, usize)> = extra.iter()', 'ts.challenge_field256(dom::PCS);\n    let lens: Vec<(u32, usize)> = extra.iter()', 1),
    source.replace('let PreparedPcs {', 'ts.absorb_bytes(dom::PCS, &prepared.cm_g);\n    let PreparedPcs {', 1),
    source.replace('LigeritoProver::with_matrix(params, g, matrix)', 'LigeritoProver::new(params, g)', 1),
    source.replace('ts.absorb_bytes(dom::PCS, &prepared.cm_g);', '', 1),
    source.replace('ts.absorb_bytes(dom::PCS, &proof.cm_g);', '', 1),
]
for control in controls:
    try:
        check(control)
    except (AssertionError, ValueError):
        continue
    raise AssertionError('degraded source incorrectly accepted')
print('PCS_SPLIT_SOURCE_OK known_good=1 degraded_rejected=5 no_challenge_preparation single_top_commit reused_matrix no_late_absorb')
