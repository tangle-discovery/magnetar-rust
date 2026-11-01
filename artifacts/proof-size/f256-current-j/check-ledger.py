#!/usr/bin/env python3
"""Validate native emitted degree vectors against source-derived verifier caps.

The factors/windows in the verifier determine the cap. Emitted coefficient
counts alone are never used to lower that cap. This audits these six paths,
not the complete Magnetar knowledge-soundness theorem.
"""
import copy
import hashlib
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[3]
OUT = Path(__file__).resolve().parent
SOURCES = [
    'crates/mprove/src/memwire256.rs', 'crates/mprove/src/memwire_stages256.rs',
    'crates/mprove/src/memshape256.rs', 'crates/mprove/src/c3.rs',
    'crates/mhash/src/transcript.rs', 'crates/mfield/src/tower256.rs',
    'crates/mpoly/src/lib.rs',
    'crates/mprove/src/state_continuity.rs', 'crates/mprove/src/memstages.rs',
]


def caps(name, label, n):
    if name == 'state':
        return [1] * n
    if name == 'shift':
        return [2] * 21 + [4] * n
    if name == 'store':
        return [2] * 12 + [8] * n
    a, d, _p = {'registers': (6, 2, 2), 'ram': (27, 3, 1), 'scan': (1, 1, 1)}[name]
    if label.startswith(('I2', 'I3', 'I1')):
        return [d + 1] * a + [d + 2] * n
    if label.startswith('delta'):
        return [4] * n
    if label.startswith('nonempty'):
        return [1] * (a // d) + [2] * n
    if label.startswith('bitbind'):
        return [d + 1] * (a + n)
    raise ValueError(label)


def validate(measurement):
    rows = []
    n = measurement['rows']['after']['proof']['log_t']
    assert n == measurement['rows']['before']['proof']['log_t']
    for name, paths in measurement['emitted_degree_vectors'].items():
        for label, emitted in paths.items():
            bound = caps(name, label, n)
            assert len(emitted) == len(bound), (name, label, 'round count')
            assert all(0 <= x <= y for x, y in zip(emitted, bound)), (name, label, 'degree')
            # The known sparse bitbind driver has degree two in its address
            # rounds; the verifier still permits d+1, which is charged here.
            if label.startswith('bitbind'):
                a = {'registers': 6, 'ram': 27, 'scan': 1}[name]
                assert emitted[:a] == [2] * a
            else:
                assert emitted == bound, (name, label, 'emitted contract changed')
            rows.append({'stage': name, 'identity': label, 'rounds': len(bound),
                         'emitted_degrees': emitted, 'verifier_degree_caps': bound,
                         'charged_degree_sum': sum(bound)})
    assert sum(x['charged_degree_sum'] for x in rows) == 962 + 174 * n
    return rows


def main():
    measurement = json.loads((OUT / 'measurement.json').read_text())
    rows = validate(measurement)
    bad = copy.deepcopy(measurement)
    bad['emitted_degree_vectors']['store']['router'][12] = 9
    try:
        validate(bad)
    except AssertionError:
        pass
    else:
        raise AssertionError('degree-nine store canary accepted')
    inventory, hashes = [], {}
    for file in SOURCES:
        data = (ROOT / file).read_bytes()
        hashes[file] = hashlib.sha256(data).hexdigest()
        original = subprocess.check_output(['git', 'show', f'02eb8e9:{file}'], cwd=ROOT)
        assert data == original, (file, 'source changed from measured production tree')
        if file.endswith(('memwire256.rs', 'memwire_stages256.rs', 'memshape256.rs')):
            source = data.decode()
            assert 'challenge_field(' not in source
            assert '.to_k(' not in source
            for no, line in enumerate(source.splitlines(), 1):
                if re.search(r'\b(?:challenge_fld|challenge_vec|challenge_field256)\(', line):
                    inventory.append({'source': file, 'line': no, 'text': line.strip()})
    out = {
        'scope': 'six repaired paths; conditional interactive sumcheck term only',
        'production_source_commit': '02eb8e9',
        'test_source_commit': '25f49c1',
        'root_base': '464ca04',
        'source_sha256': hashes,
        'field': {'type': 'shared mfield::tower256::F256', 'cardinality': str(1 << 256),
                  'ordinary_draw': 'all 32 SHA-256 digest bytes, no low-half adapter',
                  'delta_r': 'reject vector if any 1+r+r^2 is zero; coordinate support at least Q-2',
                  'delta_r_prime_C': 'derived rational r^3/(1+r+r^2) and product(1+r+r^2); correlated, not independent draws',
                  'weights': 'eq6(q,c) in F256; correlated polynomial weights, not fresh randomness',
                  'public_subfield_constants': 'Boolean table entries, fixed packing basis and distinct interpolation nodes 0..8 only'},
        'native_log_t': measurement['rows']['after']['proof']['log_t'],
        'degree_rows': rows,
        'charged_degree_sums': {name: sum(r['charged_degree_sum'] for r in rows if r['stage'] == name)
                                for name in measurement['emitted_degree_vectors']},
        'symbolic_degree_sums': {'registers': '180+69*n', 'ram': '702+64*n', 'scan': '14+28*n',
                                 'state': 'n', 'shift': '42+4*n', 'store': '24+8*n',
                                 'six_paths': '962+174*n'},
        'conditional_interactive_SC_error': '(962+174*n)/2^256, assuming all terminal polynomial evaluations soundly discharged',
        'dependent_paths_outside_six_path_sum': [
            {'path': 'adjacent-state continuity', 'source': 'crates/mprove/src/state_continuity.rs:67-168',
             'field': 'F256 for column/row points, weights, rounds and terminal values',
             'SC_degree_sum': '2*n',
             'conditional_detection_plus_SC': '(ceil(log2(state_width))+3*n)/Q',
             'binding': 'domain, log_t, width and initial value before column/row draws; input_value before indexed three-coefficient rounds; output_value before next stage'},
            {'path': 'tape wrappers consumed by scan', 'source': 'crates/mprove/src/memstages.rs:1239,1426-2175,2400-2424,2759-2843',
             'field': 'fresh_point returns F128; D4 value F128; compact SC round draws F256 through RecordingBridge/TsBridge',
             'status': 'declared remaining field-support gap in root gaps.json; not repaired or priced by this branch'},
            {'path': 'Shout', 'source': 'crates/mprove/src/memstages.rs:3368-3369,3655-3656,3737-3738',
             'field': 'root464+five still contains F128 gamma/outer weighting points',
             'status': 'separately owned Shout commits 45a8a1b/416b854; not included in this branch or any checks claimed here'},
        ],
        'additional_obligations': [
            'Each Delta collision polynomial is nonzero for an invalid Boolean component; after clearing denominators its degree is at most 3 per r coordinate, hence 3*w/(Q-2) detection error, plus n/Q for cycle weighting, conditional on fixed committed Boolean tables.',
            'Nonempty cycle weighting detects a fixed nonzero row-parity defect with error at most n/Q; parity plus the separately established at-most-one condition gives exact-one.',
            'Bitbind gamma is sampled after the bit messages; a fixed nonzero residual vector gives at most 1/Q batching error. Its bit columns and component claims must be discharged against the same source.',
            'eq6 compression, priors, increment decompositions and fresh claims require committed coefficient/source binding; no extra standalone error is credited from an equality of adaptive unbound messages.',
            'State final-XOR checks halted/retired aggregate only. The separately implemented F256 adjacent-state continuity argument and entry/exit bindings remain necessary.',
            'Public shift/store routing tables, fetch selectors, flags, lowbits, StoreCopy, Rs1v, ShiftOut and IncRAM terminal claims require exact common-commitment discharge.',
            'C3 statement and early cm_G bind program, input/output, geometry, retired and exact requested budget before first challenge; this ledger does not settle every virtual consumer.',
            'Add Virtual Spartan, Shout, continuity, batching/ring-switching, initial-memory and PCS proximity/extraction errors, and a valid exact noninteractive theorem in its adversary/query regime.',
            'The transcript uses a 32-bit shared draw counter. The schedule must remain below wraparound, including Delta retries; no unbounded adversarial retry theorem is inferred here.',
        ],
        'challenge_source_inventory': inventory,
        'canaries': {'degree_nine_store_rejected': True},
        'security_bits': 0, 'target': 120,
    }
    (OUT / 'degree-support-ledger.json').write_text(json.dumps(out, indent=2) + '\n')
    print(json.dumps({'degree_rows': len(rows), 'challenge_sites_including_wrappers': len(inventory),
                      'charged_sum_at_native_n': sum(x['charged_degree_sum'] for x in rows),
                      'canary': 'degree9 store REJECT', 'whole_system': 'UNESTABLISHED'}))


if __name__ == '__main__':
    main()
