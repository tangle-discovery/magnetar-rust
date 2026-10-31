#!/usr/bin/env python3
"""Source-bound logical tape/work accounting; no performance or security claim.

Run from the repository root. Counts payload bytes, not allocator or peak RSS.
Source guards fail if the counted representation changes.
"""
import argparse
import hashlib
import json
import math
from pathlib import Path
import re
import subprocess


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--repo', default='.')
    ap.add_argument('--log-t', type=int, default=20)
    ap.add_argument('--output-bytes', type=int, default=8)
    args = ap.parse_args()
    root = Path(args.repo).resolve()
    if not 0 <= args.log_t <= 36 or not 0 <= args.output_bytes <= 1048576:
        raise SystemExit('input outside declared accounting envelope')
    paths = ['crates/mprove/src/memstages.rs', 'crates/mprove/src/c3.rs',
             'crates/mprove/src/pcs.rs', 'docs/sources/magnetar-2026-2423.txt',
             'crates/mfield/src/lib.rs', 'crates/msumcheck/src/compact.rs']
    src = {p: (root / p).read_text() for p in paths}
    tape = src[paths[0]]
    start = tape.index('pub fn tape_component_lens(')
    stop = tape.index('\npub fn kb(', start)
    component_body = tape[start:stop]
    raw = re.findall(r'\((AUX_\w+), ([tq]) \+ (\d+)\)', component_body)
    if len(raw) != 10 or '(AUX_EQM + k as u32, t + 4)' not in component_body:
        raise SystemExit('tape geometry changed: rederive accounting')
    guards = ['let mut f_off = vec![K::ZERO; t];',
              'let mut f_offs = vec![K::ZERO; t];',
              'let mut f_lf = Vec::with_capacity(t);',
              'let f_rl: Vec<K> = (0..t)',
              'let mut f_rj = vec![K::ZERO; t * 8];']
    if not all(s in tape for s in guards):
        raise SystemExit('dense field tables changed: rederive accounting')
    if 'std::sync::Arc::new(tape_tab)' not in src[paths[1]]:
        raise SystemExit('tape witness representation changed')
    if 'pub struct K(pub u128);' not in src[paths[4]]:
        raise SystemExit('field storage changed: rederive accounting')
    if 'words: vec![0u128; bits.div_ceil(128)]' not in src[paths[5]]:
        raise SystemExit('packed storage changed: rederive accounting')
    t = 1 << args.log_t
    q = max(1, args.output_bytes).bit_length() - 1
    if (1 << q) < max(1, args.output_bytes):
        q += 1
    components = []
    for name, axis, offset in raw:
        log_len = (args.log_t if axis == 't' else q) + int(offset)
        components.append({'component': name, 'log_len': log_len,
                           'logical_bits': 1 << log_len,
                           'logical_packed_bytes': ((1 << log_len) + 7) // 8,
                           'packed_payload_bytes': ((1 << log_len) + 127) // 128 * 16})
    for k in range(q):
        components.append({'component': f'AUX_EQM+{k}', 'log_len': args.log_t + 4,
                           'logical_bits': t * 16, 'logical_packed_bytes': t * 2,
                           'packed_payload_bytes': (t * 16 + 127) // 128 * 16})
    packed = sum(c['packed_payload_bytes'] for c in components)
    dense_field = 12 * t * 16
    tape_copy = 128 * t // 8
    witness = packed + dense_field + tape_copy
    manifest = json.loads((root / 'magnetar.json').read_text())
    queries = manifest['parameters']['queries']
    rate = manifest['parameters']['rate']
    bits = queries * math.log2(2 / (1 + rate))
    doc = {
        'classification': 'source-bound logical accounting; unsafe baseline; no tuning',
        'source_commit': subprocess.check_output(['git', '-C', str(root), 'rev-parse', 'HEAD'], text=True).strip(),
        'source_sha256': {p: hashlib.sha256((root / p).read_bytes()).hexdigest() for p in paths},
        'input': {'log_t': args.log_t, 'rows': t, 'output_bytes': args.output_bytes, 'log_l2': q},
        'tape_components': components,
        'tape_packed_aux_payload_bytes': packed,
        'tape_dense_f128_payload_bytes': dense_field,
        'tape_dense_field_counts': {'f_off': t, 'f_offs': t, 'f_lf': t, 'f_rl': t, 'f_rj': 8*t},
        'tape_segment_copy_payload_bytes': tape_copy,
        'combined_retained_payload_bytes': witness,
        'prepare_extra_clone_payload_bytes': packed,
        'combined_with_prepare_clone_payload_bytes': witness + packed,
        'limits': ['Counts logical payloads, not measured live bytes or RSS.',
                   'Does not include StepRecords, shared witness, G, RS encoding, Merkle tree or sumcheck scratch.',
                   'The prepare clone coexistence is source-derived; allocator/lifetime peaks need sampling.',
                   'Source component bits are bit-packed; full F256 arithmetic is used for some sums, F128 remains elsewhere.',
                   'Output8 and logT20 are scenario inputs, not proof that a measured trace has that shape.'],
        'paper_cost_model': {
            'source': 'Magnetar2026/2423 mounted text; sections2.2,5.2,5.3,5.4,6.1,Tables2/3/6/8',
            'virtual_spartan': 'Two outer reductions plus one shared inner; per-segment exact linear identity; virtual claims consumed by auxiliary reductions.',
            'router': 'Linear prover work in trace length for fixed routing; public sparse tensor evaluated by verifier.',
            'mosaic': 'Only direct/aux components; zero-padding to aligned subcubes; no per-component adapter; batching degree2 with log2(G_bits) rounds.',
            'tape': 'Current implementation-specific construction: component bits=(592+16*log_l2)*T+8*2^log_l2, packed before G.',
            'paper_per_stage_seconds': None,
            'reason': 'Paper tables publish aggregate costs; per-stage time is unavailable, not zero.',
            'table3_fibonacci_e20_cycles_per_s': 7540000,
            'table3_fibonacci_e20_aggregate_prove_s_derived': t/7540000 if args.log_t == 20 else None,
            'hardware': '12 M4 Max performance cores,128GiB; median3 after warmup; proving excludes execution/trace construction.'},
        'parameter_only': {'queries': queries, 'rate': rate, 'bits_per_partial_level': bits,
                           'bits_ten_level_union': bits-math.log2(10),
                           'actual_f128_4866_unit_conditional_bits':128-math.log2(4866),
                           'whole_system_bound_established': False,
                           'security_bits_declared': manifest['security_bits']},
    }
    print(json.dumps(doc, indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
