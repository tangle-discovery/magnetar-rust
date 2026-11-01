#!/usr/bin/env python3
"""Check saved paired VS measurements and exact proof/claim identity.

This checks source files and recorded data, not an independent native execution.
The normal regime is 2^20; smaller diagnostic evidence requires an explicit flag.
"""
import argparse
import hashlib
import json
import math
from pathlib import Path
import statistics
import struct


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def finite(value, positive=False):
    return type(value) in (int, float) and math.isfinite(value) and (
        value > 0 if positive else value >= 0)


def claim_count(raw):
    """bench-vs encodes repeated code:u32, arity:u32, F256 points/value."""
    position = count = 0
    while position < len(raw):
        require(position + 8 <= len(raw), 'truncated claim header')
        _, arity = struct.unpack_from('<II', raw, position)
        require(arity <= 64, 'unexpected claim arity')
        position += 8 + 32 * (arity + 1)
        require(position <= len(raw), 'truncated full-F256 claim')
        count += 1
    return count


def assess(receipt, data_root, source_root, checkpoint, log_t):
    require(type(log_t) is int and log_t in (16, 20), 'unsupported regime')
    require(len(receipt['warmups']) == 2, 'missing warmup')
    require(all(r['data']['log_t'] == log_t for r in receipt['warmups']), 'wrong regime')
    require(receipt['source_parent'] == checkpoint['source_parent'], 'source parent mismatch')
    for name, expected in checkpoint['files'].items():
        path = source_root / name
        require(path.resolve().is_relative_to(source_root.resolve()), 'unsafe source path')
        require(digest(path) == expected, 'source hash mismatch: ' + name)
    require(digest(data_root.parent / 'input.bin') == receipt['input_sha256'], 'seed mismatch')
    program = source_root / 'guests/scale/bin' / ('fibonacci-scale.e%d.elf' % log_t)
    require(digest(program) == receipt['program_sha256'], 'program mismatch')
    require(len(receipt['pairs']) >= 3, 'fewer than three measured pairs')
    require({r['kind'] for r in receipt['warmups']} == {'baseline', 'candidate'}, 'warmup arms')
    shared_data = shared_proof = shared_claims = None
    medians = {}
    samples = {'baseline': [], 'candidate': []}
    rows = list(receipt['warmups'])
    for index, pair in enumerate(receipt['pairs']):
        require(set(pair) == {'baseline', 'candidate'}, 'missing paired arm')
        for arm in ('baseline', 'candidate'):
            row = pair[arm]
            require(row['kind'] == arm and row['name'] == '%d-%s' % (index, arm), 'pair identity')
            rows.append(row)
            samples[arm].append(row['data']['prove_vs_seconds'])
    names = set()
    for row in rows:
        name = row['name']
        require(type(name) is str and Path(name).name == name and name not in names, 'run name')
        names.add(name)
        require(Path(row['prefix']).name == name, 'run prefix mismatch')
        require(type(row['exit']) is int and row['exit'] == 0, 'unfinished native command')
        for key in ('process_wall_seconds', 'process_user_seconds', 'process_system_seconds'):
            require(finite(row[key]), 'nonfinite process counter: ' + key)
        data = row['data']
        require(json.loads((data_root / (name + '.json')).read_text()) == data, 'run metadata mismatch')
        for key in ('requested_cycles', 'retired', 'nonhalted_virtual_rows', 'padded_rows',
                    'log_t', 'witness_columns', 'a_rom', 'vs_bytes', 'claim_count'):
            require(type(data[key]) is int and data[key] >= 0, 'invalid integer: ' + key)
        require(data['requested_cycles'] == data['padded_rows'] == 1 << log_t, 'wrong regime')
        require(data['log_t'] == log_t and data['retired'] <= 1 << log_t, 'trace geometry')
        require(data['nonhalted_virtual_rows'] == data['retired'], 'bound guest occupancy')
        require(type(data['rejection_controls']) is int and data['rejection_controls'] == 4,
                'rejection controls')
        require(type(data['established_bits']) is int and data['established_bits'] == 0,
                'security scope')
        for key in ('build_seconds', 'prove_vs_seconds', 'verify_vs_seconds'):
            require(finite(data[key], positive=True), 'nonfinite stage time: ' + key)
        identity = {k: data[k] for k in ('requested_cycles', 'retired', 'padded_rows',
                    'nonhalted_virtual_rows', 'log_t', 'witness_columns', 'a_rom', 'vs_bytes', 'claim_count')}
        require(shared_data is None or identity == shared_data, 'workload changed between arms')
        proof = (data_root / (name + '.vs.bin')).read_bytes()
        claims = (data_root / (name + '.claims.bin')).read_bytes()
        require(len(proof) == data['vs_bytes'], 'VS wire length')
        require(claim_count(claims) == data['claim_count'], 'claim framing/count')
        require(hashlib.sha256(proof).hexdigest() == row['vs_sha256'], 'VS wire hash')
        require(hashlib.sha256(claims).hexdigest() == row['claims_sha256'], 'claims hash')
        require(shared_proof is None or proof == shared_proof, 'proof changed between arms/runs')
        require(shared_claims is None or claims == shared_claims, 'claims changed between arms/runs')
        shared_data, shared_proof, shared_claims = identity, proof, claims
    for arm in samples:
        require(all(finite(t, positive=True) for t in samples[arm]), 'invalid paired time')
        medians[arm] = statistics.median(samples[arm])
        require(math.isclose(medians[arm], receipt[arm + '_median_vs_seconds'], rel_tol=1e-12),
                'incorrect declared median')
    ratio = medians['baseline'] / medians['candidate']
    require(math.isclose(ratio, receipt['local_vs_ratio'], rel_tol=1e-12), 'incorrect ratio')
    return {'status': 'SAVED_VS_PAIR_DATA_CONSISTENT', 'source_parent': receipt['source_parent'],
            'trace': shared_data, 'pairs': len(samples['baseline']), 'warmups': 2,
            'median_vs_seconds': medians, 'local_vs_wall_ratio': ratio,
            'proof_sha256': hashlib.sha256(shared_proof).hexdigest(),
            'claims_sha256': hashlib.sha256(shared_claims).hexdigest(),
            'scope': 'Saved source/data consistency only. Native checks are recorded, not rerun here. '
                     'Executable hashes and physical host are declared receipt metadata. '
                     'VS stage only; no whole-prover, paper-rate or established-security claim.'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('receipt', type=Path)
    parser.add_argument('--source-root', type=Path, required=True)
    parser.add_argument('--checkpoint', type=Path, required=True)
    parser.add_argument('--diagnostic-log-t', type=int, choices=[16])
    parser.add_argument('--out', type=Path)
    args = parser.parse_args()
    result = assess(json.loads(args.receipt.read_text()), args.receipt.parent,
                    args.source_root, json.loads(args.checkpoint.read_text()),
                    args.diagnostic_log_t or 20)
    text = json.dumps(result, indent=2) + '\n'
    if args.out:
        args.out.write_text(text)
    else:
        print(text, end='')


if __name__ == '__main__':
    main()
