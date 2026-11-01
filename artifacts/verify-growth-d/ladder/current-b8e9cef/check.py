#!/usr/bin/env python3
"""Check the delivered native receipts and bytes; missing evidence stays UNKNOWN."""
import argparse
import copy
import hashlib
import json
import math
from pathlib import Path
import statistics
import struct

HERE = Path(__file__).resolve().parent
POINTS = [12, 14, 16, 18, 20]
CONTROLS = ['modified-proof', 'modified-public', 'different-key', 'different-request']


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def validate(row, folder, freeze):
    k = row['k']
    require(row['status'] == 'NATIVE_HONEST_AND_REJECTION_COMPLETE', 'incomplete rung')
    require(row['source'] == freeze['protocol_source_commit'], 'source mismatch')
    require(row['seed_hex'] == freeze['seed_hex'], 'seed mismatch')
    require(row['frozen_binary_hashes'] == freeze['binary_hashes'], 'binary mismatch')
    require(row['quota'] == freeze['quota'], 'quota mismatch')
    if 'rematerialization' in freeze:
        require(row['verification_identity_sha256'] == freeze['rematerialization']['identity_sha256'],
                'mixed physical verification environments')
        identity = json.loads((folder.parent / 'identity.json').read_text())
        require(row['verification_native_session'] == identity['native_provider_session'], 'mixed native sessions')
    trace = json.loads((folder / 'trace.json').read_text())
    require(trace == row['trace'], 'trace receipt mismatch')
    require(trace['requested_cycles'] == trace['T'] == 1 << k, 'requested/T mismatch')
    require(trace['active_micro_rows'] + trace['halted_rows'] == trace['T'], 'occupancy accounting')
    require(0 < trace['halted_rows'] <= 8, 'short halted or missing terminal trace')
    require(trace['retired'] == trace['active_micro_rows'], 'retired/virtual difference undisclosed')
    require(trace['occupancy'] == trace['active_micro_rows'] / trace['T'], 'occupancy ratio')
    for name, digest in row['hashes'].items():
        require(sha(folder / name) == digest, 'file digest mismatch: ' + name)
    proof = (folder / 'proof.bin').read_bytes()
    require(proof[:4] == b'MAGP', 'proof magic')
    require(struct.unpack_from('<II', proof, 8) == (k, trace['retired']), 'proof trace header')
    require(len(proof) == row['proof_bytes'], 'proof byte mismatch')
    require((folder / 'vk.bin').stat().st_size == row['vk_bytes'] <= 4096, 'VK size')
    public = json.loads((folder / 'public.json').read_text())
    require(public['input'] == row['seed_hex'], 'public input mismatch')
    require(public['output'] == trace['output'] == row['independent_qemu']['output_hex'], 'independent output mismatch')
    require(row['landlock_canary'] == 'LANDLOCK_ALLOWED_PROOF_DENIED_PROGRAM', 'program-denial canary')
    require(sha(folder / 'verify-inputs/proof.bin') == sha(folder / 'proof.bin'), 'timing different proof')
    honest = row['honest']
    require(honest['warmup']['exit'] == 0, 'warmup not honest')
    require(len(honest['trials']) == 3, 'not median3')
    for trial in honest['trials'] + [honest['warmup']]:
        require(trial['exit'] == 0 and trial['landlock'], 'honest did not accept in jail')
        require(trial['quota'] == freeze['quota'], 'trial quota mismatch')
        require(trial['resource_scope'].startswith('verifier child forked from native launcher'), 'resource attribution')
        for key in ['wall_s', 'cpu_s', 'rss_kib']:
            require(isinstance(trial[key], (int, float)) and math.isfinite(trial[key]) and trial[key] > 0,
                    'missing/nonfinite measurement ' + key)
    for key in ['wall_s', 'cpu_s', 'rss_kib']:
        require(honest['medians'][key] == statistics.median(t[key] for t in honest['trials']), 'wrong median')
    for label in CONTROLS:
        neg = row['rejection'][label]
        require(neg['exit'] == 1 and neg['landlock'] and 'magnetar-verify: REJECT' in neg['reason'], 'rejection missing ' + label)
        if 'rematerialization' in freeze:
            require(len(neg['trials']) == 3, 'rejection not median3 ' + label)
            for trial in [neg['warmup']] + neg['trials']:
                require(trial['exit'] == 1 and trial['landlock'] and 'magnetar-verify: REJECT' in trial['reason'],
                        'rejection did not reject in jail ' + label)
                require(trial['quota'] == freeze['quota'], 'rejection quota mismatch')
                for key in ['wall_s', 'cpu_s', 'rss_kib']:
                    require(isinstance(trial[key], (int, float)) and math.isfinite(trial[key]) and trial[key] > 0,
                            'rejection missing/nonfinite measurement ' + key)
            for key in ['wall_s', 'cpu_s', 'rss_kib']:
                require(neg['medians'][key] == statistics.median(t[key] for t in neg['trials']), 'wrong rejection median')
    return row


def assess(base):
    freeze = json.loads((base / 'freeze.json').read_text())
    for name, digest in freeze['binary_hashes'].items():
        require(sha(base / 'frozen-bin' / name) == digest, 'frozen binary changed')
    rows, pending = [], []
    for k in POINTS:
        p = base / f'e{k}/receipt.json'
        if not p.exists():
            pending.append(k)
            continue
        row = json.loads(p.read_text())
        if row.get('status') != 'NATIVE_HONEST_AND_REJECTION_COMPLETE':
            pending.append(k)
            continue
        rows.append(validate(row, p.parent, freeze))
    ratios = []
    for a, b in zip(rows, rows[1:]):
        if b['k'] != a['k'] + 2:
            continue
        ratio = b['proof_bytes'] / a['proof_bytes']
        ratios.append({'from': a['k'], 'to': b['k'], 'trace_ratio': 4, 'proof_byte_ratio': ratio, 'pass': ratio <= 2})
    result = {'status': 'UNKNOWN' if pending else 'COMPLETE', 'pending_rungs': pending,
              'source': freeze['protocol_source_commit'], 'completed': len(rows),
              'security_bits_established': 0, 'proof_growth': ratios,
              'rows': [{'k': r['k'], 'trace': r['trace'], 'proof_bytes': r['proof_bytes'], 'vk_bytes': r['vk_bytes'],
                        'verify_median': r['honest']['medians'], 'internal_wall_ms': r['internal_wall_ms']} for r in rows]}
    if not pending:
        ratio = rows[-1]['honest']['medians']['wall_s'] / rows[0]['honest']['medians']['wall_s']
        cpu = rows[-1]['honest']['medians']['cpu_s'] / rows[0]['honest']['medians']['cpu_s']
        real = rows[-1]['trace']['retired'] / rows[0]['trace']['retired']
        result.update(verifier_wall_growth=ratio, verifier_cpu_growth=cpu, committed_trace_growth=256,
                      retired_growth=real, target_pass=ratio <= 8 and real >= 256 and all(x['pass'] for x in ratios))
    return result


def calibrate(base):
    freeze = json.loads((base / 'freeze.json').read_text())
    folder = base / 'e12'
    good = json.loads((folder / 'receipt.json').read_text())
    validate(good, folder, freeze)
    mutations = [lambda r: r['honest']['trials'].pop(),
                 lambda r: r['honest']['trials'][0].update(wall_s=float('nan')),
                 lambda r: r['honest']['trials'][0].update(cpu_s=0),
                 lambda r: r['rejection'].pop('modified-proof'),
                 lambda r: r['rejection']['modified-public'].update(exit=0),
                 lambda r: r['honest']['medians'].update(wall_s=1),
                 lambda r: r.update(seed_hex='00' * 32),
                 lambda r: r.update(source='stale-source'),
                 lambda r: r['hashes'].update(**{'proof.bin': '00' * 32}),
                 lambda r: r.update(status='INCOMPLETE')]
    if 'rematerialization' in freeze:
        mutations += [lambda r: r.update(verification_identity_sha256='00' * 32),
                      lambda r: r.update(verification_native_session='stale-session'),
                      lambda r: r['rejection']['different-key']['trials'].pop(),
                      lambda r: r['rejection']['different-key']['trials'][0].update(wall_s=float('nan')),
                      lambda r: r['rejection']['different-request']['warmup'].update(exit=0)]
    for mutate in mutations:
        bad = copy.deepcopy(good)
        mutate(bad)
        try:
            validate(bad, folder, freeze)
        except (ValueError, KeyError):
            continue
        raise AssertionError('degraded receipt was credited')
    print(f'RECEIPT_RULER_CALIBRATION_PASS good=1 degraded_rejected={len(mutations)}')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--dir', type=Path, default=HERE)
    parser.add_argument('--calibrate', action='store_true')
    args = parser.parse_args()
    if args.calibrate:
        calibrate(args.dir)
    result = assess(args.dir)
    (args.dir / 'assessment.json').write_text(json.dumps(result, indent=2) + '\n')
    print(f'LADDER_RECEIPTS_CHECK_PASS completed={result["completed"]}/5 verdict={result["status"]}')


if __name__ == '__main__':
    main()
