#!/usr/bin/env python3
"""Measure the source-derived decoded adapter and replay encoded/core controls."""
import argparse
import copy
import json
import math
from pathlib import Path
import re
import shutil
import statistics
import subprocess
from run import ROOT, measure, sha, write
from report import replay
from generate_decoded import audit

STAGES = ['vk_parse', 'public_json_parse', 'proof_parse_decoded', 'verify_encoded_api', 'verify_decoded_core']
CASES = [('honest', None, None), ('wrong-proof', '--proof', 'wrong-proof.bin'),
         ('wrong-public', '--public', 'wrong-public.json'), ('wrong-key', '--vk', 'wrong-key.bin'),
         ('wrong-request', '--cycles', None), ('v4-proof', '--proof', 'v4-proof.bin')]


def assess_decoded(text, expected):
    rows = [json.loads(line) for line in text.splitlines() if line.startswith('{')]
    scopes = [r for r in rows if r['type'] == 'scope']; assert len(scopes) == 1
    scope = scopes[0]
    assert scope['schema'] == 3 and scope['decoded_core_available'] is True
    assert scope['input_io'] == 'outside_stage_timing' and scope['warmups'] == 1 and scope['trials'] == 3
    assert scope['decoded_core_kind'] == 'benchmark_private_source_roundtrip_adapter'
    verdicts = [r for r in rows if r['type'] == 'verdict']; assert len(verdicts) == 1
    v = verdicts[0]
    assert v['equivalent'] is True and v['accepted'] is expected and v['encoded_accepted'] is expected
    assert v['encoded_calls'] == 4 and v['decoded_calls'] in [0, 4]
    summary = {}
    for stage in STAGES:
        samples = [r for r in rows if r['type'] == 'sample' and r['stage'] == stage]
        if stage == 'verify_decoded_core' and v['decoded_calls'] == 0:
            assert not samples and not expected and not v['parse_ok'] and v['rejection_stage'] == 'parse'
            summary[stage] = None
            continue
        assert [r['run'] for r in samples] == list(range(4)), stage
        assert [r['role'] for r in samples] == ['warmup', 'trial', 'trial', 'trial']
        for r in samples:
            for key in ['wall_ns', 'cpu_ns']:
                assert type(r[key]) is int and r[key] > 0 and math.isfinite(r[key])
            assert type(r['ok']) is bool
            assert (r['error'] is None) if r['ok'] else isinstance(r['error'], str) and bool(r['error'])
        if stage.startswith('verify_'):
            assert all(r['ok'] is expected for r in samples)
        elif stage != 'proof_parse_decoded' or expected:
            assert all(r['ok'] for r in samples)
        else:
            assert all(r['ok'] is v['parse_ok'] for r in samples)
        summary[stage] = {'warmup': samples[0], 'trials': samples[1:],
            'median': {key: statistics.median(r[key] for r in samples[1:]) for key in ['wall_ns', 'cpu_ns']}}
    assert v['decoded_calls'] == (4 if v['parse_ok'] else 0)
    rss = [r for r in rows if r['type'] == 'rss']; assert len(rss) == 1
    assert type(rss[0]['rss_kib']) is int and rss[0]['rss_kib'] > 0
    assert rss[0]['scope'] == 'whole_decoded_helper_lifetime_including_input_io_all_parsing_encoded_warmup_trials_and_decoded_warmup_trials'
    return {'stages': summary, 'scope': scope, 'verdict': v, 'rss': rss[0]}


def calibrate(text):
    assess_decoded(text, True)
    rows = [json.loads(line) for line in text.splitlines() if line.startswith('{')]
    cases = []
    for stage in STAGES:
        cases.append((stage + '-missing', [r for r in rows if not (r.get('stage') == stage and r.get('run') == 3)]))
        for key, value in [('wall_ns', float('nan')), ('cpu_ns', None), ('wall_ns', 0)]:
            data = copy.deepcopy(rows)
            next(r for r in data if r.get('stage') == stage and r.get('run') == 2)[key] = value
            cases.append((stage + '-' + key + '-' + str(value), data))
    for kind in ['scope', 'rss', 'verdict']:
        cases.append(('missing-' + kind, [r for r in rows if r['type'] != kind]))
    cases.append(('report-only', [r for r in rows if r['type'] in ['rss', 'verdict']]))
    data = copy.deepcopy(rows); next(r for r in data if r['type'] == 'verdict')['equivalent'] = False
    cases.append(('disagreement', data))
    data = copy.deepcopy(rows); next(r for r in data if r['type'] == 'verdict')['decoded_calls'] = 0
    cases.append(('unexecuted-core', data))
    for label, data in cases:
        try:
            assess_decoded('\n'.join(json.dumps(r) for r in data), True)
        except (AssertionError, ValueError, KeyError, TypeError):
            continue
        raise AssertionError('degraded decoded receipt accepted: ' + label)
    return {'known_good': 'accepted', 'degraded_rejected': [label for label, _ in cases]}


def run(out, verify_only):
    source = json.loads((out / 'identity.json').read_text())
    assert not subprocess.check_output(['git', 'diff', source['source'], '--', 'crates', 'vendor', '.cargo', 'Cargo.toml', 'Cargo.lock'], cwd=ROOT)
    generation = json.loads((ROOT / 'benches/verify-growth-v5/decoded-generation.json').read_text())
    assert generation['roundtrip_equal'] and generation['original_verifier_sha256'] == generation['roundtrip_verifier_sha256']
    assert generation['source_sha256'] == sha(ROOT / 'crates/mprove/src/c3.rs')
    audit((ROOT / 'crates/mprove/src/c3.rs').read_text(),
          (ROOT / 'benches/verify-growth-v5/src/decoded_adapter.rs').read_text(), generation)
    binary = out / 'frozen-bin/verify-growth-decoded'
    if not verify_only:
        shutil.copy2(ROOT / 'benches/verify-growth-v5/target/release/verify-growth-decoded', binary)
        write(out / 'decoded-identity.json', {'source': source['source'], 'base_identity_sha256': sha(out / 'identity.json'),
            'binary_sha256': sha(binary), 'generation': generation,
            'compiler': subprocess.check_output(['rustc', '-vV'], text=True),
            'code_scope': 'benchmark-private assembly; root shared primitives/codecs/interfaces/parameters untouched',
            'cpu_scope': 'process CPU clock; counter overhead included', 'rss_scope': 'whole helper lifetime, not per-call or incremental'})
        for k in [12, 14, 16, 18, 20]:
            dest = out / f'e{k}'; jail = dest / 'verify-inputs'
            base = ['--vk', 'vk.bin', '--cycles', str(1 << k), '--proof', 'proof.bin', '--public', 'public.json']
            receipt = {'k': k, 'source': source['source'], 'decoded_identity_sha256': sha(out / 'decoded-identity.json'),
                'proof_sha256': sha(dest / 'proof.bin'), 'cases': {}}
            for label, flag, value in CASES:
                flags = list(base)
                if flag: flags[flags.index(flag) + 1] = str((1 << k) - 1) if label == 'wrong-request' else value
                row, text = measure(out, [binary, *flags], label + '-decoded-v3', cwd=jail, forbidden=dest / 'guest.elf')
                assert row['exit'] == (0 if label == 'honest' else 1), text
                parsed = assess_decoded(text, label == 'honest')
                assert parsed['scope']['source_sha256'] == generation['source_sha256']
                receipt['cases'][label] = {'process': row, 'in_process': parsed}
                if label == 'honest': write(dest / 'decoded-calibration.json', calibrate(text))
            write(dest / 'decoded-receipt.json', receipt)
            print(f'DECODED_V3_e{k}_HONEST_REJECTION_EQUIVALENCE_PASS', flush=True)
    return report(out)


def report(out):
    native = replay(out)
    assert not native['missing_rungs']
    identity = json.loads((out / 'decoded-identity.json').read_text())
    assert sha(out / 'frozen-bin/verify-growth-decoded') == identity['binary_sha256']
    rows = []
    for base in native['rows']:
        k = base['k']; dest = out / f'e{k}'
        r = json.loads((dest / 'decoded-receipt.json').read_text())
        assert r['source'] == native['source'] and r['decoded_identity_sha256'] == sha(out / 'decoded-identity.json')
        assert r['proof_sha256'] == sha(dest / 'proof.bin')
        for label, _, _ in CASES:
            case = r['cases'][label]; p = dest / 'verify-inputs' / (label + '-decoded-v3.log')
            assert sha(p) == case['process']['log_sha256']
            log = p.read_text()
            assert 'LANDLOCK_PROGRAM_READ_DENIED' in log
            m = re.search(r'NATIVE_WAIT4 wall_ns=(\d+) user_s=([0-9.]+) system_s=([0-9.]+) rss_kib=(\d+)', log)
            assert m
            process = case['process']
            assert process['wall_s'] == int(m[1]) / 1e9
            assert process['cpu_s'] == float(m[2]) + float(m[3])
            assert process['rss_kib'] == int(m[4])
            assert process['exit'] == (0 if label == 'honest' else 1)
            assert assess_decoded(log, label == 'honest') == case['in_process']
        h = r['cases']['honest']['in_process']
        rows.append({**base, 'decoded': {name: stage['median'] for name, stage in h['stages'].items()},
            'decoded_helper_lifetime_rss_kib': r['cases']['honest']['process']['rss_kib'],
            'internal_final_getrusage_rss_kib': h['rss']['rss_kib'],
            'rejection_stages': {name: r['cases'][name]['in_process']['verdict']['rejection_stage'] for name, _, _ in CASES[1:]}})
    wall = rows[-1]['decoded']['verify_decoded_core']['wall_ns'] / rows[0]['decoded']['verify_decoded_core']['wall_ns']
    cpu = rows[-1]['decoded']['verify_decoded_core']['cpu_ns'] / rows[0]['decoded']['verify_decoded_core']['cpu_ns']
    growth = [{'from': a['k'], 'to': b['k'], 'trace_ratio': 1 << (b['k'] - a['k']),
               'proof_byte_ratio': b['proof_bytes'] / a['proof_bytes']}
              for a, b in zip(rows, rows[1:])]
    assert all(r['vk_bytes'] <= 4096 for r in rows)
    assert all(g['trace_ratio'] == 4 and g['proof_byte_ratio'] <= 2 for g in growth)
    result = {'source': native['source'], 'full_system_bits': 0, 'native_status': native['status'],
        'whole_process_wall_growth': native['whole_process_wall_growth'], 'whole_process_cpu_growth': native['whole_process_cpu_growth'],
        'decoded_core_wall_growth': wall, 'decoded_core_cpu_growth': cpu,
        'trace_growth': 256, 'retired_growth': rows[-1]['retired'] / rows[0]['retired'],
        'adjacent_proof_growth': growth,
        'rss_scope': 'complete helper child lifetime from external Linux wait4; internal final getrusage snapshot retained separately',
        'scope': 'measured frozen rc5 source only; private source-roundtrip decoded adapter using existing public shared primitives; no timer subtraction, speedup claim or hardware normalization; later root-main counter guard unmeasured',
        'rows': rows, 'native_logs_replayed': 150, 'decoded_native_logs_replayed': 30,
        'generation': identity['generation']}
    write(out / 'joint-summary.json', result)
    text = ['Measured rc5 true-trace verifier growth: ' + native['status'] + '.', '',
        'Source `' + native['source'] + '`. Full-system established security: 0 bits. '
        'The later root-main counter-guard revision is outside this measurement.', '',
        'Whole-process: exec, loading, parsing and verification; one warmup plus median of three trials. '
        'RSS is each process’s whole-lifetime high-water mark.', '',
        '| log2(T) | Retired | Halted | Proof B | VK B | Wall ms | CPU ms | RSS KiB |',
        '|---:|---:|---:|---:|---:|---:|---:|---:|']
    for r in rows:
        p = r['whole_process'];text.append(f'| {r["k"]} | {r["retired"]} | {r["halted_rows"]} | {r["proof_bytes"]} | {r["vk_bytes"]} | {p["wall_s"]*1000:.3f} | {p["cpu_s"]*1000:.3f} | {p["rss_kib"]} |')
    text += ['', 'In-process: file loading outside timing; every cell is median wall / CPU milliseconds '
        'after one warmup and three trials. CPU includes process-clock counter overhead. The decoded '
        'core borrows retained decoded objects; its private assembly is generated from the exact production '
        'body with decoder substitutions and one output-geometry consistency guard. All cryptographic '
        'routines remain the shared public APIs. Different timer boundaries establish no speedup.', '',
        '| log2(T) | VK parse | Public parse | Proof parse | Encoded API | Decoded core | Helper lifetime RSS KiB |',
        '|---:|---:|---:|---:|---:|---:|---:|']
    for r in rows:
        cells=[]
        for name in STAGES:
            p=r['decoded'][name]; cells.append(f'{p["wall_ns"]/1e6:.6f} / {p["cpu_ns"]/1e6:.6f}')
        text.append('| '+str(r['k'])+' | '+' | '.join(cells)+' | '+str(r['decoded_helper_lifetime_rss_kib'])+' |')
    text += ['', f'Whole-process e20/e12 growth: wall {native["whole_process_wall_growth"]:.4f}×; CPU {native["whole_process_cpu_growth"]:.4f}×. '
        f'Decoded adapter growth: wall {wall:.4f}×; CPU {cpu:.4f}×. These are separate same-boundary ratios.', '',
        'All five honest cases and twenty-five rejection cases passed. Encoded and decoded outcomes agree. '
        'A malformed typed-proof control may reject during parsing; its core timer is recorded as unavailable, '
        'rather than fabricated. Every honest decoded-core row has four real calls. All 180 native logs '
        'include Landlock program-read denial receipts. The e20 prover launched once; no v4 prove was run.', '']
    (out / 'joint-tables.md').write_text('\n'.join(text))
    print('DECODED_V3_FULL_RAW_REPLAY_PASS native_logs=150 decoded_logs=30 honest=5 rejections=25')
    return result


if __name__ == '__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--out',type=Path,required=True);ap.add_argument('--verify-only',action='store_true')
    args=ap.parse_args();run(args.out.resolve(),args.verify_only)
