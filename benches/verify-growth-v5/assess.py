#!/usr/bin/env python3
"""Validate complete raw helper samples; never infer absent timing or receipts."""
import copy
import json
import math
import statistics
import sys
from pathlib import Path

STAGES = ['vk_parse', 'public_json_parse', 'proof_envelope_parse', 'proof_full_parse',
          'verify_api_including_proof_decode']


def assess(text, expected):
    rows = [json.loads(line) for line in text.splitlines() if line.startswith('{')]
    scopes = [r for r in rows if r.get('type') == 'scope']
    assert len(scopes) == 1
    scope = scopes[0]
    assert scope['warmups'] == 1 and scope['trials'] == 3
    assert scope['decoded_core_available'] is False
    assert scope['input_io'] == 'outside_stage_timing'
    summary = {}
    for stage in STAGES:
        samples = [r for r in rows if r.get('type') == 'sample' and r['stage'] == stage]
        assert [r['run'] for r in samples] == list(range(4)), stage
        assert [r['role'] for r in samples] == ['warmup', 'trial', 'trial', 'trial']
        for r in samples:
            for key in ['wall_ns', 'cpu_ns']:
                assert type(r[key]) is int and r[key] > 0 and math.isfinite(r[key])
            assert type(r['ok']) is bool
            if r['ok']:
                assert r['error'] is None
            else:
                assert isinstance(r['error'], str) and r['error']
        if stage == STAGES[-1]:
            assert all(r['ok'] is expected for r in samples)
        elif stage not in ['proof_envelope_parse', 'proof_full_parse']:
            assert all(r['ok'] for r in samples)
        if expected:
            assert all(r['ok'] for r in samples)
        summary[stage] = {'warmup': samples[0], 'trials': samples[1:], 'median': {
            k: statistics.median(r[k] for r in samples[1:]) for k in ['wall_ns', 'cpu_ns']}}
    verdict = [r for r in rows if r.get('type') == 'verdict']
    assert len(verdict) == 1 and verdict[0]['accepted'] is expected and verdict[0]['verifier_calls'] == 4
    rss = [r for r in rows if r.get('type') == 'rss']
    assert len(rss) == 1 and type(rss[0]['rss_kib']) is int and rss[0]['rss_kib'] > 0
    assert rss[0]['scope'] == 'whole_helper_process_lifetime_including_input_io_parsers_warmup_and_all_trials'
    return {'stages': summary, 'rss': rss[0], 'decoded_core': 'UNKNOWN: no public decoded C3 verification entry point'}


def calibrate(text):
    assess(text, True)
    rows = [json.loads(line) for line in text.splitlines() if line.startswith('{')]
    mutations = []
    for stage in STAGES:
        mutations.append((stage + '-missing', [r for r in rows if not
            (r.get('stage') == stage and r.get('run') == 3)]))
        for key, value in [('wall_ns', float('nan')), ('cpu_ns', None), ('wall_ns', 0)]:
            x = copy.deepcopy(rows)
            next(r for r in x if r.get('stage') == stage and r.get('run') == 2)[key] = value
            mutations.append((stage + '-' + key + '-' + str(value), x))
    for kind in ['scope', 'rss', 'verdict']:
        mutations.append(('missing-' + kind, [r for r in rows if r['type'] != kind]))
    mutations.append(('report-only', [r for r in rows if r['type'] in ['verdict', 'rss']]))
    for label, data in mutations:
        try:
            assess('\n'.join(json.dumps(r) for r in data), True)
        except (AssertionError, ValueError, KeyError, TypeError):
            continue
        raise AssertionError('accepted degraded receipt: ' + label)
    return {'known_good': 'accepted', 'degraded_rejected': [label for label, _ in mutations]}


if __name__ == '__main__':
    data = Path(sys.argv[1]).read_text()
    if len(sys.argv) > 2 and sys.argv[2] == '--calibrate':
        result = calibrate(data)
        print('HELPER_RECEIPT_CALIBRATION_PASS ' + json.dumps(result, sort_keys=True))
    else:
        print(json.dumps(assess(data, True), indent=2))
