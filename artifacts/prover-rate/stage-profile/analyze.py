#!/usr/bin/env python3
"""Fail-closed parsing of external counters and native timing markers."""
import argparse
import copy
import json
import math
from pathlib import Path
import re
import tempfile

PRIMARY = ['guest_exec', 'build_vs', 'prove_vs', 'twist_regs', 'twist_ram',
           'tape', 'scan', 'state', 'shift', 'store', 'shout', 'assemble',
           'pcs:build_g', 'pcs:pack', 'pcs:commit', 'pcs:batch', 'pcs:ringswitch',
           'pcs', 'rom_open', 'ram0_open', 'serialize', 'v_parse', 'v_verify_vs',
           'v_twist_regs', 'v_twist_ram', 'v_tape', 'v_scan', 'v_state',
           'v_shift', 'v_store', 'v_shout', 'v_assemble', 'v_pcs_decode',
           'v_pcs', 'v_rom_open', 'v_ram0_open']
SUB = ['vs:z_tables', 'vs:outer', 'vs:minner_prep', 'vs:vw', 'vs:segs']


def finite(v, name, positive=False):
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v) or v < 0 or (positive and v == 0):
        raise ValueError(f'invalid {name}: {v!r}')
    return v


def load_json(path):
    return json.loads(path.read_text(), parse_constant=lambda s: (_ for _ in ()).throw(ValueError(s)))


def load_lines(path):
    raw = path.read_bytes()
    if not raw or not raw.endswith(b'\n'):
        raise ValueError(f'empty/truncated {path.name}')
    return [json.loads(s, parse_constant=lambda x: (_ for _ in ()).throw(ValueError(x))) for s in raw.splitlines()]


def parse(d):
    final = load_json(d / 'final.json')
    meta = load_json(d / 'meta.json')
    if final['exit_code'] != 0 or not meta['argv']:
        raise ValueError('unsuccessful or missing argv')
    for k in ['elapsed_s', 'cpu_s', 'rss_kib_lifetime_peak']:
        finite(final[k], k, True)
    samples = load_lines(d / 'samples.jsonl')
    last = {'wall_s': 0.0, 'cpu_s': 0.0}
    for s in samples:
        for k in ['wall_s', 'cpu_s', 'rss_kib', 'threads']:
            finite(s[k], k)
        if s['wall_s'] < last['wall_s'] or s['cpu_s'] < last['cpu_s']:
            raise ValueError('nonmonotone samples')
        last = s
    events = load_lines(d / 'events.jsonl')
    primary, sub, diagnostics = [], [], []
    for e in events:
        finite(e['wall_s'], 'event wall')
        if e.get('truncated_line'):
            raise ValueError('truncated marker stream')
        line = e['line']
        if not line.startswith('[c3-timing]'):
            continue
        m = re.fullmatch(r'\[c3-timing\]\s+(\S+)\s+(start|\d+\.\d+)(?:\s+s)?\s*', line)
        if not m:
            raise ValueError(f'invalid timing: {line}')
        label, wall = m.groups()
        if wall != 'start':
            finite(float(wall), 'native wall')
        s = e['snapshot']
        if s is None:
            raise ValueError(f'missing boundary counters {label}')
        for k in ['wall_s', 'cpu_s', 'rss_kib', 'threads']:
            finite(s[k], k)
        item = dict(s, stage=label, native_elapsed_s=None if wall == 'start' else float(wall))
        if label in PRIMARY:
            primary.append(item)
        elif label.startswith('vs:'):
            sub.append(item)
        else:
            diagnostics.append(item)
    if [x['stage'] for x in primary] != PRIMARY or [x['stage'] for x in sub] != SUB:
        raise ValueError('missing, duplicated, reordered or truncated required stages')
    if final['elapsed_s'] < primary[-1]['wall_s'] or final['cpu_s'] + 0.02 < primary[-1]['cpu_s']:
        raise ValueError('final counters precede last marker')

    def rows(items, begin):
        result = []
        prev = begin
        for end in items:
            span = [s for s in samples if prev['wall_s'] <= s['wall_s'] <= end['wall_s']]
            span += [prev, end]
            live = [s for s in span if s['rss_kib'] > 0]
            result.append({'stage': end['stage'], 'elapsed_s': end['wall_s'] - prev['wall_s'],
                           'native_elapsed_s': end['native_elapsed_s'],
                           'cpu_s': max(0.0, end['cpu_s'] - prev['cpu_s']),
                           'rss_kib': max(s['rss_kib'] for s in live) if live else None,
                           'threads': max(s['threads'] for s in live) if live else None,
                           'boundary_after_rss_release': end['rss_kib'] == 0,
                           'samples': len(span) - 2})
            prev = end
        return result
    zero = {'wall_s': 0.0, 'cpu_s': 0.0, 'rss_kib': 0, 'threads': 0}
    mainrows = rows(primary, zero)
    tail = {'stage': 'cli_tail', 'wall_s': final['elapsed_s'], 'cpu_s': final['cpu_s'],
            'rss_kib': 0, 'threads': 0, 'native_elapsed_s': None}
    mainrows += rows([tail], primary[-1])
    return {'final': final, 'rows_exclusive': mainrows,
            'other_markers_mixed_scopes': diagnostics,
            'vs_subrows_nested': rows(sub, primary[1]),
            'max_sample_gap_s': max(b['wall_s'] - a['wall_s'] for a, b in zip(samples, samples[1:])),
            'boundary_cpu_scope': 'process tick endpoint differences, quantized; asynchronous marker arrival',
            'rss_scope': 'maximum sampled CURRENT process RSS during interval; NOT stage allocations or VmHWM',
            'thread_scope': 'maximum extant threads observed; CPU/wall indicates occupancy; configured overrides unset',
            'overlap': 'exclusive rows partition CLI lifetime; VS subrows nest inside prove_vs; no adding nested rows',
            'native_clock_scope': 'native_elapsed_s is delta since preceding mark on its source clock, which may be a nested ram/seq mark; use external elapsed_s for whole stages',
            'coverage_s': sum(r['elapsed_s'] for r in mainrows)}


def calibrate():
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        names = PRIMARY[:2] + SUB + PRIMARY[2:]
        events = []
        samples = []
        for i, label in enumerate(names, 1):
            s = {'wall_s': float(i), 'cpu_s': float(i) / 2, 'rss_kib': i*10, 'threads': 2}
            samples.append(s)
            events.append({'wall_s': float(i), 'snapshot': s,
                           'line': f'[c3-timing] {label} ' + ('start ' if label in ['guest_exec', 'vs:z_tables'] else '1.000 s')})
        fixture = {'meta.json': {'argv': ['known-good-fixture']},
                   'final.json': {'exit_code': 0, 'elapsed_s': 100, 'cpu_s': 60, 'rss_kib_lifetime_peak': 1000},
                   'samples.jsonl': samples, 'events.jsonl': events}
        def write(data):
            for n, v in data.items():
                (d / n).write_text((''.join(json.dumps(x)+'\n' for x in v)) if n.endswith('jsonl') else json.dumps(v))
        write(fixture)
        good = parse(d)
        assert len(good['rows_exclusive']) == len(PRIMARY) + 1 and good['coverage_s'] == 100
        probes = []
        for field in ['cpu_s', 'elapsed_s', 'rss_kib_lifetime_peak']:
            x = copy.deepcopy(fixture); del x['final.json'][field]; probes.append(('missing '+field, x))
            x = copy.deepcopy(fixture); x['final.json'][field] = float('nan'); probes.append(('NaN '+field, x))
        x = copy.deepcopy(fixture); x['events.jsonl'] = x['events.jsonl'][:-1]; probes.append(('truncated stages', x))
        x = copy.deepcopy(fixture); x['samples.jsonl'][0].pop('cpu_s'); probes.append(('missing sample CPU', x))
        x = copy.deepcopy(fixture); x['events.jsonl'][2]['line'] = '[c3-timing] vs:z_tables NaN s'; probes.append(('NaN native timing', x))
        for name, x in probes:
            write(x)
            try:
                parse(d)
            except (ValueError, KeyError):
                print('REJECTED', name)
            else:
                raise AssertionError('accepted degraded fixture: '+name)
        write(fixture)
        (d/'samples.jsonl').write_text((d/'samples.jsonl').read_text()[:-2])
        try:
            parse(d)
        except (ValueError, KeyError):
            print('REJECTED truncated JSONL')
        else:
            raise AssertionError('accepted truncated JSONL')
        print('CALIBRATION PASS: valid accepted; 10 degraded inputs rejected')


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('directory', nargs='?')
    ap.add_argument('--calibrate', action='store_true')
    a = ap.parse_args()
    if a.calibrate:
        calibrate()
    else:
        print(json.dumps(parse(Path(a.directory)), indent=2, allow_nan=False))
