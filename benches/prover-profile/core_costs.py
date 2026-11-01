#!/usr/bin/env python3
"""Price measured stage CPU against the paper's whole-proof core-time budget.

This is a work-budget comparison, not a cross-hardware speedup. Counts, when
supplied, come from a separate instrumented run rather than CPU-time estimates.
"""
import argparse
import json
import math
from pathlib import Path


def summarize(stages, counts=None, paper_rate=7_540_000, paper_cores=12):
    trace_rows = stages['trace']['records']
    assert type(trace_rows) is int and trace_rows > 0
    assert math.isfinite(paper_rate) and paper_rate > 0
    assert type(paper_cores) is int and paper_cores > 0
    budget = paper_cores * 1_000_000 / paper_rate
    assert math.isclose(sum(r['cpu_s_sampled'] for r in stages['stages']), stages['cpu_s_wait4'])
    if counts is not None:
        assert counts['trace_rows'] == trace_rows
        assert counts['timing_scope'] == 'separate-instrumented-run'
        assert counts['production_source'] == stages['source']
        labels = [stage['stage'] for stage in stages['stages']]
        assert len(labels) == len(set(labels)), 'duplicate timing stage'
        assert set(counts['stages']) == set(labels), 'field counts and timing stages differ'
    rows = []
    for stage in stages['stages']:
        us = stage['cpu_s_sampled'] * 1_000_000 / trace_rows
        c = None if counts is None else counts['stages'][stage['stage']]
        if c is not None:
            assert c, 'empty field-count stage'
            assert all(type(v) is int and v >= 0 for v in c.values())
        rows.append({'stage': stage['stage'], 'wall_s': stage['wall_s_arrival'],
            'cpu_s': stage['cpu_s_sampled'], 'core_us_per_trace_cycle': us,
            'observed_cpu_parallelism': stage['observed_cpu_parallelism'],
            'rss_kib_sampled_peak': stage['rss_kib_sampled_peak'],
            'ratio_to_paper_whole_cycle_core_budget': us / budget,
            'field_operations_per_trace_cycle': None if c is None else {k: v / trace_rows for k, v in c.items()}})
    return {'source': stages['source'], 'binary_sha256': stages['binary_sha256'],
        'trace_rows': trace_rows, 'paper_rate': paper_rate, 'paper_cores': paper_cores,
        'paper_whole_proof_core_us_per_cycle': budget,
        'total_core_us_per_trace_cycle': stages['cpu_s_wait4'] * 1_000_000 / trace_rows,
        'stages': rows, 'field_count_status': 'UNKNOWN' if counts is None else 'MEASURED_SEPARATELY',
        'scope': 'Selected paper rate and cores define an inferred whole-proof CPU budget. Different hardware/security/occupancy/timer regimes; no normalized speedup. No counts inferred from timings. BaseF128 counts include work insideF256 and must not be added to F256 calls.'}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('stages', type=Path)
    ap.add_argument('--counts', type=Path)
    ap.add_argument('--out', type=Path)
    ap.add_argument('--paper-rate', type=float, default=7_540_000,
                    help='cycles/s; historical Fibonacci2^20 default, use7200000 for the primary bar')
    ap.add_argument('--paper-cores', type=int, default=12)
    args = ap.parse_args()
    stages = json.loads(args.stages.read_text())
    if 'stage_accounting' in stages:
        stages = stages['stage_accounting']
    counts = None if args.counts is None else json.loads(args.counts.read_text())
    result = summarize(stages, counts, args.paper_rate, args.paper_cores)
    text = json.dumps(result, indent=2) + '\n'
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text)
    else:
        print(text, end='')


if __name__ == '__main__':
    main()
