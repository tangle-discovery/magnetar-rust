#!/usr/bin/env python3
"""Price measured stage CPU against the paper's whole-proof core-time budget.

This is a work-budget comparison, not a cross-hardware speedup. Counts, when
supplied, come from a separate instrumented run rather than CPU-time estimates.
"""
import argparse
import json
import math
from pathlib import Path


def finite(value, name, positive=False):
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0 or (positive and value == 0):
        raise ValueError(f'{name} must be finite and {"positive" if positive else "nonnegative"}')
    return value


def require(condition, message):
    if not condition:
        raise ValueError(message)


def summarize(stages, counts=None, paper_rate=7_540_000, paper_cores=12):
    require(stages.get('status') == 'ACCOUNTING_COMPLETE', 'profile accounting is incomplete')
    require(bool(stages.get('source')) and bool(stages.get('binary_sha256')), 'missing source/binary identity')
    trace_rows = stages['trace']['records']
    require(type(trace_rows) is int and trace_rows > 0, 'invalid trace row count')
    finite(paper_rate, 'paper rate', positive=True)
    require(type(paper_cores) is int and paper_cores > 0, 'paper core count must be a positive integer')
    budget = paper_cores * 1_000_000 / paper_rate
    cpu = finite(stages['cpu_s_wait4'], 'lifetime CPU')
    wall = finite(stages['wall_s_lifetime'], 'lifetime wall', positive=True)
    peak = finite(stages['rss_kib_lifetime_peak_wait4'], 'kernel lifetime RSS')
    require(bool(stages['stages']), 'empty stage accounting')
    labels = [stage['stage'] for stage in stages['stages']]
    require(all(type(label) is str and label for label in labels), 'missing stage label')
    require(len(labels) == len(set(labels)), 'duplicate timing stage')
    for stage in stages['stages']:
        finite(stage['cpu_s_sampled'], stage['stage'] + ' CPU')
        finite(stage['wall_s_arrival'], stage['stage'] + ' wall')
        for key in ['rss_kib_sampled_peak', 'threads_max_observed']:
            if stage.get(key) is not None:
                finite(stage[key], stage['stage'] + ' ' + key)
    require(math.isclose(sum(r['cpu_s_sampled'] for r in stages['stages']), cpu,
                         rel_tol=1e-8, abs_tol=1e-6), 'stage CPU does not conserve lifetime CPU')
    require(math.isclose(sum(r['wall_s_arrival'] for r in stages['stages']), wall,
                         rel_tol=1e-8, abs_tol=1e-6), 'stage walls do not conserve lifetime wall')
    if counts is not None:
        require(counts['trace_rows'] == trace_rows, 'field counts and timing trace sizes differ')
        require(counts['timing_scope'] == 'separate-instrumented-run', 'field-count timing scope is not independent')
        require(counts['production_source'] == stages['source'], 'field counts and timing sources differ')
        require(set(counts['stages']) == set(labels), 'field counts and timing stages differ')
    rows = []
    for stage in stages['stages']:
        us = stage['cpu_s_sampled'] * 1_000_000 / trace_rows
        c = None if counts is None else counts['stages'][stage['stage']]
        if c is not None:
            require(bool(c), 'empty field-count stage')
            require(all(type(v) is int and v >= 0 for v in c.values()), 'invalid field count')
        rows.append({'stage': stage['stage'], 'wall_s': stage['wall_s_arrival'],
            'cpu_s': stage['cpu_s_sampled'], 'core_us_per_trace_cycle': us,
            'ratio_to_paper_whole_cycle_core_budget': us / budget,
            'rebuild_required_by_whole_prover_budget': us > budget,
            'observed_cpu_parallelism': (stage['cpu_s_sampled'] / stage['wall_s_arrival']
                                         if stage['wall_s_arrival'] else None),
            'rss_kib_sampled_peak': stage.get('rss_kib_sampled_peak'),
            'threads_max_observed': stage.get('threads_max_observed'),
            'field_operations': c,
            'field_operations_per_trace_cycle': None if c is None else {k: v / trace_rows for k, v in c.items()}})
    return {'source': stages['source'], 'binary_sha256': stages['binary_sha256'],
        'trace_rows': trace_rows, 'paper_rate': paper_rate, 'paper_cores': paper_cores,
        'trace': stages['trace'], 'wall_s_lifetime': wall, 'cpu_s_wait4': cpu,
        'rss_kib_lifetime_peak_wait4': peak, 'observed_cpu_parallelism_lifetime': cpu / wall,
        'stage_rss_scope': 'Asynchronous samples are lower bounds, not exact stage peaks.',
        'paper_whole_proof_core_us_per_cycle': budget,
        'total_core_us_per_trace_cycle': cpu * 1_000_000 / trace_rows,
        'stages': rows, 'field_count_status': 'UNKNOWN' if counts is None else 'MEASURED_SEPARATELY',
        'scope': 'Paper core count divided by the selected published rate is an inferred whole-proof budget. Default: Table3 Fibonacci2^20,7.54M cycles/s on12cores. Different hardware/security/occupancy/timer regimes; no normalized speedup. No counts inferred from timings. BaseF128 counts include work insideF256 and must not be added to F256 calls.'}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('stages', type=Path)
    ap.add_argument('--counts', type=Path)
    ap.add_argument('--paper-rate', type=float, default=7_540_000,
                    help='cycles/s of the explicitly selected paper row (default: historical Fibonacci2^20)')
    ap.add_argument('--paper-cores', type=int, default=12)
    ap.add_argument('--out', type=Path)
    args = ap.parse_args()
    stages = json.loads(args.stages.read_text())
    if 'stage_accounting' in stages:
        stages = stages['stage_accounting']
    counts = None if args.counts is None else json.loads(args.counts.read_text())
    result = summarize(stages, counts, args.paper_rate, args.paper_cores)
    text = json.dumps(result, indent=2, allow_nan=False) + '\n'
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text)
    else:
        print(text, end='')


if __name__ == '__main__':
    main()
