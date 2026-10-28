#!/usr/bin/env python3
"""Read native output as data; require complete warm-stage measurements."""
import argparse
import json
import math
from pathlib import Path
import statistics

REQUIRED = {'v_key_machine_hash', 'v_parse', 'v_public_dual_and_input_row', 'v_verify_vs',
            'v_layout_and_output_absorb', 'v_twist_regs', 'v_twist_ram',
            'v_tape_sumchecks', 'v_public_output_mle', 'v_tape', 'v_scan', 'v_state',
            'v_shift', 'v_store', 'v_shout', 'v_assemble', 'v_pcs_decode', 'v_pcs',
            'v_rom_open', 'v_ram0_open', 'verify_return_and_drops'}
FIELDS = ['wall_ns', 'cpu_ns', 'allocation_calls', 'requested_bytes']


def groups(stderr):
    out, current = [], {}
    for line in stderr.splitlines():
        if line.startswith('[public-layout-profile] {'):
            row = json.loads(line.split('] ', 1)[1]); label = row['stage']
            if label == 'cli_read_or_repeat_boundary':
                if current: raise ValueError('run restarted before acceptance')
                continue
            if label in current: raise ValueError('duplicate stage')
            current[label] = row
        elif line.startswith('[verify-warm] run '):
            if 'ACCEPT' not in line: raise ValueError('nonaccepting run')
            if not REQUIRED <= current.keys(): raise ValueError('missing stage')
            for row in current.values():
                for key in FIELDS:
                    x = row[key]
                    if isinstance(x, bool) or not isinstance(x, (int, float)) or not math.isfinite(x) or x < 0:
                        raise ValueError('nonfinite/negative/blank measure')
            out.append(current); current = {}
    if current or len(out) != 4: raise ValueError('need four completed runs')
    return out


def read(receipt):
    answer = []
    for point in receipt['points']:
        if point['status'] != 'CHECKED': raise ValueError('incomplete point')
        label = f'e{point["exponent"]}-profile'
        matches = [c for c in receipt['commands'] if c['label'] == label]
        if len(matches) != 1 or matches[0]['exit'] != 0: raise ValueError('missing profile command')
        runs = groups(matches[0]['stderr'])
        warm = runs[1:]
        names = set(warm[0])
        if any(set(run) != names for run in warm): raise ValueError('inconsistent stages')
        medians = {name: {key: statistics.median(run[name][key] for run in warm) for key in FIELDS} for name in sorted(names)}
        answer.append({'exponent': point['exponent'], 'log_t': point['log_t'], 'retired': point['retired'],
                       'proof_B': point['proof_B'], 'baseline_cli_median_wall_ns': point['median_wall_ns'],
                       'baseline_cli_median_cpu_s': point['median_cpu_s'], 'warm_runs': [2, 3, 4], 'stages': medians})
    return answer


def canaries():
    native = []
    for i in range(4):
        native.append('[public-layout-profile] {"stage":"cli_read_or_repeat_boundary","wall_ns":1,"cpu_ns":1,"allocation_calls":0,"requested_bytes":0}')
        for name in sorted(REQUIRED):
            native.append('[public-layout-profile] ' + json.dumps({'stage': name, 'wall_ns': 2, 'cpu_ns': 1, 'allocation_calls': 0, 'requested_bytes': 0}))
        native.append(f'[verify-warm] run {i + 1}/4 1.00 ms ACCEPT')
    good = '\n'.join(native)
    assert len(groups(good)) == 4
    bad = [good.replace('ACCEPT', 'REJECT', 1), good.replace('"wall_ns": 2', '"wall_ns": null', 1),
           good.replace('"cpu_ns": 1', '"cpu_ns": NaN', 1), good[:good.rfind('[verify-warm]')],
           '\n'.join(line for line in native if '"stage": "v_public_output_mle"' not in line)]
    for text in bad:
        try: groups(text)
        except (ValueError, KeyError, TypeError): continue
        raise AssertionError('degraded output accepted')
    print('PROFILE_READER_CANARIES_PASS negative_controls=5')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--receipt', type=Path)
    ap.add_argument('--out', type=Path)
    args = ap.parse_args(); canaries()
    if args.receipt:
        rows = read(json.loads(args.receipt.read_text()))
        output = json.dumps(rows, indent=2) + '\n'
        if args.out: args.out.write_text(output)
        else: print(output)
        print(f'PUBLIC_LAYOUT_PROFILE_CHECKED points={len(rows)}')


if __name__ == '__main__':
    main()
