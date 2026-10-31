#!/usr/bin/env python3
"""Calibrate the independent ruler against real proof bytes and broken inputs."""
import argparse
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from wire_anatomy import Invalid, parse, require, strict_json, validate_report


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('proof', type=Path)
    ap.add_argument('--vk', type=Path, required=True)
    a = ap.parse_args()
    data, vk = a.proof.read_bytes(), a.vk.read_bytes()
    expected = parse(data, vk)
    validate_report(strict_json(json.dumps(expected, indent=2)), expected)
    cases = {}
    # Section and nested codec boundaries, including cuts inside final data.
    offsets = {0, 1, 3, 4, 7, 8, 15, 16, len(data) - 1}
    offsets.update(s['offset'] for s in expected['spans'] if
                   s['component'].startswith('framing') or
                   'ligerito' in s['component'] or 'ringswitch' in s['component'])
    offsets.update(s['offset'] for s in expected['spans'][::max(1, len(expected['spans']) // 64)])
    for off in sorted(offsets):
        cases[f'truncated-{off}'] = data[:off]
    cases['trailing-byte'] = data + b'\0'
    cases['trailing-empty-section'] = data + b'\0' * 4
    cases['missing-last-section'] = data[:next(s['offset'] for s in expected['spans']
                                            if s['component'] == 'framing.Mosaic.length')]
    cases['self-asserted-verdict'] = b'CAPTURE PASS total=0'
    high = next(s['offset'] + 16 for s in expected['spans']
                if s['component'] == 'TwistRegs/q')
    changed = bytearray(data)
    changed[high] = 1
    cases['noncanonical-embedded-field'] = bytes(changed)
    for label in ['framing.VS.length', 'framing.Mosaic.length']:
        off = next(s['offset'] for s in expected['spans'] if s['component'] == label)
        for val in (0, 0xffffffff):
            changed = bytearray(data)
            changed[off:off + 4] = val.to_bytes(4, 'little')
            cases[f'{label}-{val}'] = bytes(changed)
    rejected = 0
    for label, changed in cases.items():
        try:
            parse(changed, vk)
        except Invalid:
            rejected += 1
        else:
            raise Invalid(f'degraded proof accepted: {label}')
    reports = []
    for mutate in [lambda r: r.pop('total'), lambda r: r.pop('spans'),
                   lambda r: r['stages'].pop('TwistRegs'),
                   lambda r: r.update(consumed=r['consumed'] - 1),
                   lambda r: r.update(total=float(r['total'])),
                   lambda r: r['spans'][0].update(offset=False),
                   lambda r: r['spans'].pop(),
                   lambda r: r['codecs'].update(field256='')]:
        bad = copy.deepcopy(expected)
        mutate(bad)
        reports.append(json.dumps(bad))
    for val in ['NaN', 'Infinity', '-Infinity', '1e999', 'null', '""']:
        reports.append(json.dumps(expected).replace('"total": ' + str(expected['total']),
                                                   '"total": ' + val))
    reports.extend(['{"total":0,"total":1}', 'PASS', '{}',
                    json.dumps(expected)[:-1], json.dumps(expected) + ' trailing'])
    report_rejected = 0
    for bad in reports:
        try:
            validate_report(strict_json(bad), expected)
        except (Invalid, ValueError):
            report_rejected += 1
        else:
            raise Invalid('degraded report accepted')
    # Exercise the actual CLI contract: errors produce no report/total on stdout.
    cli_rejected = 0
    script = Path(__file__).with_name('wire_anatomy.py').resolve()
    with tempfile.TemporaryDirectory(prefix='anatomy-ruler-') as d:
        d = Path(d)
        for i, changed in enumerate([b'', data[:-1], data + b'\0', cases['self-asserted-verdict']]):
            p = d / f'bad-{i}.bin'
            p.write_bytes(changed)
            r = subprocess.run([sys.executable, str(script), str(p), '--vk', str(a.vk.resolve())],
                               capture_output=True)
            require(r.returncode != 0 and not r.stdout, 'failed CLI emitted total/report')
            cli_rejected += 1
        for i, bad in enumerate(reports):
            p = d / f'bad-{i}.json'
            p.write_text(bad)
            r = subprocess.run([sys.executable, str(script), str(a.proof.resolve()),
                                '--vk', str(a.vk.resolve()), '--check-report', str(p)],
                               capture_output=True)
            require(r.returncode != 0 and not r.stdout, 'failed report CLI emitted total/report')
            cli_rejected += 1
    print(json.dumps(dict(verdict='PASS', good_proof_sha256=expected['proof_sha256'],
                          exact_total=expected['total'], binary_canaries_rejected=rejected,
                          report_canaries_rejected=report_rejected,
                          CLI_failures_without_stdout=cli_rejected), sort_keys=True))
    print('ACCOUNTANT CALIBRATION PASS')


if __name__ == '__main__':
    main()
