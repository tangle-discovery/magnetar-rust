#!/usr/bin/env python3
"""Calibrate the inherited arrival-accounting ruler with explicit data controls.

The full fixture is synthetic, not a protocol measurement. Every degraded
fixture must be rejected by the ruler itself. Native gate runs are separate.
"""
import copy
import importlib.util
import json
from pathlib import Path
import sys

spec = importlib.util.spec_from_file_location('reconcile_j', Path(__file__).with_name('reconcile_j.py'))
ruler = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ruler)


def fixture(protocol='terminal-v4'):
    item = {'sha256': '1' * 64}
    meta = {'source': 'fixture', 'binary': item, 'runner': item, 'inputs': [item, item]}
    trace = {'records': 2**20, 'log_t': 20, 'active_micro_rows': 800000,
             'halted_rows': 248576, 'retired_rv64i': 800000}
    stages = ruler.PROTOCOL_STAGES[protocol]
    n = len(stages)
    final = {'complete': True, 'exit_code': 0, 'elapsed_s': n + 1,
             'cpu_s': 2 * (n + 1), 'rss_kib_lifetime_peak': 1000}
    samples = [{'wall_s': i / 2, 'cpu_s': i, 'rss_kib': 100 + i,
                'threads': 2} for i in range(2 * (n + 1) + 1)]
    events = [{'wall_s': i, 'line': f'[c3-timing] {stage} 99999.0 s',
               'snapshot': samples[2 * i]} for i, stage in enumerate(stages, 1)]
    return [meta, final, events, samples, trace]


def main():
    full = fixture()
    result = ruler.reconcile(*full, expected_source='fixture')
    assert result['status'] == 'ACCOUNTING_COMPLETE'
    assert sum(x['wall_s_arrival'] for x in result['stages']) == full[1]['elapsed_s']
    assert sum(x['cpu_s_sampled'] for x in result['stages']) == full[1]['cpu_s']
    controls = []
    def reject(name, change):
        data = copy.deepcopy(full)
        change(data)
        try:
            ruler.reconcile(*data, expected_source='fixture')
        except (ValueError, KeyError, TypeError):
            controls.append({'control': name, 'rejected': True})
        else:
            raise AssertionError('degraded fixture accepted: ' + name)
    reject('missing stage', lambda d: d[2].pop(4))
    reject('repeated stage', lambda d: d[2].insert(4, d[2][3]))
    reject('wrong source', lambda d: d[0].update(source='stale'))
    reject('blank binary hash', lambda d: d[0]['binary'].update(sha256=''))
    reject('missing input identity', lambda d: d[0].update(inputs=[]))
    reject('partial native receipt', lambda d: d[1].update(complete=False))
    reject('nonzero native exit', lambda d: d[1].update(exit_code=1))
    reject('NaN elapsed', lambda d: d[1].update(elapsed_s=float('nan')))
    reject('blank CPU', lambda d: d[1].update(cpu_s=''))
    reject('missing RSS', lambda d: d[1].pop('rss_kib_lifetime_peak'))
    reject('zero RSS', lambda d: d[1].update(rss_kib_lifetime_peak=0))
    reject('NaN sampled CPU', lambda d: d[3][2].update(cpu_s=float('nan')))
    reject('reversed event clock', lambda d: d[2][2].update(wall_s=0))
    reject('negative CPU delta', lambda d: d[2][5]['snapshot'].update(cpu_s=0))
    reject('wrong trace bucket', lambda d: d[4].update(log_t=19))
    reject('underoccupied trace', lambda d: d[4].update(active_micro_rows=10))
    reject('missing retired count', lambda d: d[4].pop('retired_rv64i'))
    reject('inconsistent padding', lambda d: d[4].update(halted_rows=0))
    reject('child prints own verdict', lambda d: d[2].clear())
    joint = fixture('totalpcs-v5')
    jr = ruler.reconcile(*joint, expected_source='fixture', protocol='totalpcs-v5')
    assert sum(x['cpu_s_sampled'] for x in jr['stages']) == joint[1]['cpu_s']
    assert sum(x['wall_s_arrival'] for x in jr['stages']) == joint[1]['elapsed_s']
    for data, protocol in [(full, 'totalpcs-v5'), (joint, 'terminal-v4')]:
        try:
            ruler.reconcile(*data, expected_source='fixture', protocol=protocol)
        except ValueError:
            controls.append({'control': 'wrong protocol stage sequence: ' + protocol,
                             'rejected': True})
        else:
            raise AssertionError('mixed protocol stage sequence accepted')
    print(json.dumps({'status': 'CALIBRATION_PASS', 'full_fixture': 'synthetic accepted; wall/CPU conserved',
                      'nested_clock_control': 'printed deltas deliberately false; arrival accounting unchanged',
                      'degraded_controls': controls}, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main())
