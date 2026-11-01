#!/usr/bin/env python3
"""Exercise native-j collection, then assess its data with the inherited ruler.

These small synthetic native-interpreter children calibrate the instrument;
their declared trace geometry is a fixture, not an executed RV64I workload.
"""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('ruler', HERE/'reconcile_j.py')
ruler = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ruler)


def child(mode):
    if mode == 'verdict':
        print('{"status":"ACCOUNTING_COMPLETE","complete":true}', file=sys.stderr, flush=True)
        return 0
    memory = bytearray(4 * 1024 * 1024)
    value = 0
    for stage in ruler.STAGES:
        for i in range(100000):
            value ^= i
        memory[value % len(memory)] ^= 1
        time.sleep(0.025)
        print('[c3-timing]', stage, '99999 s', file=sys.stderr, flush=True)
    return 7 if mode == 'nonzero' else 0


def main(out):
    out.mkdir(exist_ok=False)
    source = subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip()
    trace = {'records': 2**20, 'log_t': 20, 'active_micro_rows': 800000,
             'halted_rows': 248576, 'retired_rv64i': 800000}
    rows = []
    for mode in ['full', 'nonzero', 'verdict']:
        dest = out/mode
        cmd = [sys.executable, str(HERE/'native-j.py'), '--out', str(dest),
               '--identity', str(Path(__file__).resolve()), '--identity', str(HERE/'reconcile_j.py'),
               '--', sys.executable, str(Path(__file__).resolve()), '--child', mode]
        with (out/(mode+'.log')).open('w') as f:
            p = subprocess.run(cmd, stdout=f, stderr=subprocess.STDOUT)
        final = json.loads((dest/'final.json').read_text())
        rejected = False
        reason = None
        try:
            r = ruler.reconcile(json.loads((dest/'meta.json').read_text()), final,
                [json.loads(x) for x in (dest/'events.jsonl').read_text().splitlines()],
                [json.loads(x) for x in (dest/'samples.jsonl').read_text().splitlines()], trace, source)
            assert r['status'] == 'ACCOUNTING_COMPLETE'
        except (ValueError, KeyError, TypeError) as e:
            rejected, reason = True, str(e)
        assert rejected == (mode != 'full'), (mode, rejected)
        assert p.returncode == (1 if mode == 'nonzero' else 0)
        assert final['complete'] and final['cpu_s'] > 0 and final['rss_kib_lifetime_peak'] > 0
        rows.append({'mode': mode, 'collector_exit': p.returncode, 'rejected_by_accounting': rejected,
                     'reason': reason, 'native_wait4': final, 'argv': cmd})
    (out/'receipt.json').write_text(json.dumps({'status': 'NATIVE_COLLECTOR_CALIBRATION_PASS',
        'scope': 'synthetic measurement controls only; no RV64I/protocol claim', 'controls': rows}, indent=2)+'\n')
    print('NATIVE_COLLECTOR_CALIBRATION_PASS')


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--child', choices=['full', 'nonzero', 'verdict'])
    p.add_argument('--out', type=Path)
    a = p.parse_args()
    if a.child:
        sys.exit(child(a.child))
    main(a.out)
