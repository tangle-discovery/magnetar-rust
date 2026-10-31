#!/usr/bin/env python3
"""Accounting diagnostic, not a memory-performance or security benchmark.

Stable handshakes compare proc/status, a page-table snapshot via smaps_rollup,
and getrusage on one child. Observed profiler discrepancies remain data.
"""
import hashlib
import json
import mmap
import os
from pathlib import Path
import platform
import resource
import subprocess
import sys
import time


def proc_numbers(pid, filename):
    result = {}
    for line in Path(f'/proc/{pid}/{filename}').read_text().splitlines():
        if ':' not in line:
            continue
        key, value = line.split(':', 1)
        words = value.split()
        if words and words[0].isdigit():
            result[key] = int(words[0])
    return result


def child():
    regions = []
    for mib in [0, 32, 96, 0]:
        if regions:
            regions.pop().close()
        if mib:
            region = mmap.mmap(-1, mib << 20)
            for offset in range(0, mib << 20, os.sysconf('SC_PAGESIZE')):
                region[offset] = 1
            regions.append(region)
        print(json.dumps({'requested_mib': mib,
                          'child_ru_maxrss_kib': resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}),
              flush=True)
        # No mutation until parent has sampled the stable allocation.
        if sys.stdin.readline().strip() != 'continue':
            raise RuntimeError('lost parent handshake')


def main():
    root = Path(__file__).resolve().parent
    records = []
    process = subprocess.Popen([sys.executable, str(Path(__file__).resolve()), '--child'],
                               stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    for line in process.stdout:
        record = json.loads(line)
        start = time.monotonic()
        status = proc_numbers(process.pid, 'status')
        smaps = proc_numbers(process.pid, 'smaps_rollup')
        record.update(parent_status={k: status.get(k) for k in ['VmRSS', 'VmHWM', 'RssAnon', 'RssFile', 'RssShmem']},
                      parent_smaps_rollup_rss_kib=smaps['Rss'],
                      paired_read_elapsed_s=time.monotonic()-start)
        records.append(record)
        process.stdin.write('continue\n')
        process.stdin.flush()
    _, status, usage = os.wait4(process.pid, 0)
    process.returncode = os.waitstatus_to_exitcode(status)
    assert process.returncode == 0 and len(records) == 4
    baseline = records[0]['parent_smaps_rollup_rss_kib']
    for record in records[1:3]:
        delta = record['parent_smaps_rollup_rss_kib'] - baseline
        expected = record['requested_mib'] * 1024
        assert abs(delta - expected) <= 2048, (delta, expected)
    receipts = {}
    for name in ['true-e14', 'repeat-e14', 'reproduction/true-e14', 'reproduction/repeat-e14']:
        directory = root / name
        final = json.loads((directory/'final.json').read_text())
        samples = [json.loads(line) for line in (directory/'samples.jsonl').read_text().splitlines()]
        sampled_rss = max(row['rss_kib'] for row in samples)
        sampled_hwm = max(row['hwm_kib_cumulative'] for row in samples)
        peak = final['rss_kib_lifetime_peak']
        receipts[name] = {'sampled_status_rss_peak_kib': sampled_rss,
                          'sampled_status_hwm_peak_kib': sampled_hwm,
                          'wait4_ru_maxrss_kib': peak,
                          'rss_minus_wait4_kib': sampled_rss - peak,
                          'difference_is_acceptance_gate': False}
    result = {'kind': 'unsafe-baseline accounting diagnostic',
              'source_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              'hostname': platform.node(), 'kernel': platform.release(),
              'utc': time.strftime('%FT%TZ', time.gmtime()), 'stabilized_child': records,
              'child_wait4_peak_kib': usage.ru_maxrss, 'native_receipts': receipts,
              'primary_reference': 'https://docs.kernel.org/filesystems/proc.html',
              'interpretation': 'proc RSS accounting is asynchronous; retain status samples and kernel rusage separately. No asserted universal ordering between them.'}
    (root/'rss-receipt-probe.json').write_text(json.dumps(result, indent=2)+'\n')
    print('RSS_RECEIPT_DIAGNOSTIC_COMPLETE allocation calibration passed; proc/rusage differences retained')
    print(json.dumps(receipts))


if __name__ == '__main__':
    child() if sys.argv[1:] == ['--child'] else main()
