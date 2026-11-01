#!/usr/bin/env python3
"""Independently replay raw timer and native receipts into two scoped tables."""
import argparse
import json
from pathlib import Path
import re
import statistics
from assess import assess
from run import sha, write

CASES = ['honest', 'wrong-proof', 'wrong-public', 'wrong-key', 'wrong-request', 'v4-proof']


def replay(out):
    identity = json.loads((out / 'identity.json').read_text())
    summary = {'source': identity['source'], 'identity_sha256': sha(out / 'identity.json'),
        'full_system_bits': 0, 'status': 'UNKNOWN', 'rows': [], 'missing_rungs': [],
        'compact_decoded_core': 'UNKNOWN: current public C3 verifier decodes proof bytes internally',
        'scope': 'same-source native whole-process table and separate in-process API/parsing table; no subtraction or hardware normalization'}
    for k in [12, 14, 16, 18, 20]:
        dest = out / f'e{k}'
        if not (dest / 'receipt.json').exists():
            summary['missing_rungs'].append(k)
            continue
        r = json.loads((dest / 'receipt.json').read_text())
        assert r['source'] == identity['source'] and r['identity_sha256'] == summary['identity_sha256']
        assert r['status'] == 'MATCHED_SOURCE_HONEST_AND_REJECTIONS_COMPLETE'
        for n, h in r['hashes'].items(): assert sha(dest / n) == h
        for n, h in r['control_hashes'].items(): assert sha(dest / 'verify-inputs' / n) == h
        base = bytearray((dest / 'proof.bin').read_bytes()); base[len(base) // 2] ^= 1
        assert bytes(base) == (dest / 'verify-inputs/wrong-proof.bin').read_bytes()
        public = json.loads((dest / 'public.json').read_text())
        altered = json.loads((dest / 'verify-inputs/wrong-public.json').read_text())
        output = bytearray.fromhex(public['output']); output[0] ^= 1
        public['output'] = output.hex(); assert altered == public
        trace = r['trace']
        assert trace['requested_cycles'] == trace['T'] == 1 << k
        assert trace['halted_rows'] <= 8 and trace['active_micro_rows'] == trace['retired']
        qemu = json.loads((dest / 'qemu.json').read_text())
        assert qemu['output_hex'] == trace['output'] and qemu['elf_sha256'] == sha(dest / 'guest.elf')
        raw_logs = 0
        for label in CASES:
            case = r['cases'][label]
            proc = case['whole_process']
            rows = [proc['warmup'], *proc['trials']]
            assert len(rows) == 4
            for i, row in enumerate(rows):
                p = dest / 'verify-inputs' / f'{label}-process-{i}.log'
                text = p.read_text()
                assert sha(p) == row['log_sha256']
                assert 'LANDLOCK_PROGRAM_READ_DENIED' in text
                m = re.search(r'NATIVE_WAIT4 wall_ns=(\d+) user_s=([0-9.]+) system_s=([0-9.]+) rss_kib=(\d+)', text)
                assert m
                assert row['wall_s'] == int(m[1]) / 1e9
                assert row['cpu_s'] == float(m[2]) + float(m[3])
                assert row['rss_kib'] == int(m[4])
                assert row['exit'] == (0 if label == 'honest' else 1)
                requested = str((1 << k) - 1 if label == 'wrong-request' else 1 << k)
                assert row['argv'][row['argv'].index('--cycles') + 1] == requested
                assert ('ACCEPT' if label == 'honest' else 'magnetar-verify: REJECT') in text
                raw_logs += 1
            assert proc['median'] == {n: statistics.median(x[n] for x in rows[1:]) for n in ['wall_s', 'cpu_s', 'rss_kib']}
            p = dest / 'verify-inputs' / f'{label}-helper.log'
            assert sha(p) == case['helper_process']['log_sha256']
            assert assess(p.read_text(), label == 'honest') == case['compact_boundary']
            raw_logs += 1
        h = r['cases']['honest']
        summary['rows'].append({'k': k, 'retired': trace['retired'], 'halted_rows': trace['halted_rows'],
            'proof_bytes': r['proof_bytes'], 'vk_bytes': r['vk_bytes'],
            'whole_process': h['whole_process']['median'],
            'parsing_and_api': {name: stage['median'] for name, stage in h['compact_boundary']['stages'].items()},
            'helper_lifetime_rss_kib': h['compact_boundary']['rss']['rss_kib'],
            'honest': True, 'rejections': {c: True for c in CASES[1:]}, 'raw_native_logs_replayed': raw_logs})
    if not summary['missing_rungs']:
        a, b = summary['rows'][0], summary['rows'][-1]
        ratio = b['whole_process']['wall_s'] / a['whole_process']['wall_s']
        summary.update(status='MATCHED_SOURCE_MEASURED_GROWTH_PASS' if ratio <= 8 else 'MATCHED_SOURCE_MEASURED_GROWTH_FAIL',
                       whole_process_wall_growth=ratio,
                       whole_process_cpu_growth=b['whole_process']['cpu_s'] / a['whole_process']['cpu_s'])
    return summary


def markdown(s):
    text = ['Current-source true-trace verifier growth: ' + s['status'] + '.', '',
            'Source `' + s['source'] + '`. Full-system established bits: 0. '
            'The fully decoded verification timer remains UNKNOWN because the public verifier takes proof bytes.', '',
            'Whole-process measurements include exec, input loading, parsing and verification. '
            'Values are medians of three processes after one warmup. RSS is each process’s lifetime Linux high-water mark.', '',
            '| log2(T) | Retired | Halted | Proof B | VK B | Wall ms | CPU ms | RSS KiB |',
            '|---:|---:|---:|---:|---:|---:|---:|---:|']
    for r in s['rows']:
        p = r['whole_process']
        text.append(f'| {r["k"]} | {r["retired"]} | {r["halted_rows"]} | {r["proof_bytes"]} | {r["vk_bytes"]} | {p["wall_s"]*1000:.3f} | {p["cpu_s"]*1000:.3f} | {p["rss_kib"]} |')
    text += ['', 'In-process measurements load files outside every timer. Each cell is wall / CPU milliseconds, '
             'median of three calls after one warmup. The API call includes its own proof decoding; '
             'parsing times are never subtracted. These timer boundaries describe different work and establish no speedup.', '',
             '| log2(T) | VK parse | Public parse | Envelope parse | Full proof parse | Verify API incl. decode | Helper lifetime RSS KiB |',
             '|---:|---:|---:|---:|---:|---:|---:|']
    for r in s['rows']:
        cells = []
        for n in ['vk_parse', 'public_json_parse', 'proof_envelope_parse', 'proof_full_parse', 'verify_api_including_proof_decode']:
            p = r['parsing_and_api'][n]; cells.append(f'{p["wall_ns"]/1e6:.6f} / {p["cpu_ns"]/1e6:.6f}')
        text.append('| ' + str(r['k']) + ' | ' + ' | '.join(cells) + ' | ' + str(r['helper_lifetime_rss_kib']) + ' |')
    text += ['', 'Every completed row passed honest acceptance plus wrong proof, output, key, request and v4-proof rejection. '
             'Each case retains a process warmup plus three trials, and an in-process warmup plus three trials. '
             'Every native verification log includes a Landlock program-read denial canary.', '',
             'Missing rungs: ' + (', '.join('e'+str(k) for k in s['missing_rungs']) or 'none') + '. '
             'A missing source-specific e20 ownership decision gates proving; a running receipt is pending, never failed. '
             'Terminal-v4 remains frozen and contributes no v5 growth ratio.', '']
    return '\n'.join(text)


if __name__ == '__main__':
    ap = argparse.ArgumentParser(); ap.add_argument('--out', type=Path, required=True); args = ap.parse_args()
    s = replay(args.out.resolve()); write(args.out / 'summary.json', s)
    (args.out / 'tables.md').write_text(markdown(s))
    print('V5_RAW_REPLAY_PASS completed=' + str(len(s['rows'])) + ' missing=' + str(s['missing_rungs']))
