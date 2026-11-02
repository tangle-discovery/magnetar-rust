#!/usr/bin/env python3
"""Deterministic per-section proof byte table over the 15 manifest guests.

Proves every guest at one --cycles request with one FIXED seed (default all
zero, so the trace length and every byte are reproducible), reads the eleven
length-prefixed sections of each proof.bin (crates/mprove/src/wire.rs) and
prints one Markdown row per guest. Companion of scripts/check-all-guests.sh
(the ruler, which uses fresh seeds and runs the rejection probes): this script
measures bytes only.

Usage:
  proof-bytes-table.py [--cycles 4096] [--seed-hex 00..] [--guests a,b] [--json FILE]
  proof-bytes-table.py --compare BEFORE.json AFTER.json   # delta table, no proving
Optional: --extra NAME=ELF:CYCLES adds a row (e.g. the 2^16 scale guest:
  --extra fibonacci-scale-e16=guests/scale/bin/fibonacci-scale.e16.elf:65536).
"""
import argparse, json, os, struct, subprocess, sys, tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SECTIONS = ['requested_cycles', 'VS', 'registers', 'RAM', 'tape', 'scan',
            'state', 'shift', 'store', 'Shout', 'Mosaic']
COLS = ['VS', 'registers', 'RAM', 'tape', 'scan', 'state', 'shift', 'store', 'Shout', 'Mosaic', 'Whole proof']


def anatomy(raw):
    assert raw[:4] == b'MAGP', 'not a Magnetar proof'
    log_t, retired = struct.unpack_from('<II', raw, 8)
    pos, i, out = 16, 0, {}
    while pos < len(raw):
        n, = struct.unpack_from('<I', raw, pos)
        pos += 4
        assert pos + n <= len(raw), f'truncated section {i}'
        out[SECTIONS[i] if i < len(SECTIONS) else f'section{i}'] = n
        pos += n
        i += 1
    out['Framing'] = len(raw) - sum(out.values())
    out['Whole proof'] = len(raw)
    return dict(log2_t=log_t, retired=retired, sections=out)


def fmt(n):
    return f'{n:,}'


def table(rows):
    print('| guest | cycles | log2_T | retired | ' + ' | '.join(COLS) + ' |')
    print('|---|---:|---:|---:|' + '---:|' * len(COLS))
    for r in rows:
        s = r['sections']
        print(f"| {r['guest']} | {r['cycles']} | {r['log2_t']} | {r['retired']} | " + ' | '.join(fmt(s[c]) for c in COLS) + ' |')


def compare(before, after):
    b = {r['guest']: r for r in before['rows']}
    print('| guest | section | before | after | change |')
    print('|---|---|---:|---:|---:|')
    tot_b = tot_a = 0
    for r in after['rows']:
        x = b.get(r['guest'])
        if not x:
            continue
        for c in COLS:
            u, v = x['sections'][c], r['sections'][c]
            if u != v or c == 'Whole proof':
                print(f"| {r['guest']} | {c} | {fmt(u)} | {fmt(v)} | {v - u:+,} |")
        tot_b += x['sections']['Whole proof']; tot_a += r['sections']['Whole proof']
    print(f'| all rows | Whole proof | {fmt(tot_b)} | {fmt(tot_a)} | {tot_a - tot_b:+,} |')


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--cycles', type=int, default=4096)
    ap.add_argument('--seed-hex', default='00' * 32)
    ap.add_argument('--guests', default='')
    ap.add_argument('--extra', action='append', default=[])
    ap.add_argument('--json', type=Path)
    ap.add_argument('--compare', nargs=2, type=Path)
    ap.add_argument('--bin', type=Path, default=Path(os.environ.get('CARGO_TARGET_DIR', ROOT / 'target')) / 'release')
    a = ap.parse_args()
    if a.compare:
        compare(json.loads(a.compare[0].read_text()), json.loads(a.compare[1].read_text()))
        return
    manifest = json.load(open(ROOT / 'magnetar.json'))
    guests = [(g, ROOT / manifest['guests'][g], a.cycles) for g in (a.guests.split(',') if a.guests else manifest['guests'])]
    for e in a.extra:
        name, rest = e.split('=', 1)
        elf, cy = rest.rsplit(':', 1)
        guests.append((name, ROOT / elf, int(cy)))
    commit = subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    rows = []
    with tempfile.TemporaryDirectory(prefix='proof-bytes-table.') as d:
        d = Path(d)
        (d / 'seed.bin').write_bytes(bytes.fromhex(a.seed_hex))
        for name, elf, cy in guests:
            p = subprocess.run([str(a.bin / 'magnetar-prove'), '--program', str(elf), '--input', str(d / 'seed.bin'),
                                '--cycles', str(cy), '--proof', str(d / 'proof.bin'), '--public', str(d / 'public.json')],
                               capture_output=True, text=True)
            if p.returncode != 0:
                print(f'| {name} | {cy} | PROVE-FAIL | {p.stderr.strip()[-200:]} |', flush=True)
                continue
            r = anatomy((d / 'proof.bin').read_bytes())
            r.update(guest=name, cycles=cy)
            rows.append(r)
            s = r['sections']
            print(f"| {name} | {cy} | {r['log2_t']} | {r['retired']} | " + ' | '.join(fmt(s[c]) for c in COLS) + ' |', flush=True)
    total = sum(r['sections']['Whole proof'] for r in rows)
    print(f'PROOF_BYTES_TABLE commit={commit[:12]} cycles={a.cycles} seed={a.seed_hex[:8]}.. rows={len(rows)} total_bytes={total}')
    if a.json:
        a.json.write_text(json.dumps(dict(commit=commit, cycles=a.cycles, seed_hex=a.seed_hex, rows=rows), indent=1) + '\n')


if __name__ == '__main__':
    main()
