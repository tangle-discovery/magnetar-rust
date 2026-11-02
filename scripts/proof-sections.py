#!/usr/bin/env python3
"""Per-section byte table of one or two Magnetar proof.bin files.

proof.bin = 16-byte header (MAGP, version, log2_T, retired) followed by eleven
length-prefixed sections in protocol order (crates/mprove/src/wire.rs).

Usage:
  proof-sections.py PROOF.bin                 one table
  proof-sections.py --before A.bin --after B.bin   before/after/delta table
  add --json for machine output, --label NAME for the row label.
"""
import argparse
import json
import struct
from pathlib import Path

SECTIONS = ['requested_cycles', 'VS', 'registers', 'RAM', 'tape', 'scan',
            'state', 'shift', 'store', 'Shout', 'Mosaic']


def anatomy(path):
    raw = Path(path).read_bytes()
    assert raw[:4] == b'MAGP', f'{path}: not a Magnetar proof'
    log_t, retired = struct.unpack_from('<II', raw, 8)
    pos = 16
    out = {}
    names = list(SECTIONS)
    i = 0
    while pos < len(raw):
        length, = struct.unpack_from('<I', raw, pos)
        pos += 4
        assert pos + length <= len(raw), f'{path}: truncated section {i}'
        name = names[i] if i < len(names) else f'section{i}'
        out[name] = length
        pos += length
        i += 1
    framing = len(raw) - sum(out.values())
    out['Framing'] = framing
    out['Whole proof'] = len(raw)
    return dict(log2_t=log_t, retired=retired, sections=out)


def fmt(n):
    return f'{n:,}'


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('proof', nargs='?')
    ap.add_argument('--before')
    ap.add_argument('--after')
    ap.add_argument('--json', action='store_true')
    ap.add_argument('--label', default='')
    a = ap.parse_args()
    if a.before and a.after:
        b, c = anatomy(a.before), anatomy(a.after)
        if a.json:
            print(json.dumps(dict(before=b, after=c)))
            return
        print(f'| Section | Before bytes | After bytes | Change |')
        print(f'|---|---:|---:|---:|')
        for k in b['sections']:
            x, y = b['sections'][k], c['sections'].get(k, 0)
            print(f'| {k} | {fmt(x)} | {fmt(y)} | {y - x:+,} |')
        return
    p = anatomy(a.proof)
    if a.json:
        print(json.dumps(p))
        return
    lab = a.label or Path(a.proof).name
    print(f'| Section | {lab} bytes (log2_T={p["log2_t"]}, retired={p["retired"]}) |')
    print('|---|---:|')
    for k, v in p['sections'].items():
        print(f'| {k} | {fmt(v)} |')


if __name__ == '__main__':
    main()
