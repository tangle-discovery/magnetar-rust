#!/usr/bin/env python3
"""Rerun the baseline raw opening parser on the bound repaired proof.

This is independent execution of the accounting worker's parser, not a second
parser implementation. The native current-source decoder is a separate gate.
"""
import argparse
from collections import Counter
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--repo', type=Path, required=True)
    ap.add_argument('--parser', type=Path, required=True)
    ap.add_argument('--baseline-account', type=Path, required=True)
    ap.add_argument('--receipt', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    args = ap.parse_args()
    receipt = json.loads(args.receipt.read_text())
    data = args.receipt.with_name('proof.bin').read_bytes()
    assert hashlib.sha256(data).hexdigest() == receipt['proof_sha256']
    assert len(data) == receipt['proof_bytes']
    assert receipt['source_commit'] == subprocess.check_output(
        ['git', 'rev-parse', 'HEAD'], cwd=args.repo, text=True).strip()
    paths = ['crates/mprove/src/pcs.rs', 'crates/mpcs']
    assert not subprocess.check_output([
        'git', 'diff', '9d14b0f33acc65b8ab4d87ec9168eb95f94e58ed',
        receipt['source_commit'], '--', *paths], cwd=args.repo)
    spec = importlib.util.spec_from_file_location('baseline_account', args.parser)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    baseline = json.loads(args.baseline_account.read_text())
    geom = baseline['geometry']
    assert data[:4] == b'MAGP'
    assert struct.unpack_from('<III', data, 4) == (1, geom['log_t'], geom['retired'])
    pos = 16
    for section in receipt['sections']:
        count, = struct.unpack_from('<I', data, pos)
        assert (pos + 4, count) == (section['start'], section['bytes'])
        pos += 4 + count
    assert pos == len(data)
    section = receipt['sections'][-1]
    assert section['name'] == 'Mosaic'
    leaves = []
    r = module.Reader(data, section['start'], len(data), leaves, 'Mosaic')
    module.opening(r, geom['g_log'], geom['G'], True)
    g_end = r.pos
    rom = r.child(r.u32('rom_opening_bytes'), 'ROM')
    module.opening(rom, geom['rom_log'], geom['ROM'])
    rom.done()
    ram = r.child(r.end-r.pos, 'RAM0')
    module.opening(ram, geom['ram_log'], geom['RAM0'])
    ram.done()
    r.done()
    cursor = section['start']
    counts = Counter()
    for leaf in leaves:
        assert leaf['start'] == cursor
        cursor = leaf['end']
        counts[leaf['kind']] += leaf['bytes']
    assert cursor == len(data) and sum(counts.values()) == section['bytes']
    ranges = {'G': [section['start'], g_end],
              'ROM': [g_end+4, rom.end], 'RAM0': [rom.end, ram.end]}
    result = {
        'scope': __doc__.strip(), 'source': receipt['source_commit'],
        'proof_sha256': receipt['proof_sha256'],
        'parser_sha256': hashlib.sha256(args.parser.read_bytes()).hexdigest(),
        'baseline_account_sha256': hashlib.sha256(args.baseline_account.read_bytes()).hexdigest(),
        'Mosaic_bytes': section['bytes'], 'opening_ranges': ranges,
        'opening_bytes': {k: end-start for k, (start, end) in ranges.items()},
        'categories': dict(counts), 'leaves': leaves,
        'native_current_full_decode': 'separate worker gate pending',
        'sum_to_length': True,
    }
    args.out.write_text(json.dumps(result, indent=2)+'\n')
    print(json.dumps({k: result[k] for k in ['Mosaic_bytes', 'opening_bytes', 'categories', 'sum_to_length']}))


if __name__ == '__main__':
    main()
