#!/usr/bin/env python3
"""Independently check an editorial byte table against a receipt-bound C3 file.

This checks byte accounting and provenance, not cryptographic validity. The table
is supplied data; the checker reads lengths from the proof and computes totals.
"""
import argparse
import hashlib
import json
import struct
import subprocess
from pathlib import Path

NAMES = ['VS', 'registers', 'RAM', 'tape', 'scan', 'state', 'shift', 'store',
         'Shout', 'Mosaic']


def integer(value):
    assert type(value) is int and value >= 0, 'missing/noninteger byte count'
    return value


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', type=Path, default=Path('.'))
    parser.add_argument('--table', type=Path, required=True)
    args = parser.parse_args()
    root = args.repo.resolve()
    table = json.loads(args.table.read_text())
    assert table['kind'] == 'diagnostic-byte-table'
    proof = root / table['proof_path']
    data = proof.read_bytes()
    receipt = json.loads((root / table['receipt_path']).read_text())
    digest = hashlib.sha256(data).hexdigest()
    assert digest == receipt['hashes'][proof.name] == table['proof_sha256'], 'unbound proof'
    assert receipt['source_commit'] == table['source_commit'], 'unbound source'
    seed = bytes.fromhex(receipt['input_hex'])
    assert len(seed) == 32
    assert hashlib.sha256(seed).hexdigest() == receipt['hashes']['input.bin']
    assert proof.with_name('input.bin').read_bytes() == seed, 'input mismatch'
    assert table['input_hex'] == receipt['input_hex'], 'unbound input'
    subprocess.run(['git', 'diff', '--exit-code', table['source_commit'], 'HEAD', '--',
                    'Cargo.toml', 'Cargo.lock', '.cargo', 'crates', table['guest_path']],
                   cwd=root, check=True, stdout=subprocess.DEVNULL)
    assert len(data) >= 16, 'truncated header'
    magic, version, log_t, retired = struct.unpack_from('<4sIII', data)
    assert magic == b'MAGP' and version == 1, 'unexpected framing version'
    assert integer(table['log2_t']) == log_t
    assert integer(table['retired']) == retired
    assert integer(table['total_bytes']) == len(data)
    assert integer(table['framing_bytes']) == 16 + 4 * len(NAMES)
    assert [row['name'] for row in table['sections']] == NAMES, 'missing/reordered section'
    offset = 16
    payload = 0
    for row in table['sections']:
        assert offset + 4 <= len(data), 'missing length'
        length, = struct.unpack_from('<I', data, offset)
        assert offset + 4 + length <= len(data), 'truncated payload'
        assert integer(row['start']) == offset + 4, 'wrong offset'
        assert integer(row['bytes']) == length, 'wrong count'
        offset += 4 + length
        payload += length
    assert offset == len(data), 'trailing bytes'
    assert payload + table['framing_bytes'] == table['total_bytes'], 'sum mismatch'
    assert table['mosaic_scope'] == 'outer section, includes more than opening'
    print(json.dumps({'proof_sha256': digest, 'total_bytes': len(data),
                      'payload_bytes': payload, 'framing_bytes': 56,
                      'log2_t': log_t, 'retired': retired, 'source': table['source_commit']}))
    print('BYTE_TABLE_CONSISTENT')


if __name__ == '__main__':
    main()
