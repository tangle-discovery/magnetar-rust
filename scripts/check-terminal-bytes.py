#!/usr/bin/env python3
"""Recheck the native matched terminal-repair byte ledger, without Rust."""
import hashlib
import json
from pathlib import Path
import struct


def anatomy(directory):
    raw = (directory / 'proof.bin').read_bytes()
    assert raw[:4] == b'MAGP'
    pos = 16
    sections = []
    for name in ['requested_cycles', 'VS', 'registers', 'RAM', 'tape', 'scan',
                 'state', 'shift', 'store', 'Shout', 'Mosaic']:
        length, = struct.unpack_from('<I', raw, pos)
        pos += 4
        assert pos + length <= len(raw)
        sections.append(dict(name=name, offset=pos, bytes=length))
        pos += length
    assert pos == len(raw)
    assert sum(s['bytes'] for s in sections) + 60 == len(raw)
    return dict(total_bytes=len(raw), framing_bytes=60, sections=sections,
                proof_sha256=hashlib.sha256(raw).hexdigest(),
                vk_bytes=(directory / 'vk.bin').stat().st_size)


def main():
    root = Path(__file__).resolve().parents[1]
    expected = json.loads((root / 'artifacts/root-d/terminal-bytes.json').read_text())
    before = root / 'artifacts/root-d/baseline/current-binding'
    after = root / 'artifacts/root-d/post-terminal/matched-binding'
    assert anatomy(before) == expected['before']
    assert anatomy(after) == expected['after']
    for name in ['input.bin', 'public.json']:
        assert (before / name).read_bytes() == (after / name).read_bytes()
    raw = (before / 'proof.bin').read_bytes()
    log_t, retired = struct.unpack_from('<II', raw, 8)
    assert expected['trace_rows'] == 1 << log_t
    assert expected['retired_rv64i'] == retired
    a = expected['before']; b = expected['after']
    assert all(x['bytes'] == y['bytes'] for x, y in zip(a['sections'][:-1], b['sections'][:-1]))
    assert b['total_bytes'] - a['total_bytes'] == expected['delta_bytes'] == 15072
    assert a['vk_bytes'] == b['vk_bytes'] == 155
    print('TERMINAL_BYTE_ACCOUNTING_PASS: 489492 -> 504564; delta15072 all Mosaic; VK155')


if __name__ == '__main__':
    main()
