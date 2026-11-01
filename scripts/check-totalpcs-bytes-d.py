#!/usr/bin/env python3
"""Reconcile the matched three-argument to joint-argument control proofs."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct


def main():
    root = Path(__file__).resolve().parents[1]
    ap = argparse.ArgumentParser()
    ap.add_argument('--before', type=Path,
                    default=root / 'artifacts/root-d/post-terminal/matched-binding')
    ap.add_argument('--after', type=Path,
                    default=root / 'artifacts/root-d/totalpcs-matched-binding-native')
    args = ap.parse_args()
    spec = importlib.util.spec_from_file_location('anatomy', root / 'scripts/check-terminal-bytes.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    expected = json.loads((root / 'artifacts/root-d/totalpcs-bytes.json').read_text())
    before, after = module.anatomy(args.before), module.anatomy(args.after)
    assert before == expected['before'] and after == expected['after']
    for name in ['input.bin', 'public.json', 'vk.bin']:
        assert (args.before / name).read_bytes() == (args.after / name).read_bytes()
    a, b = (d.joinpath('proof.bin').read_bytes() for d in [args.before, args.after])
    assert a[:16] == b[:16]
    log_t, retired = struct.unpack_from('<II', a, 8)
    assert expected['trace_rows'] == 1 << log_t and expected['retired_rv64i'] == retired
    assert all(x['bytes'] == y['bytes'] for x, y in zip(before['sections'][:-1], after['sections'][:-1]))
    delta = after['total_bytes'] - before['total_bytes']
    assert delta == expected['delta_bytes'] == after['sections'][-1]['bytes'] - before['sections'][-1]['bytes']
    assert before['vk_bytes'] == after['vk_bytes'] == 155
    mosaic = after['sections'][-1]
    payload = b[mosaic['offset']:mosaic['offset'] + mosaic['bytes']]
    assert payload[32:40] == b'MPC3T001'
    print(f'TOTALPCS_MATCHED_BYTE_ACCOUNTING_PASS: {len(a)} -> {len(b)}; delta{delta} all Mosaic; VK155 unchanged')


if __name__ == '__main__':
    main()
