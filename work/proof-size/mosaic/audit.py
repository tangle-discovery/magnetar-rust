#!/usr/bin/env python3
"""Mosaic-only transport audit using the anatomy owner's unmodified parser.

The Python encoder is an independent oracle for native Rust output. It does not
replace the parser or cryptographic verifier, and never changes native proofs.
"""
import argparse
import collections
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess


def digest(b):
    return hashlib.sha256(b).hexdigest()


def oracle(hint, b):
    choices = [(0, b)]
    if hint == 1:
        fields = [b[i:i+16] for i in range(0, len(b), 16)]
        mask = bytearray((len(fields)+7)//8)
        body = bytearray()
        trim = bytearray()
        for i, x in enumerate(fields):
            if any(x):
                mask[i//8] |= 1 << (i % 8)
                body += x
            short = x.rstrip(b'\0')
            trim += bytes([len(short)]) + short
        choices += [(1, bytes(mask+body)), (2, bytes(trim))]
    if hint == 2:
        mask = bytearray((len(b)//32+7)//8)
        table = {}
        body = bytearray()
        for i, k in enumerate(range(0, len(b), 32)):
            x = b[k:k+32]
            if x in table:
                body += struct.pack('<H', table[x])
            else:
                if len(table) == 65536:
                    break
                table[x] = len(table)
                mask[i//8] |= 1 << (i % 8)
                body += x
        else:
            choices += [(3, bytes(mask+body))]
    return min(choices, key=lambda p: (len(p[1]), p[0]))


def plan(ledger):
    spans = []
    for r in ledger['ranges']:
        hint = 0
        if r['path'].startswith('proof.Mosaic.'):
            if r['category'] in ('F128', 'F256'):
                hint = 1
            elif r['category'] == 'digest':
                hint = 2
        if spans and spans[-1][0] == hint:
            assert spans[-1][2] == r['start']
            spans[-1][2] = r['end']
        else:
            spans.append([hint, r['start'], r['end']])
    return spans


def reference_encode(data, spans):
    out = bytearray(b'MCP1' + struct.pack('<II', len(data), len(spans)))
    blocks = []
    for h, s, e in spans:
        mode, payload = oracle(h, data[s:e])
        out += struct.pack('<BBII', h, mode, e-s, len(payload)) + payload
        blocks.append(dict(hint=h, mode=mode, start=s, end=e, raw_bytes=e-s,
                           payload_bytes=len(payload), framing_bytes=10,
                           saved_before_framing=e-s-len(payload)))
    return bytes(out), blocks


def census(data, ledger):
    results = {}
    for name, o in ledger['openings'].items():
        rr = [r for r in ledger['ranges'] if o['start'] <= r['start'] < o['end']]
        rows = [data[r['start']:r['end']] for r in rr if '.row[' in r['path']]
        paths = [data[r['start']:r['end']] for r in rr if '.path[' in r['path']]
        ds = [p[k:k+32] for p in paths for k in range(0, len(p), 32)]
        fields = b''.join(rows)
        tail = collections.Counter(16-len(fields[i:i+16].rstrip(b'\0'))
                                   for i in range(0, len(fields), 16))
        per_level = []
        for i, geometry in enumerate(o['levels']):
            row_spans = [r for r in rr if f'.level[{i}].row[' in r['path']]
            path_spans = [r for r in rr if f'.level[{i}].path[' in r['path']]
            pb = b''.join(data[r['start']:r['end']] for r in path_spans)
            by_depth = []
            for depth in range(geometry['mu']+3):
                slot = [data[r['start']+32*depth:r['start']+32*(depth+1)] for r in path_spans]
                by_depth.append(dict(depth=depth, slots=len(slot), unique_digests=len(set(slot))))
            per_level.append(dict(**geometry,
                unique_rows=len({data[r['start']:r['end']] for r in row_spans}),
                unique_digests=len({pb[k:k+32] for k in range(0, len(pb), 32)}),
                by_depth=by_depth))
        results[name] = dict(opening_bytes=o['bytes'], levels=per_level,
            row_bytes=len(fields), rows=len(rows), unique_rows=len(set(rows)),
            K_values=len(fields)//16, zero_K=tail[16], trailing_zero_bytes=dict(tail),
            path_bytes=sum(map(len, paths)), digest_slots=len(ds), unique_digests=len(set(ds)))
    return results


def native(codec, argv, log):
    p = subprocess.run([str(codec), *map(str, argv)], capture_output=True)
    log.append(dict(argv=[str(codec), *map(str, argv)], exit=p.returncode,
                    stdout=p.stdout.decode(errors='replace'), stderr=p.stderr.decode(errors='replace')))
    return p


def run(parser_path, codec, proof, vk, public, destination, scenarios=False):
    spec = importlib.util.spec_from_file_location('anatomy_owner', parser_path)
    parser = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(parser)
    data, key = proof.read_bytes(), vk.read_bytes()
    outlen = len(bytes.fromhex(json.loads(public.read_text())['output']))
    ledger = parser.parse(data, key, outlen)
    spans = plan(ledger)
    expected, blocks = reference_encode(data, spans)
    destination.mkdir(parents=True, exist_ok=True)
    plan_path = destination/'plan.txt'
    plan_path.write_text(''.join(f'{h} {s} {e}\n' for h, s, e in spans))
    encoded, decoded = destination/'proof.mcp', destination/'decoded.bin'
    logs = []
    assert native(codec, ['encode', proof, plan_path, encoded], logs).returncode == 0
    assert encoded.read_bytes() == expected, 'Rust/Python codec disagreement'
    assert native(codec, ['decode', encoded, decoded], logs).returncode == 0
    assert decoded.read_bytes() == data, 'not lossless'
    assert len(expected) == 12+sum(10+b['payload_bytes'] for b in blocks)
    mosaic = next(s for s in ledger['sections'] if s['name'] == 'Mosaic')
    assert all(b['end'] <= mosaic['start'] or b['start'] >= mosaic['start'] for b in blocks)
    encoded_mosaic = sum(10+b['payload_bytes'] for b in blocks if b['start'] >= mosaic['start'])
    rejected = 0
    if scenarios:
        candidates = [(f'truncate-{n}', expected[:n]) for n in
                      sorted(set([0, 1, 3, 4, 8, 11, len(expected)-1] +
                      [12+sum(10+x['payload_bytes'] for x in blocks[:i]) for i in range(len(blocks))]))]
        candidates += [('trailing', expected+b'\0')]
        for offset, label in [(0, 'version'), (4, 'size'), (8, 'block-count'),
                              (12, 'hint'), (13, 'mode'), (14, 'decoded-size'), (18, 'payload-size')]:
            bad = bytearray(expected)
            bad[offset:offset+1] = b'\xff'
            candidates.append((label, bytes(bad)))
        for label, bad in candidates:
            attack = destination/'malformed.mcp'
            attack.write_bytes(bad)
            p = native(codec, ['decode', attack, destination/'malformed-output.bin'], logs)
            assert p.returncode != 0, f'accepted {label}'
            rejected += 1
    result = dict(schema='mosaic-MCP1-transport-v1', native_bytes=len(data),
                  candidate_transport_bytes=len(expected), bytes_saved=len(data)-len(expected),
                  mosaic_native_bytes=mosaic['bytes'], mosaic_transport_block_bytes=encoded_mosaic,
                  outer_framing_bytes=12, blocks=blocks, openings=census(data, ledger),
                  proof_sha256=digest(data), candidate_sha256=digest(expected),
                  decoded_sha256=digest(decoded.read_bytes()), parser_sha256=digest(parser_path.read_bytes()),
                  codec_sha256=digest(codec.read_bytes()), vk_sha256=digest(key),
                  public_sha256=digest(public.read_bytes()),
                  padded_T=ledger['padded_T'], retired=ledger['retired'],
                  virtual_cycles='UNKNOWN unless separately trace-bound',
                  queries=149, rate='1/8', composed_security='UNKNOWN; inherited gaps unchanged',
                  exact_roundtrip=True, independent_python_encoding_matches=True,
                  malformed_rejected=rejected, native_runtime_wire_changed=False,
                  measurements_scope='transport byte lengths only; no settled performance or security claim',
                  commands=logs)
    (destination/'audit.json').write_text(json.dumps(result, indent=2)+'\n')
    print(f'MOSAIC_TRANSPORT_PASS native={len(data)} compressed={len(expected)} saved={len(data)-len(expected)} rejected={rejected}')
    return result


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    for name in ['parser', 'codec', 'proof', 'vk', 'public', 'out']:
        p.add_argument('--'+name, type=Path, required=True)
    p.add_argument('--scenarios', action='store_true')
    a = p.parse_args()
    run(a.parser.resolve(), a.codec.resolve(), a.proof.resolve(), a.vk.resolve(),
        a.public.resolve(), a.out.resolve(), a.scenarios)
