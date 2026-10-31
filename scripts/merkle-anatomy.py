#!/usr/bin/env python3
"""Strict inherited-wire census; instrumentation only, never authenticates a proof."""
import base64
import hashlib
import json
import struct
import sys
import zlib
from collections import Counter
from pathlib import Path

S = 149
LOG_RATE = 3


def u32(b, p):
    if p < 0 or p + 4 > len(b):
        raise ValueError('truncated u32')
    return struct.unpack_from('<I', b, p)[0]


def schedules(n):
    def extend(ds):
        if ds[-1][0] <= 15:
            return [ds]
        return sum((extend(ds + [(ds[-1][0] - v, v)]) for v in range(3, 6)), [])
    out = []
    for v in range(6, min(8, n) + 1):
        ds = [(n - v, v)]
        out += ([ds] if n - v <= 12 else
                sum((extend(ds + [(n-v-w, w)]) for w in range(3, 6)), []))
    return [ds for ds in out if len(ds) <= (4 if n >= 34 else 3)]


def modeled(ds):
    return (sum(S * ((1 << (v + (i > 0))) * 16 + (m + LOG_RATE) * 32)
                for i, (m, v) in enumerate(ds))
            + 96 * ds[0][0] + 32 * len(ds))


def dims(n):
    if not 6 <= n <= 36:
        raise ValueError('outside inherited parameter envelope')
    return min(schedules(n), key=lambda ds: (modeled(ds), ds))


def counts(ds):
    return [(min(S, 1 << (m + LOG_RATE)), 1 << (v + (i > 0)), m + LOG_RATE)
            for i, (m, v) in enumerate(ds)]


def lig_census(b, n):
    ds = dims(n)
    cs = counts(ds)
    roots = (len(ds) - 1) * 32
    rowbytes = sum(s * c * 16 for s, c, d in cs)
    pathbytes = sum(s * d * 32 for s, c, d in cs)
    rounds = ds[0][0] * 96
    expected = roots + rowbytes + pathbytes + rounds + 32
    if len(b) != expected:
        raise ValueError(f'Ligerito size {len(b)} != shape {expected}')
    p = roots
    levels = []
    all_values = []
    for s, c, d in cs:
        rows = [b[p + j*c*16:p + (j+1)*c*16] for j in range(s)]
        p += s*c*16
        values = [r[j:j+16] for r in rows for j in range(0, len(r), 16)]
        all_values += values
        levels.append({'queries': s, 'cols': c, 'depth': d, 'row_bytes': s*c*16,
                       'duplicate_rows': len(rows)-len(set(rows)),
                       'repeated_field_occurrences': len(values)-len(set(values)),
                       'zero_field_occurrences': values.count(bytes(16)),
                       'exact_duplicate_row_bytes': (len(rows)-len(set(rows)))*c*16,
                       'exact_repeated_field_bytes': (len(values)-len(set(values)))*16,
                       'counterfactual_field_dictionary_delta': len(values)*16-(2+len(set(values))*16+len(values)*2)})
    all_paths = []
    for lev, (s, c, d) in zip(levels, cs):
        paths = [[b[p+(q*d+j)*32:p+(q*d+j+1)*32] for j in range(d)] for q in range(s)]
        p += s*d*32
        flat = sum(paths, [])
        all_paths += flat
        lev.update(path_bytes=len(flat)*32, unique_path_digests=len(set(flat)),
                   repeated_digest_occurrences=len(flat)-len(set(flat)),
                   unique_by_depth=[len({path[j] for path in paths}) for j in range(d)])
    unique = len(set(all_paths))
    occurrences = len(all_paths)
    # Counterfactual representation only: u16 dictionary length, unique digests,
    # and one u16 reference per occurrence. No cryptographic objects omitted.
    dict_bytes = 2 + 32*unique + 2*occurrences
    assert p + rounds + 32 == len(b)
    return {'n': n, 'dims': ds, 'opening_bytes': len(b), 'root_bytes': roots,
            'row_bytes': rowbytes, 'path_bytes': pathbytes, 'round_bytes': rounds,
            'terminal_bytes': 32, 'internal_framing_bytes': 0,
            'serialized_query_index_bytes': 0, 'levels': levels,
            'unique_path_digests': unique, 'path_digest_occurrences': occurrences,
            'exact_duplicate_digest_bytes': (occurrences-unique)*32,
            'dictionary_u16_path_bytes': dict_bytes,
            'counterfactual_dictionary_delta': pathbytes-dict_bytes,
            'unique_field_values': len(set(all_values)),
            'repeated_field_occurrences': len(all_values)-len(set(all_values)),
            'authenticity': 'UNKNOWN: census is structural only'}


def opening_at(b, start, root):
    candidates = []
    for l in range(13, 44):
        p = start + (32 if root else 0) + 32*l + 32
        if p+4 > len(b) or u32(b, p) != l:
            continue
        p += 4 + 96*l
        if p+4 > len(b):
            continue
        rslen = u32(b, p)
        p += 4 + rslen
        if p+4 > len(b):
            continue
        liglen = u32(b, p)
        p += 4
        if p+liglen > len(b):
            continue
        try:
            result = lig_census(b[p:p+liglen], l-7)
        except ValueError:
            continue
        result.update(start=p, end=p+liglen, wrapper_log=l,
                      wrapper_bytes=p-start, ring_switch_bytes=rslen,
                      wrapper_framing_bytes=12)
        candidates.append(result)
    if len(candidates) != 1:
        raise ValueError(f'opening shape ambiguous/missing at {start}: {len(candidates)}')
    return candidates[0]


def analyze(b):
    if b[:8] != b'MAGP\x01\x00\x00\x00' or len(b)<16:
        raise ValueError('bad header')
    names = ['VS', 'regs', 'RAM', 'tape', 'scan', 'state', 'shift', 'store', 'Shout', 'Mosaic']
    p = 16
    sections = []
    for name in names:
        size = u32(b, p)
        p += 4
        if p+size > len(b):
            raise ValueError('truncated section')
        sections.append({'name': name, 'start': p, 'bytes': size})
        p += size
    if p != len(b):
        raise ValueError('trailing data')
    mos = b[sections[-1]['start']:]
    g = opening_at(mos, 0, True)
    romlen = u32(mos, g['end'])
    romstart = g['end'] + 4
    romend = romstart + romlen
    if romend > len(mos):
        raise ValueError('truncated ROM wrapper')
    rom = opening_at(mos[romstart:romend], 0, False)
    if rom['end'] != romlen:
        raise ValueError('ROM trailing')
    ram = opening_at(mos[romend:], 0, False)
    if ram['end'] != len(mos)-romend:
        raise ValueError('RAM0 trailing')
    opens = dict(G=g, ROM=rom, RAM0=ram)
    subtotal = sum(o['opening_bytes']+o['wrapper_bytes'] for o in opens.values())+4
    assert subtotal == len(mos)
    delta = sum(o['counterfactual_dictionary_delta'] for o in opens.values())
    return {'proof_sha256': hashlib.sha256(b).hexdigest(), 'whole_proof_bytes': len(b),
            'log2_padded_trace': u32(b, 8), 'retired': u32(b, 12),
            'sections': sections, 'outer_framing_bytes': 56, 'openings': opens,
            'mosaic_section_bytes': len(mos), 'mosaic_accounting_exact': subtotal == len(mos),
            'counterfactual_whole_proof_dictionary_delta': delta,
            'counterfactual_whole_proof_dictionary_bytes': len(b)-delta,
            'gain_claim': 'NONE: modeled lossless representation only; not integrated or authenticated'}


def calibrate_proof(b):
    analyze(b)
    badlen = bytearray(b)
    badlen[16:20] = bytes([255])*4
    for bad in [b[:-1], b+b'X', b'FAIL'+b[4:], bytes(badlen)]:
        try:
            analyze(bad)
        except (ValueError, AssertionError):
            pass
        else:
            raise AssertionError('degraded proof framing accepted')
    return 4


def calibrate():
    ds = dims(6)
    cs = counts(ds)
    s, c, d = cs[0]
    b = bytes(s*c*16+s*d*32+ds[0][0]*96+32)
    r = lig_census(b, 6)
    assert r['path_digest_occurrences'] == 24 and r['unique_path_digests'] == 1
    assert r['exact_duplicate_digest_bytes'] == 736
    assert dims(19) == [(13, 6), (10, 3)]
    for bad in [b[:-1], b+b'X', b'']:
        try:
            lig_census(bad, 6)
        except ValueError:
            pass
        else:
            raise AssertionError('degraded calibration accepted')
    print('ANATOMY_CALIBRATION_OK known_duplicates=23 malformed=3')


if __name__ == '__main__':
    if sys.argv[1:] == ['--calibrate']:
        calibrate()
    else:
        packet = json.loads(Path(sys.argv[1]).read_text())
        b = zlib.decompress(base64.b64decode(packet['proof_zlib_base64'], validate=True))
        if hashlib.sha256(b).hexdigest() != packet['proof_sha256']:
            raise ValueError('packet proof hash mismatch')
        for n, reference in packet['shape_reference'].items():
            if dims(int(n)) != reference:
                # JSON arrays versus Python tuples are compared structurally.
                assert [list(d) for d in dims(int(n))] == reference
        result = analyze(b)
        result['malformed_framing_calibration_rejections'] = calibrate_proof(b)
        result['binding'] = packet['binding']
        print(json.dumps(result, indent=2, sort_keys=True))
        print('ANATOMY_ACCOUNTING_EXACT')
