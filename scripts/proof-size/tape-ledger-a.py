#!/usr/bin/env python3
"""Independent exact active-tape accounting; no end-to-end security verdict."""
import argparse
from fractions import Fraction
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import struct
import subprocess

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('inventory', Path(__file__).with_name('tape-interface-a.py'))
inventory = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inventory)


def exact(n, bits):
    f = Fraction(n, 1 << bits)
    return dict(numerator=str(f.numerator), denominator=str(f.denominator))


def degrees(row):
    n = row['num_vars']
    assert 0 < n <= 64 and row['products']
    maxima = [1] * n
    for product in row['products']:
        counts = [0] * n
        for positions in product:
            assert len(set(positions)) == len(positions)
            for p in positions:
                assert type(p) is int and 0 <= p < n
                counts[p] += 1
        maxima = [max(a, b) for a, b in zip(maxima, counts)]
    assert maxima == row['schedule'], 'native degree schedule differs from independent factor count'
    return maxima


def weights(source, lt, lq, alloc):
    prover = inventory.body(source, 'prove_tape')
    names = dict(lt=lt, lq=lq, tape_alloc_vars=alloc)
    calls = []
    for m in re.finditer(r'let cube = ([^;]+);|fresh_point256\(([^,]+), ts\)', prover):
        if m[1]:
            names['cube'] = inventory.dimension(m[1], names)
        else:
            calls.append(inventory.dimension(m[2], names))
    assert len(calls) == 15
    rows, offset = [], 0
    for name, count in [('S1v', 1), ('S1c', 1), ('S1t', 1), ('S2n', 1), ('S3n', 3),
                        ('S4b', 1), ('S4c', 1), ('S6', 1), ('S7', 1),
                        ('D1', 1), ('D2', 1), ('D3', 1), ('D4', 1)]:
        dims = calls[offset:offset+count]
        rows.append(dict(event=name, point_dimensions=dims, degree=sum(dims)))
        offset += count
    # Independent verifier-side extraction, including the three S3 vectors.
    tabs = inventory.body(source, 'tape_sc_tabs')
    names = dict(lt=lt, lq=lq, tape_alloc=alloc)
    for key, expr in re.findall(r'let (\w+) = ([^;]+);', tabs.split('let pts:')[0]):
        if key not in names:
            names[key] = inventory.dimension(expr, names)
    verified = [inventory.dimension(e, names) for e in
        re.findall(r'fresh_point256\(([^,]+), ts\)', tabs)]
    direct = inventory.body(source, 'verify_tape')
    verified += [inventory.dimension(e, names) for e in
        re.findall(r'fresh_point256\(([^,]+), ts\)', direct)]
    assert calls == verified, 'prover/verifier weighting support dimensions differ'
    assert sum(calls) == 9*lt + 3*lq + 69
    return rows


def field_premises(source, compact):
    fresh = inventory.body(source, 'fresh_point256')
    assert 'Vec<F256>' in fresh and 'ts.challenge_field256(dom::TWIST)' in fresh
    production = compact.split('#[cfg(test)]\npub(crate) mod ref_engine')[0]
    assert production.count('pt: Vec<F256>') >= 3  # public factor, constructor, engine state
    assert 'hi: Vec<(F256, usize)>' in production
    assert 'pub d4: F256' in source and 'point: Vec<F256>' in source
    assert 'put_field256(&mut b, p.d4)' in inventory.body(source, 'tape_stage_to_bytes')
    assert 'let d4 = sr.field256()' in inventory.body(source, 'tape_stage_from_bytes')
    assert 'pt: &[F256]) -> F256' in inventory.body(source, 'q8_public_mle')
    for name in ['prove_tape', 'tape_sc_tabs', 'verify_tape']:
        body = inventory.body(source, name)
        assert not re.search(r'\bfresh_point\(', body), name + ' retained legacy sampler'
        assert 'embed_point(' not in body, name + ' retained narrowed point'
    p, v = (inventory.body(source, f) for f in ['prove_tape', 'verify_tape'])
    assert 'ts.absorb_field256(dom::TWIST, v)' in p
    assert 'ts.absorb_field256(dom::TWIST, proof.d4)' in v
    assert p.count('mle_eval_bits256(') == 3
    sp, sv = (inventory.body(source, n) for n in ['sc_prove', 'sc_verify'])
    assert 'put_fields256(&mut final_bytes, &flat)' in sp
    assert 'rec.ts.absorb_bytes(spec.domv, &final_bytes)' in sp
    assert 'put_fields256(&mut final_bytes, &proof.finals)' in sv
    assert 'ts.absorb_bytes(domv, &final_bytes)' in sv


def native_codec(proof_path, rows):
    raw = proof_path.read_bytes()
    offset, sections = 16, []
    while offset < len(raw):
        size, = struct.unpack_from('<I', raw, offset)
        sections.append(raw[offset+4:offset+4+size])
        offset += 4+size
    assert offset == len(raw) and len(sections) == 11
    tape = sections[4]
    count, = struct.unpack_from('<I', tape, 32)
    assert count == len(rows) == 9
    offset = 36
    coefficient_fields, final_fields = 0, 0
    for row in rows:
        size, = struct.unpack_from('<I', tape, offset)
        sub = tape[offset+4:offset+4+size]
        offset += 4+size
        rounds, = struct.unpack_from('<I', sub)
        assert rounds == row['num_vars']
        at = 4
        for degree in degrees(row):
            width, = struct.unpack_from('<I', sub, at)
            assert width == degree+1
            coefficient_fields += width
            at += 4+32*width
        finals, = struct.unpack_from('<I', sub, at)
        assert finals == sum(map(len, row['products']))
        final_fields += finals
        at += 4+32*finals
        assert at == len(sub)
    assert offset == len(tape)
    return dict(total_bytes=len(raw), tape_bytes=len(tape), mosaic_bytes=len(sections[10]),
                coefficient_fields=coefficient_fields, final_fields=final_fields, d4_bytes=32)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--native-proof', type=Path)
    args = parser.parse_args()
    result = subprocess.run(['cargo', 'test', '-p', 'mprove', '--lib', '--release', '--offline',
        '--locked', 'active_tape256_support_receipt', '--', '--nocapture'], cwd=ROOT,
        capture_output=True, env={**os.environ, 'RUSTC_WRAPPER': ''})
    log = result.stdout + result.stderr
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.with_suffix('.native.log').write_bytes(log)
    assert result.returncode == 0, 'native support-data producer failed'
    data = [json.loads(line.split('TAPE_SUPPORT_RECEIPT ', 1)[1])
            for line in log.decode().splitlines() if 'TAPE_SUPPORT_RECEIPT ' in line]
    assert [(d['log_t'], d['log_output']) for d in data] == [(6, 5), (20, 20)]
    source = (ROOT/'crates/mprove/src/memstages.rs').read_text()
    compact = (ROOT/'crates/msumcheck/src/compact.rs').read_text()
    field_premises(source, compact)
    geometries = []
    for d in data:
        rows = d['rows']
        assert len(rows) == 9
        ds = [sum(degrees(row)) for row in rows]
        ws = weights(source, d['log_t'], d['log_output'], d['alloc'])
        charge = sum(row['degree'] for row in ws)
        geometries.append(dict(log_t=d['log_t'], log_output=d['log_output'],
            sumcheck_rounds=sum(row['num_vars'] for row in rows), sumcheck_degrees=ds,
            sumcheck_degree_union=sum(ds), fresh_point_calls=15, weighting_events=13,
            weighting_rows=ws, fresh_weight_degree_union=charge,
            conditional_weighting_error=exact(charge, 256),
            conditional_sumcheck_error=exact(sum(ds), 256),
            conditional_combined_error=exact(charge+sum(ds), 256)))
    assert geometries[-1]['sumcheck_degrees'] == [50,95,76,531,603,63,104,78,52]
    assert geometries[-1]['fresh_weight_degree_union'] == 309
    # Calibration: damaged support data and a sampler-only fake lift fail.
    bad = json.loads(json.dumps(data[0]['rows'][0]))
    bad['schedule'][0] += 1
    try:
        degrees(bad)
    except AssertionError:
        pass
    else:
        raise AssertionError('degraded degree data accepted')
    try:
        field_premises(source.replace('point: Vec<F256>', 'point: Vec<K>'), compact)
    except AssertionError:
        pass
    else:
        raise AssertionError('sampler-only fake lift accepted')
    paths = ['crates/mprove/src/memstages.rs', 'crates/msumcheck/src/compact.rs',
             'crates/mprove/src/pcs.rs', 'crates/mhash/src/transcript.rs']
    receipt = dict(kind='evidence', source_commit=subprocess.check_output(
        ['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip(),
        source_sha256={p:hashlib.sha256((ROOT/p).read_bytes()).hexdigest() for p in paths},
        field_bits=256, geometries=geometries, calibration_controls=2,
        scope='Conditional on committed nonzero identities and terminal claims. Excludes other reductions, PCS, Fiat-Shamir, and relation adequacy.',
        security_bits=0, whole_system_certificate='UNKNOWN')
    if args.native_proof:
        receipt['native_codec'] = native_codec(args.native_proof, data[0]['rows'])
    args.out.write_text(json.dumps(receipt, indent=2)+'\n')
    print('TAPE_EXACT_LEDGER_PASS fresh_calls=15 events=13 weighting=309/2^256 sumcheck=1652/2^256 combined=1961/2^256 CONDITIONAL')


if __name__ == '__main__':
    main()
