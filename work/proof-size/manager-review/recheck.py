#!/usr/bin/env python3
"""Independently reconcile existing proof fixtures; does not generate proofs.

The nested parser is the anatomy worker's exact pinned code. Top-level section
framing is decoded independently here. This is a size/provenance recheck, not a
cryptographic verification or a fresh proof-generation benchmark.
"""
import argparse
import hashlib
import json
from pathlib import Path
import platform
import struct
import subprocess

ANATOMY = '1c4a22cf09cec49f8dfa434f786ad00bc5e11672'
MANAGER = '46c37fe9417f5f51c0eff7033248be5d76d699c6'
NAMES = ('VS', 'TwistRegs', 'TwistRam', 'Tape', 'TapeScan', 'State',
         'RouterShift', 'RouterStore', 'Shout', 'Mosaic')
FIXTURES = (
    ('inherited-diet6', ANATOMY, 'benches/scale/diet6-rebase/run/fibonacci-scale.20/',
     956804, 'e8bdb05c917c1c1ecd7d95ff4f176ad9c8ac104098da516302766aff6d5aa96a'),
    ('anatomy-fresh-e12', ANATOMY, 'work/proof-size/anatomy/artifacts/fresh-e12/',
     661912, '46f3754b18f3b10f7406ae9fee3789bbfbc65f25c26df134b68cd8edabc93d53'),
    ('anatomy-fresh-tapeflood-e12', ANATOMY,
     'work/proof-size/anatomy/artifacts/fresh-tapeflood-scale-e12/', 907984, None),
    ('manager-fresh-small', MANAGER, 'benches/proof-size/manager-baseline-1066fdf/',
     494376, 'd7619321f1906ab2d36e9f0810a5d979fd9f24726022bfc473b30c888f9ff4d6'),
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def outer_sections(data):
    require(len(data) >= 16, 'short proof header')
    magic, version, log_t, retired = struct.unpack_from('<4sIII', data)
    require((magic, version) == (b'MAGP', 1), 'unsupported proof header')
    cursor, sections = 16, []
    for name in NAMES:
        require(cursor + 4 <= len(data), 'short section length')
        length = int.from_bytes(data[cursor:cursor+4], 'little')
        start = cursor + 4
        require(length <= len(data)-start, 'section extends beyond file')
        sections.append({'name': name, 'start': start, 'end': start+length,
                         'bytes': length})
        cursor = start + length
    require(cursor == len(data), 'top-level trailing data')
    require(56 + sum(s['bytes'] for s in sections) == len(data), 'top-level sum')
    return log_t, retired, sections


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--repo', type=Path, default=Path('repo'))
    ap.add_argument('--out', type=Path)
    args = ap.parse_args()
    def blob(rev, path):
        return subprocess.check_output(['git', '-C', str(args.repo), 'show', rev+':'+path])
    parser = blob(ANATOMY, 'scripts/proof-anatomy.py')
    ns = {'__name__': 'anatomy_import'}
    exec(compile(parser, ANATOMY+':scripts/proof-anatomy.py', 'exec'), ns)
    results = []
    for name, rev, prefix, size, expected_sha in FIXTURES:
        proof, vk = blob(rev, prefix+'proof.bin'), blob(rev, prefix+'vk.bin')
        public = json.loads(blob(rev, prefix+'public.json'))
        digest = sha(proof)
        require(len(proof) == size, name+': unexpected serialized length')
        require(expected_sha is None or digest == expected_sha, name+': digest mismatch')
        log_t, retired, sections = outer_sections(proof)
        ledger = ns['parse'](proof, vk, len(bytes.fromhex(public['output'])))
        require(ledger['sections'] == sections, name+': independent section mismatch')
        require(sum(ledger['categories'].values()) == size, name+': category sum')
        openings = ledger['openings']
        require(sum(v['bytes'] for v in openings.values())+4 == sections[-1]['bytes'],
                name+': G/ROM/RAM0 opening sum')
        categorized = {k: sum(s['bytes'] for s in ledger['ranges'] if s['category'] == k)
                       for k in ledger['categories']}
        require(categorized == ledger['categories'], name+': range category mismatch')
        row = {'fixture': name, 'artifact_commit': rev, 'path': prefix, 'sha256': digest,
               'key_sha256': sha(vk), 'public_sha256': sha(blob(rev,prefix+'public.json')),
               'serialized_bytes': size, 'log2_T': log_t, 'retired': retired,
               'sections': sections, 'categories': categorized,
               'openings': openings,
               'new_generation': False, 'new_crypto_verification': False}
        if name == 'inherited-diet6':
            require(sections[-1]['bytes'] == 595112, 'native Mosaic size')
            require(openings['G']['bytes'] == 546508, 'native G size')
            require(openings['G']['ligerito_bytes'] == 531360, 'native Ligerito size')
        if name == 'anatomy-fresh-e12':
            scenarios = ns['scenarios'](proof, vk, len(bytes.fromhex(public['output'])))
            require(scenarios['rejected'] == 1690, 'malformed coverage changed')
            row['nested_scenarios'] = scenarios
        results.append(row)
    # A missing section and an appended empty section must fail our separate ruler.
    degraded = (proof[:-1], proof+bytes(4), proof[:16])
    for bad in degraded:
        try:
            outer_sections(bad)
        except RuntimeError:
            continue
        raise RuntimeError('independent top-level ruler accepted degraded fixture')
    native_sizes = []
    for path in ('benches/v6/run/fibonacci-scale.e20/proof.bin',
                 'benches/v6/run/memrotate-scale.e20/proof.bin'):
        other = blob(ANATOMY, path)
        require(len(other) == 956804 and sha(other) != results[0]['sha256'],
                'same-length distinct-ancestor witness changed')
        native_sizes.append({'path': path, 'bytes': len(other), 'sha256': sha(other)})
    result = {'result': 'MANAGER_BYTE_RECHECK_PASS', 'parser_commit': ANATOMY,
              'parser_sha256': sha(parser), 'python': platform.python_version(),
              'machine': platform.machine(), 'fixtures': results,
              'separate_top_framing_negative_cases': len(degraded),
              'same_length_distinct_artifacts': native_sizes,
              'size_gain': 'NOT_CLAIMED', '25b_ancestry': 'UNKNOWN',
              'composed_soundness': 'UNKNOWN', 'actual_cost': 'UNKNOWN'}
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(result, sort_keys=True, indent=2)+'\n')
    print('MANAGER_BYTE_RECHECK_PASS fixtures=4 inherited=956804 mosaic=595112 malformed=1690 framing_canaries=3')


if __name__ == '__main__':
    main()
