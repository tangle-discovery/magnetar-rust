#!/usr/bin/env python3
"""Independent Shout codec comparison on frozen native proof files.

Use the proof-size lead's native proof_anatomy_e tool on each version first.
This reader recomputes lengths/digests, expands both wire formats, requires
identical logical messages/finals, and accounts for every other proof byte.
It runs native honest/proof/output/key/request/terminal rejection controls.
"""
import argparse
import base64
import copy
import hashlib
import json
import os
from pathlib import Path
import platform
import struct
import subprocess
import tempfile


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


class Reader:
    def __init__(self, raw):
        self.raw, self.pos = raw, 0

    def take(self, n):
        require(type(n) is int and n >= 0 and self.pos + n <= len(self.raw), 'truncated input')
        result = self.raw[self.pos:self.pos + n]
        self.pos += n
        return result

    def u32(self):
        return struct.unpack('<I', self.take(4))[0]

    def done(self):
        require(self.pos == len(self.raw), 'trailing bytes')


def shout(raw):
    r = Reader(raw)
    magic = r.take(4)
    sparse = magic == b'SHS1'
    require(sparse or magic == struct.pack('<I', 2), 'Shout version')
    scs = []
    for _ in range(2):
        sub = r if sparse else Reader(r.take(r.u32()))
        nr = sub.u32()
        require(nr <= 72, 'round bound')
        rounds = []
        for _ in range(nr):
            nc = sub.u32()
            require(1 <= nc <= 5, 'coefficient bound')
            rounds.append([sub.take(32) for _ in range(nc)])
        nf = sub.u32()
        require(nf <= 4 * (4096 + 3), 'terminal bound')
        finals = [struct.unpack('<H', sub.take(2))[0] for _ in range(nf)] if sparse else [sub.take(32) for _ in range(nf)]
        scs.append((rounds, finals))
        if not sparse:
            sub.done()
    if sparse:
        nd = r.u32()
        require(nd <= sum(len(f) for _, f in scs), 'dictionary bound')
        dictionary = [r.take(32) for _ in range(nd)]
        require(len(set(dictionary)) == nd, 'duplicate dictionary')
        seen = set()
        for _, finals in scs:
            for index in finals:
                require(index < nd, 'reference bound')
                if index not in seen:
                    require(index == len(seen), 'dictionary first-occurrence order')
                    seen.add(index)
        require(len(seen) == nd, 'unused dictionary')
        scs = [(rounds, [dictionary[i] for i in finals]) for rounds, finals in scs]
    r.done()
    return scs


NAMES = ['requested_cycles', 'VS', 'registers', 'RAM', 'tape', 'scan',
         'state', 'shift', 'store', 'Shout', 'Mosaic']


def account(directory):
    raw = (directory / 'proof.bin').read_bytes()
    report = json.loads((directory / 'anatomy.json').read_text())
    require(report['status'] == 'NATIVE_BYTE_CONSERVATION_PASS', 'native anatomy status')
    require(raw[:8] == b'MAGP\x01\0\0\0', 'proof version')
    for name, file in [('proof', 'proof.bin'), ('key', 'vk.bin'), ('public', 'public.json')]:
        data = (directory / file).read_bytes()
        require(type(report[name + '_bytes']) is int and report[name + '_bytes'] == len(data), name + ' length')
        require(report[name + '_sha256'] == sha(data), name + ' digest')
    require([s['name'] for s in report['sections']] == NAMES, 'complete sections')
    r = Reader(raw)
    r.take(16)
    for section in report['sections']:
        n = r.u32()
        require(section['bytes'] == n and section['offset'] == r.pos, 'section range')
        require(section['sha256'] == sha(r.take(n)), 'section digest')
    r.done()
    require(len(raw) == 60 + sum(s['bytes'] for s in report['sections']), 'proof byte conservation')
    pos = report['sections'][-1]['offset']
    spans = report['mosaic_spans']
    require(len(set(s['name'] for s in spans)) == len(spans), 'duplicate Mosaic range')
    for span in spans:
        n = span['bytes']
        require(type(n) is int and n >= 0 and span['offset'] == pos, 'contiguous Mosaic range')
        require(span['sha256'] == sha(raw[pos:pos + n]), 'Mosaic range digest')
        pos += n
    require(pos == len(raw), 'Mosaic byte conservation')
    required = {'cm_G', 'C3_PCS_version', 'joint_version', 'joint_folded_root',
                'joint_sumcheck', 'joint_terminal_value', 'terminal.recursive_roots',
                'terminal.sumcheck', 'terminal.disclosed_bottom_oracle', 'terminal.w'}
    require(required <= {s['name'] for s in spans}, 'omitted metadata/terminal binding')
    require({c['name'] for c in report['codewords']} == {'G', 'ROM', 'RAM0', 'terminal'}, 'all codewords')
    for c in report['codewords']:
        rows, cols = 1 << (c['mu'] + 3), 1 << (c['nu'] + (c['level'] != 0))
        queries = min(149, rows)
        require(c['encoded_codeword_bytes'] == rows * cols * 16, 'full encoded codeword')
        require(c['transmitted_row_bytes'] == queries * cols * 16, 'all codeword row bytes')
        require(c['transmitted_path_bytes'] == queries * (c['mu'] + 3) * 32, 'all authentication bytes')
    require(report['established_system_bits'] == 0, 'security scope')
    return raw, report


def controls(directory, bins, report):
    directory, bins = directory.resolve(), bins.resolve()
    original = (directory / 'proof.bin').read_bytes()
    public = json.loads((directory / 'public.json').read_text())
    wrong = copy.deepcopy(public)
    wrong['output'] = ('01' if wrong['output'][:2] != '01' else '00') + wrong['output'][2:]
    (directory / 'modified-public.json').write_text(json.dumps(wrong) + '\n')
    key = bytearray((directory / 'vk.bin').read_bytes()); key[11] ^= 1
    (directory / 'modified-key.bin').write_bytes(key)
    sections = {s['name']: s for s in report['sections']}
    positions = [sections['Shout']['offset'] + 16,
                 next(s['offset'] for s in report['mosaic_spans'] if s['name'] == 'terminal.disclosed_bottom_oracle')]
    for name, pos in zip(['proof', 'terminal'], positions):
        bad = bytearray(original); bad[pos] ^= 1
        (directory / ('modified-' + name + '.bin')).write_bytes(bad)
    n = report['requested_cycles']
    tests = [
        ('honest', 'proof.bin', 'vk.bin', 'public.json', n, True),
        ('modified-proof', 'modified-proof.bin', 'vk.bin', 'public.json', n, False),
        ('modified-terminal', 'modified-terminal.bin', 'vk.bin', 'public.json', n, False),
        ('modified-output', 'proof.bin', 'vk.bin', 'modified-public.json', n, False),
        ('modified-key', 'proof.bin', 'modified-key.bin', 'public.json', n, False),
        ('modified-request', 'proof.bin', 'vk.bin', 'public.json', n + 1, False),
    ]
    results = []
    for label, proof, key, instance, cycles, accept in tests:
        argv = [str(bins / 'magnetar-verify'), '--vk', str(directory / key),
                '--proof', str(directory / proof), '--public', str(directory / instance), '--cycles', str(cycles)]
        run = subprocess.run(argv, capture_output=True, text=True, cwd=directory)
        (directory / (label + '.log')).write_text(run.stdout + run.stderr)
        require(run.returncode == 0 if accept else run.returncode > 0, label + ' rejection')
        results.append(dict(name=label, argv=argv, exit=run.returncode,
                            diagnostic=(run.stdout + run.stderr).strip()))
    return results


def frozen_compare(before_dir, after_dir):
    a, before = account(before_dir)
    b, after = account(after_dir)
    for name in ['input.bin', 'vk.bin', 'public.json']:
        require((before_dir / name).read_bytes() == (after_dir / name).read_bytes(), 'frozen ' + name)
    require(a[:16] == b[:16], 'same trace/request header')
    rows = []
    for sa, sb in zip(before['sections'], after['sections']):
        aa = a[sa['offset']:sa['offset'] + sa['bytes']]
        bb = b[sb['offset']:sb['offset'] + sb['bytes']]
        if sa['name'] == 'Shout':
            require(shout(aa) == shout(bb), 'all logical Shout rounds/finals')
        else:
            require(aa == bb, sa['name'] + ' unchanged binding bytes')
        rows.append(dict(name=sa['name'], before_B=len(aa), after_B=len(bb)))
    # Independently calibrate lossless decoder against dropped and changed
    # terminal values; a parser accepting syntax alone cannot establish equality.
    shout_a = next(s for s in before['sections'] if s['name'] == 'Shout')
    logical = shout(a[shout_a['offset']:shout_a['offset'] + shout_a['bytes']])
    degraded = copy.deepcopy(logical); degraded[0][1].pop()
    require(degraded != logical, 'missing-final calibration')
    degraded = copy.deepcopy(logical); degraded[0][1][0] = bytes(32)
    require(degraded != logical, 'changed-final calibration')
    return a, b, before, after, rows


def fenced(path):
    text = path.read_text()
    require(text.startswith('```') and text.rstrip().endswith('```'), 'artifact fence')
    return text.split('\n', 1)[1].rsplit('\n```', 1)[0]


def check_bundle(path):
    certificate = json.loads(fenced(path))
    with tempfile.TemporaryDirectory(prefix='.shout-audit-', dir=Path.cwd()) as temp:
        root = Path(temp)
        for name in ['before', 'after']:
            directory = root / name; directory.mkdir()
            blobs = certificate.get(name + '_proof_artifacts', [certificate.get(name + '_proof_artifact')])
            encoded = ''.join(fenced(path.parent / blob) for blob in blobs)
            (directory / 'proof.bin').write_bytes(base64.b64decode(encoded, validate=True))
            (directory / 'anatomy.json').write_text(json.dumps(certificate[name]))
            for filename, value in certificate['frozen_files_hex'].items():
                require(filename in ['input.bin', 'vk.bin', 'public.json'], 'frozen filename')
                (directory / filename).write_bytes(bytes.fromhex(value))
        a, b, _, _, _ = frozen_compare(root / 'before', root / 'after')
        print('SHOUT_FROZEN_BYTES_PASS', len(a), '->', len(b), 'delta', len(b) - len(a))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--before', type=Path)
    ap.add_argument('--after', type=Path)
    ap.add_argument('--bin-dir', type=Path, default=Path('target/release'))
    ap.add_argument('--program', type=Path)
    ap.add_argument('--out', type=Path)
    ap.add_argument('--bundle', type=Path, help='independently check frozen Knowledge artifacts without Rust')
    args = ap.parse_args()
    if args.bundle:
        check_bundle(args.bundle)
        return
    require(all([args.before, args.after, args.program, args.out]), 'native comparison arguments')
    a, b, before, after, rows = frozen_compare(args.before, args.after)
    result = dict(status='SHOUT_FROZEN_LOSSLESS_ACCOUNTING_PASS', sections=rows,
        before=before, after=after, native_checks=controls(args.after, args.bin_dir, after),
        identity=dict(program_sha256=sha(args.program.read_bytes()),
            input_sha256=sha((args.after / 'input.bin').read_bytes()),
            host=platform.node(), kernel=platform.release(), affinity=sorted(os.sched_getaffinity(0)),
            binary_sha256={p: sha((args.bin_dir / p).read_bytes()) for p in ['magnetar-preprocess', 'magnetar-prove', 'magnetar-verify']},
            source=subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip()),
        assumptions_before='F256 reductions; early Boolean OHF/common commitment; keyed ROM; full joint PCS, proximity, extraction and Fiat-Shamir premises remain conditional',
        assumptions_after='Identical for native codec path; virtual consumer integration requires prover-owned claim/layout wiring and independent composition review',
        conditional_bits_per_level=123.68117478509545, established_system_bits=0)
    args.out.write_text(json.dumps(result, indent=2, allow_nan=False) + '\n')
    print('SHOUT_FROZEN_LOSSLESS_ACCOUNTING_PASS', len(a), '->', len(b), 'delta', len(b) - len(a))


if __name__ == '__main__':
    main()
