#!/usr/bin/env python3
"""Source-bound short diagnostic, byte ledger and native high-half controls."""
import hashlib
import json
import os
from pathlib import Path
import platform
import struct
import subprocess
import time

ROOT = Path(__file__).resolve().parents[3]
OUT = Path(__file__).resolve().parent
NAMES = ['budget', 'vs', 'registers', 'ram', 'tape', 'scan', 'state', 'shift', 'store', 'shout', 'mosaic']
COMMANDS = []


def sha(data):
    return hashlib.sha256(data).hexdigest()


def run(argv, log):
    start = time.monotonic()
    with log.open('w') as f:
        rc = subprocess.run(list(map(str, argv)), cwd=ROOT, stdout=f, stderr=subprocess.STDOUT,
                            env={**os.environ, 'MAGNETAR_THREADS': '2'}).returncode
    COMMANDS.append({'argv': list(map(str, argv)), 'exit': rc, 'log': str(log.relative_to(OUT)),
                     'wall_seconds': time.monotonic() - start})
    return rc


class Reader:
    def __init__(self, b, offset=0):
        self.b, self.i, self.fields = b, offset, {}

    def u32(self):
        v, = struct.unpack_from('<I', self.b, self.i)
        self.i += 4
        return v

    def fs(self, n, label):
        assert self.i + n * 32 <= len(self.b)
        if n:
            self.fields[label] = self.i
        self.i += n * 32

    def sc(self, label):
        nr = self.u32()
        degrees = []
        for i in range(nr):
            nc = self.u32()
            degrees.append(nc - 1)
            self.fs(nc, f'{label}.round{i}')
        nc = self.u32()
        for _ in range(nc):
            ident = self.u32()
            self.fs(1, f'{label}.claim{ident}')
        nrho = self.u32()
        assert nr == nrho
        self.fs(nrho, f'{label}.rho')
        return degrees


def outer(data):
    assert data[:4] == b'MAGP'
    version, log_t, retired = struct.unpack_from('<III', data, 4)
    i, sections = 16, {}
    for name in NAMES:
        size, = struct.unpack_from('<I', data, i)
        sections[name] = {'offset': i + 4, 'bytes': size}
        i += 4 + size
    assert i == len(data)
    return {'version': version, 'log_t': log_t, 'actual_rows': 1 << log_t, 'retired': retired,
            'total_bytes': len(data), 'framing_bytes': 16 + 4 * len(NAMES), 'sections': sections}


def twist(data):
    r = Reader(data)
    assert r.u32() == 2
    r.fs(6, 'q')
    n = r.u32()
    r.fs(n, 'r_j')
    np = r.u32()
    r.fs(np, 'prior')
    degrees = {}
    for i in range(r.u32()):
        degrees[f'I2[{i}]'] = r.sc(f'I2[{i}]')
    degrees['I3'] = r.sc('I3')
    for i in range(r.u32()):
        degrees[f'I1[{i}]'] = r.sc(f'I1[{i}]')
    r.fs(r.u32(), 'ram0_iota')
    for i in range(r.u32()):
        r.fs(r.u32(), f'incw_bits[{i}]')
    if r.u32():
        r.fs(6, 'fresh.q')
        r.fs(r.u32(), 'fresh.j')
        r.fs(1, 'fresh.value')
        r.fs(64, 'fresh.bits')
    for s in range(r.u32()):
        for c in range(r.u32()):
            w = r.u32()
            r.fs(w, f'delta[{s}][{c}].r')
            r.fs(w, f'delta[{s}][{c}].r_prime')
            r.fs(1, f'delta[{s}][{c}].C')
            degrees[f'delta[{s}][{c}]'] = r.sc(f'delta[{s}][{c}]')
    for s in range(r.u32()):
        for c in range(r.u32()):
            degrees[f'nonempty[{s}][{c}]'] = r.sc(f'nonempty[{s}][{c}]')
    for s in range(r.u32()):
        r.fs(r.u32(), f'bitbind[{s}].gamma')
        r.fs(r.u32(), f'bitbind[{s}].bits')
        degrees[f'bitbind[{s}]'] = r.sc(f'bitbind[{s}]')
    assert r.i == len(data)
    return r.fields, degrees


def main():
    (OUT / 'input.bin').write_bytes(bytes(range(32)))
    guest = ROOT / 'guests/fibonacci.elf'
    rows = {}
    for label, binary_dir, source in [
        ('before', ROOT / 'target-f256-base464/release', '464ca04'),
        ('after', ROOT / 'target/release', '02eb8e9'),
    ]:
        dest = OUT / label
        dest.mkdir(exist_ok=True)
        vk, proof, public = [dest / n for n in ['vk.bin', 'proof.bin', 'public.json']]
        assert run([binary_dir / 'magnetar-preprocess', '--program', guest, '--vk', vk], dest / 'preprocess.log') == 0
        assert run([binary_dir / 'magnetar-prove', '--program', guest, '--input', OUT / 'input.bin',
                    '--cycles', '4096', '--proof', proof, '--public', public], dest / 'prove.log') == 0
        verify = [binary_dir / 'magnetar-verify', '--vk', vk, '--cycles', '4096', '--proof', proof, '--public', public]
        assert run(verify, dest / 'verify.log') == 0
        data = proof.read_bytes()
        rows[label] = {'source_commit': subprocess.check_output(['git', 'rev-parse', source], cwd=ROOT, text=True).strip(),
                       'proof_sha256': sha(data), 'public_sha256': sha(public.read_bytes()), 'proof': outer(data),
                       'binaries': {x: sha((binary_dir / x).read_bytes()) for x in ['magnetar-preprocess', 'magnetar-prove', 'magnetar-verify']}}
    assert (OUT / 'before/public.json').read_bytes() == (OUT / 'after/public.json').read_bytes()
    data = (OUT / 'after/proof.bin').read_bytes()
    sec = rows['after']['proof']['sections']
    controls, shapes, support = [], {}, {}
    for name in ['registers', 'ram', 'scan', 'state', 'shift', 'store']:
        offset, size = sec[name]['offset'], sec[name]['bytes']
        payload = data[offset:offset + size]
        if name in ['registers', 'ram', 'scan']:
            fields, shapes[name] = twist(payload)
        elif name == 'state':
            r = Reader(payload, 8)  # combined-state version + first blob length
            assert r.u32() == 2
            nr = r.u32()
            r.fs(2 * nr, 'rounds')
            r.fs(r.u32(), 'columns')
            fields, shapes[name] = r.fields, {'final': [1] * nr}
        else:
            r = Reader(payload)
            assert r.u32() == 2
            if name == 'shift':
                r.fs(1, 'y_claim')
            shapes[name] = {'router': r.sc('router')}
            r.fs(33 if name == 'shift' else 5, 'terminal_columns')
            assert r.i == len(payload)
            fields = r.fields
        support[name] = [{'family': k, 'field_offset': offset + v,
                          'representative_high_half_nonzero': any(payload[v + 16:v + 32])}
                         for k, v in fields.items()]
        # One representative from every message family. Round positions are
        # sampled at the first round of each SC; all rho/claim families remain.
        for label, pos in fields.items():
            if '.round' in label and not label.endswith('.round0'):
                continue
            mutant = bytearray(data)
            absolute = offset + pos + 16
            mutant[absolute] ^= 1
            path = OUT / 'modified.bin'
            path.write_bytes(mutant)
            rc = run([ROOT / 'target/release/magnetar-verify', '--vk', OUT / 'after/vk.bin', '--cycles', '4096',
                      '--proof', path, '--public', OUT / 'after/public.json'], OUT / 'modified.log')
            assert rc > 0, (name, label)
            controls.append({'section': name, 'family': label, 'absolute_byte': absolute, 'exit': rc,
                             'modified_sha256': sha(mutant), 'rejection': (OUT / 'modified.log').read_text().strip()})
    delta = {name: sec[name]['bytes'] - rows['before']['proof']['sections'][name]['bytes'] for name in NAMES}
    receipt = {'kind': 'short native diagnostic; no paper-scale or theorem acceptance',
               'actor': 'magnetar-rust-sandbox-20261031j:s1:s4', 'sandbox': 'sandbox-99ed376214a6',
               'branch': subprocess.check_output(['git', 'branch', '--show-current'], cwd=ROOT, text=True).strip(),
               'hostname': platform.node(), 'guest_sha256': sha(guest.read_bytes()),
               'input_hex': bytes(range(32)).hex(), 'input_sha256': sha(bytes(range(32))),
               'requested_cycles': 4096, 'rows': rows, 'section_delta_bytes': delta,
               'total_delta_bytes': len(data) - rows['before']['proof']['total_bytes'],
               'emitted_degree_vectors': shapes, 'representative_field_support': support,
               'high_half_rejection_controls': controls, 'commands': COMMANDS,
               'security_bits': 0, 'target': 120,
               'unknown': ['whole-system theorem', 'paper-scale proof bytes', 'speedup', 'stage RSS']}
    for key, path in [('cpu_max', '/sys/fs/cgroup/cpu.max'), ('memory_max', '/sys/fs/cgroup/memory.max')]:
        receipt[key] = Path(path).read_text().strip()
    (OUT / 'measurement.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print(json.dumps({'before': rows['before']['proof']['total_bytes'], 'after': len(data),
                      'delta': receipt['total_delta_bytes'], 'high_half_rejections': len(controls)}))


if __name__ == '__main__':
    main()
