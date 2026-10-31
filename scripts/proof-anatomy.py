#!/usr/bin/env python3
"""Independent byte accounting; never a cryptographic validity verdict.

Supply geometry JSON emitted by magnetar-proof-anatomy. Every reported leaf
span is disjoint; container totals are separate. Counts are bounded by input
length before iteration. No delivered code supplies the accounting verdict.
"""
import argparse
import collections
import hashlib
import json
import pathlib
import struct

NAMES = ('virtual_spartan', 'twist_regs', 'twist_ram', 'twist_tape', 'tape_scan',
         'twist_state', 'router_shift', 'router_store', 'shout', 'mosaic')


class Reader:
    def __init__(self, data, base=0, label='', leaves=None):
        self.data, self.pos, self.base, self.label = data, 0, base, label
        self.leaves = [] if leaves is None else leaves

    def take(self, n, label, kind='metadata'):
        if n < 0 or n > len(self.data) - self.pos:
            raise ValueError(f'truncated {self.label}.{label} at {self.base+self.pos}: need {n}')
        p = self.pos
        self.pos += n
        if n:
            self.leaves.append(dict(path=f'{self.label}.{label}', offset=self.base+p,
                                    bytes=n, kind=kind))
        return self.data[p:self.pos]

    def u32(self, label):
        return int.from_bytes(self.take(4, label), 'little')

    def count(self, label, min_bytes=4):
        n = self.u32(label)
        if n > (len(self.data)-self.pos)//min_bytes:
            raise ValueError(f'excessive count {self.label}.{label}: {n}')
        return n

    def fields(self, n, label, embedded=False):
        data = self.take(n*32, label, 'embedded_f128' if embedded else 'f256')
        if embedded and any(data[i:i+16] != bytes(16) for i in range(16, len(data), 32)):
            raise ValueError(f'noncanonical embedded F128 in {self.label}.{label}')

    def sub(self, n, label):
        if n > len(self.data)-self.pos:
            raise ValueError(f'truncated subsection {self.label}.{label}')
        p = self.pos
        self.pos += n
        return Reader(self.data[p:self.pos], self.base+p, f'{self.label}.{label}', self.leaves)

    def done(self):
        if self.pos != len(self.data):
            raise ValueError(f'unaccounted bytes in {self.label}: {len(self.data)-self.pos}')


def bound_sc(r, label):
    start = r.pos
    for i in range(r.count(label+'.rounds')):
        r.fields(r.count(f'{label}.r{i}.arity', 32), f'{label}.r{i}.coefficients', True)
    for i in range(r.count(label+'.claims', 36)):
        r.u32(f'{label}.claim{i}.id')
        r.fields(1, f'{label}.claim{i}.value', True)
    r.fields(r.count(label+'.rho_count', 32), label+'.rho_echo', True)
    return r.pos-start


def twist(r):
    r.fields(6, 'q_echo', True)
    r.fields(r.count('rj_count', 32), 'rj_echo', True)
    r.fields(r.count('prior_count', 32), 'prior', True)
    for i in range(r.count('i2_count')):
        bound_sc(r, f'i2.{i}')
    bound_sc(r, 'i3')
    for i in range(r.count('i1_count')):
        bound_sc(r, f'i1.{i}')
    r.fields(r.count('iota_count', 32), 'ram0_iota', True)
    for i in range(r.count('incw_count')):
        r.fields(r.count(f'incw.{i}.count', 32), f'incw.{i}.bits', True)
    fresh = r.u32('fresh_present')
    if fresh not in (0, 1):
        raise ValueError('noncanonical fresh tag')
    if fresh:
        r.fields(6, 'fresh.q_echo', True)
        r.fields(r.count('fresh.rj_count', 32), 'fresh.rj_echo', True)
        r.fields(65, 'fresh.value_bits', True)
    for i in range(r.count('onehot_count')):
        for j in range(r.count(f'onehot.{i}.count')):
            name = f'onehot.{i}.{j}'
            n = r.count(name+'.r_count', 64)
            r.fields(n, name+'.r_echo', True)
            r.fields(n, name+'.rprime_echo', True)
            r.fields(1, name+'.C_echo', True)
            bound_sc(r, name+'.sc')
    for i in range(r.count('nonempty_count')):
        for j in range(r.count(f'nonempty.{i}.count')):
            bound_sc(r, f'nonempty.{i}.{j}')
    for i in range(r.count('bitbind_count')):
        r.fields(r.count(f'bitbind.{i}.gamma_count', 32), f'bitbind.{i}.gamma_echo', True)
        r.fields(r.count(f'bitbind.{i}.bits_count', 32), f'bitbind.{i}.bits', True)
        bound_sc(r, f'bitbind.{i}.sc')
    r.done()


def sc(r):
    for i in range(r.count('rounds')):
        r.fields(r.count(f'r{i}.arity', 32), f'r{i}.coefficients')
    r.fields(r.count('finals_count', 32), 'finals')
    r.done()


def tape(r):
    r.take(16, 'd4', 'f128')
    for i in range(r.count('sc_count')):
        sc(r.sub(r.u32(f'sc{i}.length'), f'sc{i}'))
    r.done()


def virtual_spartan(r):
    for rel in range(2):
        for i in range(r.count(f'outer{rel}.rounds')):
            r.fields(r.count(f'outer{rel}.r{i}.arity', 32), f'outer{rel}.r{i}.coefficients')
    r.fields(6, 'terminal_values')
    for i in range(r.count('inner.rounds')):
        r.fields(r.count(f'inner.r{i}.arity', 32), f'inner.r{i}.coefficients')
    r.fields(1, 'witness_value')
    r.fields(r.count('segment_count', 32), 'segment_values')
    r.done()


def opening(r, nvars, commitment):
    if commitment:
        r.take(32, 'cm_g', 'hash')
    r.fields(nvars, 'rG_echo')
    r.fields(1, 'vG')
    n = r.count('batch_rounds', 96)
    if n != nvars:
        raise ValueError(f'{r.label}: batch rounds {n} != geometry {nvars}')
    r.fields(n*3, 'batch_messages')
    r.take(r.u32('ringswitch_len'), 'ringswitch', 'ringswitch_payload')
    r.take(r.u32('ligerito_len'), 'ligerito', 'ligerito_payload')


def analyze(data, geometry):
    r = Reader(data, label='proof')
    if r.take(4, 'magic') != b'MAGP' or r.u32('version') != 1:
        raise ValueError('bad proof magic/version')
    log_t, retired = r.u32('log2_t'), r.u32('retired')
    if log_t > 24 or retired > (1 << log_t):
        raise ValueError('bad trace header')
    sections = []
    for name in NAMES:
        n = r.u32(name+'.length')
        if n == 0:
            raise ValueError(f'empty required C3 section: {name}')
        sub = r.sub(n, name)
        sections.append(dict(name=name, offset=sub.base, bytes=n))
        if name == 'virtual_spartan':
            virtual_spartan(sub)
        elif name in ('twist_regs', 'twist_ram', 'tape_scan'):
            twist(sub)
        elif name == 'twist_tape':
            tape(sub)
        elif name == 'twist_state':
            sub.fields(2*sub.count('rounds', 64), 'round_messages', True)
            sub.fields(sub.count('bits_count', 32), 'bits', True)
            sub.done()
        elif name == 'router_shift':
            sub.fields(1, 'y_claim', True)
            bound_sc(sub, 'sc')
            sub.fields(33, 'rs1v_hlo_hhi', True)
            sub.done()
        elif name == 'router_store':
            bound_sc(sub, 'sc')
            sub.fields(5, 'low_bits', True)
            sub.done()
        elif name == 'shout':
            for i in range(sub.count('sc_count')):
                sc(sub.sub(sub.u32(f'sc{i}.length'), f'sc{i}'))
            sub.done()
        elif name == 'mosaic':
            opening(sub, geometry['mosaic_vars'], True)
            rom = sub.sub(sub.u32('rom_length'), 'rom')
            opening(rom, geometry['rom_vars'], False)
            rom.done()
            ram0 = sub.sub(len(sub.data)-sub.pos, 'ram0')
            opening(ram0, geometry['ram0_vars'], False)
            ram0.done()
            sub.done()
        else:
            sub.take(n, 'payload', 'other_protocol_payload')
            sub.done()
    r.done()
    # Independent contiguous coverage check, not just equality of totals.
    end = 0
    for row in sorted(r.leaves, key=lambda x: x['offset']):
        if row['offset'] != end:
            raise ValueError(f'gap/overlap at {end}')
        end += row['bytes']
    if end != len(data):
        raise ValueError('unaccounted suffix')
    totals = collections.Counter()
    echoes = collections.Counter()
    for row in r.leaves:
        section = row['path'].split('.')[1]
        totals[row['kind']] += row['bytes']
        if 'echo' in row['path']:
            echoes[section] += row['bytes']
    return dict(scope='byte accounting only; cryptographic validity separate', file_bytes=len(data),
                proof_sha256=hashlib.sha256(data).hexdigest(), log2_t=log_t, retired=retired,
                accounted_bytes=end, unexplained_bytes=len(data)-end, sections=sections,
                byte_kinds=dict(totals), serialized_echo_bytes=dict(echoes), leaves=r.leaves)


def calibration(data, geometry):
    analyze(data, geometry)
    cuts = {0, 1, 4, 8, 15, 16, len(data)-1, len(data)//2}
    p = 16
    empty_sections = []
    for _ in NAMES:
        n = struct.unpack_from('<I', data, p)[0]
        cuts.update((p, p+1, p+3, p+4, p+4+n-1))
        empty_sections.append(data[:p]+bytes(4)+data[p+4+n:])
        p += 4+n
    bad = [data[:k] for k in sorted(cuts) if 0 <= k < len(data)]
    bad.extend(empty_sections)
    bad.extend((data+b'\0', data+bytes(4), data[:16]+b'\xff'*4+data[20:]))
    for i in (0, 4):
        b = bytearray(data)
        b[i] ^= 1
        bad.append(bytes(b))
    # Corrupt the first embedded upper half: this must not be counted as
    # removable zero bytes just because the outer framing remains valid.
    b = bytearray(data)
    n = struct.unpack_from('<I', data, 16)[0]
    b[16+4+n+4+16] ^= 1
    bad.append(bytes(b))
    for i, b in enumerate(bad):
        try:
            analyze(b, geometry)
        except (ValueError, struct.error):
            continue
        raise ValueError(f'calibration accepted degraded case {i}')
    return dict(good=1, degraded_rejected=len(bad))


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('proof', type=pathlib.Path)
    p.add_argument('geometry', type=pathlib.Path)
    p.add_argument('--calibrate', action='store_true')
    args = p.parse_args()
    data = args.proof.read_bytes()
    geometry = json.loads(args.geometry.read_text())
    result = analyze(data, geometry)
    if args.calibrate:
        result['calibration'] = calibration(data, geometry)
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
