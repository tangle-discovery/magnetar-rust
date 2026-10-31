#!/usr/bin/env python3
"""Independent wire byte accounting; no proving-library imports or security claims."""
import argparse
import collections
import hashlib
import json
from pathlib import Path
import struct


class TwistReader:
    def __init__(self, data):
        self.data, self.pos = data, 0
        self.groups = collections.defaultdict(lambda: {'fields': 0, 'nonzero_high_limbs': 0})
        self.u32_count = 0

    def u32(self):
        value, = struct.unpack_from('<I', self.data, self.pos)
        self.pos += 4
        self.u32_count += 1
        assert value <= 128, ('unsupported geometry', value)
        return value

    def fields(self, name, count):
        end = self.pos + count * 32
        assert end <= len(self.data)
        group = self.groups[name]
        group['fields'] += count
        group['nonzero_high_limbs'] += sum(
            any(self.data[i+16:i+32]) for i in range(self.pos, end, 32))
        self.pos = end

    def sc(self, name):
        for _ in range(self.u32()):
            self.fields(name + '/rounds', self.u32())
        for _ in range(self.u32()):
            self.u32()
            self.fields(name + '/claims', 1)
        self.fields(name + '/rho', self.u32())

    def parse(self):
        self.fields('q', 6)
        self.fields('r_j', self.u32())
        self.fields('prior', self.u32())
        for _ in range(self.u32()): self.sc('i2')
        self.sc('i3')
        for _ in range(self.u32()): self.sc('i1')
        self.fields('ram0_iota', self.u32())
        for _ in range(self.u32()): self.fields('incw_bits', self.u32())
        fresh = self.u32()
        assert fresh in (0, 1)
        if fresh:
            self.fields('fresh/q', 6)
            self.fields('fresh/r_j', self.u32())
            self.fields('fresh/value', 1)
            self.fields('fresh/bits', 64)
        for _ in range(self.u32()):
            for _ in range(self.u32()):
                width = self.u32()
                self.fields('onehot/r', width)
                self.fields('onehot/r_prime', width)
                self.fields('onehot/big_c', 1)
                self.sc('onehot')
        for _ in range(self.u32()):
            for _ in range(self.u32()): self.sc('nonempty')
        for _ in range(self.u32()):
            self.fields('bitbind/gamma', self.u32())
            self.fields('bitbind/bits', self.u32())
            self.sc('bitbind')
        assert self.pos == len(self.data), (self.pos, len(self.data))
        fields = sum(g['fields'] for g in self.groups.values())
        assert fields * 32 + self.u32_count * 4 == len(self.data)
        return {'payload_bytes': len(self.data), 'field_elements': fields,
                'field_codec_bytes': fields * 32, 'framing_bytes': self.u32_count * 4,
                'nonzero_high_limbs': sum(g['nonzero_high_limbs'] for g in self.groups.values()),
                'groups': dict(self.groups)}


def anatomy(path):
    data = Path(path).read_bytes()
    assert data[:4] == b'MAGP'
    version, log_t, retired = struct.unpack_from('<III', data, 4)
    pos, sections = 16, {}
    names = ['virtual-spartan', 'twist-registers', 'twist-ram', 'tape', 'scan',
             'state', 'router-shift', 'router-store', 'shout', 'mosaic-rom-ram0']
    for name in names:
        length, = struct.unpack_from('<I', data, pos)
        pos += 4
        payload = data[pos:pos+length]
        assert len(payload) == length
        sections[name] = {'payload_bytes': length, 'sha256': hashlib.sha256(payload).hexdigest()}
        if name in ('twist-registers', 'twist-ram', 'scan'):
            sections[name]['codec'] = TwistReader(payload).parse()
        pos += length
    assert pos == len(data)
    assert 56 + sum(s['payload_bytes'] for s in sections.values()) == len(data)
    return {'proof_bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest(),
            'version': version, 'log_t': log_t, 'retired': retired,
            'outer_framing_bytes': 56, 'sections': sections}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--before', required=True)
    parser.add_argument('--after', required=True)
    parser.add_argument('--out', required=True)
    args = parser.parse_args()
    before, after = anatomy(args.before), anatomy(args.after)
    result = {'before': before, 'after': after,
              'whole_proof_delta_bytes': after['proof_bytes'] - before['proof_bytes'],
              'scope': 'native serialization accounting; security and size eligibility remain open'}
    Path(args.out).write_text(json.dumps(result, indent=2) + '\n')
    print('TWIST_ANATOMY_ACCOUNTED before={} after={} delta={}'.format(
        before['proof_bytes'], after['proof_bytes'], result['whole_proof_delta_bytes']))
