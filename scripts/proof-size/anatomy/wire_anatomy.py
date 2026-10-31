#!/usr/bin/env python3
"""Independent byte accountant for the ten-section C3 wire at 9a945f6.

No Rust imports, subprocesses, prover-reported sizes, or floating point inputs.
This is a bounded structural decoder, NOT a cryptographic verifier. The CLI
prints a report only after every nested reader and the whole file reach EOF.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import sys

STAGES = ('VS', 'TwistRegs', 'TwistRam', 'TwistTape', 'TapeScan',
          'TwistState', 'RouterShift', 'RouterStore', 'Shout', 'Mosaic')
EMBEDDED_K = {'TwistRegs', 'TwistRam', 'TapeScan', 'TwistState', 'RouterShift', 'RouterStore'}


class Invalid(ValueError):
    pass


def require(ok, reason):
    if not ok:
        raise Invalid(reason)


class Reader:
    def __init__(self, data, name='', base=0, spans=None, memory_field_bits=128):
        self.data, self.name, self.base = data, name, base
        self.pos = 0
        self.spans = [] if spans is None else spans
        self.memory_field_bits = memory_field_bits

    def take(self, size, label, kind='field256'):
        require(type(size) is int and 0 <= size <= len(self.data) - self.pos,
                f'{self.name}/{label}: truncated at {self.base + self.pos}, need {size}')
        begin = self.pos
        self.pos += size
        if size:
            self.spans.append(dict(component=f'{self.name}/{label}'.strip('/'),
                                   offset=self.base + begin, bytes=size, kind=kind))
        return self.data[begin:self.pos]

    def u32(self, label, maximum=4096):
        value = struct.unpack('<I', self.take(4, label, 'u32'))[0]
        require(value <= maximum, f'{self.name}/{label}: count {value} exceeds {maximum}')
        return value

    def fields(self, n, label, width=32):
        data = self.take(n * width, label, 'field256' if width == 32 else 'field128')
        if (width == 32 and self.name.split('/')[0] in EMBEDDED_K
                and self.memory_field_bits == 128):
            require(all(data[i+16:i+32] == bytes(16) for i in range(0, len(data), 32)),
                    self.name + ': nonzero high half in embedded GF(2^128) field')
        return data

    def vector(self, label):
        n = self.u32(label + '.count')
        self.fields(n, label + '.values')
        return n

    def child(self, size, label):
        require(type(size) is int and 0 <= size <= len(self.data) - self.pos,
                f'{self.name}/{label}: truncated child')
        begin = self.pos
        self.pos += size
        return Reader(self.data[begin:self.pos], f'{self.name}/{label}'.strip('/'),
                      self.base + begin, self.spans, self.memory_field_bits)

    def done(self):
        require(self.pos == len(self.data),
                f'{self.name}: {len(self.data) - self.pos} unconsumed bytes')


def sumcheck(r, label, bound=False):
    n = r.u32(label + '.round_count')
    require(n > 0, 'missing sum-check rounds')
    for i in range(n):
        require(r.vector(f'{label}.round[{i}]') > 0, 'missing round coefficients')
    terminals = r.u32(label + '.terminal_count')
    require(terminals > 0, 'missing sum-check terminals')
    for i in range(terminals):
        if bound:
            r.u32(f'{label}.terminal[{i}].id', 1 << 24)
        r.fields(1, f'{label}.terminal[{i}].value')
    if bound:
        require(r.vector(label + '.rho') == n, 'sum-check point dimension mismatch')


def twist(r, log_t, a, d, p):
    r.fields(6, 'q')
    require(r.vector('r_j') == log_t, 'twist r_j dimension')
    require(r.vector('prior') == p + 1, 'twist prior count')
    for label in ['i2', 'i3', 'i1']:
        count = 1 if label == 'i3' else r.u32(label + '.count')
        require(count == {'i2': p, 'i3': 1, 'i1': p + 1}[label], 'twist identity count')
        for i in range(count):
            sumcheck(r, f'{label}[{i}]', True)
    require(r.vector('ram0_iota') == (0 if p == 2 else p + 1), 'twist RAM0 count')
    count = r.u32('incw.count')
    require(count == p + 2, 'twist incw count')
    for i in range(count):
        require(r.vector(f'incw[{i}]') == 64, 'twist incw bit count')
    fresh = r.u32('fresh.present', 1)
    require(fresh == (p != 2), 'twist fresh-point presence')
    if fresh:
        r.fields(6, 'fresh.q')
        require(r.vector('fresh.j') == log_t, 'twist fresh row point')
        r.fields(65, 'fresh.value_bits')
    count = r.u32('onehot.sequence_count')
    require(count == p + 1, 'missing onehot sequence')
    for i in range(count):
        components = r.u32(f'onehot[{i}].count')
        require(components == d, 'missing onehot component')
        for j in range(components):
            label = f'onehot[{i}][{j}]'
            n = r.u32(label + '.point_len')
            require(n == a // d, 'onehot point dimension')
            r.fields(n, label + '.r')
            r.fields(n, label + '.r_prime')
            r.fields(1, label + '.C')
            sumcheck(r, label + '.sc', True)
    count = r.u32('nonempty.sequence_count')
    require(count == p + 1, 'missing nonempty sequence')
    for i in range(count):
        components = r.u32(f'nonempty[{i}].count')
        require(components == d, 'missing nonempty component')
        for j in range(components):
            sumcheck(r, f'nonempty[{i}][{j}]', True)
    count = r.u32('bitbind.count')
    require(count == p + 1, 'missing bitbind sequence')
    for i in range(count):
        label = f'bitbind[{i}]'
        require(r.vector(label + '.gamma') == a, 'bitbind gamma dimension')
        require(r.vector(label + '.bits') == a, 'bitbind bits dimension')
        sumcheck(r, label + '.sc', True)


def vs(r):
    for rel in range(2):
        for i in range(r.u32(f'outer[{rel}].count')):
            r.vector(f'outer[{rel}].round[{i}]')
    r.fields(6, 'outer.terminals')
    for i in range(r.u32('inner.count')):
        r.vector(f'inner.round[{i}]')
    r.fields(1, 'v_w')
    r.vector('segments')


def sc_list(r):
    count = r.u32('sumchecks.count')
    require(count in ((9, 11) if r.name == 'TwistTape' else (6,)),
            'missing tape/shout sum-checks')
    for i in range(count):
        size = r.u32(f'sumcheck[{i}].length', len(r.data))
        child = r.child(size, f'sumcheck[{i}]')
        sumcheck(child, 'sc')
        child.done()


def schedule(n):
    """Enumerate and minimize the exact source's schedule model, independently."""
    require(type(n) is int and 6 <= n <= 36, 'packed log length outside 6..36')
    candidates = []

    def extend(dims):
        for nu in range(3, 6):
            mu = dims[-1][0] - nu
            ds = dims + [(mu, nu)]
            if mu <= 15:
                candidates.append(ds)
            else:
                extend(ds)

    for nu in range(6, min(8, n) + 1):
        dims = [(n - nu, nu)]
        if n - nu <= 12:
            candidates.append(dims)
        else:
            extend(dims)
    candidates = [d for d in candidates if len(d) <= (4 if n >= 34 else 3)]

    def modeled(dims):
        return (sum(149 * ((1 << (nu + (i > 0))) * 16 + (mu + 3) * 32)
                    for i, (mu, nu) in enumerate(dims))
                + dims[0][0] * 96 + (len(dims) - 1) * 32 + 32)

    return min(candidates, key=lambda d: (modeled(d), d))


def ligerito(r, n):
    dims = schedule(n)
    r.take((len(dims) - 1) * 32, 'roots', 'hash256')
    for i, (mu, nu) in enumerate(dims):
        q = min(149, 1 << (mu + 3))
        r.fields(q * (1 << (nu + (i > 0))), f'level[{i}].rows', 16)
    for i, (mu, _nu) in enumerate(dims):
        q = min(149, 1 << (mu + 3))
        r.take(q * (mu + 3) * 32, f'level[{i}].paths', 'hash256')
    r.fields(dims[0][0] * 3, 'round_messages')
    r.fields(1, 'final_w')
    r.done()
    return dims


def opening(r, bit_log, commitment=False):
    if commitment:
        r.take(32, 'commitment', 'hash256')
    r.fields(bit_log, 'batch.r_G')
    r.fields(1, 'batch.v_G')
    rounds = r.u32('batch.round_count')
    require(rounds == bit_log, 'batch round count differs from point dimension')
    r.fields(rounds * 3, 'batch.round_messages')
    size = r.u32('ringswitch.length', len(r.data))
    rs = r.child(size, 'ringswitch')
    require(size == 256 * 32 + (bit_log - 8) * 96 + 32,
            'ring-switch length differs from F256 pair-packing geometry')
    rs.fields(256, 's')
    rs.fields((bit_log - 8) * 3, 'round_messages')
    rs.fields(1, 'final_value')
    rs.done()
    size = r.u32('ligerito.length', len(r.data))
    lig = r.child(size, 'ligerito')
    return ligerito(lig, bit_log - 7)


def mosaic(r, rom_log, ram_log, explicit_l=None):
    # No wire length field precedes r_G. Require exactly one complete parse.
    accepted = []
    for bit_log in ([explicit_l] if explicit_l is not None else range(13, 44)):
        trial = Reader(r.data, r.name, r.base, memory_field_bits=r.memory_field_bits)
        try:
            dims = {'G': opening(trial, bit_log, True)}
            size = trial.u32('ROM.length', len(trial.data))
            rom = trial.child(size, 'ROM')
            dims['ROM'] = opening(rom, rom_log)
            rom.done()
            ram = trial.child(len(trial.data) - trial.pos, 'RAM0')
            dims['RAM0'] = opening(ram, ram_log)
            ram.done()
            trial.done()
            accepted.append((bit_log, dims, trial.spans))
        except Invalid:
            continue
    require(len(accepted) == 1, f'Mosaic has {len(accepted)} complete geometry parses')
    bit_log, dims, spans = accepted[0]
    r.spans.extend(spans)
    r.pos = len(r.data)
    return bit_log, dims


def parse(data, vk, mosaic_log_bits=None, memory_field_bits=128):
    require(memory_field_bits in (128, 256), 'memory field mode must be explicit 128 or 256')
    require(len(vk) == 155 and vk[:8] == b'MAGV\x01\0\0\0', 'bad/missing C3 vk')
    require(vk[10] == 1 and int.from_bytes(vk[8:10], 'little') == 120,
            'vk not C3/120-bit')
    a_rom, cols_rom = struct.unpack('<II', vk[75:83])
    ram_words = struct.unpack('<I', vk[115:119])[0]
    require(1 <= a_rom <= 30 and 7 <= ram_words <= 34, 'vk geometry out of envelope')
    require(cols_rom > 0, 'missing ROM column count')
    rom_log = max(13, a_rom + (cols_rom - 1).bit_length())
    ram_log = ram_words + 6
    r = Reader(data, memory_field_bits=memory_field_bits)
    require(r.take(4, 'framing.magic', 'magic') == b'MAGP', 'bad proof magic')
    require(r.u32('framing.version') == 1, 'bad proof version')
    log_t = r.u32('framing.log2_T', 24)
    retired = r.u32('framing.retired', 1 << 24)
    require(0 < retired <= 1 << log_t, 'retired count outside T')
    for name in STAGES:
        size = r.u32(f'framing.{name}.length', len(data))
        require(size > 0, f'missing {name} data')
        s = r.child(size, name)
        if name == 'VS':
            vs(s)
        elif name in ('TwistRegs', 'TwistRam', 'TapeScan'):
            twist(s, log_t, *{'TwistRegs': (6, 2, 2), 'TwistRam': (27, 3, 1),
                              'TapeScan': (1, 1, 1)}[name])
        elif name in ('TwistTape', 'Shout'):
            if name == 'TwistTape':
                s.fields(1, 'd4', 16)
            sc_list(s)
        elif name == 'TwistState':
            count = s.u32('rounds.count')
            require(count == log_t, 'state round count')
            s.fields(2 * count, 'rounds.values')
            require(s.vector('bits') == 33, 'state bit count')
        elif name == 'RouterShift':
            s.fields(1, 'y')
            sumcheck(s, 'sc', True)
            s.fields(33, 'rs1v_hlo_hhi')
        elif name == 'RouterStore':
            sumcheck(s, 'sc', True)
            s.fields(5, 'low_bits')
        elif name == 'Mosaic':
            bit_log, dims = mosaic(s, rom_log, ram_log, mosaic_log_bits)
        s.done()
    r.done()
    # Contiguity proves a partition, not merely equal arithmetic sums.
    offset = 0
    for span in r.spans:
        require(span['offset'] == offset, 'overlap or unaccounted span')
        offset += span['bytes']
    require(offset == len(data), 'partition does not cover file')
    stages, codecs, embedded = Counter(), Counter(), Counter()
    for span in r.spans:
        stages[span['component'].split('/')[0].split('.')[0]] += span['bytes']
        codecs[span['kind']] += span['bytes']
        if (span['component'].split('/')[0] in EMBEDDED_K and span['kind'] == 'field256'
                and memory_field_bits == 128):
            embedded[span['component'].split('/')[0]] += span['bytes'] // 2
    partial = sum(149 < 1 << (mu + 3) for ds in dims.values() for mu, _ in ds)
    # Exact arithmetic for the proximity term; remaining ledger coverage is
    # explicitly NOT certified by a structural byte parser.
    proximity_pass = partial * 9**149 * 2**120 <= 16**149
    return dict(schema='magnetar-c3-anatomy-v1', proof_sha256=hashlib.sha256(data).hexdigest(),
                vk_sha256=hashlib.sha256(vk).hexdigest(), log2_T=log_t, T=1 << log_t,
                retired=retired, mosaic_log_bits=bit_log,
                dims={k: [list(d) for d in ds] for k, ds in dims.items()},
                partial_levels=partial, proximity_bound_le_2_neg_120=proximity_pass,
                full_security_verdict='UNKNOWN: ledger and ROM/QROM assumptions require separate audit',
                stages=dict(stages), codecs=dict(codecs), spans=r.spans,
                embedded_K_zero_high_half_bytes=dict(embedded),
                consumed=offset, total=len(data))


def strict_json(text):
    def bad(value):
        raise Invalid(f'non-finite JSON value: {value}')
    def pairs(items):
        out = {}
        for key, value in items:
            require(key not in out, f'duplicate JSON key: {key}')
            out[key] = value
        return out
    return json.loads(text, parse_constant=bad, object_pairs_hook=pairs)


def validate_report(report, expected):
    # An imported report earns no total: recomputation from the proof is the ruler.
    def same(a, b):
        require(type(a) is type(b), 'report data type mismatch')
        if isinstance(b, dict):
            require(a.keys() == b.keys(), 'missing or extra report keys')
            for k in b:
                same(a[k], b[k])
        elif isinstance(b, list):
            require(len(a) == len(b), 'missing report list entries')
            for x, y in zip(a, b):
                same(x, y)
        else:
            require(a == b, 'degraded or mismatched report data')
    same(report, expected)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('proof', type=Path)
    ap.add_argument('--vk', type=Path, required=True)
    ap.add_argument('--mosaic-log-bits', type=int)
    ap.add_argument('--check-report', type=Path)
    ap.add_argument('--memory-field-bits', type=int, choices=[128, 256], default=128,
                    help='128 preserves the original subfield ruler; 256 permits actual lifted limbs')
    args = ap.parse_args()
    try:
        report = parse(args.proof.read_bytes(), args.vk.read_bytes(), args.mosaic_log_bits,
                       args.memory_field_bits)
        if args.check_report:
            validate_report(strict_json(args.check_report.read_text()), report)
        print(json.dumps(report, sort_keys=True, allow_nan=False))
    except (Invalid, OSError, ValueError, TypeError, KeyError) as e:
        print('INVALID: ' + str(e), file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
