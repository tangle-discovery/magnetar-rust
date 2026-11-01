#!/usr/bin/env python3
"""Independent replay of both proposed lossless codecs on frozen C3 proofs.

These files are experimental containers. The unchanged native verifier receives
their exact decoded predecessor proof. This does not activate either format in
production, discharge virtual consumers, or establish system security.
"""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess

NAMES = ['requested_cycles', 'VS', 'registers', 'RAM', 'tape', 'scan',
         'state', 'shift', 'store', 'Shout', 'Mosaic']
MAX_FINALS = 4 * (4096 + 3)


def need(value, why):
    if not value:
        raise ValueError(why)


def u32(n):
    return struct.pack('<I', n)


class Reader:
    def __init__(self, data):
        self.data, self.pos = data, 0

    def take(self, n):
        need(type(n) is int and n >= 0 and self.pos + n <= len(self.data), 'truncated')
        result = self.data[self.pos:self.pos + n]
        self.pos += n
        return result

    def count(self, maximum):
        n, = struct.unpack('<I', self.take(4))
        need(n <= maximum, 'count bound')
        return n

    def done(self):
        need(self.pos == len(self.data), 'trailing bytes')


def outer(raw):
    r = Reader(raw)
    head = r.take(16)
    need(head[:8] == b'MAGP\x01\0\0\0', 'frozen C3 version')
    sections = {name: r.take(r.count(len(raw))) for name in NAMES}
    r.done()
    return head, sections


def assemble(head, sections):
    return head + b''.join(u32(len(sections[n])) + sections[n] for n in NAMES)


def rounds(r):
    return [[r.take(32) for _ in range(r.count(5))]
            for _ in range(r.count(72))]


def round_bytes(values):
    need(all(1 <= len(row) <= 5 for row in values), 'coefficient count')
    return u32(len(values)) + b''.join(u32(len(row)) + b''.join(row) for row in values)


def old_shout(raw):
    r = Reader(raw)
    need(r.count(2) == 2, 'two Shout sumchecks')
    parts = []
    for _ in range(2):
        sub = Reader(r.take(r.count(len(raw))))
        rr = rounds(sub)
        finals = [sub.take(32) for _ in range(sub.count(MAX_FINALS))]
        sub.done()
        parts.append((rr, finals))
    r.done()
    return parts


def original_shout(parts):
    data = u32(2)
    for rr, finals in parts:
        sub = round_bytes(rr) + u32(len(finals)) + b''.join(finals)
        data += u32(len(sub)) + sub
    return data


def shout_encode(raw):
    dictionary, indexes, result = [], {}, bytearray(b'SHS1')
    occurrences = coefficient_bytes = 0
    for rr, finals in old_shout(raw):
        result += round_bytes(rr) + u32(len(finals))
        coefficient_bytes += sum(map(len, rr)) * 32
        for value in finals:
            if value not in indexes:
                indexes[value] = len(dictionary)
                dictionary.append(value)
            result += struct.pack('<H', indexes[value])
            occurrences += 1
    dictionary_offset = len(result) + 4
    result += u32(len(dictionary)) + b''.join(dictionary)
    info = dict(native_bytes=len(raw), encoded_bytes=len(result),
                coefficient_bytes=coefficient_bytes, terminal_occurrences=occurrences,
                dictionary_bytes=len(dictionary) * 32, index_bytes=occurrences * 2,
                dictionary_offset=dictionary_offset)
    info['metadata_bytes'] = len(result) - coefficient_bytes - info['dictionary_bytes'] - info['index_bytes']
    return bytes(result), info


def shout_decode(raw):
    r = Reader(raw)
    need(r.take(4) == b'SHS1', 'Shout codec version')
    parts = []
    for _ in range(2):
        rr = rounds(r)
        refs = [struct.unpack('<H', r.take(2))[0] for _ in range(r.count(MAX_FINALS))]
        parts.append((rr, refs))
    n = r.count(min(65536, sum(len(refs) for _, refs in parts)))
    dictionary = [r.take(32) for _ in range(n)]
    r.done()
    need(len(set(dictionary)) == n, 'duplicate Shout dictionary')
    seen, reconstructed = set(), []
    for rr, refs in parts:
        values = []
        for index in refs:
            need(index < n, 'Shout reference bound')
            if index not in seen:
                need(index == len(seen), 'Shout first-occurrence order')
                seen.add(index)
            values.append(dictionary[index])
        reconstructed.append((rr, values))
    need(len(seen) == n, 'unused Shout dictionary')
    return original_shout(reconstructed)


def merkle_geometry(report):
    base = report['sections'][-1]['offset']
    start = next(r['offset'] for r in report['mosaic_spans'] if r['name'] == 'joint_version')
    paths = [(r['offset'] - start, r['offset'] - start + r['bytes'])
             for r in report['mosaic_spans'] if '.path' in r['name']]
    need(paths == sorted(paths), 'path order')
    need(all((end - begin) % 32 == 0 for begin, end in paths), 'path digest alignment')
    need(all(a[1] <= b[0] for a, b in zip(paths, paths[1:])), 'overlapping paths')
    return start - base, paths, report['proof_bytes'] - start


def width(count):
    return 1 if count <= 256 else 2 if count <= 65536 else 4


def merkle_magic(version, outer=False):
    need(version in (1, 2), 'supported Merkle codec version')
    return (('MPC3D00' if outer else 'MPCSD00') + str(version)).encode()


def index_bytes(indexes, count, version):
    if version == 1:
        return b''.join(i.to_bytes(width(count), 'little') for i in indexes)
    bits = max(0, (count - 1).bit_length())
    packed = 0
    for j, index in enumerate(indexes):
        packed |= index << (j * bits)
    return packed.to_bytes((len(indexes) * bits + 7) // 8, 'little')


def merkle_encode(mosaic, report, version=1):
    start, paths, size = merkle_geometry(report)
    need(mosaic[32:40] == b'MPC3T001', 'frozen total PCS version')
    native = mosaic[start:]
    need(len(native) == size and native[:8] == b'MTPCSv01', 'native joint shape')
    nodes = [native[p:p + 32] for begin, end in paths for p in range(begin, end, 32)]
    dictionary = sorted(set(nodes))
    index = {v: i for i, v in enumerate(dictionary)}
    references = index_bytes([index[v] for v in nodes], len(dictionary), version)
    previous, literal = 0, bytearray()
    for begin, end in paths:
        literal += native[previous:begin]
        previous = end
    literal += native[previous:]
    encoded = merkle_magic(version) + u32(len(dictionary)) + b''.join(dictionary) + references + literal
    info = dict(native_bytes=len(native), native_paths=len(nodes) * 32,
                literal_bytes=len(literal), dictionary_bytes=len(dictionary) * 32,
                index_bytes=len(references), metadata_bytes=12, encoded_bytes=len(encoded))
    if version == 2:
        info['index_bits'] = len(nodes) * max(0, (len(dictionary) - 1).bit_length())
        info['index_padding_bits'] = len(references) * 8 - info['index_bits']
    need(sum(info[k] for k in ['literal_bytes', 'dictionary_bytes', 'index_bytes', 'metadata_bytes']) == len(encoded), 'Merkle codec sum')
    return mosaic[:32] + merkle_magic(version, outer=True) + mosaic[40:start] + encoded, info


def merkle_decode(mosaic, report, version=1):
    start, paths, size = merkle_geometry(report)
    need(mosaic[32:40] == merkle_magic(version, outer=True), 'dictionary PCS version')
    raw = mosaic[start:]
    r = Reader(raw)
    need(r.take(8) == merkle_magic(version), 'Merkle codec version')
    node_count = sum(end - begin for begin, end in paths) // 32
    count = r.count(node_count)
    need(count > 0, 'empty dictionary')
    bits = width(count) * 8 if version == 1 else max(0, (count - 1).bit_length())
    ref_bytes = (node_count * bits + 7) // 8
    need(len(raw) == 12 + count * 32 + ref_bytes + size - node_count * 32, 'dictionary wire length')
    dictionary = [r.take(32) for _ in range(count)]
    need(all(a < b for a, b in zip(dictionary, dictionary[1:])), 'dictionary sorted/unique')
    packed = int.from_bytes(r.take(ref_bytes), 'little')
    need(packed >> (node_count * bits) == 0, 'nonzero Merkle index padding')
    mask = (1 << bits) - 1
    refs = [(packed >> (j * bits)) & mask for j in range(node_count)]
    out, used, cursor = bytearray(), set(), 0
    for begin, end in paths:
        out += r.take(begin - len(out))
        for _ in range((end - begin) // 32):
            index = refs[cursor]
            cursor += 1
            need(index < count, 'Merkle reference bound')
            used.add(index)
            out += dictionary[index]
    out += r.take(len(raw) - r.pos)
    r.done()
    need(len(out) == size and len(used) == count, 'exact native expansion and used dictionary')
    return mosaic[:32] + b'MPC3T001' + mosaic[40:start] + out


def transform(raw, report, shout=False, merkle=False, decode=False, merkle_version=1):
    head, sections = outer(raw)
    if shout:
        sections['Shout'] = shout_decode(sections['Shout']) if decode else shout_encode(sections['Shout'])[0]
    if merkle:
        sections['Mosaic'] = merkle_decode(sections['Mosaic'], report, merkle_version) if decode else merkle_encode(sections['Mosaic'], report, merkle_version)[0]
    return assemble(head, sections)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--directory', type=Path, required=True)
    ap.add_argument('--bin-dir', type=Path, default=Path('target/release'))
    ap.add_argument('--merkle-version', type=int, choices=[1, 2], default=1)
    args = ap.parse_args()
    directory = args.directory.resolve()
    report = json.loads((directory / 'account.json').read_text())
    original = (directory / 'proof.bin').read_bytes()
    need(hashlib.sha256(original).hexdigest() == report['proof_sha256'], 'frozen proof identity')
    verifier = args.bin_dir.resolve() / 'magnetar-verify'
    need(hashlib.sha256(verifier.read_bytes()).hexdigest() == report['identity']['binary_sha256']['magnetar-verify'], 'frozen verifier identity')
    output = directory / ('composition' if args.merkle_version == 1 else 'composition-v2')
    output.mkdir(exist_ok=True)
    _, original_sections = outer(original)
    _, shout_info = shout_encode(original_sections['Shout'])
    _, merkle_info = merkle_encode(original_sections['Mosaic'], report, args.merkle_version)
    rows, native_checks = [], []

    def recode(raw, shout=False, merkle=False, decode=False):
        return transform(raw, report, shout, merkle, decode, args.merkle_version)

    def verify(raw, label, public=None, key=None, cycles=None, accept=True):
        pp = output / (label + '.bin')
        pp.write_bytes(raw)
        command = [str(verifier), '--vk', str(key or directory / 'vk.bin'),
                   '--cycles', str(cycles if cycles is not None else report['requested_cycles']),
                   '--proof', str(pp), '--public', str(public or directory / 'public.json')]
        done = subprocess.run(command, capture_output=True, text=True, cwd=output)
        (output / (label + '.log')).write_text(done.stdout + done.stderr)
        need(done.returncode == 0 if accept else done.returncode > 0, label + ' unexpected native exit')
        native_checks.append(dict(label=label, exit_code=done.returncode, argv=command))

    for name, shout, merkle in [('baseline', False, False), ('shout', True, False),
                                ('merkle', False, True), ('both', True, True)]:
        encoded = recode(original, shout, merkle)
        restored = recode(encoded, shout, merkle, decode=True)
        need(restored == original, 'bit-for-bit composition identity ' + name)
        verify(restored, name + '-restored')
        if shout or merkle:
            verify(encoded, name + '-experimental-container', accept=False)
        (output / (name + '.container.bin')).write_bytes(encoded)
        _, sections = outer(encoded)
        need(60 + sum(map(len, sections.values())) == len(encoded), 'full file conservation')
        rows.append(dict(name=name, proof_bytes=len(encoded), key_bytes=report['key_bytes'],
                         public_bytes=report['public_bytes'], framing_bytes=60,
                         sections={n: len(sections[n]) for n in NAMES},
                         sha256=hashlib.sha256(encoded).hexdigest()))
    # Distinct-section transforms must commute as byte operations.
    a = recode(recode(original, shout=True), merkle=True)
    b = recode(recode(original, merkle=True), shout=True)
    need(a == b == (output / 'both.container.bin').read_bytes(), 'encoding order changed bytes')
    both = a
    decode_controls = []
    for label, component, offset in [('shout-terminal', 'Shout', shout_info['dictionary_offset']),
                                      ('merkle-path', 'Mosaic', merkle_geometry(report)[0] + 12),
                                      ('bottom-oracle', 'Mosaic', -33)]:
        head, sections = outer(both)
        changed = bytearray(sections[component])
        changed[offset] ^= 1
        sections[component] = bytes(changed)
        try:
            restored = recode(assemble(head, sections), True, True, decode=True)
        except ValueError:
            decode_controls.append(dict(label=label, rejected_by='canonical decoder'))
        else:
            verify(restored, label, accept=False)
            decode_controls.append(dict(label=label, rejected_by='native verifier'))
    # Reject alternate encodings before invoking the unchanged native verifier.
    head, sections = outer(both)
    compact = sections['Mosaic']
    changes = [('truncation', compact[:-1]), ('trailing', compact + b'\0')]
    start = merkle_geometry(report)[0]
    duplicate = bytearray(compact)
    duplicate[start + 44:start + 76] = duplicate[start + 12:start + 44]
    changes.append(('duplicate-dictionary', bytes(duplicate)))
    if args.merkle_version == 2 and merkle_info['index_padding_bits']:
        padded = bytearray(compact)
        last = start + 12 + merkle_info['dictionary_bytes'] + merkle_info['index_bytes'] - 1
        padded[last] |= 0x80
        changes.append(('nonzero-padding', bytes(padded)))
    for label, changed in changes:
        try:
            merkle_decode(changed, report, args.merkle_version)
        except ValueError:
            decode_controls.append(dict(label=label, rejected_by='canonical decoder'))
        else:
            raise ValueError('accepted noncanonical ' + label)
    restored = recode(both, True, True, decode=True)
    verify(restored, 'modified-output', public=directory / 'modified-public.json', accept=False)
    verify(restored, 'different-key', key=directory / 'cross-vk.bin', accept=False)
    verify(restored, 'different-request', cycles=report['requested_cycles'] - 1, accept=False)
    result = dict(status='LOSSLESS_COMPOSITION_PASS', source='c69deb14923aca9939ab40dc8ee7c7ee179f5029',
                  scope='experimental containers; native verifier sees exact restored proof; no production integration',
                  original_sha256=report['proof_sha256'], variants=rows, shout=shout_info,
                  merkle=merkle_info, merkle_version=args.merkle_version,
                  native_checks=native_checks, component_rejections=decode_controls,
                  conditional_query_bits_per_level=report['conditional_query_bits_per_level'],
                  conditional_query_union_bits=report['conditional_query_union_bits'], established_system_bits=0)
    (output / 'account.json').write_text(json.dumps(result, indent=2) + '\n')
    print('LOSSLESS_COMPOSITION_PASS', json.dumps({r['name']: r['proof_bytes'] for r in rows}))


if __name__ == '__main__':
    main()
