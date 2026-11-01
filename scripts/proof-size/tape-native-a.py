#!/usr/bin/env python3
"""Measure the same native tape-bearing request before and after a repair."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess

ROOT = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    seed = out / 'seed.bin'
    seed.write_bytes(bytes(range(32)))
    guest = ROOT / 'guests/stream-copy.elf'
    binary = ROOT / 'target/release'
    vk, proof, public = (out / n for n in ('vk.bin', 'proof.bin', 'public.json'))
    commands = [
        [str(binary/'magnetar-preprocess'), '--program', str(guest), '--vk', str(vk)],
        [str(binary/'magnetar-prove'), '--program', str(guest), '--input', str(seed),
         '--cycles', '4096', '--proof', str(proof), '--public', str(public)],
        [str(binary/'magnetar-verify'), '--vk', str(vk), '--cycles', '4096',
         '--proof', str(proof), '--public', str(public)],
    ]
    receipts = []
    for i, command in enumerate(commands):
        result = subprocess.run(command, cwd=ROOT, capture_output=True)
        (out/f'command-{i}.log').write_bytes(result.stdout+result.stderr)
        receipts.append(dict(argv=command, returncode=result.returncode))
        if result.returncode:
            raise RuntimeError(f'native command {i} failed: {result.returncode}')
    data = proof.read_bytes()
    # Canonical c3_to_bytes: 16-byte header and eleven length-prefixed
    # sections in fixed order. The requested-cycle section comes first.
    sections = []
    offset = 16
    while offset < len(data):
        length, = struct.unpack_from('<I', data, offset)
        sections.append(dict(index=len(sections), offset=offset, bytes=length))
        offset += 4 + length
    assert offset == len(data), 'section lengths do not cover native proof'
    # Independently exercise the active verifier's malformed tape decoder.
    assert len(sections) == 11
    tape = sections[4]
    malformed = bytearray(data)
    # This replaces the first tape sumcheck's advertised byte length by
    # an impossible value. d4 field width is inferred from source below.
    source = (ROOT/'crates/mprove/src/memstages.rs').read_text()
    d4_bytes = 32 if 'pub d4: F256' in source else 16
    length_offset = tape['offset'] + 4 + d4_bytes + 4
    struct.pack_into('<I', malformed, length_offset, 0xffffffff)
    bad = out/'malformed.bin'
    bad.write_bytes(malformed)
    rejected = subprocess.run([str(binary/'magnetar-verify'), '--vk', str(vk),
        '--cycles', '4096', '--proof', str(bad), '--public', str(public)],
        cwd=ROOT, capture_output=True)
    (out/'malformed.log').write_bytes(rejected.stdout+rejected.stderr)
    assert rejected.returncode != 0, 'malformed tape section accepted'
    # Change only D4's high limb. This reaches the active paired claims
    # and downstream transcript/PCS checks, rather than a legacy decoder.
    mutated = bytearray(data)
    mutated[tape['offset'] + 4 + d4_bytes - 1] ^= 1
    weight = out/'d4-high-flip.bin'
    weight.write_bytes(mutated)
    d4 = subprocess.run([str(binary/'magnetar-verify'), '--vk', str(vk),
        '--cycles', '4096', '--proof', str(weight), '--public', str(public)],
        cwd=ROOT, capture_output=True)
    (out/'d4-high-flip.log').write_bytes(d4.stdout+d4.stderr)
    assert d4.returncode != 0, 'inconsistent D4 paired-claim value accepted'
    paths = ['crates/mprove/src/memstages.rs', 'crates/msumcheck/src/compact.rs',
             'crates/mprove/src/c3.rs', 'crates/mprove/src/pcs.rs', 'magnetar.json']
    result = dict(kind='evidence', source_commit=subprocess.check_output(
        ['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
        source_sha256={p: hashlib.sha256((ROOT/p).read_bytes()).hexdigest() for p in paths},
        geometry=dict(guest='guests/stream-copy.elf', cycles=4096, seed='00..1f'),
        guest_sha256=hashlib.sha256(guest.read_bytes()).hexdigest(),
        commands=receipts, total_proof_bytes=len(data), sections=sections,
        proof_sha256=hashlib.sha256(data).hexdigest(),
        native_malformed_tape_returncode=rejected.returncode,
        native_d4_high_flip_returncode=d4.returncode,
        true_2pow20_repaired_bytes='UNKNOWN', security_bits=0)
    (out/'receipt.json').write_text(json.dumps(result, indent=2)+'\n')
    print(f'NATIVE_TAPE_ACCEPT_REJECT_PASS proof_bytes={len(data)} tape_bytes={tape["bytes"]}')


if __name__ == '__main__':
    main()
