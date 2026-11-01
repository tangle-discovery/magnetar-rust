#!/usr/bin/env python3
"""Generate full-width sparse-address RV64I ELFs and check the native CLIs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import struct
import subprocess
import time


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def guest(path, variant=0):
    addresses = [0] + [1 << bit for bit in range(3, 32)] + [0xfffffff8]
    words = [0x0123456789abc000 + i + variant for i in range(len(addresses))]
    code = []
    def addi(rd, rs, imm):
        code.append((imm & 4095) << 20 | rs << 15 | rd << 7 | 0x13)
    def shift(rd, rs, amount, right=False):
        code.append(amount << 20 | rs << 15 | (5 if right else 1) << 12 | rd << 7 | 0x13)
    def address(value):
        if value == 0:
            addi(5, 0, 0)
        elif value == 0xfffffff8:
            addi(5, 0, -8)
            shift(5, 5, 32)
            shift(5, 5, 32, True)
        else:
            addi(5, 0, 1)
            shift(5, 5, value.bit_length() - 1)
    def load():
        code.append(5 << 15 | 3 << 12 | 10 << 7 | 3)  # ld a0,0(t0)
    def emit():
        code.append(0x73)
    addi(17, 0, 3)
    addi(11, 0, 8)
    for a in addresses:
        address(a)
        load()
        emit()
        addi(10, 10, 1)
        code.append(10 << 20 | 5 << 15 | 3 << 12 | 0x23)  # sd a0,0(t0)
    for a in addresses:
        address(a)
        load()
        emit()
    addi(17, 0, 93)
    addi(10, 0, 0)
    code.append(0x73)
    text = b''.join(struct.pack('<I', w) for w in code)
    entry = 0x12340
    segments = [(entry, text, 5)] + [(a, struct.pack('<Q', w), 6) for a, w in zip(addresses, words)]
    header = b'\x7fELF' + bytes([2, 1, 1, 0]) + bytes(8)
    header += struct.pack('<HHIQQQIHHHHHH', 2, 243, 1, entry, 64, 0, 0, 64, 56, len(segments), 0, 0, 0)
    offset = 64 + 56 * len(segments)
    ph = b''
    data = b''
    for addr, contents, flags in segments:
        ph += struct.pack('<IIQQQQQQ', 1, flags, offset, addr, addr, len(contents), len(contents), 1)
        data += contents
        offset += len(contents)
    path.write_bytes(header + ph + data)
    return b''.join(struct.pack('<Q', w) for w in words + [w + 1 for w in words]), addresses


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', default='target/ram-fullwidth-gate')
    ap.add_argument('--bin-dir', default='target/release')
    ap.add_argument('--seed-hex', help='Exact32byte seed from a previous receipt; default fresh randomness')
    args = ap.parse_args()
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    bindir = Path(args.bin_dir).resolve()
    program = out / 'all-bits.elf'
    expected, addresses = guest(program)
    guest(out / 'other-key.elf', 1)
    seed = bytes.fromhex(args.seed_hex) if args.seed_hex else os.urandom(32)
    if len(seed) != 32:
        ap.error('--seed-hex must encode exactly32bytes')
    (out / 'seed.bin').write_bytes(seed)
    receipt = {'source': subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip(),
               'dirty': bool(subprocess.check_output(['git', 'status', '--porcelain'], text=True)),
               'host': platform.node(), 'platform': platform.platform(),
               'cpu': next((x.strip() for x in Path('/proc/cpuinfo').read_text().splitlines() if x.startswith('model name')), 'UNKNOWN'),
               'cpu_max': Path('/sys/fs/cgroup/cpu.max').read_text().strip(),
               'memory_max': Path('/sys/fs/cgroup/memory.max').read_text().strip(),
               'compiler': subprocess.check_output(['rustc', '-Vv'], text=True),
               'binaries': {b: sha(bindir / b) for b in ['magnetar-preprocess', 'magnetar-prove', 'magnetar-verify']},
               'program_sha256': sha(program), 'seed_hex': (out / 'seed.bin').read_bytes().hex(),
               'seed_sha256': sha(out / 'seed.bin'), 'byte_addresses': addresses, 'runs': []}
    def run(name, cmd, accept=True):
        before = time.monotonic()
        p = subprocess.run(list(map(str, cmd)), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           env={**os.environ, 'MAGNETAR_THREADS': '8'})
        (out / (name + '.stdout')).write_bytes(p.stdout)
        (out / (name + '.stderr')).write_bytes(p.stderr)
        receipt['runs'].append({'name': name, 'argv': list(map(str, cmd)), 'rc': p.returncode,
                               'elapsed_s': time.monotonic() - before, 'expected_accept': accept})
        (out / 'receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
        if (p.returncode == 0) != accept:
            raise RuntimeError(name + ' unexpected rc=' + str(p.returncode) + ': ' + p.stderr[-1200:].decode(errors='replace'))
    run('preprocess', [bindir / 'magnetar-preprocess', '--program', program, '--vk', out / 'vk.bin'])
    run('prove', [bindir / 'magnetar-prove', '--program', program, '--input', out / 'seed.bin', '--cycles', 4096,
                  '--proof', out / 'proof.bin', '--public', out / 'public.json'])
    public = json.loads((out / 'public.json').read_text())
    assert bytes.fromhex(public['output']) == expected, 'independent initialized-word/update reference differs'
    def verify(name, proof='proof.bin', public='public.json', key='vk.bin', cycles=4096, accept=True):
        run(name, [bindir / 'magnetar-verify', '--vk', out / key, '--cycles', cycles, '--proof', out / proof, '--public', out / public], accept)
    verify('honest')
    proof = bytearray((out / 'proof.bin').read_bytes())
    for i, pos in enumerate([0, len(proof) // 3, len(proof) // 2, len(proof) - 1]):
        changed = bytearray(proof)
        changed[pos] ^= 1
        (out / 'changed.bin').write_bytes(changed)
        verify('proof-flip-' + str(i), proof='changed.bin', accept=False)
    changed_public = dict(public)
    data = bytearray.fromhex(public['output'])
    data[0] ^= 1
    changed_public['output'] = data.hex()
    (out / 'changed-public.json').write_text(json.dumps(changed_public))
    verify('changed-output', public='changed-public.json', accept=False)
    changed_public = dict(public)
    changed_public['input'] = bytes([seed[0] ^ 1]) .hex() + seed[1:].hex()
    (out / 'changed-input.json').write_text(json.dumps(changed_public))
    verify('changed-input', public='changed-input.json', accept=False)
    run('other-preprocess', [bindir / 'magnetar-preprocess', '--program', out / 'other-key.elf', '--vk', out / 'other.bin'])
    verify('changed-key', key='other.bin', accept=False)
    verify('changed-request', cycles=4095, accept=False)
    receipt.update({'proof_bytes': len(proof), 'proof_sha256': sha(out / 'proof.bin'),
                    'vk_bytes': (out / 'vk.bin').stat().st_size, 'vk_sha256': sha(out / 'vk.bin'),
                    'public_sha256': sha(out / 'public.json'), 'expected_hex': expected.hex(), 'status': 'PASS'})
    (out / 'receipt.json').write_text(json.dumps(receipt, indent=2) + '\n')
    print('FULLWIDTH_RAM honest=PASS reference=PASS modified_proof=REJECT modified_output=REJECT modified_key=REJECT modified_request=REJECT addresses=' + str(len(addresses)))


if __name__ == '__main__':
    main()
