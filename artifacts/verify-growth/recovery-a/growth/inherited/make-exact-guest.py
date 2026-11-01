#!/usr/bin/env python3
"""Deterministic RV64I Fibonacci guest: ECALL93 retires exactly on row 2^k.

The same source and input are used at both sizes; the immediate loop bound
and at most four executed ADDI instructions differ between the two ELFs.
These are diagnostic ALU/branch/tape guests, not the manifest workload ABI.
No proof or verifier code is changed. All rows before the last are live.
"""
import hashlib
import json
from pathlib import Path
import struct

SEED = 'c8b59506d55185f43f8e46451f43e8adbf4439df7102a668a35f37edbc6af222'


def itype(imm, rs, rd, opcode=0x13):
    return ((imm & 0xfff) << 20) | (rs << 15) | (rd << 7) | opcode


def branch(imm, rs1, rs2):
    u = imm & 0x1fff
    return ((u >> 12) << 31) | (((u >> 5) & 63) << 25) | (rs2 << 20) | (rs1 << 15) | (1 << 12) | (((u >> 1) & 15) << 8) | (((u >> 11) & 1) << 7) | 0x63


def elf(words):
    code = struct.pack('<' + 'I' * len(words), *words)
    header = b'\x7fELF\x02\x01\x01' + bytes(9)
    header += struct.pack('<HHIQQQIHHHHHH', 2, 243, 1, 0x10000, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    ph = struct.pack('<IIQQQQQQ', 1, 5, 0x1000, 0x10000, 0x10000, len(code), len(code), 0x1000)
    return (header + ph).ljust(0x1000, b'\0') + code


def main():
    dest = Path(__file__).resolve().parent / 'paired'
    dest.mkdir(exist_ok=True)
    seed = bytes.fromhex(SEED)
    (dest / 'seed.bin').write_bytes(seed)
    rows = []
    for k in [12, 20]:
        n = 1 << k
        # 9 setup instructions, 5 per Fibonacci iteration, 7 output/exit.
        loops, live_fill = divmod(n - 16, 5)
        hi = (loops + 0x800) >> 12
        lo = loops - (hi << 12)
        words = [itype(2, 0, 17), itype(8, 0, 10), 0x73,
                 itype(0, 10, 6), itype(16, 0, 10), 0x73,
                 itype(0, 10, 7), (hi << 12) | (5 << 7) | 0x37,
                 itype(lo, 5, 5)]
        # add t3,t1,t2; mv t1,t2; mv t2,t3; addi t0,t0,-1; bne t0,x0,-16.
        words += [(7 << 20) | (6 << 15) | (28 << 7) | 0x33,
                  itype(0, 7, 6), itype(0, 28, 7), itype(-1, 5, 5), branch(-16, 5, 0)]
        words += [itype(0, 0, 0)] * live_fill
        words += [itype(0, 6, 10), itype(8, 0, 11), itype(3, 0, 17), 0x73,
                  itype(0, 0, 10), itype(93, 0, 17), 0x73]
        program = elf(words)
        path = dest / f'fib-exact-e{k}.elf'
        path.write_bytes(program)
        x, y = struct.unpack('<QQ', seed[8:24])
        for _ in range(loops):
            x, y = y, (x + y) & ((1 << 64) - 1)
        rows.append({'k': k, 'requested_rows': n, 'expected_retired': 9 + 5 * loops + live_fill + 7,
                     'loop_iterations': loops, 'executed_fill_instructions': live_fill,
                     'elf': path.name, 'elf_sha256': hashlib.sha256(program).hexdigest(),
                     'output_hex_reference': x.to_bytes(8, 'little').hex(),
                     'seed_hex': SEED, 'instruction_words_hex': [f'{w:08x}' for w in words]})
    (dest / 'fixtures.json').write_text(json.dumps(rows, indent=2) + '\n')
    print('EXACT_GUESTS_GENERATED rows=4096,1048576')


if __name__ == '__main__':
    main()
