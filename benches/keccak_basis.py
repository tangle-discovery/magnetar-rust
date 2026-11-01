#!/usr/bin/env python3
"""Cost and prove a resident parity/difference basis for Keccak theta.

This is a linear-component construction diagnostic, not a replacement guest.
The basis makes theta cheap only when conversion is amortized into rho/chi.
All1600 unit inputs are checked: since every emitted operation is linear
(the rotate OR joins disjoint shifted supports), these establish equality
for every1600-bit state. No universal instruction lower bound is claimed.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

from keccak_diag import MASK, ROOT, host, rol


def reference(a):
    c = [a[x] ^ a[x+5] ^ a[x+10] ^ a[x+15] ^ a[x+20] for x in range(5)]
    return [a[x+5*y] ^ c[(x-1) % 5] ^ rol(c[(x+1) % 5], 1)
            for y in range(5) for x in range(5)]


def construction():
    encode, resident, decode = [], [], []
    # Original lanes live in x1..x25. Column parities use x26..x30.
    # x1..x5 hold A[x,0] until encode finishes, then become free.
    for x in range(5):
        a = [x + 5*y + 1 for y in range(5)]
        c = 26+x
        encode.append(('xor', c, a[0], a[1]))
        encode += [('xor', c, c, r) for r in a[2:]]
        encode += [('xor', r, r, a[0]) for r in a[1:]]
    # R[x,y]=A[x,y]^A[x,0] is invariant under theta. Only C changes:
    # C'[x]=C[x]^C[x-1]^ROL(C[x+1],1), as each column has odd length5.
    for x in range(5):
        nxt, prev, cur, new = 26+(x+1) % 5, 26+(x-1) % 5, 26+x, 1+x
        resident += [('srli', 31, nxt, 63), ('slli', new, nxt, 1),
                     ('or', new, new, 31), ('xor', new, new, prev),
                     ('xor', new, new, cur)]
    for x in range(5):
        a = [x + 5*y + 1 for y in range(5)]
        # C'=A0'^sum(Ri), since5 is odd; reconstruct A0' first.
        decode += [('xor', a[0], a[0], r) for r in a[1:]]
        decode += [('xor', r, r, a[0]) for r in a[1:]]
    return encode, resident, decode


def execute(ops, state):
    regs = [0] + state[:] + [0]*6
    for op, rd, aa, bb in ops:
        if op == 'xor':
            regs[rd] = regs[aa] ^ regs[bb]
        elif op == 'or':
            # This also validates the linearity premise on every unit input.
            assert regs[aa] & regs[bb] == 0
            regs[rd] = regs[aa] | regs[bb]
        elif op == 'slli':
            regs[rd] = (regs[aa] << bb) & MASK
        elif op == 'srli':
            regs[rd] = regs[aa] >> bb
        else:
            raise ValueError(op)
    return regs[1:26]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--out', type=Path, required=True)
    args = ap.parse_args()
    encode, resident, decode = construction()
    ops = encode + resident + decode
    for bit in range(1600):
        state = [0]*25
        state[bit//64] = 1 << (bit % 64)
        assert execute(ops, state) == reference(state), bit
    assert execute(ops, [0]*25) == [0]*25
    # Dense inputs also validate the disjoint-support rotate implementation.
    for i in range(32):
        state = [int.from_bytes(hashlib.sha256(bytes([i, j])).digest()[:8], 'little')
                 for j in range(25)]
        assert execute(ops, state) == reference(state), i
    asm = '\n'.join(f'{op} x{rd}, x{a}, ' + (str(b) if op in ('srli', 'slli') else f'x{b}')
                    for op, rd, a, b in ops) + '\n'
    report = dict(status='RULED_OUT_STANDALONE_CONVERSION', basis_vectors=1600,
                  dense_cases=32, encode_instructions=len(encode),
                  resident_theta_instructions=len(resident), decode_instructions=len(decode),
                  converted_instructions=len(ops), conventional_theta_instructions=65,
                  converted_extra_instructions=len(ops)-65,
                  resident_saving_before_conversion=65-len(resident),
                  opcodes=dict(Counter(op[0] for op in ops)), host=host(),
                  benchmark_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                  asm_sha256=hashlib.sha256(asm.encode()).hexdigest(), asm=asm,
                  scope=__doc__,
                  next='Fuse basis conversion into rho/chi, then measure full24-round construction; no gain credited yet')
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2)+'\n')
    print(f'THETA_BASIS_IDENTITY_PASS basis_vectors=1600 baseline=65 converted={len(ops)} resident={len(resident)}')


if __name__ == '__main__':
    main()
