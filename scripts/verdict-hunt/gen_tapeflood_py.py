#!/usr/bin/env python3
"""gen_tapeflood_py.py — output-heavy max-draw guests WITHOUT the rust
toolchain (the Beelink riscv64 target is missing; tf_max.sh's rustc route
died). Program class = the committed tape-flood family (the xorshift
ECALL-3 stream): read seed words, emit N seed-derived LE64 words via a
counted loop, then a calibrated spin so retired lands inside
(2^(K-1), 2^K], then a final fold emission and exit. Same ABI and stream
shape as guests/scale/src/tapeflood-scale/main.rs; expected outputs come
from the INDEPENDENT fresh_battery model. Calibration = exact model
retired count (deterministic, input-independent).

Draws (the per-class near-max outputs the v6 mirror never ran):
  e14: 1450 words = 11,600 B   e15: 2900 words = 23,200 B
  e16: 5800 words = 46,400 B
usage: gen_tapeflood_py.py <outdir>
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "guests", "tools"))

from fresh_battery import (  # noqa: E402
    VM, X0, A0, A1, A2, A3, A7, T4, T5, T6,
    ADDI, XORI, SLLI, SRLI, XOR, ECALL, LUI, Asm,
)
from gen_wide import build_elf2, seg_x  # noqa: E402

TEXT_BASE = 0x10000
SEED_HEX = "cdbacda67bc49a768568ae200f1dc78f40532597d874a09d6650bee19eae03a2"
DRAWS = [(14, 1350), (15, 2700), (16, 5400)]  # 12 retired/word (python
# emit loop) => 10,800 / 21,600 / 43,200 B — 1.3x-2.7x the mirror's draws
CONST64_HI, CONST64_LO = 0x9E3779B9, 0x7F4A7C15


def li32(a, dst, v32):
    """dst = sign-extended 32-bit constant (LUI + ADDI)."""
    v32 &= 0xFFFFFFFF
    hi = (v32 + 0x800) >> 12
    lo = v32 - ((hi << 12) & 0xFFFFFFFF)
    lo = ((lo + 0x800) & 0xFFF) - 0x800
    a.emit(LUI(dst, hi & 0xFFFFF))
    if lo:
        a.emit(ADDI(dst, dst, lo))


def build2(nwords, iters, spin_ops=3):
    a = Asm(TEXT_BASE, {})

    # x = w0 ^ w1 ^ 0x9e3779b97f4a7c15  (seed words via ECALL 2)
    a.emit(ADDI(A7, X0, 2), ADDI(A0, X0, 0), ECALL)
    a.emit(ADDI(T6, A0, 0))
    a.emit(ADDI(A7, X0, 2), ADDI(A0, X0, 8), ECALL)
    a.emit(XOR(T6, T6, A0))
    li32(a, T4, CONST64_LO)
    li32(a, T5, CONST64_HI)
    a.emit(SLLI(T5, T5, 32), XOR(T5, T5, T4), XOR(T6, T6, T5))

    # flood loop: xorshift x; emit_le64(x); nwords times
    li32(a, A2, nwords)
    a.label("flood")
    a.emit(SLLI(T5, T6, 13), XOR(T6, T6, T5))
    a.emit(SRLI(T5, T6, 7), XOR(T6, T6, T5))
    a.emit(SLLI(T5, T6, 17), XOR(T6, T6, T5))
    a.emit(ADDI(A0, T6, 0), ADDI(A1, X0, 8), ADDI(A7, X0, 3), ECALL)
    a.emit(ADDI(A2, A2, -1))
    a.branch(1, A2, X0, "flood")

    # calibrated spin (never DCE'd: the fold is emitted at the end)
    li32(a, A3, iters)
    a.label("spin")
    for i in range(spin_ops):
        a.emit(XORI(T6, T6, 0x2F + i))
        a.emit(SLLI(T6, T6, 3))
        a.emit(SRLI(T6, T6, 5))
    a.emit(ADDI(A3, A3, -1))
    a.branch(1, A3, X0, "spin")

    # final emission + exit 0
    a.emit(ADDI(A0, T6, 0), ADDI(A1, X0, 8), ADDI(A7, X0, 3), ECALL)
    a.emit(ADDI(A7, X0, 93), ADDI(A0, X0, 0), ECALL)
    return build_elf2(TEXT_BASE, [seg_x(TEXT_BASE, a.blob())])


def run(elf):
    return VM(elf, bytes.fromhex(SEED_HEX)).run(max_cycles=200_000_000)


def calibrate(nwords, K, spin_ops=3):
    lo_ret, hi_ret = 2 ** (K - 1), 2 ** K
    r0 = run(build2(nwords, 64, spin_ops))[1]
    r1 = run(build2(nwords, 192, spin_ops))[1]
    slope = (r1 - r0) / 128.0
    c0 = r0 - slope * 64
    it = max(1, int((0.97 * hi_ret - c0) / slope))
    elf = build2(nwords, it, spin_ops)
    r = run(elf)[1]
    tries = 0
    while not (lo_ret < r <= hi_ret) and tries < 40:
        if r <= lo_ret:
            step = max(1, (lo_ret - r) // max(1, int(slope)) + 1)
            it += step
        else:
            step = max(1, (r - hi_ret) // max(1, int(slope)) + 1)
            it -= step
        it = max(1, it)
        elf = build2(nwords, it, spin_ops)
        r = run(elf)[1]
        tries += 1
    return elf, it, r


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else "benches/verdict-hunt/corpus"
    os.makedirs(outdir, exist_ok=True)
    rows = []
    for (K, words) in DRAWS:
        elf, it, r = calibrate(words, K)
        name = f"tfmax-e{K}"
        with open(f"{outdir}/{name}.elf", "wb") as fh:
            fh.write(elf)
        out, _ = run(elf)
        ok = 2 ** (K - 1) < r <= 2 ** K
        rows.append((name, K, words, it, r, "yes" if ok else "NO", len(out), len(elf), out.hex()))
        print(rows[-1][:8])
    with open(f"{outdir}/tfmax-expect.tsv", "w") as fh:
        fh.write("name\tK\twords\titers\tretired\tin_bucket\tout_bytes\telf_bytes\tmodel_output\n")
        for row in rows:
            fh.write("\t".join(str(x) for x in row) + "\n")


if __name__ == "__main__":
    main()
