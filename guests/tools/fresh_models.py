#!/usr/bin/env python3
"""fresh_models.py — independent expected-output models for the rustc-built
FRESH-ELF battery guests (guests/src/fresh-rc-*). Mirrors the ALGORITHMS from
the guest sources on the 32-byte input; shares nothing with the Rust stack.

Usage: fresh_models.py expect <name> <seedhex-64>   -> "<outhex> <retired?>"
(retired is unknown here — the models are pure functions of the input)
"""

import sys

M64 = (1 << 64) - 1
M32 = (1 << 32) - 1


def rotl(v, n):
    n %= 64
    v &= M64
    return ((v << n) | (v >> (64 - n))) & M64


def rotr(v, n):
    return rotl(v, 64 - (n % 64))


def words(seed):
    return [int.from_bytes(seed[i : i + 8], "little") for i in (0, 8, 16, 24)]


def rotl8(v, n):
    n %= 8
    return ((v << n) | (v >> (8 - n))) & 0xFF


def rotr8(v, n):
    return rotl8(v, 8 - (n % 8))


# ---- fresh-rc-dataseg -------------------------------------------------------

RC_DATASEG_TABLE = [
    0x0303030303030303, 0x0101010101010101, 0x0707070707070707, 0x0F0F0F0F0F0F0F0F,
    0x1111111111111111, 0x1313131313131313, 0x1717171717171717, 0x1F1F1F1F1F1F1F1F,
    0x0202020202020202, 0x0404040404040404, 0x0808080808080808, 0x1010101010101010,
    0x2020202020202020, 0x4040404040404040, 0x8080808080808080, 0x5555555555555555,
    0x3333333333333333, 0x6666666666666666, 0x9999999999999999, 0xCCCCCCCCCCCCCCCC,
    0xA5A5A5A5A5A5A5A5, 0x5A5A5A5A5A5A5A5A, 0x0F0E0D0C0B0A0908, 0x0706050403020100,
    0xDEADBEEFDEADBEEF, 0xCAFEBABECAFEBABE, 0x123456789ABCDEF0, 0xFEEDFACEFEEDFACE,
    0x7F7F7F7F7F7F7F7F, 0xFEFEFEFEFEFEFEFE, 0x6C6C6C6C6C6C6C6C, 0x9696969696969696,
]

RC_DATASEG_SCRATCH = [
    0x0102030405060708, 0x1112131415161718, 0x2122232425262728, 0x3132333435363738,
    0x4142434445464748, 0x5152535455565758, 0x6162636465666768, 0x7172737475767778,
]


def model_fresh_rc_dataseg(seed):
    a, b, c, d = words(seed)
    acc = a ^ b
    for i in range(32):
        acc = (acc + (RC_DATASEG_TABLE[i] ^ i)) & M64
        acc ^= acc >> 7
        acc = rotl(acc, 3)
    s = 0
    for i in range(8):
        s ^= RC_DATASEG_SCRATCH[i]
    acc ^= s
    scratch = list(RC_DATASEG_SCRATCH)
    scratch[0] = acc
    scratch[3] = acc ^ c
    acc ^= (scratch[0] + scratch[3]) & M64
    return acc.to_bytes(8, "little") + ((d ^ c ^ s) & M64).to_bytes(8, "little")


# ---- fresh-rc-loopmem --------------------------------------------------------


def rc_loopmem_table():
    t = []
    for i in range(512):
        x = (i * 0x9E3779B97F4A7C15) & M64
        x ^= x >> 31
        x = (x + i) & M64
        x ^= (x << 7) & M64
        x &= M64
        t.append(x)
    return t


def model_fresh_rc_loopmem(seed):
    a, b, c, d = words(seed)
    key = a ^ rotl(b, 13) ^ rotr(c, 7) ^ d
    t = rc_loopmem_table()
    for p in range(2):
        for i in range(512):
            t[i] ^= rotl((key + p) & M64, i & 31)
    acc = key
    for i in range(512):
        acc = rotl((acc + t[i]) & M64, 1)
    out = acc.to_bytes(8, "little")
    out += t[0].to_bytes(8, "little")
    out += t[511].to_bytes(8, "little")
    out += (t[1] ^ t[510]).to_bytes(8, "little")
    return out


# ---- fresh-rc-input ----------------------------------------------------------


def model_fresh_rc_input(seed):
    w = words(seed)
    inp = list(seed)
    out = [0] * 32
    for i in range(32):
        x, y = inp[i], inp[31 - i]
        lo = rotl8(x, 3) ^ rotr8(y, 5) ^ i
        hi = rotl8(y, 2) ^ rotr8(x, 6) ^ (31 - i)
        out[i] = lo ^ rotl8(hi, 1)
    chk = w[0] ^ rotl(w[1], 11) ^ rotr(w[2], 17) ^ w[3]
    chk = (chk + rotl(w[0] ^ w[3], 5)) & M64
    out[0] ^= chk & 0xFF
    out[7] ^= (chk >> 56) & 0xFF
    out[16] ^= (chk >> 32) & 0xFF
    out[31] ^= (chk >> 24) & 0xFF
    return bytes(out)


# ---- fresh-rc-mixed ----------------------------------------------------------


def model_fresh_rc_mixed(seed):
    a, b, c, d = words(seed)
    v = [0] * 16
    for i in range(16):
        base = [a, b, c, d][i & 3]
        k = i >> 2
        # Rust precedence: `&` looser than `+` -> ((i*3 + k) & 7)
        v[i] = ((rotl(base, (i * 3 + k) & 7)) + rotl((k + i) & M64, 9)) & M64
    for p in range(60):
        for j in range(15):
            if (j + p) & 1 == 0:
                if v[j] > v[j + 1]:
                    v[j], v[j + 1] = v[j + 1], v[j]
    out = b""
    acc = 0
    for i in range(16):
        out += v[i].to_bytes(8, "little")
        acc ^= rotl((v[i] + i) & M64, i & 15)
    out += (acc ^ a ^ d).to_bytes(8, "little")
    return out


MODELS = {
    "fresh-rc-dataseg": model_fresh_rc_dataseg,
    "fresh-rc-loopmem": model_fresh_rc_loopmem,
    "fresh-rc-input": model_fresh_rc_input,
    "fresh-rc-mixed": model_fresh_rc_mixed,
}


def main():
    if len(sys.argv) != 4 or sys.argv[1] != "expect":
        print(__doc__)
        sys.exit(2)
    name, seedhex = sys.argv[2], sys.argv[3]
    seed = bytes.fromhex(seedhex)
    assert len(seed) == 32
    print(MODELS[name](seed).hex())


if __name__ == "__main__":
    main()
