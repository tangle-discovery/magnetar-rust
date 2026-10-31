#!/usr/bin/env python3
"""Referee item 2: Table-1 workload models implemented from the COMMISSION TEXT
ALONE (inputs/commission.md), never from guest sources. (a,b,c,d) = seed's four
LE u64 words; u64 wraps; LE64 = 8 LE bytes; standard digest byte order."""
import hashlib, struct, sys

def le64(x): return struct.pack("<Q", x & (2**64 - 1))
def words(seed): return struct.unpack("<4Q", seed)

def m_fibonacci(s):
    a, b, c, d = words(s)
    x, y = b, c
    for _ in range(16 + (a & 31)):
        x, y = y, (x + y) & (2**64 - 1)
    return le64(x)

def m_hotcell(s):
    a, b, c, d = words(s)
    cell = b
    for _ in range(16 + (a & 31)):
        cell = (cell + 1) & (2**64 - 1)
    return le64(cell)

def m_streamcopy(s):
    a, b, c, d = words(s)
    return b"".join(le64(w) for w in (a, b, c, d))

def m_pointerchase(s):
    a, b, c, d = words(s)
    nxt = [a & 3, b & 3, c & 3, d & 3]
    i = (d >> 2) & 3
    for _ in range(16 + ((d >> 4) & 31)):
        i = nxt[i]
    return le64(i)

def m_binsearch(s):
    a, b, c, d = words(s)
    arr = sorted([a, b, c])
    lo, hi = 0, 3
    while lo < hi:                      # lower_bound
        mid = (lo + hi) // 2
        if arr[mid] < d: lo = mid + 1
        else: hi = mid
    return le64(lo)

def m_radixsort(s):
    a, b, c, d = words(s)
    return b"".join(le64(w) for w in sorted([a, b, c, d]))

def m_lz4(s):
    # raw block: 88 || seed[0:8] || 08 00 c0 || seed[8:20]
    blk = bytes([0x88]) + s[0:8] + bytes([0x08, 0x00, 0xc0]) + s[8:20]
    out = bytearray()
    i = 0
    while True:
        token = blk[i]; i += 1
        lit = token >> 4
        if lit == 15:
            while True:
                b = blk[i]; i += 1; lit += b
                if b != 255: break
        out += blk[i:i+lit]; i += lit
        if i >= len(blk):
            return bytes(out)
        off = blk[i] | (blk[i+1] << 8); i += 2
        ml = token & 15
        if ml == 15:
            while True:
                b = blk[i]; i += 1; ml += b
                if b != 255: break
        ml += 4
        for _ in range(ml):
            out.append(out[-off])

def m_varint(s):
    a, b, c, d = words(s)
    out = b""
    for w in (a, b, c, d):
        v = w & (2**56 - 1)
        chunks = [v & 0x7F]; v >>= 7
        while v:
            chunks.append(v & 0x7F); v >>= 7
        for i, ch in enumerate(chunks):
            out += bytes([ch | (0x80 if i < len(chunks) - 1 else 0)])
    res, cur, shift = [], 0, 0
    for byte in out:
        cur |= (byte & 0x7F) << shift
        shift += 7
        if not (byte & 0x80):
            res.append(cur); cur, shift = 0, 0
    return b"".join(le64(v) for v in res)

def m_sha256(s):
    return hashlib.sha256(s).digest()

MASK = (1 << 64) - 1
RC = [0x0000000000000001,0x0000000000008082,0x800000000000808A,0x8000000080008000,
      0x000000000000808B,0x0000000080000001,0x8000000080008081,0x8000000000008009,
      0x000000000000008A,0x0000000000000088,0x0000000080008009,0x000000008000000A,
      0x000000008000808B,0x800000000000008B,0x8000000000008089,0x8000000000008003,
      0x8000000000008002,0x8000000000000080,0x000000000000800A,0x800000008000000A,
      0x8000000080008081,0x8000000000008080,0x0000000080000001,0x8000000080008008]
ROT = [[0,36,3,41,18],[1,44,10,45,2],[62,6,43,15,61],[28,55,25,21,56],[27,20,39,8,14]]

def rol(x, n): return ((x << n) | (x >> (64 - n))) & MASK

def keccak_f(lanes):
    st = [x & MASK for x in lanes]
    for rnd in range(24):
        c = [st[x] ^ st[x+5] ^ st[x+10] ^ st[x+15] ^ st[x+20] for x in range(5)]
        d = [c[(x-1) % 5] ^ rol(c[(x+1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                st[x+5*y] ^= d[x]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5*((2*x + 3*y) % 5)] = rol(st[x + 5*y], ROT[x][y])
        for x in range(5):
            for y in range(5):
                st[x+5*y] = b[x+5*y] ^ ((~b[(x+1)%5 + 5*y]) & MASK & b[(x+2)%5 + 5*y])
        st[0] ^= RC[rnd]
    return st

def m_keccak(s):
    a, b, c, d = words(s)
    lanes = [a, b, c, d] + [0] * 21
    st = keccak_f(lanes)
    return b"".join(le64(v) for v in st)

def m_merklepath(s):
    a = words(s)[0]
    h = hashlib.sha256(s).digest()
    for i in (0, 1):
        sd = hashlib.sha256(s + bytes([i])).digest()
        h = hashlib.sha256(sd + h).digest() if (a >> i) & 1 else hashlib.sha256(h + sd).digest()
    return h

MODELS = {
    "fibonacci": m_fibonacci, "hot-cell-increment": m_hotcell, "stream-copy": m_streamcopy,
    "pointer-chase": m_pointerchase, "binary-search": m_binsearch, "radix-sort-u64": m_radixsort,
    "lz4-decode": m_lz4, "varint-decode": m_varint, "sha256": m_sha256,
    "keccak-f1600": m_keccak, "sha256-merkle-path": m_merklepath,
}

if __name__ == "__main__":
    import os
    name, seedhex = sys.argv[1], sys.argv[2]
    seed = bytes.fromhex(seedhex)
    print(MODELS[name](seed).hex())
