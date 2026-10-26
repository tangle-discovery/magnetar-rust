#!/usr/bin/env python3
"""Parse magnetar proof.bin framing: MAGP header + length-prefixed sections."""
import struct, sys, hashlib

SECTIONS = ["VS", "TwistRegs", "TwistRam", "TwistTape", "tape-scan", "TwistState",
            "RouterShift", "RouterStore", "Shout", "Mosaic"]

def parse(path):
    d = open(path, "rb").read()
    magic = d[0:4]
    assert magic == b"MAGP", magic
    version, log2t, retired = struct.unpack("<III", d[4:16])
    off = 16
    secs = []
    while off < len(d):
        (ln,) = struct.unpack("<I", d[off:off+4])
        off += 4
        secs.append(d[off:off+ln])
        off += ln
    return dict(path=path, total=len(d), version=version, log2t=log2t,
                retired=retired, secs=secs,
                sha=hashlib.sha256(d).hexdigest()[:16])

def report(p):
    print(f"== {p['path']}")
    print(f"   total={p['total']:,} B  v={p['version']} log2T={p['log2t']} retired={p['retired']} sha256:{p['sha']}")
    print(f"   {'section':<14}{'bytes':>10}{'share':>8}   16B-elems(÷16)")
    for name, s in zip(SECTIONS, p["secs"]):
        print(f"   {name:<14}{len(s):>10,}{100*len(s)/p['total']:>7.1f}%   {len(s)/16:>10,.1f}")
    print(f"   {'(framing)':<14}{16+4*len(p['secs']):>10,}")
    print(f"   sum check: 16 + 4*{len(p['secs'])} + {sum(len(s) for s in p['secs']):,} = {16+4*len(p['secs'])+sum(len(s) for s in p['secs']):,}")
    return {n: len(s) for n, s in zip(SECTIONS, p["secs"])}

if __name__ == "__main__":
    sizes = {}
    for path in sys.argv[1:]:
        p = parse(path)
        key = "e%d" % p["log2t"]
        sizes[key] = report(p)
    if len(sizes) == 2:
        a, b = sorted(sizes)
        print("\n== T-scaling (bytes attributable to log2T %s -> %s, i.e. x%d cycles):" % (a, b, 2**(int(b[1:])-int(a[1:]))))
        ta, tb_ = sizes[a], sizes[b]
        for n in SECTIONS:
            d = tb_[n] - ta[n]
            print(f"   {n:<14}{ta[n]:>10,} -> {tb_[n]:>10,}   delta={d:>8,}")

# ---- Mosaic-section deep parse (byte-exact at 15903c1) ----
# Usage: python3 scripts/proof-section-anatomy.py <proof.bin> [<proof.bin> ...]
# Section 10 (Mosaic) internals: cm_g[32] || r_G(l*32) || v_G[32] || u32 nrm
# || nrm*96 || u32 || rs(8192+(l-8)*96+32) || u32 || lig(n=l-7) ||
# u32 || rom_opening(n=rom_log-7) || ram0_opening(n=log_words+6-7)
# lig(n) = roots 32R + rows sum_i q_i*cols_i*16 + paths sum_i q_i*(mu_i+3)*32
#          + rounds 96*mu0 + w 32   (q_i=min(149, 2^(mu_i+3)), cols=2^nu0 / 2^(nu_i+1))
