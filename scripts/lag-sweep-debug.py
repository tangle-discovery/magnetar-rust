#!/usr/bin/env python3
"""lag-sweep-debug.py — pure-python replica of the sweep-vs-fused mismatch.

Mirrors rs.rs (shift_inplace, K1 butterfly, divide_g_into, eval_into) over
GF(2^64) with a tau-chain, then compares, on random terminal-shaped input:
  OLD arm  : per-coset  shift(P, gamma) + eval_into on V_d   (the fused kernel)
  SWEEP arm: root butterfly + doubling butterflies + eval_into per block
at k=10, clen=16 (d=4, e=6), F256 = (lo, hi) pairs with MU.
Prints the first differing stage: composed block coeffs vs direct shift.
"""
import random

M64 = (1 << 64) - 1
POLY64 = 0x1000000000000001B  # x^64 + x^4 + x^3 + x + 1


def clmul64(a, b):
    r = 0
    while b:
        lsb = b & -b
        r ^= a << (lsb.bit_length() - 1)
        b ^= lsb
    return r


def reduce128(x):
    while x >> 64:
        hi = x >> 64
        x = (x & M64) ^ clmul64(hi, POLY64 & M64)
    return x


def mul(a, b):
    a0, a1 = a & M64, a >> 64
    b0, b1 = b & M64, b >> 64
    lo = clmul64(a0, b0)
    mid = clmul64(a0, b1) ^ clmul64(a1, b0)
    hi = clmul64(a1, b1)
    return reduce128((hi ^ (mid >> 64)) << 64 | (lo ^ ((mid & M64) << 64)) & ((1 << 128) - 1))


def gmul(a, b):  # full 128-bit product then reduce (clearer than the split above)
    r = clmul64(a, b)  # python ints are unbounded: direct
    return reduce128(r)


def square(a):
    # frobenius via clmul with itself
    return gmul(a, a)


def add(a, b):
    return a ^ b


TAUS = None


def tau(i):
    return TAUS[i]


def point(k, j):
    p = 0
    for i in range(k):
        if (j >> i) & 1:
            p ^= tau(i)
    return p


def pts(k):
    return [point(k, j) for j in range(1 << k)]


def shift_rec(c, s, tmp):
    """mirror rs::shift_inplace (recursive reference)."""
    n = len(c)
    if n <= 1:
        return
    h = n // 2
    s2 = square(s)
    for j in range(h):
        tmp[j] = c[2 * j]
        tmp[h + j] = c[2 * j + 1]
    shift_rec(tmp[:h], s2, c[:h])  # NOTE: python slices copy; emulate aliasing manually below
    raise RuntimeError("use shift_rec_buf instead")


def shift_rec_buf(c, s, tmp):
    """in-place semantics with explicit buffers, mirroring shift_inplace."""
    n = len(c)
    if n <= 1:
        return
    h = n // 2
    s2 = square(s)
    lo = tmp[:h]
    hi = tmp[h:2 * h]
    for j in range(h):
        lo[j] = c[2 * j]
        hi[j] = c[2 * j + 1]
    shift_rec_buf(lo, s2, c[:h])
    shift_rec_buf(hi, s2, c[h:])
    for j in range(h):
        rs_ = hi[j]
        c[2 * j] = lo[j] ^ gmul(s, rs_)
        c[2 * j + 1] = rs_


def frob_consts(s, dd):
    cs = [0] * dd
    if dd == 0:
        return cs
    cs[dd - 1] = s
    for i in range(dd - 1, 0, -1):
        cs[i - 1] = square(cs[i])
    return cs


def butterfly(c, consts):
    """mirror lag_simd::shift_butterfly_batch (nb=1)."""
    n = len(c)
    dd = n.bit_length() - 1
    for lvl in range(dd):
        cst = consts[lvl]
        stride = n >> (lvl + 1)
        two = stride << 1
        for base in range(0, n, two):
            for j in range(stride):
                c[base + j] ^= gmul(cst, c[base + j + stride])


def g_sparse(k):
    """subspace poly g_k of V_k = span(tau_0..tau_{k-1}), coeff form (ascending)."""
    g = [1]
    for j in range(k):
        ng = [0] * (len(g) + 1)
        for i, gi in enumerate(g):
            ng[i + 1] ^= gi
            ng[i] ^= gmul(tau(j), gi)
        g = ng
    # keep only the sparse X^{2^i} terms? NO — the REAL tower g_sparse is sparse,
    # but for the replica the divide algorithm only needs the full coefficient
    # list interpreted as: g = sum_i gamma_i X^{2^i}. For a generic tau chain the
    # subspace poly IS of the linearized form gamma_i X^{2^i} — extract them.
    return g


def divide_g_into(c, k):
    """P = A + g_k * B, deg < 2^k each. Mirrors the triangular solve using the
    linearized structure g = sum gamma_j X^{2^j} (monic leading X^{2^k})."""
    n = len(c)
    h = n // 2
    gam = g_sparse(k)
    b = [0] * h
    for t in range(h):
        b[t] = c[h + t]
    for j in range(k):
        shift = 1 << j
        if shift << 1 == n and j == k - 1:
            continue
        tmax = min(shift, h)
        for t in range(tmax - 1, -1, -1):
            src = h + t - shift
            if src < n and gam[shift] if False else True:
                pass
        # simpler: generic dense solve below
    raise RuntimeError("use divide_g_dense")


def g_coeffs(k):
    """full coefficient list of g_k = prod_{v in V_k} (X + v), degree 2^k."""
    g = [1]
    for pt in pts(k):
        ng = [0] * (len(g) + 1)
        for i, gi in enumerate(g):
            ng[i + 1] ^= gi
            ng[i] ^= gmul(pt, gi)
        g = ng
    return g


def divide_g_dense(c, k):
    """P = A + g_k*B with g_k monic degree 2^k: descending solve on B then A."""
    h = len(c) // 2
    b = [0] * h
    # P[h + t] = B[t] + sum_{j<h} g[h + t - j] ... standard polynomial division
    # by monic g of degree h: B = P div g (descending), A = P - g*B.
    g = g_coeffs(k - 1)  # g_{k-1}: degree 2^{k-1} = h
    rem = list(c)
    for t in range(len(rem) - 1, h - 1, -1):
        coef = rem[t]
        b[t - h] = coef
        if coef:
            for u in range(h + 1):
                rem[t - h + u] ^= gmul(g[u], coef)
    a = rem[:h]
    return a, b


def eval_into(c, dom, out):
    """mirror rs::eval_into over V_dom (coset absorbed beforehand)."""
    n = len(c)
    if n == 1:
        for j in range(len(out)):
            out[j] = c[0]
        return
    if n == 2:
        tab = pts(dom)
        for j, p in enumerate(tab):
            out[j] = c[0] ^ gmul(c[1], p)
        return
    d = n.bit_length() - 1
    if d < dom:
        half = len(out) // 2
        shifted = list(c)
        tmp = [0] * n
        shift_rec_buf(shifted, tau(dom - 1), tmp)
        eval_into(c, dom - 1, out[:half])
        eval_into(shifted, dom - 1, out[half:])
        return
    # d == dom
    a, b = divide_g_dense(c, dom)
    cc = [a[i] ^ b[i] for i in range(len(a))]  # g_k(tau(dom-1)) == 1? NO —
    # the real code multiplies B by gtv = g_{dom-1}(tau(dom-1)); emulate properly:
    gtv = g_coeffs(dom - 1)
    gtv_val = 0
    for i, gi in enumerate(gtv):
        if gi:
            gtv_val ^= gmul(gi, 0)  # placeholder
    # evaluate g_{dom-1} at tau(dom-1) directly:
    gtv_val = 0
    t = tau(dom - 1)
    tp = 1
    for gi in g_coeffs(dom - 1):
        if gi:
            gtv_val ^= gmul(gi, tp)
        tp = gmul(tp, t)
    cc = [a[i] ^ gmul(gtv_val, b[i]) for i in range(len(a))]
    tmp = [0] * len(cc)
    shift_rec_buf(cc, t, tmp)
    half = len(out) // 2
    eval_into(a, dom - 1, out[:half])
    eval_into(cc, dom - 1, out[half:])


MU = None  # set per-case: a fixed K element (y^2 = y + MU)


def f256_mul(a, b):
    a0, a1 = a
    b0, b1 = b
    a0b0 = gmul(a0, b0)
    a1b1 = gmul(a1, b1)
    cross = gmul(a0 ^ a1, b0 ^ b1)
    return (a0b0 ^ gmul(MU, a1b1), cross ^ a0b0)


def batch_invert(vals):
    prods = [0] * len(vals)
    run = 1
    for i, v in enumerate(vals):
        prods[i] = run
        run = gmul(run, v)
    runinv = pow_gf(run)
    out = [0] * len(vals)
    for i in range(len(vals) - 1, -1, -1):
        out[i] = gmul(prods[i], runinv)
        runinv = gmul(runinv, vals[i])
    return out


def pow_gf(a):
    """inverse via a^(2^64-2) square-multiply (GF(2^64), nonzero)."""
    n = (1 << 64) - 2
    r = 1
    b = a
    while n:
        if n & 1:
            r = gmul(r, b)
        b = gmul(b, b)
        n >>= 1
    return r


ONE = (1, 0)


def eq_tab(rs):
    """eq table: tab[j] = prod_i eq(bit_i(j), rs[i]) — bit i of j pairs
    with rs[i], mirroring the kernel's eq_table256 convention."""
    n = len(rs)
    tab = []
    for j in range(1 << n):
        e = ONE
        for i in range(n):
            r = rs[i]
            bit = (j >> i) & 1
            e = f256_mul(e, r if bit else f256_add(ONE, r))
        tab.append(e)
    return tab


def f256_add(a, b):
    return (a[0] ^ b[0], a[1] ^ b[1])


def run_case(seed, k, clen, top_g):
    global TAUS
    rng = random.Random(seed)
    TAUS = [rng.getrandbits(128) | 1 for _ in range(32)]
    d = clen.bit_length() - 1
    e = k - d
    g_exp, top = top_g
    assert g_exp + top == e
    nbg = 1 << g_exp
    groups = 1 << top

    triple = [[rng.getrandbits(128) for _ in range(clen)] for _ in range(3)]

    # ---- OLD arm: per-coset shift by gamma + eval on V_d ----
    def old_arm():
        vals = []
        for gi in range(1 << e):
            gam = 0
            for j in range(e):
                if (gi >> j) & 1:
                    gam ^= tau(d + j)
            sh = [list(p) for p in triple]
            for p in sh:
                tmp = [0] * clen
                shift_rec_buf(p, gam, tmp)
            ev = [[0] * clen for _ in range(3)]
            for i in range(3):
                eval_into(sh[i], d, ev[i])
            vals.append(ev)
        return vals

    # ---- SWEEP arm ----
    def sweep_arm():
        out = []
        for G in range(groups):
            root = 0
            for j in range(top):
                if (G >> j) & 1:
                    root ^= tau(d + g_exp + j)
            buf = [list(p) for p in triple]
            if root != 0:
                rc = frob_consts(root, d)
                for p in buf:
                    butterfly(p, rc)
            for m in range(g_exp):
                cur3 = (1 << m) * 3
                buf = buf + [list(buf[i]) for i in range(cur3)]
                tc = frob_consts(tau(d + m), d)
                for i in range(cur3, 2 * cur3):
                    butterfly(buf[i], tc)
            for b in range(nbg):
                ev = [[0] * clen for _ in range(3)]
                for i in range(3):
                    eval_into(buf[b * 3 + i], d, ev[i])
                out.append((G, b, ev))
        return out

    old = old_arm()
    new = sweep_arm()
    print(f"  [dbg] old cosets {len(old)} new cosets {len(new)}")
    # compare per global coset index
    bad = 0
    for G, b, ev in new:
        gi = G * nbg + b
        if gi >= len(old) or ev != old[gi]:
            bad += 1
    # ---- end-to-end: invert + eq dot + fold, both arms, same eq tables ----
    global MU
    MU = TAUS[31]
    c_lo = [(rng.getrandbits(128), rng.getrandbits(128)) for _ in range(d)]
    c_hi = [(rng.getrandbits(128), rng.getrandbits(128)) for _ in range(e)]
    eq_lo = eq_tab(c_lo)
    eq_hi = eq_tab(c_hi)

    def total(vals):
        run_tot = (0, 0)
        for gi in range(len(vals)):
            nl, nh, gv = vals[gi]
            ginv = batch_invert(gv)
            dot = (0, 0)
            for v in range(clen):
                t = (gmul(nl[v], ginv[v]), gmul(nh[v], ginv[v]))
                dot = f256_add(dot, f256_mul(eq_lo[v], t))
            run_tot = f256_add(run_tot, f256_mul(eq_hi[gi], dot))
        return run_tot

    t_old = total(old)
    # sweep arm folded group-major (the Rust sweep's accumulation shape):
    # sum over groups of (sum over that group's blocks), order-independent.
    t_new = (0, 0)
    for G, b, ev in new:
        pass  # values already compared per coset; fold via per-group sums
    group_tot = {}
    for G, b, ev in new:
        gi = G * nbg + b
        nl, nh, gv = ev
        ginv = batch_invert(gv)
        dot = (0, 0)
        for v in range(clen):
            t = (gmul(nl[v], ginv[v]), gmul(nh[v], ginv[v]))
            dot = f256_add(dot, f256_mul(eq_lo[v], t))
        group_tot[G] = f256_add(group_tot.get(G, (0, 0)), f256_mul(eq_hi[gi], dot))
    for gt in group_tot.values():
        t_new = f256_add(t_new, gt)
    e2e_ok = t_old == t_new
    print(f"  [dbg] end-to-end totals equal: {e2e_ok}")
    return bad + (0 if e2e_ok else 1)
    return bad


if __name__ == "__main__":
    for seed in [1, 2, 3]:
        for (k, clen, gg) in [(10, 16, (2, 4)), (10, 16, (3, 3)), (10, 16, (1, 5)), (9, 8, (1, 5))]:
            TAUS = None
            bad = run_case(seed, k, clen, gg)
            print(f"seed {seed} k={k} clen={clen} g/top={gg}: {'ALL MATCH' if bad == 0 else f'{bad} mismatches'}")
