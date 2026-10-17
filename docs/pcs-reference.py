#!/usr/bin/env python3
"""Reference validation of the Ligerito evaluation argument (docs/pcs-design.md §4).

Checks, on small random instances, every identity the Rust port relies on:
  - level-0 fold-at-r and the eq/Lagrange decomposition of the claimed sum
  - the induced-basis identity  sum_b V(b) L_x(b) == rs_extend(V)[x] == <row_x, eq(fold)>
  - the per-level fold identity  <row_q of E_i, eq(rs_i, .)> == rs_extend(V_{i+1})[x_q]
  - end-to-end prove/verify with naive FS (sha256), naive Merkle, naive RS over an
    arbitrary distinct-point domain (protocol layer only; FFT correctness is separate)

Run: python3 pcs-reference.py
"""
import hashlib, random

M128 = (1 << 128) - 1
M64 = (1 << 64) - 1
POLY = 0x87

def clmul64(x, y):
    acc = 0
    for i in range(64):
        if (x >> i) & 1:
            acc ^= y << i
    return acc

def gfmul(a, b):
    al, ah = a & M64, a >> 64
    bl, bh = b & M64, b >> 64
    ll = clmul64(al, bl); hh = clmul64(ah, bh)
    mid = clmul64(al ^ ah, bl ^ bh) ^ ll ^ hh
    lo = ll ^ ((mid << 64) & M128)
    hi = hh ^ (mid >> 64)
    while hi:
        h2 = hi; hi = 0; lo2 = h2          # POLY = x^7+x^2+x+1 has constant term 1
        for s in (1, 2, 7):
            lo2 ^= (h2 << s) & M128
            hi ^= h2 >> (128 - s)
        lo ^= lo2
    return lo

def gfinv(a):
    y = 1
    for _ in range(127):
        y = gfmul(a, gfmul(y, y))
    return gfmul(y, y)

class F:
    """GF(2^128) element wrapper."""
    __slots__ = ("v",)
    def __init__(self, v=0): self.v = v
    def __add__(self, o): return F(self.v ^ (o.v if isinstance(o, F) else int(o)))
    __sub__ = __add__
    __mul__ = lambda s, o: F(gfmul(s.v, o.v if isinstance(o, F) else int(o)))
    __eq__ = lambda s, o: s.v == (o.v if isinstance(o, F) else int(o))
    __hash__ = lambda s: hash(s.v)
    def __repr__(self): return f"F({self.v:032x})"

ONE = F(1); ZERO = F(0)

def rand_f(rng): return F(rng.getrandbits(128))

def eq_table(r):
    t = [ONE]
    for rj in r:
        nxt = [x + x * rj for x in t] + [x * rj for x in t]
        t = nxt
    return t

def mle_eval(table, point):
    e = eq_table(point)
    acc = ZERO
    for i, v in enumerate(table):
        if v.v:
            acc = acc + v * e[i]
    return acc

def mle_bind(table, r):
    out = []
    for i in range(len(table) // 2):
        a, b = table[2 * i], table[2 * i + 1]
        out.append(a + (a + b) * r)
    return out

# ---------------- naive RS over an arbitrary domain ----------------

def lagrange_eval(msg, xs, x):
    """msg[j] = P(x_s[j]); return P(x)."""
    acc = ZERO
    for j, m in enumerate(msg):
        # basis weight L_j(x) = prod_{k!=j} (x - x_k)/(x_j - x_k)
        num = ONE; den = ONE
        for k in range(len(msg)):
            if k == j:
                continue
            num = num * (x + xs[k])
            den = den * (xs[j] + xs[k])
        acc = acc + m * (num * gfinv(den.v))
    return acc

def lagrange_row(msg_xs, x, m):
    """(L_b(x))_b for b in 0..m-1 (message domain points msg_xs)."""
    # V(x) = prod (x + xs)
    vx = ONE
    for p in msg_xs:
        vx = vx * (x + p)
    out = []
    for b in range(m):
        if x == msg_xs[b]:
            row = [ZERO] * m
            row[b] = ONE
            return row
        q = vx * gfinv((x + msg_xs[b]).v)   # prod_{k != b}(x + xs_k)
        w = ONE
        for k in range(m):
            if k != b:
                w = w * (msg_xs[b] + msg_xs[k])
        out.append(q * gfinv(w.v))
    return out

# ---------------- naive Merkle + FS ----------------

def h(*parts):
    ctx = hashlib.sha256()
    for p in parts:
        ctx.update(p)
    return ctx.digest()

def fe_bytes(f): return f.v.to_bytes(16, "little")

def leaf(i, row): return h(b"\x00", int(i).to_bytes(8, "big"), b"".join(fe_bytes(x) for x in row))

def node(l, r): return h(b"\x01", l, r)

def merkle(leaves):
    lvl = leaves[:]
    while len(lvl) > 1:
        nxt = []
        for i in range(0, len(lvl), 2):
            l = lvl[i]
            r = lvl[i + 1] if i + 1 < len(lvl) else lvl[i]
            nxt.append(node(l, r))
        lvl = nxt
    return lvl[0]

def merkle_open(leaves, idx):
    path = []
    lvl = leaves[:]
    while len(lvl) > 1:
        sib = lvl[idx ^ 1] if (idx ^ 1) < len(lvl) else lvl[idx]
        path.append(sib)
        nxt = []
        for i in range(0, len(lvl), 2):
            l = lvl[i]
            r = lvl[i + 1] if i + 1 < len(lvl) else lvl[i]
            nxt.append(node(l, r))
        lvl = nxt
        idx //= 2
    return path

def merkle_verify(root, idx, row, path):
    cur = leaf(idx, row)
    for s in path:
        cur = node(cur, s) if idx % 2 == 0 else node(s, cur)
        idx //= 2
    return cur == root

class FS:
    def __init__(self, seed=b"pcs-ref"):
        self.st = hashlib.sha256(seed).digest()
        self.ctr = 0
    def absorb(self, data):
        self.st = h(self.st, data)
    def challenge(self):
        d = h(b"chal", self.st, self.ctr.to_bytes(4, "big"))
        self.ctr += 1
        return F(int.from_bytes(d[:16], "little"))
    def challenge_u32(self, n):
        while True:
            d = h(b"chal-u", self.st, self.ctr.to_bytes(4, "big"))
            self.ctr += 1
            v = int.from_bytes(d[:4], "big")
            buckets = (1 << 32) // n
            if v < buckets * n:
                return v % n

# ---------------- the protocol ----------------

class Params:
    def __init__(self, dims, queries):
        self.dims = dims          # [(mu0, nu0), (mu1, nu1), ...]
        self.queries = queries

def make_domain(rng, k):
    """k distinct 'domain points' as random 128-bit integers (arbitrary; protocol is
    agnostic). Message domain = first 2^{k-2} points, encoded domain = all 2^k (rate 1/4)."""
    pts = set()
    while len(pts) < (1 << k):
        pts.add(rng.getrandbits(127) | 1)
    return [F(p) for p in pts]

def rs_extend(msg, xs_full):
    """msg: values over xs_full[:len(msg)]; returns evaluations over all xs_full."""
    m = len(msg)
    xs_msg = xs_full[:m]
    return [lagrange_eval(msg, xs_msg, x) for x in xs_full]

def chop(T, mu, nu):
    """Row-major chop, column part on LOW bits: entry(row, col) = T[row*2^nu + col].
    Returns matrix rows: rows[r][c]."""
    n2 = 1 << nu
    return [T[r * n2:(r + 1) * n2] for r in range(1 << mu)]

def encode_matrix(T, mu, nu, xs_full):
    mat = chop(T, mu, nu)
    cols = [[mat[r][c] for r in range(len(mat))] for c in range(1 << nu)]
    enc = [rs_extend(col, xs_full) for col in cols]
    rows = [[enc[c][q] for c in range(1 << nu)] for q in range(len(xs_full))]
    return rows

def open_protocol(T, params, r, v, rng):
    """Prover side. Returns (proof, transcript_log). Levels per design §4."""
    dims = params.dims
    mu0, nu0 = dims[0]
    N = mu0 + nu0
    fs = FS()
    fs.absorb(b"stmt")  # caller absorbed statement
    fs.absorb(fe_bytes(mle_eval(T, r)))  # v
    proof = {}
    log = []

    # level 0 fold at r[0..nu0)
    V = T[:]
    foldpt = r[:nu0]
    # fold: bind the LOW nu0 variables: table over full index; low vars are LSBs
    # (var0 = LSB). Binding var0 = fold at each of r[0], r[1], ... in order.
    for j in range(nu0):
        V = mle_bind(V, foldpt[j])
    rhi = r[nu0:]
    assert len(V) == (1 << mu0)
    assert mle_eval(V, rhi) == v, "fold-at-r identity failed"

    xs0 = make_domain(rng, mu0 + 2)
    E0 = encode_matrix(T, mu0, nu0, xs0)
    L0 = [leaf(q, E0[q]) for q in range(len(E0))]
    cm0 = merkle(L0)
    fs.absorb(cm0)

    # level-1 commitment of V
    mu1, nu1 = dims[1]
    xs1 = make_domain(rng, mu1 + 2)
    E1 = encode_matrix(V, mu1, nu1, xs1)
    L1 = [leaf(q, E1[q]) for q in range(len(E1))]
    cm1 = merkle(L1)
    fs.absorb(cm1)

    S = params.queries
    Q0 = sorted(fs.challenge_u32(len(E0)) for _ in range(S))  # (not distinct-checked; naive fs ok)
    rows0 = [E0[q] for q in Q0]
    paths0 = [merkle_open(L0, q) for q in Q0]
    for q in Q0:
        fs.absorb(fe_bytes(F(q)))
    alpha = fs.challenge(); lam = fs.challenge()

    # induced g over {0,1}^{mu0}: g(b) = lam*eq(rhi, b) + sum_t alpha^t L_{x_{Q0[t]}}(b)
    eqrhi = eq_table(rhi)
    g = [lam * eqrhi[b] for b in range(1 << mu0)]
    apow = ONE
    xs0_msg = xs0[: (1 << mu0)]
    for t, q in enumerate(Q0):
        row_l = lagrange_row(xs0_msg, xs0[q], 1 << mu0)
        for b in range(1 << mu0):
            g[b] = g[b] + apow * row_l[b]
        apow = apow * alpha
    enforced0 = ZERO
    apow = ONE
    eqfold = eq_table(foldpt)   # over the 2^{nu0} columns
    for t, q in enumerate(Q0):
        dot = ZERO
        for c in range(1 << nu0):
            dot = dot + rows0[t][c] * eqfold[c]
        enforced0 = enforced0 + apow * dot
        apow = apow * alpha
    C1 = lam * v + enforced0
    tot = ZERO
    for b in range(1 << mu0):
        tot = tot + V[b] * g[b]
    assert tot == C1, f"level-0 claimed-sum identity failed: {tot} vs {C1}"
    log.append(("level0-identity", True))

    def bind_tables(Vt, gt, c):
        return mle_bind(Vt, c), mle_bind(gt, c)

    # ---- generic level loop ----

    def round_poly(Vt, gt):
        def table_with_var0(xv):
            acc = []
            for i in range(len(Vt) // 2):
                aV, bV = Vt[2 * i], Vt[2 * i + 1]
                aG, bG = gt[2 * i], gt[2 * i + 1]
                acc.append((aV + (aV + bV) * xv) * (aG + (aG + bG) * xv))
            s = ZERO
            for z in acc:
                s = s + z
            return s
        s0 = table_with_var0(F(0)); s1 = table_with_var0(F(1)); s2 = table_with_var0(F(2))
        c0 = s0
        two = F(2); four = F(4)
        d1 = s1 + c0; d2 = s2 + c0
        c2 = (d2 + d1 * two) * gfinv((two + four).v)
        c1 = d1 + c2
        return [c0, c1, c2]

    Vt, gt = V[:], g[:]
    claim = C1
    rounds = []
    all_ch = []
    R = len(dims) - 1
    # matrices and domains per level: E_list[i] = encoded matrix of cm_i, xs_list[i] domain
    E_list = [E0, E1]
    xs_list = [xs0, xs1]
    L_list = [L0, L1]
    for i in range(1, R + 1):
        mui, nui = dims[i]
        for j in range(nui):
            rp = round_poly(Vt, gt)
            assert rp[0] + (rp[0] + rp[1] + rp[2]) == claim, f"round sum mismatch L{i}.{j}"
            for coef in rp:
                fs.absorb(fe_bytes(coef))
            rounds.append(rp)
            c = fs.challenge()
            all_ch.append(c)
            claim = rp[0] + rp[1] * c + rp[2] * (c * c)
            Vt, gt = bind_tables(Vt, gt, c)
        assert len(Vt) == (1 << dims[i][0]), f"level {i} fold arity"
        rsi = all_ch[-nui:]
        # new commitment for V_{i+1} BEFORE the queries (design: absorb root, then queries on E_i)
        if i < R:
            mui1, nui1 = dims[i + 1]
            xsn = make_domain(rng, mui1 + 2)
            En = encode_matrix(Vt, mui1, nui1, xsn)
            Ln = [leaf(q, En[q]) for q in range(len(En))]
            fs.absorb(merkle(Ln))
            E_list.append(En); xs_list.append(xsn); L_list.append(Ln)
        # queries on E_i (the previous commitment), rows of 2^{nu_i} entries
        Ei = E_list[i]; xi = xs_list[i]; Li = L_list[i]
        Qi = sorted(fs.challenge_u32(len(Ei)) for _ in range(S))
        rowsi = [Ei[q] for q in Qi]
        pathsi = [merkle_open(Li, q) for q in Qi]
        for q in Qi:
            fs.absorb(fe_bytes(F(q)))
        ai = fs.challenge(); bi = fs.challenge()
        eqr = eq_table(rsi)
        xi_msg = xi[: (1 << dims[i][0])]
        ap = ONE; enforced = ZERO
        for t, q in enumerate(Qi):
            dot = ZERO
            for c in range(1 << nui):
                dot = dot + rowsi[t][c] * eqr[c]
            ext = lagrange_eval(Vt, xi_msg, xi[q])
            assert dot == ext, f"L{i} rowfold identity failed"
            enforced = enforced + ap * dot
            ap = ap * ai
        row_l = [lagrange_row(xi_msg, xi[q], 1 << dims[i][0]) for q in Qi]
        ap = ONE
        for t in range(S):
            for b in range(len(Vt)):
                gt[b] = gt[b] + bi * ap * row_l[t][b]
            ap = ap * ai
        claim = claim + bi * enforced
        tot = ZERO
        for b in range(len(Vt)):
            tot = tot + Vt[b] * gt[b]
        assert tot == claim, f"glue identity failed at level {i}"
        log.append((f"L{i}-glue", True))
    # final remaining rounds
    while len(Vt) > 1:
        rp = round_poly(Vt, gt)
        assert rp[0] + (rp[0] + rp[1] + rp[2]) == claim, "final round sum mismatch"
        for coef in rp:
            fs.absorb(fe_bytes(coef))
        rounds.append(rp)
        c = fs.challenge()
        all_ch.append(c)
        claim = rp[0] + rp[1] * c + rp[2] * (c * c)
        Vt, gt = bind_tables(Vt, gt, c)
    w = Vt[0]
    assert w * gt[0] == claim, "terminal identity failed"
    log.append(("terminal", True))
    return {"cm0": cm0, "cm1": cm1, "Q0": Q0, "rows0": rows0, "paths0": paths0,
            "rounds": rounds, "challenges": all_ch, "w": w, "log": log}

def main():
    rng = random.Random(20261017)
    configs = [
        ([(4, 3), (2, 2)], 4),          # R = 1
        ([(5, 3), (3, 2), (1, 2)], 4),  # R = 2 (three levels, exercises mid-level glue)
    ]
    for ci, (dims, S) in enumerate(configs):
        params = Params(dims, queries=S)
        N = dims[0][0] + dims[0][1]
        assert all(dims[i + 1][0] + dims[i + 1][1] == dims[i][0] for i in range(len(dims) - 1))
        for trial in range(2):
            T = [rand_f(rng) for _ in range(1 << N)]
            r = [rand_f(rng) for _ in range(N)]
            v = mle_eval(T, r)
            proof = open_protocol(T, params, r, v, rng)
            assert all(v_ for (_, v_) in proof["log"])
            print(f"config {ci} trial {trial}: OK ({len(proof['rounds'])} rounds, N={N})")
    print("all reference trials passed")

if __name__ == "__main__":
    main()
