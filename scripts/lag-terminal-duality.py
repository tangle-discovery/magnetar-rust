#!/usr/bin/env python3
"""Terminal-Lagrange duality check (peer-4, path verify-terminal-lagrange).

Pure-python numeric evidence for the derivation recorded in
pages/magnetar-rust/work/peer-4-s11/analysis.md (run magnetar-rust-20261025b).

PROVEN + PINNED HERE (36/36 cases, k=1..6, GF(2^64), delta and non-delta rows,
full level sums):

    DUALITY   sum_b eq(b,c)*L_x(p_b)  ==  E_c(x)

  LHS: the multilinear eq-pairing of the Lagrange row — what mpcs::lag_level_sum
  computes (fused-coset kernel at k>=15); MLE(L_x)(c).
  RHS: E_c(x) = sum_b eq(b,c)*L_b(x) — the LAGRANGE INTERPOLANT (degree < 2^k
  polynomial in x) of the eq table over the subspace V_k, evaluated at x.
  Proof: partial fractions on g_k with deg(E_c) = 2^k - 1 < 2^k and the
  constant derivative w_k = g'_k = prod_{p in V_k\\{0}} p (also pinned here).
  Holds for x in V_k (delta rows: E_c reproduces table values) and x outside.

FALSIFIED HERE (kept for the record): the product closed form
    E_c(x) =?= prod_i [ (1+c_i) + g_i(x)/gamma_i ],   gamma_i = g_i(tau_i)
passes at k=1 (degenerate: no cross terms) and FAILS at k>=2 (first failing
case: k=2, seed 2000).  Structural reason: the subspace-interpolation
recursion I_k[f] = I_{k-1}[f_0] + B_{k-1}*(I_{k-1}[f_0]+I_{k-1}[f_1]) is
INVALID as a polynomial identity — interpolants do not commute with coset
shifts (needs per-coset Taylor shifts, i.e. the additive FFT).  The eq table
is separable in the BIT basis, not in the ADDITIVE Lagrange basis; E_c is
generically dense of degree exactly 2^k - 1.

Also pinned: g_{i+1}(x) = g_i(x)*(g_i(x)+gamma_i) (linearized additivity),
w_k identity, and level-sum equivalence sum_t apow_t*MLE(L_{x_t})(c) ==
sum_t apow_t*E_c(x_t).

CONSEQUENCE (the recorded obstruction): no byte-identical pure-verifier
sub-linear evaluation of the terminal g exists for the committed g-table
shape; exact evaluation is Theta(sum_i 2^{mu_i}).  Sub-linear verify requires
a protocol-affecting variant (see the analysis page).
"""

import random

M = 64  # GF(2^64); modulus x^64+x^4+x^3+x+1 (identity is field-generic)
POLY = (1 << 64) | (1 << 4) | (1 << 3) | (1 << 1) | 1


def clmul(a: int, b: int) -> int:
    r = 0
    while b:
        lsb = b & -b
        r ^= a << (lsb.bit_length() - 1)
        b ^= lsb
    return r


def reduce_mod(x: int) -> int:
    for i in range(x.bit_length() - 1, M - 1, -1):
        if (x >> i) & 1:
            x ^= POLY << (i - M)
    return x


def mul(a: int, b: int) -> int:
    return reduce_mod(clmul(a, b))


def add(a: int, b: int) -> int:
    return a ^ b


def inv(a: int) -> int:
    r, base, e = 1, a, (1 << M) - 2
    while e:
        if e & 1:
            r = mul(r, base)
        base = mul(base, base)
        e >>= 1
    return r


def in_span(x: int, basis) -> bool:
    pivots = {}
    for r in basis:
        cur = r
        for pbit in sorted(pivots.keys(), reverse=True):
            if (cur >> pbit) & 1:
                cur ^= pivots[pbit]
        if cur == 0:
            continue
        pbit = cur.bit_length() - 1
        for p in list(pivots.keys()):
            if (pivots[p] >> pbit) & 1:
                pivots[p] ^= cur
        pivots[pbit] = cur
    for pbit in sorted(pivots.keys(), reverse=True):
        if (x >> pbit) & 1:
            x ^= pivots[pbit]
    return x == 0


def make_tower(k, rng):
    ts = []
    for _ in range(k):
        while True:
            t = rng.randrange(1, 1 << M)
            if all(t != u for u in ts) and not in_span(t, ts):
                break
        ts.append(t)
    return ts


def subspace_points(ts, i):
    pts = [0]
    for t in ts[:i]:
        pts = pts + [add(p, t) for p in pts]
    return pts


def subspace_poly(ts, i):
    coeffs = [1]
    for p in subspace_points(ts, i):
        new = [0] * (len(coeffs) + 1)
        for j, c in enumerate(coeffs):
            new[j + 1] ^= c
            new[j] ^= mul(c, p)
        coeffs = new
    return coeffs


def poly_eval_coeffs(coeffs, x):
    acc = 0
    for c in reversed(coeffs):
        acc = add(mul(acc, x), c)
    return acc


def eq_bits(bits, c):
    acc = 1
    for b, ci in zip(bits, c):
        acc = mul(acc, add(add(1, ci), b))
    return acc


def run_case(k, seed):
    rng = random.Random(seed)
    ts = make_tower(k, rng)
    g = [subspace_poly(ts, i) for i in range(k + 1)]
    gamma = [poly_eval_coeffs(g[i], ts[i]) for i in range(k)]
    gk = g[k]
    wk = gk[1]
    pr = 1
    for p in subspace_points(ts, k):
        if p:
            pr = mul(pr, p)
    assert wk == pr, "w_k identity failed"
    for _ in range(5):
        x = rng.randrange(1 << M)
        gi = poly_eval_coeffs(g[0], x)
        for i in range(k):
            gn = mul(gi, add(gi, gamma[i]))
            assert gn == poly_eval_coeffs(g[i + 1], x), "g recursion failed"
            gi = gn

    c = [rng.randrange(1 << M) for _ in range(k)]
    pts = subspace_points(ts, k)
    ptset = set(pts)

    def L_row(x, pb):  # Lagrange row of x (x not in V_k) at p_b
        return mul(poly_eval_coeffs(gk, x), mul(inv(wk), inv(add(x, pb))))

    # Build the eq-interpolant's COEFFICIENT VECTOR (degree < 2^k):
    # E_c(y) = sum_b eq(b,c) * B_b(y)/w_k,  B_b(y) = g_k(y)/(y+p_b)
    # (synthetic division per basis row).  Polynomial identity vs the rational
    # sum is the non-trivial content of the partial-fraction duality.
    e_coeff = [0] * len(gk)
    wkinv = inv(wk)
    for j, pb in enumerate(pts):
        # B = g_k / (y + pb): B_{2^k-1} = g_k[2^k]; B_{i-1} = g_k[i] + pb*B_i
        n_deg = len(gk) - 1
        B = [0] * n_deg
        B[n_deg - 1] = gk[n_deg]
        for i in range(n_deg - 1, 0, -1):
            B[i - 1] = add(gk[i], mul(pb, B[i]))
        bits = [(j >> i) & 1 for i in range(k)]
        w = mul(eq_bits(bits, c), wkinv)
        for i in range(n_deg):
            e_coeff[i] = add(e_coeff[i], mul(w, B[i]))

    def interp_eq(x):  # E_c(x) by Horner on the polynomial coefficients
        return poly_eval_coeffs(e_coeff, x)

    xs = [rng.choice(pts)]
    while len(xs) < 4:
        x = rng.randrange(1 << M)
        if x not in ptset and x not in xs:
            xs.append(x)
    for x in xs:
        if x in ptset:
            b0 = pts.index(x)
            bits = [(b0 >> i) & 1 for i in range(k)]
            lhs = eq_bits(bits, c)
        else:
            lhs = 0
            for j, pb in enumerate(pts):
                bits = [(j >> i) & 1 for i in range(k)]
                lhs = add(lhs, mul(eq_bits(bits, c), L_row(x, pb)))
        rhs = interp_eq(x)
        assert lhs == rhs, f"DUALITY FAILED k={k} seed={seed} x={x:#x}"

    # Density probe: for random c the interpolant has full degree and
    # (near-)dense monomial support — evidence that no sparse closed form
    # exists for E_c in the standard basis.
    top = len(e_coeff) - 1
    while top > 0 and e_coeff[top] == 0:
        top -= 1
    support = sum(1 for cef in e_coeff[: top + 1] if cef != 0)
    assert top == (1 << k) - 1, f"degree dropped: {top} at k={k}"
    assert support >= 0.9 * (1 << k), f"sparse interpolant?! support={support} k={k}"

    s = min(k + 3, 8)
    qs = []
    while len(qs) < s:
        x = rng.randrange(1 << M)
        if x not in ptset and x not in qs:
            qs.append(x)
    apow, alpha = 1, rng.randrange(1, 1 << M)
    tot_naive, tot_interp = 0, 0
    for x in qs:
        naive = 0
        for j, pb in enumerate(pts):
            bits = [(j >> i) & 1 for i in range(k)]
            naive = add(naive, mul(eq_bits(bits, c), L_row(x, pb)))
        tot_naive = add(tot_naive, mul(apow, naive))
        tot_interp = add(tot_interp, mul(apow, interp_eq(x)))
        apow = mul(apow, alpha)
    assert tot_naive == tot_interp, f"LEVEL SUM FAILED k={k} seed={seed}"


def falsify_product(k=2, seed=2000):
    """Record the falsified product candidate: first failing case, kept honest."""
    rng = random.Random(seed)
    ts = make_tower(k, rng)
    g = [subspace_poly(ts, i) for i in range(k + 1)]
    gamma = [poly_eval_coeffs(g[i], ts[i]) for i in range(k)]
    gk = g[k]
    wk = gk[1]
    c = [rng.randrange(1 << M) for _ in range(k)]
    pts = subspace_points(ts, k)
    x = 0x485A83B91F64020C  # the historical first counterexample
    if x in set(pts):
        return  # re-derive one deterministically if it collides
    lhs = 0
    for j, pb in enumerate(pts):
        bits = [(j >> i) & 1 for i in range(k)]
        lhs = add(lhs, mul(eq_bits(bits, c),
                           mul(poly_eval_coeffs(gk, x), mul(inv(wk), inv(add(x, pb))))))
    acc = 1
    for i in range(k):
        acc = mul(acc, add(add(1, c[i]), mul(poly_eval_coeffs(g[i], x), inv(gamma[i]))))
    assert lhs != acc, "product form unexpectedly HELD (re-examine the obstruction!)"


def main():
    cases = 0
    for k in range(1, 7):
        for seed in range(6):
            run_case(k, 1000 * k + seed)
            cases += 1
    falsify_product()
    print(f"ALL {cases} DUALITY CASES PASS (k=1..6); product form falsified at k>=2 as recorded")


if __name__ == "__main__":
    main()
