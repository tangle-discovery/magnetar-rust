//! mpcs::rs — additive FFT / Reed–Solomon over the tower domains (design §2).
//!
//! Both transforms use the **g-split descent** over the subspace chain
//! V_0 ⊂ V_1 ⊂ …: write P = A + g_{k-1}·B (g the linearized vanishing
//! polynomial, division is a triangular pass with no inversions). Then
//! values(P on V_k) = values(A on V_{k-1}) ++ values(C on V_{k-1}) with
//! C = A(X+τ) + g_{k-1}(τ)·B(X+τ), because g_{k-1} is linearized and vanishes
//! on V_{k-1}. Interpolation inverts the same step: B(X+τ) is recovered from
//! C and a Taylor shift of A, so no coset evaluations are needed anywhere.
//! Cost O(2^k · k) field operations per transform (plus the O(2^k k) Taylor
//! shifts), versus O(2^k k^2)/O(4^k)-style for the earlier forms.
//!
//! Reference implementations kept for tests: the Gao–Mateer-style 4-way Taylor
//! descent (`eval_deg`) and the divide & conquer interpolation
//! (`fft_interp_dc`), the spec-sanctioned fallback (design §2).

use mfield::K;
use std::sync::OnceLock;

use crate::tower;

pub mod transpose;

// ---------------- constant multiplication ----------------

/// [verify-time] c * b for the FIXED tower constants (g_sparse correction
/// gammas, g_tau ratios): every one of them is single-bit (popcount 1),
/// so the product is a shift + POLY fold (~6 logical ops, no CLMUL) —
/// measured ~3x below the general carry-less path. Falls back to the
/// general product for any other constant (exact either way; the split
/// is per-call and value-driven, never structural).
#[inline]
pub(crate) fn cmul_const(c: K, b: K) -> K {
    if c.0.is_power_of_two() {
        b.mul_pow_x(c.0.trailing_zeros() as u32)
    } else {
        c.mul(b)
    }
}

/// The kind of a tower constant, hoisted out of correction loops so the
/// per-element work is branch-free (the per-call `cmul_const` branch is
/// data-independent per loop but costs a test per element otherwise).
#[derive(Clone, Copy, Debug)]
pub(crate) enum ConstKind {
    Zero,
    One,
    PowX(u32),
    General(K),
}

/// Classify once per correction term.
#[inline]
pub(crate) fn const_kind(c: K) -> ConstKind {
    if c.0 == 0 {
        ConstKind::Zero
    } else if c.0 == 1 {
        ConstKind::One
    } else if c.0.is_power_of_two() {
        ConstKind::PowX(c.0.trailing_zeros() as u32)
    } else {
        ConstKind::General(c)
    }
}

/// gamma * src with gamma pre-classified (branch-free inner).
#[inline]
pub(crate) fn cmul_kind(gamma: ConstKind, src: K) -> K {
    match gamma {
        ConstKind::Zero => K::ZERO,
        ConstKind::One => src,
        ConstKind::PowX(j) => src.mul_pow_x(j),
        ConstKind::General(g) => g.mul(src),
    }
}

// ---------------- coefficient shift ----------------

/// In-place coefficients of P(X + s) from coefficients of P (len = 2^ell).
/// Taylor-shift: P = Q(X^2) + X R(X^2) =>
/// P(X+s) = [Q_s + s R_s](X^2) + X [R_s](X^2) with _s = shift by s^2.
/// Shifting twice by s returns the original (involution).
/// `scratch` must be at least as long as `c`; no allocations.
pub(crate) fn poly_shift(c: &mut [K], s: K) {
    if c.len() > 1 {
        let mut tmp = vec![K::ZERO; c.len()];
        shift_inplace(c, s, &mut tmp);
    }
}

/// Allocation-free core of `poly_shift`: evens/odds are unshuffled into
/// `tmp`, both halves are shifted recursively (using `c` as their scratch,
/// which is dead after the unshuffle), then recombined into `c`.
/// [verify-time] pub(crate): the fused rational eq-fold kernel
/// (evalarg::lag_level_sum) Taylor-shifts the small N/G polynomials per
/// coset instead of materializing 2^k-sized tables.
pub(crate) fn shift_inplace(c: &mut [K], s: K, tmp: &mut [K]) {
    let n = c.len();
    debug_assert!(tmp.len() >= n);
    if n <= 1 {
        return;
    }
    shift_butterfly(c, s);
}

/// The recursive reference form of the Taylor shift (unshuffle evens/odds
/// into scratch, shift both halves by s^2, recombine c[2j] = e_j + s*o_j).
/// Kept as the semantic reference for the butterfly pin test; the engine
/// path uses the copy-free iterative form below.
#[cfg(test)]
fn shift_inplace_rec(c: &mut [K], s: K, tmp: &mut [K]) {
    let n = c.len();
    debug_assert!(tmp.len() >= n);
    if n <= 1 {
        return;
    }
    let h = n / 2;
    let s2 = s.square();
    for j in 0..h {
        tmp[j] = c[2 * j];
        tmp[h + j] = c[2 * j + 1];
    }
    let (lo, hi) = tmp.split_at_mut(h);
    let (slo, shi) = c.split_at_mut(h);
    shift_inplace_rec(lo, s2, slo);
    shift_inplace_rec(hi, s2, shi);
    for j in 0..h {
        // P(X+s) = (Q_s + s*R_s)(X^2) + X * R_s(X^2).
        let rs = tmp[h + j];
        c[2 * j] = tmp[j] + s.mul(rs);
        c[2 * j + 1] = rs;
    }
}

/// [commit-rate K1] iterative in-place Taylor shift (butterfly form).
/// Unrolling the recursion bottom-up: level `lvl` (0 = bottom, stride
/// n/2 halving up to 1) pairs `j` and `j + stride` inside every
/// `2*stride` block with the constant s^(2^{k-1-lvl}) — the child levels
/// have already absorbed the deeper Frobenius powers. Same multiplication
/// count as the recursion (n/2 per level, k levels), identical result in
/// the original order, but ZERO scratch copies: the recursive form moved
/// every element through `tmp` twice per level (~2/3 of its memory
/// traffic). Pinned bit-for-bit against `shift_inplace_rec` by
/// `shift_butterfly_matches_rec`.
fn shift_butterfly(c: &mut [K], s: K) {
    let n = c.len();
    debug_assert!(n.is_power_of_two() && n >= 2);
    let k = n.trailing_zeros() as usize;
    debug_assert!(k <= 34, "shift_butterfly supports 2^34 elements max");
    // Per-level constants, bottom first: consts[0] = s^(2^{k-1}) ... consts[k-1] = s.
    // (Iterated Frobenius squares; s.square() is the LUT pass, exact.)
    let mut consts = [K::ZERO; 35];
    consts[k - 1] = s;
    for i in (1..k).rev() {
        consts[i - 1] = consts[i].square();
    }
    let mut stride = n >> 1;
    for lvl in 0..k {
        let cst = consts[lvl];
        let two_stride = stride << 1;
        if stride >= 16 {
            // [commit-rate K2] batched butterflies: one dispatch per block,
            // two VPCLMULQDQ products per iteration inside.
            for blk in 0..(n / two_stride) {
                let base = blk * two_stride;
                let (lo, hi) = c.split_at_mut(base + stride);
                mfield::K::addmul_slice(cst, &hi[..stride], &mut lo[base..]);
            }
        } else {
            for blk in 0..(n / two_stride) {
                let base = blk * two_stride;
                for j in 0..stride {
                    let y = c[base + j + stride];
                    c[base + j] = c[base + j].add(cst.mul(y));
                }
            }
        }
        stride >>= 1;
    }
}

/// [verify-time] THREE-polynomial Taylor shift, interleaved: `c` holds
/// three independent 2^e-coefficient polynomials [P0 | P1 | P2] and each
/// is shifted by the SAME s in place. Per node the three recombination
/// multiply streams are fused into one loop (independent carry-less
/// chains — latency hiding) and s^2 is computed once; the interleaving
/// applies at EVERY recursion level (children stay in triple layout
/// [lo0 lo1 lo2 | hi0 hi1 hi2]). Field-exact: each third equals
/// `shift_inplace` on it (pinned by `shift3_matches_single`). `tmp` is
/// at least as long as `c`.
pub(crate) fn shift3_inplace(c: &mut [K], s: K, tmp: &mut [K]) {
    let n3 = c.len();
    debug_assert!(n3 % 3 == 0 && n3 > 0);
    let n = n3 / 3; // per-poly length (power of two)
    debug_assert!(tmp.len() >= n3);
    if n <= 1 {
        return;
    }
    let h = n / 2;
    let s2 = s.square();
    // Unshuffle all three polys into tmp as [lo0 lo1 lo2 | hi0 hi1 hi2].
    for p in 0..3 {
        let cp = &c[p * n..(p + 1) * n];
        for j in 0..h {
            tmp[p * h + j] = cp[2 * j];
            tmp[3 * h + p * h + j] = cp[2 * j + 1];
        }
    }
    // Children: triple-lo at tmp[..3h] (scratch c[..3h]), triple-hi at
    // tmp[3h..6h] (scratch c[3h..6h]) — disjoint, and `c` is dead until
    // the recombination pass.
    shift3_inplace(&mut tmp[..3 * h], s2, &mut c[..3 * h]);
    shift3_inplace(&mut tmp[3 * h..6 * h], s2, &mut c[3 * h..]);
    // Fused recombination: three independent s.mul streams per j.
    for j in 0..h {
        let r0 = tmp[3 * h + j];
        let r1 = tmp[4 * h + j];
        let r2 = tmp[5 * h + j];
        c[2 * j] = tmp[j] + s.mul(r0);
        c[2 * j + 1] = r0;
        c[n + 2 * j] = tmp[h + j] + s.mul(r1);
        c[n + 2 * j + 1] = r1;
        c[2 * n + 2 * j] = tmp[2 * h + j] + s.mul(r2);
        c[2 * n + 2 * j + 1] = r2;
    }
}

// ---------------- g-split subspace transforms ----------------

/// Cached (g_k(tau_k), g_k(tau_k)^{-1}) = (W_{k+1}/W_k, its inverse).
fn gtau_tables() -> &'static Vec<(K, K)> {
    static T: OnceLock<Vec<(K, K)>> = OnceLock::new();
    T.get_or_init(|| {
        (0..127u32)
            .map(|k| {
                let g = tower::w_const(k + 1).mul(tower::w_const(k).inv());
                (g, g.inv())
            })
            .collect()
    })
}

/// Split P (coefficients `c`, len 2^d, d >= 1) into (A, B) with
/// P = A + g_{d-1} * B and deg A, deg B < 2^{d-1}, writing into `a` and `b`
/// (each half as long as `c`).
///
/// g_{d-1} = sum_j gamma_j X^{2^j} is monic with leading term X^{2^{d-1}},
/// so matching the top coefficient block of P solves B by descending
/// substitution (each unknown appears once with coefficient 1), and A then
/// follows from the low block. O(2^d · d) additions/multiplications, no
/// inversions, no allocations.
pub(crate) fn divide_g_into(c: &[K], a: &mut [K], b: &mut [K]) {
    let n = c.len();
    assert!(
        n.is_power_of_two() && n >= 2,
        "divide_g needs a power-of-two length"
    );
    let d = n.trailing_zeros() as usize;
    let h = n / 2;
    debug_assert_eq!(a.len(), h);
    debug_assert_eq!(b.len(), h);
    let g = tower::g_sparse(d as u32 - 1);
    debug_assert_eq!(
        g.last().map(|&(j, _)| j + 1),
        Some(d as u32),
        "g must be monic"
    );
    // Top block: P[h + t] = B[t] (gamma = 1, j = d-1) + sum_{2^j > t}
    // gamma_j * B[h + t - 2^j] — a descending triangular solve. Split into
    // per-j passes over contiguous ranges (branch-free inner loops; the
    // correction constants are tower-fixed single-bit values).
    for t in 0..h {
        b[t] = c[h + t];
    }
    for &(j, gamma) in g {
        let je = j as usize;
        if je + 1 == d {
            continue; // leading term, already accounted
        }
        let shift = 1usize << j;
        // contributes to b[t] for t < shift (B index h + t - shift >= h).
        let tmax = shift.min(h);
        // [verify-time] per-term specialized loops: the tower's correction
        // constants are 0/1 (measured, every level), so the common loops
        // are plain XOR passes with no per-element dispatch.
        match const_kind(gamma) {
            ConstKind::Zero => {}
            ConstKind::One => {
                for t in (0..tmax).rev() {
                    b[t] = b[t] + b[h + t - shift];
                }
            }
            ConstKind::PowX(e) => {
                for t in (0..tmax).rev() {
                    b[t] = b[t] + b[h + t - shift].mul_pow_x(e);
                }
            }
            ConstKind::General(gv) => {
                for t in (0..tmax).rev() {
                    b[t] = b[t] + gv.mul(b[h + t - shift]);
                }
            }
        }
    }
    // Low block: A[i] = P[i] + sum_{2^j <= i} gamma_j * B[i - 2^j]
    // (j = d-1 never fits since 2^{d-1} = h > i).
    for i in 0..h {
        a[i] = c[i];
    }
    for &(j, gamma) in g {
        let shift = 1usize << j;
        if shift >= h {
            continue;
        }
        match const_kind(gamma) {
            ConstKind::Zero => {}
            ConstKind::One => {
                for i in shift..h {
                    a[i] = a[i] + b[i - shift];
                }
            }
            ConstKind::PowX(e) => {
                for i in shift..h {
                    a[i] = a[i] + b[i - shift].mul_pow_x(e);
                }
            }
            ConstKind::General(gv) => {
                for i in shift..h {
                    a[i] = a[i] + gv.mul(b[i - shift]);
                }
            }
        }
    }
}

/// Values of P (coefficients c, deg < 2^d with d = log2(c.len()), d <= dom)
/// over the subspace V_dom, in V-index order.
///
/// Two shapes: when the poly fills the domain (d == dom) or the job is
/// small, the sequential tree below. Otherwise the (dom - d) domain splits
/// partition V_dom into 2^(dom-d) independent cosets of V_d — leaf b
/// evaluates c(X + s_b) on V_d into out[b << d ..], with s_b the XOR of the
/// split constants tau(d + i) over set bits i of b — and the leaves are
/// chunk-parallel over disjoint output slices (identical values for any
/// thread count; the leaf shift equals the tree's composed Taylor shifts,
/// translations adding in characteristic two).
pub(crate) fn eval_subspace(c: &[K], dom: u32) -> Vec<K> {
    assert!(c.len().is_power_of_two());
    let d = c.len().trailing_zeros();
    assert!(d <= dom, "degree bound exceeds domain");
    let n = 1usize << dom;
    let mut out = vec![K::ZERO; n];
    let threads = eval_subspace_threads(c.len(), dom);
    if threads <= 1 {
        let mut scratch = vec![K::ZERO; (2 * (dom - d) as usize + 4) * c.len()];
        eval_into(c, dom, &mut out, &mut scratch);
        return out;
    }
    let leaf_len = c.len();
    let leaves = n / leaf_len;
    let taus: Vec<K> = (d..dom).map(tower::tau).collect();
    let chunk = leaves.div_ceil(threads);
    std::thread::scope(|sc| {
        for (w, out_w) in out.chunks_mut(chunk * leaf_len).enumerate() {
            let taus = &taus[..];
            sc.spawn(move || {
                let mut poly = vec![K::ZERO; leaf_len];
                let mut stmp = vec![K::ZERO; leaf_len];
                let mut scratch = vec![K::ZERO; 4 * leaf_len];
                for (leaf, o) in out_w.chunks_mut(leaf_len).enumerate() {
                    let b = w * chunk + leaf;
                    let mut s = K::ZERO;
                    for (i, &t) in taus.iter().enumerate() {
                        if (b >> i) & 1 == 1 {
                            s = s + t;
                        }
                    }
                    poly.copy_from_slice(c);
                    if b != 0 {
                        shift_inplace(&mut poly, s, &mut stmp);
                    }
                    eval_into(&poly, d, o, &mut scratch);
                }
            });
        }
    });
    out
}

/// Worker count `eval_subspace` will use for a 2^d-coefficient poly on
/// V_dom: the coset-leaf count, capped by the crate thread policy, with a
/// floor that keeps tiny jobs (spawn overhead >= leaf work) sequential.
pub(crate) fn eval_subspace_threads(c_len: usize, dom: u32) -> usize {
    let d = c_len.trailing_zeros();
    debug_assert!(d <= dom);
    let n = 1usize << dom;
    let leaves = n / c_len.max(1);
    if leaves < 8 || n < (1 << 12) {
        return 1;
    }
    crate::commit::worker_count_pub(leaves).min(leaves)
}

/// Buffer-carrying core of `eval_subspace`; writes the 2^dom values into
/// `out`, carving node-local storage from `scratch`.
/// [verify-time] pub(crate): used per coset by the fused rational eq-fold
/// kernel in evalarg (same transform, cache-resident leaf buffers).
pub(crate) fn eval_into(c: &[K], dom: u32, out: &mut [K], scratch: &mut [K]) {
    let d = c.len().trailing_zeros();
    debug_assert_eq!(out.len(), 1usize << dom);
    debug_assert_eq!(
        scratch.len() >= (2 * (dom - d) as usize + 4) * c.len(),
        true
    );
    if c.len() == 1 {
        out.fill(c[0]);
        return;
    }
    if c.len() == 2 {
        // P = c0 + c1*X over V_dom: one pass over the point table. The
        // point cache is lazy up to level 27 ([scale-memory]) — every
        // prover/verifier dom in the supported envelope hits the table
        // (the old dom <= 17 gate fell back to per-point tower::point
        // reconstruction for doms 18..27, ~20x slower in this base case).
        if dom == 1 {
            // [verify-time] V_1 = {0, 1} (tau_0 = 1): both point
            // multiplications are by 0/1 — no CLMUL at the tree's leaves.
            debug_assert_eq!(tower::tau(0), K::ONE);
            out[0] = c[0];
            out[1] = c[0].add(c[1]);
            return;
        }
        if dom <= 27 {
            let pts = pts_cached(dom);
            for (o, &p) in out.iter_mut().zip(pts.iter()) {
                *o = c[0] + c[1].mul(p);
            }
        } else {
            let n_pts = out.len();
            for (o, j) in out.iter_mut().zip(0..n_pts as u64) {
                *o = c[0] + c[1].mul(tower::point(dom, j));
            }
        }
        return;
    }
    if d < dom {
        // Pure domain split: V_dom = V_{dom-1} ++ (tau_{dom-1} + V_{dom-1});
        // the coset half is the shifted polynomial on V_{dom-1}.
        let half = out.len() / 2;
        let (lo, hi) = out.split_at_mut(half);
        let m = c.len();
        let (shifted, rest) = scratch.split_at_mut(m);
        let (stmp, rest) = rest.split_at_mut(m);
        shifted[..m].copy_from_slice(c);
        shift_inplace(shifted, tower::tau(dom - 1), stmp);
        eval_into(c, dom - 1, lo, rest);
        eval_into(shifted, dom - 1, hi, rest);
        return;
    }
    // d == dom: g-split descent.
    let tau = tower::tau(dom - 1);
    let (gtv, _) = gtau_tables()[dom as usize - 1];
    let m = c.len();
    let (buf_a, rest) = scratch.split_at_mut(m / 2);
    let (buf_b, rest) = rest.split_at_mut(m / 2);
    let (buf_cc, rest) = rest.split_at_mut(m / 2);
    let (stmp, rest) = rest.split_at_mut(m / 2);
    divide_g_into(c, buf_a, buf_b);
    // C = A(X+tau) + g_{dom-1}(tau) * B(X+tau) = (A + g*B)(X+tau) by
    // linearity — combine first, then ONE Taylor shift. The g_tau ratio
    // is tower-fixed single-bit: hoist the dispatch out of the loop.
    if gtv.0.is_power_of_two() {
        let e = gtv.0.trailing_zeros() as u32;
        for (cc, (aa, bb)) in buf_cc.iter_mut().zip(buf_a.iter().zip(buf_b.iter())) {
            *cc = *aa + bb.mul_pow_x(e);
        }
    } else {
        for (cc, bb) in buf_cc.iter_mut().zip(buf_b.iter()) {
            *cc = gtv.mul(*bb);
        }
        for (cc, aa) in buf_cc.iter_mut().zip(buf_a.iter()) {
            *cc = *cc + *aa;
        }
    }
    shift_inplace(buf_cc, tau, stmp);
    let half = out.len() / 2;
    let (lo, hi) = out.split_at_mut(half);
    eval_into(buf_a, dom - 1, lo, rest);
    eval_into(buf_cc, dom - 1, hi, rest);
}

/// [commit-rate K4] Evaluate P (coefficients `c`, len 2^d, d <= dom) at
/// ONLY the target domain points {point(dom, q) : q in `targets`}: a pruned
/// descent of `eval_into` with identical values on the live paths (dead
/// subtrees are never computed, and a target's value depends only on its
/// own path). `targets` must be sorted ascending and deduped, every
/// q < 2^dom; `vals[i]` receives P(point(dom, targets[i])). `scratch` uses
/// the same `(2*(dom - d) + 4) * c.len()` budget as `eval_into`.
///
/// Cost shape (why this exists): the open leg's virtual rows currently run
/// a FULL rate-1/8 extension per column to answer 149 queries. This walk
/// keeps the head levels that contain targets and prunes everything else:
/// at mu=19/dom=22 with 149 spread targets the model is ~2.2x fewer muls
/// than the full eval, and every kernel win (K1/K2) applies underneath.
pub(crate) fn eval_positions(
    c: &[K],
    dom: u32,
    targets: &[usize],
    vals: &mut [K],
    scratch: &mut [K],
) {
    debug_assert!(c.len().is_power_of_two());
    let d = c.len().trailing_zeros();
    debug_assert!(d <= dom);
    debug_assert_eq!(vals.len(), targets.len());
    // Split targets by bit (dom-1): lo keeps it 0, hi (with the bit) maps
    // to child index q - 2^(dom-1). Sorted input => a partition point.
    let half = 1usize << (dom - 1);
    let pp = targets.partition_point(|&q| q < half);
    let (lo_t, hi_t) = targets.split_at(pp);
    let (lo_v, hi_v) = vals.split_at_mut(pp);
    if c.len() == 1 {
        lo_v.fill(c[0]);
        hi_v.fill(c[0]);
        return;
    }
    if c.len() == 2 {
        // P = c0 + c1*X: one point product per target.
        if dom <= 27 {
            let pts = pts_cached(dom);
            for (i, &q) in lo_t.iter().enumerate() {
                lo_v[i] = c[0].add(c[1].mul(pts[q]));
            }
            for (i, &q) in hi_t.iter().enumerate() {
                hi_v[i] = c[0].add(c[1].mul(pts[q]));
            }
        } else {
            for (i, &q) in lo_t.iter().enumerate() {
                lo_v[i] = c[0].add(c[1].mul(tower::point(dom, q as u64)));
            }
            for (i, &q) in hi_t.iter().enumerate() {
                hi_v[i] = c[0].add(c[1].mul(tower::point(dom, q as u64)));
            }
        }
        return;
    }
    if d < dom {
        // Pure domain split: the coset half evaluates the Taylor shift of
        // the SAME poly by tau(dom-1).
        let m = c.len();
        let (shifted, rest) = scratch.split_at_mut(m);
        let (stmp, rest) = rest.split_at_mut(m);
        shifted.copy_from_slice(c);
        shift_inplace(shifted, tower::tau(dom - 1), stmp);
        let hi_mapped: Vec<usize> = hi_t.iter().map(|&q| q - half).collect();
        if !lo_t.is_empty() {
            eval_positions(c, dom - 1, lo_t, lo_v, rest);
        }
        if !hi_t.is_empty() {
            eval_positions(shifted, dom - 1, &hi_mapped, hi_v, rest);
        }
        return;
    }
    // d == dom: g-split descent (same node structure as eval_into). BOTH
    // split kinds partition outputs by bit (dom-1), so the hi child's
    // targets are re-based by `half` exactly as in the domain split.
    let tau = tower::tau(dom - 1);
    let (gtv, _) = gtau_tables()[dom as usize - 1];
    let m = c.len();
    let (buf_a, rest) = scratch.split_at_mut(m / 2);
    let (buf_b, rest) = rest.split_at_mut(m / 2);
    let (buf_cc, rest) = rest.split_at_mut(m / 2);
    let (stmp, rest) = rest.split_at_mut(m / 2);
    divide_g_into(c, buf_a, buf_b);
    if gtv.0.is_power_of_two() {
        let e = gtv.0.trailing_zeros() as u32;
        for (cc, (aa, bb)) in buf_cc.iter_mut().zip(buf_a.iter().zip(buf_b.iter())) {
            *cc = *aa + bb.mul_pow_x(e);
        }
    } else {
        for (cc, bb) in buf_cc.iter_mut().zip(buf_b.iter()) {
            *cc = gtv.mul(*bb);
        }
        for (cc, aa) in buf_cc.iter_mut().zip(buf_a.iter()) {
            *cc = *cc + *aa;
        }
    }
    shift_inplace(buf_cc, tau, stmp);
    if !lo_t.is_empty() {
        eval_positions(buf_a, dom - 1, lo_t, lo_v, rest);
    }
    if !hi_t.is_empty() {
        let hi_mapped: Vec<usize> = hi_t.iter().map(|&q| q - half).collect();
        eval_positions(buf_cc, dom - 1, &hi_mapped, hi_v, rest);
    }
}

// ---------------- twisted pruned multi-point eval (commit-residue) ----------------
//
// The descent form of the twist-invariant butterfly's lemmas (derivation
// + hand checks: pages/magnetar-rust/work/prove-rate/commit-residue/
// 02-twisteval.md). Evaluates the level-mu TENSOR polynomial
// P = sum_b c_b prod_{i in bits(b)} g_i (the message IS the coefficient
// array) at ONLY the target domain points {point(dom, q) : q in
// `targets`}, with NO Taylor shifts, NO tensor->monomial staging and NO
// scratch: the DFS works in place on the (mutated) coefficient buffer.
//
// Key identity (Lemmas T1-T3 on the page): at a trie node about to fold
// level j (coefficient halves lo/hi of a level-(j+1) tensor poly, all
// its targets sharing the codeword-position bits above j), the fold
// constant is lambda = g_j(sum_{m in bits(q), m > j} tau_m) =
// gt_w(targets[0] >> (j+1), gt_chain(j)) — the SAME twiddle table the
// extend butterfly walks — and the child pair transform is exactly the
// butterfly's: t = lo + lambda*hi into the low half, then
// hi = t + sks_j*hi into the high half (sks_j single-bit at every
// level 0..23, pinned). The e = dom - mu domain levels never shift
// anything: the coset identity rides the twiddle for free.

/// [commit-residue twist-eval] Twisted pruned multi-point evaluation of
/// the TENSOR polynomial with coefficients `c` (len 2^mu, read-only) at
/// `targets` (sorted ascending, deduped, every q < 2^dom, mu <= dom);
/// `vals[i]` receives P(point(dom, targets[i])). `work` (len 2^mu) is
/// the descent's scratch: at most one copy of `c` per V_mu-coset that
/// holds targets (<= min(|targets|, 2^(dom-mu)) copies total — 8 at the
/// engine's rate 1/8). Values identical to
/// tensor_basis_into + eval_positions (pinned by
/// `eval_positions_twisted_matches_eval_positions`), which is what the
/// Tensor arm of `virtual_rows` ran before this kernel.
pub(crate) fn eval_positions_twisted(
    c: &[K],
    work: &mut [K],
    dom: u32,
    targets: &[usize],
    vals: &mut [K],
) {
    debug_assert!(c.len().is_power_of_two());
    let mu = c.len().trailing_zeros();
    debug_assert!(mu <= dom);
    debug_assert_eq!(work.len(), c.len());
    debug_assert_eq!(vals.len(), targets.len());
    if c.len() == 1 || targets.is_empty() {
        let v = c.first().copied().unwrap_or(K::ZERO);
        vals.fill(v);
        return;
    }
    twist_domain(c, work, dom, mu, targets, vals);
}

/// Domain levels (bits dom-1 .. mu): pure target partitioning, no
/// transforms, no re-basing — the coset identity enters the descent
/// through the twiddle (Lemma T3). `ell` counts the still-unsplit top
/// bits (entry ell = dom; the split at a node is by bit ell-1; a leaf
/// has ell = mu). At a V_mu-coset leaf the coefficient DFS restarts
/// from a pristine copy of `c`.
fn twist_domain(c: &[K], work: &mut [K], ell: u32, mu: u32, targets: &[usize], vals: &mut [K]) {
    if targets.is_empty() {
        return;
    }
    if ell == mu {
        work.copy_from_slice(c);
        twist_descend(work, mu - 1, targets, vals);
        return;
    }
    let pp = targets.partition_point(|&q| (q >> (ell - 1)) & 1 == 0);
    let (lo_t, hi_t) = targets.split_at(pp);
    let (lo_v, hi_v) = vals.split_at_mut(pp);
    twist_domain(c, work, ell - 1, mu, lo_t, lo_v);
    twist_domain(c, work, ell - 1, mu, hi_t, hi_v);
}

/// DFS core of the coefficient levels: `c` (len 2^(j+1)) holds the
/// coefficients of the live level-(j+1) tensor polynomial; `targets`
/// (sorted, ALL sharing the position bits above j — the domain
/// recursion above guarantees it at the entry, the bit-j split below
/// maintains it) selects the live paths; `vals` is the parallel output
/// slice.
fn twist_descend(c: &mut [K], j: u32, targets: &[usize], vals: &mut [K]) {
    debug_assert_eq!(c.len(), 1usize << (j + 1));
    debug_assert_eq!(vals.len(), targets.len());
    if targets.is_empty() {
        return;
    }
    // The node's common twiddle: all targets share bits > j.
    let chain = gt_chain(j);
    let h = targets[0] >> (j + 1);
    let lambda = gt_w(h, chain);
    let sks = sks_consts()[j as usize];
    let stride = 1usize << j;
    // Split targets by bit j (sorted input => partition point).
    let pp = targets.partition_point(|&q| (q >> j) & 1 == 0);
    let (lo_t, hi_t) = targets.split_at(pp);
    let (lo_v, hi_v) = vals.split_at_mut(pp);
    let (lo, hi) = c.split_at_mut(stride);
    let kind = const_kind(sks);
    // t = lo + lambda*hi into the low half ALWAYS when lambda != 0 (the
    // low half is the t-scratch the hi tail reads even when the lo
    // child itself is dead; it is simply not recursed into then).
    if lambda.0 != 0 {
        K::addmul_slice(lambda, hi, lo);
    }
    if !hi_t.is_empty() {
        // hi child = t + sks_j*hi (rides the single-bit tail).
        match kind {
            ConstKind::PowX(e) => {
                for (h_i, l_i) in hi.iter_mut().zip(lo.iter()) {
                    *h_i = h_i.mul_pow_x(e) + *l_i;
                }
            }
            ConstKind::One => {
                for (h_i, l_i) in hi.iter_mut().zip(lo.iter()) {
                    *h_i = *h_i + *l_i;
                }
            }
            ConstKind::Zero => {
                for (h_i, l_i) in hi.iter_mut().zip(lo.iter()) {
                    *h_i = *l_i;
                }
            }
            ConstKind::General(g) => {
                for (h_i, l_i) in hi.iter_mut().zip(lo.iter()) {
                    *h_i = g.mul(*h_i) + *l_i;
                }
            }
        }
    }
    if j == 0 {
        // c = c_0 + c_1*g_0: the transform above wrote P at both points
        // into the two size-1 halves.
        if !lo_t.is_empty() {
            lo_v.fill(lo[0]);
        }
        if !hi_t.is_empty() {
            hi_v.fill(hi[0]);
        }
        return;
    }
    if !lo_t.is_empty() {
        twist_descend(lo, j - 1, lo_t, lo_v);
    }
    if !hi_t.is_empty() {
        twist_descend(hi, j - 1, hi_t, hi_v);
    }
}

/// Exact general-mul count of `eval_positions_twisted` at shape
/// (mu, dom, targets): the same trie the kernel walks (domain levels
/// free; per live coefficient node 2^j muls unless lambda = 0; the hi
/// fold rides the single-bit sks tail). With ALL 2^dom targets this
/// equals `tensor_butterfly_mul_count(mu, dom - mu)` (pinned).
pub(crate) fn twist_eval_mul_count(mu: u32, dom: u32, targets: &[usize]) -> u64 {
    if mu == 0 || targets.is_empty() {
        return 0;
    }
    fn domain(ell: u32, mu: u32, ts: &[usize], acc: &mut u64) {
        if ts.is_empty() {
            return;
        }
        if ell == mu {
            coef(mu - 1, ts, acc);
            return;
        }
        let pp = ts.partition_point(|&q| (q >> (ell - 1)) & 1 == 0);
        domain(ell - 1, mu, &ts[..pp], acc);
        domain(ell - 1, mu, &ts[pp..], acc);
    }
    fn coef(j: u32, ts: &[usize], acc: &mut u64) {
        if ts.is_empty() {
            return;
        }
        let chain = gt_chain(j);
        let h = ts[0] >> (j + 1);
        if gt_w(h, chain).0 != 0 {
            *acc += 1u64 << j;
        }
        if j == 0 {
            return;
        }
        let pp = ts.partition_point(|&q| (q >> j) & 1 == 0);
        coef(j - 1, &ts[..pp], acc);
        coef(j - 1, &ts[pp..], acc);
    }
    let mut total = 0u64;
    domain(dom, mu, targets, &mut total);
    total
}

/// [verify-time] THREE-polynomial additive-FFT eval over the COSET
/// `coset + V_dom`, interleaved: `c` holds [P0 | P1 | P2] (each of 2^d <=
/// 2^dom coefficients, immutable), writing each poly's 2^dom values into
/// `o0`, `o1`, `o2` in V-index order — element-for-element identical to
/// Taylor-shifting the triple by `coset` and running three `eval_into`
/// calls (pinned by `eval3_matches_single`). A nonzero coset is absorbed
/// by ONE interleaved triple Taylor shift at entry (the g-split needs the
/// translated polynomial; the m <= 2 bases instead fold the coset into
/// their point products, two muls per poly pair at dom = 1). Interleaving: the d==dom g-split node fuses the
/// three g_tau combines and the three per-node Taylor shifts (ONE
/// `shift3_inplace` on the CC block), and the base cases run the three
/// point-multiplications in one loop — three independent carry-less chains
/// per iteration throughout. `scratch` >= (2*(dom - d) + 4) * c.len() (the
/// same bound as `eval_into` with the triple length).
pub(crate) fn eval3_into(
    c: &[K],
    dom: u32,
    coset: K,
    o0: &mut [K],
    o1: &mut [K],
    o2: &mut [K],
    scratch: &mut [K],
) {
    let n3 = c.len();
    debug_assert!(n3 % 3 == 0 && n3 > 0);
    let m = n3 / 3; // per-poly coefficient count (power of two)
    let d = m.trailing_zeros();
    debug_assert_eq!(o0.len(), 1usize << dom);
    debug_assert_eq!(o1.len(), 1usize << dom);
    debug_assert_eq!(o2.len(), 1usize << dom);
    let need = (2 * (dom - d) as usize + 4) * n3 + if coset.0 != 0 && m > 2 { 2 * n3 } else { 0 };
    debug_assert!(scratch.len() >= need);
    // Absorb a nonzero coset ONCE here: the g-split descent needs the
    // translated polynomial (g(X + gamma) != g(X), so the offset cannot
    // ride pending through a split). The m <= 2 bases take the coset
    // directly (one point product each, cheaper than a shift).
    if m > 2 && coset.0 != 0 {
        let (shifted, rest) = scratch.split_at_mut(n3);
        let (stmp, rest) = rest.split_at_mut(n3);
        shifted.copy_from_slice(c);
        shift3_inplace(shifted, coset, stmp);
        return eval3_into(shifted, dom, K::ZERO, o0, o1, o2, rest);
    }
    if m == 1 {
        o0.fill(c[0]);
        o1.fill(c[m]);
        o2.fill(c[2 * m]);
        return;
    }
    if m == 2 {
        if dom == 1 {
            // coset + V_1 = {coset, coset + 1}: one point product per poly,
            // the second output reuses it.
            o0[0] = c[0] + c[1].mul(coset);
            o0[1] = o0[0] + c[1];
            o1[0] = c[m] + c[m + 1].mul(coset);
            o1[1] = o1[0] + c[m + 1];
            o2[0] = c[2 * m] + c[2 * m + 1].mul(coset);
            o2[1] = o2[0] + c[2 * m + 1];
            return;
        }
        if dom <= 27 {
            let pts = pts_cached(dom);
            for (j, &p) in pts.iter().enumerate() {
                let q = coset + p;
                o0[j] = c[0] + c[1].mul(q);
                o1[j] = c[m] + c[m + 1].mul(q);
                o2[j] = c[2 * m] + c[2 * m + 1].mul(q);
            }
        } else {
            let n_pts = 1usize << dom;
            for j in 0..n_pts {
                let q = coset + tower::point(dom, j as u64);
                o0[j] = c[0] + c[1].mul(q);
                o1[j] = c[m] + c[m + 1].mul(q);
                o2[j] = c[2 * m] + c[2 * m + 1].mul(q);
            }
        }
        return;
    }
    if d < dom {
        // Pure domain split: the coset half absorbs (coset + tau) into ONE
        // triple shift; the low half keeps riding the offset.
        let half = o0.len() / 2;
        let (shifted, rest) = scratch.split_at_mut(n3);
        let (stmp, rest) = rest.split_at_mut(n3);
        shifted.copy_from_slice(c);
        shift3_inplace(shifted, tower::tau(dom - 1), stmp);
        eval3_into(
            c,
            dom - 1,
            K::ZERO,
            &mut o0[..half],
            &mut o1[..half],
            &mut o2[..half],
            rest,
        );
        eval3_into(
            shifted,
            dom - 1,
            K::ZERO,
            &mut o0[half..],
            &mut o1[half..],
            &mut o2[half..],
            rest,
        );
        return;
    }
    // d == dom: g-split descent on the triple (coset already absorbed).
    let tau = tower::tau(dom - 1);
    let (gtv, _) = gtau_tables()[dom as usize - 1];
    let h = m / 2;
    // Layout: [a0 a1 a2 b0 b1 b2 cc0 cc1 cc2 st0 st1 st2], each third h.
    let (ablk, rest) = scratch.split_at_mut(3 * h);
    let (bblk, rest) = rest.split_at_mut(3 * h);
    let (cblk, rest) = rest.split_at_mut(3 * h);
    let (stmp, rest) = rest.split_at_mut(3 * h);
    for p in 0..3 {
        divide_g_into(
            &c[p * m..(p + 1) * m],
            &mut ablk[p * h..(p + 1) * h],
            &mut bblk[p * h..(p + 1) * h],
        );
    }
    // C_p = A_p + gtv * B_p, one fused pass (single-bit constant, hoisted).
    if gtv.0.is_power_of_two() {
        let e = gtv.0.trailing_zeros() as u32;
        for j in 0..(3 * h) {
            cblk[j] = ablk[j] + bblk[j].mul_pow_x(e);
        }
    } else {
        for j in 0..(3 * h) {
            cblk[j] = ablk[j] + gtv.mul(bblk[j]);
        }
    }
    shift3_inplace(cblk, tau, stmp);
    let half = o0.len() / 2;
    eval3_into(
        ablk,
        dom - 1,
        K::ZERO,
        &mut o0[..half],
        &mut o1[..half],
        &mut o2[..half],
        rest,
    );
    eval3_into(
        cblk,
        dom - 1,
        K::ZERO,
        &mut o0[half..],
        &mut o1[half..],
        &mut o2[half..],
        rest,
    );
}

/// Coefficients of the unique poly of deg < 2^k taking values `vals` over
/// V_k — the inverse of `eval_subspace(vals.len() bits, k)`.
pub(crate) fn interp_subspace(vals: &[K]) -> Vec<K> {
    assert!(
        vals.len().is_power_of_two(),
        "value count must be a power of two"
    );
    let mut out = vals.to_vec();
    if out.len() > 1 {
        // scratch: at + shift tmp at the widest level, halving down: 2n bound.
        let mut scratch = vec![K::ZERO; 2 * out.len()];
        interp_into(vals, &mut out, &mut scratch);
    }
    out
}

/// Buffer-carrying core of `interp_subspace`: coeffs into `out` (same length
/// as `vals`). Allocation-free: node-local storage comes from `scratch`
/// (>= 2*vals.len()).
pub(crate) fn interp_into(vals: &[K], out: &mut [K], scratch: &mut [K]) {
    let n = vals.len();
    debug_assert_eq!(out.len(), n);
    if n == 1 {
        out[0] = vals[0];
        return;
    }
    if n == 2 {
        // P(X) = v0 + (v0+v1) X over V_1 = {0, 1}.
        out[0] = vals[0];
        out[1] = vals[0] + vals[1];
        return;
    }
    let d = n.trailing_zeros();
    let h = n / 2;
    let tau = tower::tau(d - 1);
    let (_, ginv) = gtau_tables()[d as usize - 1];
    let (out_lo, out_hi) = out.split_at_mut(h);
    interp_into(&vals[..h], out_lo, scratch);
    interp_into(&vals[h..], out_hi, scratch);
    // B(X) = S((C + S(A)) * ginv) = (A + S(C)) * ginv, using S(S(.)) = id
    // (shift involution): ONE shift per node, of the right child.
    let (tmp, _) = scratch.split_at_mut(h);
    shift_inplace(out_hi, tau, tmp);
    for (b, a) in out_hi.iter_mut().zip(out_lo.iter()) {
        *b = cmul_const(ginv, *b + *a);
    }
    // P = A + g_{d-1} * B: scatter the shifted copies of B. B lives in
    // out_hi and the scatter writes into that range, so take a copy first
    // and zero the top half (the scatter accumulates onto zeros).
    let (bt, _) = scratch.split_at_mut(h);
    bt.copy_from_slice(out_hi);
    for x in out_hi.iter_mut() {
        *x = K::ZERO;
    }
    for &(j, gamma) in tower::g_sparse(d - 1) {
        let base = 1usize << j;
        match const_kind(gamma) {
            ConstKind::Zero => {}
            ConstKind::One => {
                for t in 0..h {
                    out[base + t] = out[base + t] + bt[t];
                }
            }
            ConstKind::PowX(e) => {
                for t in 0..h {
                    out[base + t] = out[base + t] + bt[t].mul_pow_x(e);
                }
            }
            ConstKind::General(gv) => {
                for t in 0..h {
                    out[base + t] = out[base + t] + gv.mul(bt[t]);
                }
            }
        }
    }
}

// ---------------- forward transform ----------------

fn pi_cached(k: u32) -> &'static [u32] {
    static PI: OnceLock<Vec<Vec<u32>>> = OnceLock::new();
    let all = PI.get_or_init(|| (0..=17u32).map(tower::pi).collect());
    &all[k as usize]
}

/// Values of P (coefficients `c`, deg < 2^ell where ell = log2(c.len())) on the
/// coset a + V_ell, in V-index order: out[j] = P(a + point(ell, j)).
pub(crate) fn eval_coset(c: &[K], a: K) -> Vec<K> {
    eval_deg(c, a, c.len().trailing_zeros())
}

/// Tail cutoff: below this remaining degree the descent switches to direct
/// sparse evaluation against cached per-domain power tables (the coset offset
/// dissolves into the submask coefficient combination).
const TAIL_D: u32 = 8;

/// Cached tables T_u[j] = point(dom, j)^u for u < 2^d, per (dom, d) pair.
fn tail_tables(dom: u32, d: u32) -> std::sync::Arc<Vec<Vec<K>>> {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    static TAILS: OnceLock<Mutex<HashMap<u64, Arc<Vec<Vec<K>>>>>> = OnceLock::new();
    let lock = TAILS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = lock.lock().unwrap();
    let key = ((dom as u64) << 32) | d as u64;
    if let Some(t) = guard.get(&key) {
        return t.clone();
    }
    let m = 1usize << dom;
    let nu = 1usize << d;
    let pts = tower::points(dom);
    let mut tabs: Vec<Vec<K>> = vec![Vec::new(); nu];
    tabs[0] = vec![K::ONE; m];
    // Frobenius iterates for the power-of-two indices.
    let mut cur = pts.clone();
    let mut b = 1usize;
    while b < nu {
        tabs[b] = cur.clone();
        if 2 * b < nu {
            for v in cur.iter_mut() {
                *v = v.square();
            }
        }
        b <<= 1;
    }
    // Fill the rest by pointwise products with the lowest set bit part.
    for u in 1..nu {
        if u.is_power_of_two() {
            continue;
        }
        let low = u & u.wrapping_neg();
        let base = tabs[u - low].clone();
        let tl = &tabs[low];
        tabs[u] = base.iter().zip(tl.iter()).map(|(x, y)| x.mul(*y)).collect();
    }
    let arc = Arc::new(tabs);
    guard.insert(key, arc.clone());
    arc
}

/// Values of P (coeffs `c`, deg < 2^d, d = log2(c.len()) <= dom) on the coset
/// a + V_dom in V-index order.
fn eval_deg(c: &[K], a: K, dom: u32) -> Vec<K> {
    assert!(c.len().is_power_of_two());
    let d = c.len().trailing_zeros();
    assert!(d <= dom, "degree bound exceeds domain");
    let n = 1usize << dom;
    if d == 0 {
        return vec![c[0]; n];
    }
    if d <= TAIL_D && dom <= TAIL_D + 2 {
        // Sparse tail: (a + p)^w = sum_{u subseteq w} a^{w^u} p^u (char 2).
        let tabs = tail_tables(dom, d);
        let mut cc = vec![K::ZERO; c.len()];
        // powers of a
        let mut apow = vec![K::ZERO; c.len()];
        apow[0] = K::ONE;
        for e in 1..c.len() {
            apow[e] = apow[e - 1].mul(a);
        }
        for (w, &cw) in c.iter().enumerate() {
            if cw.is_zero() {
                continue;
            }
            let mut u = w;
            loop {
                // submask u of w: iterate submasks of w, including w and 0
                cc[u] = cc[u] + cw.mul(apow[w ^ u]);
                if u == 0 {
                    break;
                }
                u = (u - 1) & w;
            }
        }
        let mut out = vec![K::ZERO; n];
        for (u, &cu) in cc.iter().enumerate() {
            if cu.is_zero() {
                continue;
            }
            let t = &tabs[u];
            for j in 0..n {
                out[j] = out[j] + cu.mul(t[j]);
            }
        }
        return out;
    }
    let h = c.len() / 2;
    let w = tower::tau(dom - 1);
    // Taylor split: P(X) = Q(X^2) + X R(X^2).
    let e: Vec<K> = (0..h).map(|j| c[2 * j]).collect();
    let o: Vec<K> = (0..h).map(|j| c[2 * j + 1]).collect();
    let a2 = a.square();
    let aw = a + w;
    let aw2 = aw.square();
    let q = eval_deg(&e, a2, dom - 1); // Q at a^2 + V_{dom-1}
    let r = eval_deg(&o, a2, dom - 1); // R at a^2 + V_{dom-1}
    let q2 = eval_deg(&e, aw2, dom - 1); // Q at (a+w)^2 + V_{dom-1}
    let r2 = eval_deg(&o, aw2, dom - 1); // R at (a+w)^2 + V_{dom-1}
    let pi = pi_cached(dom - 1);
    let pts = tower::points(dom - 1);
    let mut out = vec![K::ZERO; n];
    for i in 0..n / 2 {
        let p = pi[i] as usize;
        let u = pts[i];
        // value at a + u: (a+u)^2 = a^2 + u^2, u^2 = point(dom-1, pi[i])
        out[i] = q[p] + (a + u).mul(r[p]);
        // value at (a + w) + u: ((a+w)+u)^2 = (a+w)^2 + u^2
        out[n / 2 + i] = q2[p] + (aw + u).mul(r2[p]);
    }
    out
}

/// Evaluations of P over D_out = V_{out_k}, out[j] = P(point(out_k, j)).
/// `coeffs` holds the low coefficients (padded with zeros as needed); the
/// meaningful contract is deg P < 2^{out_k} (higher terms, if present in the
/// slice, are truncated — callers must not rely on them).
pub fn fft_eval(coeffs: &[K], in_deg_bound: u32, out_k: u32) -> Vec<K> {
    assert!(out_k <= 17, "fft_eval supports out_k <= 17");
    assert!(
        (coeffs.len() as u64) <= 1u64 << in_deg_bound,
        "coeffs exceed in_deg_bound"
    );
    let n = 1usize << out_k;
    let take = coeffs.len().min(n);
    eval_subspace(&coeffs[..take], out_k)
}

// ---------------- interpolation (D&C reference) ----------------

/// Reference divide & conquer interpolation (design §2 fallback), O(2^k k^2).
/// Kept for cross-checking `fft_interp` (now the g-split inverse).
#[cfg(test)]
mod bench_ext {
    use super::*;

    #[test]
    fn bench_extend_mu20_e3() {
        if std::env::var("MAGNETAR_BENCH_EXT").is_err() {
            return;
        }
        let mu = 20usize;
        let n = 1usize << mu;
        let mut seed = 0xBEEFu64;
        let msg: Vec<K> = (0..n)
            .map(|_| {
                seed = seed.wrapping_mul(0x9E3779B97F4A7C15).wrapping_add(1);
                K(seed as u128 | ((seed >> 32) as u128) << 64)
            })
            .collect();
        let lir = 3u32;
        let mut interp_buf = vec![K::ZERO; n];
        let mut interp_scratch = vec![K::ZERO; 2 * n];
        let t0 = std::time::Instant::now();
        interp_into(&msg, &mut interp_buf, &mut interp_scratch);
        let t_interp = t0.elapsed();
        let mut out = vec![K::ZERO; n << lir];
        let mut eval_scratch = vec![K::ZERO; (2 * lir as usize + 4) * n];
        let t1 = std::time::Instant::now();
        eval_into(&interp_buf, mu as u32 + lir, &mut out, &mut eval_scratch);
        let t_eval = t1.elapsed();
        let t2 = std::time::Instant::now();
        let mut cw = vec![K::ZERO; n << lir];
        let (mut ib, mut is, mut es) = (
            vec![K::ZERO; n],
            vec![K::ZERO; 2 * n],
            vec![K::ZERO; (2 * lir as usize + 4) * n],
        );
        rs_extend_rate_into(
            &msg,
            lir,
            PcsBasis::Tensor,
            &mut cw,
            &mut ib,
            &mut is,
            &mut es,
        );
        let t_full = t2.elapsed();
        eprintln!(
            "BENCH_EXT mu={mu} e={lir}: interp {:0.2}s eval {:0.2}s full {:0.2}s",
            t_interp.as_secs_f64(),
            t_eval.as_secs_f64(),
            t_full.as_secs_f64()
        );
        // raw mul throughput
        let nmul = 1usize << 22;
        let xs: Vec<K> = (0..nmul)
            .map(|i| K((i as u128).wrapping_mul(0x9E3779B97F4A7C15) | 1))
            .collect();
        let ys: Vec<K> = (0..nmul)
            .map(|i| K(((i as u128) ^ 0x1234_5678_9abc_def0) | 2))
            .collect();
        let mut acc = K::ZERO;
        let t3 = std::time::Instant::now();
        for i in 0..nmul {
            acc = acc.add(xs[i].mul(ys[i]));
        }
        eprintln!(
            "BENCH_MUL {nmul} muls in {:0.3}s -> {:0.1} ns/mul (acc {:016x})",
            t3.elapsed().as_secs_f64(),
            t3.elapsed().as_secs_f64() / nmul as f64 * 1e9,
            acc.0 as u64
        );
    }
}

#[cfg(test)]
pub(crate) fn fft_interp_dc(vals: &[K]) -> Vec<K> {
    let n = vals.len();
    assert!(n.is_power_of_two(), "value count must be a power of two");
    let k = n.trailing_zeros();
    if k == 0 {
        return vec![vals[0]];
    }
    let h = n / 2;
    let w = tower::tau(k - 1);
    let a = fft_interp_dc(&vals[..h]); // A: values on V_{k-1} = low half
    let a_cos = eval_coset(&a, w); // A on the coset w + V_{k-1}
    let g = tower::g_eval(k - 1, w); // = W_k / W_{k-1}, nonzero
    let ginv = g.inv();
    let dvals: Vec<K> = (0..h).map(|i| (vals[h + i] + a_cos[i]).mul(ginv)).collect();
    let d_hat = fft_interp_dc(&dvals); // coeffs of D(X + w)
    let mut d = d_hat;
    poly_shift(&mut d, w); // coeffs of D (involution)
                           // P = A + g_{k-1} * D with g_{k-1} linearized (sparse).
    let mut out = vec![K::ZERO; n];
    out[..h].copy_from_slice(&a);
    for &(j, gamma) in tower::g_sparse(k - 1) {
        let base = 1usize << j;
        for t in 0..h {
            out[base + t] = out[base + t] + gamma.mul(d[t]);
        }
    }
    out
}

/// Coefficients of the unique poly of deg < 2^k taking values `vals` over
/// D_k (g-split inverse; cross-checked against `fft_interp_dc` in tests).
pub fn fft_interp(vals: &[K]) -> Vec<K> {
    interp_subspace(vals)
}

// ---------------- RS extension and Lagrange ----------------

/// Rate-2^{-log_inv_rate} RS extension: message as values over D_mu,
/// codeword over D_{mu+log_inv_rate} (log_inv_rate = 2 is rate 1/4).
/// The message block of the codeword IS the message (positions preserved:
/// D_mu is the first 2^mu points of D_{mu+e} for every e), so only the
/// nontrivial cosets are new evaluations.
pub fn rs_extend_rate(vals: &[K], log_inv_rate: u32) -> Vec<K> {
    rs_extend_rate_basis(vals, log_inv_rate, PcsBasis::Lagrange)
}

/// Basis-selecting `rs_extend_rate` (route A): Lagrange interpolates the
/// message-as-values (`fft_interp`); Tensor reads the message as tensor
/// coefficients (`tensor_basis_into`). BOTH produce evaluations of the
/// degree-<2^mu polynomial determined by the message on the SAME domain
/// D_{mu+e} — the same RS code space, different codewords for the same
/// message vector.
pub fn rs_extend_rate_basis(vals: &[K], log_inv_rate: u32, basis: PcsBasis) -> Vec<K> {
    let mu = vals.len().trailing_zeros();
    // [rate-2e18] the codeword over D_{mu+log_inv_rate} IS the interpolated
    // poly evaluated over the whole domain: the subspace point table orders
    // D_{mu+e} as [D_mu, tau_mu+D_mu, ...] — the mask-0..2^e coset order
    // (message block preserved) — so ONE domain-extended eval replaces
    // interp + (2^e-1)x(Taylor shift + eval). Same poly, same points, same
    // positions: identical values (pinned by
    // rs_extend_matches_naive_lagrange_eval).
    //
    // [kernel-parity] the Tensor arm takes the twist-invariant butterfly
    // (tensor_butterfly_into): the message IS the tensor coefficient
    // array, and the butterfly evaluates it on every coset with mu/2
    // general muls per output element — no staging, no Taylor shifts.
    // Values identical to the g-split path below (pinned by
    // tensor_butterfly_matches_old_path).
    if basis == PcsBasis::Tensor {
        let mut out = vec![K::ZERO; vals.len() << log_inv_rate];
        tensor_butterfly_into(vals, log_inv_rate, &mut out);
        return out;
    }
    let coeffs = fft_interp(vals);
    eval_subspace(&coeffs, mu + log_inv_rate)
}

/// Buffer-carrying `rs_extend_rate` for callers that extend many columns and
/// reuse one set of scratch buffers (the encoder's per-thread working set):
/// writes the 2^{mu+log_inv_rate} codeword directly into `out`
/// (mu = log2(vals.len())), never allocating. `interp_buf` (>= n) and
/// `interp_scratch` (>= 2n) carry the interpolation (Lagrange) or the
/// tensor staging (>= n/2, Tensor — the same buffer); `eval_scratch`
/// (>= (2*log_inv_rate + 4)*n) carries the domain-extended evaluation.
/// Buffer contents on entry are arbitrary; identical inputs give identical
/// `out` for any buffer history — the same cores `rs_extend_rate` runs.
pub(crate) fn rs_extend_rate_into(
    vals: &[K],
    log_inv_rate: u32,
    basis: PcsBasis,
    out: &mut [K],
    interp_buf: &mut [K],
    interp_scratch: &mut [K],
    eval_scratch: &mut [K],
) {
    let mu = vals.len().trailing_zeros();
    let n = vals.len();
    debug_assert_eq!(out.len(), n << log_inv_rate);
    debug_assert!(interp_buf.len() >= n);
    debug_assert!(interp_scratch.len() >= 2 * n);
    debug_assert!(eval_scratch.len() >= (2 * log_inv_rate as usize + 4) * n);
    match basis {
        PcsBasis::Lagrange => {
            interp_into(vals, &mut interp_buf[..n], &mut interp_scratch[..2 * n]);
            eval_into(
                &interp_buf[..n],
                mu + log_inv_rate,
                out,
                &mut eval_scratch[..(2 * log_inv_rate as usize + 4) * n],
            );
        }
        // [kernel-parity] in-place butterfly on `out` — the interp/eval
        // scratch buffers are NOT touched (kept in the signature so
        // callers' buffer contracts are unchanged).
        PcsBasis::Tensor => tensor_butterfly_into(vals, log_inv_rate, out),
    }
}

/// [scale-memory wall] buffer-carrying PARALLEL-leaf variant of
/// [`rs_extend_rate_into`]: the evaluation's (dom-d) coset leaves run on
/// `inner` scoped threads (each owning poly/stmp/eval scratch; thread 0
/// reuses `eval_scratch`), writing disjoint `out` slices. Identical values
/// for any `inner` (same leaf shifts, same per-leaf sequential descent —
/// the structure is `eval_subspace`'s; pinned against the sequential path
/// by `rs_extend_rate_into_matches_allocating_path_with_dirty_buffers`).
/// [DIET#16] `eval_scratch` needs only 4*n at EVERY inner (both the
/// sequential and the thread-0 branches run the 8-leaf loop, whose
/// per-leaf descent uses <= 4*n; the monolithic (2*log_inv_rate+4)*n
/// bound applies only to `rs_extend_rate_into`).
pub(crate) fn rs_extend_rate_into_par(
    vals: &[K],
    log_inv_rate: u32,
    basis: PcsBasis,
    out: &mut [K],
    interp_buf: &mut [K],
    interp_scratch: &mut [K],
    eval_scratch: &mut [K],
    inner: usize,
) {
    let mu = vals.len().trailing_zeros();
    let n = vals.len();
    debug_assert_eq!(out.len(), n << log_inv_rate);
    match basis {
        PcsBasis::Lagrange => {
            interp_into(vals, &mut interp_buf[..n], &mut interp_scratch[..2 * n]);
        }
        // [kernel-parity] parallel butterfly, block-split per level
        // (deterministic for any inner — disjoint blocks, identical ops);
        // the interp/eval scratch buffers are not touched.
        PcsBasis::Tensor => {
            tensor_butterfly_into_par(vals, log_inv_rate, out, inner);
            return;
        }
    }
    let dom = mu + log_inv_rate;
    let leaves = 1usize << log_inv_rate;
    let threads = inner.max(1).min(leaves);
    if threads <= 1 {
        // [DIET#16] sequential path runs the SAME 8-leaf decomposition the
        // parallel path uses (eval_subspace's structure: per leaf b, one
        // Taylor shift of the interp poly by the XOR of the split constants
        // set in b, then eval over V_mu) instead of the monolithic
        // eval_into. Identical values and write order per leaf; the
        // eval-scratch requirement drops from (2*log_inv_rate+4)*n to 4*n
        // (pinned by rs_extend_rate_into_matches_allocating_path_with_
        // dirty_buffers and the wave/streaming byte-identity pins).
        // Buffers: poly/stmp carve the DEAD interp scratch (interp_into has
        // returned); es carves eval_scratch — all disjoint.
        let taus: Vec<K> = (mu..dom).map(tower::tau).collect();
        let c: &[K] = &interp_buf[..n];
        let (poly, rest) = interp_scratch.split_at_mut(n);
        let (stmp, _) = rest.split_at_mut(n);
        let es = &mut eval_scratch[..4 * n];
        for (b, o) in out.chunks_mut(n).enumerate() {
            let mut sh = K::ZERO;
            for (i, &t) in taus.iter().enumerate() {
                if (b >> i) & 1 == 1 {
                    sh = sh + t;
                }
            }
            poly.copy_from_slice(c);
            if b != 0 {
                shift_inplace(poly, sh, stmp);
            }
            eval_into(poly, mu, o, es);
        }
        return;
    }
    let taus: Vec<K> = (mu..dom).map(tower::tau).collect();
    let leaf_len = n;
    let chunk = leaves.div_ceil(threads);
    let c: &[K] = &interp_buf[..n];
    std::thread::scope(|sc| {
        for (w, out_w) in out.chunks_mut(chunk * leaf_len).enumerate() {
            let taus = &taus[..];
            if w == 0 {
                // thread 0 reuses the caller's scratch (>= 4n for the leaf
                // descent; the sequential buffer is (2e+4)n)
                let es = &mut eval_scratch[..4 * n];
                let mut poly = vec![K::ZERO; n];
                let mut stmp = vec![K::ZERO; n];
                for (leaf, o) in out_w.chunks_mut(leaf_len).enumerate() {
                    let b = w * chunk + leaf;
                    let mut sh = K::ZERO;
                    for (i, &t) in taus.iter().enumerate() {
                        if (b >> i) & 1 == 1 {
                            sh = sh + t;
                        }
                    }
                    poly.copy_from_slice(c);
                    if b != 0 {
                        shift_inplace(&mut poly, sh, &mut stmp);
                    }
                    eval_into(&poly, mu, o, es);
                }
            } else {
                sc.spawn(move || {
                    let mut poly = vec![K::ZERO; leaf_len];
                    let mut stmp = vec![K::ZERO; leaf_len];
                    let mut scratch = vec![K::ZERO; 4 * leaf_len];
                    for (leaf, o) in out_w.chunks_mut(leaf_len).enumerate() {
                        let b = w * chunk + leaf;
                        let mut sh = K::ZERO;
                        for (i, &t) in taus.iter().enumerate() {
                            if (b >> i) & 1 == 1 {
                                sh = sh + t;
                            }
                        }
                        poly.copy_from_slice(c);
                        if b != 0 {
                            shift_inplace(&mut poly, sh, &mut stmp);
                        }
                        eval_into(&poly, mu, o, &mut scratch);
                    }
                });
            }
        }
    });
}

/// Rate-1/4 RS extension (rs_extend_rate with log_inv_rate = 2).
pub fn rs_extend(vals: &[K]) -> Vec<K> {
    rs_extend_rate(vals, 2)
}

/// Cached V_k point tables as static slices (tower::points returns a clone).
/// [scale-memory] Levels are materialized LAZILY on first request (the old
/// eager 0..=17 cache panicked on the mu=19 Lagrange rows the l=32 mosaic
/// ringswitch needs at T=2^18; only requested levels ever allocate — the
/// big top levels appear once per process, 16 B per point).
pub(crate) fn pts_cached(k: u32) -> &'static [K] {
    static PTS: [OnceLock<Vec<K>>; 28] = [const { OnceLock::new() }; 28];
    &PTS[k as usize].get_or_init(|| tower::points(k))
}

/// (L_b(x))_b for b in D_mu: L_b(x) = g_mu(x) / ((x + b) W_mu) for x outside
/// D_mu, and the Kronecker delta row for x in D_mu. Batch inversion, one call.
pub fn lagrange_row(x: K, mu: u32) -> Vec<K> {
    let m = 1usize << mu;
    let pts = pts_cached(mu);
    if let Some(b0) = tower::index_of(mu, x) {
        let mut row = vec![K::ZERO; m];
        row[b0 as usize] = K::ONE;
        return row;
    }
    let g = tower::g_eval(mu, x);
    let w = tower::w_const(mu);
    let winv = w.inv();
    let gw = g.mul(winv);
    // Batch inversion of the (x + p_b).
    let mut prods = vec![K::ONE; m];
    let mut acc = K::ONE;
    for b in 0..m {
        acc = acc.mul(x + pts[b]);
        prods[b] = acc;
    }
    let total_inv = acc.inv();
    let mut invs = vec![K::ZERO; m];
    let mut run = total_inv;
    for b in (0..m).rev() {
        let denom = x + pts[b];
        invs[b] = if b == 0 { run } else { prods[b - 1].mul(run) };
        run = run.mul(denom);
    }
    invs.iter().map(|&iv| gw.mul(iv)).collect()
}

// ---------------- tensor (subspace-monomial) basis ----------------
// Route A (root sign-off 2026-10-25, pages/magnetar-rust/work/verify-scale/
// lagfold/route-a-spec.md): the paper's Ligerito encoder commits the message
// on the TENSOR basis — message value v_b (b in {0,1}^mu, cube order, bit i
// of b selects g_i) rides TensorPoly_b(X) = prod_{i in bits(b)} g_i(X).
// The TensorPolys are unitriangular in the monomial basis (leading degree
// X^b), so they span the SAME degree-<2^mu space: identical code, distance,
// proof sizes, query counts and soundness rows — only codeword VALUES move.
// The dual row at a query x is L_x(b) = prod_{i in bits(b)} g_i(x) — RANK-1
// in the cube bits — so the eq-weighted row-MLE factors (the verifier's lag
// term becomes O(S(R+1)mu) products instead of Theta(2^mu)).

/// Message basis of the RS encoder. Both bases generate the SAME
/// [2^e * 2^mu, 2^mu] Reed–Solomon code (degree < 2^mu polynomials
/// evaluated on D_{mu+e}); the choice fixes only WHICH codeword encodes a
/// given message — the generator matrix — so every soundness row is
/// basis-independent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PcsBasis {
    /// Subspace-Lagrange: the message is the polynomial's VALUES over
    /// D_mu (Gao–Mateer interp); codeword positions 0..2^mu carry the
    /// message. The pre-route-A encoder; retained for the preprocess
    /// ROM/RAM0 bit-table commitments (vk bytes must not move).
    Lagrange,
    /// The paper's subspace-monomial (tensor) basis. Default for every
    /// prove-time commitment.
    Tensor,
}

impl Default for PcsBasis {
    fn default() -> Self {
        PcsBasis::Tensor
    }
}

/// Cached subspace-polynomial chain constants sks_i = g_i(tau_i) for
/// i < 36 (the tower's own w-chain quotients w_{i+1}/w_i): the tensor
/// chain is g_{i+1}(X) = g_i(X)^2 + sks_i * g_i(X) (Ligerito.jl
/// `eval_sk_at_vks`).
pub(crate) fn sks_consts() -> &'static [K] {
    static SKS: OnceLock<Vec<K>> = OnceLock::new();
    SKS.get_or_init(|| {
        (0..36u32)
            .map(|i| tower::g_eval(i, tower::tau(i)))
            .collect()
    })
}

// ---------------- tensor butterfly extend (kernel parity) ----------------
//
// The twist-invariant tensor butterfly (derivation + hand-checks:
// pages/magnetar-rust/work/prove-rate/kernel-parity/00-derivation.md).
// Evaluates the level-mu TENSOR polynomial P = sum_b v_b prod_{i in
// bits(b)} g_i directly on every coset of V_mu inside D_{mu+e}: the
// message IS the coefficient array, the per-block twiddle is the
// GF(2)-linear image T = g_l(w) of the block's index bits (a running
// XOR, no multiply), and each pair costs ONE general CLMUL (t = x +
// T*y) plus one single-bit sks tail (mul_pow_x) — mu/2 muls per output
// element total, replacing the g-split descent's Taylor shifts
// ((mu-1)*mu/8 + (1 - 2^-e)*mu/2 per element) AND the interp staging
// AND the eval scratch. Exact same values in the same V-index
// positions (pinned by tensor_butterfly_matches_old_path).

/// Butterfly twiddle chains: entry [l][j] = g_l(tau_{l+1+j}). Because
/// g_l is linearized, the twiddle of any block path w is the XOR of
/// these over w's set index bits — materialized by a running XOR while
/// walking blocks, with zero field multiplications.
pub(crate) fn gt_chain(l: u32) -> &'static [K] {
    static CHAINS: [OnceLock<Vec<K>>; 33] = [const { OnceLock::new() }; 33];
    CHAINS[l as usize].get_or_init(|| {
        (1..=32u32)
            .map(|j| tower::g_eval(l, tower::tau(l + j)))
            .collect()
    })
}

/// Initial twiddle for block-index `h0` at level `l` (direct XOR of the
/// chain entries over h0's set bits — used to start an independent walk
/// at any block, e.g. a thread's chunk boundary).
#[inline]
pub(crate) fn gt_w(h0: usize, chain: &[K]) -> K {
    let mut w = K::ZERO;
    let mut d = h0;
    while d != 0 {
        let j = d.trailing_zeros() as usize;
        w = w + chain[j];
        d &= d - 1;
    }
    w
}

/// One level pass of the butterfly over blocks [h0, h0+nblk): the
/// caller hands in the SLICE holding exactly those blocks (contiguous,
/// block-aligned: `buf.len() == nblk * two`), with `h0` the slice's
/// GLOBAL block index (the twiddle walk's starting point). For each
/// aligned block of `two` elements, fold pairs (p, p+stride) with
/// t = out[p] + T*out[p+stride] (T = g_l(w), one CLMUL per pair unless
/// T = 0) and out[p+stride] = t + sks_l * y (single-bit: mul_pow_x).
/// Blocks are independent, so any block split is deterministic.
///
/// [commit-residue small-block ILP] stride < 16 levels process blocks
/// in GROUPS OF FOUR through `mfield::intrinsics::bf_pair4` (one
/// target_feature dispatch per group, four independent CLMUL chains in
/// flight) instead of the per-block scalar loop with a call-per-mul;
/// tail blocks (nblk % 4) and the degraded general-sks regime keep the
/// scalar path. Values identical (pinned by
/// `tensor_bf_pass_group4_matches_scalar`).
fn tensor_bf_pass(buf: &mut [K], h0: usize, stride: usize, chain: &[K], sks: ConstKind) {
    let two = stride << 1;
    let nblk = buf.len() / two;
    debug_assert_eq!(buf.len(), nblk * two);
    // Tail-kind classification for the batched kernel (General never
    // occurs on this tower — pinned sks_consts_all_single_bit — but the
    // scalar fallback keeps it exact if a level ever degrades).
    let batch_tail = match sks {
        ConstKind::Zero => Some(mfield::intrinsics::BfTail::Zero),
        ConstKind::One => Some(mfield::intrinsics::BfTail::One),
        ConstKind::PowX(e) => Some(mfield::intrinsics::BfTail::PowX(e)),
        ConstKind::General(_) => None,
    };
    // Running twiddle `w` = g_l(block `w_at`'s path); delta-advance by
    // XOR of the chain entries over the bits that change between
    // consecutive block indices. `h` walks group heads.
    let mut w = gt_w(h0, chain);
    let mut w_at = h0;
    let mut h = h0;
    let mut advance_to = |w: &mut K, w_at: &mut usize, hblk: usize| {
        while *w_at < hblk {
            let mut d = *w_at ^ (*w_at + 1);
            while d != 0 {
                let j = d.trailing_zeros() as usize;
                *w = *w + chain[j];
                d &= d - 1;
            }
            *w_at += 1;
        }
    };
    // [small-block ILP] Groups of four small blocks: contiguous
    // 8*stride-element spans, one batched dispatch per group.
    if stride < 16 {
        if let Some(tail) = batch_tail {
            let groups = nblk / 4;
            for _g in 0..groups {
                let mut w4 = [w.0; 4];
                for k in 1..4 {
                    advance_to(&mut w, &mut w_at, h + k);
                    w4[k] = w.0;
                }
                advance_to(&mut w, &mut w_at, h + 4);
                let base = (h - h0) * two;
                mfield::intrinsics::bf_pair4(w4, tail, &mut buf[base..base + 4 * two], stride);
                h += 4;
            }
            // Fall through: remaining tail blocks run the scalar path.
        }
    }
    for hblk in h..h0 + nblk {
        advance_to(&mut w, &mut w_at, hblk);
        let (lo, hi) = buf[(hblk - h0) * two..(hblk - h0 + 1) * two].split_at_mut(stride);
        if stride < 16 {
            // Fused scalar block (the K1 small-block pattern): one loop,
            // the pair transform in registers.
            match sks {
                ConstKind::PowX(e) => {
                    if w.0 != 0 {
                        for j in 0..stride {
                            let y = hi[j];
                            let t = lo[j] + w.mul(y);
                            lo[j] = t;
                            hi[j] = t + y.mul_pow_x(e);
                        }
                    } else {
                        for j in 0..stride {
                            hi[j] = lo[j] + hi[j].mul_pow_x(e);
                        }
                    }
                }
                ConstKind::One => {
                    if w.0 != 0 {
                        for j in 0..stride {
                            let y = hi[j];
                            let t = lo[j] + w.mul(y);
                            lo[j] = t;
                            hi[j] = t + y;
                        }
                    } else {
                        for j in 0..stride {
                            hi[j] = lo[j] + hi[j];
                        }
                    }
                }
                kind => {
                    // Zero (hi = t) or a general sks constant (degraded
                    // count, still exact).
                    let g = match kind {
                        ConstKind::General(g) => Some(g),
                        _ => None,
                    };
                    for j in 0..stride {
                        let y = hi[j];
                        let t = if w.0 != 0 { lo[j] + w.mul(y) } else { lo[j] };
                        lo[j] = t;
                        hi[j] = match g {
                            Some(g) => t + g.mul(y),
                            None => t,
                        };
                    }
                }
            }
        } else {
            // Two-pass big block: batched CLMUL dispatch (the K2 pattern,
            // one target_feature call per slice) then the pow-x tail.
            if w.0 != 0 {
                K::addmul_slice(w, hi, lo);
            }
            match sks {
                ConstKind::PowX(e) => {
                    for (h_i, l_i) in hi.iter_mut().zip(lo.iter()) {
                        *h_i = h_i.mul_pow_x(e) + *l_i;
                    }
                }
                ConstKind::One => {
                    for (h_i, l_i) in hi.iter_mut().zip(lo.iter()) {
                        *h_i = *h_i + *l_i;
                    }
                }
                ConstKind::Zero => {
                    for (h_i, l_i) in hi.iter_mut().zip(lo.iter()) {
                        *h_i = *l_i;
                    }
                }
                ConstKind::General(g) => {
                    for (h_i, l_i) in hi.iter_mut().zip(lo.iter()) {
                        *h_i = g.mul(*h_i) + *l_i;
                    }
                }
            }
        }
    }
}

/// [kernel-parity] The tensor-basis extend butterfly: writes the
/// 2^{mu+log_inv_rate} codeword of the message `vals` (tensor
/// coefficients, len 2^mu) into `out` IN PLACE — no interp staging, no
/// Taylor shifts, no eval scratch. Values identical to the g-split
/// encoder path (staging + `eval_subspace`); pinned by
/// tensor_butterfly_matches_old_path and, through the wiring, by every
/// Route-A tensor pin (tensor_encode_matches_naive_eval now exercises
/// this kernel against naive Horner).
pub(crate) fn tensor_butterfly_into(vals: &[K], log_inv_rate: u32, out: &mut [K]) {
    let mu = vals.len().trailing_zeros();
    let n = vals.len();
    debug_assert_eq!(out.len(), n << log_inv_rate);
    for blk in out.chunks_mut(n) {
        blk.copy_from_slice(vals);
    }
    if mu == 0 {
        return; // constant polynomial: every codeword slot is v_0
    }
    for l in (0..mu).rev() {
        let stride = 1usize << l;
        let chain = gt_chain(l);
        let sks = const_kind(sks_consts()[l as usize]);
        tensor_bf_pass(out, 0, stride, chain, sks);
    }
}

/// Parallel variant of `tensor_butterfly_into`: each level pass splits
/// its blocks across `inner` scoped threads (disjoint aligned block
/// ranges, identical per-block operations — deterministic for any
/// inner). Levels with fewer than 64 elements per block run
/// sequentially (spawn overhead >= block work). Seeding the coset
/// blocks is also parallel when inner > 1.
pub(crate) fn tensor_butterfly_into_par(
    vals: &[K],
    log_inv_rate: u32,
    out: &mut [K],
    inner: usize,
) {
    let mu = vals.len().trailing_zeros();
    let n = vals.len();
    debug_assert_eq!(out.len(), n << log_inv_rate);
    let threads = inner.max(1);
    if threads <= 1 || mu == 0 {
        tensor_butterfly_into(vals, log_inv_rate, out);
        return;
    }
    let nblk = out.len() / n;
    let chunk = nblk.div_ceil(threads.min(nblk));
    std::thread::scope(|sc| {
        for slot in out.chunks_mut(chunk * n) {
            sc.spawn(move || {
                for blk in slot.chunks_mut(n) {
                    blk.copy_from_slice(vals);
                }
            });
        }
    });
    for l in (0..mu).rev() {
        let stride = 1usize << l;
        let two = stride << 1;
        let chain = gt_chain(l);
        let sks = const_kind(sks_consts()[l as usize]);
        let nblocks = out.len() / two;
        let bchunk = nblocks.div_ceil(threads.min(nblocks));
        if bchunk >= nblocks || stride < 64 {
            tensor_bf_pass(out, 0, stride, chain, sks);
            continue;
        }
        // block-aligned thread chunks (out.len() = nblocks*two splits
        // exactly); each thread owns a disjoint slice and walks its own
        // global-index twiddles.
        let chunks: Vec<&mut [K]> = out.chunks_mut(bchunk * two).collect();
        std::thread::scope(|sc| {
            for (t, ch) in chunks.into_iter().enumerate() {
                let h0 = t * bchunk;
                sc.spawn(move || {
                    tensor_bf_pass(ch, h0, stride, chain, sks);
                });
            }
        });
    }
}

/// Exact general-mul count of the butterfly at shape (mu, e): the same
/// block walk the kernel runs (twiddle value from the real constants,
/// sks classification), so it reports the zero-twiddle skips and any
/// degraded (general-sks) level honestly. The reference model is
/// mu * 2^{mu-1} per coset tree.
pub(crate) fn tensor_butterfly_mul_count(mu: u32, log_inv_rate: u32) -> u64 {
    if mu == 0 {
        return 0;
    }
    let mut total: u64 = 0;
    for l in (0..mu).rev() {
        let stride = 1u64 << l;
        let chain = gt_chain(l);
        let sks = sks_consts()[l as usize];
        let tail_general = !(sks.0.is_power_of_two() || sks.0 == 0) as u64;
        let nblocks = 1u64 << (mu + log_inv_rate - l - 1);
        for h in 0..nblocks {
            let w = gt_w(h as usize, chain);
            if w.0 != 0 {
                total += stride;
            }
            total += tail_general * stride;
        }
    }
    total
}

/// Tensor-basis message -> MONOMIAL coefficients: `out` (len n = 2^mu)
/// receives the coefficients of P(X) = sum_b v_b * prod_{i in bits(b)}
/// g_i(X) (deg P < n). Bottom-up over levels m = 1..mu: a level-m block
/// holds coeffs_m(v) = coeffs_{m-1}(v_lo) + g_{m-1} * coeffs_{m-1}(v_hi)
/// once processed (g linearized: the product scatters as
/// sum_j gamma_j X^{2^j} B within the block). In-place: B is staged in
/// `scratch` (>= n/2), the block's high half is zeroed, and the shifted
/// copies accumulate — char-2 sums, exact for any layout. Same cost
/// shape as `interp_into` (which it replaces on the tensor path).
/// Pinned against the naive basis build by
/// `tensor_basis_matches_naive_monomial`.
pub(crate) fn tensor_basis_into(vals: &[K], out: &mut [K], scratch: &mut [K]) {
    let n = vals.len();
    debug_assert_eq!(out.len(), n);
    debug_assert!(n.is_power_of_two());
    out[..n].copy_from_slice(vals);
    if n <= 1 {
        return;
    }
    let mu = n.trailing_zeros() as usize;
    debug_assert!(scratch.len() >= n / 2, "tensor staging wants n/2");
    for m in 1..=mu {
        let h = 1usize << (m - 1);
        let bm = 1usize << m;
        let (bt, _) = scratch.split_at_mut(h);
        for blk in (0..n).step_by(bm) {
            bt.copy_from_slice(&out[blk + h..blk + bm]);
            for x in &mut out[blk + h..blk + bm] {
                *x = K::ZERO;
            }
            for &(j, gamma) in tower::g_sparse((m - 1) as u32) {
                let base = blk + (1usize << j);
                match const_kind(gamma) {
                    ConstKind::Zero => {}
                    ConstKind::One => {
                        for t in 0..h {
                            out[base + t] = out[base + t] + bt[t];
                        }
                    }
                    ConstKind::PowX(e) => {
                        for t in 0..h {
                            out[base + t] = out[base + t] + bt[t].mul_pow_x(e);
                        }
                    }
                    ConstKind::General(gv) => {
                        for t in 0..h {
                            out[base + t] = out[base + t] + gv.mul(bt[t]);
                        }
                    }
                }
            }
        }
    }
}

/// The TENSOR basis dual row at x: L_x(b) = prod_{i in bits(b)} g_i(x),
/// with the g_i(x) from ONE Frobenius-square chain (u_0 = x,
/// u_{i+1} = u_i^2 + sks_i u_i) and the row built by the rank-1 cube DP
/// (row[b] = row[b - 2^i] * u_i on [2^i, 2^{i+1}), i ascending — b - 2^i
/// < 2^i is final): 2^mu - 1 muls, NO inversions (the Lagrange row's
/// batch invert disappears). Pinned against the encoder by
/// `tensor_row_matches_encoder`.
pub fn tensor_row(x: K, mu: u32) -> Vec<K> {
    let m = 1usize << mu;
    let sks = sks_consts();
    let mut u = vec![K::ZERO; mu as usize];
    let mut cur = x;
    for (i, slot) in u.iter_mut().enumerate() {
        *slot = cur;
        cur = cur.square().add(sks[i].mul(cur));
    }
    let mut row = vec![K::ZERO; m];
    row[0] = K::ONE;
    for i in 0..mu as usize {
        let half = 1usize << i;
        for b in half..(half << 1) {
            row[b] = row[b - half].mul(u[i]);
        }
    }
    row
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tower::frob1_pub as frob1;

    fn splitmix(s: &mut u64) -> u64 {
        *s = s.wrapping_add(0x9E3779B97F4A7C15);
        let z = *s;
        let z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB)
    }

    fn rand_k(s: &mut u64) -> K {
        K(((splitmix(s) as u128) << 64) | splitmix(s) as u128)
    }

    /// The leaf-parallel `eval_subspace` must reproduce the sequential
    /// domain-split tree bit-for-bit on every shape where the parallel
    /// branch engages (leaves >= 8), and against naive Horner everywhere.
    #[test]
    fn eval_subspace_parallel_matches_tree() {
        let _g = crate::commit::ENCODE_THREADS_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut seed = 0xE0E0_E0E0_1234_5678u64;
        for &d in [1u32, 3, 8].iter() {
            for dom in d..=(d + 9).min(17) {
                let clen = 1usize << d;
                let c: Vec<K> = (0..clen).map(|_| rand_k(&mut seed)).collect();
                let threads = eval_subspace_threads(clen, dom);
                let got = eval_subspace(&c, dom);
                // sequential reference: the old single-threaded tree
                let n = 1usize << dom;
                let mut want = vec![K::ZERO; n];
                let mut scratch = vec![K::ZERO; (2 * (dom - d) as usize + 4) * clen];
                eval_into(&c, dom, &mut want, &mut scratch);
                assert_eq!(got, want, "d={d} dom={dom} threads={threads}");
                // and against Horner on a sample of points
                let pts = pts_cached(dom);
                for j in (0..n).step_by(1 + n / 8) {
                    assert_eq!(
                        got[j],
                        naive_eval_poly(&c, pts[j]),
                        "horner d={d} dom={dom} j={j}"
                    );
                }
            }
        }
        // the parallel branch must actually engage somewhere in that grid
        assert!(
            eval_subspace_threads(256, 17) > 1,
            "big shapes must parallelize"
        );
        assert_eq!(
            eval_subspace_threads(256, 8),
            1,
            "filled domain stays sequential"
        );
        assert_eq!(
            eval_subspace_threads(256, 10),
            1,
            "tiny tables stay sequential"
        );
    }

    fn naive_eval_poly(c: &[K], x: K) -> K {
        // Horner
        let mut acc = K::ZERO;
        for &ci in c.iter().rev() {
            acc = acc.mul(x) + ci;
        }
        acc
    }

    fn naive_interp(vals: &[K]) -> Vec<K> {
        // Naive Lagrange interpolation over D_k by solving for coefficients via
        // evaluation matrix inversion (Gaussian elimination over K).
        let n = vals.len();
        // Build the Vandermonde matrix M[i][j] = point(k, i)^j and solve M c = vals.
        let k = n.trailing_zeros();
        let pts = tower::points(k);
        let pow = |b: K, e: usize| {
            let mut r = K::ONE;
            for _ in 0..e {
                r = r.mul(b);
            }
            r
        };
        let mut mat: Vec<Vec<K>> = Vec::with_capacity(n);
        for &p in pts.iter() {
            mat.push((0..n).map(|j| pow(p, j)).collect());
        }
        let mut rhs = vals.to_vec();
        for col in 0..n {
            // find pivot with nonzero mat[row][col]
            let mut pr = None;
            for r in col..n {
                if !mat[r][col].is_zero() {
                    pr = Some(r);
                    break;
                }
            }
            let pr = pr.expect("Vandermonde singular");
            mat.swap(col, pr);
            rhs.swap(col, pr);
            let inv = mat[col][col].inv();
            for j in 0..n {
                mat[col][j] = mat[col][j].mul(inv);
            }
            rhs[col] = rhs[col].mul(inv);
            for r in 0..n {
                if r != col && !mat[r][col].is_zero() {
                    let f = mat[r][col];
                    for j in 0..n {
                        mat[r][j] = mat[r][j] + f.mul(mat[col][j]);
                    }
                    rhs[r] = rhs[r] + f.mul(rhs[col]);
                }
            }
        }
        rhs
    }

    #[test]
    fn fft_eval_matches_naive() {
        let mut s = 1u64;
        for k in 0..=10u32 {
            let n = 1usize << k;
            let c: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
            let vals = fft_eval(&c, k, k);
            let pts = tower::points(k);
            for j in 0..n {
                let want = naive_eval_poly(&c, pts[j]);
                assert_eq!(vals[j], want, "k={k} j={j}");
            }
        }
    }

    #[test]
    fn fft_eval_padding_and_bound() {
        let mut s = 2u64;
        // deg < 2^m with out_k > m: zero padding gives the same result as manual pad.
        let m = 4u32;
        let c: Vec<K> = (0..(1usize << m)).map(|_| rand_k(&mut s)).collect();
        let direct = fft_eval(&c, m, m);
        let padded = fft_eval(&c, m, m + 3);
        for j in 0..(1usize << m) {
            // position j of D_{m+3}: first 2^m points are D_m
            assert_eq!(padded[j], direct[j]);
        }
    }

    #[test]
    fn fft_interp_matches_naive_lagrange() {
        let mut s = 3u64;
        // naive reference is O(n^3); full range cross-checked at small k plus
        // interp/eval roundtrip at large k below.
        for k in 0..=8u32 {
            let n = 1usize << k;
            let vals: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
            let c = fft_interp(&vals);
            let naive = naive_interp(&vals);
            assert_eq!(c, naive, "k={k}");
        }
    }

    #[test]
    fn gsplit_matches_reference_implementations() {
        let mut s = 0x55u64;
        for k in 0..=10u32 {
            let n = 1usize << k;
            let vals: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
            assert_eq!(fft_interp(&vals), fft_interp_dc(&vals), "interp k={k}");
            // eval over V_k and over V_{k+2} (short-coeff subspace case) vs
            // the Gao-Mateer-style descent.
            let c = fft_interp(&vals);
            assert_eq!(fft_eval(&c, k, k), eval_deg(&c, K::ZERO, k), "eval k={k}");
            assert_eq!(
                fft_eval(&c, k, k + 2),
                eval_deg(&c, K::ZERO, k + 2),
                "eval short k={k} dom={}",
                k + 2
            );
        }
    }

    #[test]
    fn interp_eval_roundtrip() {
        let mut s = 4u64;
        for k in 0..=10u32 {
            let n = 1usize << k;
            let vals: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
            let back = fft_eval(&fft_interp(&vals), k, k);
            assert_eq!(back, vals, "k={k}");
        }
    }

    /// [commit-rate K1] The iterative butterfly Taylor shift equals the
    /// recursive reference bit-for-bit, for every size and shift shape the
    /// engine uses (tower taus, unit, random).
    #[test]
    fn shift_butterfly_matches_rec() {
        let mut s = 0xD1CEB0BAu64;
        for e in [1u32, 2, 3, 5, 8, 10, 12] {
            let n = 1usize << e;
            let base: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
            for &sh in [
                tower::tau(20),
                tower::tau(8),
                tower::tau(0),
                rand_k(&mut s),
                K::ZERO,
                K::ONE,
            ]
            .iter()
            {
                let mut got = base.clone();
                shift_butterfly(&mut got, sh);
                let mut want = base.clone();
                let mut tmp = vec![K::ZERO; n];
                shift_inplace_rec(&mut want, sh, &mut tmp);
                assert_eq!(got, want, "e={e} sh={:032x}", sh.0);
            }
        }
    }

    /// [commit-rate K4] The pruned target-set descent equals the full
    /// `eval_into` at every target, for every (d, dom) shape and random
    /// sorted target subsets.
    #[test]
    fn eval_positions_matches_eval_into() {
        let mut s = 0x5EED_2026u64;
        for &d in [3u32, 5, 7].iter() {
            for &dom_off in [0u32, 1, 3].iter() {
                let dom = d + dom_off;
                let clen = 1usize << d;
                let c: Vec<K> = (0..clen).map(|_| rand_k(&mut s)).collect();
                let n = 1usize << dom;
                let mut full = vec![K::ZERO; n];
                let mut scratch = vec![K::ZERO; (2 * dom_off as usize + 4) * clen];
                eval_into(&c, dom, &mut full, &mut scratch);
                let mut targets: Vec<usize> =
                    (0..37).map(|_| (splitmix(&mut s) as usize) % n).collect();
                targets.sort_unstable();
                targets.dedup();
                let mut vals = vec![K::ZERO; targets.len()];
                let mut pscratch = vec![K::ZERO; (2 * dom_off as usize + 4) * clen];
                eval_positions(&c, dom, &targets, &mut vals, &mut pscratch);
                for (i, &q) in targets.iter().enumerate() {
                    assert_eq!(vals[i], full[q], "d={d} dom={dom} q={q}");
                }
            }
        }
    }

    /// [commit-residue twist-eval] The twisted pruned multi-point eval
    /// of the TENSOR polynomial equals the path the open leg ran before
    /// the kernel (tensor_basis_into staging + eval_positions on the
    /// monomial coefficients) at every target, across the shape grid
    /// and target patterns: spread, clumped-in-one-coset, adjacent runs,
    /// singletons and the dense all-targets case.
    #[test]
    fn eval_positions_twisted_matches_eval_positions() {
        let mut s = 0x7E17_2026u64;
        for &mu in [1u32, 2, 3, 4, 5, 6, 8, 10].iter() {
            for &e in [0u32, 1, 2, 3].iter() {
                let dom = mu + e;
                let n = 1usize << mu;
                let vals_c: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
                // Old path: staging + eval_positions (the pre-kernel
                // Tensor arm of virtual_rows, verbatim).
                let mut staged = vec![K::ZERO; n];
                let mut stg_scr = vec![K::ZERO; n / 2 + 1];
                tensor_basis_into(&vals_c, &mut staged, &mut stg_scr);
                let np = 1usize << dom;
                let mut pscratch = vec![K::ZERO; (2 * e as usize + 4) * n];
                let patterns: Vec<Vec<usize>> = vec![
                    (0..37.min(np))
                        .map(|_| (splitmix(&mut s) as usize) % np)
                        .collect(),
                    // one V_mu coset, spread inside it (fixed bits >= mu)
                    {
                        let b = (splitmix(&mut s) as usize) % (1usize << e);
                        let base = b << mu;
                        (0..9.min(n)).map(|i| base + (i * 7 + 1) % n).collect()
                    },
                    // adjacent run straddling nothing
                    (0..8.min(np)).collect(),
                    vec![0],
                    vec![np - 1],
                    (0..np).collect(),
                ];
                for mut targets in patterns {
                    targets.sort_unstable();
                    targets.dedup();
                    let mut want = vec![K::ZERO; targets.len()];
                    eval_positions(&staged, dom, &targets, &mut want, &mut pscratch.clone());
                    let mut got = vec![K::ZERO; targets.len()];
                    let mut work = vec![K::ZERO; n];
                    eval_positions_twisted(&vals_c, &mut work, dom, &targets, &mut got);
                    assert_eq!(
                        got,
                        want,
                        "mu={mu} e={e} targets={:?}(len {})",
                        &targets[..targets.len().min(8)],
                        targets.len()
                    );
                }
            }
        }
    }

    /// [commit-residue twist-eval] Dense-tie: with ALL 2^dom targets the
    /// twisted eval reproduces the tensor butterfly's codeword exactly
    /// (same twiddle table, same transform — descent vs butterfly form),
    /// and the mul-count walker equals tensor_butterfly_mul_count.
    #[test]
    fn eval_positions_twisted_dense_matches_butterfly() {
        let mut s = 0x11E5_2026u64;
        for &mu in [1u32, 2, 4, 6, 8].iter() {
            for &e in [0u32, 1, 3].iter() {
                let dom = mu + e;
                let n = 1usize << mu;
                let np = 1usize << dom;
                let vals_c: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
                let mut cw = vec![K::ZERO; np];
                tensor_butterfly_into(&vals_c, e, &mut cw);
                let targets: Vec<usize> = (0..np).collect();
                let mut got = vec![K::ZERO; np];
                let mut work = vec![K::ZERO; n];
                eval_positions_twisted(&vals_c, &mut work, dom, &targets, &mut got);
                assert_eq!(got, cw, "mu={mu} e={e}");
                assert_eq!(
                    twist_eval_mul_count(mu, dom, &targets),
                    tensor_butterfly_mul_count(mu, e),
                    "walker != butterfly count at mu={mu} e={e}"
                );
            }
        }
    }

    /// [verify-time] The interleaved triple Taylor shift equals three
    /// single `shift_inplace` calls, for every shift amount shape and
    /// poly size the fused kernel uses (plus random shifts).
    #[test]
    fn shift3_matches_single() {
        let mut s = 0xC0FFEEu64;
        for e in [1u32, 2, 3, 4, 5, 6, 7, 8] {
            let n = 1usize << e;
            let base: Vec<K> = (0..3 * n).map(|_| rand_k(&mut s)).collect();
            for &sh in [
                tower::tau(20),
                tower::tau(8),
                tower::tau(0),
                rand_k(&mut s),
                K::ZERO,
                K::ONE,
            ]
            .iter()
            {
                let mut got = base.clone();
                let mut tmp = vec![K::ZERO; 3 * n];
                shift3_inplace(&mut got, sh, &mut tmp);
                for p in 0..3 {
                    let mut one = base[p * n..(p + 1) * n].to_vec();
                    let mut t1 = vec![K::ZERO; n];
                    shift_inplace(&mut one, sh, &mut t1);
                    assert_eq!(&got[p * n..(p + 1) * n][..], &one[..], "e={e} p={p}");
                }
            }
        }
    }

    /// [verify-time] The interleaved triple eval (coset-carrying) equals
    /// Taylor-shifting each poly by the coset and running three single
    /// `eval_into` calls, for every (clen, dom) shape the fused rational
    /// eq-fold kernel takes, at coset 0 and at random cosets.
    #[test]
    fn eval3_matches_single() {
        let mut s = 0xFACEB00Cu64;
        for d in [1u32, 2, 3, 4, 5, 6, 7, 8] {
            for dom_off in [0u32, 1, 2] {
                let dom = d + dom_off;
                if dom > 10 {
                    continue;
                }
                let m = 1usize << d;
                let base: Vec<K> = (0..3 * m).map(|_| rand_k(&mut s)).collect();
                let n = 1usize << dom;
                let mut o0 = vec![K::ZERO; n];
                let mut o1 = vec![K::ZERO; n];
                let mut o2 = vec![K::ZERO; n];
                let mut scr = vec![K::ZERO; (2 * dom_off as usize + 6) * 3 * m];
                for coset in [K::ZERO, tower::tau(20), tower::tau(8), rand_k(&mut s)] {
                    eval3_into(&base, dom, coset, &mut o0, &mut o1, &mut o2, &mut scr);
                    for (p, o) in [&mut o0, &mut o1, &mut o2].iter_mut().enumerate() {
                        // Reference: shift poly p by coset, then plain eval.
                        let mut shifted = base[p * m..(p + 1) * m].to_vec();
                        let mut stmp = vec![K::ZERO; m];
                        shift_inplace(&mut shifted, coset, &mut stmp);
                        let mut single = vec![K::ZERO; n];
                        let mut sscr = vec![K::ZERO; (2 * dom_off as usize + 4) * m];
                        eval_into(&shifted, dom, &mut single, &mut sscr);
                        assert_eq!(&o[..], &single[..], "d={d} dom={dom} p={p}");
                    }
                }
            }
        }
    }

    #[test]
    fn rs_extend_matches_naive_lagrange_eval() {
        let mut s = 5u64;
        for mu in [2u32, 3, 5, 6] {
            let n = 1usize << mu;
            let msg: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
            let ext = rs_extend(&msg);
            assert_eq!(ext.len(), n * 4);
            let pts = tower::points(mu + 2);
            for j in 0..ext.len() {
                // naive Lagrange evaluation of the message polynomial at pts[j]
                let mut acc = K::ZERO;
                for b in 0..n {
                    let mut num = K::ONE;
                    let mut den = K::ONE;
                    let pb = tower::point(mu, b as u64);
                    for b2 in 0..n {
                        if b2 == b {
                            continue;
                        }
                        num = num.mul(pts[j] + tower::point(mu, b2 as u64));
                        den = den.mul(pb + tower::point(mu, b2 as u64));
                    }
                    acc = acc + msg[b].mul(num.mul(den.inv()));
                }
                assert_eq!(ext[j], acc, "mu={mu} j={j}");
            }
            // message positions preserved
            for b in 0..n {
                assert_eq!(ext[b], msg[b]);
            }
        }
    }

    #[test]
    fn rs_extend_rate_message_block_preserved_and_naive() {
        // Every admissible log_inv_rate (2, 3, 4): codeword length
        // 2^e * 2^mu, message block first, and the whole codeword is the
        // naive Lagrange evaluation of the message polynomial over
        // D_{mu+e}.
        let mut s = 0xA5u64;
        for e in [2u32, 3, 4] {
            for mu in [2u32, 3, 5] {
                let n = 1usize << mu;
                let msg: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
                let ext = rs_extend_rate(&msg, e);
                assert_eq!(ext.len(), n << e, "e={e} mu={mu}");
                for b in 0..n {
                    assert_eq!(ext[b], msg[b], "message block e={e} mu={mu}");
                }
                let pts = tower::points(mu + e);
                for j in 0..ext.len() {
                    let mut acc = K::ZERO;
                    for b in 0..n {
                        let pb = tower::point(mu, b as u64);
                        let mut num = K::ONE;
                        let mut den = K::ONE;
                        for b2 in 0..n {
                            if b2 == b {
                                continue;
                            }
                            num = num.mul(pts[j] + tower::point(mu, b2 as u64));
                            den = den.mul(pb + tower::point(mu, b2 as u64));
                        }
                        acc = acc + msg[b].mul(num.mul(den.inv()));
                    }
                    assert_eq!(ext[j], acc, "e={e} mu={mu} j={j}");
                }
            }
        }
    }

    /// [scale-memory wall] the parallel-leaf variant is bit-identical to the
    /// sequential buffer path (and the allocating path) across inner counts.
    #[test]
    fn rs_extend_rate_into_par_matches_sequential() {
        let mut s = 0x51ED_2707u64;
        let mut rk = || {
            s = s.wrapping_add(0x9E3779B97F4A7C15);
            let z = s;
            K(
                ((z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9) as u128) << 64
                    | z.wrapping_mul(0x94D049BB133111EB) as u128,
            )
        };
        for &e in [2u32, 3, 4].iter() {
            for &mu in [6u32, 8, 10].iter() {
                let n = 1usize << mu;
                let msg: Vec<K> = (0..n).map(|_| rk()).collect();
                let want = rs_extend_rate(&msg, e);
                for &inner in [1usize, 2, 4, 8].iter() {
                    let mut out = vec![K::ZERO; n << e];
                    let mut ib = vec![K::ZERO; n];
                    let mut is = vec![K::ZERO; 2 * n];
                    // [DIET#16] pin the 4n eval-scratch minimum exactly
                    let mut es = vec![K::ZERO; 4 * n];
                    rs_extend_rate_into_par(
                        &msg,
                        e,
                        PcsBasis::Lagrange,
                        &mut out,
                        &mut ib,
                        &mut is,
                        &mut es,
                        inner,
                    );
                    assert_eq!(out, want, "e={e} mu={mu} inner={inner}");
                }
                // [route A] the tensor basis rides the same parallel-leaf
                // eval unchanged after the basis change
                let want_t = rs_extend_rate_basis(&msg, e, PcsBasis::Tensor);
                for &inner in [1usize, 2, 4, 8].iter() {
                    let mut out = vec![K::ZERO; n << e];
                    let mut ib = vec![K::ZERO; n];
                    let mut is = vec![K::ZERO; 2 * n];
                    // [DIET#16] pin the 4n eval-scratch minimum exactly
                    let mut es = vec![K::ZERO; 4 * n];
                    rs_extend_rate_into_par(
                        &msg,
                        e,
                        PcsBasis::Tensor,
                        &mut out,
                        &mut ib,
                        &mut is,
                        &mut es,
                        inner,
                    );
                    assert_eq!(out, want_t, "tensor e={e} mu={mu} inner={inner}");
                }
            }
        }
    }

    fn rs_extend_rate_into_matches_allocating_path_with_dirty_buffers() {
        // [enc-buffers] The encoder's hoisted-buffer path must return exactly
        // what rs_extend_rate returns, regardless of prior buffer contents
        // (scratch is write-before-read) and across reuse (second call over
        // the same buffers) and log_inv_rate 2..=4.
        let mut s = 0xC0FFEEu64;
        for &e in [2u32, 3, 4].iter() {
            for &mu in [4u32, 6, 8].iter() {
                let n = 1usize << mu;
                let msg: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
                let want = rs_extend_rate(&msg, e);
                let mut out = vec![K::ZERO; n << e];
                let mut interp_buf = vec![rand_k(&mut s); n];
                let mut interp_scratch = vec![rand_k(&mut s); 2 * n];
                let mut eval_scratch = vec![rand_k(&mut s); (2 * e as usize + 4) * n];
                rs_extend_rate_into(
                    &msg,
                    e,
                    PcsBasis::Lagrange,
                    &mut out,
                    &mut interp_buf,
                    &mut interp_scratch,
                    &mut eval_scratch,
                );
                assert_eq!(out, want, "e={e} mu={mu}");
                // [route A] the tensor basis through the same dirty/reused
                // buffers equals the allocating tensor encoder
                let mut out_t = vec![K::ZERO; n << e];
                rs_extend_rate_into(
                    &msg,
                    e,
                    PcsBasis::Tensor,
                    &mut out_t,
                    &mut interp_buf,
                    &mut interp_scratch,
                    &mut eval_scratch,
                );
                assert_eq!(
                    out_t,
                    rs_extend_rate_basis(&msg, e, PcsBasis::Tensor),
                    "tensor e={e} mu={mu}"
                );
                // reuse the same buffers for a different message
                let msg2: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
                let want2 = rs_extend_rate(&msg2, e);
                rs_extend_rate_into(
                    &msg2,
                    e,
                    PcsBasis::Lagrange,
                    &mut out,
                    &mut interp_buf,
                    &mut interp_scratch,
                    &mut eval_scratch,
                );
                assert_eq!(out, want2, "reuse e={e} mu={mu}");
                rs_extend_rate_into(
                    &msg2,
                    e,
                    PcsBasis::Tensor,
                    &mut out_t,
                    &mut interp_buf,
                    &mut interp_scratch,
                    &mut eval_scratch,
                );
                assert_eq!(
                    out_t,
                    rs_extend_rate_basis(&msg2, e, PcsBasis::Tensor),
                    "tensor reuse e={e} mu={mu}"
                );
            }
        }
    }

    #[test]
    fn rs_extend_is_linear() {
        let mut s = 6u64;
        let mu = 4u32;
        let n = 1usize << mu;
        let a: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
        let b: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
        let ca = rand_k(&mut s);
        let cb = rand_k(&mut s);
        let lhs = rs_extend(
            &(0..n)
                .map(|i| a[i].mul(ca) + b[i].mul(cb))
                .collect::<Vec<_>>(),
        );
        let ea = rs_extend(&a);
        let eb = rs_extend(&b);
        for j in 0..(4 * n) {
            assert_eq!(lhs[j], ea[j].mul(ca) + eb[j].mul(cb));
        }
    }

    #[test]
    fn lagrange_row_matches_naive() {
        let mut s = 7u64;
        for mu in [2u32, 3, 6, 9] {
            let m = 1usize << mu;
            let pts = tower::points(mu);
            for trial in 0..6 {
                let x = if trial % 2 == 0 {
                    rand_k(&mut s)
                } else {
                    // random point of D_{mu+2} \ D_mu and of D_mu alternately
                    let j = (splitmix(&mut s) as u64) % (1u64 << (mu + 2));
                    tower::point(mu + 2, j)
                };
                let row = lagrange_row(x, mu);
                assert_eq!(row.len(), m);
                for b in 0..m {
                    // naive L_b(x) = prod_{b2 != b} (x + p_{b2}) / (p_b + p_{b2})
                    let mut num = K::ONE;
                    let mut den = K::ONE;
                    for b2 in 0..m {
                        if b2 == b {
                            continue;
                        }
                        num = num.mul(x + pts[b2]);
                        den = den.mul(pts[b] + pts[b2]);
                    }
                    let want = num.mul(den.inv());
                    assert_eq!(row[b], want, "mu={mu} x={:032x} b={b}", x.0);
                }
                // row sums to one (interpolates the constant poly 1)
                let mut sum = K::ZERO;
                for &l in &row {
                    sum = sum + l;
                }
                assert_eq!(sum, K::ONE);
            }
        }
    }

    #[test]
    fn lagrange_row_codeword_property() {
        let mut s = 8u64;
        for mu in [2u32, 4, 6] {
            let m = 1usize << mu;
            let msg: Vec<K> = (0..m).map(|_| rand_k(&mut s)).collect();
            let ext = rs_extend(&msg);
            // random x in D_{mu+2} (covers both inside and outside D_mu)
            for _ in 0..8 {
                let j = (splitmix(&mut s) as u64) % (1u64 << (mu + 2));
                let x = tower::point(mu + 2, j);
                let row = lagrange_row(x, mu);
                let mut acc = K::ZERO;
                for b in 0..m {
                    acc = acc + msg[b].mul(row[b]);
                }
                assert_eq!(acc, ext[j as usize], "mu={mu} j={j}");
            }
            // and a few points inside D_mu explicitly
            for b in 0..m.min(6) {
                let row = lagrange_row(tower::point(mu, b as u64), mu);
                let mut acc = K::ZERO;
                for bb in 0..m {
                    acc = acc + msg[bb].mul(row[bb]);
                }
                assert_eq!(acc, msg[b]);
            }
        }
    }

    #[test]
    fn poly_shift_is_involution_and_correct() {
        let mut s = 9u64;
        for ell in [1u32, 2, 3, 5, 8] {
            let n = 1usize << ell;
            let c: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
            let sft = rand_k(&mut s);
            let mut shifted = c.clone();
            poly_shift(&mut shifted, sft);
            // correctness: shifted poly agrees with P(X + sft) at random points
            for _ in 0..4 {
                let x = rand_k(&mut s);
                assert_eq!(
                    naive_eval_poly(&shifted, x),
                    naive_eval_poly(&c, x + sft),
                    "ell={ell}"
                );
            }
            // involution
            let mut back = shifted.clone();
            poly_shift(&mut back, sft);
            assert_eq!(back, c, "ell={ell}");
        }
    }

    #[test]
    fn frobenius_permutation_agrees_with_values() {
        for k in [2u32, 6, 10] {
            let pts = tower::points(k);
            for (j, &p) in pts.iter().enumerate() {
                assert_eq!(pts[tower::pi(k)[j] as usize], K(frob1(p.0)));
            }
        }
    }

    // ---------------- tensor (subspace-monomial) basis pins (route A) ----

    /// Naive monomial coefficients of P = sum_b v_b prod_{i in bits(b)}
    /// g_i(X), built from the tower's sparse linearized g_i (an
    /// INDEPENDENT representation: dense poly multiply, no descent).
    fn naive_tensor_monomials(vals: &[K]) -> Vec<K> {
        let n = vals.len();
        let mu = n.trailing_zeros() as u32;
        let mut poly = vec![K::ZERO; n];
        for b in 0..n {
            if vals[b] == K::ZERO {
                continue;
            }
            let mut tp = vec![K::ONE];
            for i in 0..mu {
                if (b >> i) & 1 == 1 {
                    // tp *= g_i: g_i = sum_j gamma_j X^{2^j}
                    let mut next = vec![K::ZERO; tp.len() + (1usize << i)];
                    for (d, &c) in tp.iter().enumerate() {
                        if c == K::ZERO {
                            continue;
                        }
                        for &(j, gamma) in tower::g_sparse(i) {
                            next[d + (1usize << j)] = next[d + (1usize << j)] + gamma.mul(c);
                        }
                    }
                    tp = next;
                }
            }
            assert!(tp.len() <= n, "TensorPoly_b degree < 2^mu");
            for (d, &c) in tp.iter().enumerate() {
                poly[d] = poly[d] + vals[b].mul(c);
            }
        }
        poly
    }

    fn naive_horner(poly: &[K], x: K) -> K {
        let mut acc = K::ZERO;
        for &c in poly.iter().rev() {
            acc = acc.mul(x).add(c);
        }
        acc
    }

    /// tensor_basis_into == the naive dense basis build (independent
    /// representation of every g_i, schoolbook products).
    #[test]
    fn tensor_basis_matches_naive_monomial() {
        let mut s = 0x7E11_0D5Eu64;
        for mu in [1u32, 2, 3, 5, 6] {
            let n = 1usize << mu;
            let vals: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
            let mut out = vec![K::ZERO; n];
            let mut scratch = vec![K::ZERO; n / 2 + 1];
            tensor_basis_into(&vals, &mut out, &mut scratch);
            assert_eq!(out, naive_tensor_monomials(&vals), "mu={mu}");
        }
    }

    /// The tensor encoder equals naive evaluation of the SAME polynomial
    /// on D_{mu+e}, at both landed rates — and does NOT preserve the
    /// message block (positions 0..2^mu carry evals, not the message).
    #[test]
    fn tensor_encode_matches_naive_eval() {
        let mut s = 0x0B57_8C71u64;
        for mu in [1u32, 2, 3, 5] {
            for lir in [2u32, 3] {
                let n = 1usize << mu;
                let vals: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
                let ext = rs_extend_rate_basis(&vals, lir, PcsBasis::Tensor);
                let poly = naive_tensor_monomials(&vals);
                let pts = tower::points(mu + lir);
                assert_eq!(ext.len(), pts.len());
                for (j, &p) in pts.iter().enumerate() {
                    assert_eq!(ext[j], naive_horner(&poly, p), "mu={mu} lir={lir} j={j}");
                }
            }
        }
    }

    /// THE dual-row pin (the argument's load-bearing identity under the
    /// tensor basis): <tensor_row(x), v> == P(x) for arbitrary x — inside
    /// the domain, outside it, and on coset leaders — where P is the
    /// naive tensor polynomial of v. This is exactly what ties the
    /// verifier's factored lag term to the committed codeword.
    #[test]
    fn tensor_row_matches_encoder() {
        let mut s = 0xBAD5_0002u64;
        for mu in [1u32, 2, 3, 5] {
            let n = 1usize << mu;
            let vals: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
            let poly = naive_tensor_monomials(&vals);
            for x in std::iter::once(K::ZERO)
                .chain((0..mu).map(tower::tau))
                .chain(tower::points(mu + 2).iter().copied())
                .chain((0..5).map(|_| rand_k(&mut s)))
            {
                let row = tensor_row(x, mu);
                let mut dot = K::ZERO;
                for b in 0..n {
                    dot = dot.add(row[b].mul(vals[b]));
                }
                assert_eq!(dot, naive_horner(&poly, x), "mu={mu} x={:032x}", x.0);
            }
        }
    }

    /// Cross-basis tie (same code space, concretely): the tensor codeword
    /// of v, read on D_mu, is the Lagrange MESSAGE of the SAME polynomial;
    /// extending that message with the Lagrange encoder reproduces the
    /// tensor codeword exactly.
    #[test]
    fn tensor_same_code_as_lagrange() {
        let mut s = 0x5EED_0002u64;
        for mu in [2u32, 3, 5] {
            for lir in [2u32, 3] {
                let n = 1usize << mu;
                let vals: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
                let ext = rs_extend_rate_basis(&vals, lir, PcsBasis::Tensor);
                let msg: Vec<K> = ext[..n].to_vec();
                let ext2 = rs_extend_rate_basis(&msg, lir, PcsBasis::Lagrange);
                assert_eq!(ext, ext2, "mu={mu} lir={lir}");
            }
        }
    }

    // ---------------- kernel-parity butterfly pins ----------------

    /// [kernel-parity] The butterfly equals the OLD tensor encoder path
    /// (staging + g-split descent with its Taylor shifts) element-for-
    /// element, across the shape grid: same values, same positions.
    #[test]
    fn tensor_butterfly_matches_old_path() {
        let mut s = 0x7A17_0000u64;
        for mu in [1u32, 2, 3, 4, 5, 6, 8, 10] {
            for lir in [0u32, 1, 2, 3] {
                let n = 1usize << mu;
                let vals: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
                // old path: tensor staging + subspace eval (the pre-kernel
                // Tensor arm of rs_extend_rate_basis, verbatim)
                let mut staged = vec![K::ZERO; n];
                let mut stg_scr = vec![K::ZERO; n / 2 + 1];
                tensor_basis_into(&vals, &mut staged, &mut stg_scr);
                let want = eval_subspace(&staged, mu + lir);
                let mut got = vec![K::ZERO; n << lir];
                tensor_butterfly_into(&vals, lir, &mut got);
                assert_eq!(got, want, "mu={mu} lir={lir}");
            }
        }
    }

    /// [kernel-parity] The twiddle walk's incremental XOR (gt_w / the
    /// in-pass Gray walk) equals a DIRECT g_l evaluation at the path
    /// point — the linearity identity the zero-mul twiddles stand on,
    /// checked through independent code (g_eval on the reconstructed
    /// point vs the cached chain XOR).
    #[test]
    fn gt_w_matches_direct_g_eval() {
        for l in 0..=8u32 {
            let chain = gt_chain(l);
            for h in [0usize, 1, 2, 3, 5, 17, 127, 255, 1023, 4242] {
                // path point of block h at level l: bit j of h is tau_{l+1+j}
                let mut p = K::ZERO;
                let mut d = h;
                while d != 0 {
                    let j = d.trailing_zeros() as u32;
                    p = p + tower::tau(l + 1 + j);
                    d &= d - 1;
                }
                assert_eq!(
                    gt_w(h, chain),
                    tower::g_eval(l, p),
                    "l={l} h={h} (linearity of the twiddle chain)"
                );
            }
        }
    }

    /// [kernel-parity] The analytic mul count: the walk's per-block twiddle
    /// (via the INDEPENDENT direct g_eval at the path point) and sks
    /// classification reproduce tensor_butterfly_mul_count exactly, and
    /// the count sits at/below the mu/2-per-element model.
    #[test]
    fn tensor_butterfly_mul_model() {
        for &(mu, lir) in [(4u32, 2u32), (6, 3), (8, 3), (10, 2)].iter() {
            let count = tensor_butterfly_mul_count(mu, lir);
            let mut want: u64 = 0;
            for l in 0..mu {
                let stride = 1u64 << l;
                let nblocks = 1u64 << (mu + lir - l - 1);
                let tail = {
                    let s = sks_consts()[l as usize];
                    (!(s.0.is_power_of_two() || s.0 == 0)) as u64
                };
                for h in 0..nblocks {
                    let mut p = K::ZERO;
                    let mut d = h as usize;
                    while d != 0 {
                        let j = d.trailing_zeros() as u32;
                        p = p + tower::tau(l + 1 + j);
                        d &= d - 1;
                    }
                    if tower::g_eval(l, p).0 != 0 {
                        want += stride;
                    }
                    want += tail * stride;
                }
            }
            assert_eq!(count, want, "mu={mu} lir={lir}");
            let model = mu as u64 * (1u64 << (mu - 1)) * (1u64 << lir);
            assert!(
                count <= model,
                "mu={mu} lir={lir}: count {count} exceeds the mu/2 model {model}"
            );
            eprintln!(
                "MULMODEL mu={mu} lir={lir}: {count} general muls for {} out-el = {:.2}/el (model mu/2 = {:.1})",
                1u64 << (mu + lir),
                count as f64 / (1u64 << (mu + lir)) as f64,
                mu as f64 / 2.0
            );
        }
    }

    /// [kernel-parity] The single-bit sks assumption the free tail stands
    /// on, asserted over the whole engine envelope (mu+e <= 24).
    #[test]
    fn sks_consts_all_single_bit() {
        for l in 0..24u32 {
            let s = sks_consts()[l as usize];
            assert!(
                s.0 != 0 && s.0.is_power_of_two(),
                "sks_{l} = {:032x} is not single-bit — the tail degrades to a general mul",
                s.0
            );
        }
    }

    /// [kernel-parity] The parallel butterfly is deterministic across inner
    /// counts and equals the sequential kernel (block-disjoint level
    /// splits; also covered through rs_extend_rate_into_par wiring).
    #[test]
    fn tensor_butterfly_par_matches_sequential() {
        let _g = crate::commit::ENCODE_THREADS_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut s = 0xB17F_0017u64;
        for mu in [8u32, 10, 12] {
            for lir in [2u32, 3] {
                let n = 1usize << mu;
                let vals: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
                let mut want = vec![K::ZERO; n << lir];
                tensor_butterfly_into(&vals, lir, &mut want);
                for &inner in [1usize, 2, 4, 8].iter() {
                    let mut got = vec![K::ZERO; n << lir];
                    tensor_butterfly_into_par(&vals, lir, &mut got, inner);
                    assert_eq!(got, want, "mu={mu} lir={lir} inner={inner}");
                }
            }
        }
    }

    /// [commit-residue small-block ILP] The group-of-4 batched pass
    /// (bf_pair4 path) equals the per-block scalar loop (the landed
    /// s17 pass, verbatim) element-for-element: every small stride,
    /// offsets that exercise the h0 != 0 twiddle walk, block counts
    /// that exercise the tail blocks (nblk % 4), and every sks tail
    /// kind including the degraded General regime the kernel refuses
    /// to batch.
    #[test]
    fn tensor_bf_pass_group4_matches_scalar() {
        let mut s = 0x5A17_2026u64;
        for stride in [1usize, 2, 4, 8] {
            for nblk in [3usize, 4, 5, 7, 12, 33] {
                for h0 in [0usize, 1, 5, 12] {
                    // Real tower constants for a real level; stride 8 =>
                    // level 3 etc. (the pass is level-agnostic).
                    let l = stride.trailing_zeros();
                    let chain = gt_chain(l);
                    let sks = sks_consts()[l as usize];
                    for kind in [
                        ConstKind::Zero,
                        ConstKind::One,
                        const_kind(sks),
                        ConstKind::General(K(0x00FF_EEDD_C0AA_1234_5678_9ABC_DEF0_1111u128)),
                    ] {
                        let two = stride << 1;
                        let orig: Vec<K> = (0..nblk * two).map(|_| rand_k(&mut s)).collect();
                        // Reference: the per-block scalar loop, verbatim
                        // structure of the landed pass (all regimes), with
                        // the twiddle walk on GLOBAL block indices.
                        let mut want = orig.clone();
                        let mut wref = gt_w(h0, chain);
                        for hh in 0..nblk {
                            let hgl = h0 + hh;
                            if hh != 0 {
                                let mut d = (hgl - 1) ^ hgl;
                                while d != 0 {
                                    let j = d.trailing_zeros() as usize;
                                    wref = wref + chain[j];
                                    d &= d - 1;
                                }
                            }
                            let (lo, hi) = want[hh * two..(hh + 1) * two].split_at_mut(stride);
                            match kind {
                                ConstKind::PowX(e) => {
                                    if wref.0 != 0 {
                                        for j in 0..stride {
                                            let y = hi[j];
                                            let t = lo[j] + wref.mul(y);
                                            lo[j] = t;
                                            hi[j] = t + y.mul_pow_x(e);
                                        }
                                    } else {
                                        for j in 0..stride {
                                            hi[j] = lo[j] + hi[j].mul_pow_x(e);
                                        }
                                    }
                                }
                                ConstKind::One => {
                                    if wref.0 != 0 {
                                        for j in 0..stride {
                                            let y = hi[j];
                                            let t = lo[j] + wref.mul(y);
                                            lo[j] = t;
                                            hi[j] = t + y;
                                        }
                                    } else {
                                        for j in 0..stride {
                                            hi[j] = lo[j] + hi[j];
                                        }
                                    }
                                }
                                ConstKind::Zero => {
                                    if wref.0 != 0 {
                                        for j in 0..stride {
                                            let t = lo[j] + wref.mul(hi[j]);
                                            lo[j] = t;
                                            hi[j] = t;
                                        }
                                    } else {
                                        for j in 0..stride {
                                            hi[j] = lo[j];
                                        }
                                    }
                                }
                                ConstKind::General(g) => {
                                    for j in 0..stride {
                                        let y = hi[j];
                                        let t = if wref.0 != 0 {
                                            lo[j] + wref.mul(y)
                                        } else {
                                            lo[j]
                                        };
                                        lo[j] = t;
                                        hi[j] = t + g.mul(y);
                                    }
                                }
                            }
                        }
                        let mut got = orig.clone();
                        tensor_bf_pass(&mut got, h0, stride, chain, kind);
                        assert_eq!(
                            got, want,
                            "stride={stride} nblk={nblk} h0={h0} kind={kind:?}"
                        );
                    }
                }
            }
        }
    }
}
