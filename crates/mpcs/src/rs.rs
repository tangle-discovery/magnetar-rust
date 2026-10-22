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
    let h = n / 2;
    let s2 = s.mul(s);
    for j in 0..h {
        tmp[j] = c[2 * j];
        tmp[h + j] = c[2 * j + 1];
    }
    let (lo, hi) = tmp.split_at_mut(h);
    let (slo, shi) = c.split_at_mut(h);
    shift_inplace(lo, s2, slo);
    shift_inplace(hi, s2, shi);
    for j in 0..h {
        // P(X+s) = (Q_s + s*R_s)(X^2) + X * R_s(X^2).
        let rs = tmp[h + j];
        c[2 * j] = tmp[j] + s.mul(rs);
        c[2 * j + 1] = rs;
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
    assert!(n.is_power_of_two() && n >= 2, "divide_g needs a power-of-two length");
    let d = n.trailing_zeros() as usize;
    let h = n / 2;
    debug_assert_eq!(a.len(), h);
    debug_assert_eq!(b.len(), h);
    let g = tower::g_sparse(d as u32 - 1);
    debug_assert_eq!(g.last().map(|&(j, _)| j + 1), Some(d as u32), "g must be monic");
    // Top block: P[h + t] = B[t] (gamma = 1, j = d-1) + sum_{2^j > t}
    // gamma_j * B[h + t - 2^j] — a descending triangular solve. Split into
    // per-j passes over contiguous ranges (branch-free inner loops).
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
        for t in (0..tmax).rev() {
            b[t] = b[t] + gamma.mul(b[h + t - shift]);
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
        for i in shift..h {
            a[i] = a[i] + gamma.mul(b[i - shift]);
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
    debug_assert_eq!(scratch.len() >= (2 * (dom - d) as usize + 4) * c.len(), true);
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
    // linearity — combine first, then ONE Taylor shift.
    for (cc, bb) in buf_cc.iter_mut().zip(buf_b.iter()) {
        *cc = gtv.mul(*bb);
    }
    for (cc, aa) in buf_cc.iter_mut().zip(buf_a.iter()) {
        *cc = *cc + *aa;
    }
    shift_inplace(buf_cc, tau, stmp);
    let half = out.len() / 2;
    let (lo, hi) = out.split_at_mut(half);
    eval_into(buf_a, dom - 1, lo, rest);
    eval_into(buf_cc, dom - 1, hi, rest);
}

/// Coefficients of the unique poly of deg < 2^k taking values `vals` over
/// V_k — the inverse of `eval_subspace(vals.len() bits, k)`.
pub(crate) fn interp_subspace(vals: &[K]) -> Vec<K> {
    assert!(vals.len().is_power_of_two(), "value count must be a power of two");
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
        *b = (*b + *a).mul(ginv);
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
        for t in 0..h {
            out[base + t] = out[base + t] + gamma.mul(bt[t]);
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
    let a2 = a.mul(a);
    let aw = a + w;
    let aw2 = aw.mul(aw);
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
        rs_extend_rate_into(&msg, lir, &mut cw, &mut ib, &mut is, &mut es);
        let t_full = t2.elapsed();
        eprintln!(
            "BENCH_EXT mu={mu} e={lir}: interp {:0.2}s eval {:0.2}s full {:0.2}s",
            t_interp.as_secs_f64(),
            t_eval.as_secs_f64(),
            t_full.as_secs_f64()
        );
        // raw mul throughput
        let nmul = 1usize << 22;
        let xs: Vec<K> = (0..nmul).map(|i| K((i as u128).wrapping_mul(0x9E3779B97F4A7C15) | 1)).collect();
        let ys: Vec<K> = (0..nmul).map(|i| K(((i as u128) ^ 0x1234_5678_9abc_def0) | 2)).collect();
        let mut acc = K::ZERO;
        let t3 = std::time::Instant::now();
        for i in 0..nmul {
            acc = acc.add(xs[i].mul(ys[i]));
        }
        eprintln!("BENCH_MUL {nmul} muls in {:0.3}s -> {:0.1} ns/mul (acc {:016x})", t3.elapsed().as_secs_f64(), t3.elapsed().as_secs_f64() / nmul as f64 * 1e9, acc.0 as u64);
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
    let dvals: Vec<K> = (0..h)
        .map(|i| (vals[h + i] + a_cos[i]).mul(ginv))
        .collect();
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
    let mu = vals.len().trailing_zeros();
    // [rate-2e18] the codeword over D_{mu+log_inv_rate} IS the interpolated
    // poly evaluated over the whole domain: the subspace point table orders
    // D_{mu+e} as [D_mu, tau_mu+D_mu, ...] — the mask-0..2^e coset order
    // (message block preserved) — so ONE domain-extended eval replaces
    // interp + (2^e-1)x(Taylor shift + eval). Same poly, same points, same
    // positions: identical values (pinned by
    // rs_extend_matches_naive_lagrange_eval).
    let coeffs = fft_interp(vals);
    eval_subspace(&coeffs, mu + log_inv_rate)
}

/// Buffer-carrying `rs_extend_rate` for callers that extend many columns and
/// reuse one set of scratch buffers (the encoder's per-thread working set):
/// writes the 2^{mu+log_inv_rate} codeword directly into `out`
/// (mu = log2(vals.len())), never allocating. `interp_buf` (>= n) and
/// `interp_scratch` (>= 2n) carry the interpolation; `eval_scratch`
/// (>= (2*log_inv_rate + 4)*n) carries the domain-extended evaluation.
/// Buffer contents on entry are arbitrary; identical inputs give identical
/// `out` for any buffer history — the same cores `rs_extend_rate` runs.
pub(crate) fn rs_extend_rate_into(
    vals: &[K],
    log_inv_rate: u32,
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
    interp_into(vals, &mut interp_buf[..n], &mut interp_scratch[..2 * n]);
    eval_into(
        &interp_buf[..n],
        mu + log_inv_rate,
        out,
        &mut eval_scratch[..(2 * log_inv_rate as usize + 4) * n],
    );
}

/// [scale-memory wall] buffer-carrying PARALLEL-leaf variant of
/// [`rs_extend_rate_into`]: the evaluation's (dom-d) coset leaves run on
/// `inner` scoped threads (each owning poly/stmp/eval scratch; thread 0
/// reuses `eval_scratch`), writing disjoint `out` slices. Identical values
/// for any `inner` (same leaf shifts, same per-leaf sequential descent —
/// the structure is `eval_subspace`'s; pinned against the sequential path
/// by `rs_extend_rate_into_matches_allocating_path_with_dirty_buffers`).
pub(crate) fn rs_extend_rate_into_par(
    vals: &[K],
    log_inv_rate: u32,
    out: &mut [K],
    interp_buf: &mut [K],
    interp_scratch: &mut [K],
    eval_scratch: &mut [K],
    inner: usize,
) {
    let mu = vals.len().trailing_zeros();
    let n = vals.len();
    debug_assert_eq!(out.len(), n << log_inv_rate);
    interp_into(vals, &mut interp_buf[..n], &mut interp_scratch[..2 * n]);
    let dom = mu + log_inv_rate;
    let leaves = 1usize << log_inv_rate;
    let threads = inner.max(1).min(leaves);
    if threads <= 1 {
        eval_into(
            &interp_buf[..n],
            dom,
            out,
            &mut eval_scratch[..(2 * log_inv_rate as usize + 4) * n],
        );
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
    invs.iter()
        .map(|&iv| gw.mul(iv))
        .collect()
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
        let _g = crate::commit::ENCODE_THREADS_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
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
                    assert_eq!(got[j], naive_eval_poly(&c, pts[j]), "horner d={d} dom={dom} j={j}");
                }
            }
        }
        // the parallel branch must actually engage somewhere in that grid
        assert!(eval_subspace_threads(256, 17) > 1, "big shapes must parallelize");
        assert_eq!(eval_subspace_threads(256, 8), 1, "filled domain stays sequential");
        assert_eq!(eval_subspace_threads(256, 10), 1, "tiny tables stay sequential");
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
            assert_eq!(
                fft_eval(&c, k, k),
                eval_deg(&c, K::ZERO, k),
                "eval k={k}"
            );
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
            K(((z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9) as u128) << 64 | z.wrapping_mul(0x94D049BB133111EB) as u128)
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
                    let mut es = vec![K::ZERO; (2 * e as usize + 4) * n];
                    rs_extend_rate_into_par(&msg, e, &mut out, &mut ib, &mut is, &mut es, inner);
                    assert_eq!(out, want, "e={e} mu={mu} inner={inner}");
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
                    &mut out,
                    &mut interp_buf,
                    &mut interp_scratch,
                    &mut eval_scratch,
                );
                assert_eq!(out, want, "e={e} mu={mu}");
                // reuse the same buffers for a different message
                let msg2: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
                let want2 = rs_extend_rate(&msg2, e);
                rs_extend_rate_into(
                    &msg2,
                    e,
                    &mut out,
                    &mut interp_buf,
                    &mut interp_scratch,
                    &mut eval_scratch,
                );
                assert_eq!(out, want2, "reuse e={e} mu={mu}");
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
}
