//! Sparse-outer engine for the Virtual-Spartan outer sum-check:
//! `sum_{(u,rho)} eq(tau,(u,rho)) * (Az(u,rho)*Bz(u,rho) + Cz(u,rho))`
//! with `Az = A z_u` NEVER materialized as block tables.
//!
//! Linearity identity: binding the table `rho -> (A z_u)(rho)` along any
//! cube axis equals `A` applied to `z` bound along the same axis, so the
//! engine streams only `z` (one table: K in round 1, F256 afterwards) and
//! keeps the three sparse matrices cache-resident (`nnz ~ 17k` at the v2
//! layout, ~m). Round polynomials are bit-identical to
//! [`msumcheck::R1csEqCheck`] on the same inputs and challenge sequence
//! (pinned by `sparse_outer_matches_dense`).
//!
//! Cube geometry (matches `simd.rs::block_tables`): block index
//! `i = rho * q + u` — instance coordinates are the LOW bits, so instance
//! rounds bind variable 0 first, then row rounds bind the rho axis. The eq
//! factor is held virtually as in `R1csEqCheck` (binding collapses to a
//! scalar); during the instance phase it factors as
//! `eq(u) * eq(rho)` — a per-instance scalar times ONE per-round rho-table.

use crate::r1cs::R1cs;
use mfield::tower256::F256;
use mfield::K;
use msumcheck::vandermonde_pub;

/// Per-pair round-polynomial contribution, Karatsuba form (see
/// `instance_round`): 3 full muls per entry (p0, p1, cx) + t-scalar
/// smalls, the eq u-scalars applied once per pair. Values are exactly
/// Σ_rho e_t·erho·(Az_t·Bz_t + Cz_t) for t = 0..3 — bit-identical to the
/// per-rho-scaled loop by char-2 distributivity.
#[inline]
fn acc_pair_scaled(
    partials: &mut [F256],
    erho: &[F256],
    e0u: F256,
    e1u: F256,
    a0v: &[F256],
    b0v: &[F256],
    c0v: &[F256],
    a1v: &[F256],
    b1v: &[F256],
    c1v: &[F256],
) {
    let de = e0u.add(e1u);
    let e2 = e0u.add(de.mul_small(2));
    let e3 = e0u.add(de.mul_small(3));
    let mut g = [F256::ZERO; 4];
    for rho in 0..erho.len() {
        let er = erho[rho];
        let a0 = a0v[rho];
        let a1 = a1v[rho];
        let b0 = b0v[rho];
        let b1 = b1v[rho];
        let c0 = c0v[rho];
        let c1 = c1v[rho];
        let p0 = a0.mul(b0);
        let p1 = a1.mul(b1);
        let cx = a0.add(a1).mul(b0.add(b1));
        let d = cx.add(p0).add(p1); // = a0*b1 + a1*b0
        // ab_t = p0 + t*d + t^2*cx with FIELD squares: 2^2 = 4, 3^2 = 5
        // (char 2: (1+x)^2 = 1 + x^2) — all t-scalars are mul_small.
        let ab2 = p0.add(d.mul_small(2)).add(cx.mul_small(4));
        let ab3 = p0.add(d.mul_small(3)).add(cx.mul_small(5));
        let dcc = c0.add(c1);
        let c2 = c0.add(dcc.mul_small(2));
        let c3 = c0.add(dcc.mul_small(3));
        g[0] = g[0].add(er.mul(p0.add(c0)));
        g[1] = g[1].add(er.mul(p1.add(c1)));
        g[2] = g[2].add(er.mul(ab2.add(c2)));
        g[3] = g[3].add(er.mul(ab3.add(c3)));
    }
    partials[0] = partials[0].add(e0u.mul(g[0]));
    partials[1] = partials[1].add(e1u.mul(g[1]));
    partials[2] = partials[2].add(e2.mul(g[2]));
    partials[3] = partials[3].add(e3.mul(g[3]));
}

/// Sparse-outer prover for one relation of the dual pair.
pub struct SparseOuter {
    base: R1cs,
    /// Current z over the remaining cube, instance phase layout
    /// `(u, y) -> u * m + y`; emptied at the instance->row boundary.
    z: Vec<F256>,
    /// Round-1 K view (emptied by the first bind).
    z0: Vec<K>,
    /// Row-phase tables az/bz/cz over the remaining rho cube (built at the
    /// phase boundary as A·z_fold, then bound in place).
    row: Option<[Vec<F256>; 3]>,
    log_q: usize,
    tau: Vec<F256>,
    scalar: F256,
    threads: usize,
    /// Per-matrix flag: every coefficient is 0/1 (detected once). The
    /// matvec for such matrices accumulates by masked XOR — multiplication
    /// by 0/1 is exact masking, so values are bit-identical.
    bool_mats: [bool; 3],
}

impl SparseOuter {
    /// `z_flat[u * m + y]` per instance (the base z_tables), the base R1CS
    /// (cloned), and the eq point tau (instance coordinates first).
    pub fn new(z_flat: Vec<K>, base: &R1cs, log_q: usize, tau: Vec<F256>) -> Self {
        let m = base.m();
        assert_eq!(z_flat.len(), (1usize << log_q) * m);
        assert_eq!(tau.len(), log_q + base.log_m);
        let bool_mats = [
            base.a.entries.iter().all(|&(_, _, v)| v.0 & !1u128 == 0),
            base.b.entries.iter().all(|&(_, _, v)| v.0 & !1u128 == 0),
            base.c.entries.iter().all(|&(_, _, v)| v.0 & !1u128 == 0),
        ];
        SparseOuter {
            base: base.clone(),
            z: Vec::new(),
            z0: z_flat,
            row: None,
            log_q,
            tau,
            scalar: F256::ONE,
            threads: 1,
            bool_mats,
        }
    }

    pub fn with_threads(mut self, threads: usize) -> Self {
        self.threads = threads.max(1);
        self
    }

    fn cur_len(&self) -> usize {
        if let Some([a, _, _]) = &self.row {
            a.len()
        } else {
            self.z.len() + self.z0.len()
        }
    }

    pub fn num_rounds(&self) -> usize {
        self.cur_len().trailing_zeros() as usize
    }

    pub fn eq_scalar(&self) -> F256 {
        self.scalar
    }

    #[inline]
    fn z_at(&self, i: usize) -> F256 {
        if self.z0.is_empty() {
            self.z[i]
        } else {
            F256::from_k(self.z0[i])
        }
    }

    /// Degree-3 round polynomial `[c0..c3]`.
    pub fn round_polynomial(&mut self) -> Vec<F256> {
        let len = self.cur_len();
        let m = self.base.m();
        if len == 1 {
            let (a, b, c) = self.terminals();
            return vec![self.scalar.mul(a.mul(b).add(c))];
        }
        let evals = if len > m {
            debug_assert!(self.row.is_none(), "row tables exist in instance phase");
            self.instance_round(len / m, m)
        } else {
            self.row_round(len)
        };
        vandermonde_pub(&evals)
    }

    /// Terminal (vA, vB, vC) after every round is bound.
    pub fn finish(&self) -> [F256; 3] {
        assert_eq!(self.cur_len(), 1);
        let (a, b, c) = self.terminals();
        [a, b, c]
    }

    fn terminals(&self) -> (F256, F256, F256) {
        if let Some([a, b, c]) = &self.row {
            (a[0], b[0], c[0])
        } else {
            // Only reachable when no rounds ran (q = 1 path); compute the
            // row tables on demand.
            let m = self.base.m();
            let (a, b, c) = self.matvec_instance(0, m);
            (a[0], b[0], c[0])
        }
    }

    /// az/bz/cz of instance u as dense m-vectors (entries iterated once;
    /// round 1 multiplies in K and embeds, later rounds in F256).
    fn matvec_instance(&self, u: usize, m: usize) -> (Vec<F256>, Vec<F256>, Vec<F256>) {
        let k_round1 = !self.z0.is_empty();
        let base = u * m;
        let mut run = |ents: &[(u32, u32, K)]| -> Vec<F256> {
            if k_round1 {
                let mut out = vec![K::ZERO; m];
                for &(r, c, v) in ents {
                    let idx = base + c as usize;
                    out[r as usize] = out[r as usize] + v.mul(self.z0[idx]);
                }
                out.iter().map(|&k| F256::from_k(k)).collect()
            } else {
                let mut out = vec![F256::ZERO; m];
                for &(r, c, v) in ents {
                    let idx = base + c as usize;
                    out[r as usize] = out[r as usize].add(F256::from_k(v).mul(self.z[idx]));
                }
                out
            }
        };
        (
            run(&self.base.a.entries),
            run(&self.base.b.entries),
            run(&self.base.c.entries),
        )
    }

    /// eq table over the RHO coordinates (tau[uk..]), pre-scaled by the
    /// running scalar: one XOR-fold multiply per entry.
    fn eq_rho_table(&self, uk: usize, m: usize) -> Vec<F256> {
        let rho_tau = &self.tau[uk..];
        let mut t = vec![F256::ZERO; m];
        t[0] = self.scalar;
        let mut l = 1usize;
        for &tj in rho_tau {
            for q in 0..l {
                let h = t[q].mul(tj);
                t[q + l] = h;
                t[q] = t[q].add(h);
            }
            l *= 2;
        }
        t
    }

    /// Instance-phase round message: cube = (u: q_rem low bits, rho: high),
    /// entries pair along u bit 0; eq factors as eu(u) * erho(rho).
    /// Parallel over u-pairs with fixed chunk boundaries; partial [F256; 4]
    /// XOR-reductions in fixed chunk order (char-2 addition commutes), so
    /// the message is bit-identical for any thread count.
    ///
    /// Round-poly shape (Karatsuba on the u-pair product family): with
    /// p0 = Az0*Bz0, p1 = Az1*Bz1, cx = (Az0+Az1)(Bz0+Bz1) the t-bounds are
    /// ab_t = p0 + t*D + t^2*cx (D = cx+p0+p1) — 3 full multiplies per
    /// (pair, rho) instead of 4, all t-scalars via mul_small/mul_x. The eq
    /// factor splits e_t = e0u + t*(e0u+e1u) per PAIR, so the per-rho sums
    /// g_t = sum_rho erho*(ab_t + cz_t) accumulate UNscaled and scale once
    /// per pair: sum_rho e_t*erho*(...) = e_t*g_t exactly (char-2
    /// distributivity — bit-identical to the per-rho-scaled form).
    fn instance_round(&mut self, q_rem: usize, m: usize) -> [F256; 4] {
        let uk = q_rem.trailing_zeros() as usize; // remaining u coords
        let erho = self.eq_rho_table(uk, m);
        // eq over the remaining u coordinates (small scan).
        let mut eu = vec![F256::ZERO; q_rem];
        eu[0] = F256::ONE;
        let mut l = 1usize;
        for j in 0..uk {
            let tj = self.tau[j];
            for q in 0..l {
                let h = eu[q].mul(tj);
                eu[q + l] = h;
                eu[q] = eu[q].add(h);
            }
            l *= 2;
        }
        let pairs = q_rem / 2;
        let threads = self.threads.min(pairs.max(1));
        let mut partials = vec![F256::ZERO; 4 * threads];
        let clen = pairs.div_ceil(threads).max(1);
        let z0 = &self.z0;
        let z = &self.z;
        let (ea, eb, ec) = (&self.base.a.entries, &self.base.b.entries, &self.base.c.entries);
        let blocks: Vec<&mut [F256]> = partials.chunks_mut(4).collect();
        std::thread::scope(|s| {
            let mut handles = Vec::new();
            for (c, partials) in blocks.into_iter().enumerate() {
                let erho = &erho;
                let eu = &eu;
                let bm = &self.bool_mats;
                handles.push(s.spawn(move || {
                    let start = c * clen;
                    let end = ((c + 1) * clen).min(pairs);
                    if start >= end {
                        return;
                    }
                    let k_round1 = !z0.is_empty();
                    // per-thread matvec scratch, REUSED across pairs (the
                    // previous fresh m-length Vec per matvec memset
                    // ~512KB*6 per pair — gigabytes of pure zeroing).
                    if k_round1 {
                        let (mut k0, mut k1, mut k2, mut k3, mut k4, mut k5) = (
                            vec![K::ZERO; m], vec![K::ZERO; m], vec![K::ZERO; m],
                            vec![K::ZERO; m], vec![K::ZERO; m], vec![K::ZERO; m],
                        );
                        let (mut f0, mut f1, mut f2, mut f3, mut f4, mut f5) = (
                            vec![F256::ZERO; m], vec![F256::ZERO; m], vec![F256::ZERO; m],
                            vec![F256::ZERO; m], vec![F256::ZERO; m], vec![F256::ZERO; m],
                        );
                        let mv = |ents: &[(u32, u32, K)], is_bool: bool, base: usize, out: &mut Vec<K>| {
                            for slot in out.iter_mut() {
                                *slot = K::ZERO;
                            }
                            if is_bool {
                                for &(r, c2, val) in ents {
                                    if val.0 & 1 == 1 {
                                        let idx = base + c2 as usize;
                                        out[r as usize] = out[r as usize] + z0[idx];
                                    }
                                }
                            } else {
                                for &(r, c2, val) in ents {
                                    let idx = base + c2 as usize;
                                    out[r as usize] = out[r as usize] + val.mul(z0[idx]);
                                }
                            }
                        };
                        for u2 in start..end {
                            let (b0u, b1u) = (2 * u2 * m, (2 * u2 + 1) * m);
                            mv(ea, bm[0], b0u, &mut k0);
                            mv(eb, bm[1], b0u, &mut k1);
                            mv(ec, bm[2], b0u, &mut k2);
                            mv(ea, bm[0], b1u, &mut k3);
                            mv(eb, bm[1], b1u, &mut k4);
                            mv(ec, bm[2], b1u, &mut k5);
                            // embed to the F256 accumulator view (struct copies)
                            for rho in 0..m {
                                f0[rho] = F256::from_k(k0[rho]);
                                f1[rho] = F256::from_k(k1[rho]);
                                f2[rho] = F256::from_k(k2[rho]);
                                f3[rho] = F256::from_k(k3[rho]);
                                f4[rho] = F256::from_k(k4[rho]);
                                f5[rho] = F256::from_k(k5[rho]);
                            }
                            acc_pair_scaled(
                                partials, erho, eu[2 * u2], eu[2 * u2 + 1],
                                &f0, &f1, &f2, &f3, &f4, &f5,
                            );
                        }
                    } else {
                        let (mut f0, mut f1, mut f2, mut f3, mut f4, mut f5) = (
                            vec![F256::ZERO; m], vec![F256::ZERO; m], vec![F256::ZERO; m],
                            vec![F256::ZERO; m], vec![F256::ZERO; m], vec![F256::ZERO; m],
                        );
                        let mv = |ents: &[(u32, u32, K)], is_bool: bool, base: usize, out: &mut Vec<F256>| {
                            for slot in out.iter_mut() {
                                *slot = F256::ZERO;
                            }
                            if is_bool {
                                for &(r, c2, val) in ents {
                                    if val.0 & 1 == 1 {
                                        let idx = base + c2 as usize;
                                        out[r as usize] = out[r as usize].add(z[idx]);
                                    }
                                }
                            } else {
                                for &(r, c2, val) in ents {
                                    let idx = base + c2 as usize;
                                    out[r as usize] = out[r as usize].add(F256::from_k(val).mul(z[idx]));
                                }
                            }
                        };
                        for u2 in start..end {
                            let (b0u, b1u) = (2 * u2 * m, (2 * u2 + 1) * m);
                            mv(ea, bm[0], b0u, &mut f0);
                            mv(eb, bm[1], b0u, &mut f1);
                            mv(ec, bm[2], b0u, &mut f2);
                            mv(ea, bm[0], b1u, &mut f3);
                            mv(eb, bm[1], b1u, &mut f4);
                            mv(ec, bm[2], b1u, &mut f5);
                            acc_pair_scaled(
                                partials, erho, eu[2 * u2], eu[2 * u2 + 1],
                                &f0, &f1, &f2, &f3, &f4, &f5,
                            );
                        }
                    }
                }));
            }
            for h in handles {
                let _ = h.join();
            }
        });
        let mut acc = [F256::ZERO; 4];
        for c in 0..threads {
            for t in 0..4 {
                acc[t] = acc[t].add(partials[c * 4 + t]);
            }
        }
        acc
    }

    /// Row-phase round message: cube = rho only, entries pair along rho
    /// bit 0; row tables bound in place between rounds. Same Karatsuba
    /// product family as the instance phase (3 full muls per pair; the eq
    /// values are per-entry, so e_t scales per pair).
    fn row_round(&mut self, len: usize) -> [F256; 4] {
        if self.row.is_none() {
            // Phase boundary: az = A * z_fold over the single folded z.
            let m = self.base.m();
            debug_assert_eq!(self.cur_len(), m);
            let (a, b, c) = self.matvec_instance(0, m);
            self.row = Some([a, b, c]);
            self.z = Vec::new();
            self.z0 = Vec::new();
        }
        let [az, bz, cz] = self.row.as_ref().unwrap();
        let mut eqv = vec![F256::ZERO; len];
        eqv[0] = self.scalar;
        let mut l = 1usize;
        for &tj in &self.tau {
            for q in 0..l {
                let h = eqv[q].mul(tj);
                eqv[q + l] = h;
                eqv[q] = eqv[q].add(h);
            }
            l *= 2;
        }
        let pairs = len / 2;
        let threads = self.threads.min(pairs.max(1));
        let mut partials = vec![F256::ZERO; 4 * threads];
        let clen = pairs.div_ceil(threads).max(1);
        let blocks: Vec<&mut [F256]> = partials.chunks_mut(4).collect();
        std::thread::scope(|s| {
            let mut handles = Vec::new();
            for (c, partials) in blocks.into_iter().enumerate() {
                let eqv = &eqv;
                handles.push(s.spawn(move || {
                    let start = c * clen;
                    let end = ((c + 1) * clen).min(pairs);
                    for i in start..end {
                        let e0 = eqv[2 * i];
                        let e1 = eqv[2 * i + 1];
                        let a0 = az[2 * i];
                        let a1 = az[2 * i + 1];
                        let b0 = bz[2 * i];
                        let b1 = bz[2 * i + 1];
                        let cc0 = cz[2 * i];
                        let cc1 = cz[2 * i + 1];
                        let de = e0.add(e1);
                        let e2 = e0.add(de.mul_small(2));
                        let e3 = e0.add(de.mul_small(3));
                        // Karatsuba product family (see instance_round);
                        // t^2 as FIELD squares: 4 and 5 (char 2).
                        let p0 = a0.mul(b0);
                        let p1 = a1.mul(b1);
                        let cx = a0.add(a1).mul(b0.add(b1));
                        let d = cx.add(p0).add(p1);
                        let ab2 = p0.add(d.mul_small(2)).add(cx.mul_small(4));
                        let ab3 = p0.add(d.mul_small(3)).add(cx.mul_small(5));
                        let dcc = cc0.add(cc1);
                        let c2 = cc0.add(dcc.mul_small(2));
                        let c3 = cc0.add(dcc.mul_small(3));
                        partials[0] = partials[0].add(e0.mul(p0.add(cc0)));
                        partials[1] = partials[1].add(e1.mul(p1.add(cc1)));
                        partials[2] = partials[2].add(e2.mul(ab2.add(c2)));
                        partials[3] = partials[3].add(e3.mul(ab3.add(c3)));
                    }
                }));
            }
            for h in handles {
                let _ = h.join();
            }
        });
        let mut acc = [F256::ZERO; 4];
        for c in 0..threads {
            for t in 0..4 {
                acc[t] = acc[t].add(partials[c * 4 + t]);
            }
        }
        acc
    }

    /// Bind cube variable 0 at `c` (drawn from the round message).
    pub fn bind(&mut self, c: F256) {
        let len = self.cur_len();
        if len == 1 {
            return;
        }
        self.scalar = self.scalar.mul(
            F256::ONE
                .add(c)
                .mul(F256::ONE.add(self.tau[0]))
                .add(c.mul(self.tau[0])),
        );
        self.tau.remove(0);
        let m = self.base.m();
        if len > m {
            // Instance phase: fold z along u (pairs of instance slices).
            // Parallel over u-pair blocks with FIXED m-aligned boundaries:
            // every output slot is written by exactly one worker as a pure
            // function of the inputs (bit-identical for any thread count).
            let q_rem = len / m;
            let half = len / 2;
            let mut nz: Vec<F256> = vec![F256::ZERO; half];
            let pair = |x0: F256, x1: F256| x0.add(c.mul(x0.add(x1)));
            let upairs = q_rem / 2;
            let threads = self.threads.min(upairs.max(1));
            let clen = upairs.div_ceil(threads).max(1) * m;
            let z0 = &self.z0;
            let z = &self.z;
            let blocks: Vec<&mut [F256]> = nz.chunks_mut(clen).collect();
            std::thread::scope(|s| {
                let mut handles = Vec::new();
                for (bi, blk) in blocks.into_iter().enumerate() {
                    handles.push(s.spawn(move || {
                        let u0 = (bi * clen) / m;
                        for (k, out) in blk.iter_mut().enumerate() {
                            let u2 = u0 + k / m;
                            let y = k % m;
                            let i0 = (2 * u2) * m + y;
                            let i1 = (2 * u2 + 1) * m + y;
                            let x0 = if z0.is_empty() { z[i0] } else { F256::from_k(z0[i0]) };
                            let x1 = if z0.is_empty() { z[i1] } else { F256::from_k(z0[i1]) };
                            *out = pair(x0, x1);
                        }
                    }));
                }
                for h in handles {
                    let _ = h.join();
                }
            });
            self.z = nz;
            self.z0 = Vec::new();
        } else if self.row.is_some() {
            let [a, b, cc] = self.row.as_mut().unwrap();
            for v in [a, b, cc] {
                let half = v.len() / 2;
                let threads = self.threads.min(half.max(1));
                let clen = half.div_ceil(threads).max(1);
                let mut scratch = vec![F256::ZERO; half];
                {
                    let src: &[F256] = &v[..];
                    let blocks: Vec<&mut [F256]> = scratch.chunks_mut(clen).collect();
                    std::thread::scope(|s| {
                        let mut handles = Vec::new();
                        for (bi, blk) in blocks.into_iter().enumerate() {
                            handles.push(s.spawn(move || {
                                let base = bi * clen;
                                for (k, out) in blk.iter_mut().enumerate() {
                                    let i = base + k;
                                    *out = src[2 * i].add(c.mul(src[2 * i].add(src[2 * i + 1])));
                                }
                            }));
                        }
                        for h in handles {
                            let _ = h.join();
                        }
                    });
                }
                v[..half].copy_from_slice(&scratch);
                v.truncate(half);
            }
        } else {
            unreachable!(
                "row-phase bind before the row tables were built \
                 (round_polynomial must run first)"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::r1cs::{Mat, SparseMat};
    use msumcheck::R1csEqCheck;

    fn splitmix(s: &mut u64) -> u64 {
        *s = s.wrapping_add(0x9E3779B97F4A7C15);
        let z = *s;
        let z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB)
    }

    fn rand_k(s: &mut u64) -> K {
        K(((splitmix(s) as u128) << 64) | splitmix(s) as u128)
    }

    fn rand_f256(s: &mut u64) -> F256 {
        F256 {
            lo: rand_k(s),
            hi: rand_k(s),
        }
    }

    /// The sparse-outer engine must produce BIT-IDENTICAL round
    /// polynomials, terminals, and eq scalar to the dense R1csEqCheck on
    /// identical challenge sequences, at synthetic and real shapes.
    #[test]
    fn sparse_outer_matches_dense() {
        let mut s = 0x5EED_2026u64;
        for (log_q, log_m) in [(2usize, 4usize), (3, 4), (2, 6), (3, 8), (7, 14)] {
            let q = 1usize << log_q;
            let m = 1usize << log_m;
            // Random sparse-ish matrices with ~1.5 nnz per row.
            let mut mk = || -> SparseMat {
                let mut ents = Vec::new();
                for row in 0..m as u32 {
                    for _ in 0..2 {
                        let col = (splitmix(&mut s) % m as u64) as u32;
                        let v = rand_k(&mut s);
                        if v != K::ZERO {
                            ents.push((row, col, v));
                        }
                    }
                }
                ents.sort_by_key(|&(r, c, _)| (r, c));
                ents.dedup_by_key(|&mut (r, c, _)| (r, c));
                SparseMat::from_entries(m, m, ents)
            };
            let a = mk();
            let b = mk();
            let c = mk();
            let base = R1cs::new(a.clone(), b.clone(), c.clone(), m / 2, m / 2 - 1)
                .unwrap();
            let z_flat: Vec<K> = (0..q * m).map(|_| rand_k(&mut s)).collect();
            let n = log_q + log_m;
            let tau: Vec<F256> = (0..n).map(|_| rand_f256(&mut s)).collect();
            let chals: Vec<F256> = (0..n).map(|_| rand_f256(&mut s)).collect();

            // Dense reference: block tables as simd.rs builds them.
            let block = |mat: &SparseMat| -> Vec<K> {
                let mut t = vec![K::ZERO; q * m];
                for u in 0..q {
                    let mut az = vec![K::ZERO; m];
                    for &(r, c, v) in &mat.entries {
                        az[r as usize] = az[r as usize] + v.mul(z_flat[u * m + c as usize]);
                    }
                    for rho in 0..m {
                        t[rho * q + u] = az[rho];
                    }
                }
                t
            };
            let az = block(&a);
            let bz = block(&b);
            let cz = block(&c);

            let mut dense = R1csEqCheck::new_k(az, bz, cz, tau.clone());
            let mut sparse = SparseOuter::new(z_flat.clone(), &base, log_q, tau.clone());
            assert_eq!(dense.num_rounds(), sparse.num_rounds());
            for (r, &ch) in chals.iter().enumerate() {
                let pd = dense.round_polynomial();
                let ps = sparse.round_polynomial();
                assert_eq!(pd, ps, "round {r} (log_q {log_q}, log_m {log_m})");
                dense.bind(ch);
                sparse.bind(ch);
            }
            let eq_d = dense.eq_scalar();
            let fd = dense.finish();
            let fs = sparse.finish();
            assert_eq!(fd, fs, "terminals (log_q {log_q}, log_m {log_m})");
            assert_eq!(eq_d, sparse.eq_scalar(), "eq scalar");
        }
    }
}
