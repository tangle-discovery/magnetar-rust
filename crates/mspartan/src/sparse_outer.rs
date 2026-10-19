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
}

impl SparseOuter {
    /// `z_flat[u * m + y]` per instance (the base z_tables), the base R1CS
    /// (cloned), and the eq point tau (instance coordinates first).
    pub fn new(z_flat: Vec<K>, base: &R1cs, log_q: usize, tau: Vec<F256>) -> Self {
        let m = base.m();
        assert_eq!(z_flat.len(), (1usize << log_q) * m);
        assert_eq!(tau.len(), log_q + base.log_m);
        SparseOuter {
            base: base.clone(),
            z: Vec::new(),
            z0: z_flat,
            row: None,
            log_q,
            tau,
            scalar: F256::ONE,
            threads: 1,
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
                handles.push(s.spawn(move || {
                    let k_round1 = !z0.is_empty();
                    // per-thread scratch for the two matvec vectors
                    let mut v = |ents: &[(u32, u32, K)], base: usize| -> Vec<F256> {
                        if k_round1 {
                            let mut out = vec![K::ZERO; m];
                            for &(r, c2, val) in ents {
                                let idx = base + c2 as usize;
                                out[r as usize] = out[r as usize] + val.mul(z0[idx]);
                            }
                            out.iter().map(|&k| F256::from_k(k)).collect()
                        } else {
                            let mut out = vec![F256::ZERO; m];
                            for &(r, c2, val) in ents {
                                let idx = base + c2 as usize;
                                out[r as usize] = out[r as usize].add(F256::from_k(val).mul(z[idx]));
                            }
                            out
                        }
                    };
                    let start = c * clen;
                    let end = ((c + 1) * clen).min(pairs);
                    for u2 in start..end {
                        let (b0u, b1u) = (2 * u2 * m, (2 * u2 + 1) * m);
                        let a0v = v(ea, b0u);
                        let b0v = v(eb, b0u);
                        let c0v = v(ec, b0u);
                        let a1v = v(ea, b1u);
                        let b1v = v(eb, b1u);
                        let c1v = v(ec, b1u);
                        let e0u = eu[2 * u2];
                        let e1u = eu[2 * u2 + 1];
                        for rho in 0..m {
                            let er = erho[rho];
                            let e0 = e0u.mul(er);
                            let e1 = e1u.mul(er);
                            let a0 = a0v[rho];
                            let a1 = a1v[rho];
                            let b0 = b0v[rho];
                            let b1 = b1v[rho];
                            let cc0 = c0v[rho];
                            let cc1 = c1v[rho];
                            let da = a0.add(a1);
                            let db = b0.add(b1);
                            let dcc = cc0.add(cc1);
                            let de = e0.add(e1);
                            partials[0] = partials[0].add(e0.mul(a0.mul(b0).add(cc0)));
                            partials[1] = partials[1].add(e1.mul(a1.mul(b1).add(cc1)));
                            let a2 = a0.add(da.mul_small(2));
                            let b2 = b0.add(db.mul_small(2));
                            let c2 = cc0.add(dcc.mul_small(2));
                            let e2 = e0.add(de.mul_small(2));
                            partials[2] = partials[2].add(e2.mul(a2.mul(b2).add(c2)));
                            let a3 = a0.add(da.mul_small(3));
                            let b3 = b0.add(db.mul_small(3));
                            let c3 = cc0.add(dcc.mul_small(3));
                            let e3 = e0.add(de.mul_small(3));
                            partials[3] = partials[3].add(e3.mul(a3.mul(b3).add(c3)));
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
    /// bit 0; row tables bound in place between rounds.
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
                        let da = a0.add(a1);
                        let db = b0.add(b1);
                        let dcc = cc0.add(cc1);
                        let de = e0.add(e1);
                        partials[0] = partials[0].add(e0.mul(a0.mul(b0).add(cc0)));
                        partials[1] = partials[1].add(e1.mul(a1.mul(b1).add(cc1)));
                        let a2 = a0.add(da.mul_small(2));
                        let b2 = b0.add(db.mul_small(2));
                        let c2 = cc0.add(dcc.mul_small(2));
                        let e2 = e0.add(de.mul_small(2));
                        partials[2] = partials[2].add(e2.mul(a2.mul(b2).add(c2)));
                        let a3 = a0.add(da.mul_small(3));
                        let b3 = b0.add(db.mul_small(3));
                        let c3 = cc0.add(dcc.mul_small(3));
                        let e3 = e0.add(de.mul_small(3));
                        partials[3] = partials[3].add(e3.mul(a3.mul(b3).add(c3)));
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
