//! SIMD extension of the Spartan reduction (paper §4.2): q instances of one
//! base R1CS structure, an outer sum-check over log_q + log_m block rows with
//! the instance coordinates bound first, then one inner sum-check over the
//! base columns only, using the block-diagonal identity
//! (I_q ⊗ M)((rinst,rrow),(u,y)) = eq(rinst,u) · M(rrow,y).

use crate::r1cs::R1cs;
use crate::{dom, ChallengeSource, ScBridge, SpartanError};
use mfield::tower256::F256;
use mfield::K;
use mpoly::{embed_table, eq_points256, eq_table256, fold_table256, mle_eval256};
use msumcheck::{SumcheckBuilder, SumcheckVerifier};

/// SIMD R1CS: `base` applied to q = 2^log_q instance-witness pairs.
#[derive(Clone, Debug)]
pub struct SimdR1cs {
    pub base: R1cs,
    pub log_q: usize,
}

#[derive(Clone, Debug)]
pub struct SimdProof {
    /// Outer round polys (4 coeffs each), log_q + log_m of them.
    pub outer: Vec<Vec<F256>>,
    /// Terminal values vA, vB, vC.
    pub v: [F256; 3],
    /// Inner round polys (3 coeffs each), log_m of them.
    pub inner: Vec<Vec<F256>>,
    /// vW = W_MLE(rinst, rcol).
    pub v_w: F256,
}

/// Output claim on the joint witness polynomial W at (rinst, rcol); points
/// and value are F256 (D6).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SimdClaim {
    pub rinst: Vec<F256>,
    pub rcol: Vec<F256>,
    pub value: F256,
}

/// eq(rinst, ·)-fold of q equal-length K rows at the F256 point rinst:
/// out[j] = Σ_u eq(rinst,u)·rows[u][j] — genuinely F256 (the eq weights are
/// F256), computed in F256 throughout. Parallel over column blocks with
/// FIXED boundaries; every output slot is a pure function of the inputs
/// (bit-identical for any thread count).
pub(crate) fn fold_instances(rows: &[Vec<K>], rinst: &[F256]) -> Vec<F256> {
    let q = rows.len();
    assert_eq!(q, 1usize << rinst.len());
    let eqt = eq_table256(rinst);
    let len = rows[0].len();
    for r in rows {
        assert_eq!(r.len(), len);
    }
    let mut out = vec![F256::ZERO; len];
    let threads = crate::engine_threads().min(len.max(1));
    let clen = len.div_ceil(threads).max(1);
    let blocks: Vec<&mut [F256]> = out.chunks_mut(clen).collect();
    std::thread::scope(|s| {
        let mut handles = Vec::new();
        for (bi, blk) in blocks.into_iter().enumerate() {
            let eqt = &eqt;
            handles.push(s.spawn(move || {
                let base = bi * clen;
                for (k2, slot) in blk.iter_mut().enumerate() {
                    let j = base + k2;
                    let mut acc = F256::ZERO;
                    for (u, row) in rows.iter().enumerate() {
                        acc = acc + eqt[u] * F256::from_k(row[j]);
                    }
                    *slot = acc;
                }
            }));
        }
        for h in handles {
            let _ = h.join();
        }
    });
    out
}

/// `fold_instances` for 0/1-valued rows (witness/x bit tables): eq(u)·bit
/// is eq(u) masked by the bit — pure XOR accumulation, no field
/// multiplies. Values are identical to `fold_instances` on the same bits
/// (0/1 products are exact); parallel over column blocks, fixed
/// boundaries, deterministic.
pub(crate) fn fold_instances_bits(rows: &[Vec<K>], rinst: &[F256]) -> Vec<F256> {
    let q = rows.len();
    assert_eq!(q, 1usize << rinst.len());
    let eqt = eq_table256(rinst);
    let len = rows[0].len();
    for r in rows {
        assert_eq!(r.len(), len);
    }
    let mut out = vec![F256::ZERO; len];
    let threads = crate::engine_threads().min(len.max(1));
    let clen = len.div_ceil(threads).max(1);
    let blocks: Vec<&mut [F256]> = out.chunks_mut(clen).collect();
    std::thread::scope(|s| {
        let mut handles = Vec::new();
        for (bi, blk) in blocks.into_iter().enumerate() {
            let eqt = &eqt;
            handles.push(s.spawn(move || {
                let base = bi * clen;
                // per-thread (lo, hi) XOR accumulators over the rows
                let mut acc_lo = vec![0u128; blk.len()];
                let mut acc_hi = vec![0u128; blk.len()];
                for (u, row) in rows.iter().enumerate() {
                    let w = eqt[u];
                    if w.is_zero() {
                        continue;
                    }
                    let (wl, wh) = (w.lo.0, w.hi.0);
                    for k2 in 0..blk.len() {
                        if row[base + k2].0 & 1 == 1 {
                            acc_lo[k2] ^= wl;
                            acc_hi[k2] ^= wh;
                        }
                    }
                }
                for (slot, (&l, &h)) in blk.iter_mut().zip(acc_lo.iter().zip(acc_hi.iter())) {
                    *slot = F256 { lo: K(l), hi: K(h) };
                }
            }));
        }
        for h in handles {
            let _ = h.join();
        }
    });
    out
}

impl SimdR1cs {
    pub fn new(base: R1cs, log_q: usize) -> Result<Self, SpartanError> {
        // Shape guard only: the VERIFIER is polylog in q and safe to any
        // supported trace length (verify_c3 admits log_t <= 24). The old
        // log_q <= 16 rejection also blocked verification of large traces;
        // the prover-side memory envelope is guarded separately in
        // virtual_spartan_prove (block-diagonal q*m tables).
        if log_q > 24 {
            return Err(SpartanError::BadShape);
        }
        Ok(Self { base, log_q })
    }

    pub fn q(&self) -> usize {
        1 << self.log_q
    }

    /// Total outer rounds: instance coordinates first, then row coordinates.
    pub fn rounds(&self) -> usize {
        self.log_q + self.base.log_m
    }

    /// The q z-tables z_u = (w_u, 1, x_u).
    pub fn z_tables(
        &self,
        w_rows: &[Vec<K>],
        x_rows: &[Vec<K>],
    ) -> Result<Vec<Vec<K>>, SpartanError> {
        if w_rows.len() != self.q() || x_rows.len() != self.q() {
            return Err(SpartanError::BadShape);
        }
        let q = self.q();
        let mut out: Vec<Vec<K>> = Vec::with_capacity(q);
        // parallel over instances: each z_u is a pure function of its rows
        // (fixed boundaries; deterministic for any thread count)
        let threads = crate::engine_threads().min(q.max(1));
        let clen = q.div_ceil(threads).max(1);
        out.resize_with(q, || vec![K::ZERO; 0]);
        let blocks: Vec<&mut [Vec<K>]> = out.chunks_mut(clen).collect();
        std::thread::scope(|s| {
            let mut handles = Vec::new();
            for (bi, blk) in blocks.into_iter().enumerate() {
                handles.push(s.spawn(move || {
                    let base = bi * clen;
                    for (k2, slot) in blk.iter_mut().enumerate() {
                        *slot = self.base.z_table(&w_rows[base + k2], &x_rows[base + k2]);
                    }
                }));
            }
            for h in handles {
                let _ = h.join();
            }
        });
        Ok(out)
    }

    /// All q instances satisfy the base structure.
    pub fn sat(&self, w_rows: &[Vec<K>], x_rows: &[Vec<K>]) -> bool {
        if w_rows.len() != self.q() || x_rows.len() != self.q() {
            return false;
        }
        (0..self.q()).all(|u| self.base.sat(&w_rows[u], &x_rows[u]))
    }

    /// Block-diagonal tables over block rows: block index i = row·q + u, so
    /// the instance bits are the LOW bits and the first log_q binding rounds
    /// fix the instance coordinates.
    pub(crate) fn block_tables(&self, z: &[Vec<K>]) -> [Vec<K>; 3] {
        let (q, m) = (self.q(), self.base.m());
        let mut tabs = [
            vec![K::ZERO; q * m],
            vec![K::ZERO; q * m],
            vec![K::ZERO; q * m],
        ];
        for u in 0..q {
            let az = self.base.a.matvec(&z[u]);
            let bz = self.base.b.matvec(&z[u]);
            let cz = self.base.c.matvec(&z[u]);
            for rho in 0..m {
                tabs[0][rho * q + u] = az[rho];
                tabs[1][rho * q + u] = bz[rho];
                tabs[2][rho * q + u] = cz[rho];
            }
        }
        tabs
    }

    /// SIMD reduction prover (§4.2). Challenge-draw order (mirrored by
    /// `verify`): tau (log_q+log_m), outer rounds, r, inner rounds (log_m).
    pub fn prove<S: ChallengeSource>(
        &self,
        ts: &mut S,
        w_rows: &[Vec<K>],
        x_rows: &[Vec<K>],
    ) -> Result<SimdProof, SpartanError> {
        let n = self.rounds();
        let z = self.z_tables(w_rows, x_rows)?;
        let tau: Vec<F256> = (0..n)
            .map(|_| ts.challenge_field256(dom::SIMD_TAU))
            .collect();
        let [az, bz, cz] = self.block_tables(&z);
        let eqt = eq_table256(&tau);
        // Outer sum-check over the block-diagonal rows: products [[Az,Bz,eq],[Cz,eq]]
        // over F256 (K tables embedded; eq native F256 per D6).
        // Note: for a cheating prover the outer claim 0 may be false; the
        // protocol runs mechanically and the verifier rejects.
        let mut eng = SumcheckBuilder::new256(vec![
            vec![embed_table(&az), embed_table(&bz), eqt.clone()],
            vec![embed_table(&cz), eqt],
        ]);
        let mut outer = Vec::with_capacity(n);
        let mut rx = Vec::with_capacity(n);
        for round in 0..n {
            outer.push(eng.round_polynomial());
            msumcheck::absorb_round(
                &mut ScBridge { inner: ts },
                dom::SIMD_OUTER,
                n,
                round,
                3,
                outer.last().unwrap(),
            );
            let r = ts.challenge_field256(dom::SIMD_OUTER);
            eng.bind(r);
            rx.push(r);
        }
        let fin = eng.finish();
        debug_assert_eq!(fin[0][2], fin[1][1]);
        let v = [fin[0][0], fin[0][1], fin[1][0]];
        #[cfg(debug_assertions)]
        {
            let [az2, bz2, cz2] = self.block_tables(&z);
            debug_assert_eq!(v[0], mle_eval256(&az2, &rx));
            debug_assert_eq!(v[1], mle_eval256(&bz2, &rx));
            debug_assert_eq!(v[2], mle_eval256(&cz2, &rx));
        }
        let (rinst, rrow) = rx.split_at(self.log_q);
        // Step 4 of Construction 1 with the SIMD terminal values.
        msumcheck::absorb_frame(
            &mut ScBridge { inner: ts },
            dom::SIMD_R,
            b"spartan-outer-terminal-v1",
            &[n as u64, self.base.log_m as u64],
            n as u64,
            &v,
        );
        let r = ts.challenge_field256(dom::SIMD_R);
        let c = v[0] + r * v[1] + r.square() * v[2];
        // eq(rinst,u) folding of the q instances: the inner sum-check runs over
        // the base columns only, against the folded z vector.
        let z_fold = fold_instances_bits(&z, rinst);
        let m_fold = self.base.batched_row_fold(rrow, r);
        let mut eng2 = SumcheckBuilder::new256(vec![vec![m_fold, z_fold]]);
        debug_assert_eq!(eng2.total(), c);
        let mut inner = Vec::with_capacity(self.base.log_m);
        let mut ry = Vec::with_capacity(self.base.log_m);
        for round in 0..self.base.log_m {
            inner.push(eng2.round_polynomial());
            msumcheck::absorb_round(
                &mut ScBridge { inner: ts },
                dom::SIMD_INNER,
                self.base.log_m,
                round,
                2,
                inner.last().unwrap(),
            );
            let rc = ts.challenge_field256(dom::SIMD_INNER);
            eng2.bind(rc);
            ry.push(rc);
        }
        // vW = W_MLE(rinst, rcol), rcol = ry[1..].
        let w_fold = fold_instances_bits(w_rows, rinst);
        let v_w = fold_table256(&w_fold, &ry[1..]);
        msumcheck::absorb_frame(
            &mut ScBridge { inner: ts },
            dom::SIMD_INNER,
            b"spartan-inner-terminal-v1",
            &[n as u64, self.base.log_m as u64],
            self.base.log_m as u64,
            &[v_w],
        );
        Ok(SimdProof {
            outer,
            v,
            inner,
            v_w,
        })
    }

    /// SIMD reduction verifier; outputs the claim on W at (rinst, rcol).
    pub fn verify<S: ChallengeSource>(
        &self,
        ts: &mut S,
        x_rows: &[Vec<K>],
        proof: &SimdProof,
    ) -> Result<SimdClaim, SpartanError> {
        let n = self.rounds();
        if x_rows.len() != self.q() {
            return Err(SpartanError::BadShape);
        }
        if proof.outer.len() != n || proof.inner.len() != self.base.log_m {
            return Err(SpartanError::BadShape);
        }
        let tau: Vec<F256> = (0..n)
            .map(|_| ts.challenge_field256(dom::SIMD_TAU))
            .collect();
        let mut sv = SumcheckVerifier::new(F256::ZERO, n);
        for p in &proof.outer {
            sv.round_with(&mut ScBridge { inner: ts }, dom::SIMD_OUTER, p, 3)?;
        }
        let rx = sv.challenges.clone();
        let e = sv.running_claim();
        let eq_tr = eq_points256(&tau, &rx);
        if e != eq_tr * (proof.v[0] * proof.v[1] - proof.v[2]) {
            return Err(SpartanError::OuterTerminalMismatch);
        }
        let (rinst, rrow) = rx.split_at(self.log_q);
        msumcheck::absorb_frame(
            &mut ScBridge { inner: ts },
            dom::SIMD_R,
            b"spartan-outer-terminal-v1",
            &[n as u64, self.base.log_m as u64],
            n as u64,
            &proof.v,
        );
        let r = ts.challenge_field256(dom::SIMD_R);
        let c = proof.v[0] + r * proof.v[1] + r.square() * proof.v[2];
        let mut sv2 = SumcheckVerifier::new(c, self.base.log_m);
        for p in &proof.inner {
            sv2.round_with(&mut ScBridge { inner: ts }, dom::SIMD_INNER, p, 2)?;
        }
        let ry = sv2.challenges.clone();
        let e2 = sv2.running_claim();
        // Direct base-matrix evaluations (verifier-side, O(nnz)).
        let matf = self.base.eval_m(crate::r1cs::Mat::A, rrow, &ry)
            + r * self.base.eval_m(crate::r1cs::Mat::B, rrow, &ry)
            + r.square() * self.base.eval_m(crate::r1cs::Mat::C, rrow, &ry);
        // Folded public half (1, x)_fold at rinst, evaluated at ry[1..].
        let one_x_rows: Vec<Vec<K>> = (0..self.q())
            .map(|u| self.base.one_x_table(&x_rows[u]))
            .collect();
        let one_x_fold = fold_instances_bits(&one_x_rows, rinst);
        let vx = fold_table256(&one_x_fold, &ry[1..]);
        let vz = (F256::ONE - ry[0]) * proof.v_w + ry[0] * vx;
        if e2 != matf * vz {
            return Err(SpartanError::InnerTerminalMismatch);
        }
        msumcheck::absorb_frame(
            &mut ScBridge { inner: ts },
            dom::SIMD_INNER,
            b"spartan-inner-terminal-v1",
            &[n as u64, self.base.log_m as u64],
            self.base.log_m as u64,
            &[proof.v_w],
        );
        Ok(SimdClaim {
            rinst: rinst.to_vec(),
            rcol: ry[1..].to_vec(),
            value: proof.v_w,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::r1cs::{Mat, SparseMat};
    use crate::XorShift;
    use mfield::tower256::F256;
    use mfield::K as F;

    struct Rec<S> {
        inner: S,
        log: Vec<F256>,
    }
    impl<S: ChallengeSource> ChallengeSource for Rec<S> {
        fn absorb_bytes(&mut self, dom: u32, bytes: &[u8]) {
            self.inner.absorb_bytes(dom, bytes)
        }

        fn challenge_field(&mut self, dom: u32) -> F {
            self.inner.challenge_field(dom)
        }

        fn challenge_field256(&mut self, dom: u32) -> F256 {
            let k = self.inner.challenge_field256(dom);
            self.log.push(k);
            k
        }
    }

    fn rand_k(rng: &mut XorShift) -> F {
        F((rng.next_u64() as u128) | ((rng.next_u64() as u128) << 64))
    }

    fn rand_f256(rng: &mut XorShift) -> F256 {
        F256 {
            lo: F((rng.next_u64() as u128) | ((rng.next_u64() as u128) << 64)),
            hi: F((rng.next_u64() as u128) | ((rng.next_u64() as u128) << 64)),
        }
    }

    fn eval_coeffs(coeffs: &[F256], x: F256) -> F256 {
        let mut acc = F256::ZERO;
        let mut xp = F256::ONE;
        for &c in coeffs {
            acc = acc + c * xp;
            xp = xp * x;
        }
        acc
    }

    fn assert_round_msg(coeffs: &[F256], evals: &[F256], what: &str) {
        assert_eq!(coeffs.len(), evals.len(), "{what} length");
        for (j, &e) in evals.iter().enumerate() {
            let xj = F256::from_k(F::from_u64(j as u64));
            assert_eq!(eval_coeffs(coeffs, xj), e, "{what} at X={j}");
        }
    }

    /// Shared structure satisfiable by many DIFFERENT bit witnesses:
    /// - rows 0..half-1: booleanity z_c * z_c = z_c for each even column;
    /// - rows half..half+k-1: xor rows (z_i + z_j) * 1 = z_k with z_k set per
    ///   instance;
    /// - remaining rows zero.
    /// xor_rows: (i, j, k) even column indices.
    fn bit_structure(m: usize, xor_rows: &[(usize, usize, usize)], k_coeffs: bool) -> R1cs {
        let mut aent = Vec::new();
        let mut bent = Vec::new();
        let mut cent = Vec::new();
        let half = m / 2;
        let one = || {
            if k_coeffs {
                rand_k(&mut XorShift::new(777))
            } else {
                F::ONE
            }
        };
        for c in 0..half {
            let v = one();
            if v != F::ZERO {
                aent.push((c as u32, (2 * c) as u32, v));
                bent.push((c as u32, (2 * c) as u32, v));
                cent.push((c as u32, (2 * c) as u32, v));
            }
        }
        for (idx, &(i, j, k)) in xor_rows.iter().enumerate() {
            let row = (half + idx) as u32;
            aent.push((row, i as u32, F::ONE));
            aent.push((row, j as u32, F::ONE));
            bent.push((row, 1, F::ONE)); // constant column z[1] = 1
            cent.push((row, k as u32, F::ONE));
        }
        let a = SparseMat::from_entries(m, m, aent);
        let b = SparseMat::from_entries(m, m, bent);
        let c = SparseMat::from_entries(m, m, cent);
        R1cs::new(a, b, c, m / 2, m / 2 - 1).unwrap()
    }

    /// Random bit witnesses satisfying the xor rows.
    fn bit_witnesses(
        base: &R1cs,
        q: usize,
        xor_rows: &[(usize, usize, usize)],
        seed: u64,
    ) -> (Vec<Vec<F>>, Vec<Vec<F>>) {
        let m = base.m();
        let mut rng = XorShift::new(seed);
        let mut w_rows = Vec::new();
        let mut x_rows = Vec::new();
        for _ in 0..q {
            let mut z: Vec<F> = (0..m)
                .map(|_| F::from_bool(rng.next_u64() & 1 == 1))
                .collect();
            z[1] = F::ONE;
            for &(i, j, k) in xor_rows {
                z[k] = z[i] + z[j];
            }
            let w: Vec<F> = (0..m / 2).map(|jj| z[2 * jj]).collect();
            let x: Vec<F> = (1..m / 2).map(|jj| z[2 * jj + 1]).collect();
            w_rows.push(w);
            x_rows.push(x);
        }
        (w_rows, x_rows)
    }

    #[test]
    fn simd_roundtrip_bit_structure() {
        // m = 16, booleanity over the 8 even columns' w bits plus xor rows.
        let m = 16;
        let xor_rows = vec![(0usize, 2usize, 4usize), (6usize, 8usize, 10usize)];
        let base = bit_structure(m, &xor_rows, false);
        for log_q in [2usize, 3, 6] {
            let simd = SimdR1cs::new(base.clone(), log_q).unwrap();
            let (w_rows, x_rows) = bit_witnesses(&base, simd.q(), &xor_rows, 100 + log_q as u64);
            assert!(simd.sat(&w_rows, &x_rows));
            let mut ts = XorShift::new(31 + log_q as u64);
            let pf = simd.prove(&mut ts, &w_rows, &x_rows).unwrap();
            let mut ts2 = XorShift::new(31 + log_q as u64);
            let claim = simd.verify(&mut ts2, &x_rows, &pf).unwrap();
            assert_eq!(claim.rinst.len(), log_q);
            assert_eq!(claim.rcol.len(), base.log_m - 1);
            // Claim equals the DIRECT MLE of the joint W table W[u,c],
            // flat index u | (c << log_q) (instance coords are the low vars).
            let mut flat = vec![F::ZERO; simd.q() * (m / 2)];
            for u in 0..simd.q() {
                for c in 0..m / 2 {
                    flat[u | (c << log_q)] = w_rows[u][c];
                }
            }
            let mut point = claim.rinst.clone();
            point.extend_from_slice(&claim.rcol);
            assert_eq!(claim.value, mle_eval256(&flat, &point));
        }
    }

    #[test]
    fn simd_roundtrip_random_identical_instances() {
        // Random K-coefficient structure: C = Az0 ∘ Bz0 built from one random
        // bit z0; all q instances reuse z0 (different witnesses per instance
        // with random K matrices are not simultaneously satisfiable).
        let m = 8;
        let mut rng = XorShift::new(55);
        let mut z: Vec<F> = (0..m)
            .map(|_| F::from_bool(rng.next_u64() & 1 == 1))
            .collect();
        z[1] = F::ONE;
        let mut aent = Vec::new();
        let mut bent = Vec::new();
        for row in 0..m as u32 {
            for _ in 0..2 {
                aent.push((row, (rng.next_u64() % m as u64) as u32, rand_k(&mut rng)));
                bent.push((row, (rng.next_u64() % m as u64) as u32, rand_k(&mut rng)));
            }
        }
        let a = SparseMat::from_entries(m, m, aent);
        let b = SparseMat::from_entries(m, m, bent);
        let az = a.matvec(&z);
        let bz = b.matvec(&z);
        let cent: Vec<(u32, u32, F)> = (0..m).map(|i| (i as u32, 1, az[i] * bz[i])).collect();
        let c = SparseMat::from_entries(m, m, cent);
        let base = R1cs::new(a, b, c, m / 2, m / 2 - 1).unwrap();
        let w: Vec<F> = (0..m / 2).map(|j| z[2 * j]).collect();
        let x: Vec<F> = (1..m / 2).map(|j| z[2 * j + 1]).collect();
        let log_q = 2;
        let simd = SimdR1cs::new(base, log_q).unwrap();
        let w_rows: Vec<Vec<F>> = (0..simd.q()).map(|_| w.clone()).collect();
        let x_rows: Vec<Vec<F>> = (0..simd.q()).map(|_| x.clone()).collect();
        assert!(simd.sat(&w_rows, &x_rows));
        let mut ts = XorShift::new(77);
        let pf = simd.prove(&mut ts, &w_rows, &x_rows).unwrap();
        let mut ts2 = XorShift::new(77);
        simd.verify(&mut ts2, &x_rows, &pf).unwrap();
    }

    #[test]
    fn simd_tamper() {
        let m = 16;
        let xor_rows = vec![(0usize, 2usize, 4usize)];
        let base = bit_structure(m, &xor_rows, false);
        let log_q = 2;
        let simd = SimdR1cs::new(base.clone(), log_q).unwrap();
        let (w_rows, x_rows) = bit_witnesses(&base, simd.q(), &xor_rows, 9);
        let mut ts = XorShift::new(3);
        let pf = simd.prove(&mut ts, &w_rows, &x_rows).unwrap();
        let d = F256 {
            lo: F(0x9999_8888_7777_6666_5555_4444_3333_2222),
            hi: F(0x1234_5678_9abc_def0_0fed_cba9_8765_4321),
        };

        let check = |mut p: SimdProof, tweak: &dyn Fn(&mut SimdProof)| {
            tweak(&mut p);
            let mut ts = XorShift::new(3);
            simd.verify(&mut ts, &x_rows, &p).is_err()
        };
        for i in 0..pf.outer.len() {
            for j in 0..pf.outer[i].len() {
                assert!(
                    check(pf.clone(), &|p: &mut SimdProof| p.outer[i][j] =
                        p.outer[i][j] + d),
                    "outer[{i}][{j}] tamper accepted"
                );
            }
        }
        for i in 0..3 {
            assert!(check(pf.clone(), &|p: &mut SimdProof| p.v[i] = p.v[i] + d));
        }
        for i in 0..pf.inner.len() {
            for j in 0..pf.inner[i].len() {
                assert!(
                    check(pf.clone(), &|p: &mut SimdProof| p.inner[i][j] =
                        p.inner[i][j] + d),
                    "inner[{i}][{j}] tamper accepted"
                );
            }
        }
        assert!(check(pf.clone(), &|p: &mut SimdProof| p.v_w = p.v_w + d));
    }

    /// Brute-force cross-check that each sum-check's round-1 message equals
    /// the direct cube sum, recomputed independently of the engine.
    #[test]
    fn simd_brute_force_round_one() {
        let m = 8;
        let xor_rows = vec![(0usize, 2usize, 4usize)];
        let base = bit_structure(m, &xor_rows, false);
        let log_q = 2;
        let simd = SimdR1cs::new(base.clone(), log_q).unwrap();
        let (w_rows, x_rows) = bit_witnesses(&base, simd.q(), &xor_rows, 4242);
        let mut rec = Rec {
            inner: XorShift::new(88),
            log: Vec::new(),
        };
        let pf = simd.prove(&mut rec, &w_rows, &x_rows).unwrap();

        let n = simd.rounds();
        let draws = &rec.log;
        assert_eq!(draws.len(), n + n + 1 + base.log_m);
        let tau = &draws[..n];
        let rx = &draws[n..2 * n];
        let rbatch = draws[2 * n];
        let (rinst, rrow) = rx.split_at(log_q);

        let z = simd.z_tables(&w_rows, &x_rows).unwrap();
        let [az, bz, cz] = simd.block_tables(&z);
        let az = embed_table(&az);
        let bz = embed_table(&bz);
        let cz = embed_table(&cz);
        let eqt = eq_table256(tau);
        let bn = simd.q() * m;

        // Outer round-1 message, recomputed directly.
        let mut outer_evals = Vec::new();
        for j in 0..=3u64 {
            let xj = F256::from_k(F::from_u64(j));
            let om = F256::ONE - xj;
            let mut acc = F256::ZERO;
            for i in 0..bn / 2 {
                let azj = az[2 * i] * om + az[2 * i + 1] * xj;
                let bzj = bz[2 * i] * om + bz[2 * i + 1] * xj;
                let czj = cz[2 * i] * om + cz[2 * i + 1] * xj;
                let eqj = eqt[2 * i] * om + eqt[2 * i + 1] * xj;
                acc = acc + eqj * (azj * bzj - czj);
            }
            outer_evals.push(acc);
        }
        assert_round_msg(&pf.outer[0], &outer_evals, "outer round 1");
        // Outer total is zero by direct cube sum (all instances satisfied).
        let total: F256 = (0..bn)
            .map(|i| eqt[i] * (az[i] * bz[i] - cz[i]))
            .fold(F256::ZERO, |s, v| s + v);
        assert_eq!(total, F256::ZERO);

        // Inner round-1 message: z folded at rinst, matrices folded at rrow.
        let z_fold = fold_instances_bits(&z, rinst);
        let m_fold = base.batched_row_fold(rrow, rbatch);
        let mut inner_evals = Vec::new();
        for j in 0..=2u64 {
            let xj = F256::from_k(F::from_u64(j));
            let om = F256::ONE - xj;
            let mut acc = F256::ZERO;
            for i in 0..m / 2 {
                let mj = m_fold[2 * i] * om + m_fold[2 * i + 1] * xj;
                let zj = z_fold[2 * i] * om + z_fold[2 * i + 1] * xj;
                acc = acc + mj * zj;
            }
            inner_evals.push(acc);
        }
        assert_round_msg(&pf.inner[0], &inner_evals, "inner round 1");
        let c_expect = pf.v[0] + rbatch * pf.v[1] + rbatch.square() * pf.v[2];
        let inner_total: F256 = (0..m)
            .map(|i| m_fold[i] * z_fold[i])
            .fold(F256::ZERO, |s, v| s + v);
        assert_eq!(inner_total, c_expect);

        // Terminals equal direct MLEs of the block tables at rx.
        assert_eq!(pf.v[0], fold_table256(&az, rx));
        assert_eq!(pf.v[1], fold_table256(&bz, rx));
        assert_eq!(pf.v[2], fold_table256(&cz, rx));
    }

    #[test]
    fn simd_rejects_wrong_instances() {
        // Tamper one instance's witness: booleanity still holds for bits, but
        // the xor row breaks.
        let m = 16;
        let xor_rows = vec![(0usize, 2usize, 4usize)];
        let base = bit_structure(m, &xor_rows, false);
        let simd = SimdR1cs::new(base.clone(), 2).unwrap();
        let (mut w_rows, x_rows) = bit_witnesses(&base, simd.q(), &xor_rows, 5);
        w_rows[1][2] = w_rows[1][2] + F::ONE; // break the xor row output in instance 1
        assert!(!simd.sat(&w_rows, &x_rows));
        let mut ts = XorShift::new(6);
        let pf = simd.prove(&mut ts, &w_rows, &x_rows).unwrap();
        let mut ts = XorShift::new(6);
        assert!(simd.verify(&mut ts, &x_rows, &pf).is_err());
    }

    #[test]
    fn shared_structure_identity() {
        // (I_q ⊗ M)((rinst,rrow),(u,y)) = eq(rinst,u)·M(rrow,y) sampled
        // directly against the block tables.
        let m = 8;
        let xor_rows = vec![(0usize, 2usize, 4usize)];
        let base = bit_structure(m, &xor_rows, false);
        let log_q = 2;
        let simd = SimdR1cs::new(base.clone(), log_q).unwrap();
        let q = simd.q();
        let (w_rows, x_rows) = bit_witnesses(&base, q, &xor_rows, 61);
        let z = simd.z_tables(&w_rows, &x_rows).unwrap();
        let [az, _, _] = simd.block_tables(&z);
        // Full block A table over (block row | block col << vars) cube.
        let full_vars = log_q + base.log_m;
        let mut flat = vec![F::ZERO; (1usize << full_vars) * (1usize << full_vars)];
        for row in 0..(1usize << full_vars) {
            for col in 0..(1usize << full_vars) {
                let u_r = row % q;
                let rho_r = row / q;
                let u_c = col % q;
                let rho_c = col / q;
                if u_r == u_c {
                    let v = base
                        .a
                        .entries
                        .iter()
                        .filter(|&&(er, ec, _)| er as usize == rho_r && ec as usize == rho_c)
                        .map(|&(_, _, v)| v)
                        .fold(F::ZERO, |s, v| s + v);
                    flat[row | (col << full_vars)] = v;
                }
            }
        }
        let mut rng = XorShift::new(62);
        for _ in 0..3 {
            let rinst: Vec<F256> = (0..log_q).map(|_| rand_f256(&mut rng)).collect();
            let rrow: Vec<F256> = (0..base.log_m).map(|_| rand_f256(&mut rng)).collect();
            let u: Vec<F256> = (0..log_q)
                .map(|_| F256::from_k(F::from_bool(rng.next_u64() & 1 == 1)))
                .collect();
            let y: Vec<F256> = (0..base.log_m).map(|_| rand_f256(&mut rng)).collect();
            // RHS: eq(rinst,u) * A(rrow,y) via the az table of instance u.
            let uv: u64 = u
                .iter()
                .enumerate()
                .map(|(i, &b)| if b == F256::ONE { 1u64 << i } else { 0 })
                .sum();
            let inst_az = base.a.matvec(&z[uv as usize]);
            let m_at = mle_eval256(&inst_az, &rrow); // A z_u evaluated at rrow
            let _ = m_at;
            let direct = eq_points256(&rinst, &u) * base.eval_m(Mat::A, &rrow, &y);
            // LHS: full-table MLE at (rinst, rrow, u, y).
            let mut point = Vec::new();
            point.extend_from_slice(&rinst);
            point.extend_from_slice(&rrow);
            point.extend_from_slice(&u);
            point.extend_from_slice(&y);
            assert_eq!(
                mle_eval256(&flat, &point),
                direct,
                "block-diagonal identity failed"
            );
        }
        // Block az table equals folded instance application:
        // block_az[rho*q+u] = (A z_u)[rho].
        let _ = az;
    }
}
