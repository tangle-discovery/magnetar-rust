//! Spartan Construction 1 (paper §4.1): base R1CS-to-virtual-evaluation
//! reduction with an outer sum-check over rows and an inner sum-check over
//! columns.

use crate::{dom, ChallengeSource, ScBridge, SpartanError};
use mfield::tower256::F256;
use mfield::K;
use mpoly::{embed_table, eq_points256, eq_table256, mle_eval256};
use msumcheck::{SumcheckBuilder, SumcheckVerifier};

/// Which constraint matrix.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mat {
    A,
    B,
    C,
}

pub const MATS: [Mat; 3] = [Mat::A, Mat::B, Mat::C];

/// Sparse m x n matrix, entries sorted by (row, col) — mpoly's type.
pub type SparseMat = mpoly::SparseMatrix;

/// R1CS structure with z = (w, 1, x), |w| = w_vars = m/2, |x| = x_vars = m/2-1
/// (paper §4.1 padding: |w| = 1 + |x| = m/2), columns interleaved on the LSB:
/// z[2j] = w[j], z[2j+1] = (1,x)[j].
///
/// [DIV-note] the task brief states `m = 2*(w_vars+1+x_vars)`; with z =
/// (w,1,x) of length m that forces |w|+1+|x| = m/2, contradicting the paper's
/// Definition 3 / §4.1 padding. The paper wins here (m = 2*w_vars,
/// x_vars = w_vars - 1); disagreement logged in
/// pages/magnetar-rust/core/questions.md.
#[derive(Clone, Debug)]
pub struct R1cs {
    pub a: SparseMat,
    pub b: SparseMat,
    pub c: SparseMat,
    pub log_m: usize,
    pub w_vars: usize,
    pub x_vars: usize,
}

/// Proof of Construction 1: outer round polys (4 coeffs), terminal values,
/// inner round polys (3 coeffs), witness claim. All field values are F256
/// (D6 canonical challenge field).
#[derive(Clone, Debug)]
pub struct SpartanProof {
    pub outer: Vec<Vec<F256>>,
    pub v: [F256; 3],
    pub inner: Vec<Vec<F256>>,
    pub v_w: F256,
}

/// Output virtual evaluation claim on w at point ry[1..] (F256).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SpartanClaim {
    pub point: Vec<F256>,
    pub value: F256,
}

impl R1cs {
    pub fn new(
        a: SparseMat,
        b: SparseMat,
        c: SparseMat,
        w_vars: usize,
        x_vars: usize,
    ) -> Result<Self, SpartanError> {
        if w_vars < 1 || w_vars != x_vars + 1 {
            return Err(SpartanError::BadShape);
        }
        let m = 2 * w_vars;
        if !m.is_power_of_two() {
            return Err(SpartanError::BadShape);
        }
        let log_m = m.trailing_zeros() as usize;
        for mat in [&a, &b, &c] {
            if mat.rows != m || mat.cols != m {
                return Err(SpartanError::BadShape);
            }
        }
        Ok(Self {
            a,
            b,
            c,
            log_m,
            w_vars,
            x_vars,
        })
    }

    pub fn m(&self) -> usize {
        1 << self.log_m
    }

    pub fn half(&self) -> usize {
        self.m() / 2
    }

    pub fn mat(&self, which: Mat) -> &SparseMat {
        match which {
            Mat::A => &self.a,
            Mat::B => &self.b,
            Mat::C => &self.c,
        }
    }

    /// The public half-table (1, x), length m/2.
    pub fn one_x_table(&self, x: &[K]) -> Vec<K> {
        assert_eq!(x.len(), self.x_vars);
        let mut t = Vec::with_capacity(self.half());
        t.push(K::ONE);
        t.extend_from_slice(x);
        t
    }

    /// z = (w, 1, x) as a table over the column cube with the half selector on
    /// variable 0: z[2j] = w[j], z[2j+1] = (1,x)[j].
    pub fn z_table(&self, w: &[K], x: &[K]) -> Vec<K> {
        assert_eq!(w.len(), self.w_vars);
        let one_x = self.one_x_table(x);
        let mut z = vec![K::ZERO; self.m()];
        for j in 0..self.half() {
            z[2 * j] = w[j];
            z[2 * j + 1] = one_x[j];
        }
        z
    }

    /// Dense satisfiability check A z ∘ B z = C z.
    pub fn sat(&self, w: &[K], x: &[K]) -> bool {
        let z = self.z_table(w, x);
        let az = self.a.matvec(&z);
        let bz = self.b.matvec(&z);
        let cz = self.c.matvec(&z);
        (0..self.m()).all(|i| az[i] * bz[i] == cz[i])
    }

    /// MLE of matrix `which` at the F256 point (rrow, rcol).
    pub fn eval_m(&self, which: Mat, rrow: &[F256], rcol: &[F256]) -> F256 {
        self.mat(which).eval256(rrow, rcol)
    }

    /// Folded column table of matrix `which` at the F256 point rrow.
    pub fn eval_row_fold(&self, which: Mat, rrow: &[F256]) -> Vec<F256> {
        self.mat(which).eval_row_fold256(rrow)
    }

    /// (A + r*B + r^2*C)(rrow, y) as a table over columns (F256).
    pub fn batched_row_fold(&self, rrow: &[F256], r: F256) -> Vec<F256> {
        let af = self.eval_row_fold(Mat::A, rrow);
        let bf = self.eval_row_fold(Mat::B, rrow);
        let cf = self.eval_row_fold(Mat::C, rrow);
        let r2 = r.square();
        (0..af.len())
            .map(|i| af[i] + r * bf[i] + r2 * cf[i])
            .collect()
    }

    /// Construction 1 prover. Challenge-draw order (mirrored by `verify`):
    /// tau (log_m), outer rounds (log_m), r, inner rounds (log_m).
    pub fn prove<S: ChallengeSource>(
        &self,
        ts: &mut S,
        w: &[K],
        x: &[K],
    ) -> Result<SpartanProof, SpartanError> {
        if w.len() != self.w_vars || x.len() != self.x_vars {
            return Err(SpartanError::BadShape);
        }
        let log_m = self.log_m;
        // Step 1: tau.
        let tau: Vec<F256> = (0..log_m)
            .map(|_| ts.challenge_field256(dom::SPARTAN_TAU))
            .collect();
        let z = self.z_table(w, x);
        let az = self.a.matvec(&z);
        let bz = self.b.matvec(&z);
        let cz = self.c.matvec(&z);
        let eqt = eq_table256(&tau);
        // Step 2: outer sum-check for sum_x eq(tau,x)*(Az*Bz - Cz) = 0,
        // products [[Az,Bz,eq],[Cz,eq]], degree 3. Tables embed to F256; eq
        // is native F256 (challenges are F256 by D6).
        // Note: for a cheating prover the outer claim 0 may be false; the
        // protocol runs mechanically and the verifier rejects.
        let mut eng = SumcheckBuilder::new256(vec![
            vec![embed_table(&az), embed_table(&bz), eqt.clone()],
            vec![embed_table(&cz), eqt],
        ]);
        let mut outer = Vec::with_capacity(log_m);
        let mut rx = Vec::with_capacity(log_m);
        for round in 0..log_m {
            outer.push(eng.round_polynomial());
            msumcheck::absorb_round(
                &mut ScBridge { inner: ts },
                dom::SPARTAN_OUTER,
                log_m,
                round,
                3,
                outer.last().unwrap(),
            );
            let r = ts.challenge_field256(dom::SPARTAN_OUTER);
            eng.bind(r);
            rx.push(r);
        }
        let fin = eng.finish();
        debug_assert_eq!(fin[0][2], fin[1][1]); // eq terminal consistent
        let v = [fin[0][0], fin[0][1], fin[1][0]];
        // Terminal values must equal the MLEs of the freshly built Az/Bz/Cz
        // tables at rx (guards the bind/final path against regressions).
        #[cfg(debug_assertions)]
        {
            let az2 = self.a.matvec(&z);
            let bz2 = self.b.matvec(&z);
            let cz2 = self.c.matvec(&z);
            debug_assert_eq!(v[0], mle_eval256(&az2, &rx));
            debug_assert_eq!(v[1], mle_eval256(&bz2, &rx));
            debug_assert_eq!(v[2], mle_eval256(&cz2, &rx));
        }
        // Step 4: r; c = vA + r*vB + r^2*vC.
        msumcheck::absorb_frame(
            &mut ScBridge { inner: ts },
            dom::SPARTAN_R,
            b"spartan-outer-terminal-v1",
            &[log_m as u64, log_m as u64],
            log_m as u64,
            &v,
        );
        let r = ts.challenge_field256(dom::SPARTAN_R);
        let c = v[0] + r * v[1] + r.square() * v[2];
        // Step 5: inner sum-check h(y) = (A + r*B + r^2*C)(rx,y) * z(y) = c,
        // degree 2.
        let m_fold = self.batched_row_fold(&rx, r);
        let mut eng2 = SumcheckBuilder::new256(vec![vec![m_fold, embed_table(&z)]]);
        debug_assert_eq!(eng2.total(), c);
        let mut inner = Vec::with_capacity(log_m);
        let mut ry = Vec::with_capacity(log_m);
        for round in 0..log_m {
            inner.push(eng2.round_polynomial());
            msumcheck::absorb_round(
                &mut ScBridge { inner: ts },
                dom::SPARTAN_INNER,
                log_m,
                round,
                2,
                inner.last().unwrap(),
            );
            let rc = ts.challenge_field256(dom::SPARTAN_INNER);
            eng2.bind(rc);
            ry.push(rc);
        }
        // Step 6: vw = w_MLE(ry[1..]).
        let v_w = mle_eval256(w, &ry[1..]);
        msumcheck::absorb_frame(
            &mut ScBridge { inner: ts },
            dom::SPARTAN_INNER,
            b"spartan-inner-terminal-v1",
            &[log_m as u64, log_m as u64],
            log_m as u64,
            &[v_w],
        );
        Ok(SpartanProof {
            outer,
            v,
            inner,
            v_w,
        })
    }

    /// Construction 1 verifier; outputs the virtual claim (ry[1..], vw).
    pub fn verify<S: ChallengeSource>(
        &self,
        ts: &mut S,
        x: &[K],
        proof: &SpartanProof,
    ) -> Result<SpartanClaim, SpartanError> {
        let log_m = self.log_m;
        if x.len() != self.x_vars {
            return Err(SpartanError::BadShape);
        }
        if proof.outer.len() != log_m || proof.inner.len() != log_m {
            return Err(SpartanError::BadShape);
        }
        let tau: Vec<F256> = (0..log_m)
            .map(|_| ts.challenge_field256(dom::SPARTAN_TAU))
            .collect();
        let mut sv = SumcheckVerifier::new(F256::ZERO, log_m);
        for p in &proof.outer {
            sv.round_with(&mut ScBridge { inner: ts }, dom::SPARTAN_OUTER, p, 3)?;
        }
        let rx = sv.challenges.clone();
        let e = sv.running_claim();
        // Step 3: e = eq(tau, rx) * (vA*vB - vC).
        let eq_tr = eq_points256(&tau, &rx);
        if e != eq_tr * (proof.v[0] * proof.v[1] - proof.v[2]) {
            return Err(SpartanError::OuterTerminalMismatch);
        }
        msumcheck::absorb_frame(
            &mut ScBridge { inner: ts },
            dom::SPARTAN_R,
            b"spartan-outer-terminal-v1",
            &[log_m as u64, log_m as u64],
            log_m as u64,
            &proof.v,
        );
        let r = ts.challenge_field256(dom::SPARTAN_R);
        let c = proof.v[0] + r * proof.v[1] + r.square() * proof.v[2];
        let mut sv2 = SumcheckVerifier::new(c, log_m);
        for p in &proof.inner {
            sv2.round_with(&mut ScBridge { inner: ts }, dom::SPARTAN_INNER, p, 2)?;
        }
        let ry = sv2.challenges.clone();
        let e2 = sv2.running_claim();
        // Step 6 identity: e' = (A + r*B + r^2*C)(rx,ry) * z(ry) with
        // z(ry) = (1-ry[0])*vw + ry[0]*(1,x)(ry[1..]).
        let matf = self.eval_m(Mat::A, &rx, &ry)
            + r * self.eval_m(Mat::B, &rx, &ry)
            + r.square() * self.eval_m(Mat::C, &rx, &ry);
        let vx = mle_eval256(&self.one_x_table(x), &ry[1..]);
        let vz = (F256::ONE - ry[0]) * proof.v_w + ry[0] * vx;
        if e2 != matf * vz {
            return Err(SpartanError::InnerTerminalMismatch);
        }
        msumcheck::absorb_frame(
            &mut ScBridge { inner: ts },
            dom::SPARTAN_INNER,
            b"spartan-inner-terminal-v1",
            &[log_m as u64, log_m as u64],
            log_m as u64,
            &[proof.v_w],
        );
        Ok(SpartanClaim {
            point: ry[1..].to_vec(),
            value: proof.v_w,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::XorShift;
    use mfield::tower256::F256;
    use mfield::K as F;

    /// Recording wrapper so tests can inspect the F256 challenge stream.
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

    /// Evaluate an F256 coefficient-form round polynomial at X = x.
    fn eval_coeffs(coeffs: &[F256], x: F256) -> F256 {
        let mut acc = F256::ZERO;
        let mut xp = F256::ONE;
        for &c in coeffs {
            acc = acc + c * xp;
            xp = xp * x;
        }
        acc
    }

    /// Assert an F256 coefficient-form round message equals the
    /// independently computed evaluations p(0..=deg) (a deg <= 3 poly is
    /// determined by them).
    fn assert_round_msg(coeffs: &[F256], evals: &[F256], what: &str) {
        assert_eq!(coeffs.len(), evals.len(), "{what} length");
        for (j, &e) in evals.iter().enumerate() {
            let xj = F256::from_k(F::from_u64(j as u64));
            assert_eq!(eval_coeffs(coeffs, xj), e, "{what} at X={j}");
        }
    }

    /// 4x4 toy system, z = [w0, 1, w1, x0]:
    ///   row 0: w0 * w0 = w0        (booleanity)
    ///   row 1: (w0+w1) * 1 = x0    (xor made public)
    ///   rows 2,3: 0 = 0
    fn toy() -> R1cs {
        let a = SparseMat::from_entries(4, 4, vec![(0, 0, F::ONE), (1, 0, F::ONE), (1, 2, F::ONE)]);
        let b = SparseMat::from_entries(4, 4, vec![(0, 0, F::ONE), (1, 1, F::ONE)]);
        let c = SparseMat::from_entries(4, 4, vec![(0, 0, F::ONE), (1, 3, F::ONE)]);
        R1cs::new(a, b, c, 2, 1).unwrap()
    }

    fn prove_verify(r: &R1cs, w: &[F], x: &[F], seed: u64) -> SpartanClaim {
        let mut ts = XorShift::new(seed);
        let pf = r.prove(&mut ts, w, x).unwrap();
        let mut ts2 = XorShift::new(seed);
        r.verify(&mut ts2, x, &pf).unwrap()
    }

    #[test]
    fn toy_roundtrip() {
        let r = toy();
        let w = [F::ONE, F::ZERO];
        let x = [F::ONE];
        assert!(r.sat(&w, &x));
        // hand check of the z layout
        let z = r.z_table(&w, &x);
        assert_eq!(z, vec![F::ONE, F::ONE, F::ZERO, F::ONE]);
        for seed in 0..8u64 {
            let claim = prove_verify(&r, &w, &x, seed);
            assert_eq!(claim.point.len(), r.log_m - 1);
            assert_eq!(claim.value, mle_eval256(&w, &claim.point));
        }
    }

    #[test]
    fn toy_rejects_unsat() {
        let r = toy();
        let w = [F(2), F::ZERO]; // non-bit witness fails row 0
        assert!(!r.sat(&w, &[F(2)]));
    }

    #[test]
    fn toy_tamper() {
        let r = toy();
        let w = [F::ONE, F::ZERO];
        let x = [F::ONE];
        let mut ts = XorShift::new(11);
        let pf = r.prove(&mut ts, &w, &x).unwrap();

        let check = |mut p: SpartanProof, tweak: &dyn Fn(&mut SpartanProof)| {
            tweak(&mut p);
            let mut ts = XorShift::new(11);
            r.verify(&mut ts, &x, &p).is_err()
        };
        let d = F256 {
            lo: F(0x1234_5678_9abc_def0_1111_2222_3333_4444),
            hi: F(0x9999_8888_7777_6666_5555_4444_3333_2222),
        };
        // Tamper each outer round message coefficient.
        for i in 0..pf.outer.len() {
            for j in 0..pf.outer[i].len() {
                assert!(
                    check(pf.clone(), &|p: &mut SpartanProof| p.outer[i][j] =
                        p.outer[i][j] + d),
                    "outer[{i}][{j}] tamper accepted"
                );
            }
        }
        // Sum-preserving outer tamper still caught at the terminal identity.
        assert!(check(pf.clone(), &|p: &mut SpartanProof| {
            p.outer[0][0] = p.outer[0][0] + d;
            p.outer[0][1] = p.outer[0][1] + d;
        }));
        // Terminal values.
        for i in 0..3 {
            assert!(check(pf.clone(), &|p: &mut SpartanProof| p.v[i] = p.v[i] + d));
        }
        // Inner round messages.
        for i in 0..pf.inner.len() {
            for j in 0..pf.inner[i].len() {
                assert!(
                    check(pf.clone(), &|p: &mut SpartanProof| p.inner[i][j] =
                        p.inner[i][j] + d),
                    "inner[{i}][{j}] tamper accepted"
                );
            }
        }
        // Witness claim.
        assert!(check(pf.clone(), &|p: &mut SpartanProof| p.v_w = p.v_w + d));
        // Wrong public input.
        let mut ts = XorShift::new(11);
        let pf2 = r.prove(&mut ts, &w, &x).unwrap();
        let mut ts = XorShift::new(11);
        assert!(matches!(
            r.verify(&mut ts, &[F::ZERO], &pf2),
            Err(SpartanError::InnerTerminalMismatch)
        ));
    }

    /// Random satisfiable instance: pick z random bits (z[1]=1 for the
    /// constant), define C = Az ∘ Bz, extract w/x from the interleaved layout.
    fn random_system(log_m: usize, seed: u64) -> (R1cs, Vec<F>, Vec<F>) {
        let m = 1usize << log_m;
        let mut rng = XorShift::new(seed);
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
        // Cz = Az ∘ Bz via the constant column z[1] = 1.
        let cent: Vec<(u32, u32, F)> = (0..m).map(|i| (i as u32, 1, az[i] * bz[i])).collect();
        let c = SparseMat::from_entries(m, m, cent);
        let r = R1cs::new(a, b, c, m / 2, m / 2 - 1).unwrap();
        let w: Vec<F> = (0..m / 2).map(|j| z[2 * j]).collect();
        let x: Vec<F> = (1..m / 2).map(|j| z[2 * j + 1]).collect();
        (r, w, x)
    }

    #[test]
    fn random_instances_roundtrip_and_tamper() {
        for log_m in 3..=6usize {
            for it in 0..4u64 {
                let seed = (log_m as u64) * 1000 + it;
                let (r, w, x) = random_system(log_m, seed);
                assert!(r.sat(&w, &x), "instance not satisfied");
                let claim = prove_verify(&r, &w, &x, seed + 7);
                assert_eq!(claim.point.len(), log_m - 1);
                assert_eq!(claim.value, mle_eval256(&w, &claim.point));
                // Tamper a middle outer coefficient.
                let mut ts = XorShift::new(seed + 7);
                let mut pf = r.prove(&mut ts, &w, &x).unwrap();
                let mid = pf.outer.len() / 2;
                pf.outer[mid][2] = pf.outer[mid][2] + F256::from_k(F(0xdead_beef));
                let mut ts = XorShift::new(seed + 7);
                assert!(r.verify(&mut ts, &x, &pf).is_err());
                // Tamper the witness claim.
                pf.v_w = pf.v_w + F256::ONE;
                let mut ts = XorShift::new(seed + 7);
                assert!(r.verify(&mut ts, &x, &pf).is_err());
            }
        }
    }

    /// Independent brute-force check of both round-1 messages, the totals, the
    /// terminal values, and the final claim, recomputed from raw data without
    /// the engine.
    #[test]
    fn brute_force_round_one_and_terminals() {
        let (r, w, x) = random_system(4, 99);
        let mut rec = Rec {
            inner: XorShift::new(5),
            log: Vec::new(),
        };
        let pf = r.prove(&mut rec, &w, &x).unwrap();
        let lm = r.log_m;
        let draws = &rec.log;
        assert_eq!(draws.len(), lm + lm + 1 + lm);
        let tau = &draws[..lm];
        let rx = &draws[lm..2 * lm];
        let rbatch = draws[2 * lm];
        let ry = &draws[2 * lm + 1..];

        let z = r.z_table(&w, &x);
        let az = embed_table(&r.a.matvec(&z));
        let bz = embed_table(&r.b.matvec(&z));
        let cz = embed_table(&r.c.matvec(&z));
        let eqt = eq_table256(tau);
        let n = r.m();

        // Outer round-1 message, degree 3, recomputed directly: p(j) = sum
        // over the remaining cube with var0 bound to the field element j.
        let mut outer_evals = Vec::new();
        for j in 0..=3u64 {
            let xj = F256::from_k(F::from_u64(j));
            let om = F256::ONE - xj;
            let mut acc = F256::ZERO;
            for i in 0..n / 2 {
                let azj = az[2 * i] * om + az[2 * i + 1] * xj;
                let bzj = bz[2 * i] * om + bz[2 * i + 1] * xj;
                let czj = cz[2 * i] * om + cz[2 * i + 1] * xj;
                let eqj = eqt[2 * i] * om + eqt[2 * i + 1] * xj;
                acc = acc + eqj * (azj * bzj - czj);
            }
            outer_evals.push(acc);
        }
        assert_round_msg(&pf.outer[0], &outer_evals, "outer round 1");
        // Outer total is 0 (satisfiable) by direct cube sum.
        let total: F256 = (0..n)
            .map(|i| eqt[i] * (az[i] * bz[i] - cz[i]))
            .fold(F256::ZERO, |s, v| s + v);
        assert_eq!(total, F256::ZERO);

        // Terminals equal direct MLE evaluations of Az, Bz, Cz at rx.
        assert_eq!(pf.v[0], mle_eval256(&r.a.matvec(&z), rx));
        assert_eq!(pf.v[1], mle_eval256(&r.b.matvec(&z), rx));
        assert_eq!(pf.v[2], mle_eval256(&r.c.matvec(&z), rx));

        // Inner round-1 message, degree 2, recomputed directly.
        let m_fold = r.batched_row_fold(rx, rbatch);
        let z_e = embed_table(&z);
        let mut inner_evals = Vec::new();
        for j in 0..=2u64 {
            let xj = F256::from_k(F::from_u64(j));
            let om = F256::ONE - xj;
            let mut acc = F256::ZERO;
            for i in 0..n / 2 {
                let mj = m_fold[2 * i] * om + m_fold[2 * i + 1] * xj;
                let zj = z_e[2 * i] * om + z_e[2 * i + 1] * xj;
                acc = acc + mj * zj;
            }
            inner_evals.push(acc);
        }
        assert_round_msg(&pf.inner[0], &inner_evals, "inner round 1");
        // Inner total equals c = vA + r*vB + r^2*vC by direct cube sum.
        let c_expect = pf.v[0] + rbatch * pf.v[1] + rbatch.square() * pf.v[2];
        let inner_total: F256 = (0..n)
            .map(|i| m_fold[i] * z_e[i])
            .fold(F256::ZERO, |s, v| s + v);
        assert_eq!(inner_total, c_expect);
        // Witness claim.
        assert_eq!(pf.v_w, mle_eval256(&w, &ry[1..]));
    }

    #[test]
    fn matrix_eval_matches_dense_tables() {
        // eval(rrow,rcol) == MLE of the flat (row|col<<log_m) table, and
        // eval_row_fold(rrow)[c] == MLE of column c's table at rrow.
        let (r, _w, _x) = random_system(3, 21);
        let log_m = r.log_m;
        let m = r.m();
        let mut rng = XorShift::new(33);
        for _ in 0..4 {
            let rrow: Vec<F256> = (0..log_m).map(|_| rand_f256(&mut rng)).collect();
            let rcol: Vec<F256> = (0..log_m).map(|_| rand_f256(&mut rng)).collect();
            let mut point = rrow.clone();
            point.extend_from_slice(&rcol);
            for which in MATS {
                let mat = r.mat(which);
                let mut flat = vec![F::ZERO; m * m];
                for &(row, col, v) in &mat.entries {
                    flat[(row as usize) | ((col as usize) << log_m)] =
                        flat[(row as usize) | ((col as usize) << log_m)] + v;
                }
                assert_eq!(mat.eval256(&rrow, &rcol), mle_eval256(&flat, &point));
                let fold = mat.eval_row_fold256(&rrow);
                for c in 0..m {
                    let coltab: Vec<F> = (0..m)
                        .map(|row| {
                            mat.entries
                                .iter()
                                .filter(|&&(er, ec, _)| er as usize == row && ec as usize == c)
                                .map(|&(_, _, v)| v)
                                .fold(F::ZERO, |s, v| s + v)
                        })
                        .collect();
                    assert_eq!(fold[c], mle_eval256(&coltab, &rrow));
                }
            }
        }
    }

    #[test]
    fn shape_validation() {
        let a = SparseMat::zero(4, 4);
        let b = SparseMat::zero(4, 4);
        let c = SparseMat::zero(4, 4);
        assert!(R1cs::new(a.clone(), b.clone(), c.clone(), 2, 1).is_ok());
        // x_vars must be w_vars - 1.
        assert_eq!(
            R1cs::new(a.clone(), b.clone(), c.clone(), 2, 2).unwrap_err(),
            SpartanError::BadShape
        );
        // m must be a power of two: w_vars = 3 -> m = 6.
        assert_eq!(
            R1cs::new(a.clone(), b.clone(), c.clone(), 3, 2).unwrap_err(),
            SpartanError::BadShape
        );
        // Matrix dims must be m x m.
        let bad = SparseMat::zero(8, 4);
        assert_eq!(
            R1cs::new(bad, b, c, 2, 1).unwrap_err(),
            SpartanError::BadShape
        );
    }
}

#[cfg(test)]
mod prop_tests {
    use super::*;
    use crate::XorShift;
    use mfield::tower256::F256;
    use mfield::K as F;

    fn rand_k(rng: &mut XorShift) -> F {
        F((rng.next_u64() as u128) | ((rng.next_u64() as u128) << 64))
    }

    fn rand_f256(rng: &mut XorShift) -> F256 {
        F256 {
            lo: F((rng.next_u64() as u128) | ((rng.next_u64() as u128) << 64)),
            hi: F((rng.next_u64() as u128) | ((rng.next_u64() as u128) << 64)),
        }
    }

    /// Property: for many random instances and random single-element tamperings
    /// of the proof (any round message, terminal value, or witness claim),
    /// verification always rejects.
    #[test]
    fn random_tampering_always_rejects() {
        let mut rng = XorShift::new(0x5EED);
        for it in 0..24u64 {
            let log_m = 3 + (it % 3) as usize; // 8..32
            let m = 1usize << log_m;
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
            let r = R1cs::new(a, b, c, m / 2, m / 2 - 1).unwrap();
            let w: Vec<F> = (0..m / 2).map(|j| z[2 * j]).collect();
            let x: Vec<F> = (1..m / 2).map(|j| z[2 * j + 1]).collect();
            assert!(r.sat(&w, &x));

            let seed = rng.next_u64();
            let mut ts = XorShift::new(seed);
            let pf = r.prove(&mut ts, &w, &x).unwrap();
            // Random single-field tamper at a random proof position.
            let delta = rand_f256(&mut rng);
            let mut bad = pf.clone();
            let choice = rng.next_u64() % 5;
            match choice {
                0 => {
                    let i = (rng.next_u64() as usize) % bad.outer.len();
                    let j = (rng.next_u64() as usize) % bad.outer[i].len();
                    bad.outer[i][j] = bad.outer[i][j] + delta;
                }
                1 => {
                    let i = (rng.next_u64() as usize) % 3;
                    bad.v[i] = bad.v[i] + delta;
                }
                2 => {
                    let i = (rng.next_u64() as usize) % bad.inner.len();
                    let j = (rng.next_u64() as usize) % bad.inner[i].len();
                    bad.inner[i][j] = bad.inner[i][j] + delta;
                }
                3 => bad.v_w = bad.v_w + delta,
                _ => {
                    // Sum-preserving outer tamper: shift delta across c_0/c_1.
                    bad.outer[0][0] = bad.outer[0][0] + delta;
                    bad.outer[0][1] = bad.outer[0][1] + delta;
                }
            }
            assert!(delta != F256::ZERO || choice == 4);
            let mut ts = XorShift::new(seed);
            assert!(
                r.verify(&mut ts, &x, &bad).is_err(),
                "tampered proof accepted (iter {it}, choice {choice})"
            );
            // Shape attacks: truncated or extended round lists.
            let mut short = pf.clone();
            short.outer.pop();
            let mut ts = XorShift::new(seed);
            assert_eq!(r.verify(&mut ts, &x, &short), Err(SpartanError::BadShape));
            let mut long = pf.clone();
            long.inner.push(vec![F256::ZERO; 3]);
            let mut ts = XorShift::new(seed);
            assert_eq!(r.verify(&mut ts, &x, &long), Err(SpartanError::BadShape));
        }
    }
}
