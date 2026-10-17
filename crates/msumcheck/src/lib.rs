//! msumcheck — products-of-factors sum-check protocol over GF(2^128).
//!
//! Proves `sum_{b in {0,1}^v} SUM_j PROD_i f_{j,i}(b) = c` for factor tables
//! `f_{j,i}: Vec<K>` all of length `2^v` (variable 0 = LSB of the index;
//! rounds proceed variable 0 first; binding `t'[i] = t[2i]*(1-r) + t[2i+1]*r`).
//! The Spartan outer sum-check is products `[[Az,Bz,eq],[Cz,eq]]`, the inner
//! is `[[m_fold,z_fold]]`, and eq-batching is `[[eq_combined,G]]`.
//!
//! [DIV-note] mhash has not landed, so per the contingency the challenge
//! source is the local `ChallengeSource` trait and the verifier takes
//! `&mut impl ChallengeSource` instead of `&mut mhash::Transcript`
//! (question logged in Knowledge).

use mfield::K;

pub mod parallel;
pub mod f256;
use parallel::{par_bind_chunks, par_fill};

/// Fiat-Shamir challenge source (stand-in for `mhash::Transcript` until it
/// lands; an adapter impl can be added to this crate afterwards).
pub trait ChallengeSource {
    fn challenge_field(&mut self, dom: u32) -> K;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SumcheckError {
    DegreeTooHigh,
    RoundSumMismatch,
    FinalMismatch,
    BadShape,
}

impl core::fmt::Display for SumcheckError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SumcheckError::DegreeTooHigh => write!(f, "round polynomial degree exceeds max"),
            SumcheckError::RoundSumMismatch => write!(f, "round polynomial sum mismatch"),
            SumcheckError::FinalMismatch => write!(f, "final value mismatch"),
            SumcheckError::BadShape => write!(f, "bad products shape"),
        }
    }
}

impl std::error::Error for SumcheckError {}

/// Prover state: products of factor tables, bound round by round.
#[derive(Debug)]
pub struct SumcheckBuilder {
    products: Vec<Vec<Vec<K>>>,
    threads: usize,
}

fn validate(products: &[Vec<Vec<K>>]) -> Result<(), SumcheckError> {
    let Some(first) = products.first() else {
        return Err(SumcheckError::BadShape);
    };
    let Some(f0) = first.first() else {
        return Err(SumcheckError::BadShape);
    };
    let len = f0.len();
    if len == 0 || !len.is_power_of_two() {
        return Err(SumcheckError::BadShape);
    }
    for prod in products {
        // 1..=5 factors per product: max_degree <= 5 is the supported degree.
        if prod.is_empty() || prod.len() > 5 {
            return Err(SumcheckError::BadShape);
        }
        for f in prod {
            if f.len() != len {
                return Err(SumcheckError::BadShape);
            }
        }
    }
    Ok(())
}

impl SumcheckBuilder {
    /// Shape-checked constructor; panics with `BadShape` context on invalid
    /// input. Use [`SumcheckBuilder::try_new`] for a fallible check.
    pub fn new(products: Vec<Vec<Vec<K>>>) -> Self {
        match Self::try_new(products) {
            Ok(b) => b,
            Err(_) => panic!("SumcheckBuilder::new: BadShape (products non-empty; 1..=5 factors each; all factor tables equal non-zero power-of-two length)"),
        }
    }

    /// Fallible shape-checked constructor (`BadShape` on violation).
    pub fn try_new(products: Vec<Vec<Vec<K>>>) -> Result<Self, SumcheckError> {
        validate(&products)?;
        Ok(SumcheckBuilder { products, threads: 1 })
    }

    /// Set the worker-thread count for `round_polynomial`/`bind`
    /// (1 = single-threaded; outputs are bit-identical either way).
    pub fn with_threads(mut self, threads: usize) -> Self {
        self.threads = threads.max(1);
        self
    }

    fn cur_len(&self) -> usize {
        self.products
            .first()
            .and_then(|p| p.first())
            .map(|t| t.len())
            .unwrap_or(0)
    }

    /// Claimed sum c over the CURRENT (possibly partially bound) cube.
    pub fn total(&self) -> K {
        let n = self.cur_len();
        let mut acc = K::ZERO;
        for i in 0..n {
            for prod in &self.products {
                let mut prd = K::ONE;
                for f in prod {
                    prd = prd.mul(f[i]);
                }
                acc = acc.add(prd);
            }
        }
        acc
    }

    pub fn num_rounds(&self) -> usize {
        self.cur_len().trailing_zeros() as usize
    }

    pub fn max_degree(&self) -> usize {
        self.products.iter().map(|p| p.len()).max().unwrap_or(0)
    }

    /// Round polynomial coefficients `[c_0..c_deg]`, `deg = max_degree()`:
    /// `p(X) = SUM_{b'} SUM_j PROD_i f_{j,i}(b', X)` over the remaining cube
    /// with variable 0 replaced by X. Each factor is multilinear, so
    /// `f(X) = f(0-side)*(1-X) + f(1-side)*X` is exact; p is evaluated at
    /// integer points t = 0..deg and the coefficients are recovered by solving
    /// the small Vandermonde system on those nodes.
    pub fn round_polynomial(&mut self) -> Vec<K> {
        let deg = self.max_degree();
        let tt: Vec<K> = (0..=deg).map(|t| K::from_u64(t as u64)).collect();
        let half = self.cur_len() / 2;
        if half == 0 {
            // No variables left: p(X) is the constant current total.
            return vec![self.total()];
        }
        let mut evals = vec![K::ZERO; deg + 1];
        if self.threads <= 1 {
            for i in 0..half {
                accumulate_round_contribs(&self.products, i, &tt, &mut evals);
            }
        } else {
            // Per-chunk partial sums, block stride = deg+1 over exactly
            // `threads` fixed blocks; reduced in fixed block order.
            let tcount = self.threads;
            let stride = deg + 1;
            let hc = half.div_ceil(tcount);
            let mut partials = vec![K::ZERO; stride * tcount];
            let products = &self.products;
            par_fill(&mut partials, tcount, |base, ch| {
                let c = base / stride; // exact: block size is exactly `stride`
                let mut i = c * hc;
                let end = ((c + 1) * hc).min(half);
                while i < end {
                    accumulate_round_contribs(products, i, &tt, ch);
                    i += 1;
                }
            });
            for c in 0..tcount {
                for t in 0..stride {
                    evals[t] = evals[t].add(partials[c * stride + t]);
                }
            }
        }
        vandermonde_solve(&evals)
    }

    /// Bind variable 0 of every factor table at `r` (length halves).
    pub fn bind(&mut self, r: K) {
        if self.threads <= 1 {
            for prod in &mut self.products {
                for t in prod.iter_mut() {
                    bind_vec(t, r);
                }
            }
        } else {
            let mut refs: Vec<&mut [K]> = Vec::new();
            for prod in &mut self.products {
                for t in prod.iter_mut() {
                    refs.push(&mut t[..]);
                }
            }
            par_bind_chunks(&mut refs, r, self.threads);
            for prod in &mut self.products {
                for t in prod.iter_mut() {
                    t.truncate(t.len() / 2);
                }
            }
        }
    }

    /// Consume the builder; per product, the single remaining value of each
    /// factor (the factor claims at the fully bound point).
    pub fn finish(self) -> Vec<Vec<K>> {
        self.products
            .into_iter()
            .map(|prod| prod.into_iter().map(|t| t[0]).collect())
            .collect()
    }
}

/// In-place fold of variable 0 with truncation (Vec owner).
fn bind_vec(t: &mut Vec<K>, r: K) {
    let half = t.len() / 2;
    for i in 0..half {
        let a = t[2 * i];
        let b = t[2 * i + 1];
        t[i] = a.add(r.mul(a.add(b))); // (1-r)*a + r*b exactly, char 2
    }
    t.truncate(half);
}

/// XOR-accumulate into `acc[0..=deg]` the products of factor bounds at cube
/// half-index `i` (variable 0 replaced by X = t for each t in `tt`).
/// Bounds are `f(2i) + t*(f(2i) + f(2i+1))` — exactly `(1-t)*f(0-side) +
/// t*f(1-side)` in characteristic 2, including t = 0 and t = 1.
#[inline]
fn accumulate_round_contribs(
    products: &[Vec<Vec<K>>],
    i: usize,
    tt: &[K],
    acc: &mut [K],
) {
    let e = 2 * i;
    for prod in products {
        let d = prod.len();
        debug_assert!(d <= 5);
        let mut a = [K::ZERO; 5];
        let mut b = [K::ZERO; 5];
        for k in 0..d {
            a[k] = prod[k][e];
            b[k] = prod[k][e + 1];
        }
        // t = 0 and t = 1 need no bound multiplications (0*x = 0, 1*x = x).
        let mut p0 = K::ONE;
        let mut p1 = K::ONE;
        for k in 0..d {
            p0 = p0.mul(a[k]);
            p1 = p1.mul(b[k]);
        }
        acc[0] = acc[0].add(p0);
        acc[1] = acc[1].add(p1);
        for (t, &big_t) in tt.iter().enumerate().skip(2) {
            let mut prd = K::ONE;
            for k in 0..d {
                prd = prd.mul(a[k].add(big_t.mul(a[k].add(b[k]))));
            }
            acc[t] = acc[t].add(prd);
        }
    }
}

/// Solve `V c = e` for the Vandermonde system `V[t][j] = t^j` on nodes
/// t = 0..n-1 (embedded via `K::from_u64`; distinct nodes -> invertible over
/// any field). Gaussian elimination; n <= 6 in protocol use.
fn vandermonde_solve(evals: &[K]) -> Vec<K> {
    let n = evals.len();
    if n <= 1 {
        return evals.to_vec();
    }
    let mut m: Vec<Vec<K>> = (0..n)
        .map(|t| {
            let node = K::from_u64(t as u64);
            (0..n)
                .map(|j| node.pow_bits(j as u128)) // FIELD powers, not integer
                .chain(core::iter::once(evals[t]))
                .collect()
        })
        .collect();
    for col in 0..n {
        let piv = (col..n).find(|&r| !m[r][col].is_zero());
        let piv = piv.expect("vandermonde: singular (nodes must be distinct)");
        m.swap(col, piv);
        let inv = m[col][col].inv();
        for j in col..=n {
            m[col][j] = m[col][j].mul(inv);
        }
        for r in 0..n {
            if r != col && !m[r][col].is_zero() {
                let f = m[r][col];
                for j in col..=n {
                    m[r][j] = m[r][j].add(f.mul(m[col][j]));
                }
            }
        }
    }
    (0..n).map(|r| m[r][n]).collect()
}

/// Verifier state machine driven round-by-round from the transcript.
pub struct SumcheckVerifier {
    pub claimed_sum: K,
    rounds_left: usize,
    pub challenges: Vec<K>,
    running: K,
}

impl SumcheckVerifier {
    pub fn new(claimed_sum: K, num_rounds: usize) -> Self {
        SumcheckVerifier {
            claimed_sum,
            rounds_left: num_rounds,
            challenges: Vec::with_capacity(num_rounds),
            running: claimed_sum,
        }
    }

    /// Check one round: the round polynomial must have exactly `max_deg + 1`
    /// monomial coefficients, the sum of the round polynomial over this
    /// variable's boolean points must equal the running value; then sample
    /// the challenge and update. Returns the sampled challenge.
    ///
    /// [DIV-note, char 2] The sum over the boolean points is `p(0) + p(1)`,
    /// which in coefficients is `SUM_{j >= 1} c_j` (c_0 cancels). The
    /// contract's `SUM_j c_j` wording matches this only for degree <= 1
    /// rounds; skipping c_0 is the mathematically correct check for
    /// deg >= 2 in characteristic 2 (question logged in Knowledge).
    pub fn round(
        &mut self,
        ts: &mut impl ChallengeSource,
        dom: u32,
        round_poly: &[K],
        max_deg: usize,
    ) -> Result<K, SumcheckError> {
        self.round_with(ts, dom, round_poly, max_deg)
    }

    /// Generic-challenge variant of [`SumcheckVerifier::round`] (Amendment
    /// v2.2 ruling 6): check the round polynomial, sample `r` from `ts`
    /// under `dom`, fold the running claim with `r`, return `r`.
    pub fn round_with<S: ChallengeSource>(
        &mut self,
        ts: &mut S,
        dom: u32,
        round_poly: &[K],
        max_deg: usize,
    ) -> Result<K, SumcheckError> {
        self.verify_sum(round_poly, max_deg)?;
        let r = ts.challenge_field(dom);
        self.fold(round_poly, r);
        Ok(r)
    }

    /// Check one round polynomial WITHOUT sampling: it must have exactly
    /// `max_deg + 1` monomial coefficients and satisfy the sum-check
    /// identity `p(0) + p(1) == running claim` (in coefficients,
    /// `SUM_{j >= 1} c_j == claimed`; c_0 cancels in characteristic 2).
    /// Split out for lockstep verifiers that sample one challenge for
    /// several relations (ruling 6).
    pub fn verify_sum(&self, round_poly: &[K], max_deg: usize) -> Result<(), SumcheckError> {
        if round_poly.len() != max_deg + 1 {
            return Err(SumcheckError::DegreeTooHigh);
        }
        let mut s = K::ZERO;
        for &c in round_poly.iter().skip(1) {
            s = s.add(c);
        }
        if s != self.running {
            return Err(SumcheckError::RoundSumMismatch);
        }
        Ok(())
    }

    /// Fold the running claim with an externally supplied challenge:
    /// `running <- p(r) = SUM_j c_j r^j`; `r` is recorded in
    /// [`SumcheckVerifier::challenges`]. Companion of [`Self::verify_sum`].
    pub fn fold(&mut self, round_poly: &[K], r: K) {
        let mut acc = K::ZERO;
        let mut xp = K::ONE;
        for &c in round_poly {
            acc = acc.add(xp.mul(c));
            xp = xp.mul(r);
        }
        self.running = acc;
        self.challenges.push(r);
        self.rounds_left = self.rounds_left.saturating_sub(1);
    }

    /// The current running claim (the value the next round polynomial must
    /// sum to); starts at `claimed_sum` and becomes `p(r)` after each round.
    pub fn running_claim(&self) -> K {
        self.running
    }

    /// Closing check: the final claim rebuilt from the terminal factor
    /// evaluations must equal the last round polynomial evaluated at the last
    /// challenge.
    pub fn final_check(&self, rebuilt_final: K) -> Result<(), SumcheckError> {
        if rebuilt_final == self.running {
            Ok(())
        } else {
            Err(SumcheckError::FinalMismatch)
        }
    }
}

/// Prove driver: runs the full round loop against any challenge source and
/// returns (round polynomials, per-product per-factor final claims).
pub fn prove(
    products: Vec<Vec<Vec<K>>>,
    ts: &mut impl ChallengeSource,
    dom: u32,
) -> Result<(Vec<Vec<K>>, Vec<Vec<K>>), SumcheckError> {
    let mut b = SumcheckBuilder::try_new(products)?;
    let rounds = b.num_rounds();
    let mut rps = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        let rp = b.round_polynomial();
        rps.push(rp);
        let r = ts.challenge_field(dom);
        b.bind(r);
    }
    Ok((rps, b.finish()))
}

/// Verify driver for tests and protocol composition: replays round
/// polynomials, checks the closing identity, returns the challenges
/// (var0-first, i.e. LSB-first — the multilinear evaluation point).
pub fn verify(
    claimed_sum: K,
    round_polys: &[Vec<K>],
    max_deg: usize,
    rebuilt_final: K,
    ts: &mut impl ChallengeSource,
    dom: u32,
) -> Result<Vec<K>, SumcheckError> {
    let mut v = SumcheckVerifier::new(claimed_sum, round_polys.len());
    for rp in round_polys {
        v.round(ts, dom, rp, max_deg)?;
    }
    v.final_check(rebuilt_final)?;
    Ok(v.challenges)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mpoly::{eq_eval, eq_table, mle_eval};

    /// Private fixed-seed xorshift challenge source (mhash not landed).
    struct XorShift(u128);
    impl ChallengeSource for XorShift {
        fn challenge_field(&mut self, _dom: u32) -> K {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            K(self.0)
        }
    }

    fn rng(mut s: u128) -> impl FnMut() -> u128 {
        move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        }
    }

    fn rand_table(len: usize, next: &mut impl FnMut() -> u128) -> Vec<K> {
        (0..len).map(|_| K(next())).collect()
    }

    /// Independent brute-force claimed sum: XOR over the cube of the
    /// per-index sum of factor products.
    fn brute_total(products: &[Vec<Vec<K>>]) -> K {
        let n = products[0][0].len();
        let mut acc = K::ZERO;
        for i in 0..n {
            for prod in products {
                let mut prd = K::ONE;
                for f in prod {
                    prd = prd.mul(f[i]);
                }
                acc = acc.add(prd);
            }
        }
        acc
    }

    const DOM: u32 = 0x100;

    fn rebuilt_final(finals: &[Vec<K>]) -> K {
        let mut acc = K::ZERO;
        for prod in finals {
            let mut prd = K::ONE;
            for &v in prod {
                prd = prd.mul(v);
            }
            acc = acc.add(prd);
        }
        acc
    }

    /// Test 1: random 1..4 products x 1..3 factors x 2..14 vars:
    /// prove+verify round-trip accepts, the claimed sum matches brute force,
    /// and the final factor claims equal direct multilinear evaluations at
    /// the challenge point (closing identity).
    #[test]
    fn round_trip_random_products() {
        let mut next = rng(0xA11CE_0001);
        for _case in 0..12 {
            let nprod = 1 + (next() % 4) as usize;
            let vars = 2 + (next() % 13) as usize; // 2..=14
            let products: Vec<Vec<Vec<K>>> = (0..nprod)
                .map(|_| {
                    let nfac = 1 + (next() % 3) as usize;
                    (0..nfac)
                        .map(|_| rand_table(1usize << vars, &mut next))
                        .collect()
                })
                .collect();
            let originals = products.clone();
            let claimed = brute_total(&products);
            let b = SumcheckBuilder::new(products.clone());
            assert_eq!(b.num_rounds(), vars);
            assert_eq!(b.max_degree(), products.iter().map(|p| p.len()).max().unwrap());
            assert_eq!(b.total(), claimed);

            let (rps, finals) = prove(products, &mut XorShift(0xFACE_0001), DOM).unwrap();
            let challenges =
                verify(claimed, &rps, b.max_degree(), rebuilt_final(&finals), &mut XorShift(0xFACE_0001), DOM)
                    .expect("honest proof must verify");
            assert_eq!(challenges.len(), vars);

            // Closing identity: each final claim is the multilinear
            // evaluation of the ORIGINAL table at the challenge point
            // (challenges are var0-first = LSB-first).
            for (j, prod) in originals.iter().enumerate() {
                for (i, f) in prod.iter().enumerate() {
                    assert_eq!(
                        mle_eval(f, &challenges),
                        finals[j][i],
                        "final claim j={} i={}",
                        j,
                        i
                    );
                }
            }
        }
    }

    /// Test 2: tampering with any single coefficient of any round polynomial
    /// is rejected; wrong claimed sum is rejected; an over-long round
    /// polynomial yields DegreeTooHigh; a wrong final claim yields
    /// FinalMismatch.
    #[test]
    fn tamper_detection_exhaustive() {
        let mut next = rng(0xBAD_C0DE_0002);
        let vars = 4;
        let products: Vec<Vec<Vec<K>>> = vec![
            vec![rand_table(1 << vars, &mut next), rand_table(1 << vars, &mut next)],
            vec![rand_table(1 << vars, &mut next)],
        ];
        let claimed = brute_total(&products);
        let max_deg = 2;
        let (rps, finals) = prove(products, &mut XorShift(0x51EE_0002), DOM).unwrap();
        let fin = rebuilt_final(&finals);

        // Exhaustive single-coefficient flips.
        for ri in 0..rps.len() {
            for ci in 0..rps[ri].len() {
                let mut bad = rps.clone();
                bad[ri][ci] = bad[ri][ci].add(K(1));
                let err = verify(claimed, &bad, max_deg, fin, &mut XorShift(0x51EE_0002), DOM)
                    .unwrap_err();
                assert_ne!(err, SumcheckError::BadShape);
            }
        }

        // Wrong claimed sum.
        assert!(verify(claimed.add(K(1)), &rps, max_deg, fin, &mut XorShift(0x51EE_0002), DOM).is_err());

        // Over-long round polynomial.
        let mut long = rps.clone();
        let last = long.last_mut().unwrap();
        last.push(K(42));
        assert_eq!(
            verify(claimed, &long, max_deg, fin, &mut XorShift(0x51EE_0002), DOM).unwrap_err(),
            SumcheckError::DegreeTooHigh
        );

        // Wrong rebuilt final.
        assert_eq!(
            verify(claimed, &rps, max_deg, fin.add(K(1)), &mut XorShift(0x51EE_0002), DOM).unwrap_err(),
            SumcheckError::FinalMismatch
        );
    }

    /// Test 3: one product of 5 random factors over 10 vars (degree 5).
    #[test]
    fn degree_five_product() {
        let mut next = rng(0x0F1E_0003);
        let products = vec![(0..5)
            .map(|_| rand_table(1 << 10, &mut next))
            .collect::<Vec<Vec<K>>>()];
        let claimed = brute_total(&products);
        let (rps, finals) = prove(products.clone(), &mut XorShift(0x0F1E_0003), DOM).unwrap();
        assert_eq!(rps[0].len(), 6); // c_0..c_5
        let challenges =
            verify(claimed, &rps, 5, rebuilt_final(&finals), &mut XorShift(0x0F1E_0003), DOM)
                .unwrap();
        for (i, f) in products[0].iter().enumerate() {
            assert_eq!(mle_eval(f, &challenges), finals[0][i]);
        }
    }

    /// Test 4: eq form [[eq_table(tau), f1, f2, f3]]; claimed sum equals the
    /// direct brute-force sum over the cube.
    #[test]
    fn eq_weighted_form_matches_brute_force() {
        let mut next = rng(0xE0E0_0004);
        let vars = 8;
        let tau: Vec<K> = (0..vars).map(|_| K(next())).collect();
        let f1 = rand_table(1 << vars, &mut next);
        let f2 = rand_table(1 << vars, &mut next);
        let f3 = rand_table(1 << vars, &mut next);
        let products = vec![vec![eq_table(&tau), f1.clone(), f2.clone(), f3.clone()]];

        let mut brute = K::ZERO;
        for x in 0..(1u64 << vars) {
            brute = brute.add(
                eq_eval(&tau, x)
                    .mul(f1[x as usize])
                    .mul(f2[x as usize])
                    .mul(f3[x as usize]),
            );
        }
        let b = SumcheckBuilder::new(products.clone());
        assert_eq!(b.total(), brute);

        let (rps, finals) = prove(products, &mut XorShift(0xE0E0_0004), DOM).unwrap();
        verify(brute, &rps, 4, rebuilt_final(&finals), &mut XorShift(0xE0E0_0004), DOM)
            .expect("eq-form proof must verify");
    }

    /// Test 6 (builder side): bind layout sanity — r = 0 keeps even-index
    /// entries, r = 1 keeps odd-index entries; same for the parallel path,
    /// which must be byte-identical to the single-threaded path.
    #[test]
    fn bind_layout_sanity() {
        let mut next = rng(0x0DD_0005);
        let tables: Vec<Vec<K>> = (0..3).map(|_| rand_table(64, &mut next)).collect();
        let mut b = SumcheckBuilder::new(vec![tables.clone()]);
        b.bind(K::ZERO);
        for (k, t) in b.products.iter().enumerate() {
            let f = &t[0];
            assert_eq!(f.len(), 32);
            assert_eq!(*f, (0..32).map(|i| tables[k][2 * i]).collect::<Vec<_>>());
        }
        let mut b = SumcheckBuilder::new(vec![tables.clone()]);
        b.bind(K::ONE);
        for (k, t) in b.products.iter().enumerate() {
            let f = &t[0];
            assert_eq!(*f, (0..32).map(|i| tables[k][2 * i + 1]).collect::<Vec<_>>());
        }

        // par_bind_chunks: first half of each slice gets the fold.
        let mut t0 = tables[0].clone();
        let mut t1 = tables[1].clone();
        {
            let mut refs: Vec<&mut [K]> = vec![&mut t0, &mut t1];
            par_bind_chunks(&mut refs, K::ZERO, 4);
        }
        for i in 0..32 {
            assert_eq!(t0[i], tables[0][2 * i]);
            assert_eq!(t1[i], tables[1][2 * i]);
        }
        let mut t0 = tables[0].clone();
        let mut t1 = tables[1].clone();
        {
            let mut refs: Vec<&mut [K]> = vec![&mut t0, &mut t1];
            par_bind_chunks(&mut refs, K::ONE, 4);
        }
        for i in 0..32 {
            assert_eq!(t0[i], tables[0][2 * i + 1]);
            assert_eq!(t1[i], tables[1][2 * i + 1]);
        }
    }

    /// Determinism: 8-thread prove is byte-identical to single-threaded prove
    /// (round polynomials and final claims).
    #[test]
    fn multithreaded_prove_bit_identical() {
        let mut next = rng(0x7EED_0006);
        let products: Vec<Vec<Vec<K>>> = vec![vec![
            rand_table(1 << 10, &mut next),
            rand_table(1 << 10, &mut next),
            rand_table(1 << 10, &mut next),
        ]];
        let claimed = brute_total(&products);

        let (rps_st, finals_st) = prove(products.clone(), &mut XorShift(0x9001_0006), DOM).unwrap();

        let mut b = SumcheckBuilder::new(products).with_threads(8);
        let mut rps_mt = Vec::new();
        let mut ts = XorShift(0x9001_0006);
        for _ in 0..b.num_rounds() {
            rps_mt.push(b.round_polynomial());
            let r = ts.challenge_field(DOM);
            b.bind(r);
        }
        let finals_mt = b.finish();

        fn ser(v: &[Vec<K>]) -> Vec<Vec<u8>> {
            v.iter()
                .map(|p| p.iter().flat_map(|k| k.canonical_bytes()).collect())
                .collect()
        }
        assert_eq!(ser(&rps_st), ser(&rps_mt));
        assert_eq!(ser(&finals_st), ser(&finals_mt));
        // And it verifies.
        verify(claimed, &rps_mt, 3, rebuilt_final(&finals_mt), &mut XorShift(0x9001_0006), DOM)
            .unwrap();
    }

    #[test]
    fn bad_shape_rejected() {
        let t = || vec![K::ONE, K::ZERO];
        assert_eq!(
            SumcheckBuilder::try_new(vec![]).unwrap_err(),
            SumcheckError::BadShape
        );
        assert_eq!(
            SumcheckBuilder::try_new(vec![vec![]]).unwrap_err(),
            SumcheckError::BadShape
        );
        // 6 factors -> degree 6 unsupported.
        assert_eq!(
            SumcheckBuilder::try_new(vec![vec![t(); 6]]).unwrap_err(),
            SumcheckError::BadShape
        );
        // Mismatched lengths.
        assert_eq!(
            SumcheckBuilder::try_new(vec![vec![vec![K::ONE; 4], vec![K::ONE; 8]]]).unwrap_err(),
            SumcheckError::BadShape
        );
        // Non-power-of-two length.
        assert_eq!(
            SumcheckBuilder::try_new(vec![vec![vec![K::ONE; 3]]]).unwrap_err(),
            SumcheckError::BadShape
        );
        // Zero-var instance (length 1) is well-formed: 0 rounds.
        let b = SumcheckBuilder::try_new(vec![vec![vec![K(7)]]]).unwrap();
        assert_eq!(b.num_rounds(), 0);
        assert_eq!(b.total(), K(7));
        assert_eq!(b.finish(), vec![vec![K(7)]]);
    }

    #[test]
    fn vandermonde_recovers_known_polynomials() {
        // p(X) = e0 + e1 X + ... with known coefficients; evaluate at 0..deg.
        let mut next = rng(0x1234_0007);
        for deg in 1..=5usize {
            let coeffs: Vec<K> = (0..=deg).map(|_| K(next())).collect();
            let evals: Vec<K> = (0..=deg)
                .map(|t| {
                    let x = K::from_u64(t as u64);
                    let mut acc = K::ZERO;
                    let mut xp = K::ONE;
                    for &c in &coeffs {
                        acc = acc.add(xp.mul(c));
                        xp = xp.mul(x);
                    }
                    acc
                })
                .collect();
            assert_eq!(vandermonde_solve(&evals), coeffs);
        }
    }

    /// Zero-round edge case: claimed sum directly checked by final_check.
    #[test]
    fn zero_rounds_instance() {
        let products = vec![vec![vec![K(3)], vec![K(5)]], vec![vec![K(9)]]];
        // GF product 3*5 = 0xf, then XOR 9.
        let claimed = K(3).mul(K(5)).add(K(9));
        let (rps, finals) = prove(products, &mut XorShift(1), DOM).unwrap();
        assert!(rps.is_empty());
        let v = SumcheckVerifier::new(claimed, 0);
        v.final_check(rebuilt_final(&finals)).unwrap();
    }

    /// Ruling 6 split helpers: verify_sum + fold with an external challenge
    /// matches round_with on the same stream; running_claim/challenges track
    /// the state; short or long round polynomials are DegreeTooHigh.
    #[test]
    fn verify_sum_fold_matches_round_with() {
        let mut next = rng(0x5417_0008);
        let vars = 5;
        let products: Vec<Vec<Vec<K>>> = vec![vec![
            rand_table(1 << vars, &mut next),
            rand_table(1 << vars, &mut next),
        ]];
        let claimed = brute_total(&products);
        let (rps, finals) = prove(products, &mut XorShift(0x5417_0008), DOM).unwrap();

        let mut ts_a = XorShift(0x5417_0008);
        let mut direct = SumcheckVerifier::new(claimed, vars);
        for rp in &rps {
            direct.round_with(&mut ts_a, DOM, rp, 2).unwrap();
        }
        direct.final_check(rebuilt_final(&finals)).unwrap();

        // Lockstep replay: check first, then fold with the SAME challenge
        // the direct path sampled (drawn here from a recording-free clone
        // of the stream by re-running round_by round).
        let mut ts_b = XorShift(0x5417_0008);
        let mut lock = SumcheckVerifier::new(claimed, vars);
        for rp in &rps {
            lock.verify_sum(rp, 2).unwrap();
            let r = ts_b.challenge_field(DOM);
            lock.fold(rp, r);
        }
        assert_eq!(lock.challenges, direct.challenges);
        assert_eq!(lock.running_claim(), direct.running_claim());
        lock.final_check(rebuilt_final(&finals)).unwrap();

        // Exact-length enforcement in both directions.
        let mut v = SumcheckVerifier::new(claimed, vars);
        let mut short = rps[0].clone();
        short.pop();
        assert_eq!(
            v.verify_sum(&short, 2).unwrap_err(),
            SumcheckError::DegreeTooHigh
        );
        let mut long = rps[0].clone();
        long.push(K(7));
        assert_eq!(
            v.verify_sum(&long, 2).unwrap_err(),
            SumcheckError::DegreeTooHigh
        );
        // Wrong sum still caught by the split path.
        let mut bad = rps[0].clone();
        bad[1] = bad[1].add(K(1));
        assert_eq!(
            v.verify_sum(&bad, 2).unwrap_err(),
            SumcheckError::RoundSumMismatch
        );
    }

}
