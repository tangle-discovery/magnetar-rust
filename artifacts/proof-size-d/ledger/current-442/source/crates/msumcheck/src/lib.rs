//! msumcheck — products-of-factors sum-check protocol over GF(2^256).
//!
//! Proves `sum_{b in {0,1}^v} SUM_j PROD_i f_{j,i}(b) = c` for factor tables
//! `f_{j,i}` all of length `2^v` (variable 0 = LSB of the index; rounds
//! proceed variable 0 first; binding `t'[i] = t[2i]*(1-r) + t[2i+1]*r`).
//!
//! Per D6 the canonical challenge field is F256 = `mfield::tower256::F256`:
//! every round polynomial, bind value, total and final claim below is an
//! F256. Factor tables arrive either as K (witness/table values, embedded at
//! construction via the canonical `F256::from_k`) or natively as F256 (for
//! products with genuinely F256 factors, e.g. eq tables over F256
//! challenges); ALL internal arithmetic is F256.
//!
//! The Spartan outer sum-check is products `[[Az,Bz,eq],[Cz,eq]]`, the inner
//! is `[[m_fold,z_fold]]`, and eq-batching is `[[eq_combined,G]]`.

use mfield::tower256::F256;
use mfield::K;

pub mod compact;
pub mod parallel;

pub use compact::{prove_compact, prove_compact_hinted, BitTab, ByteSrc, CFactor};

use parallel::{par_bind_chunks, par_fill};

/// Fiat-Shamir challenge source. `challenge_field256` is the D6-canonical
/// draw used by every prover/verifier here; `challenge_field` is the legacy
/// K view kept for old callers (for transcript-backed sources it is the low
/// half of the SAME digest).
pub trait ChallengeSource {
    /// Required message absorption; production adapters must forward to Transcript.
    fn absorb_bytes(&mut self, dom: u32, bytes: &[u8]);
    fn challenge_field(&mut self, dom: u32) -> K;
    fn challenge_field256(&mut self, dom: u32) -> F256;
}

/// mhash transcripts are challenge sources: both views read the same
/// MAGNETAR-CHAL digest (lo = legacy K), so `challenge_field256(dom).lo ==
/// challenge_field(dom)` per draw.
impl ChallengeSource for mhash::Transcript {
    fn absorb_bytes(&mut self, dom: u32, bytes: &[u8]) {
        mhash::Transcript::absorb_bytes(self, dom, bytes)
    }

    fn challenge_field(&mut self, dom: u32) -> K {
        mhash::Transcript::challenge_field(self, dom)
    }

    fn challenge_field256(&mut self, dom: u32) -> F256 {
        mhash::Transcript::challenge_field256(self, dom)
    }
}

/// Canonical message framing shared by sumcheck and Spartan. The existing
/// mhash Transcript remains the only cryptographic state machine. Every length
/// and shape word is u64 LE; domains are u32 LE inside this frame (the outer
/// Transcript framing is unchanged). F256 bytes are canonical lo||hi, 32 bytes.
pub fn absorb_frame<S: ChallengeSource + ?Sized>(
    ts: &mut S,
    dom: u32,
    context: &[u8],
    shape: &[u64],
    round: u64,
    values: &[F256],
) {
    let mut frame = Vec::new();
    frame.extend_from_slice(b"MAGNETAR-FS-FRAME-V1");
    frame.extend_from_slice(&dom.to_le_bytes());
    frame.extend_from_slice(&(context.len() as u64).to_le_bytes());
    frame.extend_from_slice(context);
    frame.extend_from_slice(&(shape.len() as u64).to_le_bytes());
    for &word in shape {
        frame.extend_from_slice(&word.to_le_bytes());
    }
    frame.extend_from_slice(&round.to_le_bytes());
    frame.extend_from_slice(&(values.len() as u64).to_le_bytes());
    for &value in values {
        frame.extend_from_slice(&value.canonical_bytes());
    }
    ts.absorb_bytes(dom, &frame);
}

/// Bind the complete polynomial before drawing its round challenge. A compact
/// scheduled round uses its actual degree, exactly as verify_sched does.
pub fn absorb_round<S: ChallengeSource + ?Sized>(
    ts: &mut S,
    dom: u32,
    num_rounds: usize,
    round: usize,
    max_deg: usize,
    coeffs: &[F256],
) {
    absorb_frame(
        ts,
        dom,
        b"sumcheck-round-v1",
        &[num_rounds as u64, max_deg as u64],
        round as u64,
        coeffs,
    );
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

/// Max factors per product (all factors multilinear, so this is also the
/// max round-polynomial degree). [bit-sliced EQM routing, 2026-10-22] was
/// 5; the tape S2n/S3n sum-checks cite lq eq-match factors in one product
/// (docs/SOUNDNESS.md "TAPE BIT-SLICED EQM ROUTING" — worst case lq = 32
/// by the ABI's k:5 slice width, +6 public factors → 38). The fold math
/// is generic in the factor count: `deg` is dynamic (round polys deg+1),
/// and the verifier takes max_deg as a parameter.
pub const MAX_PRODUCT_FACTORS: usize = 40;

/// Prover state: products of factor tables (embedded to F256), bound round
/// by round.
#[derive(Debug)]
pub struct SumcheckBuilder {
    products: Vec<Vec<Vec<F256>>>,
    threads: usize,
}

fn validate_shape<T>(products: &[Vec<Vec<T>>]) -> Result<(), SumcheckError> {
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
        // 1..=MAX_PRODUCT_FACTORS factors per product: max_degree <=
        // MAX_PRODUCT_FACTORS is the supported degree.
        if prod.is_empty() || prod.len() > MAX_PRODUCT_FACTORS {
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

fn embed_products(products: Vec<Vec<Vec<K>>>) -> Vec<Vec<Vec<F256>>> {
    products
        .into_iter()
        .map(|prod| {
            prod.into_iter()
                .map(|t| t.iter().map(|&k| F256::from_k(k)).collect())
                .collect()
        })
        .collect()
}

impl SumcheckBuilder {
    /// Shape-checked constructor over K factor tables (witness values); the
    /// tables are embedded to F256 at construction. Panics with `BadShape`
    /// context on invalid input. Use [`SumcheckBuilder::try_new`] for a
    /// fallible check.
    pub fn new(products: Vec<Vec<Vec<K>>>) -> Self {
        match Self::try_new(products) {
            Ok(b) => b,
            Err(_) => panic!("SumcheckBuilder::new: BadShape (products non-empty; 1..=MAX_PRODUCT_FACTORS factors each; all factor tables equal non-zero power-of-two length)"),
        }
    }

    /// Fallible shape-checked constructor over K tables (`BadShape` on
    /// violation); embeds to F256 internally.
    pub fn try_new(products: Vec<Vec<Vec<K>>>) -> Result<Self, SumcheckError> {
        validate_shape(&products)?;
        Ok(SumcheckBuilder {
            products: embed_products(products),
            threads: 1,
        })
    }

    /// Native-F256 panicking constructor (for products that already contain
    /// genuinely F256 factors, e.g. eq tables over F256 challenges).
    pub fn new256(products: Vec<Vec<Vec<F256>>>) -> Self {
        match Self::try_new256(products) {
            Ok(b) => b,
            Err(_) => panic!("SumcheckBuilder::new256: BadShape (products non-empty; 1..=MAX_PRODUCT_FACTORS factors each; all factor tables equal non-zero power-of-two length)"),
        }
    }

    /// Native-F256 fallible constructor.
    pub fn try_new256(products: Vec<Vec<Vec<F256>>>) -> Result<Self, SumcheckError> {
        validate_shape(&products)?;
        Ok(SumcheckBuilder {
            products,
            threads: 1,
        })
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
    pub fn total(&self) -> F256 {
        let n = self.cur_len();
        let mut acc = F256::ZERO;
        for i in 0..n {
            for prod in &self.products {
                let mut prd = F256::ONE;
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
    /// integer points t = 0..deg (embedded in F256) and the coefficients are
    /// recovered by solving the small Vandermonde system on those nodes.
    pub fn round_polynomial(&mut self) -> Vec<F256> {
        let deg = self.max_degree();
        let tt: Vec<F256> = (0..=deg)
            .map(|t| F256::from_k(K::from_u64(t as u64)))
            .collect();
        let half = self.cur_len() / 2;
        if half == 0 {
            // No variables left: p(X) is the constant current total.
            return vec![self.total()];
        }
        let mut evals = vec![F256::ZERO; deg + 1];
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
            let mut partials = vec![F256::ZERO; stride * tcount];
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
    pub fn bind(&mut self, r: F256) {
        if self.threads <= 1 {
            for prod in &mut self.products {
                for t in prod.iter_mut() {
                    bind_vec(t, r);
                }
            }
        } else {
            let mut refs: Vec<&mut [F256]> = Vec::new();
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
    pub fn finish(self) -> Vec<Vec<F256>> {
        self.products
            .into_iter()
            .map(|prod| prod.into_iter().map(|t| t[0]).collect())
            .collect()
    }
}

/// In-place fold of variable 0 with truncation (Vec owner).
fn bind_vec(t: &mut Vec<F256>, r: F256) {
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
fn accumulate_round_contribs(products: &[Vec<Vec<F256>>], i: usize, tt: &[F256], acc: &mut [F256]) {
    let e = 2 * i;
    for prod in products {
        let d = prod.len();
        debug_assert!(d <= MAX_PRODUCT_FACTORS);
        let mut a = [F256::ZERO; MAX_PRODUCT_FACTORS];
        let mut b = [F256::ZERO; MAX_PRODUCT_FACTORS];
        for k in 0..d {
            a[k] = prod[k][e];
            b[k] = prod[k][e + 1];
        }
        // t = 0 and t = 1 need no bound multiplications (0*x = 0, 1*x = x).
        let mut p0 = F256::ONE;
        let mut p1 = F256::ONE;
        for k in 0..d {
            p0 = p0.mul(a[k]);
            p1 = p1.mul(b[k]);
        }
        acc[0] = acc[0].add(p0);
        acc[1] = acc[1].add(p1);
        // Small t (0..7 embedded) multiplies are shift+reduce (mul_small),
        // not carry-less multiplies: bounds a_k + t·(a_k+b_k) cost ~0 muls.
        let mut deltas = [F256::ZERO; MAX_PRODUCT_FACTORS];
        for k in 0..d {
            deltas[k] = a[k].add(b[k]);
        }
        for (t, &big_t) in tt.iter().enumerate().skip(2) {
            let tval = (big_t.lo.0 as u64) & 0xff;
            let mut prd = F256::ONE;
            if tval <= 7 {
                for k in 0..d {
                    prd = prd.mul(a[k].add(deltas[k].mul_small(tval)));
                }
            } else {
                for k in 0..d {
                    prd = prd.mul(a[k].add(big_t.mul(deltas[k])));
                }
            }
            acc[t] = acc[t].add(prd);
        }
    }
}

/// Solve `V c = e` for the Vandermonde system `V[t][j] = t^j` on nodes
/// t = 0..n-1 (embedded in F256; distinct nodes -> invertible over any
/// field). Gaussian elimination; n <= 6 in protocol use.
/// Public re-export for engines outside this crate that share the exact
/// node convention (t = 0..n-1 embedded in F256).
pub fn vandermonde_pub(evals: &[F256]) -> Vec<F256> {
    vandermonde_solve(evals)
}

fn vandermonde_solve(evals: &[F256]) -> Vec<F256> {
    let n = evals.len();
    if n <= 1 {
        return evals.to_vec();
    }
    let mut m: Vec<Vec<F256>> = (0..n)
        .map(|t| {
            let node = F256::from_k(K::from_u64(t as u64));
            (0..n)
                .map(|j| node.pow_bits((j as u128, 0))) // FIELD powers, not integer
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
    pub claimed_sum: F256,
    rounds_left: usize,
    pub challenges: Vec<F256>,
    running: F256,
}

impl SumcheckVerifier {
    pub fn new(claimed_sum: F256, num_rounds: usize) -> Self {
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
    /// the challenge (F256, D6) and update. Returns the sampled challenge.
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
        round_poly: &[F256],
        max_deg: usize,
    ) -> Result<F256, SumcheckError> {
        self.round_with(ts, dom, round_poly, max_deg)
    }

    /// Generic-challenges variant of [`SumcheckVerifier::round`] (Amendment
    /// v2.2 ruling 6): check the round polynomial, sample `r` (F256) from
    /// `ts` under `dom`, fold the running claim with `r`, return `r`.
    pub fn round_with<S: ChallengeSource>(
        &mut self,
        ts: &mut S,
        dom: u32,
        round_poly: &[F256],
        max_deg: usize,
    ) -> Result<F256, SumcheckError> {
        self.verify_sum(round_poly, max_deg)?;
        absorb_round(
            ts,
            dom,
            self.rounds_left + self.challenges.len(),
            self.challenges.len(),
            max_deg,
            round_poly,
        );
        let r = ts.challenge_field256(dom);
        self.fold(round_poly, r);
        Ok(r)
    }

    /// Check one round polynomial WITHOUT sampling: it must have exactly
    /// `max_deg + 1` monomial coefficients and satisfy the sum-check
    /// identity `p(0) + p(1) == running claim` (in coefficients,
    /// `SUM_{j >= 1} c_j == claimed`; c_0 cancels in characteristic 2).
    /// Split out for lockstep verifiers that sample one challenge for
    /// several relations (ruling 6).
    pub fn verify_sum(&self, round_poly: &[F256], max_deg: usize) -> Result<(), SumcheckError> {
        if round_poly.len() != max_deg + 1 {
            return Err(SumcheckError::DegreeTooHigh);
        }
        let mut s = F256::ZERO;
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
    pub fn fold(&mut self, round_poly: &[F256], r: F256) {
        let mut acc = F256::ZERO;
        let mut xp = F256::ONE;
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
    pub fn running_claim(&self) -> F256 {
        self.running
    }

    /// Closing check: the final claim rebuilt from the terminal factor
    /// evaluations must equal the last round polynomial evaluated at the last
    /// challenge.
    pub fn final_check(&self, rebuilt_final: F256) -> Result<(), SumcheckError> {
        if rebuilt_final == self.running {
            Ok(())
        } else {
            Err(SumcheckError::FinalMismatch)
        }
    }
}

/// Prove driver over K factor tables (embedded to F256 internally): runs the
/// full round loop against any challenge source (F256 challenges) and
/// returns (round polynomials, per-product per-factor final claims), all
/// F256.
/// Engine thread count for prover-side sum-checks: `MAGNETAR_THREADS` if
/// set, else available parallelism. Results are order-invariant (chunked
/// char-2 folds commute), so this changes SPEED only, never bytes.
pub fn engine_threads() -> usize {
    match std::env::var("MAGNETAR_THREADS") {
        Ok(v) => v.parse().unwrap_or(1).max(1),
        Err(_) => std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1),
    }
}

pub fn prove(
    products: Vec<Vec<Vec<K>>>,
    ts: &mut impl ChallengeSource,
    dom: u32,
) -> Result<(Vec<Vec<F256>>, Vec<Vec<F256>>), SumcheckError> {
    let mut b = SumcheckBuilder::try_new(products)?.with_threads(engine_threads());
    let rounds = b.num_rounds();
    let mut rps = Vec::with_capacity(rounds);
    for round in 0..rounds {
        let rp = b.round_polynomial();
        absorb_round(ts, dom, rounds, round, rp.len() - 1, &rp);
        rps.push(rp);
        let r = ts.challenge_field256(dom);
        b.bind(r);
    }
    Ok((rps, b.finish()))
}

/// Verify driver for tests and protocol composition: replays round
/// polynomials (F256), checks the closing identity, returns the challenges
/// (var0-first, i.e. LSB-first — the multilinear evaluation point).
pub fn verify(
    claimed_sum: F256,
    round_polys: &[Vec<F256>],
    max_deg: usize,
    rebuilt_final: F256,
    ts: &mut impl ChallengeSource,
    dom: u32,
) -> Result<Vec<F256>, SumcheckError> {
    let mut v = SumcheckVerifier::new(claimed_sum, round_polys.len());
    for rp in round_polys {
        v.round(ts, dom, rp, max_deg)?;
    }
    v.final_check(rebuilt_final)?;
    Ok(v.challenges)
}

/// Per-round-degree verify driver (RS-0): `rdegs[r]` is the TRUE univariate
/// degree bound of the summand at round r (every factor multilinear in its
/// positions, so d_r = max over products of the count of factors whose pos
/// covers variable r). Round r must carry exactly d_r+1 coefficients; the
/// knowledge error is Sum_r d_r/|K| (at most the uniform rounds*max_deg
/// term termwise). Panics are avoided: a schedule length mismatch with the
/// round list is an error, not a panic.
pub fn verify_sched(
    claimed_sum: F256,
    round_polys: &[Vec<F256>],
    rdegs: &[usize],
    rebuilt_final: F256,
    ts: &mut impl ChallengeSource,
    dom: u32,
) -> Result<Vec<F256>, SumcheckError> {
    if round_polys.len() != rdegs.len() {
        return Err(SumcheckError::BadShape);
    }
    let mut v = SumcheckVerifier::new(claimed_sum, round_polys.len());
    for (rp, &d) in round_polys.iter().zip(rdegs.iter()) {
        v.round(ts, dom, rp, d)?;
    }
    v.final_check(rebuilt_final)?;
    Ok(v.challenges)
}

/// Fused linear-time engine for the R1CS outer sum-check
/// `sum_x eq(tau, x) * (Az(x)*Bz(x) + Cz(x))` (characteristic 2: the
/// Spartan `Az*Bz - Cz` is `Az*Bz + Cz` here).
///
/// Two structural savings versus driving the generic [`SumcheckBuilder`]
/// with products `[[Az,Bz,eq],[Cz,eq]]`:
///
/// 1. **eq held virtually.** `eq_table(tau)` is a tensor product, so
///    binding its variable 0 at the round challenge `c` collapses to a
///    SCALAR: `scalar *= (1+c)*(1+tau[0]) + c*tau[0]`; the remaining table
///    is exactly `scalar' * eq(tau[1..])`. The eq factor never occupies
///    memory and never costs a bind; per-round values are generated per
///    chunk by a doubling scan (one multiply per entry) pre-scaled by the
///    chunk weight `scalar * eq(tau[low_k..], high bits)`.
/// 2. **One fused streaming pass per round** computes the degree-3 round
///    polynomial AND binds Az/Bz/Cz (the generic engine streams every
///    factor table once for `round_polynomial` and again for `bind`).
///    Chunks are L2-sized; per-chunk partials reduce in fixed order
///    (addition in char 2 is exact XOR, so any order is bit-identical).
///
/// Round polynomials and terminals are BIT-IDENTICAL to the generic engine
/// on the same inputs and challenge sequence (pinned by
/// `r1cs_eq_check_matches_generic`).
#[derive(Clone)]
pub struct R1csEqCheck {
    az: Vec<F256>,
    bz: Vec<F256>,
    cz: Vec<F256>,
    /// Round-1 view: the initial K tables before the first bind (emptied
    /// by it). Round 1 — half of all streamed entries — reads these at
    /// 16 B/entry and embeds in-register (`from_k` is a struct move);
    /// bound outputs are genuinely F256 and live in az/bz/cz from round
    /// 2 on. Values are identical; only the storage width changes.
    az0: Vec<K>,
    bz0: Vec<K>,
    cz0: Vec<K>,
    tau: Vec<F256>,
    scalar: F256,
    threads: usize,
}

/// Chunk size for the fused streaming pass, in PAIRS of current-cube
/// entries (2^11 pairs -> 64 KiB eq scratch beside the factor slices).
const R1CS_EQ_PAIRS: usize = 1 << 11;

impl R1csEqCheck {
    /// K-valued Az/Bz/Cz tables (embedded once at construction — from_k
    /// is free) and the eq point `tau` (one coordinate per cube variable,
    /// variable 0 first).
    pub fn new_k(az: Vec<K>, bz: Vec<K>, cz: Vec<K>, tau: Vec<F256>) -> Self {
        assert_eq!(az.len(), bz.len());
        assert_eq!(az.len(), cz.len());
        assert_eq!(az.len(), 1usize << tau.len());
        R1csEqCheck {
            az: Vec::new(),
            bz: Vec::new(),
            cz: Vec::new(),
            az0: az,
            bz0: bz,
            cz0: cz,
            tau,
            scalar: F256::ONE,
            threads: 1,
        }
    }

    pub fn with_threads(mut self, threads: usize) -> Self {
        self.threads = threads.max(1);
        self
    }

    pub fn num_rounds(&self) -> usize {
        (self.az.len() + self.az0.len()).trailing_zeros() as usize
    }

    /// The eq scalar accumulated from all collapsed coordinates (the
    /// terminal eq value after the final round).
    pub fn eq_scalar(&self) -> F256 {
        self.scalar
    }

    /// Degree-3 round polynomial `[c0..c3]`: one chunked streaming pass
    /// over the current cube with the eq values generated by the XOR-fold
    /// scan (no eq table, no eq bind). Call `bind` next with the challenge
    /// drawn FROM this round message (transcript order).
    pub fn round_polynomial(&mut self) -> Vec<F256> {
        let len = self.az.len() + self.az0.len();
        if len == 1 {
            // No variables left: the round polynomial is the constant
            // eq*(Az*Bz + Cz) at the single point (mirrors the generic
            // engine's `half == 0` path).
            let a = self.factor_a(0);
            let b = self.factor_b(0);
            let cc = self.factor_c(0);
            return vec![self.scalar.mul(a.mul(b).add(cc))];
        }
        let evals = self.eval_pass(len / 2);
        vandermonde_solve(&evals)
    }

    #[inline]
    fn factor_a(&self, i: usize) -> F256 {
        if self.az0.is_empty() {
            self.az[i]
        } else {
            F256::from_k(self.az0[i])
        }
    }

    #[inline]
    fn factor_b(&self, i: usize) -> F256 {
        if self.bz0.is_empty() {
            self.bz[i]
        } else {
            F256::from_k(self.bz0[i])
        }
    }

    #[inline]
    fn factor_c(&self, i: usize) -> F256 {
        if self.cz0.is_empty() {
            self.cz[i]
        } else {
            F256::from_k(self.cz0[i])
        }
    }

    /// Bind cube variable 0 at `c`: az/bz/cz fold in one parallel pass;
    /// the eq coordinate collapses to the scalar
    /// `scalar *= (1+c)*(1+tau[0]) + c*tau[0]` (O(1)).
    pub fn bind(&mut self, c: F256) {
        let len = self.az.len() + self.az0.len();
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
        if !self.az0.is_empty() {
            // First bind: K inputs -> F256 outputs (the bound values are
            // genuinely F256; from here on az/bz/cz carry them).
            let half = len / 2;
            let mut a = Vec::with_capacity(half);
            let mut b = Vec::with_capacity(half);
            let mut c3 = Vec::with_capacity(half);
            let f =
                |k0: K, k1: K| F256::from_k(k0).add(c.mul(F256::from_k(k0).add(F256::from_k(k1))));
            if self.threads <= 1 {
                for i in 0..half {
                    a.push(f(self.az0[2 * i], self.az0[2 * i + 1]));
                    b.push(f(self.bz0[2 * i], self.bz0[2 * i + 1]));
                    c3.push(f(self.cz0[2 * i], self.cz0[2 * i + 1]));
                }
            } else {
                let n = half;
                let t = self.threads;
                let cpt = n.div_ceil(t);
                let outs: Vec<(Vec<F256>, Vec<F256>, Vec<F256>)> = std::thread::scope(|sc| {
                    let az0 = &self.az0;
                    let bz0 = &self.bz0;
                    let cz0 = &self.cz0;
                    let mut hs = Vec::new();
                    for th in 0..t {
                        let (s0, s1) = (th * cpt, ((th + 1) * cpt).min(n));
                        hs.push(sc.spawn(move || {
                            let mut a = Vec::with_capacity(s1.saturating_sub(s0));
                            let mut b = Vec::with_capacity(s1.saturating_sub(s0));
                            let mut c3 = Vec::with_capacity(s1.saturating_sub(s0));
                            for i in s0..s1 {
                                a.push(f(az0[2 * i], az0[2 * i + 1]));
                                b.push(f(bz0[2 * i], bz0[2 * i + 1]));
                                c3.push(f(cz0[2 * i], cz0[2 * i + 1]));
                            }
                            (a, b, c3)
                        }));
                    }
                    hs.into_iter()
                        .map(|h| h.join().expect("r1cs bind worker"))
                        .collect()
                });
                for (oa, ob, oc) in outs {
                    a.extend(oa);
                    b.extend(ob);
                    c3.extend(oc);
                }
            }
            self.az = a;
            self.bz = b;
            self.cz = c3;
            self.az0 = Vec::new();
            self.bz0 = Vec::new();
            self.cz0 = Vec::new();
            return;
        }
        if self.threads <= 1 {
            bind_vec(&mut self.az, c);
            bind_vec(&mut self.bz, c);
            bind_vec(&mut self.cz, c);
        } else {
            let (a, b, c3) = (
                self.az.as_mut_slice(),
                self.bz.as_mut_slice(),
                self.cz.as_mut_slice(),
            );
            par_bind_chunks(&mut [a, b, c3], c, self.threads);
            let half = self.az.len() / 2;
            self.az.truncate(half);
            self.bz.truncate(half);
            self.cz.truncate(half);
        }
    }

    /// Consume: terminal (vA, vB, vC) at the fully bound point.
    pub fn finish(self) -> [F256; 3] {
        assert_eq!(self.az.len() + self.az0.len(), 1);
        [self.factor_a(0), self.factor_b(0), self.factor_c(0)]
    }

    /// The evaluation pass: per chunk (of R1CS_EQ_PAIRS pairs) generate
    /// the local pre-scaled eq scan over the low coordinates and fold the
    /// four t-evals into the accumulator. Threads take contiguous blocks
    /// of chunks; block accumulators reduce in fixed order.
    fn eval_pass(&mut self, half: usize) -> [F256; 4] {
        let n_chunks = half.div_ceil(R1CS_EQ_PAIRS);
        let k = R1CS_EQ_PAIRS.ilog2() as usize + 1; // low cube vars per chunk

        // Shared immutable views for the workers (round 1 reads the K
        // tables; later rounds the F256 bound tables).
        let (az, bz, cz, tau, scalar, threads) = (
            &self.az,
            &self.bz,
            &self.cz,
            &self.tau,
            &self.scalar,
            self.threads,
        );
        let (az0, bz0, cz0) = (&self.az0, &self.bz0, &self.cz0);
        let fa = |i: usize| {
            if az0.is_empty() {
                az[i]
            } else {
                F256::from_k(az0[i])
            }
        };
        let fb = |i: usize| {
            if bz0.is_empty() {
                bz[i]
            } else {
                F256::from_k(bz0[i])
            }
        };
        let fc = |i: usize| {
            if cz0.is_empty() {
                cz[i]
            } else {
                F256::from_k(cz0[i])
            }
        };

        let process_block = |c0: usize, c1: usize| -> [F256; 4] {
            let mut acc = [F256::ZERO; 4];
            for ci in c0..c1 {
                let p0 = ci * R1CS_EQ_PAIRS;
                let p1 = (p0 + R1CS_EQ_PAIRS).min(half);
                if p0 >= p1 {
                    continue;
                }
                // Local eq scan over the LOW coordinates (one XOR-fold
                // multiply per entry: h = v*tau_j; low ^= h; high = h),
                // pre-scaled by the chunk weight
                // scalar * eq(tau[low..], high bits). A chunk of
                // R1CS_EQ_PAIRS pairs spans 2*R1CS_EQ_PAIRS entries = k
                // cube variables (1 selector + k-1 pair-index bits), so
                // the scan covers k vars when that many remain. Late
                // rounds have fewer remaining variables than the chunk
                // width: the scan then covers the WHOLE remaining cube
                // and the weight is just the scalar.
                let low = k.min(tau.len());
                let mut eqv = vec![F256::ZERO; 1 << k];
                eqv[0] = {
                    let mut w = *scalar;
                    let mut hi = ci;
                    for j in low..tau.len() {
                        let f = if hi & 1 == 1 {
                            tau[j]
                        } else {
                            F256::ONE.add(tau[j])
                        };
                        hi >>= 1;
                        w = w.mul(f);
                    }
                    w
                };
                let mut l = 1usize;
                for j in 0..low {
                    let tj = tau[j];
                    for q in 0..l {
                        let h = eqv[q].mul(tj);
                        eqv[q + l] = h;
                        eqv[q] = eqv[q].add(h);
                    }
                    l *= 2;
                }
                for i in p0..p1 {
                    let e0 = eqv[2 * (i - p0)];
                    let e1 = eqv[2 * (i - p0) + 1];
                    let a0 = fa(2 * i);
                    let a1 = fa(2 * i + 1);
                    let b0 = fb(2 * i);
                    let b1 = fb(2 * i + 1);
                    let cc0 = fc(2 * i);
                    let cc1 = fc(2 * i + 1);
                    let da = a0.add(a1);
                    let db = b0.add(b1);
                    let dcc = cc0.add(cc1);
                    let de = e0.add(e1);
                    // t = 0, 1 need no bound multiplications.
                    acc[0] = acc[0].add(e0.mul(a0.mul(b0).add(cc0)));
                    acc[1] = acc[1].add(e1.mul(a1.mul(b1).add(cc1)));
                    // t = 2, 3: bounds are mul_small (shift+reduce).
                    let a2 = a0.add(da.mul_small(2));
                    let b2 = b0.add(db.mul_small(2));
                    let c2 = cc0.add(dcc.mul_small(2));
                    let e2 = e0.add(de.mul_small(2));
                    acc[2] = acc[2].add(e2.mul(a2.mul(b2).add(c2)));
                    let a3 = a0.add(da.mul_small(3));
                    let b3 = b0.add(db.mul_small(3));
                    let c3 = cc0.add(dcc.mul_small(3));
                    let e3 = e0.add(de.mul_small(3));
                    acc[3] = acc[3].add(e3.mul(a3.mul(b3).add(c3)));
                }
            }
            acc
        };

        let blocks: Vec<[F256; 4]> = if threads <= 1 {
            (0..n_chunks).map(|ci| process_block(ci, ci + 1)).collect()
        } else {
            let cpt = n_chunks.div_ceil(threads);
            let mut b: Vec<[F256; 4]> = Vec::with_capacity(threads);
            std::thread::scope(|sc| {
                let mut hs = Vec::new();
                for t in 0..threads {
                    let (c0, c1) = (t * cpt, ((t + 1) * cpt).min(n_chunks));
                    hs.push(sc.spawn(move || process_block(c0, c1)));
                }
                for h in hs {
                    b.push(h.join().expect("r1cs eq check worker"));
                }
            });
            b
        };

        let mut evals = [F256::ZERO; 4];
        for acc in &blocks {
            for t in 0..4 {
                evals[t] = evals[t].add(acc[t]);
            }
        }
        evals
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mpoly::{eq_eval, eq_table, mle_eval256};

    /// Private fixed-seed xorshift challenge source: the F256 draw mixes two
    /// stream steps (lo then hi); the legacy K draw is one step.
    struct XorShift(u128);
    impl ChallengeSource for XorShift {
        fn absorb_bytes(&mut self, dom: u32, bytes: &[u8]) {
            // Fixed-challenge algebra oracle, deliberately not a Fiat-Shamir source.
            let _ = (dom, bytes);
        }

        fn challenge_field(&mut self, _dom: u32) -> K {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            K(self.0)
        }

        fn challenge_field256(&mut self, _dom: u32) -> F256 {
            let lo = self.challenge_field(_dom);
            let hi = self.challenge_field(_dom);
            F256 { lo, hi }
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

    fn rand_f256(next: &mut impl FnMut() -> u128) -> F256 {
        F256 {
            lo: K(next()),
            hi: K(next()),
        }
    }

    /// The fused R1CS eq engine must produce BIT-IDENTICAL round
    /// polynomials, terminal values, and eq terminal to the generic
    /// SumcheckBuilder over products [[Az,Bz,eq],[Cz,eq]] on identical
    /// challenge sequences (single- and multi-threaded).
    #[test]
    fn r1cs_eq_check_matches_generic() {
        use mpoly::eq_table256;
        let mut next = rng(0xABCD_1234_u128);
        for (log_n, threads) in [(4usize, 1usize), (7, 1), (7, 3), (9, 4), (14, 1), (15, 4)] {
            let n = 1usize << log_n;
            let az = rand_table(n, &mut next);
            let bz = rand_table(n, &mut next);
            let cz = rand_table(n, &mut next);
            let tau: Vec<F256> = (0..log_n).map(|_| rand_f256(&mut next)).collect();
            let chals: Vec<F256> = (0..log_n).map(|_| rand_f256(&mut next)).collect();

            let eqt = eq_table256(&tau);
            let mut gen = SumcheckBuilder::new256(vec![
                vec![
                    az.iter().map(|&k| F256::from_k(k)).collect(),
                    bz.iter().map(|&k| F256::from_k(k)).collect(),
                    eqt.clone(),
                ],
                vec![cz.iter().map(|&k| F256::from_k(k)).collect(), eqt],
            ])
            .with_threads(threads);
            let mut fus = R1csEqCheck::new_k(az, bz, cz, tau).with_threads(threads);
            assert_eq!(gen.num_rounds(), fus.num_rounds());
            for (r, &c) in chals.iter().enumerate() {
                let pg = gen.round_polynomial();
                let pf = fus.round_polynomial();
                assert_eq!(pg, pf, "round {r} poly (log_n {log_n}, threads {threads})");
                gen.bind(c);
                fus.bind(c);
            }
            let fg = gen.finish();
            let eq_term = fus.eq_scalar();
            let ff = fus.finish();
            assert_eq!(fg[0][0], ff[0], "terminal vA");
            assert_eq!(fg[0][1], ff[1], "terminal vB");
            assert_eq!(fg[1][0], ff[2], "terminal vC");
            assert_eq!(fg[0][2], eq_term, "terminal eq");
            assert_eq!(fg[1][1], eq_term, "terminal eq (second product)");
        }
    }

    /// Independent brute-force claimed sum over F256: XOR over the cube of
    /// the per-index sum of factor products (tables embedded on the fly).
    fn brute_total(products: &[Vec<Vec<K>>]) -> F256 {
        let n = products[0][0].len();
        let mut acc = F256::ZERO;
        for i in 0..n {
            for prod in products {
                let mut prd = F256::ONE;
                for f in prod {
                    prd = prd.mul(F256::from_k(f[i]));
                }
                acc = acc.add(prd);
            }
        }
        acc
    }

    const DOM: u32 = 0x100;

    fn rebuilt_final(finals: &[Vec<F256>]) -> F256 {
        let mut acc = F256::ZERO;
        for prod in finals {
            let mut prd = F256::ONE;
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
            assert_eq!(
                b.max_degree(),
                products.iter().map(|p| p.len()).max().unwrap()
            );
            assert_eq!(b.total(), claimed);

            let (rps, finals) = prove(products, &mut XorShift(0xFACE_0001), DOM).unwrap();
            let challenges = verify(
                claimed,
                &rps,
                b.max_degree(),
                rebuilt_final(&finals),
                &mut XorShift(0xFACE_0001),
                DOM,
            )
            .expect("honest proof must verify");
            assert_eq!(challenges.len(), vars);

            // Closing identity: each final claim is the multilinear
            // evaluation of the ORIGINAL (K) table, embedded, at the F256
            // challenge point (challenges are var0-first = LSB-first).
            for (j, prod) in originals.iter().enumerate() {
                for (i, f) in prod.iter().enumerate() {
                    assert_eq!(
                        mle_eval256(f, &challenges),
                        finals[j][i],
                        "final claim j={} i={}",
                        j,
                        i
                    );
                }
            }
        }
    }

    /// Native-F256 construction path: products with genuinely F256 factors
    /// prove and verify identically (mirrors test 1 on `new256`).
    #[test]
    fn round_trip_native_f256_products() {
        let mut next = rng(0xA11CE_F256);
        for _case in 0..6 {
            let vars = 2 + (next() % 7) as usize; // 2..=8
            let products: Vec<Vec<Vec<F256>>> = vec![
                vec![
                    (0..(1usize << vars))
                        .map(|_| rand_f256(&mut next))
                        .collect(),
                    (0..(1usize << vars))
                        .map(|_| rand_f256(&mut next))
                        .collect(),
                    (0..(1usize << vars))
                        .map(|_| rand_f256(&mut next))
                        .collect(),
                ],
                vec![(0..(1usize << vars))
                    .map(|_| rand_f256(&mut next))
                    .collect()],
            ];
            let originals = products.clone();
            let mut b = SumcheckBuilder::new256(products);
            let claimed = b.total();
            let rounds = b.num_rounds();
            let mut rps = Vec::with_capacity(rounds);
            let mut ts = XorShift(0xF256_0001);
            for _ in 0..rounds {
                rps.push(b.round_polynomial());
                b.bind(ts.challenge_field256(DOM));
            }
            let finals = b.finish();
            let challenges = verify(
                claimed,
                &rps,
                3,
                rebuilt_final(&finals),
                &mut XorShift(0xF256_0001),
                DOM,
            )
            .unwrap();
            // Closing identity: each final claim equals the F256 factor
            // table folded at the challenge point.
            for (j, prod) in originals.iter().enumerate() {
                for (i, f) in prod.iter().enumerate() {
                    assert_eq!(
                        mpoly::fold_table256(f, &challenges),
                        finals[j][i],
                        "f256 final claim j={} i={}",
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
            vec![
                rand_table(1 << vars, &mut next),
                rand_table(1 << vars, &mut next),
            ],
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
                bad[ri][ci] = bad[ri][ci].add(F256::ONE);
                let err = verify(claimed, &bad, max_deg, fin, &mut XorShift(0x51EE_0002), DOM)
                    .unwrap_err();
                assert_ne!(err, SumcheckError::BadShape);
            }
        }

        // Wrong claimed sum.
        assert!(verify(
            claimed.add(F256::ONE),
            &rps,
            max_deg,
            fin,
            &mut XorShift(0x51EE_0002),
            DOM
        )
        .is_err());

        // Over-long round polynomial.
        let mut long = rps.clone();
        let last = long.last_mut().unwrap();
        last.push(F256::from_k(K(42)));
        assert_eq!(
            verify(
                claimed,
                &long,
                max_deg,
                fin,
                &mut XorShift(0x51EE_0002),
                DOM
            )
            .unwrap_err(),
            SumcheckError::DegreeTooHigh
        );

        // Wrong rebuilt final.
        assert_eq!(
            verify(
                claimed,
                &rps,
                max_deg,
                fin.add(F256::ONE),
                &mut XorShift(0x51EE_0002),
                DOM
            )
            .unwrap_err(),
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
        let challenges = verify(
            claimed,
            &rps,
            5,
            rebuilt_final(&finals),
            &mut XorShift(0x0F1E_0003),
            DOM,
        )
        .unwrap();
        for (i, f) in products[0].iter().enumerate() {
            assert_eq!(mle_eval256(f, &challenges), finals[0][i]);
        }
    }

    /// Test 4: eq form [[eq_table(tau), f1, f2, f3]]; claimed sum equals the
    /// direct brute-force sum over the cube (all in F256).
    #[test]
    fn eq_weighted_form_matches_brute_force() {
        let mut next = rng(0xE0E0_0004);
        let vars = 8;
        let tau: Vec<K> = (0..vars).map(|_| K(next())).collect();
        let f1 = rand_table(1 << vars, &mut next);
        let f2 = rand_table(1 << vars, &mut next);
        let f3 = rand_table(1 << vars, &mut next);
        let products = vec![vec![eq_table(&tau), f1.clone(), f2.clone(), f3.clone()]];

        let mut brute = F256::ZERO;
        for x in 0..(1u64 << vars) {
            brute = brute.add(
                F256::from_k(eq_eval(&tau, x))
                    .mul(F256::from_k(f1[x as usize]))
                    .mul(F256::from_k(f2[x as usize]))
                    .mul(F256::from_k(f3[x as usize])),
            );
        }
        let b = SumcheckBuilder::new(products.clone());
        assert_eq!(b.total(), brute);

        let (rps, finals) = prove(products, &mut XorShift(0xE0E0_0004), DOM).unwrap();
        verify(
            brute,
            &rps,
            4,
            rebuilt_final(&finals),
            &mut XorShift(0xE0E0_0004),
            DOM,
        )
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
        b.bind(F256::ZERO);
        for (k, t) in b.products.iter().enumerate() {
            let f = &t[0];
            assert_eq!(f.len(), 32);
            assert_eq!(
                *f,
                (0..32)
                    .map(|i| F256::from_k(tables[k][2 * i]))
                    .collect::<Vec<_>>()
            );
        }
        let mut b = SumcheckBuilder::new(vec![tables.clone()]);
        b.bind(F256::ONE);
        for (k, t) in b.products.iter().enumerate() {
            let f = &t[0];
            assert_eq!(
                *f,
                (0..32)
                    .map(|i| F256::from_k(tables[k][2 * i + 1]))
                    .collect::<Vec<_>>()
            );
        }

        // par_bind_chunks: first half of each slice gets the fold.
        let mut t0: Vec<F256> = tables[0].iter().map(|&k| F256::from_k(k)).collect();
        let mut t1: Vec<F256> = tables[1].iter().map(|&k| F256::from_k(k)).collect();
        {
            let mut refs: Vec<&mut [F256]> = vec![&mut t0, &mut t1];
            par_bind_chunks(&mut refs, F256::ZERO, 4);
        }
        for i in 0..32 {
            assert_eq!(t0[i], F256::from_k(tables[0][2 * i]));
            assert_eq!(t1[i], F256::from_k(tables[1][2 * i]));
        }
        let mut t0: Vec<F256> = tables[0].iter().map(|&k| F256::from_k(k)).collect();
        let mut t1: Vec<F256> = tables[1].iter().map(|&k| F256::from_k(k)).collect();
        {
            let mut refs: Vec<&mut [F256]> = vec![&mut t0, &mut t1];
            par_bind_chunks(&mut refs, F256::ONE, 4);
        }
        for i in 0..32 {
            assert_eq!(t0[i], F256::from_k(tables[0][2 * i + 1]));
            assert_eq!(t1[i], F256::from_k(tables[1][2 * i + 1]));
        }
    }

    /// Determinism: 8-thread prove is byte-identical to single-threaded prove
    /// (round polynomials and final claims) over F256.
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
            let r = ts.challenge_field256(DOM);
            b.bind(r);
        }
        let finals_mt = b.finish();

        fn ser(v: &[Vec<F256>]) -> Vec<Vec<u8>> {
            v.iter()
                .map(|p| p.iter().flat_map(|k| k.canonical_bytes()).collect())
                .collect()
        }
        assert_eq!(ser(&rps_st), ser(&rps_mt));
        assert_eq!(ser(&finals_st), ser(&finals_mt));
        // And it verifies.
        verify(
            claimed,
            &rps_mt,
            3,
            rebuilt_final(&finals_mt),
            &mut XorShift(0x9001_0006),
            DOM,
        )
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
        // MAX_PRODUCT_FACTORS+1 factors -> degree unsupported.
        assert_eq!(
            SumcheckBuilder::try_new(vec![vec![t(); MAX_PRODUCT_FACTORS + 1]]).unwrap_err(),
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
        // Native-F256 constructor enforces the same shape.
        let t256 = || vec![F256::ONE, F256::ZERO];
        assert_eq!(
            SumcheckBuilder::try_new256(vec![vec![t256(); MAX_PRODUCT_FACTORS + 1]]).unwrap_err(),
            SumcheckError::BadShape
        );
        assert_eq!(
            SumcheckBuilder::try_new256(vec![vec![vec![F256::ONE; 3]]]).unwrap_err(),
            SumcheckError::BadShape
        );
        // Zero-var instance (length 1) is well-formed: 0 rounds.
        let b = SumcheckBuilder::try_new(vec![vec![vec![K(7)]]]).unwrap();
        assert_eq!(b.num_rounds(), 0);
        assert_eq!(b.total(), F256::from_k(K(7)));
        assert_eq!(b.finish(), vec![vec![F256::from_k(K(7))]]);
    }

    #[test]
    fn vandermonde_recovers_known_polynomials() {
        // p(X) = e0 + e1 X + ... with known coefficients; evaluate at 0..deg.
        let mut next = rng(0x1234_0007);
        for deg in 1..=5usize {
            let coeffs: Vec<F256> = (0..=deg).map(|_| rand_f256(&mut next)).collect();
            let evals: Vec<F256> = (0..=deg)
                .map(|t| {
                    let x = F256::from_k(K::from_u64(t as u64));
                    let mut acc = F256::ZERO;
                    let mut xp = F256::ONE;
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
        // GF product 3*5 = 0xf, then XOR 9 — embedded in F256.
        let claimed = F256::from_k(K(3).mul(K(5)).add(K(9)));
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
        // of the stream by re-running round by round).
        let mut ts_b = XorShift(0x5417_0008);
        let mut lock = SumcheckVerifier::new(claimed, vars);
        for rp in &rps {
            lock.verify_sum(rp, 2).unwrap();
            let r = ts_b.challenge_field256(DOM);
            lock.fold(rp, r);
        }
        assert_eq!(lock.challenges, direct.challenges);
        assert_eq!(lock.running_claim(), direct.running_claim());
        lock.final_check(rebuilt_final(&finals)).unwrap();

        // Exact-length enforcement in both directions.
        let v = SumcheckVerifier::new(claimed, vars);
        let mut short = rps[0].clone();
        short.pop();
        assert_eq!(
            v.verify_sum(&short, 2).unwrap_err(),
            SumcheckError::DegreeTooHigh
        );
        let mut long = rps[0].clone();
        long.push(F256::from_k(K(7)));
        assert_eq!(
            v.verify_sum(&long, 2).unwrap_err(),
            SumcheckError::DegreeTooHigh
        );
        // Wrong sum still caught by the split path.
        let mut bad = rps[0].clone();
        bad[1] = bad[1].add(F256::ONE);
        assert_eq!(
            v.verify_sum(&bad, 2).unwrap_err(),
            SumcheckError::RoundSumMismatch
        );
    }
}
