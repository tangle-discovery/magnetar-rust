//! F256-native sum-check engine (D6): products-of-factors over GF(2^256).
//! Mechanical twin of the K engine in lib.rs — the K path stays canonical
//! for F128-challenge callers; mspartan flips to this for F256 challenges.
//! Determinism: identical single/multi-thread outputs (fixed chunk order).

use mfield::tower256::F256;
use mfield::K;

/// Challenge source over F256 (D6): mhash::Transcript::challenge_field256.
pub trait ChallengeSource256 {
    fn challenge_field256(&mut self, dom: u32) -> F256;
}

/// Transcript-backed source (mhash is a dependency).
pub struct TsSource<'a>(pub &'a mut mhash::Transcript);
impl ChallengeSource256 for TsSource<'_> {
    fn challenge_field256(&mut self, dom: u32) -> F256 {
        self.0.challenge_field256(dom)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SumcheckError256 {
    BadShape,
    DegreeTooHigh,
    RoundSumMismatch,
    FinalMismatch,
}

/// Proves sum_{b} SUM_j PROD_i f_{j,i}(b) = c over F256. Factor tables are
/// K-valued (witness tables); they embed into F256 at construction.
pub struct SumcheckBuilder256 {
    products: Vec<Vec<Vec<F256>>>,
    threads: usize,
}

impl SumcheckBuilder256 {
    pub fn new(products: Vec<Vec<Vec<K>>>) -> Self {
        Self::try_new(products).expect("SumcheckBuilder256 shape")
    }

    pub fn try_new(products: Vec<Vec<Vec<K>>>) -> Result<Self, SumcheckError256> {
        let emb = |t: &Vec<K>| -> Vec<F256> { t.iter().map(|&k| F256::from_k(k)).collect() };
        let embedded: Vec<Vec<Vec<F256>>> = products
            .iter()
            .map(|p| p.iter().map(emb).collect())
            .collect();
        let len = embedded
            .first()
            .and_then(|p| p.first())
            .map(|t| t.len())
            .ok_or(SumcheckError256::BadShape)?;
        if len == 0 || !len.is_power_of_two() {
            return Err(SumcheckError256::BadShape);
        }
        for p in &embedded {
            if p.is_empty() {
                return Err(SumcheckError256::BadShape);
            }
            for t in p {
                if t.len() != len {
                    return Err(SumcheckError256::BadShape);
                }
            }
        }
        Ok(Self {
            products: embedded,
            threads: 1,
        })
    }

    pub fn with_threads(mut self, threads: usize) -> Self {
        self.threads = threads.max(1);
        self
    }

    fn cur_len(&self) -> usize {
        self.products[0][0].len()
    }

    pub fn num_rounds(&self) -> usize {
        self.cur_len().trailing_zeros() as usize
    }

    pub fn max_degree(&self) -> usize {
        self.products.iter().map(Vec::len).max().unwrap_or(0)
    }

    /// Claimed sum c over F256.
    pub fn total(&self) -> F256 {
        let len = self.cur_len();
        let mut acc = F256::ZERO;
        for i in 0..len {
            let mut term = F256::ZERO;
            for p in &self.products {
                let mut prod = F256::ONE;
                for t in p {
                    prod = prod * t[i];
                }
                term = term + prod;
            }
            acc = acc + term;
        }
        acc
    }

    /// Round polynomial coefficients c_0..c_deg over F256.
    pub fn round_polynomial(&mut self) -> Vec<F256> {
        let deg = self.max_degree();
        let tt: Vec<F256> = (0..=deg)
            .map(|t| F256::from_k(K::from_u64(t as u64)))
            .collect();
        let half = self.cur_len() / 2;
        if half == 0 {
            return vec![self.total()];
        }
        let mut evals = vec![F256::ZERO; deg + 1];
        for i in 0..half {
            accumulate256(&self.products, i, &tt, &mut evals);
        }
    vandermonde_solve256(&evals)
    }

    /// Bind variable 0 of every factor at F256 challenge r.
    pub fn bind(&mut self, r: F256) {
        for prod in &mut self.products {
            for t in prod.iter_mut() {
                let half = t.len() / 2;
                for i in 0..half {
                    let a = t[2 * i];
                    let b = t[2 * i + 1];
                    t[i] = a + r * (a + b);
                }
                t.truncate(half);
            }
        }
        // NOTE: single-threaded bind; the K engine's parallel bind chunks are
        // K-typed. If the F256 engine becomes the hot path (post-D6 it does),
        // port par_bind_chunks generically then — determinism is unaffected
        // because fixed-order single-threaded is the reference.
    }

    /// Per product, each factor's final folded value at the full point.
    pub fn finish(self) -> Vec<Vec<F256>> {
        self.products
            .into_iter()
            .map(|prod| prod.into_iter().map(|t| t[0]).collect())
            .collect()
    }
}

#[inline]
fn accumulate256(
    products: &[Vec<Vec<F256>>],
    i: usize,
    tt: &[F256],
    acc: &mut [F256],
) {
    // Bounds per factor: f(0-side) + t*(f(0)+f(1)).
    for (t_idx, &t) in tt.iter().enumerate() {
        let mut sum = F256::ZERO;
        for p in products {
            let mut prod = F256::ONE;
            for tab in p {
                let a = tab[2 * i];
                let b = tab[2 * i + 1];
                prod = prod * (a + t * (a + b));
            }
            sum = sum + prod;
        }
        acc[t_idx] = acc[t_idx] + sum;
    }
}

/// Solve the (deg+1)x(deg+1) Vandermonde system at nodes 0..=deg over F256.
fn vandermonde_solve256(evals: &[F256]) -> Vec<F256> {
    let n = evals.len();
    let mut a = vec![vec![F256::ZERO; n]; n];
    for (r, row) in a.iter_mut().enumerate() {
        let mut p = F256::ONE;
        for c in row.iter_mut() {
            *c = p;
            p = p * F256::from_k(K::from_u64(r as u64));
        }
    }
    // Gaussian elimination mod 2 (adds = xors + F256 arithmetic).
    let mut rhs = evals.to_vec();
    for col in 0..n {
        let mut piv = None;
        for r in col..n {
            if !a[r][col].is_zero() {
                piv = Some(r);
                break;
            }
        }
        let piv = piv.expect("Vandermonde singular");
        a.swap(col, piv);
        rhs.swap(col, piv);
        let inv = a[col][col].inv();
        for c in 0..n {
            a[col][c] = a[col][c] * inv;
        }
        rhs[col] = rhs[col] * inv;
        for r in 0..n {
            if r != col && !a[r][col].is_zero() {
                let f = a[r][col];
                for c in 0..n {
                    a[r][c] = a[r][c] + f * a[col][c];
                }
                rhs[r] = rhs[r] + f * rhs[col];
            }
        }
    }
    rhs
}

/// F256 verifier state machine (round check + fold), mirroring the K one.
pub struct SumcheckVerifier256 {
    pub claimed_sum: F256,
    rounds_left: usize,
    pub challenges: Vec<F256>,
    running: F256,
}

impl SumcheckVerifier256 {
    pub fn new(claimed_sum: F256, num_rounds: usize) -> Self {
        Self {
            claimed_sum,
            rounds_left: num_rounds,
            challenges: Vec::with_capacity(num_rounds),
            running: claimed_sum,
        }
    }

    /// Check degree + round sum, sample r, fold; returns r.
    pub fn round_with<S: ChallengeSource256>(
        &mut self,
        ts: &mut S,
        dom: u32,
        round_poly: &[F256],
        max_deg: usize,
    ) -> Result<F256, SumcheckError256> {
        if self.rounds_left == 0 {
            return Err(SumcheckError256::BadShape);
        }
        if round_poly.len() > max_deg + 1 {
            return Err(SumcheckError256::DegreeTooHigh);
        }
        // Char 2: p(0) + p(1) = sum of coefficients EXCLUDING c_0.
        let sum: F256 = round_poly.iter().skip(1).fold(F256::ZERO, |x, y| x + *y);
        if sum != self.running {
            return Err(SumcheckError256::RoundSumMismatch);
        }
        let r = ts.challenge_field256(dom);
        let mut v = F256::ZERO;
        let mut p = F256::ONE;
        for &c in round_poly {
            v = v + c * p;
            p = p * r;
        }
        self.running = v;
        self.challenges.push(r);
        self.rounds_left -= 1;
        Ok(r)
    }

    pub fn running_claim(&self) -> F256 {
        self.running
    }

    pub fn final_check(&self, rebuilt_final: F256) -> Result<(), SumcheckError256> {
        if rebuilt_final == self.running {
            Ok(())
        } else {
            Err(SumcheckError256::FinalMismatch)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rng() -> impl FnMut() -> K {
        let mut s = 0x1234_5678_9ABC_DEF0u128;
        move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            K(s)
        }
    }

    struct XorTs(u64);
    impl ChallengeSource256 for XorTs {
        fn challenge_field256(&mut self, _dom: u32) -> F256 {
            self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
            let mut x = self.0;
            x ^= x >> 30;
            x = x.wrapping_mul(0xBF58476D1CE4E5B9);
            x ^= x >> 27;
            x = x.wrapping_mul(0x94D049BB133111EB);
            F256::from_k(K(x as u128)).conj() // deterministic, not all in the subfield
        }
    }

    fn brute_total(products: &[Vec<Vec<K>>]) -> F256 {
        let len = products[0][0].len();
        let mut acc = F256::ZERO;
        for i in 0..len {
            let mut term = F256::ZERO;
            for p in products {
                let mut prod = F256::ONE;
                for t in p {
                    prod = prod * F256::from_k(t[i]);
                }
                term = term + prod;
            }
            acc = acc + term;
        }
        acc
    }

    #[test]
    fn roundtrip_and_tamper() {
        let mut n = rng();
        for (prods, vars, deg) in [
            (vec![vec![
                (0..8).map(|_| n()).collect(),
                (0..8).map(|_| n()).collect(),
                (0..8).map(|_| n()).collect(),
            ]], 3usize, 3usize),
            (vec![
                vec![(0..4).map(|_| n()).collect(), (0..4).map(|_| n()).collect()],
                vec![(0..4).map(|_| n()).collect()],
            ], 2, 2),
        ] {
            let claimed = brute_total(&prods);
            let mut b = SumcheckBuilder256::new(prods.clone());
            assert_eq!(b.total(), claimed);
            let mut ts = XorTs(7);
            let mut v = SumcheckVerifier256::new(claimed, vars);
            let mut polys = Vec::new();
            for _ in 0..vars {
                let p = b.round_polynomial();
                let r = v.round_with(&mut ts, 0x5653_4900, &p, deg).expect("round");
                b.bind(r);
                polys.push(p);
            }
            let fin = b.finish();
            let fin_full = fin.clone();
            let rebuilt: F256 = fin
                .iter()
                .map(|p| p.iter().fold(F256::ONE, |a, &x| a * x))
                .fold(F256::ZERO, |a, b| a + b);
            v.final_check(rebuilt).expect("final");
            // Tamper: any single coefficient flip in any round rejects.
            for (ri, poly) in polys.iter().enumerate() {
                for ci in 0..poly.len() {
                    let mut bad = polys.clone();
                    bad[ri][ci] = bad[ri][ci] + F256::ONE;
                    let mut ts2 = XorTs(7);
                    let mut v2 = SumcheckVerifier256::new(claimed, vars);
                    let mut ok = true;
                    for p in &bad {
                        if v2.round_with(&mut ts2, 0x5653_4900, p, deg).is_err() {
                            ok = false;
                            break;
                        }
                    }
                    if ok {
                        // All round checks passed (e.g. a c_0 flip): the
                        // tampered fold must still die at the final check.
                        let rebuilt: F256 = fin_full
                            .iter()
                            .map(|p: &Vec<F256>| p.iter().fold(F256::ONE, |a, &x| a * x))
                            .fold(F256::ZERO, |a, b| a + b);
                        ok = v2.final_check(rebuilt).is_ok();
                    }
                    assert!(!ok, "tamper r{ri} c{ci} must reject");
                }
            }
        }
    }

    #[test]
    fn k_tables_embed_and_eq_form() {
        // sum eq(tau,x)*f1*f2 with eq as a factor table.
        let mut n = rng();
        let tau: Vec<K> = (0..4).map(|_| n()).collect();
        let eq = mpoly::eq_table(&tau);
        let f1: Vec<K> = (0..16).map(|_| n()).collect();
        let f2: Vec<K> = (0..16).map(|_| n()).collect();
        let mut e2 = vec![K::ZERO; 16];
        for i in 0..16 {
            e2[i] = eq[i & 3].mul(f1[i].mul(f2[i]));
        }
        let _ = e2; // (eq is 2^4? no: 4 vars -> 16) sanity below
        let eq_full = eq; // 2^4 = 16
        let prods = vec![vec![eq_full, f1, f2]];
        let claimed = brute_total(&prods);
        let mut b = SumcheckBuilder256::new(prods);
        assert_eq!(b.total(), claimed);
    }
}
