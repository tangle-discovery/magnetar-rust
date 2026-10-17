//! mspartan — Spartan reductions for Magnetar.
//!
//! Implements the paper (docs/sources/magnetar-2026-2423.txt) §4.1 Construction 1
//! (base Spartan reduction), §4.2 (SIMD extension), and §5.3 Construction 2
//! (Virtual Spartan) over `mfield::K` = GF(2^128).
//!
//! Table convention (docs/core-contracts.md, binding): an evaluation table of
//! length 2^v is a multilinear polynomial in v variables; variable 0 is the LSB
//! of the index; binding variable 0 folds `t'[i] = t[2i]*(1-r) + t[2i+1]*r`;
//! sum-check rounds bind variable 0 first.
//!
//! z convention: z = (w, 1, x) with the two halves interleaved on the LSB of the
//! column index: `z[2j] = w[j]`, `z[2j+1] = (1,x)[j]`, `(1,x)[0] = 1`. With the
//! LSB-first binding order, Equation (1) of the paper then reads
//! `z(y) = (1 - y[0]) * w(y[1..]) + y[0] * (1,x)(y[1..])` where `y[0]` is the
//! challenge of the FIRST binding round, as the protocol steps require.
//!
//! SIMD row convention: a block-diagonal row index is `row * q + u` (instance
//! bits in the LOW bits), so the first log_q binding rounds fix the instance
//! coordinates; both relations in Virtual Spartan then share `rinst`.

use mfield::K;

pub mod r1cs;
pub mod simd;
// The deliverable names the file `virtual.rs`; `virtual` is a Rust keyword, so
// the module is imported under a legal name.
#[path = "virtual.rs"]
pub mod virtual_spartan;

pub use r1cs::{Mat, R1cs, SparseMat, SpartanClaim, SpartanProof};
pub use simd::{SimdClaim, SimdProof, SimdR1cs};
pub use virtual_spartan::{virtual_spartan_prove, virtual_spartan_verify, DualRelations, Rel, VirtualProof};

/// Fiat–Shamir challenge source. Deliberately the same shape as msumcheck's so
/// a later unify is trivial. Tests use a deterministic xorshift source until
/// mhash lands.
// TODO(spartan): add `impl ChallengeSource for mhash::Transcript` + one
// cross-test once the mhash branch merges.
pub trait ChallengeSource {
    fn challenge_field(&mut self, dom: u32) -> K;
}

/// Challenge domain separators (stable, wire-relevant).
// TODO(spartan): move/re-export from the mhash::dom registry when it lands.
pub mod dom {
    // Construction 1 (base Spartan).
    pub const SPARTAN_TAU: u32 = 0x0051_0001;
    pub const SPARTAN_OUTER: u32 = 0x0051_0002;
    pub const SPARTAN_R: u32 = 0x0051_0003;
    pub const SPARTAN_INNER: u32 = 0x0051_0004;
    // SIMD extension (§4.2).
    pub const SIMD_TAU: u32 = 0x0052_0001;
    pub const SIMD_OUTER: u32 = 0x0052_0002;
    pub const SIMD_R: u32 = 0x0052_0003;
    pub const SIMD_INNER: u32 = 0x0052_0004;
    // Virtual Spartan (§5.3, Construction 2).
    pub const VS_TAU_BIN: u32 = 0x0053_0001;
    pub const VS_TAU_FLD: u32 = 0x0053_0002;
    pub const VS_RINST: u32 = 0x0053_0003;
    pub const VS_RROW_BIN: u32 = 0x0053_0004;
    pub const VS_RROW_FLD: u32 = 0x0053_0005;
    pub const VS_ALPHA: u32 = 0x0053_0006;
    pub const VS_INNER: u32 = 0x0053_0007;
}

/// Errors produced by the reductions and their verifiers.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SpartanError {
    /// Dimensions or shapes do not match the declared structure.
    BadShape,
    /// Segment layout does not partition the column space on aligned subcubes.
    BadLayout,
    /// Round polynomial has the wrong number of coefficients.
    DegreeTooHigh,
    /// Sum of a round polynomial's coefficients != running claim.
    RoundSumMismatch,
    /// Outer terminal identity `e = eq(tau, rx)*(vA*vB - vC)` failed.
    OuterTerminalMismatch,
    /// Inner terminal identity failed.
    InnerTerminalMismatch,
    /// Segment identity `vW = sum_i eq(qi,bi)*vi` failed (or nonzero padding).
    SegmentMismatch,
}

impl core::fmt::Display for SpartanError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let s = match self {
            SpartanError::BadShape => "bad shape",
            SpartanError::BadLayout => "bad segment layout",
            SpartanError::DegreeTooHigh => "round polynomial degree too high",
            SpartanError::RoundSumMismatch => "round sum mismatch",
            SpartanError::OuterTerminalMismatch => "outer terminal mismatch",
            SpartanError::InnerTerminalMismatch => "inner terminal mismatch",
            SpartanError::SegmentMismatch => "segment identity mismatch",
        };
        f.write_str(s)
    }
}

impl std::error::Error for SpartanError {}

// TODO(spartan): switch to mpoly::PolyId when the mpoly branch merges
// (identical shape; this mirror exists so the swap is a one-line change).
/// Identifier of a polynomial a virtual evaluation claim refers to.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum PolyId {
    Segment(u32),
    Aux(u32),
    MosaicG(u32),
    Rom(u32),
    Ram0,
    Packed(u32),
}

// TODO(spartan): switch to mpoly::VirtualClaim when the mpoly branch merges.
/// A virtual evaluation claim (paper Definition 5): `value` is the claimed
/// evaluation of the named polynomial's multilinear extension at `point`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct VirtualClaim {
    pub poly: PolyId,
    pub point: Vec<K>,
    pub value: K,
}

/// One segment of the witness column space: an aligned subcube consisting of
/// the columns whose index has the fixed `suffix` in its high bits, with the
/// low `log_len` bits as local coordinates. `padding` marks segments that are
/// identically zero (R1CS padding columns); they produce no output claim.
// [DIV-note] `padding` is not in docs/core-contracts.md's Segment; question
// logged in pages/magnetar-rust/core/questions.md.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Segment {
    pub id: PolyId,
    pub log_len: usize,
    pub suffix: u64,
    pub padding: bool,
}

/// Public partition of the witness column space into aligned subcubes.
/// Constructor enforces: lengths sum to 2^log_cols and the subcubes are
/// pairwise disjoint (hence an exact partition).
#[derive(Clone, Debug)]
pub struct SegmentLayout {
    pub segments: Vec<Segment>,
}

impl SegmentLayout {
    pub fn new(segments: Vec<Segment>) -> Result<Self, SpartanError> {
        let total: u64 = segments.iter().map(|s| 1u64 << s.log_len).sum();
        if !total.is_power_of_two() {
            return Err(SpartanError::BadLayout);
        }
        let log_cols = total.trailing_zeros() as usize;
        if log_cols >= 63 {
            return Err(SpartanError::BadLayout);
        }
        for s in &segments {
            if s.log_len > log_cols {
                return Err(SpartanError::BadLayout);
            }
            let hi = (log_cols - s.log_len) as u32;
            if s.suffix >= (1u64 << hi) {
                return Err(SpartanError::BadLayout);
            }
        }
        // Pairwise disjointness: subcube_i = { c : c >> log_len_i == suffix_i }.
        // If log_len_i <= log_len_j they intersect iff suffix_j == suffix_i >> (log_len_j - log_len_i).
        for i in 0..segments.len() {
            for j in 0..segments.len() {
                if i == j {
                    continue;
                }
                let (si, sj) = (&segments[i], &segments[j]);
                if si.log_len <= sj.log_len {
                    let d = (sj.log_len - si.log_len) as u32;
                    if sj.suffix == (si.suffix >> d) {
                        return Err(SpartanError::BadLayout);
                    }
                }
            }
        }
        Ok(Self { segments })
    }

    pub fn log_cols(&self) -> usize {
        let total: u64 = self.segments.iter().map(|s| 1u64 << s.log_len).sum();
        total.trailing_zeros() as usize
    }

    /// Global column index of segment `i`'s local index `l`.
    pub fn column(&self, i: usize, l: usize) -> usize {
        let s = &self.segments[i];
        l | ((s.suffix as usize) << s.log_len)
    }
}

// TODO(spartan): switch to mpoly::{eq_table, eq_eval, eq_bind, mle_eval,
// mle_bind, mle_bind_all, fold_table} when the mpoly branch merges; the
// functions below mirror those signatures.
pub(crate) mod poly {
    use mfield::K;

    #[inline]
    pub(crate) fn eq_ab(a: K, b: K) -> K {
        a * b + (K::ONE - a) * (K::ONE - b)
    }

    /// eq(a, b) for two field points of equal length.
    pub(crate) fn eq_points(a: &[K], b: &[K]) -> K {
        assert_eq!(a.len(), b.len());
        let mut acc = K::ONE;
        for i in 0..a.len() {
            acc = acc * eq_ab(a[i], b[i]);
        }
        acc
    }

    /// eq(r, x) table over the Boolean cube, var j of the index <-> r[j] (var0 = LSB).
    pub(crate) fn eq_table(r: &[K]) -> Vec<K> {
        let mut t = vec![K::ONE];
        for &ri in r {
            let e0 = K::ONE - ri;
            let half = t.len();
            let mut next = vec![K::ZERO; half * 2];
            for i in 0..half {
                next[i] = t[i] * e0;
                next[i + half] = t[i] * ri;
            }
            t = next;
        }
        t
    }

    /// eq(r, x) for a Boolean `x` packed in the low bits of a u64.
    pub(crate) fn eq_eval(r: &[K], x: u64) -> K {
        let mut acc = K::ONE;
        for (i, &ri) in r.iter().enumerate() {
            if (x >> i) & 1 == 1 {
                acc = acc * ri;
            } else {
                acc = acc * (K::ONE - ri);
            }
        }
        acc
    }

    /// In-place fold of variable 0 (LSB): t'[i] = t[2i]*(1-r) + t[2i+1]*r.
    pub(crate) fn mle_bind(table: &mut Vec<K>, r: K) {
        let half = table.len() / 2;
        for i in 0..half {
            let a = table[2 * i];
            let b = table[2 * i + 1];
            table[i] = a * (K::ONE - r) + b * r;
        }
        table.truncate(half);
    }

    pub(crate) fn mle_bind_all(table: &mut Vec<K>, point: &[K]) {
        for &r in point {
            mle_bind(table, r);
        }
    }

    /// Evaluate the multilinear extension of `table` at `point` (LSB-first).
    pub(crate) fn mle_eval(table: &[K], point: &[K]) -> K {
        assert_eq!(table.len(), 1usize << point.len());
        let mut t = table.to_vec();
        mle_bind_all(&mut t, point);
        t[0]
    }
}

// TODO(spartan): switch to msumcheck::{SumcheckBuilder, SumcheckVerifier} when
// the msumcheck branch merges; the types below mirror those APIs.
pub(crate) mod sumcheck {
    use mfield::K;

    /// Proves sum_{b in {0,1}^v} SUM_j PROD_i f_{j,i}(b) = c for products of
    /// factor tables, all of length 2^v. Spartan outer is products
    /// [[Az,Bz,eq],[Cz,eq]] (degree 3); Spartan inner is [[m_fold,z_fold]]
    /// (degree 2).
    pub(crate) struct Products {
        products: Vec<Vec<Vec<K>>>,
    }

    impl Products {
        pub(crate) fn new(products: Vec<Vec<Vec<K>>>) -> Self {
            assert!(!products.is_empty());
            let n = products[0][0].len();
            assert!(n >= 2 && n.is_power_of_two());
            for p in &products {
                assert!(!p.is_empty());
                for f in p {
                    assert_eq!(f.len(), n);
                }
            }
            Self { products }
        }

        fn len(&self) -> usize {
            self.products[0][0].len()
        }

        pub(crate) fn max_degree(&self) -> usize {
            self.products.iter().map(|p| p.len()).max().unwrap()
        }

        /// The claimed (and true, for an honest prover) total sum.
        pub(crate) fn total(&self) -> K {
            let n = self.len();
            let mut acc = K::ZERO;
            for i in 0..n {
                for p in &self.products {
                    let mut m = K::ONE;
                    for f in p {
                        m = m * f[i];
                    }
                    acc = acc + m;
                }
            }
            acc
        }

        /// Round message: evaluations [p(0)..p(deg)] of the round polynomial
        /// in variable 0 at the integer points 0..=deg (the verifier folds by
        /// Lagrange interpolation).
        pub(crate) fn round_polynomial(&mut self) -> Vec<K> {
            let n = self.len();
            assert!(n >= 2);
            let deg = self.max_degree();
            let mut coeffs = vec![K::ZERO; deg + 1];
            for (j, c) in coeffs.iter_mut().enumerate() {
                let x = K::from_u64(j as u64);
                let one_minus = K::ONE - x;
                let mut acc = K::ZERO;
                for i in 0..n / 2 {
                    let mut psum = K::ZERO;
                    for p in &self.products {
                        let mut m = K::ONE;
                        for f in p {
                            m = m * (f[2 * i] * one_minus + f[2 * i + 1] * x);
                        }
                        psum = psum + m;
                    }
                    acc = acc + psum;
                }
                *c = acc;
            }
            coeffs
        }

        /// Bind variable 0 to `r`.
        pub(crate) fn bind(&mut self, r: K) {
            for p in self.products.iter_mut() {
                for f in p.iter_mut() {
                    let half = f.len() / 2;
                    for i in 0..half {
                        let a = f[2 * i];
                        let b = f[2 * i + 1];
                        f[i] = a * (K::ONE - r) + b * r;
                    }
                    f.truncate(half);
                }
            }
        }

        /// Per product, the remaining scalar of every factor.
        pub(crate) fn finish(self) -> Vec<Vec<K>> {
            assert_eq!(self.len(), 1);
            self.products
                .into_iter()
                .map(|p| p.into_iter().map(|mut f| f.pop().unwrap()).collect())
                .collect()
        }
    }

    /// Verifier state machine: running claim + sampled challenges.
    pub(crate) struct ScVerifier {
        pub claimed: K,
        pub challenges: Vec<K>,
    }

    impl ScVerifier {
        pub(crate) fn new(claimed: K) -> Self {
            Self { claimed, challenges: Vec::new() }
        }

        /// Check `poly` has exactly deg+1 evaluations and that the sum-check
        /// identity p(0) + p(1) == running claim holds.
        pub(crate) fn verify_sum(&self, poly: &[K], deg: usize) -> Result<(), crate::SpartanError> {
            if poly.len() != deg + 1 {
                return Err(crate::SpartanError::DegreeTooHigh);
            }
            if poly[0] + poly[1] != self.claimed {
                return Err(crate::SpartanError::RoundSumMismatch);
            }
            Ok(())
        }

        /// Fold the running claim with an externally supplied challenge:
        /// claimed <- p(r) by Lagrange interpolation over the evaluations
        /// p(0)..p(deg) at the integer points 0..=deg.
        pub(crate) fn fold(&mut self, poly: &[K], r: K) {
            let n = poly.len();
            let mut acc = K::ZERO;
            for j in 0..n {
                let xj = K::from_u64(j as u64);
                let mut num = K::ONE;
                let mut den = K::ONE;
                for k in 0..n {
                    if k == j {
                        continue;
                    }
                    let xk = K::from_u64(k as u64);
                    num = num * (r + xk);
                    den = den * (xj + xk);
                }
                acc = acc + poly[j] * num * den.inv();
            }
            self.claimed = acc;
            self.challenges.push(r);
        }

        /// Check the round polynomial, then sample the challenge from `ts`.
        pub(crate) fn round<S: crate::ChallengeSource>(
            &mut self,
            ts: &mut S,
            dom: u32,
            poly: &[K],
            deg: usize,
        ) -> Result<(), crate::SpartanError> {
            self.verify_sum(poly, deg)?;
            let r = ts.challenge_field(dom);
            self.fold(poly, r);
            Ok(())
        }
    }
}

/// Deterministic xorshift challenge stream for tests. NOT cryptographic; it
/// exists only until mhash::Transcript can implement ChallengeSource.
#[cfg(test)]
#[derive(Clone)]
pub(crate) struct XorShift {
    s: u64,
    ctr: u32,
}

#[cfg(test)]
impl XorShift {
    pub(crate) fn new(seed: u64) -> Self {
        // splitmix64 finalizer to decorrelate nearby seeds; keep state odd.
        let mut z = seed.wrapping_add(0x9E3779B97F4A7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z = z ^ (z >> 31);
        Self { s: z | 1, ctr: 0 }
    }

    pub(crate) fn next_u64(&mut self) -> u64 {
        let mut x = self.s;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.s = x;
        x.wrapping_mul(0x2545F4914F6CDD1D)
    }
}

#[cfg(test)]
impl ChallengeSource for XorShift {
    fn challenge_field(&mut self, dom: u32) -> K {
        self.ctr = self.ctr.wrapping_add(1);
        let a = self.next_u64() ^ (dom as u64).rotate_left(32) ^ ((self.ctr as u64) << 1);
        let b = self.next_u64().rotate_left(17);
        K((a as u128) | ((b as u128) << 64))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_partition() {
        // 16 + 8 + 8 = 32 = 2^5 columns.
        let segs = vec![
            Segment { id: PolyId::Segment(0), log_len: 4, suffix: 0, padding: false },
            Segment { id: PolyId::Segment(1), log_len: 3, suffix: 2, padding: false },
            Segment { id: PolyId::Segment(2), log_len: 3, suffix: 3, padding: false },
        ];
        let l = SegmentLayout::new(segs).unwrap();
        assert_eq!(l.log_cols(), 5);
        // Columns covered exactly once.
        let mut cover = vec![0usize; 32];
        for i in 0..l.segments.len() {
            for loc in 0..(1usize << l.segments[i].log_len) {
                cover[l.column(i, loc)] += 1;
            }
        }
        assert!(cover.iter().all(|&c| c == 1));
    }

    #[test]
    fn layout_rejects_bad() {
        // Overlap: seg0 (cols 0..15) vs seg1 with suffix 0 log_len 3 (cols 0..7).
        let overlap = vec![
            Segment { id: PolyId::Segment(0), log_len: 4, suffix: 0, padding: false },
            Segment { id: PolyId::Segment(1), log_len: 3, suffix: 0, padding: false },
        ];
        assert_eq!(SegmentLayout::new(overlap).unwrap_err(), SpartanError::BadLayout);
        // Sum not a power of two (12).
        let short = vec![
            Segment { id: PolyId::Segment(0), log_len: 3, suffix: 0, padding: false },
            Segment { id: PolyId::Segment(1), log_len: 2, suffix: 0, padding: false },
        ];
        assert_eq!(SegmentLayout::new(short).unwrap_err(), SpartanError::BadLayout);
        // Suffix out of range for its width.
        let wide = vec![Segment { id: PolyId::Segment(0), log_len: 3, suffix: 9, padding: false }];
        assert_eq!(SegmentLayout::new(wide).unwrap_err(), SpartanError::BadLayout);
        // Nested: suffix 4 log_len 2 is inside suffix 0 log_len 3 (cols 0..7).
        let nested = vec![
            Segment { id: PolyId::Segment(0), log_len: 3, suffix: 0, padding: false },
            Segment { id: PolyId::Segment(1), log_len: 2, suffix: 1, padding: false },
            Segment { id: PolyId::Segment(2), log_len: 2, suffix: 2, padding: false },
            Segment { id: PolyId::Segment(3), log_len: 3, suffix: 1, padding: false },
        ];
        assert_eq!(SegmentLayout::new(nested).unwrap_err(), SpartanError::BadLayout);
    }

    #[test]
    fn eq_and_mle_helpers() {
        use mfield::K as F;
        // eq table over r, evaluated at Boolean points, equals eq_eval.
        let r = vec![F(0x1234), F(0x5678), F(0x9abc)];
        let t = poly::eq_table(&r);
        for x in 0..8u64 {
            let mut direct = F::ONE;
            for (i, &ri) in r.iter().enumerate() {
                direct = direct * poly::eq_ab(ri, F::from_bool((x >> i) & 1 == 1));
            }
            assert_eq!(t[x as usize], direct);
            assert_eq!(poly::eq_eval(&r, x), direct);
        }
        // mle_eval of a table at a Boolean point is the table entry.
        let tab: Vec<F> = (0..8u128).map(F).collect();
        assert_eq!(poly::mle_eval(&tab, &[F::from_bool(true), F::from_bool(false), F::from_bool(true)]), F(5));
        // eq_points(a, b) == fold of eq_table(a) at b.
        let a = vec![F(0x1111), F(0x2222)];
        let b = vec![F(0x3333), F(0x4444)];
        let ta = poly::eq_table(&a);
        assert_eq!(poly::eq_points(&a, &b), poly::mle_eval(&ta, &b));
    }
}
