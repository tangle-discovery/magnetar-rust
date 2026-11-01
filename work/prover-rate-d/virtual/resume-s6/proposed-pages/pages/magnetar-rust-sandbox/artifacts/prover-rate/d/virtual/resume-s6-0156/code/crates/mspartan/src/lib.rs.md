---
kind: evidence
---
# crates/mspartan/src/lib.rs

Source `84ce12f0`; sha256 `877ce530420f5698851270f846bab9fbdc3f247fdb4087fc162d893d6c6cf525`. This is checked partial source; root retains integration authority.

```rust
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

use mfield::tower256::F256;
use mfield::K;

pub mod consumer;
mod inner_columns;
pub mod r1cs;
mod packed_linear;
pub mod projection_consumer;
pub mod simd;
pub mod sparse_outer;
pub mod store_consumer;
// Bit-packed witness storage + the lazy z view streamed by the sparse-outer
// engine (the z_tables materialization collapse).
mod zbits;
// The deliverable names the file `virtual.rs`; `virtual` is a Rust keyword, so
// the module is imported under a legal name.
#[path = "virtual.rs"]
pub mod virtual_spartan;

pub use r1cs::{Mat, R1cs, SparseMat, SpartanClaim, SpartanProof};
pub use simd::{SimdClaim, SimdProof, SimdR1cs};
pub use virtual_spartan::{
    virtual_spartan_prove, virtual_spartan_verify, DualRelations, Rel, VirtualProof,
};
pub use zbits::{materialize_z_rows, WitnessBits};

/// Prover-side thread count (MAGNETAR_THREADS or available parallelism);
/// see msumcheck::engine_threads. Order-invariant folds: speed only.
pub use msumcheck::engine_threads;

/// Fiat–Shamir challenge source. Deliberately the same shape as msumcheck's so
/// a later unify is trivial. `challenge_field256` is the D6-canonical draw
/// used by all reductions here; `challenge_field` is the legacy K view (for
/// transcript-backed sources: the low half of the SAME digest).
pub trait ChallengeSource {
    /// Required message absorption; production adapters must forward to Transcript.
    fn absorb_bytes(&mut self, dom: u32, bytes: &[u8]);
    fn challenge_field(&mut self, dom: u32) -> K;
    fn challenge_field256(&mut self, dom: u32) -> F256;
}

/// mhash transcripts are challenge sources.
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

/// Challenge domain separators (stable, wire-relevant). Single registry per
/// Amendment v2.2 ruling 4: the constants live in mhash::dom and are
/// re-exported here so `mspartan::dom::*` keeps resolving.
pub use mhash::dom;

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

pub use mpoly::{PolyId, VirtualClaim};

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

/// Adapter that drives msumcheck's verifier from a mspartan challenge
/// source (the two crates deliberately keep identically-shaped
/// `ChallengeSource` traits; ruling 6 makes msumcheck the verifier engine).
pub(crate) struct ScBridge<'a, S: ?Sized> {
    pub(crate) inner: &'a mut S,
}

impl<S: ChallengeSource + ?Sized> msumcheck::ChallengeSource for ScBridge<'_, S> {
    fn absorb_bytes(&mut self, dom: u32, bytes: &[u8]) {
        self.inner.absorb_bytes(dom, bytes)
    }

    fn challenge_field(&mut self, dom: u32) -> K {
        self.inner.challenge_field(dom)
    }

    fn challenge_field256(&mut self, dom: u32) -> F256 {
        self.inner.challenge_field256(dom)
    }
}

/// Sumcheck rejections map onto the Spartan error surface (the two
/// reachable variants preserve the old ScVerifier behavior; the others are
/// unreachable from the ported verify paths).
impl From<msumcheck::SumcheckError> for SpartanError {
    fn from(e: msumcheck::SumcheckError) -> Self {
        match e {
            msumcheck::SumcheckError::DegreeTooHigh => SpartanError::DegreeTooHigh,
            msumcheck::SumcheckError::RoundSumMismatch => SpartanError::RoundSumMismatch,
            msumcheck::SumcheckError::FinalMismatch | msumcheck::SumcheckError::BadShape => {
                SpartanError::RoundSumMismatch
            }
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
    fn absorb_bytes(&mut self, dom: u32, bytes: &[u8]) {
        // Fixed-challenge algebra oracle, deliberately not a Fiat-Shamir source.
        let _ = (dom, bytes);
    }

    fn challenge_field(&mut self, dom: u32) -> K {
        self.ctr = self.ctr.wrapping_add(1);
        let a = self.next_u64() ^ (dom as u64).rotate_left(32) ^ ((self.ctr as u64) << 1);
        let b = self.next_u64().rotate_left(17);
        K((a as u128) | ((b as u128) << 64))
    }

    fn challenge_field256(&mut self, dom: u32) -> F256 {
        self.ctr = self.ctr.wrapping_add(1);
        let a = self.next_u64() ^ (dom as u64).rotate_left(32) ^ ((self.ctr as u64) << 1);
        let b = self.next_u64().rotate_left(17);
        let c = self.next_u64() ^ (dom as u64).rotate_left(16);
        let d = self.next_u64().rotate_left(23);
        F256 {
            lo: K((a as u128) | ((b as u128) << 64)),
            hi: K((c as u128) | ((d as u128) << 64)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mpoly::{eq_ab, eq_eval, eq_points, eq_table, mle_eval};

    #[test]
    fn layout_partition() {
        // 16 + 8 + 8 = 32 = 2^5 columns.
        let segs = vec![
            Segment {
                id: PolyId::Segment(0),
                log_len: 4,
                suffix: 0,
                padding: false,
            },
            Segment {
                id: PolyId::Segment(1),
                log_len: 3,
                suffix: 2,
                padding: false,
            },
            Segment {
                id: PolyId::Segment(2),
                log_len: 3,
                suffix: 3,
                padding: false,
            },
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
            Segment {
                id: PolyId::Segment(0),
                log_len: 4,
                suffix: 0,
                padding: false,
            },
            Segment {
                id: PolyId::Segment(1),
                log_len: 3,
                suffix: 0,
                padding: false,
            },
        ];
        assert_eq!(
            SegmentLayout::new(overlap).unwrap_err(),
            SpartanError::BadLayout
        );
        // Sum not a power of two (12).
        let short = vec![
            Segment {
                id: PolyId::Segment(0),
                log_len: 3,
                suffix: 0,
                padding: false,
            },
            Segment {
                id: PolyId::Segment(1),
                log_len: 2,
                suffix: 0,
                padding: false,
            },
        ];
        assert_eq!(
            SegmentLayout::new(short).unwrap_err(),
            SpartanError::BadLayout
        );
        // Suffix out of range for its width.
        let wide = vec![Segment {
            id: PolyId::Segment(0),
            log_len: 3,
            suffix: 9,
            padding: false,
        }];
        assert_eq!(
            SegmentLayout::new(wide).unwrap_err(),
            SpartanError::BadLayout
        );
        // Nested: suffix 4 log_len 2 is inside suffix 0 log_len 3 (cols 0..7).
        let nested = vec![
            Segment {
                id: PolyId::Segment(0),
                log_len: 3,
                suffix: 0,
                padding: false,
            },
            Segment {
                id: PolyId::Segment(1),
                log_len: 2,
                suffix: 1,
                padding: false,
            },
            Segment {
                id: PolyId::Segment(2),
                log_len: 2,
                suffix: 2,
                padding: false,
            },
            Segment {
                id: PolyId::Segment(3),
                log_len: 3,
                suffix: 1,
                padding: false,
            },
        ];
        assert_eq!(
            SegmentLayout::new(nested).unwrap_err(),
            SpartanError::BadLayout
        );
    }

    #[test]
    fn eq_and_mle_helpers() {
        use mfield::K as F;
        // eq table over r, evaluated at Boolean points, equals eq_eval.
        let r = vec![F(0x1234), F(0x5678), F(0x9abc)];
        let t = eq_table(&r);
        for x in 0..8u64 {
            let mut direct = F::ONE;
            for (i, &ri) in r.iter().enumerate() {
                direct = direct * eq_ab(ri, F::from_bool((x >> i) & 1 == 1));
            }
            assert_eq!(t[x as usize], direct);
            assert_eq!(eq_eval(&r, x), direct);
        }
        // mle_eval of a table at a Boolean point is the table entry.
        let tab: Vec<F> = (0..8u128).map(F).collect();
        assert_eq!(
            mle_eval(
                &tab,
                &[F::from_bool(true), F::from_bool(false), F::from_bool(true)]
            ),
            F(5)
        );
        // eq_points(a, b) == fold of eq_table(a) at b.
        let a = vec![F(0x1111), F(0x2222)];
        let b = vec![F(0x3333), F(0x4444)];
        let ta = eq_table(&a);
        assert_eq!(eq_points(&a, &b), mle_eval(&ta, &b));
    }
}

/// Profiling marks for the VS engine (this run's speed program): env-gated,
/// zero cost when unset.
pub(crate) fn vs_tmark(label: &str) {
    use std::sync::Mutex;
    use std::time::Instant;
    static LAST: Mutex<Option<Instant>> = Mutex::new(None);
    let now = Instant::now();
    if std::env::var("MAGNETAR_TIMING").is_ok() {
        let mut g = LAST.lock().unwrap();
        match *g {
            Some(t) => eprintln!(
                "[c3-timing] {:>16} {:>9.3} s",
                label,
                now.duration_since(t).as_secs_f64()
            ),
            None => eprintln!("[c3-timing] {:>16} {:>9} ", label, "start"),
        }
        *g = Some(now);
    } else {
        *LAST.lock().unwrap() = Some(now);
    }
}
```
