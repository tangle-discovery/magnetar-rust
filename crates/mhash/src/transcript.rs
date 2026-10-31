//! Fiat-Shamir transcript over the SHA-256 chain, exactly per the pinned
//! framing in docs/core-contracts.md §mhash (commented inline below).
//!
//! State model: a 32-byte chain `state` plus a monotonically increasing
//! `chal_counter` used by all challenge derivations.
//!
//! Pinned framing (binding; do not change):
//! ```text
//! new(domain)         state = SHA-256(b"MAGNETAR-TS" || domain.as_bytes())
//! absorb_*(dom, data) state = SHA-256(b"MAGNETAR-ABS" || dom_4be
//!                                   || u32_be(data.len()) || data || old_state)
//!     absorb_field    data = 16 LE bytes of K
//!     absorb_fields   data = 16*n LE bytes
//!     absorb_field256 data = 32 LE bytes of F256 (lo||hi, per D6)
//!     absorb_u32      data = 4 BE bytes
//! challenge_field(dom)
//!     = u128 LE of first 16 bytes of
//!       SHA-256(b"MAGNETAR-CHAL" || dom_4be || state || u32_be(chal_counter))
//! challenge_field256(dom)
//!     = F256 of the FULL 32 bytes of the SAME digest for the same
//!       (dom, state, counter): one challenge draw, two views. The F256 view
//!       is lo = first 16 LE bytes, hi = last 16 LE bytes; the legacy K view
//!       reads exactly the lo half, so both APIs stay in lockstep on the
//!       identical hash output (documented + tested below).
//! challenge_u32(dom, n) try:
//!       SHA-256(b"MAGNETAR-U32" || dom_4be || state || u32_be(chal_counter))
//!     (counter++ per try) val = u32 BE of first 4 bytes; accept when
//!     val < (u32::MAX / n) * n; return val % n.
//! Challenges never modify `state`; every challenge (and retry) burns one
//! counter tick so challenge streams never collide.
//! ```

use mfield::tower256::F256;
use mfield::K;

use crate::sha2::sha256;

pub struct Transcript {
    state: [u8; 32],
    counter: u32,
    /// Reusable absorb/challenge staging buffer: absorb_raw hashes the SAME
    /// framed bytes as before (framing is binding, unchanged); the buffer
    /// only removes the per-call allocation on hot verify paths.
    scratch: Vec<u8>,
}

impl Transcript {
    /// Domain-seeded genesis: state = SHA-256(b"MAGNETAR-TS" || domain).
    pub fn new(domain: &str) -> Self {
        let mut buf = Vec::with_capacity(12 + domain.len());
        buf.extend_from_slice(b"MAGNETAR-TS");
        buf.extend_from_slice(domain.as_bytes());
        let mut scratch = Vec::with_capacity(128);
        scratch.resize(12 + 4 + 4 + 32 + 4, 0);
        Transcript {
            state: sha256(&buf),
            counter: 0,
            scratch,
        }
    }

    /// state = SHA-256(b"MAGNETAR-ABS" || dom_4be || u32_be(len) || data || old_state).
    fn absorb_raw(&mut self, dom: u32, data: &[u8]) {
        // The framing's length field is u32; a longer absorb would silently
        // alias distinct inputs, which is a soundness hazard.
        assert!(
            data.len() <= u32::MAX as usize,
            "absorb length exceeds u32 framing"
        );
        self.scratch.clear();
        self.scratch.extend_from_slice(b"MAGNETAR-ABS");
        self.scratch.extend_from_slice(&dom.to_be_bytes());
        self.scratch
            .extend_from_slice(&(data.len() as u32).to_be_bytes());
        self.scratch.extend_from_slice(data);
        self.scratch.extend_from_slice(&self.state);
        self.state = sha256(&self.scratch);
    }

    pub fn absorb_bytes(&mut self, dom: u32, data: &[u8]) {
        self.absorb_raw(dom, data);
    }

    pub fn absorb_u32(&mut self, dom: u32, v: u32) {
        self.absorb_raw(dom, &v.to_be_bytes());
    }

    pub fn absorb_field(&mut self, dom: u32, v: K) {
        self.absorb_raw(dom, &v.canonical_bytes());
    }

    pub fn absorb_fields(&mut self, dom: u32, vs: &[K]) {
        let mut data = Vec::with_capacity(16 * vs.len());
        for v in vs {
            data.extend_from_slice(&v.canonical_bytes());
        }
        self.absorb_raw(dom, &data);
    }

    /// Absorb one F256 element: data = its 32 canonical LE bytes
    /// (lo||hi), same MAGNETAR-ABS framing as every other absorb.
    pub fn absorb_field256(&mut self, dom: u32, v: F256) {
        self.absorb_raw(dom, &v.canonical_bytes());
    }

    /// SHA-256(tag || dom_4be || state || u32_be(counter)); burns one counter
    /// tick. Does not touch `state`.
    fn challenge_hash(&mut self, tag: &[u8], dom: u32) -> [u8; 32] {
        self.scratch.clear();
        self.scratch.extend_from_slice(tag);
        self.scratch.extend_from_slice(&dom.to_be_bytes());
        self.scratch.extend_from_slice(&self.state);
        self.scratch.extend_from_slice(&self.counter.to_be_bytes());
        self.counter = self.counter.wrapping_add(1);
        sha256(&self.scratch)
    }

    /// Field challenge: u128 LE from first 16 bytes of
    /// SHA-256(b"MAGNETAR-CHAL" || dom_4be || state || u32_be(counter)).
    /// UNCHANGED for legacy callers: reads exactly the low half of the same
    /// digest that `challenge_field256` returns in full.
    pub fn challenge_field(&mut self, dom: u32) -> K {
        let h = self.challenge_hash(b"MAGNETAR-CHAL", dom);
        let mut b = [0u8; 16];
        b.copy_from_slice(&h[..16]);
        K::from_canonical_bytes(b)
    }

    /// 256-bit field challenge (D6 canonical challenge field): the FULL
    /// 32-byte digest of the same MAGNETAR-CHAL construction, interpreted
    /// as an F256 via its canonical serialization. For the same
    /// (dom, state, counter), `challenge_field256(dom).lo` equals
    /// `challenge_field(dom)` — one hash draw, two views; each call burns
    /// one counter tick.
    pub fn challenge_field256(&mut self, dom: u32) -> F256 {
        let h = self.challenge_hash(b"MAGNETAR-CHAL", dom);
        F256::from_canonical_bytes(h)
    }

    /// u32 challenge in [0, n) via rejection sampling on SHA-256 bytes:
    /// each try hashes b"MAGNETAR-U32" || dom_4be || state || u32_be(counter)
    /// (counter++), reads u32 BE from the first 4 bytes and accepts when
    /// val < (u32::MAX/n)*n, returning val % n.
    pub fn challenge_u32(&mut self, dom: u32, n: u32) -> u32 {
        assert!(n >= 1, "challenge_u32 needs n >= 1");
        let limit = (u32::MAX / n) * n;
        loop {
            let h = self.challenge_hash(b"MAGNETAR-U32", dom);
            let val = u32::from_be_bytes([h[0], h[1], h[2], h[3]]);
            if val < limit {
                return val % n;
            }
        }
    }

    /// Uniform integer in [0, n), extending the legacy query stream.
    /// For n <= u32::MAX this delegates to challenge_u32, including its
    /// rejection rule and counter consumption, so existing proofs are stable.
    /// Wider bounds use the first 8 BE bytes of
    /// SHA-256(b"MAGNETAR-U64" || dom_4be || state || u32_be(counter)).
    /// Each attempt burns one counter tick. As with all transcript draws,
    /// uniformity assumes fresh random-oracle inputs (no counter wrap).
    pub fn challenge_u64(&mut self, dom: u32, n: u64) -> u64 {
        assert!(n >= 1, "challenge_u64 needs n >= 1");
        if let Ok(n32) = u32::try_from(n) {
            return u64::from(self.challenge_u32(dom, n32));
        }
        sample_u64(n, || {
            let h = self.challenge_hash(b"MAGNETAR-U64", dom);
            u64::from_be_bytes(h[..8].try_into().unwrap())
        })
    }
}

/// The accepted prefix contains floor(2^64/n) complete copies of [0,n).
/// Compute in u128 so the endpoint 2^64 is representable, including when
/// n divides 2^64. Every residue has exactly the same number of preimages.
fn sample_u64(n: u64, mut draw: impl FnMut() -> u64) -> u64 {
    assert!(n >= 1, "sample_u64 needs n >= 1");
    let limit = ((1u128 << 64) / u128::from(n)) * u128::from(n);
    loop {
        let val = draw();
        if u128::from(val) < limit {
            return val % n;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dom;
    use crate::sha2::tests::Rng;

    #[test]
    fn u64_sampler_legacy_values_and_counter_match() {
        for n in [1, 2, 7, 149, 1 << 31, (1 << 31) + 1, u32::MAX] {
            let mut old = Transcript::new("u64-legacy");
            let mut extended = Transcript::new("u64-legacy");
            for i in 0..200 {
                old.absorb_u32(dom::PCS, i);
                extended.absorb_u32(dom::PCS, i);
                assert_eq!(u64::from(old.challenge_u32(dom::PCS, n)),
                           extended.challenge_u64(dom::PCS, u64::from(n)));
                assert_eq!(old.counter, extended.counter);
            }
            assert_eq!(old.challenge_field256(dom::PCS),
                       extended.challenge_field256(dom::PCS));
        }
    }

    #[test]
    fn u64_sampler_forced_rejection_boundaries() {
        for n in [(1u64 << 32) + 1, (1u64 << 63) + 1, u64::MAX] {
            let limit = (((1u128 << 64) / u128::from(n)) * u128::from(n)) as u64;
            let mut draws = [u64::MAX, limit, limit - 1].into_iter();
            assert_eq!(sample_u64(n, || draws.next().expect("too many draws")), n - 1);
            assert_eq!(draws.next(), None, "both rejected draws must be consumed");
            assert_eq!(sample_u64(n, || 0), 0);
        }
        assert_eq!(sample_u64((1u64 << 32) + 1, || (1u64 << 32) + 1), 0);
        // At power-of-two bounds 2^64 is the exclusive acceptance limit:
        // even u64::MAX must be accepted, without endpoint overflow.
        for n in [1u64 << 32, 1u64 << 33, 1u64 << 63] {
            let mut calls = 0;
            assert_eq!(sample_u64(n, || { calls += 1; u64::MAX }), n - 1);
            assert_eq!(calls, 1);
        }
    }

    #[test]
    fn u64_sampler_wide_framing_and_counter() {
        let mut tr = Transcript::new("u64-golden");
        tr.absorb_u32(dom::PCS, 0x1234_5678);
        let state = tr.state;
        let mut counter = 0u32;
        for n in [1u64 << 32, 1u64 << 33, (1u64 << 63) + 1, u64::MAX] {
            let limit = ((1u128 << 64) / u128::from(n)) * u128::from(n);
            let expected = loop {
                let mut input = b"MAGNETAR-U64".to_vec();
                input.extend_from_slice(&dom::PCS.to_be_bytes());
                input.extend_from_slice(&state);
                input.extend_from_slice(&counter.to_be_bytes());
                counter += 1;
                let h = sha256(&input);
                let val = u64::from_be_bytes(h[..8].try_into().unwrap());
                if u128::from(val) < limit { break val % n; }
            };
            assert_eq!(tr.challenge_u64(dom::PCS, n), expected);
            assert_eq!(tr.counter, counter);
            assert_eq!(tr.state, state);
        }
    }

    #[test]
    #[should_panic(expected = "challenge_u64 needs n >= 1")]
    fn u64_sampler_rejects_empty_domain() {
        Transcript::new("u64-empty").challenge_u64(dom::PCS, 0);
    }

    #[test]
    fn u64_sampler_wide_domain_separation() {
        let mut a = Transcript::new("u64-domains");
        let mut b = Transcript::new("u64-domains");
        let mut c = Transcript::new("u64-other");
        assert_ne!(a.challenge_u64(dom::PCS, 1u64 << 33),
                   b.challenge_u64(dom::TWIST, 1u64 << 33));
        let mut a = Transcript::new("u64-domains");
        assert_ne!(a.challenge_u64(dom::PCS, 1u64 << 33),
                   c.challenge_u64(dom::PCS, 1u64 << 33));
    }

    fn rng_k(rng: &mut Rng) -> K {
        let mut b = [0u8; 16];
        b.copy_from_slice(&rng.bytes(16));
        K::from_canonical_bytes(b)
    }

    #[test]
    fn transcript_genesis_is_domain_seeded() {
        let t = Transcript::new("magnetar/test");
        let mut buf = Vec::new();
        buf.extend_from_slice(b"MAGNETAR-TS");
        buf.extend_from_slice(b"magnetar/test");
        // challenges are a deterministic function of (state, counter);
        // distinct geneses give distinct challenge streams.
        let c1 = Transcript::new("magnetar/test").challenge_field(dom::PROOF_INIT);
        let c2 = Transcript::new("magnetar/other").challenge_field(dom::PROOF_INIT);
        let _ = t;
        assert_ne!(c1, c2);
    }

    #[test]
    fn transcript_determinism_100_random_sequences() {
        let mut rng = Rng::new(0x1234_ABCD);
        for seq in 0..100u64 {
            let mut steps = Vec::new();
            let n_steps = 1 + (rng.next_u64() % 8) as usize;
            for _ in 0..n_steps {
                let which = rng.next_u64() % 4;
                match which {
                    0 => steps.push(rng.next_u64() as u32),
                    1 => steps.push(u32::MAX), // marker for bytes absorb
                    2 => steps.push(0),        // marker for field absorb
                    _ => steps.push(1),        // marker for fields absorb
                }
            }
            let run = |seed: u64| -> (Vec<K>, Vec<u32>) {
                let mut r = Rng::new(seed ^ (seq << 32) ^ 0x9E37_79B9);
                let mut t = Transcript::new("magnetar/det");
                let mut cf = Vec::new();
                let mut cu = Vec::new();
                for s in &steps {
                    match *s {
                        u32::MAX => {
                            let n = (r.next_u64() % 40) as usize;
                            t.absorb_bytes(dom::TWIST, &r.bytes(n));
                        }
                        0 => t.absorb_field(dom::SHOUT, rng_k(&mut r)),
                        1 => {
                            let vs: Vec<K> =
                                (0..(r.next_u64() % 5)).map(|_| rng_k(&mut r)).collect();
                            t.absorb_fields(dom::MOSAIC, &vs);
                        }
                        v => t.absorb_u32(dom::ROUTER, v),
                    }
                    if r.next_u64() & 1 == 0 {
                        cf.push(t.challenge_field(dom::VSO));
                    } else {
                        cu.push(t.challenge_u32(dom::VSI, 7));
                    }
                }
                (cf, cu)
            };
            assert_eq!(run(0xA), run(0xB), "sequence {seq}");
        }
    }

    #[test]
    fn transcript_domain_separation() {
        // different challenge domain => different challenge
        let mut t0 = Transcript::new("ds");
        let mut t1 = Transcript::new("ds");
        let a = t0.challenge_field(dom::VSO);
        let b = t1.challenge_field(dom::VSI);
        assert_ne!(a, b);

        // permuted absorb order => different challenges
        let x = K::from_canonical_bytes([1; 16]);
        let y = K::from_canonical_bytes([2; 16]);
        let mut ta = Transcript::new("ds2");
        ta.absorb_field(dom::TWIST, x);
        ta.absorb_field(dom::TWIST, y);
        let mut tb = Transcript::new("ds2");
        tb.absorb_field(dom::TWIST, y);
        tb.absorb_field(dom::TWIST, x);
        assert_ne!(ta.challenge_field(dom::PCS), tb.challenge_field(dom::PCS));
    }

    #[test]
    fn transcript_1024_challenges_pairwise_distinct() {
        let mut t = Transcript::new("distinct");
        let mut seen: Vec<K> = Vec::with_capacity(1024);
        for i in 0..1024 {
            let c = if i % 2 == 0 {
                t.challenge_field(dom::VSO)
            } else {
                let v = t.challenge_u32(dom::VSI, u32::MAX / 3 + 7);
                let mut b = [0u8; 16];
                b[..4].copy_from_slice(&v.to_be_bytes());
                K::from_canonical_bytes(b)
            };
            for p in &seen {
                assert_ne!(*p, c, "collision at challenge {i}");
            }
            seen.push(c);
        }
    }

    #[test]
    fn transcript_all_absorb_kinds_participate() {
        // Each absorb kind must change the state; observe via challenge_field,
        // which is deterministic in (state, counter).
        let mut base = Transcript::new("part");
        let c0 = base.challenge_field(dom::PCS);

        let mut tu = Transcript::new("part");
        tu.absorb_u32(dom::PCS, 42);
        assert_ne!(tu.challenge_field(dom::PCS), c0);

        let mut tb = Transcript::new("part");
        tb.absorb_bytes(dom::PCS, b"payload");
        assert_ne!(tb.challenge_field(dom::PCS), c0);

        let mut tf = Transcript::new("part");
        tf.absorb_field(dom::PCS, K::ZERO);
        assert_ne!(tf.challenge_field(dom::PCS), c0);

        let mut ts = Transcript::new("part");
        ts.absorb_fields(dom::PCS, &[]);
        assert_ne!(ts.challenge_field(dom::PCS), c0);

        // empty-bytes absorb still moves the state (length is bound)
        let mut te = Transcript::new("part");
        te.absorb_bytes(dom::PCS, b"");
        assert_ne!(te.challenge_field(dom::PCS), c0);
    }

    #[test]
    fn transcript_challenges_do_not_mutate_state() {
        // Challenges never touch the state chain, so two transcripts whose
        // absorb sequences are identical reach the same state. Counter ticks
        // DO advance (they only enter challenge hashes), so both sides burn
        // the same number of ticks before the final challenge; equal final
        // challenges then witness equal states.
        let mut t1 = Transcript::new("pure");
        t1.absorb_u32(dom::TWIST, 7);
        let _ = t1.challenge_field(dom::PCS);
        let _ = t1.challenge_field(dom::PCS);
        t1.absorb_u32(dom::SHOUT, 9);
        let a = t1.challenge_field(dom::VSO);

        let mut t2 = Transcript::new("pure");
        let _ = t2.challenge_field(dom::PCS);
        t2.absorb_u32(dom::TWIST, 7);
        t2.absorb_u32(dom::SHOUT, 9);
        let _ = t2.challenge_field(dom::PCS);
        let b = t2.challenge_field(dom::VSO);

        assert_eq!(a, b);
    }

    #[test]
    fn transcript_framing_golden_vectors() {
        // Recompute the pinned framing straight from the documentation with
        // bare sha256() calls and compare against the Transcript API.
        let domain = "golden";
        let mut buf = b"MAGNETAR-TS".to_vec();
        buf.extend_from_slice(domain.as_bytes());
        let mut state = sha256(&buf);

        let dom = dom::TWIST;
        // absorb_u32: data = 4 BE bytes
        let mut b2 = b"MAGNETAR-ABS".to_vec();
        b2.extend_from_slice(&dom.to_be_bytes());
        b2.extend_from_slice(&4u32.to_be_bytes());
        b2.extend_from_slice(&0xDEAD_BEEFu32.to_be_bytes());
        b2.extend_from_slice(&state);
        state = sha256(&b2);

        // absorb_field: data = 16 LE bytes
        let k = K::from_canonical_bytes([0x11; 16]);
        let mut b3 = b"MAGNETAR-ABS".to_vec();
        b3.extend_from_slice(&dom.to_be_bytes());
        b3.extend_from_slice(&16u32.to_be_bytes());
        b3.extend_from_slice(&k.canonical_bytes());
        b3.extend_from_slice(&state);
        state = sha256(&b3);

        // absorb_fields(2): data = 32 LE bytes
        let ks = [k, K::ONE];
        let mut b4 = b"MAGNETAR-ABS".to_vec();
        b4.extend_from_slice(&dom.to_be_bytes());
        b4.extend_from_slice(&32u32.to_be_bytes());
        for x in &ks {
            b4.extend_from_slice(&x.canonical_bytes());
        }
        b4.extend_from_slice(&state);
        state = sha256(&b4);

        // challenge_field: counter 0, state untouched
        let mut b5 = b"MAGNETAR-CHAL".to_vec();
        b5.extend_from_slice(&dom::PCS.to_be_bytes());
        b5.extend_from_slice(&state);
        b5.extend_from_slice(&0u32.to_be_bytes());
        let want = K::from_canonical_bytes(sha256(&b5)[..16].try_into().unwrap());

        let mut t = Transcript::new(domain);
        t.absorb_u32(dom, 0xDEAD_BEEF);
        t.absorb_field(dom, k);
        t.absorb_fields(dom, &ks);
        assert_eq!(t.challenge_field(dom::PCS), want);

        // challenge_u32: replicate the documented rejection sampling from
        // counter 1 and check the accepted value.
        let n = 10u32;
        let limit = (u32::MAX / n) * n;
        let mut counter = 1u32;
        let expected = loop {
            let mut b6 = b"MAGNETAR-U32".to_vec();
            b6.extend_from_slice(&dom::PCS.to_be_bytes());
            b6.extend_from_slice(&state);
            b6.extend_from_slice(&counter.to_be_bytes());
            let h = sha256(&b6);
            let val = u32::from_be_bytes([h[0], h[1], h[2], h[3]]);
            if val < limit {
                break val % n;
            }
            counter += 1;
        };
        assert_eq!(t.challenge_u32(dom::PCS, n), expected);
    }

    #[test]
    fn transcript_challenge_u32_bounds() {
        let mut t = Transcript::new("bounds");
        for _ in 0..200 {
            let n = 1 + t.challenge_u32(dom::ROUTER, 1000); // 1..=1000
            let v = t.challenge_u32(dom::ROUTER, n);
            assert!(v < n);
        }
        assert_eq!(t.challenge_u32(dom::ROUTER, 1), 0);
    }

    // ---- F256 challenges and absorbs (D6 canonical challenge field) ----

    fn rng_f256(rng: &mut Rng) -> F256 {
        let mut b = [0u8; 32];
        b.copy_from_slice(&rng.bytes(32));
        F256::from_canonical_bytes(b)
    }

    #[test]
    fn field256_corresponds_to_field_challenge_same_digest() {
        // One challenge draw, two views: for the same (dom, state, counter)
        // both APIs hash the SAME bytes; challenge_field reads the first 16
        // LE bytes, challenge_field256 the full 32. Verified against a bare
        // sha256 recomputation of the pinned framing.
        let mut t128 = Transcript::new("corr");
        let mut t256 = Transcript::new("corr");
        let dom = dom::VSO;

        let c128 = t128.challenge_field(dom);
        let c256 = t256.challenge_field256(dom);
        assert_eq!(c256.lo, c128, "F256 low half == legacy K challenge");

        // Manual framing recomputation pins both halves.
        let mut buf = b"MAGNETAR-TS".to_vec();
        buf.extend_from_slice(b"corr");
        let state = sha256(&buf);
        let mut b2 = b"MAGNETAR-CHAL".to_vec();
        b2.extend_from_slice(&dom.to_be_bytes());
        b2.extend_from_slice(&state);
        b2.extend_from_slice(&0u32.to_be_bytes());
        let h = sha256(&b2);
        let mut lo = [0u8; 16];
        let mut hi = [0u8; 16];
        lo.copy_from_slice(&h[..16]);
        hi.copy_from_slice(&h[16..]);
        assert_eq!(c128, K::from_canonical_bytes(lo));
        assert_eq!(c256, F256::from_canonical_bytes(h));
        assert_eq!(c256.hi, K::from_canonical_bytes(hi));

        // Both views burn exactly one counter tick: streams stay aligned.
        let c128b = t128.challenge_field(dom);
        let c256b = t256.challenge_field256(dom);
        assert_eq!(c256b.lo, c128b, "second draw still corresponds");
        assert_ne!(c256b, c256);
    }

    #[test]
    fn field256_determinism_and_domain_separation() {
        // Determinism: identical transcripts draw identical F256 streams.
        let mut r = Rng::new(0x0F0E_0D0C);
        let mut steps: Vec<F256> = Vec::new();
        for _ in 0..16 {
            steps.push(rng_f256(&mut r));
        }
        let run = |absorb: bool| -> Vec<F256> {
            let mut t = Transcript::new("f256det");
            let mut out = Vec::new();
            for s in &steps {
                if absorb {
                    t.absorb_field256(dom::SHOUT, *s);
                }
                out.push(t.challenge_field256(dom::VSO));
            }
            out
        };
        assert_eq!(run(true), run(true));
        assert_ne!(run(true), run(false), "absorbs must matter");

        // Domain separation on the challenge dom.
        let mut t0 = Transcript::new("f256ds");
        let mut t1 = Transcript::new("f256ds");
        assert_ne!(
            t0.challenge_field256(dom::VSO),
            t1.challenge_field256(dom::VSI)
        );
    }

    #[test]
    fn field256_1024_challenges_pairwise_distinct() {
        let mut t = Transcript::new("f256distinct");
        let mut seen: Vec<F256> = Vec::with_capacity(1024);
        for _ in 0..1024 {
            let c = t.challenge_field256(dom::VSO);
            for p in &seen {
                assert_ne!(*p, c, "F256 challenge collision");
            }
            seen.push(c);
        }
    }

    #[test]
    fn absorb_field256_participates_and_framing_golden_vector() {
        // Each absorb_field256 must move the state, observed via challenges.
        let mut base = Transcript::new("f256part");
        let c0 = base.challenge_field256(dom::PCS);
        let mut t = Transcript::new("f256part");
        t.absorb_field256(dom::PCS, F256::ZERO);
        assert_ne!(t.challenge_field256(dom::PCS), c0);
        let mut t = Transcript::new("f256part");
        t.absorb_field256(dom::PCS, F256::ONE);
        assert_ne!(t.challenge_field256(dom::PCS), c0);
        let mut t = Transcript::new("f256part");
        let fy = F256 {
            lo: K::ZERO,
            hi: K::ONE,
        };
        t.absorb_field256(dom::PCS, fy);
        assert_ne!(t.challenge_field256(dom::PCS), c0);

        // Golden vector: data = the 32 canonical LE bytes inside the pinned
        // MAGNETAR-ABS framing.
        let v = F256::from_canonical_bytes([0x7A; 32]);
        let mut buf = b"MAGNETAR-TS".to_vec();
        buf.extend_from_slice(b"f256part");
        let state = sha256(&buf);
        let mut b2 = b"MAGNETAR-ABS".to_vec();
        b2.extend_from_slice(&dom::PCS.to_be_bytes());
        b2.extend_from_slice(&32u32.to_be_bytes());
        b2.extend_from_slice(&v.canonical_bytes());
        b2.extend_from_slice(&state);
        let want_state = sha256(&b2);
        let mut t1 = Transcript::new("f256part");
        t1.absorb_field256(dom::PCS, v);
        // Observe want_state through the next challenge (state is private).
        let mut t2 = Transcript::new("f256part");
        t2.absorb_field256(dom::PCS, v);
        let mut b3 = b"MAGNETAR-CHAL".to_vec();
        b3.extend_from_slice(&dom::VSO.to_be_bytes());
        b3.extend_from_slice(&want_state);
        b3.extend_from_slice(&0u32.to_be_bytes());
        let want_c = F256::from_canonical_bytes(sha256(&b3));
        assert_eq!(t1.challenge_field256(dom::VSO), want_c);
        assert_eq!(t2.challenge_field256(dom::VSO), want_c);

        // absorb_field256 is different from absorbing the two halves as K
        // words with the same dom: the length field (32 vs 16) and framing
        // differ, so states diverge.
        let mut t3 = Transcript::new("f256part");
        t3.absorb_field(dom::PCS, v.lo);
        t3.absorb_field(dom::PCS, v.hi);
        assert_ne!(t3.challenge_field256(dom::VSO), want_c);
    }
}
