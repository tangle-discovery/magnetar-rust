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
//!     absorb_u32      data = 4 BE bytes
//! challenge_field(dom)
//!     = u128 LE of first 16 bytes of
//!       SHA-256(b"MAGNETAR-CHAL" || dom_4be || state || u32_be(chal_counter))
//! challenge_u32(dom, n) try:
//!       SHA-256(b"MAGNETAR-U32" || dom_4be || state || u32_be(chal_counter))
//!     (counter++ per try) val = u32 BE of first 4 bytes; accept when
//!     val < (u32::MAX / n) * n; return val % n.
//! Challenges never modify `state`; every challenge (and retry) burns one
//! counter tick so challenge streams never collide.
//! ```

use mfield::K;

use crate::sha2::sha256;

pub struct Transcript {
    state: [u8; 32],
    counter: u32,
}

impl Transcript {
    /// Domain-seeded genesis: state = SHA-256(b"MAGNETAR-TS" || domain).
    pub fn new(domain: &str) -> Self {
        let mut buf = Vec::with_capacity(12 + domain.len());
        buf.extend_from_slice(b"MAGNETAR-TS");
        buf.extend_from_slice(domain.as_bytes());
        Transcript {
            state: sha256(&buf),
            counter: 0,
        }
    }

    /// state = SHA-256(b"MAGNETAR-ABS" || dom_4be || u32_be(len) || data || old_state).
    fn absorb_raw(&mut self, dom: u32, data: &[u8]) {
        // The framing's length field is u32; a longer absorb would silently
        // alias distinct inputs, which is a soundness hazard.
        assert!(data.len() <= u32::MAX as usize, "absorb length exceeds u32 framing");
        let mut buf = Vec::with_capacity(12 + 4 + 4 + data.len() + 32);
        buf.extend_from_slice(b"MAGNETAR-ABS");
        buf.extend_from_slice(&dom.to_be_bytes());
        buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
        buf.extend_from_slice(data);
        buf.extend_from_slice(&self.state);
        self.state = sha256(&buf);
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

    /// SHA-256(tag || dom_4be || state || u32_be(counter)); burns one counter
    /// tick. Does not touch `state`.
    fn challenge_hash(&mut self, tag: &[u8], dom: u32) -> [u8; 32] {
        let mut buf = Vec::with_capacity(tag.len() + 4 + 32 + 4);
        buf.extend_from_slice(tag);
        buf.extend_from_slice(&dom.to_be_bytes());
        buf.extend_from_slice(&self.state);
        buf.extend_from_slice(&self.counter.to_be_bytes());
        self.counter = self.counter.wrapping_add(1);
        sha256(&buf)
    }

    /// Field challenge: u128 LE from first 16 bytes of
    /// SHA-256(b"MAGNETAR-CHAL" || dom_4be || state || u32_be(counter)).
    pub fn challenge_field(&mut self, dom: u32) -> K {
        let h = self.challenge_hash(b"MAGNETAR-CHAL", dom);
        let mut b = [0u8; 16];
        b.copy_from_slice(&h[..16]);
        K::from_canonical_bytes(b)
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dom;
    use crate::sha2::tests::Rng;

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
                        cf.push(t.challenge_field(dom::VS_OUTER));
                    } else {
                        cu.push(t.challenge_u32(dom::VS_INNER, 7));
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
        let a = t0.challenge_field(dom::VS_OUTER);
        let b = t1.challenge_field(dom::VS_INNER);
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
                t.challenge_field(dom::VS_OUTER)
            } else {
                let v = t.challenge_u32(dom::VS_INNER, u32::MAX / 3 + 7);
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
        let a = t1.challenge_field(dom::VS_OUTER);

        let mut t2 = Transcript::new("pure");
        let _ = t2.challenge_field(dom::PCS);
        t2.absorb_u32(dom::TWIST, 7);
        t2.absorb_u32(dom::SHOUT, 9);
        let _ = t2.challenge_field(dom::PCS);
        let b = t2.challenge_field(dom::VS_OUTER);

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
}
