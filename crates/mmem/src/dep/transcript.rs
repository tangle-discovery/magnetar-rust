// Challenge source (STUB -> mhash::Transcript at sync).
//
// The reductions only need: sample a fresh field element, deterministically, with
// every message absorbed before any challenge that depends on it. Tests use a
// seeded xorshift stream; the sync swaps this for the SHA-256 Fiat–Shamir
// transcript without touching the reductions. Protocol output must never depend
// on which implementation sits behind this trait.

pub trait ChallengeSource {
    /// Fresh uniformly-random field element (16 bytes of entropy at minimum).
    fn challenge_field(&mut self) -> u128;
}

/// Test-only seeded source. NOT cryptographic; never use outside dev/test.
pub struct RngSource {
    state: u64,
}

impl RngSource {
    pub fn new(seed: u64) -> Self {
        RngSource {
            state: seed | 1,
        }
    }
}

impl ChallengeSource for RngSource {
    fn challenge_field(&mut self) -> u128 {
        let mut s = self.state;
        let mut out: u128 = 0;
        for i in 0..2 {
            s ^= s >> 12;
            s ^= s << 25;
            s ^= s >> 27;
            let w = s.wrapping_mul(0x2545F4914F6CDD1D);
            out |= (w as u128) << (64 * i);
        }
        self.state = s;
        out
    }
}
