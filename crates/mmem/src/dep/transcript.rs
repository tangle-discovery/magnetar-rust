//! Challenge seam for memory reductions. Production adapters use the shared
//! mhash transcript's challenge_field256; no challenge may be low-limb truncated.
use super::field::K;

pub trait ChallengeSource {
    /// Fresh field element sampled across all 256 bits. Production callers must
    /// absorb dependent messages before sampling through the shared transcript.
    fn challenge_field(&mut self) -> K;
}

/// Deterministic development fixture. NOT cryptographic; never use in production.
pub struct RngSource {
    state: u64,
}

impl RngSource {
    pub fn new(seed: u64) -> Self {
        RngSource { state: seed | 1 }
    }

    fn next_word(&mut self) -> u128 {
        let mut out = 0u128;
        for i in 0..2 {
            self.state ^= self.state >> 12;
            self.state ^= self.state << 25;
            self.state ^= self.state >> 27;
            let w = self.state.wrapping_mul(0x2545F4914F6CDD1D);
            out |= (w as u128) << (64 * i);
        }
        out
    }
}

impl ChallengeSource for RngSource {
    fn challenge_field(&mut self) -> K {
        K {
            lo: mfield::K(self.next_word()),
            hi: mfield::K(self.next_word()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rng_fixture_uses_distinct_full_width_limbs() {
        let mut a = RngSource::new(0x5eed);
        let mut b = RngSource::new(0x5eed);
        for _ in 0..64 {
            let x = a.challenge_field();
            assert_eq!(x, b.challenge_field());
            assert_ne!(x.lo, x.hi);
            assert_ne!(x.hi, mfield::K::ZERO);
        }
    }
}
