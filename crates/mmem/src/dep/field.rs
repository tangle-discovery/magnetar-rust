//! Memory reductions use the shared GF(2^256) challenge field.
//!
//! Witness bits and packed words embed from GF(2) / GF(2^128). Challenges,
//! evaluation points, round messages and claims retain both tower limbs.

pub type K = mfield::tower256::F256;

pub const ZERO: K = K::ZERO;
pub const ONE: K = K::ONE;

/// Embed a packed base-field word. This is for witness data and constants,
/// never for truncating a challenge or an evaluation result.
#[inline]
pub const fn from_u128(x: u128) -> K {
    K::from_k(mfield::K(x))
}

#[inline]
pub fn add(a: K, b: K) -> K {
    a.add(b)
}
#[inline]
pub fn sub(a: K, b: K) -> K {
    a.sub(b)
}
#[inline]
pub fn mul(a: K, b: K) -> K {
    a.mul(b)
}
#[inline]
pub fn square(x: K) -> K {
    x.square()
}
/// The characteristic-two Frobenius automorphism x -> x^2.
#[inline]
pub fn frobenius(x: K) -> K {
    x.square()
}
#[inline]
pub const fn from_bool(b: bool) -> K {
    if b {
        ONE
    } else {
        ZERO
    }
}
#[inline]
pub fn inv(x: K) -> K {
    x.inv()
}
pub fn pow(x: K, e: u64) -> K {
    x.pow_bits((e as u128, 0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dep::transcript::{ChallengeSource, RngSource};

    #[test]
    fn shared_tower_axioms_with_high_limbs() {
        let mut rng = RngSource::new(0x1234_5678_9abc_def0);
        for _ in 0..64 {
            let a = rng.challenge_field();
            let b = rng.challenge_field();
            let c = rng.challenge_field();
            assert_ne!(a.hi, mfield::K::ZERO);
            assert_eq!(mul(a, inv(a)), ONE);
            assert_eq!(mul(a, add(b, c)), add(mul(a, b), mul(a, c)));
            assert_eq!(frobenius(add(a, b)), add(frobenius(a), frobenius(b)));
            assert_eq!(frobenius(mul(a, b)), mul(frobenius(a), frobenius(b)));
            assert_eq!(frobenius(frobenius(a)), pow(a, 4));
        }
    }

    #[test]
    fn tower_generator_is_not_a_low_limb_embedding() {
        let y = K {
            lo: mfield::K::ZERO,
            hi: mfield::K::ONE,
        };
        assert_eq!(square(y), add(y, K::from_k(mfield::tower256::MU)));
        assert_ne!(square(y), ZERO);
        assert_eq!(from_bool(false), ZERO);
        assert_eq!(from_bool(true), ONE);
        assert_eq!(from_u128(1), ONE);
    }
}
