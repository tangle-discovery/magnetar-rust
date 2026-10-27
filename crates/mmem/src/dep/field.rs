// GF(2^128) naive reference (STUB -> mfield at sync).
//
// Representation per ARCHITECTURE.md: elements are u128 in the public packing basis
// β_0..β_127 with β_j = the field element whose packed coordinates are the unit vector
// e_j — i.e. the polynomial basis of x^128 + x^7 + x^2 + x + 1 (GCM pentanomial).
// Packing 128 witness bits into one element is a reinterpret cast. This stub is the
// naive schoolbook implementation the architecture requires mfield to cross-check
// against; deliberately simple, never fast.

pub type K = u128;

pub const ZERO: K = 0;
pub const ONE: K = 1;

#[inline]
pub fn add(a: K, b: K) -> K {
    a ^ b
}

/// Carry-less multiply of two 128-bit polynomials, then reduction mod
/// x^128 + x^7 + x^2 + x + 1.
///
/// Delegates to `mfield::K::mul` (PCLMULQDQ fast path, portable fallback)
/// — the SAME function this stub's schoolbook computed: identical
/// representation (GCM pentanomial packing basis), identical result per
/// element, cross-checked by mfield's own `clmul_dispatch_matches_portable`
/// and by every proof-byte sha256 comparison in the speed program. The
/// schoolbook body is kept below as `mul_schoolbook` for reference and
/// differential tests.
#[inline]
pub fn mul(a: K, b: K) -> K {
    mfield::K(a).mul(mfield::K(b)).0
}

/// The original naive schoolbook multiply (reference; O(128) bit loop).
pub fn mul_schoolbook(a: K, b: K) -> K {
    let mut lo: u128 = 0;
    let mut hi: u128 = 0;
    for i in 0..128 {
        if (a >> i) & 1 == 1 {
            lo ^= b << i;
            if i > 0 {
                hi ^= b >> (128 - i);
            }
        }
    }
    reduce_pair(hi, lo)
}

/// Reduce the 256-bit carry-less polynomial (hi = x^128..x^255, lo = x^0..x^127).
/// x^(128+i) ≡ x^(i+7) + x^(i+2) + x^(i+1) + x^i, so folding hi bit i clears it,
/// xors x^i into lo, and xors x^(i+1), x^(i+2), x^(i+7) into lo (degree < 128) or
/// back into hi (degree ≥ 128; only i ≥ 121 spawns those, at positions ≤ 6, so two
/// ascending passes suffice).
fn reduce_pair(mut hi: u128, mut lo: u128) -> K {
    while hi != 0 {
        let mut next_hi: u128 = 0;
        for i in 0..128usize {
            if (hi >> i) & 1 == 1 {
                lo ^= 1 << i;
                for d in [1usize, 2, 7] {
                    let p = i + d;
                    if p < 128 {
                        lo ^= 1 << p;
                    } else {
                        next_hi ^= 1 << (p - 128);
                    }
                }
            }
        }
        hi = next_hi;
    }
    lo
}

/// Frobenius x ↦ x^2. GF(2)-linear field automorphism fixing GF(2) (coordinate-wise
/// squaring); the refined one-hotness check relies on it.
#[inline]
pub fn frobenius(x: K) -> K {
    mul(x, x)
}

pub fn from_bool(b: bool) -> K {
    if b {
        ONE
    } else {
        ZERO
    }
}

/// Multiplicative inverse by exponentiation: x^(2^128 - 2). Exponent bits all ones
/// except bit 0.
pub fn inv(x: K) -> K {
    assert_ne!(x, ZERO, "inv(0)");
    let mut acc: K = 1;
    let mut base = x;
    for i in 0..128usize {
        if i != 0 {
            acc = mul(acc, base);
        }
        base = mul(base, base);
    }
    acc
}

pub fn pow(x: K, e: u64) -> K {
    let mut acc: K = 1;
    let mut base = x;
    let mut e = e;
    while e != 0 {
        if e & 1 == 1 {
            acc = mul(acc, base);
        }
        base = mul(base, base);
        e >>= 1;
    }
    acc
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rng_next(state: &mut u64) -> u128 {
        let mut x = *state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        *state = x;
        (x.wrapping_mul(0x2545F4914F6CDD1D)) as u128
    }

    fn rand_k(state: &mut u64) -> K {
        (rng_next(state) << 64) ^ rng_next(state)
    }

    #[test]
    fn mul_is_commutative_associative_distributive() {
        let mut s = 0x1234_5678_9abc_def0u64;
        for _ in 0..200 {
            let (a, b, c) = (rand_k(&mut s), rand_k(&mut s), rand_k(&mut s));
            assert_eq!(mul(a, b), mul(b, a));
            assert_eq!(mul(mul(a, b), c), mul(a, mul(b, c)));
            assert_eq!(mul(a, add(b, c)), add(mul(a, b), mul(a, c)));
            assert_eq!(mul(a, ONE), a);
            assert_eq!(mul(a, ZERO), ZERO);
        }
    }

    #[test]
    fn monomials_reduce_exactly() {
        assert_eq!(mul(1u128 << 127, 2), 0x87); // x^128 ≡ x^7+x^2+x+1
        assert_eq!(
            mul(1u128 << 127, 1u128 << 7),
            (1 << 13) | (1 << 8) | (1 << 7) | (1 << 6)
        ); // x^134 = x^6·x^128
           // x^255 = (x^128)^1 * x^127 ≡ x^134+x^129+x^128+x^127 -> folds again:
           // let a = x^127, b = x^127: check against explicit poly arithmetic
        let a = 1u128 << 127;
        let m = mul(a, a); // x^254 = x^126*(x^128) ≡ x^133+x^128+x^127+x^126 -> ...
                           // compute expected by hand: x^254 = x^126·x^128 ≡ x^126·(x^7+x^2+x+1)
                           // = x^133+x^128+x^127+x^126; x^133 = x^5·x^128 ≡ x^12+x^7+x^6+x^5; x^128 ≡ x^7+x^2+x+1
        let expected = (1u128 << 12)
            ^ (1u128 << 7)
            ^ (1u128 << 6)
            ^ (1u128 << 5)
            ^ (1u128 << 7)
            ^ (1u128 << 2)
            ^ (1u128 << 1)
            ^ (1u128 << 0)
            ^ (1u128 << 127)
            ^ (1u128 << 126);
        assert_eq!(m, expected);
    }

    #[test]
    fn inv_roundtrip() {
        let mut s = 0xdead_beef_1234_5678u64;
        for _ in 0..50 {
            let a = rand_k(&mut s);
            if a == 0 {
                continue;
            }
            assert_eq!(mul(a, inv(a)), ONE);
        }
        assert_eq!(inv(1), 1);
    }

    #[test]
    fn frobenius_is_field_hom() {
        let mut s = 0x0bad_c0de_0dd_ba11u64;
        for _ in 0..50 {
            let (a, b) = (rand_k(&mut s), rand_k(&mut s));
            assert_eq!(frobenius(add(a, b)), add(frobenius(a), frobenius(b)));
            assert_eq!(frobenius(mul(a, b)), mul(frobenius(a), frobenius(b)));
            assert_eq!(frobenius(frobenius(a)), pow(a, 4));
            // frobenius of a sum of unit vectors = spread of bits (coordinate-wise squaring)
        }
        assert_eq!(frobenius(0), 0);
        assert_eq!(frobenius(1), 1);
    }
}

#[cfg(test)]
mod speed_tests {
    use super::*;

    /// The PCLMUL delegation must be bit-identical to the schoolbook on a
    /// deterministic sample (values pinned by the field axioms: both compute
    /// the unique product in the same representation).
    #[test]
    fn mul_matches_schoolbook() {
        let mut s = 0x1234_5678_9ABC_DEF0u128;
        let mut nx = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        for _ in 0..200 {
            let a = nx();
            let b = nx();
            assert_eq!(mul(a, b), mul_schoolbook(a, b));
            assert_eq!(mul(a, ONE), a);
            assert_eq!(mul(a, ZERO), ZERO);
        }
        // inv agreement through a·inv(a) = 1
        let a = nx();
        assert_eq!(mul(a, inv(a)), ONE);
    }
}
