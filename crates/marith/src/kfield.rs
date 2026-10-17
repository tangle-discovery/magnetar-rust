//! Internal GF(2^128) arithmetic for `marith` (tests, s2 matrix coefficients,
//! and the packed-word checks of relation s2).
//!
//! # Field contract (docs/ARCHITECTURE.md "Field contract (mfield)")
//!
//! K = GF(2^128). Elements are `u128` in the **public packing basis**
//! β_0..β_127 where β_j is the field element whose packed coordinates are the
//! unit vector e_j; packing 128 witness bits into one element is a reinterpret
//! cast (`u128::from_le_bytes` of the bit string, bit j ↔ byte bit j).
//!
//! # Chosen construction (documented as required)
//!
//! We use the **direct construction**: the packing basis IS the polynomial
//! basis of f(x) = x^128 + x^7 + x^2 + x + 1 (the GCM pentanomial).
//! Concretely an element with packed coordinates (c_0..c_127) is the residue
//! class of Σ_j c_j x^j mod f. Then:
//!
//! * `add` is XOR of packed coordinates (= polynomial addition over GF(2)).
//! * `mul` is carry-less multiplication followed by folding reduction mod f,
//!   exactly the GCM CLMUL+fold multiply. Portable u128 code, no `unsafe`.
//! * `inv` is exp-by-squaring with exponent 2^128 − 2 (the multiplicative
//!   group has order 2^128 − 1).
//! * Frobenius (x ↦ x^2) is the GF(2)-linear map sending coordinate i to the
//!   reduction of x^(2i); implemented by bit spreading + one fold, and
//!   cross-checked against `mul(a, a)`.
//!
//! The alternative ("classic tower": GF(2^64) = GF(2)[x]/(x^64+x^4+x^3+x+1)
//! then GF(2^128) = GF(2^64)[y]/(y^2+y+c)) was NOT used because equating its
//! composite basis with the pentanomial polynomial basis requires a nontrivial
//! change of basis; the direct construction makes CLMUL+fold the multiply, as
//! the architecture contract demands. The test cross-check is therefore a
//! naive independent implementation of polynomial multiplication and reduction
//! over GF(2)[x] (bit-by-bit schoolbook into a 255-bit accumulator followed by
//! long division), living in `tests/kfield_vectors.rs` and in the property
//! tests below (`mul_naive`).
//!
//! Serialization: 16 little-endian bytes (`canonical_bytes` / `from_canonical_bytes`).
//!
//! `marith` depends only on `mvm` (per the dependency DAG); this module is a
//! private reference for s2 coefficients and must agree with core's `mfield`
//! (same basis, same pentanomial); the shared vectors in
//! `tests/kfield_vectors.rs` are the cross-check artifact.

#![allow(dead_code)]

/// The reduction word: x^7 + x^2 + x + 1, i.e. x^128 ≡ LOW_MOD mod f.
pub const LOW_MOD: u128 = 0x87;
/// Bit width of K.
pub const BITS: u32 = 128;
/// Multiplicative group order 2^128 − 1; inverse exponent is ORDER − 1.
pub const ORDER_MINUS_1: u128 = u128::MAX;

/// The multiplicative identity β_0.
pub const ONE: u128 = 1;
/// The additive identity.
pub const ZERO: u128 = 0;

#[inline]
pub const fn from_bool(b: bool) -> u128 {
    b as u128
}

/// Field addition = polynomial addition over GF(2) = XOR of packed coordinates.
#[inline]
pub const fn add(a: u128, b: u128) -> u128 {
    a ^ b
}

/// Additive inverse (char 2).
#[inline]
pub const fn neg(a: u128) -> u128 {
    a
}

/// Subtract = add in characteristic 2.
#[inline]
pub const fn sub(a: u128, b: u128) -> u128 {
    a ^ b
}

/// Carry-less multiply of two 64-bit polynomials into a 128-bit result.
/// Portable shift-and-accumulate schoolbook (independent of the fold logic).
#[inline]
fn clmul64(x: u64, y: u64) -> u128 {
    let mut acc: u128 = 0;
    let xx = x as u128;
    for i in 0..64 {
        if (y >> i) & 1 == 1 {
            acc ^= xx << i;
        }
    }
    acc
}

/// Reduce h · x^128 mod f, where h is a full 128-bit polynomial.
///
/// x^128 ≡ c(x) := x^7+x^2+x+1, so h·x^128 ≡ h·c(x); the product h·c(x) has
/// degree < 135, so the part at x^128 and above — a polynomial o of degree
/// < 7 — is folded once more: o·x^128 ≡ o·c(x) with deg(o·c) < 14 < 128.
#[inline]
fn fold_x128(h: u128) -> u128 {
    // Low 128 bits of h·c(x): shifting out high bits of a u128 shl is
    // well-defined in Rust (only the shift amount can panic, and these are
    // constants), so `h << 7` etc. silently drop the overflow we handle next.
    let low = h ^ (h << 1) ^ (h << 2) ^ (h << 7);
    // Overflow part: coefficients of x^128.. in h·c(x). Only h<<1, h<<2, h<<7
    // can reach x^128 (h < 2^128), so o = (h·c) >> 128 equals
    // (h >> 127) ^ (h >> 126) ^ (h >> 121) as a value (deg < 7).
    let o = (h >> 127) ^ (h >> 126) ^ (h >> 121);
    // Fold o·x^128 ≡ o·c(x); deg < 7 + 8 = 14 < 128, done in one step.
    low ^ o ^ (o << 1) ^ (o << 2) ^ (o << 7)
}

/// Field multiplication: CLMUL of the two packed operands, then fold reduction
/// mod the pentanomial (GCM-style).
pub fn mul(a: u128, b: u128) -> u128 {
    if a == 0 || b == 0 {
        return 0;
    }
    let a_lo = a as u64;
    let a_hi = (a >> 64) as u64;
    let b_lo = b as u64;
    let b_hi = (b >> 64) as u64;

    let lo = clmul64(a_lo, b_lo); // degrees 0..126 of the product
    let mid = clmul64(a_lo, b_hi) ^ clmul64(a_hi, b_lo); // degrees 64..190, shifted by 64
    let hi = clmul64(a_hi, b_hi); // degrees 128..254, shifted by 128

    // product = lo + (mid << 64) + (hi << 128):
    // mid << 64 splits into (mid & MASK64) << 64 (fits) and (mid >> 64) << 128.
    let acc = lo ^ ((mid & u64::MAX as u128) << 64);
    let h = hi ^ (mid >> 64); // all coefficients of x^128..x^254
    acc ^ fold_x128(h)
}

/// Multiplicative inverse via exp-by-squaring with exponent 2^128 − 2
/// (group order 2^128 − 1). Panics on zero.
pub fn inv(a: u128) -> u128 {
    assert!(a != 0, "kfield: inv(0)");
    pow(a, ORDER_MINUS_1 - 1) // a^(2^128-2)
}

/// Exponentiation by squaring, exponent over the multiplicative group.
pub fn pow(a: u128, mut e: u128) -> u128 {
    let mut base = a;
    let mut acc: u128 = 1;
    while e != 0 {
        if e & 1 == 1 {
            acc = mul(acc, base);
        }
        base = mul(base, base);
        e >>= 1;
    }
    acc
}

/// Frobenius x ↦ x^2 as an explicit GF(2)-linear map: coordinate i of `a`
/// maps to the reduction of x^(2i). Implemented by bit spreading plus one
/// fold; equals `mul(a, a)` (tested).
pub fn square(a: u128) -> u128 {
    // Spread low half into even positions (bits 0..126, fits u128).
    let mut lo: u128 = 0;
    let mut hi: u128 = 0;
    for i in 0..64 {
        let bit = (a >> i) & 1;
        lo |= bit << (2 * i);
        // bit 64+i squares to x^(128+2i) ⇒ coefficient of x^(2i) in `hi`.
        let bit_hi = (a >> (64 + i)) & 1;
        hi |= bit_hi << (2 * i);
    }
    lo ^ fold_x128(hi)
}

/// k-fold iterate of the Frobenius (x ↦ x^(2^k)); precomputed-table
/// optimization left for later (identity: square applied k times).
pub fn frobenius(a: u128, k: u32) -> u128 {
    let mut r = a;
    for _ in 0..k {
        r = square(r);
    }
    r
}

/// Canonical serialization: 16 little-endian bytes.
pub fn canonical_bytes(a: u128) -> [u8; 16] {
    a.to_le_bytes()
}

/// Inverse of `canonical_bytes`.
pub fn from_canonical_bytes(b: [u8; 16]) -> u128 {
    u128::from_le_bytes(b)
}

/// Hex string (LE bytes, 32 chars) for logs and shared test vectors.
pub fn to_hex(a: u128) -> String {
    let mut s = String::with_capacity(32);
    for byte in a.to_le_bytes() {
        s.push_str(&format!("{:02x}", byte));
    }
    s
}

/// Naive reference multiply used ONLY by tests: bit-by-bit schoolbook over
/// GF(2)[x] into a 255-bit accumulator (two u128 limbs), then long division by
/// the pentanomial from the top bit down. Completely independent of the
/// clmul64/fold_x128 fast path.
pub fn mul_naive(a: u128, b: u128) -> u128 {
    // 255-bit product as (hi: bits 128..254, lo: bits 0..127).
    let mut lo: u128 = 0;
    let mut hi: u128 = 0;
    for i in 0..128 {
        if (a >> i) & 1 == 1 {
            // add b·x^i to the 255-bit accumulator
            let b_lo = b;
            let b_hi = if i == 0 { 0 } else { b >> (128 - i) };
            lo ^= if i == 0 { b } else { b << i };
            hi ^= b_hi;
        }
    }
    // Long division: repeatedly cancel the top set bit of `hi` (coefficient of
    // x^(128+i), i from 127 down). x^(128+i) ≡ x^(i+7)+x^(i+2)+x^(i+1)+x^i;
    // the x^(i+7) term may land back in `hi` at a position < i, which the
    // downward loop then re-processes.
    for i in (0..128).rev() {
        if (hi >> i) & 1 == 1 {
            hi ^= 1 << i;
            // add x^(i+7)+x^(i+2)+x^(i+1)+x^i into (hi, lo)
            for d in [7u32, 2, 1, 0] {
                let pos = i + d;
                if pos < 128 {
                    lo ^= 1 << pos;
                } else {
                    hi ^= 1 << (pos - 128);
                }
            }
        }
    }
    debug_assert_eq!(hi, 0);
    lo
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic pseudo-random u128 stream (splitmix64 over two lanes).
    pub(crate) struct Rng(u64);
    impl Rng {
        pub(crate) fn new(seed: u64) -> Self {
            Rng(seed.wrapping_mul(0x9E3779B97F4A7C15))
        }
        pub(crate) fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
            z ^ (z >> 31)
        }
        pub(crate) fn next_u128(&mut self) -> u128 {
            (self.next_u64() as u128) | ((self.next_u64() as u128) << 64)
        }
    }

    #[test]
    fn field_axioms_smoke() {
        let mut rng = Rng::new(1);
        for _ in 0..64 {
            let a = rng.next_u128();
            let b = rng.next_u128();
            let c = rng.next_u128();
            // commutativity / associativity of mul
            assert_eq!(mul(a, b), mul(b, a));
            assert_eq!(mul(mul(a, b), c), mul(a, mul(b, c)));
            // identity
            assert_eq!(mul(a, ONE), a);
            // distributivity (required property)
            assert_eq!(mul(a, add(b, c)), add(mul(a, b), mul(a, c)));
        }
    }

    #[test]
    fn inverse_property_100_random() {
        let mut rng = Rng::new(2);
        for _ in 0..100 {
            let a = rng.next_u128();
            if a == 0 {
                continue;
            }
            assert_eq!(mul(a, inv(a)), ONE, "a*inv(a)=1 failed for a");
        }
        // small cases
        assert_eq!(inv(1), 1);
        assert_eq!(mul(inv(2), 2), 1); // 2 = x
    }

    #[test]
    fn mul_against_naive_255_random() {
        let mut rng = Rng::new(3);
        for _ in 0..255 {
            let a = rng.next_u128();
            let b = rng.next_u128();
            assert_eq!(mul(a, b), mul_naive(a, b));
        }
        // structured cases: basis elements, all-ones
        assert_eq!(mul(1 << 127, 1 << 127), mul_naive(1 << 127, 1 << 127));
        assert_eq!(mul(u128::MAX, u128::MAX), mul_naive(u128::MAX, u128::MAX));
        for j in [0u32, 1, 63, 64, 100, 127] {
            let b = 1u128 << j;
            assert_eq!(mul(b, b), mul_naive(b, b));
            assert_eq!(mul(b, u128::MAX), mul_naive(b, u128::MAX));
        }
    }

    #[test]
    fn frobenius_linearity_and_multiplicativity() {
        let mut rng = Rng::new(4);
        for _ in 0..64 {
            let a = rng.next_u128();
            let b = rng.next_u128();
            // GF(2)-linearity: F(a ^ b) = F(a) ^ F(b)
            assert_eq!(square(add(a, b)), add(square(a), square(b)));
            // scalar linearity over GF(2)
            assert_eq!(square(0), 0);
            assert_eq!(square(a ^ a), 0);
            // multiplicativity: F(a·b) = F(a)·F(b)
            assert_eq!(square(mul(a, b)), mul(square(a), square(b)));
            // square == mul(a,a)
            assert_eq!(square(a), mul(a, a));
            // iterated frobenius == repeated squaring
            assert_eq!(frobenius(a, 3), square(square(square(a))));
        }
    }

    #[test]
    fn pow_is_mul_chain() {
        let mut rng = Rng::new(5);
        let a = rng.next_u128();
        let mut acc: u128 = 1;
        for e in 1u128..=17 {
            acc = mul(acc, a);
            assert_eq!(pow(a, e), acc);
        }
        // Fermat: a^(2^128-1) = 1 for a ≠ 0
        let nz = a | 1;
        assert_eq!(pow(nz, ORDER_MINUS_1), ONE);
    }

    #[test]
    fn serialization_round_trip() {
        let mut rng = Rng::new(6);
        for _ in 0..32 {
            let a = rng.next_u128();
            assert_eq!(from_canonical_bytes(canonical_bytes(a)), a);
            assert_eq!(to_hex(a).len(), 32);
        }
        assert_eq!(canonical_bytes(0), [0u8; 16]);
        assert_eq!(canonical_bytes(1)[0], 1);
    }

    #[test]
    fn pentanomial_identity() {
        // x^128 = c(x) in the field: β_128 wraps to LOW_MOD.
        let x128 = mul(1u128 << 127, 2); // x^127 · x = x^128
        assert_eq!(x128, LOW_MOD);
        assert_eq!(x128, 0x87);
    }
}
