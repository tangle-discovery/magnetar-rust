//! mfield — GF(2^128) tower arithmetic [STUB — pcs-lead temporary local implementation].
//!
//! Portable-only stand-in matching the API contract in `docs/core-contracts.md` v1.
//! The core lead owns this crate; at the next director sync this stub is REPLACED by
//! core's implementation (CLMUL fast path, Frobenius tables). Public signatures are
//! frozen to the contract so the swap is a no-op for dependents.
//!
//! Representation (per ARCHITECTURE.md): `K(u128)` in the public packing basis where
//! bit j of the u128 is coordinate beta_j = x^j of the polynomial basis of
//! x^128 + x^7 + x^2 + x + 1. Multiplication is carry-less multiply + fold by the
//! pentanomial. Subfield embedding is canonical (coordinates zero above k).

#![deny(unsafe_op_in_unsafe_fn)]

pub const POLY: u128 = 0x87; // x^128 + x^7 + x^2 + x + 1 reduction constant

#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct K(pub u128);

impl K {
    pub const ZERO: K = K(0);
    pub const ONE: K = K(1);

    #[inline]
    pub fn from_bool(b: bool) -> K {
        K(b as u128)
    }

    #[inline]
    pub fn from_u64(x: u64) -> K {
        K(x as u128)
    }

    pub fn to_bits(self) -> [u8; 128] {
        let mut bits = [0u8; 128];
        for (j, b) in bits.iter_mut().enumerate() {
            *b = ((self.0 >> j) & 1) as u8;
        }
        bits
    }

    pub fn from_bits(bits: &[u8; 128]) -> K {
        let mut v = 0u128;
        for j in 0..128 {
            v |= ((bits[j] & 1) as u128) << j;
        }
        K(v)
    }

    #[inline]
    pub fn mul(self, o: K) -> K {
        mul_clmul(self.0, o.0)
    }

    #[inline]
    pub fn square(self) -> K {
        self.mul(self)
    }

    #[inline]
    pub fn add(self, o: K) -> K {
        K(self.0 ^ o.0)
    }

    #[inline]
    pub fn sub(self, o: K) -> K {
        self.add(o)
    }

    pub fn inv(self) -> K {
        match self.try_inv() {
            Some(k) => k,
            None => panic!("mfield: inverse of zero"),
        }
    }

    pub fn try_inv(self) -> Option<K> {
        if self.0 == 0 {
            return None;
        }
        // x^(2^128 - 2) = (x^(2^127 - 1))^2; chain y <- x * y^2 builds x^(2^i - 1).
        let mut y = K::ONE;
        for _ in 0..127 {
            y = self.mul(y.square());
        }
        Some(y.square())
    }

    pub fn frob(self, k: u32) -> K {
        assert!(k < 128, "frob exponent must be < 128");
        K(frobenius(self.0, k))
    }

    pub fn pow_bits(self, e: u128) -> K {
        let mut r = K::ONE;
        let mut b = self;
        let mut e = e;
        while e != 0 {
            if e & 1 == 1 {
                r = r.mul(b);
            }
            b = b.square();
            e >>= 1;
        }
        r
    }

    #[inline]
    pub fn canonical_bytes(self) -> [u8; 16] {
        self.0.to_le_bytes()
    }

    #[inline]
    pub fn from_canonical_bytes(b: [u8; 16]) -> K {
        K(u128::from_le_bytes(b))
    }

    #[inline]
    pub fn is_zero(self) -> bool {
        self.0 == 0
    }
}

impl std::fmt::Debug for K {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "K({:032x})", self.0)
    }
}

impl std::fmt::Display for K {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:032x}", self.0)
    }
}

impl std::ops::Add for K {
    type Output = K;
    #[inline]
    fn add(self, rhs: K) -> K {
        K(self.0 ^ rhs.0)
    }
}

impl std::ops::Sub for K {
    type Output = K;
    #[inline]
    fn sub(self, rhs: K) -> K {
        K(self.0 ^ rhs.0)
    }
}

impl std::ops::Mul for K {
    type Output = K;
    #[inline]
    fn mul(self, rhs: K) -> K {
        mul_clmul(self.0, rhs.0)
    }
}

impl std::ops::BitXor for K {
    type Output = K;
    #[inline]
    fn bitxor(self, rhs: K) -> K {
        K(self.0 ^ rhs.0)
    }
}

pub fn clmul_available() -> bool {
    false // stub: portable only; core's implementation reports runtime CPU state
}

// ---------------- portable core ----------------

/// Carry-less multiply of two u64 values (result up to 127 bits, as u128).
#[inline]
fn clmul64(x: u128, y: u128) -> u128 {
    debug_assert!(x < (1u128 << 64) && y < (1u128 << 64));
    let mut acc = 0u128;
    let mut x = x;
    let mut y = y;
    while x != 0 {
        if x & 1 == 1 {
            acc ^= y;
        }
        x >>= 1;
        y <<= 1;
    }
    acc
}

/// Carry-less multiplication of two u128 values (unreduced 255-bit result as (hi, lo)).
#[inline]
fn clmul128(a: u128, b: u128) -> (u128, u128) {
    let al = a as u64 as u128;
    let ah = a >> 64;
    let bl = b as u64 as u128;
    let bh = b >> 64;
    let ll = clmul64(al, bl);
    let hh = clmul64(ah, bh);
    let mid = clmul64(al ^ ah, bl ^ bh) ^ ll ^ hh;
    let lo = ll ^ (mid << 64);
    let hi = hh ^ (mid >> 64);
    (hi, lo)
}

/// Full multiplication in GF(2^128), reducing by x^128 = x^7+x^2+x+1.
#[inline]
pub fn mul_clmul(a: u128, b: u128) -> K {
    let (mut hh, mut ll) = clmul128(a, b);
    // hh bit b = coefficient of x^(128+b). Fold: x^(128+b) = x^b * POLY, so the whole
    // hh reduces to hh*POLY (degrees 0..134); the part below 2^128 joins ll, the rest
    // (bits 128..134) becomes the new hh. hh shrinks 127 -> 7 -> 0 bits.
    while hh != 0 {
        let (newhh, newll) = fold_step(hh);
        ll ^= newll;
        hh = newhh;
    }
    K(ll)
}

#[inline]
fn fold_step(hh: u128) -> (u128, u128) {
    // returns (bits >= 128 of hh*POLY, bits < 128 of hh*POLY)
    // hh*POLY = hh ^ hh<<1 ^ hh<<2 ^ hh<<7 over the integers (polynomial ring).
    // Compute with explicit split to catch carries beyond 128 bits.
    let mut lo = hh;
    let mut hi = 0u128;
    for shift in [1usize, 2, 7] {
        let v = hh;
        let vlo = v << shift; // may drop high bits
        let vhi = v >> (128 - shift);
        lo ^= vlo;
        hi ^= vhi;
    }
    (hi, lo)
}

// ---------------- Frobenius (precomputed GF(2)-linear map) ----------------

use std::sync::OnceLock;

/// squaring row images: sq_image[j] = (x^j)^2 in GF(2^128); frob1(v) = XOR of sq_image[j] over set bits j of v.
fn sq_images() -> &'static [u128; 128] {
    static IMAGES: OnceLock<[u128; 128]> = OnceLock::new();
    IMAGES.get_or_init(|| {
        let mut images = [0u128; 128];
        for j in 0..128usize {
            let xj = 1u128 << j;
            images[j] = mul_clmul(xj, xj).0;
        }
        images
    })
}

/// Apply the GF(2)-linear squaring map x -> x^2.
#[inline]
pub fn frob1(v: u128) -> u128 {
    let images = sq_images();
    let mut acc = 0u128;
    let mut m = v;
    while m != 0 {
        let j = m.trailing_zeros() as usize;
        acc ^= images[j];
        m &= m - 1;
    }
    acc
}

/// Apply x -> x^(2^k).
pub fn frobenius(v: u128, k: u32) -> u128 {
    let mut x = v;
    for _ in 0..k {
        x = frob1(x);
    }
    x
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fully naive bit-by-bit schoolbook multiply + reduction (independent reference).
    fn naive_gf_mul(a: u128, b: u128) -> u128 {
        let mut lo = 0u128;
        let mut hi = 0u128;
        for i in 0..128 {
            if (a >> i) & 1 == 1 {
                for j in 0..128 {
                    if (b >> j) & 1 == 1 {
                        if i + j < 128 {
                            lo ^= 1u128 << (i + j);
                        } else {
                            hi ^= 1u128 << (i + j - 128);
                        }
                    }
                }
            }
        }
        for bit in (0..127).rev() {
            if (hi >> bit) & 1 == 1 {
                hi ^= 1u128 << bit;
                for p in 0..8 {
                    if (POLY >> p) & 1 == 1 {
                        let t = bit + p;
                        if t < 128 {
                            lo ^= 1u128 << t;
                        } else {
                            hi ^= 1u128 << (t - 128);
                        }
                    }
                }
            }
        }
        assert_eq!(hi, 0);
        lo
    }

    #[test]
    fn mul_matches_naive() {
        let mut x = 0xdeadbeefu64 as u128;
        let mut y = 0xcafef00du64 as u128;
        for i in 0..96 {
            let got = K(x).mul(K(y)).0;
            let want = naive_gf_mul(x, y);
            assert_eq!(got, want, "case {i}: {x:032x} * {y:032x}");
            x = x.wrapping_mul(0x9E3779B97F4A7C15).wrapping_add(0x1234_0000_0000_0001);
            y = y.wrapping_mul(0xBF58476D1CE4E5B9).wrapping_add(0x5678_0000_0000_0001);
            x |= (i as u128) << 100;
            y |= (i as u128) << 90;
        }
    }

    #[test]
    fn top_bit_mul() {
        let a = 1u128 << 127;
        assert_eq!(K(a).mul(K(a)).0, naive_gf_mul(a, a));
    }

    #[test]
    fn inv_roundtrip() {
        let mut s = 0x1234_5678_9abc_def0u128;
        for _ in 0..6 {
            if s != 0 {
                let k = K(s);
                assert_eq!(k.mul(k.inv()), K::ONE, "inv failed for {s:032x}");
            }
            s = s.rotate_left(17) ^ 0x51ed_270b_dead_beef;
        }
    }

    #[test]
    fn frobenius_is_field_auto() {
        let a = K(0x0f0f_0f0f_0f0f_0f0f_1234_5678_9abc_def0);
        let b = K(0xf00f_f00f_f00f_f00f_0fed_cba9_8765_4321);
        for k in [1u32, 2, 3, 7, 64, 127] {
            let fa = a.frob(k);
            let fb = b.frob(k);
            assert_eq!(fa.mul(fb), a.mul(b).frob(k), "frob {k} mult-hom");
            assert_eq!(fa.add(fb), a.add(b).frob(k), "frob {k} add-hom");
            assert_eq!(a.frob(127).frob(1), a, "frob^128 = id");
        }
        // squaring consistency with mul
        assert_eq!(K(frob1(a.0)), a.square());
    }

    #[test]
    fn bits_roundtrip() {
        let k = K(0x8000_0000_0000_0000_0000_0000_0000_00ff);
        assert_eq!(K::from_bits(&k.to_bits()), k);
        assert_eq!(K::from_bits(&[0u8; 128]), K::ZERO);
        assert_eq!(K::from_bool(true), K::ONE);
        assert_eq!(K::from_u64(u64::MAX).0, 0xffff_ffff_ffff_ffff);
    }
}
