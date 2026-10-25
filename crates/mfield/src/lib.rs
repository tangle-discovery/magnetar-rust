//! mfield — GF(2), GF(2^128) tower arithmetic in the GCM-pentanomial packing basis.
//!
//! K = GF(2^128). Elements are u128 in the PUBLIC PACKING BASIS: bit j of the u128
//! is coordinate beta_j, where beta_j = x^j in GF(2)[x]/(x^128+x^7+x^2+x+1).
//! Packing 128 witness bits into one element is then a reinterpret cast.
//! CLMUL fast path lands with runtime detection; the portable path below is the
//! semantic reference.

#![deny(unsafe_op_in_unsafe_fn)]

/// Reduction polynomial x^128 + x^7 + x^2 + x + 1; the low 128 coefficients.
pub const POLY: u128 = 0x87;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct K(pub u128);

impl core::fmt::Debug for K {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "K({:#034x})", self.0)
    }
}

impl K {
    pub const ZERO: K = K(0);
    pub const ONE: K = K(1);

    #[inline]
    pub fn from_bool(b: bool) -> K {
        K(b as u128)
    }

    /// Canonical subfield embedding: coordinates above 64 are zero.
    #[inline]
    pub fn from_u64(x: u64) -> K {
        K(x as u128)
    }

    #[inline]
    pub fn to_bits(self) -> [u8; 128] {
        let mut b = [0u8; 128];
        for j in 0..128 {
            b[j] = ((self.0 >> j) & 1) as u8;
        }
        b
    }

    #[inline]
    pub fn from_bits(bits: &[u8; 128]) -> K {
        let mut v = 0u128;
        for j in 0..128 {
            v |= ((bits[j] & 1) as u128) << j;
        }
        K(v)
    }

    /// Polynomial multiply mod the pentanomial. Dispatches the runtime-detected
    /// CLMUL fast path (see `intrinsics`) or the portable reference path; the
    /// two agree bit-for-bit. On x86_64 the fast path is the all-xmm kernel
    /// `intrinsics::mul_pclmul_native` (7 PCLMULQDQs, no GPR round-trips);
    /// on aarch64 it is the PMULL kernel plus the GPR fold below.
    #[inline]
    pub fn mul(self, o: K) -> K {
        if crate::intrinsics::clmul_available() {
            #[cfg(target_arch = "x86_64")]
            {
                // Safety: pclmulqdq detected at runtime (cached OnceLock).
                return K(unsafe { crate::intrinsics::mul_pclmul_native(self.0, o.0) });
            }
            #[cfg(target_arch = "aarch64")]
            {
                let (hi, lo) = crate::intrinsics::clmul_wide(self.0, o.0);
                return K(reduce_wide(hi, lo));
            }
            #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
            {
                K(mul_portable(self.0, o.0))
            }
        } else {
            K(mul_portable(self.0, o.0))
        }
    }

    #[inline]
    pub fn square(self) -> K {
        K(frobenius::square(self.0))
    }

    /// Multiply by the generator x (the element "2"): shift + reduce by
    /// x^128 ≡ x^7+x^2+x+1. ~2 ns vs a full carry-less multiply; used by
    /// the sum-check round-polynomial hot loop for small-t bounds.
    #[inline]
    pub fn mul_x(self) -> K {
        let overflow = (self.0 >> 127) as u128 * POLY;
        K((self.0 << 1) ^ overflow)
    }

    /// [verify-time] Multiply by the single-bit constant x^j (the element
    /// "2^j"): shift up by j, then fold the j-bit overflow back through
    /// POLY (x^128 ≡ x^7+x^2+x+1). The fold is by shift-XOR (POLY has 4
    /// bits); a second 6-bit fold handles j > 121. Bit-for-bit identical
    /// to `K(1u128 << j).mul(self)`; ~6 logical ops, no CLMUL — the
    /// tower's g-split correction and g_tau constants are all single-bit
    /// (popcount 1), which makes the additive-FFT descent's constant
    /// multiplications ~3x cheaper than the general path.
    #[inline]
    pub fn mul_pow_x(self, j: u32) -> K {
        debug_assert!(j < 128);
        if j == 0 {
            return self;
        }
        // Branch-free body (the tail is zero half the time on random
        // operands — a data-dependent early exit mispredicts in the
        // correction-loop hot path; folding zeros is ~6 cheap ops).
        let lo = self.0 << j;
        let t = self.0 >> (128 - j); // j-bit tail, t < 2^j
                                     // t * POLY with t < 2^127: split off bits >= 121 so every
                                     // shift-XOR below stays inside u128.
        let tl = t & ((1u128 << 121) - 1);
        let th = t >> 121; // < 2^6
        let mut acc = tl ^ (tl << 1) ^ (tl << 2) ^ (tl << 7);
        // th * POLY < 2^13; << 121 can cross 2^128 once more.
        let p = th ^ (th << 1) ^ (th << 2) ^ (th << 7);
        acc ^= p << 121; // wrapping shift: high part handled next
        let hi = p >> 7; // < 2^6
        acc ^= hi ^ (hi << 1) ^ (hi << 2) ^ (hi << 7);
        K(lo ^ acc)
    }

    /// XOR (addition in characteristic 2).
    #[inline]
    pub fn add(self, o: K) -> K {
        K(self.0 ^ o.0)
    }

    /// [commit-rate K2] Batched `dst[i] = dst[i] + s * src[i]` over the
    /// whole slice — the additive-FFT butterfly's inner op, one runtime
    /// dispatch per slice so the carry-less chains inline and pipeline
    /// (with VPCLMULQDQ, two independent products per iteration). Equals
    /// the elementwise `dst[i] = dst[i].add(s.mul(src[i]))` loop
    /// bit-for-bit (pinned by `addmul_slice_matches_elementwise`).
    /// `src` and `dst` must be non-overlapping.
    pub fn addmul_slice(s: K, src: &[K], dst: &mut [K]) {
        assert_eq!(src.len(), dst.len(), "addmul_slice: length mismatch");
        let n = src.len();
        if n == 0 || s.0 == 0 {
            return;
        }
        #[cfg(target_arch = "x86_64")]
        {
            if crate::intrinsics::clmul_available() {
                // Safety: pclmulqdq detected at runtime; the slices are
                // valid for `n` elements and non-overlapping per contract
                // (the butterfly passes split halves of one buffer).
                unsafe { crate::intrinsics::addmul_slice_x86(s.0, src, dst) };
                return;
            }
        }
        for i in 0..n {
            dst[i] = dst[i].add(s.mul(src[i]));
        }
    }

    #[inline]
    pub fn is_zero(self) -> bool {
        self.0 == 0
    }

    /// Multiplicative inverse. Panics on zero: protocol code only inverts
    /// verifier-sampled challenges, which are zero with probability 2^-128.
    pub fn inv(self) -> K {
        self.try_inv().expect("K::inv of zero")
    }

    pub fn try_inv(self) -> Option<K> {
        if self.0 == 0 {
            None
        } else {
            Some(self.itoh_tsujii_inv())
        }
    }

    /// Itoh–Tsujii inversion: a^-1 = a^(2^128 - 2) = (a^(2^127 - 1))^2.
    /// With beta_k := a^(2^k - 1): beta_{2k} = beta_k^(2^k) * beta_k and
    /// beta_{k+1} = beta_k^2 * a. Chain 1,2,3,6,7,14,15,30,31,62,63,126,127
    /// reaches beta_127 in 13 single-pass Frobenius LUT jumps + 12 multiplies
    /// (see frobenius::chain_frob); one final squaring gives the inverse
    /// (verified against pow_bits in tests).
    fn itoh_tsujii_inv(self) -> K {
        let a = self;
        let f = frobenius::chain_frob;
        let b2 = K(f(a.0, 1)).mul(a); // a^(2^2-1)
        let b3 = K(f(b2.0, 1)).mul(a); // a^(2^3-1)
        let b6 = K(f(b3.0, 3)).mul(b3); // a^(2^6-1)
        let b7 = K(f(b6.0, 1)).mul(a); // a^(2^7-1)
        let b14 = K(f(b7.0, 7)).mul(b7); // a^(2^14-1)
        let b15 = K(f(b14.0, 1)).mul(a); // a^(2^15-1)
        let b30 = K(f(b15.0, 15)).mul(b15); // a^(2^30-1)
        let b31 = K(f(b30.0, 1)).mul(a); // a^(2^31-1)
        let b62 = K(f(b31.0, 31)).mul(b31); // a^(2^62-1)
        let b63 = K(f(b62.0, 1)).mul(a); // a^(2^63-1)
        let b126 = K(f(b63.0, 63)).mul(b63); // a^(2^126-1)
        let b127 = K(f(b126.0, 1)).mul(a); // a^(2^127-1)
        K(f(b127.0, 1)) // a^(2^128-2) = a^-1
    }

    /// Frobenius x -> x^(2^k). Repeated squaring for now; replaced by
    /// precomputed GF(2)-linear maps in the fast path (same result).
    pub fn frob(self, k: u32) -> K {
        let mut a = self;
        for _ in 0..(k % 128) {
            a = a.square();
        }
        a
    }

    /// Square-and-multiply with exponent bits (LSB first).
    pub fn pow_bits(self, e: u128) -> K {
        let mut acc = K::ONE;
        let mut base = self;
        let mut e = e;
        while e != 0 {
            if e & 1 == 1 {
                acc = acc.mul(base);
            }
            base = base.square();
            e >>= 1;
        }
        acc
    }

    #[inline]
    pub fn canonical_bytes(self) -> [u8; 16] {
        self.0.to_le_bytes()
    }

    #[inline]
    pub fn from_canonical_bytes(b: [u8; 16]) -> K {
        K(u128::from_le_bytes(b))
    }
}

impl core::ops::Add for K {
    type Output = K;
    #[inline]
    fn add(self, o: K) -> K {
        K(self.0 ^ o.0)
    }
}
impl core::ops::Sub for K {
    type Output = K;
    #[inline]
    fn sub(self, o: K) -> K {
        K(self.0 ^ o.0)
    }
}
impl core::ops::Mul for K {
    type Output = K;
    #[inline]
    fn mul(self, o: K) -> K {
        K::mul(self, o)
    }
}
impl core::ops::BitXor for K {
    type Output = K;
    #[inline]
    fn bitxor(self, o: K) -> K {
        K(self.0 ^ o.0)
    }
}

pub fn clmul_available() -> bool {
    crate::intrinsics::clmul_available()
}

/// Carry-less multiply of two 64-bit operands: full 128-bit result.
/// Iterate over set bits of `a`; each contributes b * x^j, which fits in 128 bits.
#[inline]
pub fn clmul64(a: u64, b: u64) -> u128 {
    let mut acc: u128 = 0;
    let mut a = a;
    let b128 = b as u128;
    while a != 0 {
        let j = a.trailing_zeros();
        acc ^= b128 << j;
        a &= a - 1;
    }
    acc
}

/// Portable 128x128 -> 256 carry-less product, then reduce mod x^128+x^7+x^2+x+1.
pub fn mul_portable(a: u128, b: u128) -> u128 {
    let (a1, a0) = ((a >> 64) as u64, a as u64);
    let (b1, b0) = ((b >> 64) as u64, b as u64);
    let p0 = clmul64(a0, b0);
    let m = clmul64(a0, b1) ^ clmul64(a1, b0);
    let ph = clmul64(a1, b1);
    // product = ph*x^128 ^ m*x^64 ^ p0
    let lo = p0 ^ (m << 64);
    let hi = ph ^ (m >> 64);
    reduce_wide(hi, lo)
}

/// Reduce hi*x^128 + lo with x^128 ≡ x^7+x^2+x+1: fold the high half until empty.
/// The first fold's carry is (hi>>121 bits), at most 7 bits, so its own fold
/// carries nothing — exactly two unconditional folds terminate. Branch-free
/// and bit-identical to looping `mul_small_87` until the carry is empty.
#[inline]
fn reduce_wide(hi: u128, lo: u128) -> u128 {
    let (c1, a1) = mul_small_87(hi);
    let (_c2, a2) = mul_small_87(c1); // c2 is always 0: c1 < 2^7
    lo ^ a1 ^ a2
}

/// Carry-less multiply by 0x87 (1 + x + x^2 + x^7): (high < 2^8, low).
#[inline]
fn mul_small_87(a: u128) -> (u128, u128) {
    let lo = a ^ (a << 1) ^ (a << 2) ^ (a << 7);
    let hi = (a >> 127) ^ (a >> 126) ^ (a >> 121);
    (hi, lo)
}

pub mod intrinsics;
pub mod tower256;

mod frobenius;

#[cfg(test)]
mod naive;

#[cfg(test)]
mod naive256;

#[cfg(test)]
mod tests {
    use super::*;

    fn rng() -> impl FnMut() -> u128 {
        let mut s = 0x9E3779B97F4A7C15u128;
        move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        }
    }

    #[test]
    fn basics() {
        assert_eq!(K::ONE.mul(K::ONE), K::ONE);
        assert_eq!(K::from_u64(3).mul(K::from_u64(5)), K::from_u64(0xf));
        assert_eq!(K(2).square(), K(4));
        // x^127 * x = x^128 ≡ 0x87 (reduction path)
        assert_eq!(K(1u128 << 127).mul(K(2)), K(0x87));
        // x^64 * x^64 = x^128 ≡ 0x87
        assert_eq!(K(1u128 << 64).square(), K(0x87));
        // x^127 alone is untouched by the reduction
        assert_eq!(K(1u128 << 127).mul(K(1)), K(1u128 << 127));
        // 1 + x is invertible; (1+x)^2 = 1 + x^2
        let px = K(3);
        assert_eq!(px.square(), K(5));
    }

    /// [commit-rate K2] The batched add-multiply equals the elementwise
    /// loop on every length shape (odd, pair-aligned, large), every
    /// constant shape (zero, unit, single-bit, dense) — exercising the
    /// VPCLMULQDQ pair loop, its odd tail and the scalar fallbacks.
    #[test]
    fn addmul_slice_matches_elementwise() {
        let mut next = rng();
        for &n in [1usize, 2, 3, 5, 16, 17, 64, 255, 256, 257].iter() {
            let src: Vec<K> = (0..n).map(|_| K(next())).collect();
            let dst0: Vec<K> = (0..n).map(|_| K(next())).collect();
            for s in [K::ZERO, K::ONE, K(1u128 << 77), K(next()), K(u128::MAX)] {
                let mut got = dst0.clone();
                K::addmul_slice(s, &src, &mut got);
                let mut want = dst0.clone();
                for i in 0..n {
                    want[i] = want[i].add(s.mul(src[i]));
                }
                assert_eq!(got, want, "n={n} s={:032x}", s.0);
                // The vector kernel is off the default dispatch (measured
                // slower on this class of CPU) but stays pinned.
                #[cfg(target_arch = "x86_64")]
                if crate::intrinsics::vpclmulqdq_available() {
                    let mut vgot = dst0.clone();
                    // Safety: vpclmulqdq detected above; disjoint halves.
                    unsafe { crate::intrinsics::addmul_slice_vpcl(s.0, &src, &mut vgot) };
                    assert_eq!(vgot, want, "vpcl n={n} s={:032x}", s.0);
                }
            }
        }
    }

    /// [verify-time] mul_pow_x(j) is exactly K(1<<j).mul(a) for every j
    /// and every operand shape, including the multi-fold tails (j > 121)
    /// and the zero-tail early exit.
    #[test]
    fn mul_pow_x_matches_general_mul() {
        let mut next = rng();
        // dense operands
        for _ in 0..500 {
            let a = K(next());
            for j in 0..128u32 {
                assert_eq!(a.mul_pow_x(j), K(1u128 << j).mul(a), "j={j}");
            }
        }
        // sparse operands (zero tails) and edges
        let edges = [
            0u128,
            1,
            u128::MAX,
            1u128 << 127,
            1u128 << 121,
            (1u128 << 121) - 1,
            (1u128 << 122) | 1,
            0x86fffffffffffffffffffffffffffff,
        ];
        for &e in &edges {
            for j in 0..128u32 {
                assert_eq!(K(e).mul_pow_x(j), K(1u128 << j).mul(K(e)), "j={j}");
            }
        }
        // exhaustive 2^12 random (j, lo64-only operand) pairs
        for _ in 0..4096 {
            let a = K((next()) & u64::MAX as u128);
            let j = (next() % 128) as u32;
            assert_eq!(a.mul_pow_x(j), K(1u128 << j).mul(a), "j={j}");
        }
    }

    #[test]
    fn field_axioms_random() {
        let mut next = rng();
        for _ in 0..300 {
            let (a, b, c) = (K(next()), K(next()), K(next()));
            assert_eq!(a.mul(b), b.mul(a));
            assert_eq!(a.mul(b.mul(c)), a.mul(b).mul(c));
            assert_eq!(a.mul(b.add(c)), a.mul(b).add(a.mul(c)));
            assert_eq!(a.add(b), b.add(a));
            assert_eq!(a.mul(K::ONE), a);
        }
    }

    #[test]
    fn inv_roundtrip() {
        let mut next = rng();
        for _ in 0..80 {
            let a = K(next());
            if a.is_zero() {
                continue;
            }
            assert_eq!(a.mul(a.inv()), K::ONE);
        }
        assert_eq!(K::ZERO.try_inv(), None);
    }

    #[test]
    fn itoh_tsujii_matches_pow() {
        let mut next = rng();
        for _ in 0..200 {
            let a = K(next());
            if a.is_zero() {
                continue;
            }
            // a^(2^128-2) via plain square-and-multiply is the reference.
            let want = a.pow_bits(!0u128 - 1);
            assert_eq!(a.try_inv(), Some(want), "a={:?}", a);
            assert_eq!(a.mul(want), K::ONE);
        }
        // Edges: small and boundary elements.
        for v in [1u128, 2, 3, 0x87, 1 << 63, 1 << 127, !0u128] {
            let a = K(v);
            assert_eq!(a.try_inv(), Some(a.pow_bits(!0u128 - 1)), "v={v:#x}");
        }
        assert_eq!(K::ZERO.try_inv(), None);
    }

    #[test]
    fn frobenius_is_field_hom() {
        let mut next = rng();
        for _ in 0..30 {
            let (a, b) = (K(next()), K(next()));
            assert_eq!(a.add(b).frob(1), a.frob(1).add(b.frob(1)));
            assert_eq!(a.mul(b).frob(1), a.frob(1).mul(b.frob(1)));
            assert_eq!(a.frob(3).frob(5), a.frob(8));
            assert_eq!(a.frob(128), a);
        }
    }

    #[test]
    fn serialization_roundtrip() {
        let a = K(0x0123_4567_89AB_CDEF_FEED_CAFE_9876_5432);
        assert_eq!(K::from_canonical_bytes(a.canonical_bytes()), a);
        assert_eq!(a.canonical_bytes()[0], 0x32);
        assert_eq!(a.canonical_bytes().len(), 16);
    }

    #[test]
    fn clmul64_reference() {
        // (1 + x) * (1 + x) = 1 + x^2 carry-lessly
        assert_eq!(clmul64(0b11, 0b11), 0b101);
        // x^63 * x^63 = x^126
        assert_eq!(clmul64(1u64 << 63, 1u64 << 63), 1u128 << 126);
    }

    #[test]
    fn clmul_dispatch_matches_portable() {
        // Edge cases: all pairs over small, boundary and patterned values.
        let edges = [
            0u128,
            1,
            2,
            3,
            0x87,
            1 << 63,
            (1u128 << 63) + 1,
            1 << 64,
            (1u128 << 64) - 1,
            1 << 127,
            !0u128,
            !0u128 ^ 1,
            0xdead_beef_cafe_f00d << 64,
        ];
        for &a in &edges {
            for &b in &edges {
                assert_eq!(K(a).mul(K(b)), K(mul_portable(a, b)), "a={a:#x} b={b:#x}");
            }
        }
        // 2000 random pairs.
        let mut next = rng();
        for _ in 0..2000 {
            let (a, b) = (next(), next());
            assert_eq!(K(a).mul(K(b)), K(mul_portable(a, b)), "a={a:#x} b={b:#x}");
        }
    }

    #[test]
    fn mul_x_and_mul_small_match_full_mul() {
        let edges = [
            0u128,
            1,
            2,
            3,
            0x87,
            1 << 63,
            1 << 121,
            1 << 127,
            !0u128,
            0xdead_beef_cafe_f00d,
        ];
        for &a in &edges {
            let k = K(a);
            assert_eq!(k.mul_x(), k.mul(K(2)), "mul_x a={a:#x}");
            for t in 0u64..8 {
                assert_eq!(
                    tower256::F256::from_k(k).mul_small(t),
                    tower256::F256::from_k(k).mul(tower256::F256::from_k(K::from_u64(t))),
                    "mul_small a={a:#x} t={t}"
                );
            }
        }
        let mut next = rng();
        for _ in 0..2000 {
            let k = K(next());
            let f = tower256::F256::from_k(k);
            assert_eq!(k.mul_x(), k.mul(K(2)));
            assert_eq!(f.mul_x(), f.mul(tower256::F256::from_k(K(2))));
            for t in 0u64..8 {
                assert_eq!(
                    f.mul_small(t),
                    f.mul(tower256::F256::from_k(K::from_u64(t))),
                    "t={t}"
                );
            }
        }
    }
}

#[cfg(test)]
mod perf_probe {
    use super::K;
    #[test]
    #[ignore]
    fn mul_throughput() {
        let mut a = K(0xDEAD_BEEF_CAFE_F00D_1234_5678_9ABC_DEF0u128);
        let mut b = K(0x0F0E_0D0C_0B0A_0908_0706_0504_0302_0100u128);
        let n = 10_000_000u64;
        let t0 = std::time::Instant::now();
        let mut acc = K::ZERO;
        for i in 0..n {
            acc = acc.add(a.mul(b));
            a = a.add(K(1));
            b = b.add(K(3));
            if i % 7 == 0 {
                a = a.mul(K(2));
            }
        }
        let dt = t0.elapsed().as_secs_f64();
        eprintln!(
            "mfield mul: {} M muls in {:.3} s = {:.2} ns/mul (acc {:032x})",
            n / 1_000_000,
            dt,
            dt / n as f64 * 1e9,
            acc.0
        );
    }
}
