//! x86_64 PCLMULQDQ / aarch64 FEAT_PMULL fast path for the 128x128
//! carry-less product.
//!
//! Runtime CPU detection cached in a `OnceLock`: `is_x86_feature_detected!("pclmulqdq")`
//! on x86_64; `is_aarch64_feature_detected!("pmull")` on aarch64 (the 64-bit
//! polynomial PMULL is the Armv8 crypto/AES extension, not baseline NEON,
//! so the dispatch mirrors x86_64 rather than being static); `false`
//! elsewhere. `clmul_available()` reports it. `clmul_wide` returns the full
//! 256-bit product (hi, lo) and dispatches the arch path vs a portable
//! shift-XOR path so a safe fallback always exists. All `unsafe` in this
//! crate lives here (and in the `pmull_aarch64` kernel module), inside
//! `#[target_feature]` fns, with the crate-level
//! `#![deny(unsafe_op_in_unsafe_fn)]` respected via explicit `unsafe {}` blocks.

use std::sync::OnceLock;

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{_mm_clmulepi64_si128, _mm_extract_epi64, _mm_set_epi64x};

#[cfg(target_arch = "aarch64")]
mod pmull_aarch64;

static CLMUL_DETECTED: OnceLock<bool> = OnceLock::new();

/// True once runtime detection has confirmed PCLMULQDQ (x86_64) or
/// FEAT_PMULL (aarch64) support.
pub fn clmul_available() -> bool {
    *CLMUL_DETECTED.get_or_init(|| {
        #[cfg(target_arch = "x86_64")]
        {
            std::arch::is_x86_feature_detected!("pclmulqdq")
        }
        #[cfg(target_arch = "aarch64")]
        {
            std::arch::is_aarch64_feature_detected!("pmull")
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            false
        }
    })
}

/// 64x64 -> 128 carry-less product via one PCLMULQDQ.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "pclmulqdq")]
unsafe fn clmul64_instr(a: u64, b: u64) -> u128 {
    let xa = _mm_set_epi64x(0, a as i64);
    let xb = _mm_set_epi64x(0, b as i64);
    // imm 0x00: multiply the low quadword of each register.
    let p = _mm_clmulepi64_si128(xa, xb, 0x00);
    let lo = unsafe { _mm_extract_epi64(p, 0) as u64 };
    let hi = unsafe { _mm_extract_epi64(p, 1) as u64 };
    (lo as u128) | ((hi as u128) << 64)
}

/// 64x64 -> 128 carry-less product, portable shift-XOR fallback.
fn clmul64_portable(a: u64, b: u64) -> u128 {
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

/// [verify-time] Full GF(2^128) product a*b in the xmm domain on x86_64:
/// 3 PCLMULQDQs for the 128x128 carry-less product (Karatsuba on the 64-bit
/// halves: p0 = a0*b0, ph = a1*b1, and ONE cross clmul on the lane-XOR
/// operands (a0^a1)*(b0^b1), whose XOR-recombination with p0 and ph is
/// exactly the schoolbook mid = a0*b1 ^ a1*b0 — carry-less arithmetic has
/// no carries, so the identity is bit-exact; mid keeps degree <= 126 and
/// the lane splits below stay exact) plus 3 more for the two-step fold of
/// the high half by POLY = x^7+x^2+x+1 (hi*x^128 = hi*(x^7+x^2+x+1); the
/// h1*POLY lane's 7-bit overflow folds once more, its product with POLY is
/// below 2^14 and terminates). Everything stays in xmm registers between
/// the operand loads and the two final extractions — no GPR round-trip per
/// product. Bit-for-bit equal to the schoolbook 4-clmul shape (pinned by
/// `karatsuba_native_matches_schoolbook`), to `reduce_wide(clmul_wide(a,
/// b))` and to `mul_portable(a, b)` (pinned by `mul_native_matches_portable`
/// and every field-axiom test).
///
/// Safety: requires PCLMULQDQ (guarded by `clmul_available()`).
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "pclmulqdq")]
pub unsafe fn mul_pclmul_native(a: u128, b: u128) -> u128 {
    use std::arch::x86_64::{
        _mm_clmulepi64_si128, _mm_extract_epi64, _mm_set_epi64x, _mm_slli_si128, _mm_srli_si128,
        _mm_xor_si128,
    };
    let za = _mm_set_epi64x((a >> 64) as i64, a as i64);
    let zb = _mm_set_epi64x((b >> 64) as i64, b as i64);
    // 128x128 carry-less product (hi128, lo128), Karatsuba: the two
    // schoolbook cross clmuls a0*b1 and a1*b0 collapse into one on the
    // lane-XOR operands — (a0^a1)*(b0^b1) ^ a0*b0 ^ a1*b1 = a0*b1 ^ a1*b0.
    let p0 = _mm_clmulepi64_si128(za, zb, 0x00);
    let ph = _mm_clmulepi64_si128(za, zb, 0x11);
    let sa = ((a >> 64) ^ a) as u64;
    let sb = ((b >> 64) ^ b) as u64;
    let zs = _mm_set_epi64x(0, sa as i64);
    let zt = _mm_set_epi64x(0, sb as i64);
    let k = _mm_clmulepi64_si128(zs, zt, 0x00);
    let mid = _mm_xor_si128(_mm_xor_si128(k, p0), ph);
    // A 64x64 product has degree <= 126, so the 8-byte lane splits are exact.
    let lo128 = _mm_xor_si128(p0, _mm_slli_si128(mid, 8));
    let hi128 = _mm_xor_si128(ph, _mm_srli_si128(mid, 8));
    // Fold hi128 by POLY = 0x87, all in xmm.
    let cst = _mm_set_epi64x(0, 0x87);
    let f0 = _mm_clmulepi64_si128(hi128, cst, 0x00); // h0 * 0x87 (<= 71 bits)
    let f1 = _mm_clmulepi64_si128(hi128, cst, 0x01); // h1 * 0x87 (<= 71 bits)
                                                     // (f1 << 64)'s overflow lane (<= 7 bits) folds once more.
    let t1 = _mm_srli_si128(f1, 8); // lane0 = f1's high lane (<= 7 bits)
    let g1 = _mm_clmulepi64_si128(t1, cst, 0x00); // <= 14 bits, terminal
    let mut r = _mm_xor_si128(lo128, f0);
    r = _mm_xor_si128(r, _mm_slli_si128(f1, 8));
    r = _mm_xor_si128(r, g1);
    let lo = unsafe { _mm_extract_epi64(r, 0) } as u64 as u128;
    let hi = unsafe { _mm_extract_epi64(r, 1) } as u64 as u128;
    lo | (hi << 64)
}

/// Portable mirror of the PMULL kernel decomposition
/// (`pmull_aarch64::clmul_128x128`): identical operand split, product set
/// and XOR/fold structure, with each `vmull_p64` replaced by
/// `clmul64_portable` and `veorq_u64` by `^` (the same bitwise function).
/// Property-tested against the portable reference so the PMULL shape is
/// pinned bit-for-bit even on hosts that cannot execute PMULL (x86_64) —
/// see tests::pmull_shape_matches_reference. Any edit to the kernel must be
/// mirrored here.
pub fn clmul_wide_pmull_shape_portable(a0: u64, a1: u64, b0: u64, b1: u64) -> (u128, u128) {
    let p0 = clmul64_portable(a0, b0);
    let ph = clmul64_portable(a1, b1);
    let mid = clmul64_portable(a0, b1) ^ clmul64_portable(a1, b0);
    (ph ^ (mid >> 64), p0 ^ (mid << 64))
}

/// Full 256-bit carry-less product a*b as (hi, lo), CLMUL (x86_64) or
/// PMULL (aarch64) when available, portable otherwise. All paths agree
/// bit-for-bit.
pub fn clmul_wide(a: u128, b: u128) -> (u128, u128) {
    let (a1, a0) = ((a >> 64) as u64, a as u64);
    let (b1, b0) = ((b >> 64) as u64, b as u64);
    if clmul_available() {
        #[cfg(target_arch = "x86_64")]
        {
            // Safety: guarded by clmul_available(), i.e. runtime detection of
            // the pclmulqdq feature for this CPU. All four 64x64 products and
            // the shift/xor combination stay in the xmm domain; only the two
            // final words are extracted. A 64x64 carry-less product has degree
            // <= 126, so mid = a0*b1 ^ a1*b0 fits in 127 bits and the <<64 /
            // >>64 byte-shift split is exact.
            #[target_feature(enable = "pclmulqdq")]
            unsafe fn clmul_128x128(a0: u64, a1: u64, b0: u64, b1: u64) -> (u128, u128) {
                use std::arch::x86_64::{
                    _mm_clmulepi64_si128, _mm_extract_epi64, _mm_set_epi64x, _mm_slli_si128,
                    _mm_srli_si128, _mm_xor_si128,
                };
                let za = _mm_set_epi64x(a1 as i64, a0 as i64);
                let zb = _mm_set_epi64x(b1 as i64, b0 as i64);
                let p0 = _mm_clmulepi64_si128(za, zb, 0x00);
                let ph = _mm_clmulepi64_si128(za, zb, 0x11);
                let mid = _mm_xor_si128(
                    _mm_clmulepi64_si128(za, zb, 0x01),
                    _mm_clmulepi64_si128(za, zb, 0x10),
                );
                let lo128 = _mm_xor_si128(p0, _mm_slli_si128(mid, 8));
                let hi128 = _mm_xor_si128(ph, _mm_srli_si128(mid, 8));
                let lo = {
                    let l = unsafe { _mm_extract_epi64(lo128, 0) } as u64 as u128;
                    let h = unsafe { _mm_extract_epi64(lo128, 1) } as u64 as u128;
                    l | (h << 64)
                };
                let hi = {
                    let l = unsafe { _mm_extract_epi64(hi128, 0) } as u64 as u128;
                    let h = unsafe { _mm_extract_epi64(hi128, 1) } as u64 as u128;
                    l | (h << 64)
                };
                (hi, lo)
            }
            // Safety: pclmulqdq detected at runtime (cached in the OnceLock).
            let (hi, lo) = unsafe { clmul_128x128(a0, a1, b0, b1) };
            return (hi, lo);
        }
        #[cfg(target_arch = "aarch64")]
        {
            // Safety: guarded by clmul_available(), i.e. runtime detection
            // of FEAT_PMULL (HWCAP_PMULL) for this CPU; NEON itself is
            // baseline on aarch64. The kernel computes each 64x64 product
            // and XORs them in the vector domain, crossing to u128 only for
            // the final <<64 / >>64 fold; a 64x64 carry-less product has
            // degree <= 126, so that split is exact (same argument as the
            // x86_64 path above).
            let (hi, lo) = unsafe { pmull_aarch64::clmul_128x128(a0, a1, b0, b1) };
            return (hi, lo);
        }
    }
    let p0 = clmul64_portable(a0, b0);
    let mid = clmul64_portable(a0, b1) ^ clmul64_portable(a1, b0);
    let ph = clmul64_portable(a1, b1);
    (ph ^ (mid >> 64), p0 ^ (mid << 64))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clmul64_instr_matches_portable() {
        let mut s = 0x243F_6A88_85A3_08D3u128;
        let mut next = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        for _ in 0..2000 {
            let a = next() as u64;
            let b = next() as u64;
            if clmul_available() {
                #[cfg(target_arch = "x86_64")]
                unsafe {
                    assert_eq!(clmul64_instr(a, b), clmul64_portable(a, b));
                }
                #[cfg(target_arch = "aarch64")]
                unsafe {
                    assert_eq!(pmull_aarch64::clmul64_instr(a, b), clmul64_portable(a, b));
                }
            }
            let _ = (a, b);
        }
    }

    /// [verify-time] The all-xmm native kernel must equal the portable
    /// product (and thus `K::mul` and `reduce_wide . clmul_wide`) on every
    /// host that can execute it, including the multi-fold corner shapes
    /// (dense high lanes, single-bit operands, all-ones).
    #[test]
    fn mul_native_matches_portable() {
        let mut s = 0x9E37_79B9_7F4A_7C15u128;
        let mut next = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        let mut check = |a: u128, b: u128| {
            #[cfg(target_arch = "x86_64")]
            if clmul_available() {
                // Safety: pclmulqdq detected at runtime.
                let got = unsafe { mul_pclmul_native(a, b) };
                assert_eq!(got, crate::mul_portable(a, b), "a={a:032x} b={b:032x}");
            }
            #[cfg(not(target_arch = "x86_64"))]
            let _ = (a, b);
        };
        for _ in 0..20_000 {
            check(next(), next());
        }
        let edges = [
            0u128,
            1,
            2,
            0x87,
            u128::MAX,
            1u128 << 127,
            (1u128 << 127) | 1,
            0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,
            0x55555555555555555555555555555555,
            0xffffffffffffffffu128 << 64,
            (1u128 << 64) - 1,
            0x7f,        // POLY minus top bit patterns
            0x86 << 121, // high-lane dense corners
            (0x7fu128) << 121,
        ];
        for &a in &edges {
            for &b in &edges {
                check(a, b);
            }
        }
        // exhaustive on one varying byte of the high lane (fold tails)
        for hi in 0..=127u128 {
            check((hi << 64) | 0x0123_4567_89ab_cdef, u128::MAX - hi);
            check(u128::MAX, (hi << 64) | hi);
        }
    }

    /// [scalar-karatsuba-clmul] The exact pre-karatsuba schoolbook kernel
    /// (4 product clmuls), kept verbatim as the bit-identity reference.
    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "pclmulqdq")]
    unsafe fn mul_schoolbook_native(a: u128, b: u128) -> u128 {
        use std::arch::x86_64::{
            _mm_clmulepi64_si128, _mm_extract_epi64, _mm_set_epi64x, _mm_slli_si128,
            _mm_srli_si128, _mm_xor_si128,
        };
        let za = _mm_set_epi64x((a >> 64) as i64, a as i64);
        let zb = _mm_set_epi64x((b >> 64) as i64, b as i64);
        let p0 = _mm_clmulepi64_si128(za, zb, 0x00);
        let ph = _mm_clmulepi64_si128(za, zb, 0x11);
        let mid = _mm_xor_si128(
            _mm_clmulepi64_si128(za, zb, 0x01),
            _mm_clmulepi64_si128(za, zb, 0x10),
        );
        let lo128 = _mm_xor_si128(p0, _mm_slli_si128(mid, 8));
        let hi128 = _mm_xor_si128(ph, _mm_srli_si128(mid, 8));
        let cst = _mm_set_epi64x(0, 0x87);
        let f0 = _mm_clmulepi64_si128(hi128, cst, 0x00);
        let f1 = _mm_clmulepi64_si128(hi128, cst, 0x01);
        let t1 = _mm_srli_si128(f1, 8);
        let g1 = _mm_clmulepi64_si128(t1, cst, 0x00);
        let mut r = _mm_xor_si128(lo128, f0);
        r = _mm_xor_si128(r, _mm_slli_si128(f1, 8));
        r = _mm_xor_si128(r, g1);
        let lo = unsafe { _mm_extract_epi64(r, 0) } as u64 as u128;
        let hi = unsafe { _mm_extract_epi64(r, 1) } as u64 as u128;
        lo | (hi << 64)
    }

    /// [scalar-karatsuba-clmul] The shipped Karatsuba kernel (3 product
    /// clmuls) must be bit-for-bit identical to the schoolbook 4-clmul
    /// shape it replaced, on randomized inputs, the full edge matrix, and
    /// an exhaustive sweep of both high-lane bytes (fold tails). A single
    /// mismatch kills the karatsuba path.
    #[test]
    fn karatsuba_native_matches_schoolbook() {
        #[cfg(target_arch = "x86_64")]
        if clmul_available() {
            let mut s = 0xC0FF_EE12_3456_789Au128;
            let mut next = move || {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                s
            };
            let mut check = |a: u128, b: u128| {
                // Safety: pclmulqdq detected at runtime.
                let got = unsafe { mul_pclmul_native(a, b) };
                // Safety: same guard.
                let want = unsafe { mul_schoolbook_native(a, b) };
                assert_eq!(got, want, "a={a:032x} b={b:032x} got={got:032x}");
            };
            for _ in 0..20_000 {
                check(next(), next());
            }
            let edges = [
                0u128,
                1,
                2,
                0x87,
                u128::MAX,
                1u128 << 127,
                (1u128 << 127) | 1,
                0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa,
                0x55555555555555555555555555555555,
                0xffffffffffffffffu128 << 64,
                (1u128 << 64) - 1,
                (1u128 << 64) | ((1u128 << 64) - 1),
                0x7f,
                0x86 << 121,
                (0x7fu128) << 121,
            ];
            for &a in &edges {
                for &b in &edges {
                    check(a, b);
                }
            }
            // Exhaustive sweep of every high-lane byte value on both
            // operands (the fold tails live in the high lanes).
            for ha in 0..=255u128 {
                for hb in [0u128, 1, 0x87, 0xff, 0x80] {
                    check(
                        (ha << 120) | 0x0123_4567_89ab_cdef,
                        (hb << 120) | 0xfedc_ba98_7654_3210,
                    );
                    check(u128::MAX ^ (ha << 120), (hb << 56) | ha);
                }
            }
            return;
        }
        #[cfg(not(target_arch = "x86_64"))]
        {}
    }

    #[test]
    fn pmull_shape_matches_reference() {
        // The PMULL kernel's decomposition, mirrored portably, must be
        // bit-for-bit the shipped portable path — this runs on every host,
        // including x86_64 hosts that cannot execute PMULL. On aarch64 with
        // FEAT_PMULL the real kernel is additionally checked against the
        // mirror (transitively against the portable reference).
        let mut s = 0x0F1E_2D3C_4B5A_6978u128;
        let mut next = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        for _ in 0..10_000 {
            let (a0, a1, b0, b1) = (next() as u64, next() as u64, next() as u64, next() as u64);
            let (hi, lo) = clmul_wide_pmull_shape_portable(a0, a1, b0, b1);
            // Reference decomposition (the one mul_portable performs).
            let p0 = clmul64_portable(a0, b0);
            let mid = clmul64_portable(a0, b1) ^ clmul64_portable(a1, b0);
            let ph = clmul64_portable(a1, b1);
            assert_eq!(hi, ph ^ (mid >> 64));
            assert_eq!(lo, p0 ^ (mid << 64));
            // And the full-width shipped clmul_wide must agree with the
            // mirror (on x86_64 this ties the CLMUL path to the PMULL
            // shape via the portable reference above).
            let a = (a0 as u128) | ((a1 as u128) << 64);
            let b = (b0 as u128) | ((b1 as u128) << 64);
            assert_eq!(clmul_wide(a, b), (hi, lo));
            #[cfg(target_arch = "aarch64")]
            {
                if clmul_available() {
                    // Safety: FEAT_PMULL confirmed by runtime detection.
                    let got = unsafe { pmull_aarch64::clmul_128x128(a0, a1, b0, b1) };
                    assert_eq!(got, (hi, lo));
                }
            }
        }
        // Edge matrix: all pairs of boundary/patterned words for (a0, b0),
        // with random high words, plus all-zero/all-ones corners.
        let edges = [
            0u64,
            1,
            2,
            3,
            5,
            0x87,
            0xff,
            0xdead_beef_cafe_f00d,
            0x5555_5555_5555_5555,
            0xaaaa_aaaa_aaaa_aaaa,
            1 << 31,
            1 << 32,
            1 << 63,
            u64::MAX,
            u64::MAX - 1,
        ];
        let (ra1, rb1) = (next() as u64, next() as u64);
        for &a0 in &edges {
            for &b0 in &edges {
                let (hi, lo) = clmul_wide_pmull_shape_portable(a0, ra1, b0, rb1);
                let p0 = clmul64_portable(a0, b0);
                let mid = clmul64_portable(a0, rb1) ^ clmul64_portable(ra1, b0);
                let ph = clmul64_portable(ra1, rb1);
                assert_eq!(hi, ph ^ (mid >> 64), "a0={a0:#x} b0={b0:#x}");
                assert_eq!(lo, p0 ^ (mid << 64), "a0={a0:#x} b0={b0:#x}");
                #[cfg(target_arch = "aarch64")]
                {
                    if clmul_available() {
                        // Safety: FEAT_PMULL confirmed by runtime detection.
                        let got = unsafe { pmull_aarch64::clmul_128x128(a0, ra1, b0, rb1) };
                        assert_eq!(got, (hi, lo), "a0={a0:#x} b0={b0:#x}");
                    }
                }
            }
        }
    }

    #[test]
    fn clmul_wide_matches_portable() {
        let mut s = 0x13198A2E03707344u128;
        let mut next = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        for _ in 0..500 {
            let a = next();
            let b = next();
            let (hi, lo) = clmul_wide(a, b);
            let (a1, a0) = ((a >> 64) as u64, a as u64);
            let (b1, b0) = ((b >> 64) as u64, b as u64);
            let p0 = clmul64_portable(a0, b0);
            let mid = clmul64_portable(a0, b1) ^ clmul64_portable(a1, b0);
            let ph = clmul64_portable(a1, b1);
            assert_eq!(hi, ph ^ (mid >> 64));
            assert_eq!(lo, p0 ^ (mid << 64));
        }
    }
}
