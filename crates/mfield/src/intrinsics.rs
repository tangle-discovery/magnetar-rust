//! x86_64 PCLMULQDQ fast path for the 128x128 carry-less product.
//!
//! Runtime CPU detection (`is_x86_feature_detected!("pclmulqdq")`) cached in a
//! `OnceLock`; `clmul_available()` reports it. `clmul_wide` returns the full
//! 256-bit product (hi, lo) and dispatches CLMUL vs a portable shift-XOR path
//! so a safe fallback always exists. All `unsafe` in this crate lives here,
//! inside `#[target_feature]` fns, with the crate-level
//! `#![deny(unsafe_op_in_unsafe_fn)]` respected via explicit `unsafe {}` blocks.

use std::sync::OnceLock;

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::{_mm_clmulepi64_si128, _mm_extract_epi64, _mm_set_epi64x};

static CLMUL_DETECTED: OnceLock<bool> = OnceLock::new();

/// True once runtime detection has confirmed PCLMULQDQ support.
pub fn clmul_available() -> bool {
    *CLMUL_DETECTED.get_or_init(|| {
        #[cfg(target_arch = "x86_64")]
        {
            std::arch::is_x86_feature_detected!("pclmulqdq")
        }
        #[cfg(not(target_arch = "x86_64"))]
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

/// Full 256-bit carry-less product a*b as (hi, lo), CLMUL when available,
/// portable otherwise. Both paths agree bit-for-bit.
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
    }
    let p0 = clmul64_portable(a0, b0);
    let mid = clmul64_portable(a0, b1) ^ clmul64_portable(a1, b0);
    let ph = clmul64_portable(a1, b1);
    (ph ^ (mid >> 64), p0 ^ (mid << 64))
}

/// Full reduced product `a*b mod x^128+x^7+x^2+x+1` on the CLMUL path:
/// Karatsuba 3-mul schoolbook with the shift-xor 0x87 fold kept entirely in
/// the xmm domain (the Intel SHA/CLMUL white-paper sequence, as used by
/// RustCrypto `polyval` 0.6). Bit-identical to `reduce_wide` applied to
/// `clmul_wide` — cross-checked against the portable reference in tests —
/// but avoids the xmm<->GPR round trip and one PCLMULQDQ, which measured
/// 1.6x on dependent chains (2026-10-19, `primbench gf`).
///
/// 2026-10-19 adoption note (library/vendor lead): `polyval` itself is NOT
/// adopted — its field-element byte/bit convention differs from our packing
/// basis (measured: no LE/BE interpretation of its output matches `K::mul`),
/// so delegating to it would change proof bytes. The technique is ported
/// into our basis instead.
#[cfg(target_arch = "x86_64")]
pub fn clmul_reduce(a: u128, b: u128) -> u128 {
    if !clmul_available() {
        return crate::mul_portable(a, b);
    }
    // Safety: guarded by clmul_available() (runtime pclmulqdq detection,
    // cached in the OnceLock above).
    unsafe { clmul_128x128_reduce(a, b) }
}

/// The [`clmul_reduce`] kernel; safety contract as documented there.
/// (sse4.1 is enabled for `_mm_extract_epi64`; every CPU with PCLMULQDQ —
/// Westmere, 2010 — also has SSE4.1, as the sha_ni module already assumes.)
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "pclmulqdq")]
#[target_feature(enable = "sse4.1")]
unsafe fn clmul_128x128_reduce(a: u128, b: u128) -> u128 {
    use std::arch::x86_64::{
        _mm_clmulepi64_si128, _mm_extract_epi64, _mm_set_epi64x, _mm_shuffle_epi32, _mm_slli_epi64,
        _mm_srli_epi64, _mm_unpacklo_epi64, _mm_xor_si128,
    };
    // SAFETY: every intrinsic below is SSE2/SSE4.1/PCLMULQDQ, all covered by
    // the target_feature set on this function and its runtime detection.
    unsafe {
    // Lanes: [lo64, hi64] of each operand.
    let h = _mm_set_epi64x((b >> 64) as i64, b as i64);
    let y = _mm_set_epi64x((a >> 64) as i64, a as i64);
    // Karatsuba: t0 = a_lo*b_lo, t1 = a_hi*b_hi, t2 = (a_lo^a_hi)(b_lo^b_hi).
    let h1 = _mm_shuffle_epi32(h, 0x0E);
    let h2 = _mm_xor_si128(h, h1);
    let y1 = _mm_shuffle_epi32(y, 0x0E);
    let y2 = _mm_xor_si128(y, y1);
    let t0 = _mm_clmulepi64_si128(y, h, 0x00);
    let t1 = _mm_clmulepi64_si128(y, h, 0x11);
    let t2 = _mm_clmulepi64_si128(y2, h2, 0x00);
    let t2 = _mm_xor_si128(t2, _mm_xor_si128(t0, t1));
    // 256-bit product as 64-bit words v3:v2:v1:v0 (v0 lowest).
    let v0 = t0;
    let v1 = _mm_xor_si128(_mm_shuffle_epi32(t0, 0x0E), t2);
    let mut v2 = _mm_xor_si128(t1, _mm_shuffle_epi32(t2, 0x0E));
    let mut v3 = _mm_shuffle_epi32(t1, 0x0E);
    // Fold by x^128 ≡ x^7+x^2+x+1 in OUR packing basis (register bit j =
    // coefficient x^j, LSB-first — the mirror of the reflected GHASH/POLYVAL
    // convention, where their srli/slli roles swap). This is `reduce_wide`
    // computed word-wise on the 256-bit product (v3:v2:v1:v0):
    //   lo ^= low128(V * 0x87)  where V = (v1:v0)
    //   word0 of that product = v2 ^ v2<<1 ^ v2<<2 ^ v2<<7        (in-lane)
    //   word1                  = v3 ^ v3<<1 ^ v3<<2 ^ v3<<7 ^ v2>>63 ^ v2>>62 ^ v2>>57
    //   carry c (<=7 bits)     = v3>>63 ^ v3>>62 ^ v3>>57; c*0x87 is a
    //   LOW-degree residue (<=14 bits) folded once more into word0.
    // Bit-identical to reduce_wide (tests cross-check both).
    let v2s = _mm_xor_si128(
        _mm_xor_si128(v2, _mm_slli_epi64(v2, 1)),
        _mm_xor_si128(_mm_slli_epi64(v2, 2), _mm_slli_epi64(v2, 7)),
    );
    let v3s = _mm_xor_si128(
        _mm_xor_si128(v3, _mm_slli_epi64(v3, 1)),
        _mm_xor_si128(
            _mm_slli_epi64(v3, 2),
            _mm_xor_si128(
                _mm_slli_epi64(v3, 7),
                _mm_xor_si128(
                    _mm_srli_epi64(v2, 63),
                    _mm_xor_si128(_mm_srli_epi64(v2, 62), _mm_srli_epi64(v2, 57)),
                ),
            ),
        ),
    );
    let c = _mm_xor_si128(
        _mm_srli_epi64(v3, 63),
        _mm_xor_si128(_mm_srli_epi64(v3, 62), _mm_srli_epi64(v3, 57)),
    );
    let c87 = _mm_xor_si128(
        c,
        _mm_xor_si128(
            _mm_slli_epi64(c, 1),
            _mm_xor_si128(_mm_slli_epi64(c, 2), _mm_slli_epi64(c, 7)),
        ),
    );
    let rlo = _mm_xor_si128(v0, _mm_xor_si128(v2s, c87));
    let rhi = _mm_xor_si128(v1, v3s);
    let r = _mm_unpacklo_epi64(rlo, rhi);
    let lo = _mm_extract_epi64(r, 0) as u64 as u128;
    let hi = _mm_extract_epi64(r, 1) as u64 as u128;
    lo | (hi << 64)
    }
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
            }
            let _ = (a, b);
        }
    }

    #[test]
    fn clmul_reduce_matches_portable() {
        // The Karatsuba + xmm-domain fold must be bit-identical to the
        // portable reference on edge cases and random operands.
        #[cfg(target_arch = "x86_64")]
        {
            let mut s = 0x85E3_70C8_9F2C_6A1Du128;
            let mut next = move || {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                s
            };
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
                    assert_eq!(
                        clmul_reduce(a, b),
                        crate::mul_portable(a, b),
                        "a={a:#x} b={b:#x}"
                    );
                }
            }
            for _ in 0..5000 {
                let (a, b) = (next(), next());
                assert_eq!(
                    clmul_reduce(a, b),
                    crate::mul_portable(a, b),
                    "a={a:#x} b={b:#x}"
                );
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
