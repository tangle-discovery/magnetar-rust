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
