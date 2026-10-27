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
static VPCLMUL_DETECTED: OnceLock<bool> = OnceLock::new();

/// True once runtime detection has confirmed 256-bit VPCLMULQDQ support
/// (x86_64; Zen4-class and later expose it without AVX-512).
#[cfg(target_arch = "x86_64")]
pub fn vpclmulqdq_available() -> bool {
    *VPCLMUL_DETECTED.get_or_init(|| std::arch::is_x86_feature_detected!("vpclmulqdq"))
}

#[cfg(not(target_arch = "x86_64"))]
pub fn vpclmulqdq_available() -> bool {
    false
}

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
/// 4 PCLMULQDQs for the 128x128 carry-less product and 3 more for the
/// two-step fold of the high half by POLY = x^7+x^2+x+1 (hi*x^128 =
/// hi*(x^7+x^2+x+1); the h1*POLY lane's 7-bit overflow folds once more,
/// its product with POLY is below 2^14 and terminates). Everything stays
/// in xmm registers between the operand loads and the two final
/// extractions — no GPR round-trip per product. Bit-for-bit equal to
/// `reduce_wide(clmul_wide(a, b))` and to `mul_portable(a, b)` (pinned by
/// `mul_native_matches_portable` and every field-axiom test).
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
    // 128x128 carry-less product (hi128, lo128).
    let p0 = _mm_clmulepi64_si128(za, zb, 0x00);
    let ph = _mm_clmulepi64_si128(za, zb, 0x11);
    let mid = _mm_xor_si128(
        _mm_clmulepi64_si128(za, zb, 0x01),
        _mm_clmulepi64_si128(za, zb, 0x10),
    );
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

/// [commit-rate K2] Batched `dst[i] ^= s * src[i]` for the whole slice,
/// ONE target_feature dispatch per slice (the per-element mul then
/// inlines, unrolls and pipelines inside the feature boundary). With
/// 256-bit VPCLMULQDQ (runtime-detected) the loop computes TWO
/// independent products per iteration — 7 vector clmuls per PAIR versus
/// 7 scalar clmuls per element — halving the clmul work on the
/// mul-count-bound additive-FFT butterflies.
/// Safety: requires PCLMULQDQ (`clmul_available()`); `src` and `dst` must
/// not overlap.
///
/// Dispatch note (measured, beelink2 Zen5-class, 2026-10-25): the 256-bit
/// VPCLMULQDQ pair kernel runs ~1.56x SLOWER per mul than the scalar
/// batched loop (6.73 vs 4.31 ns/mul; each _mm256_clmulepi64_epi128 is a
/// double-pumped 2-uop on this 128-bit-clmul datapath and the fold chain
/// adds serial latency) — so the scalar-batched path is the default and
/// the vector kernel is kept (pub(crate)) for A/B and future cores.
#[cfg(target_arch = "x86_64")]
pub unsafe fn addmul_slice_x86(s: u128, src: &[crate::K], dst: &mut [crate::K]) {
    debug_assert_eq!(src.len(), dst.len());
    // Safety: pclmulqdq detected by the caller's `clmul_available`.
    unsafe { addmul_slice_pcl(s, src, dst) }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "pclmulqdq")]
unsafe fn addmul_slice_pcl(s: u128, src: &[crate::K], dst: &mut [crate::K]) {
    for i in 0..src.len() {
        // Safety: inside the pclmulqdq feature boundary.
        dst[i] = crate::K(dst[i].0 ^ unsafe { mul_pclmul_native(s, src[i].0) });
    }
}

/// [commit-residue small-block ILP] Tail selector for `bf_pair4_x86`:
/// how the high element of each pair is finished after t = lo + w*hi.
#[derive(Clone, Copy)]
pub enum BfTail {
    /// hi' = t (sks = 0).
    Zero,
    /// hi' = t + hi (sks = 1 == x^0).
    One,
    /// hi' = t + hi * x^e (the measured sks regime at every tower level).
    PowX(u32),
}

/// [commit-residue small-block ILP] The butterfly pair transform over
/// FOUR consecutive blocks in ONE target_feature dispatch:
/// `buf` holds exactly 4 blocks of 2*stride elements (block b =
/// buf[b*2*stride..][..2*stride], lo/hi = its stride halves), and per
/// pair j of block b
///     t = lo[j] + w[b] * hi[j]   (mul skipped when w[b] = 0)
///     lo[j] = t
///     hi[j] = t <tail> hi[j]     (tail per `BfTail`)
/// — the additive-FFT butterfly's small-stride pass with FOUR
/// independent CLMUL chains in flight (fixed trip-4 b-loop, so LLVM
/// unrolls it inside the feature boundary) instead of one call-per-mul
/// scalar loop. Bit-for-bit equal to the elementwise scalar transform
/// (pinned by `bf_pair4_matches_elementwise`).
/// Safety: requires PCLMULQDQ (`clmul_available()`); `buf.len()` must
/// equal 8*stride; `stride` < 16 is the intended regime (any length
/// works bit-exactly).
#[cfg(target_arch = "x86_64")]
pub unsafe fn bf_pair4_x86(
    w: [u128; 4],
    tail: BfTail,
    buf: &mut [crate::K],
    stride: usize,
) {
    debug_assert_eq!(buf.len(), 8 * stride);
    unsafe { bf_pair4_pcl(w, tail, buf, stride) }
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "pclmulqdq")]
unsafe fn bf_pair4_pcl(w: [u128; 4], tail: BfTail, buf: &mut [crate::K], stride: usize) {
    let two = stride << 1;
    for j in 0..stride {
        // Fixed trip 4: unrolled, four independent mul chains per j.
        for b in 0..4 {
            let i = b * two + j;
            let x = buf[i].0;
            let y = buf[i + stride].0;
            // Safety: inside the pclmulqdq feature boundary.
            let t = if w[b] != 0 {
                x ^ unsafe { mul_pclmul_native(w[b], y) }
            } else {
                x
            };
            buf[i] = crate::K(t);
            let h = match tail {
                BfTail::Zero => t,
                BfTail::One => t ^ y,
                BfTail::PowX(e) => t ^ crate::K(y).mul_pow_x(e).0,
            };
            buf[i + stride] = crate::K(h);
        }
    }
}

/// Portable mirror of `bf_pair4_x86` (same transform via the dispatched
/// `K::mul`); also the non-x86_64 implementation. Bit-for-bit equal to
/// the x86 kernel on hosts that can run both (pinned together in tests).
pub fn bf_pair4_portable(w: [u128; 4], tail: BfTail, buf: &mut [crate::K], stride: usize) {
    let two = stride << 1;
    debug_assert_eq!(buf.len(), 8 * stride);
    for b in 0..4 {
        for j in 0..stride {
            let i = b * two + j;
            let x = buf[i];
            let y = buf[i + stride];
            let t = if w[b] != 0 {
                x.add(crate::K(w[b]).mul(y))
            } else {
                x
            };
            buf[i] = t;
            buf[i + stride] = match tail {
                BfTail::Zero => t,
                BfTail::One => t.add(y),
                BfTail::PowX(e) => t.add(y.mul_pow_x(e)),
            };
        }
    }
}

/// Dispatching wrapper: the batched x86_64 kernel when PCLMULQDQ is
/// detected, the portable mirror otherwise.
pub fn bf_pair4(w: [u128; 4], tail: BfTail, buf: &mut [crate::K], stride: usize) {
    #[cfg(target_arch = "x86_64")]
    if clmul_available() {
        // Safety: pclmulqdq detected by runtime detection.
        unsafe { bf_pair4_x86(w, tail, buf, stride) };
        return;
    }
    bf_pair4_portable(w, tail, buf, stride);
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "vpclmulqdq")]
pub(crate) unsafe fn addmul_slice_vpcl(s: u128, src: &[crate::K], dst: &mut [crate::K]) {
    use std::arch::x86_64::{
        __m256i, _mm256_clmulepi64_epi128, _mm256_loadu_si256, _mm256_set1_epi64x,
        _mm256_set_epi64x, _mm256_slli_si256, _mm256_srli_si256, _mm256_storeu_si256,
        _mm256_xor_si256,
    };
    let n = src.len();
    unsafe {
        let slo = _mm256_set1_epi64x(s as i64);
        let shi = _mm256_set1_epi64x((s >> 64) as i64);
        let cst = _mm256_set_epi64x(0, 0x87, 0, 0x87);
        let sptr = src.as_ptr() as *const __m256i;
        let dptr = dst.as_mut_ptr() as *mut __m256i;
        let pairs = n / 2;
        for i in 0..pairs {
            let x = _mm256_loadu_si256(sptr.add(i));
            // Per 128-bit lane: the two products of x's halves with s's halves.
            let p_ll = _mm256_clmulepi64_epi128(x, slo, 0x00);
            let p_hl = _mm256_clmulepi64_epi128(x, slo, 0x01);
            let p_lh = _mm256_clmulepi64_epi128(x, shi, 0x10);
            let p_hh = _mm256_clmulepi64_epi128(x, shi, 0x11);
            let mid = _mm256_xor_si256(p_lh, p_hl);
            let lo = _mm256_xor_si256(p_ll, _mm256_slli_si256(mid, 8));
            let hi = _mm256_xor_si256(p_hh, _mm256_srli_si256(mid, 8));
            // Fold hi by POLY = 0x87, per lane, same shape as the scalar kernel.
            let f0 = _mm256_clmulepi64_epi128(hi, cst, 0x00);
            let f1 = _mm256_clmulepi64_epi128(hi, cst, 0x01);
            let t1 = _mm256_srli_si256(f1, 8);
            let g1 = _mm256_clmulepi64_epi128(t1, cst, 0x00);
            let mut r = _mm256_xor_si256(lo, f0);
            r = _mm256_xor_si256(r, _mm256_slli_si256(f1, 8));
            r = _mm256_xor_si256(r, g1);
            let cur = _mm256_loadu_si256(dptr.add(i));
            _mm256_storeu_si256(dptr.add(i), _mm256_xor_si256(cur, r));
        }
        if n % 2 == 1 {
            let i = n - 1;
            // Safety: vpclmulqdq implies pclmulqdq.
            dst[i] = crate::K(dst[i].0 ^ mul_pclmul_native(s, src[i].0));
        }
    }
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

    /// [commit-residue small-block ILP] The 4-block batched butterfly pair
    /// transform equals the elementwise scalar transform bit-for-bit, for
    /// every stride 1..=8 (the shipped regime), every tail kind, zero and
    /// nonzero twiddles, and against the portable mirror on every host.
    #[test]
    fn bf_pair4_matches_elementwise() {
        let mut s = 0xC0FF_EE01_2345_6789u128;
        let mut next = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        for stride in 1..=8usize {
            for tail in [
                BfTail::Zero,
                BfTail::One,
                BfTail::PowX(1),
                BfTail::PowX(7),
                BfTail::PowX(63),
                BfTail::PowX(120),
            ] {
                for _case in 0..16 {
                    let mut w = [0u128; 4];
                    for wi in w.iter_mut() {
                        // Mix zero, single-bit and dense twiddles.
                        let r = next();
                        *wi = match r % 8 {
                            0 => 0,
                            1 => 1,
                            2 => 1u128 << (r % 127),
                            _ => next(),
                        };
                    }
                    let orig: Vec<crate::K> = (0..8 * stride).map(|_| crate::K(next())).collect();
                    // Reference: the elementwise scalar transform.
                    let mut want = orig.clone();
                    let two = stride << 1;
                    for b in 0..4 {
                        for j in 0..stride {
                            let i = b * two + j;
                            let x = want[i];
                            let y = want[i + stride];
                            let t = if w[b] != 0 {
                                x.add(crate::K(w[b]).mul(y))
                            } else {
                                x
                            };
                            want[i] = t;
                            want[i + stride] = match tail {
                                BfTail::Zero => t,
                                BfTail::One => t.add(y),
                                BfTail::PowX(e) => t.add(y.mul_pow_x(e)),
                            };
                        }
                    }
                    // Portable mirror (every host) ...
                    let mut got = orig.clone();
                    bf_pair4_portable(w, tail, &mut got, stride);
                    assert_eq!(got, want, "portable stride={stride} case");
                    // ... and the batched dispatch, which on x86_64 runs the
                    // target_feature kernel.
                    let mut got2 = orig.clone();
                    bf_pair4(w, tail, &mut got2, stride);
                    assert_eq!(got2, want, "dispatch stride={stride} case");
                    #[cfg(target_arch = "x86_64")]
                    if clmul_available() {
                        let mut got3 = orig.clone();
                        // Safety: pclmulqdq detected at runtime.
                        unsafe { bf_pair4_x86(w, tail, &mut got3, stride) };
                        assert_eq!(got3, want, "x86 kernel stride={stride} case");
                    }
                }
            }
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
