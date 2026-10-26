//! aarch64 FEAT_PMULL kernels for the carry-less product (the PCLMULQDQ
//! analogue of the parent module's x86_64 path).
//!
//! `vmull_p64` (PMULL.1Q) is the `_mm_clmulepi64_si128` analogue: a
//! 64x64 -> 128 carry-less multiply returning `poly128_t`, which core
//! defines as a `u128` alias. `vmull_high_p64` (PMULL2.1Q) is the
//! high-lane form (x86_64 imm 0x11). This module is deliberately std-free
//! (core::arch only) so the cross-compile probe can include it verbatim
//! (scripts/aarch64-pmull-crosscheck.sh); runtime detection and dispatch
//! stay in the parent.
//!
//! FEAT_PMULL is NOT baseline NEON: PMULL with 64-bit polynomial operands
//! belongs to the Armv8 crypto (AES) extension, so the kernels are
//! `#[target_feature]` `unsafe fn`s that callers must guard with
//! `is_aarch64_feature_detected!("pmull")` — the parent's `clmul_available`
//! mirrors the x86_64 pclmulqdq OnceLock dispatch exactly.
//!
//! Any change to the decomposition here must be mirrored in
//! `super::clmul_wide_pmull_shape_portable`, which is property-tested
//! against the portable reference on every host (including hosts that
//! cannot execute PMULL).

use core::arch::aarch64::{
    vcombine_u64, vcreate_u64, veorq_u64, vmull_high_p64, vmull_p64, vreinterpretq_p128_u64,
    vreinterpretq_p64_u64, vreinterpretq_u64_p128,
};

/// 64x64 -> 128 carry-less product via one PMULL (FEAT_PMULL); the analogue
/// of the x86_64 `clmul64_instr` (one PCLMULQDQ).
///
/// Safety: FEAT_PMULL must be available (see `clmul_available` in the
/// parent).
#[target_feature(enable = "neon", enable = "aes")]
pub(super) unsafe fn clmul64_instr(a: u64, b: u64) -> u128 {
    vmull_p64(a, b)
}

/// Full 256-bit carry-less product a*b as (hi, lo) from four 64x64 PMULL
/// products (schoolbook + mid fold); the analogue of the x86_64
/// `clmul_128x128` four-lane `_mm_clmulepi64_si128` construction.
///
/// Safety: FEAT_PMULL (and NEON, baseline on aarch64) must be available
/// (see `clmul_available` in the parent).
#[target_feature(enable = "neon", enable = "aes")]
pub(super) unsafe fn clmul_128x128(a0: u64, a1: u64, b0: u64, b1: u64) -> (u128, u128) {
    // za = [a0, a1], zb = [b0, b1], mirroring the x86_64 _mm_set_epi64x
    // construction so the high-lane product needs no extra shuffle.
    let za = vcombine_u64(vcreate_u64(a0), vcreate_u64(a1));
    let zb = vcombine_u64(vcreate_u64(b0), vcreate_u64(b1));
    let p0: u128 = vmull_p64(a0, b0); // low x low    (imm 0x00 analogue)
    let ph: u128 = vmull_high_p64(vreinterpretq_p64_u64(za), vreinterpretq_p64_u64(zb)); // high x high (0x11)
                                                                                         // Cross terms (imm 0x01 / 0x10 analogues), XORed in the vector domain.
    let m01: u128 = vmull_p64(a0, b1);
    let m10: u128 = vmull_p64(a1, b0);
    let mid: u128 = vreinterpretq_p128_u64(veorq_u64(
        vreinterpretq_u64_p128(m01),
        vreinterpretq_u64_p128(m10),
    ));
    // A 64x64 carry-less product has degree <= 126, so mid fits in 127 bits
    // and the <<64 / >>64 byte-split is exact — identical to the portable
    // fold and to the x86_64 _mm_slli_si128/_mm_srli_si128 construction.
    (ph ^ (mid >> 64), p0 ^ (mid << 64))
}
