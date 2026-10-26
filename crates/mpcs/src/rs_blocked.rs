//! mpcs::rs_blocked — column-blocked (B=8) twins of the RS-extend transform
//! kernels (interp_into + the eval leaf descent), so every per-level tower
//! constant is SHARED across 8 columns and every field multiply runs as a
//! ymm VPCLMULQDQ two-column product with zero scalar extracts on hosts
//! that have it (avx2+vpclmulqdq, runtime-detected; a scalar-blocked row
//! fallback runs anywhere and is bit-for-bit the same math).
//!
//! BYTE-IDENTITY CONTRACT: for any 8 input columns, the blocked kernels
//! produce, in every output column, exactly the values
//! [`crate::rs::rs_extend_rate_into`] produces for that column alone. The
//! blocked recursion mirrors the scalar recursion op-for-op per column
//! (`interp_blk8` ↔ `interp_into`, `shift_blk_inplace` ↔ `shift_inplace`,
//! `divide_g_blk_into` ↔ `divide_g_into`, `eval_leaf_blk` ↔ the d==dom
//! descent of `eval_into` after the leaf's composed Taylor shift — the
//! structure of `rs_extend_rate_into_par`), and every row kernel equals the
//! corresponding `K` op applied to each column. Pinned by
//! `blocked8_matches_scalar` over the mu grid and `row_kernels_match_k`;
//! the whole-prove gate is `scripts/byteid.sh` with
//! `MAGNETAR_RS_BLOCKED` on vs off (throughput-only change).
//!
//! Layout: a blocked slice of n ELEMENTS is `8n` `K`s, element-major —
//! element j's 8 columns are adjacent at `[8j .. 8j+8]`, so one 32-byte
//! ymm holds columns (2k, 2k+1) of one element and a row copy is 128
//! contiguous bytes.
//!
//! Gating: `MAGNETAR_RS_BLOCKED=0` disables the blocked path (the callers
//! fall back to the original per-column `rs_extend_rate_into`); `=scalar`
//! forces the blocked layout with scalar row kernels (testing on hosts
//! without ymm); unset otherwise — blocked, with ymm row kernels iff the
//! CPU has avx2+vpclmulqdq. Non-x86_64 hosts default OFF (the original
//! path) and can opt into `=scalar` for the tests.

use mfield::K;
use std::sync::OnceLock;

use crate::rs::{const_kind, gtau_tables, ConstKind};
use crate::tower;

/// Block width: 8 columns interleaved per element.
pub(crate) const B: usize = 8;

/// Path selection for the blocked kernels (read once per call site).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum BlockedMode {
    /// Original per-column scalar path (MAGNETAR_RS_BLOCKED=0, or the
    /// conservative non-x86_64 default).
    Off,
    /// Blocked layout; ymm row kernels where the CPU has them.
    Blocked,
    /// Blocked layout with scalar row kernels regardless of CPU.
    BlockedScalar,
}

/// Resolve MAGNETAR_RS_BLOCKED. DEFAULT OFF everywhere (measured
/// 2026-10-26, gate beelink1-9110a67757f10fa9abd3ccb48ff0b814 at e16:
/// blocked layout + scalar row kernels = 0.98x parity, but the ymm
/// mul2_const kernel = 0.57x — VPCLMULQDQ(ymm) 2-lane constant products
/// LOSE ~2.4x to the tuned scalar 7xPCLMULQDQ path on Arrow Lake-H class
/// hosts (no AVX-512), so enabling it by default would regress every
/// prove's extend leg). Opt-in: "1"/"on"/"ymm" = blocked with ymm rows
/// where the CPU has them (AVX-512 hosts are untested — re-bench first);
/// "scalar" = blocked layout with scalar rows (parity, structure test).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum BlockedMode {
    /// Original per-column scalar path (the default; MAGNETAR_RS_BLOCKED
    /// unset or "0"/"off"/"no").
    Off,
    /// Blocked layout; ymm row kernels where the CPU has them.
    Blocked,
    /// Blocked layout with scalar row kernels regardless of CPU.
    BlockedScalar,
}

pub(crate) fn blocked_mode() -> BlockedMode {
    match std::env::var("MAGNETAR_RS_BLOCKED").as_deref() {
        Ok("1") | Ok("on") | Ok("ymm") => BlockedMode::Blocked,
        Ok("scalar") => BlockedMode::BlockedScalar,
        _ => BlockedMode::Off,
    }
}

/// True when the blocked path should replace the per-column extend in the
/// commit encode / virtual-row legs.
pub(crate) fn blocked_active() -> bool {
    blocked_mode() != BlockedMode::Off
}

// ---------------- ymm row kernels (x86_64) ----------------

/// Runtime avx2+vpclmulqdq detection, cached.
#[cfg(target_arch = "x86_64")]
fn ymm_ok() -> bool {
    static OK: OnceLock<bool> = OnceLock::new();
    *OK.get_or_init(|| {
        std::arch::is_x86_feature_detected!("avx2")
            && std::arch::is_x86_feature_detected!("vpclmulqdq")
    })
}

/// True when the ymm row kernels should run (mode-dependent: BlockedScalar
/// forces the scalar rows even on capable hosts).
fn ymm_rows() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        blocked_mode() != BlockedMode::BlockedScalar && ymm_ok()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// Two-column shared-constant product: each 128-bit lane of `a` holds one
/// full K element (columns 2k, 2k+1) and `s` is broadcast to both lanes;
/// the per-lane decomposition mirrors `mfield::intrinsics::mul_pclmul_native`
/// exactly (4 product clmuls + 3 POLY-fold clmuls, all per-lane in ymm), so
/// lane i equals `K::mul(a_col_i, s)` bit for bit.
///
/// Safety: avx2 + vpclmulqdq detected at runtime.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx2", enable = "vpclmulqdq")]
unsafe fn mul2_const(
    a: std::arch::x86_64::__m256i,
    s: std::arch::x86_64::__m256i,
) -> std::arch::x86_64::__m256i {
    use std::arch::x86_64::*;
    let p0 = _mm256_clmulepi64_epi128(a, s, 0x00);
    let ph = _mm256_clmulepi64_epi128(a, s, 0x11);
    let mid = _mm256_xor_si256(
        _mm256_clmulepi64_epi128(a, s, 0x01),
        _mm256_clmulepi64_epi128(a, s, 0x10),
    );
    let lo = _mm256_xor_si256(p0, _mm256_slli_si256(mid, 8));
    let hi = _mm256_xor_si256(ph, _mm256_srli_si256(mid, 8));
    // Fold the high half by POLY = x^7+x^2+x+1 = 0x87 per lane.
    let cst = _mm256_set_epi64x(0, 0x87, 0, 0x87);
    let f0 = _mm256_clmulepi64_epi128(hi, cst, 0x00);
    let f1 = _mm256_clmulepi64_epi128(hi, cst, 0x01);
    let t1 = _mm256_srli_si256(f1, 8); // f1's high lane (<= 7 bits) per lane
    let g1 = _mm256_clmulepi64_epi128(t1, cst, 0x00); // terminal
    let mut r = _mm256_xor_si256(lo, f0);
    r = _mm256_xor_si256(r, _mm256_slli_si256(f1, 8));
    _mm256_xor_si256(r, g1)
}

/// Broadcast a shared K constant to both 128-bit lanes.
#[cfg(target_arch = "x86_64")]
#[inline]
fn bcast(s: K) -> std::arch::x86_64::__m256i {
    use std::arch::x86_64::*;
    unsafe {
        _mm256_set_epi64x(
            (s.0 >> 64) as i64,
            s.0 as i64,
            (s.0 >> 64) as i64,
            s.0 as i64,
        )
    }
}

/// dst = a ^ b over 8-column rows (dst may alias a or b).
pub(crate) fn rows_xor(dst: &mut [K], a: &[K], b: &[K]) {
    debug_assert_eq!(dst.len() % B, 0);
    debug_assert_eq!(a.len(), dst.len());
    debug_assert_eq!(b.len(), dst.len());
    #[cfg(target_arch = "x86_64")]
    if ymm_rows() {
        use std::arch::x86_64::*;
        // Safety: ymm_rows() confirmed avx2 at runtime; lengths are equal
        // multiples of 32 bytes (8n K per row pair-of-columns grid).
        unsafe {
            let cnt = dst.len() / 2;
            let pd = dst.as_mut_ptr() as *mut __m256i;
            let pa = a.as_ptr() as *const __m256i;
            let pb = b.as_ptr() as *const __m256i;
            for j in 0..cnt {
                let x = _mm256_loadu_si256(pa.add(j));
                let y = _mm256_loadu_si256(pb.add(j));
                _mm256_storeu_si256(pd.add(j), _mm256_xor_si256(x, y));
            }
        }
        return;
    }
    for j in (0..dst.len()).step_by(B) {
        for c in 0..B {
            dst[j + c] = a[j + c].add(b[j + c]);
        }
    }
}

/// dst ^= src over 8-column rows (dst and src distinct slices).
pub(crate) fn rows_xor_acc(dst: &mut [K], src: &[K]) {
    debug_assert_eq!(dst.len() % B, 0);
    debug_assert_eq!(src.len(), dst.len());
    #[cfg(target_arch = "x86_64")]
    if ymm_rows() {
        use std::arch::x86_64::*;
        // Safety: ymm_rows() confirmed avx2 at runtime; equal lengths.
        unsafe {
            let cnt = dst.len() / 2;
            let pd = dst.as_mut_ptr() as *mut __m256i;
            let ps = src.as_ptr() as *const __m256i;
            for j in 0..cnt {
                let d = _mm256_loadu_si256(pd.add(j));
                let y = _mm256_loadu_si256(ps.add(j));
                _mm256_storeu_si256(pd.add(j), _mm256_xor_si256(d, y));
            }
        }
        return;
    }
    for j in (0..dst.len()).step_by(B) {
        for c in 0..B {
            dst[j + c] = dst[j + c].add(src[j + c]);
        }
    }
}

/// v = s * v over 8-column rows (in-place scale by a shared constant).
pub(crate) fn rows_scale_ip(v: &mut [K], s: K) {
    debug_assert_eq!(v.len() % B, 0);
    #[cfg(target_arch = "x86_64")]
    if ymm_rows() {
        use std::arch::x86_64::*;
        // Safety: ymm_rows() confirmed avx2+vpclmulqdq at runtime.
        unsafe {
            let sv = bcast(s);
            let cnt = v.len() / 2;
            let p = v.as_mut_ptr() as *mut __m256i;
            for j in 0..cnt {
                let x = _mm256_loadu_si256(p.add(j));
                _mm256_storeu_si256(p.add(j), mul2_const(x, sv));
            }
        }
        return;
    }
    for x in v.iter_mut() {
        *x = s.mul(*x);
    }
}

/// v = v * x^e over 8-column rows, 1 <= e (any e < 128; e <= 57 takes the
/// one-fold path, larger e routes through the shared-constant product with
/// K(1<<e) — bit-identical to `K::mul_pow_x`).
pub(crate) fn rows_mul_pow_x(v: &mut [K], e: u32) {
    if e == 0 {
        return;
    }
    debug_assert!(e < 128);
    #[cfg(target_arch = "x86_64")]
    if ymm_rows() && e <= 57 {
        use std::arch::x86_64::*;
        // Safety: ymm_rows() confirmed avx2; shifts are lane-local u64
        // shifts with 1 <= e <= 57 (64-e in 7..=63, no shift-by-64 UB).
        unsafe {
            let lv = _mm256_set1_epi64x(e as i64);
            let rv = _mm256_set1_epi64x((64 - e) as i64);
            let one = _mm256_set1_epi64x(1);
            let two = _mm256_set1_epi64x(2);
            let seven = _mm256_set1_epi64x(7);
            let cnt = v.len() / 2;
            let p = v.as_mut_ptr() as *mut __m256i;
            for j in 0..cnt {
                let x = _mm256_loadu_si256(p.add(j));
                let shl = _mm256_sllv_epi64(x, lv);
                let t = _mm256_srlv_epi64(x, rv); // [lo>>(64-e), hi>>(64-e)]
                let carry = _mm256_slli_si256(t, 8); // lo's overflow -> high half
                let tail = _mm256_srli_si256(t, 8); // hi's overflow bits -> low half
                                                    // tail * POLY = tail ^ tail<<1 ^ tail<<2 ^ tail<<7 (< 2^64)
                let mut f = tail;
                f = _mm256_xor_si256(f, _mm256_sllv_epi64(tail, one));
                f = _mm256_xor_si256(f, _mm256_sllv_epi64(tail, two));
                f = _mm256_xor_si256(f, _mm256_sllv_epi64(tail, seven));
                let mut r = _mm256_xor_si256(shl, carry);
                r = _mm256_xor_si256(r, f);
                _mm256_storeu_si256(p.add(j), r);
            }
        }
        return;
    }
    // e > 57 (and the scalar fallback path): the scalar two-round fold is
    // clmul-free (~6 logical ops) — cheaper than any full-product route,
    // bit-identical for every e < 128.
    for x in v.iter_mut() {
        *x = x.mul_pow_x(e);
    }
}

/// dst = s * a over 8-column rows, s shared across every column and row
/// (dst and a distinct slices; in-place scaling is `rows_scale_ip`).
pub(crate) fn rows_mul_const(dst: &mut [K], a: &[K], s: K) {
    debug_assert_eq!(a.len(), dst.len());
    #[cfg(target_arch = "x86_64")]
    if ymm_rows() {
        use std::arch::x86_64::*;
        // Safety: ymm_rows() confirmed avx2+vpclmulqdq at runtime.
        unsafe {
            let sv = bcast(s);
            let cnt = a.len() / 2;
            let pa = a.as_ptr() as *const __m256i;
            let pd = dst.as_mut_ptr() as *mut __m256i;
            for j in 0..cnt {
                let x = _mm256_loadu_si256(pa.add(j));
                _mm256_storeu_si256(pd.add(j), mul2_const(x, sv));
            }
        }
        return;
    }
    for j in (0..a.len()).step_by(B) {
        for c in 0..B {
            dst[j + c] = s.mul(a[j + c]);
        }
    }
}

/// dst ^= s * a (shared s; dst may alias a only if the ranges are equal).
pub(crate) fn rows_axc(dst: &mut [K], a: &[K], s: K) {
    debug_assert_eq!(a.len(), dst.len());
    #[cfg(target_arch = "x86_64")]
    if ymm_rows() {
        use std::arch::x86_64::*;
        // Safety: ymm_rows() confirmed avx2+vpclmulqdq at runtime.
        unsafe {
            let sv = bcast(s);
            let cnt = a.len() / 2;
            let pa = a.as_ptr() as *const __m256i;
            let pd = dst.as_mut_ptr() as *mut __m256i;
            for j in 0..cnt {
                let x = _mm256_loadu_si256(pa.add(j));
                let d = _mm256_loadu_si256(pd.add(j));
                _mm256_storeu_si256(pd.add(j), _mm256_xor_si256(d, mul2_const(x, sv)));
            }
        }
        return;
    }
    for j in (0..a.len()).step_by(B) {
        for c in 0..B {
            dst[j + c] = dst[j + c].add(s.mul(a[j + c]));
        }
    }
}

/// dst ^= a * x^e (1 <= e <= 57 fast path here; larger e falls back to the
/// shared-constant product with K(1<<e)).
pub(crate) fn rows_axpx(dst: &mut [K], a: &[K], e: u32) {
    debug_assert_eq!(a.len(), dst.len());
    if e == 0 {
        rows_xor_acc(dst, a);
        return;
    }
    debug_assert!(e < 128);
    #[cfg(target_arch = "x86_64")]
    if ymm_rows() && e <= 57 {
        use std::arch::x86_64::*;
        // Safety: ymm_rows() confirmed avx2; lane-local u64 shifts, e<=57.
        unsafe {
            let lv = _mm256_set1_epi64x(e as i64);
            let rv = _mm256_set1_epi64x((64 - e) as i64);
            let one = _mm256_set1_epi64x(1);
            let two = _mm256_set1_epi64x(2);
            let seven = _mm256_set1_epi64x(7);
            let cnt = a.len() / 2;
            let pa = a.as_ptr() as *const __m256i;
            let pd = dst.as_mut_ptr() as *mut __m256i;
            for j in 0..cnt {
                let x = _mm256_loadu_si256(pa.add(j));
                let d = _mm256_loadu_si256(pd.add(j));
                let shl = _mm256_sllv_epi64(x, lv);
                let t = _mm256_srlv_epi64(x, rv);
                let carry = _mm256_slli_si256(t, 8);
                let tail = _mm256_srli_si256(t, 8);
                let mut f = tail;
                f = _mm256_xor_si256(f, _mm256_sllv_epi64(tail, one));
                f = _mm256_xor_si256(f, _mm256_sllv_epi64(tail, two));
                f = _mm256_xor_si256(f, _mm256_sllv_epi64(tail, seven));
                let mut r = _mm256_xor_si256(shl, carry);
                r = _mm256_xor_si256(r, f);
                _mm256_storeu_si256(pd.add(j), _mm256_xor_si256(d, r));
            }
        }
        return;
    }
    // Scalar fallback, and e > 57: the clmul-free two-round fold per
    // element (bit-identical to K::mul_pow_x for every e < 128).
    for j in (0..a.len()).step_by(B) {
        for c in 0..B {
            dst[j + c] = dst[j + c].add(a[j + c].mul_pow_x(e));
        }
    }
}

/// Taylor-shift recombine over rows: element j of `c` gets
/// (even) c[2j] = a[j] + s*b[j], (odd) c[2j+1] = b[j] — the fused final
/// pass of `shift_inplace`, one read of a and b and one contiguous
/// 2-row-block write per element (c.len() = 2 * a.len()).
pub(crate) fn rows_shift_combine(c: &mut [K], a: &[K], b: &[K], s: K) {
    debug_assert_eq!(c.len(), 2 * a.len());
    debug_assert_eq!(b.len(), a.len());
    #[cfg(target_arch = "x86_64")]
    if ymm_rows() {
        use std::arch::x86_64::*;
        // Safety: ymm_rows() confirmed avx2+vpclmulqdq at runtime.
        unsafe {
            let sv = bcast(s);
            // One ELEMENT = 4 x 32-byte units; its even output element is
            // 4 units at c[8k..8k+4], its odd element 4 units at
            // c[8k+4..8k+8].
            let elems = a.len() / 8;
            let pa = a.as_ptr() as *const __m256i;
            let pb = b.as_ptr() as *const __m256i;
            let pc = c.as_mut_ptr() as *mut __m256i;
            for k in 0..elems {
                for u in 0..4 {
                    let idx = 4 * k + u;
                    let x = _mm256_loadu_si256(pa.add(idx));
                    let y = _mm256_loadu_si256(pb.add(idx));
                    _mm256_storeu_si256(pc.add(8 * k + u), _mm256_xor_si256(x, mul2_const(y, sv)));
                    _mm256_storeu_si256(pc.add(8 * k + 4 + u), y);
                }
            }
        }
        return;
    }
    let h = a.len();
    for j in (0..h).step_by(B) {
        for c2 in 0..B {
            c[2 * j + c2] = a[j + c2].add(s.mul(b[j + c2]));
            c[2 * j + B + c2] = b[j + c2];
        }
    }
}

// ---------------- blocked transform twins ----------------

/// Blocked twin of `rs::shift_inplace`: in-place coefficients of P(X+s)
/// for all 8 columns at once (s shared), `c` holding `n` interleaved
/// elements. `tmp` >= c.len(); no allocations.
pub(crate) fn shift_blk_inplace(c: &mut [K], s: K, tmp: &mut [K]) {
    let n = c.len();
    debug_assert_eq!(n % B, 0);
    debug_assert!(tmp.len() >= n);
    if n < 2 * B {
        return; // 0 or 1 elements: the shift is the identity
    }
    let h = n / 2;
    // s^2 is a Frobenius square (LUT pass, ~free) — hoisted once per node.
    let s2 = s.square();
    // Unshuffle rows: tmp[j] = c[2j], tmp[h+j] = c[2j+1].
    {
        let (tlo, thi) = tmp.split_at_mut(h);
        for j in 0..h / B {
            tlo[j * B..(j + 1) * B].copy_from_slice(&c[2 * j * B..(2 * j + 1) * B]);
            thi[j * B..(j + 1) * B].copy_from_slice(&c[(2 * j + 1) * B..(2 * j + 2) * B]);
        }
    }
    {
        let (clo, chi) = c.split_at_mut(h);
        let (tlo, thi) = tmp.split_at_mut(h);
        shift_blk_inplace(tlo, s2, clo);
        shift_blk_inplace(thi, s2, chi);
    }
    // Recombine (fused, one pass): c[2j] = tmp[j] + s*tmp[h+j],
    // c[2j+1] = tmp[h+j].
    let (tlo, thi) = tmp.split_at_mut(h);
    rows_shift_combine(c, tlo, thi, s);
}

/// Blocked twin of `rs::divide_g_into`: split each column's polynomial
/// (n interleaved elements, n/B a power of two >= 2) into (A, B) with
/// P = A + g_{d-1} * B, writing into `a` and `b` (each half as long as
/// `c` in K units). The triangular B-solve's correction terms are pure
/// row-wise XOR/powx/general passes — the scalar loop's read and write
/// ranges are disjoint (every correction shift 2^j <= h/2), so the row ops
/// have no carried dependencies.
pub(crate) fn divide_g_blk_into(c: &[K], a: &mut [K], b: &mut [K]) {
    let n = c.len();
    let elems = n / B;
    assert!(
        elems.is_power_of_two() && elems >= 2,
        "divide_g needs a power-of-two element count"
    );
    let d = elems.trailing_zeros() as usize;
    let h = n / 2; // K-slice half == B * (elems/2)
    let he = h / B; // element half
    debug_assert_eq!(a.len(), h);
    debug_assert_eq!(b.len(), h);
    let g = tower::g_sparse(d as u32 - 1);
    debug_assert_eq!(
        g.last().map(|&(j, _)| j + 1),
        Some(d as u32),
        "g must be monic"
    );
    // Top block: b rows = c rows [he..2he).
    for t in 0..he {
        b[t * B..(t + 1) * B].copy_from_slice(&c[(he + t) * B..(he + t + 1) * B]);
    }
    // Correction terms: every shift 2^j <= he/2 (j <= d-2), so the solve
    // writes only low-half rows and reads only already-final high-half
    // rows, BOTH CONTIGUOUSLY (write rows [0, tmax), read rows
    // [he-shift, he-shift+tmax)) — one whole-range row-op call per term,
    // no per-row dispatch (the scalar descending loop has no carried
    // dependency for the same reason).
    {
        let half = (he / 2) * B;
        let (blo, bhi) = b.split_at_mut(half);
        for &(j, gamma) in g {
            let je = j as usize;
            if je + 1 == d {
                continue; // leading term, already accounted
            }
            let shift = 1usize << j; // element units
            let tmax = shift.min(he); // shift <= he/2 always
            let n_k = tmax * B;
            let src = (he - shift - he / 2) * B; // first read row, in bhi
            match const_kind(gamma) {
                ConstKind::Zero => {}
                ConstKind::One => rows_xor_acc(&mut blo[..n_k], &bhi[src..src + n_k]),
                ConstKind::PowX(e) => rows_axpx(&mut blo[..n_k], &bhi[src..src + n_k], e),
                ConstKind::General(gv) => rows_axc(&mut blo[..n_k], &bhi[src..src + n_k], gv),
            }
        }
    }
    // Low block: a rows = c rows [0..he); corrections read CONTIGUOUS
    // b ranges (b final, a different buffer — no alias split needed).
    for i in 0..he {
        a[i * B..(i + 1) * B].copy_from_slice(&c[i * B..(i + 1) * B]);
    }
    for &(j, gamma) in g {
        let shift = 1usize << j; // element units
        if shift >= he {
            continue;
        }
        let n_k = (he - shift) * B;
        match const_kind(gamma) {
            ConstKind::Zero => {}
            ConstKind::One => rows_xor_acc(&mut a[shift * B..shift * B + n_k], &b[..n_k]),
            ConstKind::PowX(e) => rows_axpx(&mut a[shift * B..shift * B + n_k], &b[..n_k], e),
            ConstKind::General(gv) => rows_axc(&mut a[shift * B..shift * B + n_k], &b[..n_k], gv),
        }
    }
}

/// Blocked twin of `rs::interp_into`: coefficients of each column's unique
/// poly over V_k into `out` (same length as `vals`). `scratch` >= vals.len()
/// (callers mirror the scalar 2x contract); no allocations.
pub(crate) fn interp_blk8(vals: &[K], out: &mut [K], scratch: &mut [K]) {
    let n = vals.len();
    debug_assert_eq!(n % B, 0);
    debug_assert_eq!(out.len(), n);
    debug_assert!(scratch.len() >= n);
    if n == B {
        out[..B].copy_from_slice(&vals[..B]);
        return;
    }
    if n == 2 * B {
        // P(X) = v0 + (v0+v1) X over V_1 = {0, 1}.
        out[..B].copy_from_slice(&vals[..B]);
        rows_xor(&mut out[B..2 * B], &vals[..B], &vals[B..]);
        return;
    }
    let d = (n / B).trailing_zeros();
    let h = n / 2;
    let tau = tower::tau(d - 1);
    let (_, ginv) = gtau_tables()[d as usize - 1];
    {
        let (out_lo, out_hi) = out.split_at_mut(h);
        interp_blk8(&vals[..h], out_lo, scratch);
        interp_blk8(&vals[h..], out_hi, scratch);
    }
    // B(X) = S((C + S(A)) * ginv) — ONE shift of the right child, then the
    // shared-constant combine.
    {
        let (out_lo, out_hi) = out.split_at_mut(h);
        let (tmp, _) = scratch.split_at_mut(h);
        shift_blk_inplace(out_hi, tau, tmp);
        rows_xor_acc(out_hi, out_lo);
        match const_kind(ginv) {
            ConstKind::One => {}
            ConstKind::PowX(e) => rows_mul_pow_x(out_hi, e),
            ConstKind::General(gv) => rows_scale_ip(out_hi, gv),
            ConstKind::Zero => unreachable!("g_tau inverse is a unit"),
        }
    }
    // Scatter the shifted copies of B through the g_{d-1} correction terms.
    let (bt, _) = scratch.split_at_mut(h);
    bt.copy_from_slice(&out[h..]);
    for x in out[h..].iter_mut() {
        *x = K::ZERO;
    }
    for &(j, gamma) in tower::g_sparse(d - 1) {
        let base = 1usize << j; // element offset
        let dst = base * B;
        debug_assert!(dst + h <= n, "scatter target inside the output block");
        match const_kind(gamma) {
            ConstKind::Zero => {}
            ConstKind::One => rows_xor_acc(&mut out[dst..dst + h], bt),
            ConstKind::PowX(e) => rows_axpx(&mut out[dst..dst + h], bt, e),
            ConstKind::General(gv) => rows_axc(&mut out[dst..dst + h], bt, gv),
        }
    }
}

/// Blocked twin of the d==dom g-split descent of `rs::eval_into` (what
/// every coset leaf of `rs_extend_rate_into_par` runs after its composed
/// Taylor shift): `c` holds 2^dom interleaved coefficients per column,
/// `out` receives the 2^dom V-index values per column (interleaved).
/// `scratch` >= 4 * c.len() (the scalar d==dom bound); base case m=2 runs
/// the V_1 = {0,1} product-free form. No allocations.
pub(crate) fn eval_leaf_blk(c: &[K], dom: u32, out: &mut [K], scratch: &mut [K]) {
    let elems = c.len() / B;
    debug_assert_eq!(c.len() % B, 0);
    debug_assert_eq!(out.len(), c.len());
    if elems == 1 {
        debug_assert_eq!(dom, 0);
        out[..B].copy_from_slice(&c[..B]);
        return;
    }
    if elems == 2 {
        debug_assert_eq!(dom, 1);
        // V_1 = {0, 1}: out0 = c0, out1 = c0 + c1 — no CLMUL.
        out[..B].copy_from_slice(&c[..B]);
        rows_xor(&mut out[B..2 * B], &c[..B], &c[B..]);
        return;
    }
    debug_assert_eq!(elems, 1usize << dom);
    let tau = tower::tau(dom - 1);
    let (gtv, _) = gtau_tables()[dom as usize - 1];
    let m = c.len();
    let h = m / 2;
    let (buf_a, rest) = scratch.split_at_mut(h);
    let (buf_b, rest) = rest.split_at_mut(h);
    let (buf_cc, rest) = rest.split_at_mut(h);
    let (stmp, rest) = rest.split_at_mut(h);
    divide_g_blk_into(c, buf_a, buf_b);
    // C = A + gtv*B per column, gtv shared — hoisted dispatch, one pass.
    match const_kind(gtv) {
        ConstKind::Zero => buf_cc[..h].copy_from_slice(buf_a),
        ConstKind::One => rows_xor(buf_cc, buf_a, buf_b),
        ConstKind::PowX(e) => {
            buf_cc[..h].copy_from_slice(buf_a);
            rows_axpx(buf_cc, buf_b, e);
        }
        ConstKind::General(gv) => {
            rows_mul_const(buf_cc, buf_b, gv);
            rows_xor_acc(buf_cc, buf_a);
        }
    }
    shift_blk_inplace(buf_cc, tau, stmp);
    let oh = out.len() / 2;
    let (o_lo, o_hi) = out.split_at_mut(oh);
    eval_leaf_blk(buf_a, dom - 1, o_lo, rest);
    eval_leaf_blk(buf_cc, dom - 1, o_hi, rest);
}

/// Blocked twin of `rs::rs_extend_rate_into_par` for 8 columns at once:
/// `vals` holds the 8 columns interleaved (8n K for n = 2^mu elements per
/// column); `out` receives the interleaved codeword (8 * (n << lir) K —
/// leaf b's block is out[b*8n .. (b+1)*8n]). `interp_out` >= 8n and
/// `interp_scratch` >= 16n carry the interpolation. Leaf cosets run on
/// `inner` scoped threads (each owning poly/shift/descent scratch),
/// mirroring the scalar leaf split; identical values for any `inner`.
pub(crate) fn rs_extend8_blocked(
    vals: &[K],
    log_inv_rate: u32,
    out: &mut [K],
    interp_out: &mut [K],
    interp_scratch: &mut [K],
    inner: usize,
) {
    let n8 = vals.len();
    debug_assert_eq!(n8 % B, 0);
    let mu = (n8 / B).trailing_zeros();
    debug_assert_eq!(out.len(), n8 << log_inv_rate);
    debug_assert!(interp_out.len() >= n8);
    debug_assert!(interp_scratch.len() >= 2 * n8);
    interp_blk8(vals, &mut interp_out[..n8], &mut interp_scratch[..2 * n8]);
    let leaves = 1usize << log_inv_rate;
    let taus: Vec<K> = (mu..mu + log_inv_rate).map(tower::tau).collect();
    let threads = inner.max(1).min(leaves);
    if threads <= 1 {
        let mut poly = vec![K::ZERO; n8];
        let mut stmp = vec![K::ZERO; n8];
        let mut esc = vec![K::ZERO; 4 * n8];
        for b in 0..leaves {
            let mut sh = K::ZERO;
            for (i, &t) in taus.iter().enumerate() {
                if (b >> i) & 1 == 1 {
                    sh = sh.add(t);
                }
            }
            poly.copy_from_slice(&interp_out[..n8]);
            if b != 0 {
                shift_blk_inplace(&mut poly, sh, &mut stmp);
            }
            eval_leaf_blk(&poly, mu, &mut out[b * n8..(b + 1) * n8], &mut esc);
        }
        return;
    }
    let chunk = leaves.div_ceil(threads);
    let c: &[K] = &interp_out[..n8];
    std::thread::scope(|sc| {
        for (w, out_w) in out.chunks_mut(chunk * n8).enumerate() {
            let taus = &taus[..];
            sc.spawn(move || {
                let mut poly = vec![K::ZERO; n8];
                let mut stmp = vec![K::ZERO; n8];
                let mut esc = vec![K::ZERO; 4 * n8];
                for (leaf, o) in out_w.chunks_mut(n8).enumerate() {
                    let b = w * chunk + leaf;
                    let mut sh = K::ZERO;
                    for (i, &t) in taus.iter().enumerate() {
                        if (b >> i) & 1 == 1 {
                            sh = sh.add(t);
                        }
                    }
                    poly.copy_from_slice(c);
                    if b != 0 {
                        shift_blk_inplace(&mut poly, sh, &mut stmp);
                    }
                    eval_leaf_blk(&poly, mu, o, &mut esc);
                }
            });
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rs::{eval_into, interp_into, rs_extend_rate_into, shift_inplace};

    fn splitmix(s: &mut u64) -> u64 {
        *s = s.wrapping_add(0x9E3779B97F4A7C15);
        let z = *s;
        let z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB)
    }

    fn rand_k(s: &mut u64) -> K {
        K(((splitmix(s) as u128) << 64) | splitmix(s) as u128)
    }

    /// Every row kernel must equal the corresponding K op on each column,
    /// element for element (this pins the ymm path to the scalar row path
    /// and both to the field ops on hosts that can execute the ymm path).
    #[test]
    fn row_kernels_match_k() {
        let mut s = 0xC0FF_EE01_2345_6789u64;
        for rows in [1usize, 2, 3, 17] {
            let n = rows * B;
            let a: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
            let b: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
            let cst = rand_k(&mut s);
            // xor
            let mut dst = vec![K::ZERO; n];
            rows_xor(&mut dst, &a, &b);
            for j in 0..n {
                assert_eq!(dst[j], a[j].add(b[j]));
            }
            // mul_const (shared s)
            let mut dst = vec![K::ZERO; n];
            rows_mul_const(&mut dst, &a, cst);
            for j in 0..n {
                assert_eq!(dst[j], cst.mul(a[j]));
            }
            // axc
            let mut dst = a.clone();
            rows_axc(&mut dst, &a, cst);
            for j in 0..n {
                assert_eq!(dst[j], a[j].add(cst.mul(a[j])));
            }
            // mul_pow_x / axpx over the full e range including the >57
            // full-product fallback
            for &e in &[1u32, 2, 7, 31, 56, 57, 58, 64, 100, 120, 127] {
                let mut v = a.clone();
                rows_mul_pow_x(&mut v, e);
                for j in 0..n {
                    assert_eq!(v[j], a[j].mul_pow_x(e), "e={e} j={j}");
                }
                let mut dst = b.clone();
                rows_axpx(&mut dst, &a, e);
                for j in 0..n {
                    assert_eq!(dst[j], b[j].add(a[j].mul_pow_x(e)), "e={e} j={j}");
                }
            }
            // shift combine (the fused Taylor recombine) — element-major
            // interleave: element 2e = a-elem ^ s*(b-elem), 2e+1 = b-elem
            let sc = rand_k(&mut s);
            let mut c = vec![K::ZERO; 2 * n];
            rows_shift_combine(&mut c, &a, &b, sc);
            for e in 0..rows {
                for c2 in 0..B {
                    assert_eq!(
                        c[(2 * e) * B + c2],
                        a[e * B + c2].add(sc.mul(b[e * B + c2]))
                    );
                    assert_eq!(c[(2 * e + 1) * B + c2], b[e * B + c2]);
                }
            }
        }
    }

    /// shift_blk_inplace == shift_inplace per column (Taylor shifts are
    /// column-independent; the blocked twin shares only the constants).
    #[test]
    fn shift_blk_matches_scalar() {
        let mut s = 0x1234_5678_9ABC_DEF0u64;
        for elems in [2usize, 4, 8, 64, 256] {
            let mut vals = vec![K::ZERO; elems * B];
            for v in vals.iter_mut() {
                *v = rand_k(&mut s);
            }
            let sh = rand_k(&mut s);
            let mut blk = vals.clone();
            let mut tmp = vec![K::ZERO; blk.len()];
            shift_blk_inplace(&mut blk, sh, &mut tmp);
            for c in 0..B {
                let mut col: Vec<K> = (0..elems).map(|j| vals[j * B + c]).collect();
                let mut ctmp = vec![K::ZERO; col.len()];
                shift_inplace(&mut col, sh, &mut ctmp);
                for j in 0..elems {
                    assert_eq!(blk[j * B + c], col[j], "c={c} j={j}");
                }
            }
        }
    }

    /// interp_blk8 == interp_into per column.
    #[test]
    fn interp_blk_matches_scalar() {
        let mut s = 0x0F0E_0D0C_0B0A_0908u64;
        for elems in [2usize, 4, 16, 128] {
            let mut vals = vec![K::ZERO; elems * B];
            for v in vals.iter_mut() {
                *v = rand_k(&mut s);
            }
            let mut out = vec![K::ZERO; vals.len()];
            let mut scratch = vec![K::ZERO; 2 * vals.len()];
            interp_blk8(&vals, &mut out, &mut scratch);
            for c in 0..B {
                let col: Vec<K> = (0..elems).map(|j| vals[j * B + c]).collect();
                let mut cout = vec![K::ZERO; col.len()];
                let mut cscratch = vec![K::ZERO; 2 * col.len()];
                interp_into(&col, &mut cout, &mut cscratch);
                for j in 0..elems {
                    assert_eq!(out[j * B + c], cout[j], "c={c} j={j}");
                }
            }
        }
    }

    /// The full blocked extend == the sequential scalar extend per column,
    /// across the mu grid and every rate this codebase commits (the
    /// byte-identity contract of this module; runs the ymm row kernels
    /// wherever the host has them, the scalar rows elsewhere).
    #[test]
    fn blocked8_matches_scalar() {
        let mut s = 0x51ED_270B_1D3F_8A2Cu64;
        for mu in 1..=8u32 {
            for &lir in &[1u32, 2, 3] {
                let elems = 1usize << mu;
                let mut vals = vec![K::ZERO; elems * B];
                for v in vals.iter_mut() {
                    *v = rand_k(&mut s);
                }
                // blocked extend (ONCE for all 8 columns)
                let rows_total = elems << lir;
                let mut bout = vec![K::ZERO; vals.len() << lir];
                let mut bio = vec![K::ZERO; vals.len()];
                let mut bis = vec![K::ZERO; 2 * vals.len()];
                rs_extend8_blocked(&vals, lir, &mut bout, &mut bio, &mut bis, 0);
                // scalar per-column reference, compared column by column
                let mut ref_cw = vec![K::ZERO; rows_total];
                let mut ib = vec![K::ZERO; elems];
                let mut is = vec![K::ZERO; 2 * elems];
                let mut es = vec![K::ZERO; (2 * lir as usize + 4) * elems];
                for c in 0..B {
                    let col: Vec<K> = (0..elems).map(|j| vals[j * B + c]).collect();
                    rs_extend_rate_into(&col, lir, &mut ref_cw, &mut ib, &mut is, &mut es);
                    for q in 0..rows_total {
                        assert_eq!(bout[q * B + c], ref_cw[q], "mu={mu} lir={lir} c={c} q={q}");
                    }
                }
            }
        }
    }

    /// The leaf-parallel variant is identical to `inner=0` (disjoint leaf
    /// outputs, same leaf shifts) — the geometry the encoder uses.
    #[test]
    fn blocked8_par_matches_sequential() {
        let mut s = 0x7E57_1D0D_5EED_F00Du64;
        let elems = 1usize << 7;
        let mut vals = vec![K::ZERO; elems * B];
        for v in vals.iter_mut() {
            *v = rand_k(&mut s);
        }
        let lir = 3u32;
        let mut o_seq = vec![K::ZERO; vals.len() << lir];
        let mut o_par = vec![K::ZERO; vals.len() << lir];
        let mut io = vec![K::ZERO; vals.len()];
        let mut isc = vec![K::ZERO; 2 * vals.len()];
        rs_extend8_blocked(&vals, lir, &mut o_seq, &mut io, &mut isc, 0);
        let mut io2 = vec![K::ZERO; vals.len()];
        let mut isc2 = vec![K::ZERO; 2 * vals.len()];
        rs_extend8_blocked(&vals, lir, &mut o_par, &mut io2, &mut isc2, 4);
        assert_eq!(o_seq, o_par);
        // and the m=2/dom=1 leaf descent base equals a direct eval_into at
        // the smallest shape (guards the recursion's base-case wiring)
        let mut small = vec![K::ZERO; 2 * B];
        for v in small.iter_mut() {
            *v = rand_k(&mut s);
        }
        let mut so = vec![K::ZERO; 2 * B];
        let mut ssc = vec![K::ZERO; 4 * 2 * B];
        eval_leaf_blk(&small, 1, &mut so, &mut ssc);
        for c in 0..B {
            let col = vec![small[c], small[B + c]];
            let mut eo = vec![K::ZERO; 2];
            let mut esc2 = vec![K::ZERO; 8];
            eval_into(&col, 1, &mut eo, &mut esc2);
            assert_eq!(so[c], eo[0]);
            assert_eq!(so[B + c], eo[1]);
        }
    }
}
