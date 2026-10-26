//! mpcs::lag_simd — [verify-time] level-synchronous terminal sweep for
//! `evalarg::lag_rational_eq_fold` (the k >= 15 branch of `lag_level_sum`).
//!
//! Same value, different schedule. The fused-coset kernel walks cosets one
//! at a time: per coset it Taylor-shifts the [N_lo|N_hi|G] triple by the
//! coset offset gamma (a GENERAL constant), runs the interleaved additive
//! descent, batch-inverts 2^local poles and dots against eq_lo. The sweep
//! here re-expresses the identical field arithmetic over the WHOLE domain
//! with a schedule in which the butterflies run level-major over coset
//! blocks with ZERO unshuffle copies, and the serial Montgomery chain
//! amortizes over whole groups:
//!
//! - expansion: V_k = (cosets by bits d..k-1) x V_d with d = log2(clen).
//!   The per-coset "shift by gamma" decomposes as shifts by the INDIVIDUAL
//!   tau(d+m) (translations add in characteristic two), so the 2^(k-d)
//!   shifted triples are built by doubling: level m copies blocks
//!   [0..2^m) to [2^m..2^(m+1)) and Taylor-shifts the copies by
//!   tau(d+m). Each Taylor shift runs as the iterative butterfly (the K1
//!   form proven bit-for-bit against the recursive shift by this run's
//!   attack-commit lineage, commit 2f3468b): level l pairs (j, j+stride)
//!   with the constant s^(2^(D-1-l)) — SHARED by every block at that
//!   butterfly level, so `axc_slice` is one contiguous lo ^= cst * hi
//!   pass per window.
//! - descent: the iterative level-major g-split (`descent_blocks`) over
//!   the whole group buffer in place — per depth every window shares its
//!   tau/gtv constants and its butterfly constants (same operations as
//!   the recursive `rs::eval_into`, pinned against it).
//! - inversion: one Montgomery batch over each group's whole G run
//!   (`invert_slice`), amortising the serial chain and its field
//!   inversion across 2^g * clen values.
//! - dot: eq(b,c) = eq_lo[b_lo] * eq_hi[b_hi] factors, so the terminal sum
//!   reduces to a per-block dot against eq_lo weighted by eq_hi — scalar
//!   F256 ops (5 K-muls per point, noise next to the sweep).
//!
//! Groups of 2^g consecutive coset blocks are processed end-to-end
//! (expansion remainder + descent + inversion + dot) on one thread with
//! buffers hoisted and reused; the group root absorbs the HIGH coset bits
//! (>= d+g) as one general-constant butterfly per group — 1/2^g of the
//! expansion work, so per-level sharing survives. Working set per group is
//! 2^g * 3 * clen K-elts (<= 3 MiB at g = 8, clen = 256): L3-resident, and
//! the verifier never materializes the 2^k tables (same peak-memory class
//! as the fused kernel).
//!
//! Multiply kernel: SCALAR K::mul by default. The 2-lane ymm body
//! (VPCLMULQDQ schoolbook + in-register 0x87 fold — the kernel shape from
//! this run's rs-blocked lineage, peer 2's `crates/mpcs/src/rs_blocked.rs`
//! on branch supervised-manager-4af2dcb8698d; adapted with credit) is
//! OPT-IN via MAGNETAR_LAG_YMM=1: on this run's beelinks (both Intel
//! Ultra 9 285H, no avx512f) peer 2 measured it at ~0.57x the tuned
//! scalar path (blocked layout alone = 0.98x parity), so the sweep rides
//! its schedule, not the 2-lane kernel; the body stays for A/B and a
//! future zmm/NEON twin.
//!
//! Byte-identity: every path computes exact field elements; sums and
//! products are exact in K, addition commutes, so the returned F256 equals
//! the fused-coset kernel's for any group/thread geometry — pinned by
//! `sweep_matches_fused` at k = 15..16 across clen shapes and thread
//! counts, `butterfly_batch_matches_shift_inplace` for the shift core, and
//! `axc_slice_matches_scalar` for the elementwise primitive (plus the
//! whole-pipeline byteid/selfcheck gates on real proofs). The schedule
//! itself is additionally validated by `scripts/lag-sweep-debug.py`
//! (pure-python replica of both arms: per-coset values identical at
//! k = 10, clen = 16, geometries (g, top) = (2,4) and (3,3)) — the
//! replica that localized this chunk's one real bug (a doubling batch that
//! covered only the first third of the triple).
//!
//! Dispatch: OPT-IN (MAGNETAR_LAG_SIMD=1). The round-5 quiet-host A/B
//! (gate 1793022774, c92d43b) measured the sweep at lag21 0.155 s vs the
//! fused-coset kernel's 0.113 s — the depth passes stream the whole group
//! buffer while the per-coset kernel stays cache-resident, so the default
//! verifier path REMAINS the fused kernel; the sweep, its pins and the
//! python replica stay landed for any host where the trade flips (and for
//! the zmm/NEON multiply follow-ups). Other knobs: MAGNETAR_LAG_G
//! overrides the group geometry; MAGNETAR_LAG_YMM=1 opts into the ymm
//! multiply body where the host allows it.

use mfield::tower256::F256;
use mfield::K;
use mpoly::eq_table256;

use crate::rs;
use crate::tower;

// ---------------- runtime detection ----------------

/// The sweep's dispatch: OPT-IN as of the round-5 measurement — on the
/// quiet host (psi ~7) the level-major sweep measured lag21 0.155 s vs the
/// fused-coset kernel's 0.113 s (gate 1793022774, c92d43b): the schedule's
/// depth passes stream the whole group buffer (≈12 MiB of traffic per
/// group at clen 256) while the per-coset kernel stays L1/L2-resident, and
/// with scalar multiplies (the measured-fast path on this silicon) the
/// fused kernel wins. MAGNETAR_LAG_SIMD=1 opts the sweep in (all pins and
/// the python replica keep validating it; the ymm multiply body remains
/// MAGNETAR_LAG_YMM=1 within that).
fn sweep_enabled() -> bool {
    if let Some(v) = std::env::var_os("MAGNETAR_LAG_SIMD") {
        return v == "1";
    }
    false
}

/// Whether `lag_rational_eq_fold` dispatches to the sweep for a level of
/// log-size k. Mirrors the fused kernel's own k >= 15 gate.
pub(crate) fn active(k: usize) -> bool {
    k >= 15 && sweep_enabled()
}

/// The 2-lane ymm multiply kernel is OPT-IN (MAGNETAR_LAG_YMM=1) on
/// avx2+vpclmulqdq hosts: on this run's beelinks (both Intel Ultra 9 285H,
/// Arrow Lake-H, no avx512f) peer 2's isolation measured the VPCLMULQDQ
/// ymm constant-mul at ~0.57x the tuned scalar 7xPCLMULQDQ path (gate
/// beelink1-9110a67757f10fa9abd3ccb48ff0b814; blocked layout alone =
/// 0.98x parity), and that measurement transfers to these butterflies
/// (same shared-constant math). Scalar K::mul is the default; the ymm
/// kernel stays for A/B and for a future zmm/NEON twin.
#[cfg(target_arch = "x86_64")]
fn ymm_axc_forced() -> bool {
    use std::sync::OnceLock;
    static OK: OnceLock<bool> = OnceLock::new();
    *OK.get_or_init(|| {
        std::env::var_os("MAGNETAR_LAG_YMM").map_or(false, |v| v == "1")
            && std::arch::is_x86_feature_detected!("avx2")
            && std::arch::is_x86_feature_detected!("vpclmulqdq")
    })
}

#[cfg(not(target_arch = "x86_64"))]
fn ymm_axc_forced() -> bool {
    false
}

// ---------------- 2-lane ymm primitives ----------------
// Kernel shape adapted from peer 2's rs_blocked (commit 6bfc856): one ymm
// holds TWO K-elements (one per 128-bit lane); schoolbook needs four
// 64x64 carry-less products (imm 0x00/0x11/0x01x0x10), the 0x87 fold stays
// in register. `s` need not be broadcast — passing two different elements
// computes the two independent products (used by nothing here yet, kept
// for the dot-phase SIMD follow-up).

#[cfg(target_arch = "x86_64")]
mod ymm {
    use mfield::K;
    use std::arch::x86_64::__m256i;
    use std::arch::x86_64::{
        _mm256_clmulepi64_epi128, _mm256_loadu_si256, _mm256_set_epi64x, _mm256_slli_si256,
        _mm256_srli_si256, _mm256_storeu_si256, _mm256_xor_si256,
    };

    /// Two independent K-products a[i]*s[i] (lane i), in-register 0x87
    /// fold. Safety: caller guarantees avx2+vpclmulqdq (cached ymm_ok()).
    #[target_feature(enable = "avx2", enable = "vpclmulqdq")]
    pub(super) unsafe fn mul2(a: __m256i, s: __m256i) -> __m256i {
        let p0 = _mm256_clmulepi64_epi128(a, s, 0x00);
        let ph = _mm256_clmulepi64_epi128(a, s, 0x11);
        let mid = _mm256_xor_si256(
            _mm256_clmulepi64_epi128(a, s, 0x01),
            _mm256_clmulepi64_epi128(a, s, 0x10),
        );
        let lo = _mm256_xor_si256(p0, _mm256_slli_si256(mid, 8));
        let hi = _mm256_xor_si256(ph, _mm256_srli_si256(mid, 8));
        // hi * 0x87 folded twice (hi has <= 128 significant bits; the
        // second fold's operand is <= 7 bits, terminal).
        let cst = _mm256_set_epi64x(0, 0x87, 0, 0x87);
        let f0 = _mm256_clmulepi64_epi128(hi, cst, 0x00);
        let f1 = _mm256_clmulepi64_epi128(hi, cst, 0x01);
        let t1 = _mm256_srli_si256(f1, 8);
        let g1 = _mm256_clmulepi64_epi128(t1, cst, 0x00);
        let mut r = _mm256_xor_si256(lo, f0);
        r = _mm256_xor_si256(r, _mm256_slli_si256(f1, 8));
        _mm256_xor_si256(r, g1)
    }

    /// Broadcast one K constant to both lanes.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn bcast(s: K) -> __m256i {
        let l = s.0 as u64 as i64;
        let h = (s.0 >> 64) as u64 as i64;
        _mm256_set_epi64x(h, l, h, l)
    }

    /// dst[i] ^= s * src[i] over equal-length slices (length even and >= 2:
    /// the callers guarantee power-of-two pieces); `kelts` is the ELEMENT
    /// count, two per iteration. Safety: ymm_ok().
    #[target_feature(enable = "avx2", enable = "vpclmulqdq")]
    pub(super) unsafe fn axc_run(dst: *mut K, src: *const K, s: __m256i, kelts: usize) {
        let mut i = 0usize;
        while i < kelts {
            let d = _mm256_loadu_si256(dst.add(i).cast());
            let x = _mm256_loadu_si256(src.add(i).cast());
            _mm256_storeu_si256(dst.add(i).cast(), _mm256_xor_si256(d, mul2(x, s)));
            i += 2;
        }
    }
}

/// dst ^= cst * src elementwise over a contiguous slice (any length);
/// exact in every path. Default: the scalar K product (measured faster
/// than the 2-lane ymm kernel on this run's hosts — see `ymm_axc_forced`);
/// the ymm body runs only under MAGNETAR_LAG_YMM=1 (pinned to the scalar
/// product by `axc_slice_matches_scalar`; cst == 0 short-circuits).
fn axc_slice(dst: &mut [K], src: &[K], cst: K) {
    debug_assert_eq!(dst.len(), src.len());
    if cst.0 == 0 {
        return;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if ymm_axc_forced() && dst.len() >= 2 {
            // Safety: ymm_axc_forced() confirmed avx2+vpclmulqdq at runtime.
            unsafe {
                let s = ymm::bcast(cst);
                ymm::axc_run(dst.as_mut_ptr(), src.as_ptr(), s, dst.len() / 2 * 2);
            }
            if dst.len() % 2 == 1 {
                let n = dst.len() - 1;
                dst[n] = dst[n].add(cst.mul(src[n]));
            }
            return;
        }
    }
    for (d, &x) in dst.iter_mut().zip(src.iter()) {
        *d = d.add(cst.mul(x));
    }
}

/// The ymm body of `axc_slice` on even-length slices. Safety: caller
/// guarantees avx2+vpclmulqdq (the test gate detects; production callers
/// go through `axc_slice`'s runtime check).
#[cfg(target_arch = "x86_64")]
unsafe fn axc_slice_ymm_forced(dst: &mut [K], src: &[K], cst: K) {
    debug_assert_eq!(dst.len(), src.len());
    debug_assert!(dst.len() >= 2 && dst.len() % 2 == 0);
    if cst.0 == 0 {
        return;
    }
    let s = ymm::bcast(cst);
    ymm::axc_run(dst.as_mut_ptr(), src.as_ptr(), s, dst.len());
}

// ---------------- Taylor-shift butterfly ----------------

/// Frobenius-power constants of the iterative Taylor-shift butterfly on
/// 2^dd coefficients: consts[dd-1] = s, consts[i-1] = consts[i]^2 (the K1
/// schedule: butterfly level l — stride 2^(dd-1-l) — pairs (j, j+stride)
/// with c[j] ^= consts[l] * c[j+stride]).
fn frob_consts(s: K, dd: usize) -> Vec<K> {
    let mut c = vec![K::ZERO; dd];
    if dd == 0 {
        return c;
    }
    c[dd - 1] = s;
    for i in (1..dd).rev() {
        c[i - 1] = c[i].square();
    }
    c
}

/// Iterative in-place Taylor shift by the shared constants `consts` applied
/// to EACH of `nb` contiguous `len`-coefficient blocks of `buf`
/// (buf.len() == nb * len). Level-major: butterfly level l processes every
/// block's every 2*stride window as one contiguous `lo ^= cst * hi` pass —
/// the same multiplications as `rs::shift_inplace` per block (pinned by
/// `butterfly_batch_matches_shift_inplace`), zero unshuffle copies, and
/// every pass multiplies by ONE broadcast constant (the 2-lane kernel).
pub(crate) fn shift_butterfly_batch(buf: &mut [K], nb: usize, len: usize, consts: &[K]) {
    debug_assert_eq!(buf.len(), nb * len);
    debug_assert!(len.is_power_of_two());
    let dd = len.trailing_zeros() as usize;
    debug_assert_eq!(consts.len(), dd);
    for lvl in 0..dd {
        let cst = consts[lvl];
        if cst.0 == 0 {
            continue;
        }
        let stride = len >> (lvl + 1);
        let two = stride << 1;
        let windows = len / two;
        for b in 0..nb {
            let blk = &mut buf[b * len..(b + 1) * len];
            for w in 0..windows {
                let base = w * two;
                let (l, h) = blk.split_at_mut(base + stride);
                axc_slice(&mut l[base..], &h[..stride], cst);
            }
        }
    }
}

/// In-place windowed g-split divide: `win` holds one 2^dmul-coefficient
/// polynomial; after the call lo = A and hi = B with P = A + g_{dmul-1}*B,
/// deg A, B < 2^(dmul-1) — the same passes as `rs::divide_g_into` (b[t] =
/// c[h+t] and a[i] = c[i] are identities in place, so only the correction
/// loops run), identical field operations in identical order.
fn divide_g_window(win: &mut [K], dmul: usize) {
    let w = win.len();
    debug_assert_eq!(w, 1usize << dmul);
    let h = w / 2;
    let g = tower::g_sparse(dmul as u32 - 1);
    let (lo, hi) = win.split_at_mut(h);
    use crate::rs::ConstKind;
    // Top block: B[t] += gamma * B[h + t - shift] (descending, disjoint
    // read/write zones inside hi).
    for &(j, gamma) in g {
        let je = j as usize;
        if je + 1 == dmul {
            continue;
        }
        let shift = 1usize << je;
        let tmax = shift.min(h);
        match crate::rs::const_kind(gamma) {
            ConstKind::Zero => {}
            ConstKind::One => {
                for t in (0..tmax).rev() {
                    hi[t] = hi[t].add(hi[h + t - shift]);
                }
            }
            ConstKind::PowX(e) => {
                for t in (0..tmax).rev() {
                    hi[t] = hi[t].add(hi[h + t - shift].mul_pow_x(e));
                }
            }
            ConstKind::General(gv) => {
                for t in (0..tmax).rev() {
                    hi[t] = hi[t].add(gv.mul(hi[h + t - shift]));
                }
            }
        }
    }
    // Low block: A[i] += gamma * B[i - shift] for i >= shift.
    for &(j, gamma) in g {
        let shift = 1usize << j;
        if shift >= h {
            continue;
        }
        match crate::rs::const_kind(gamma) {
            ConstKind::Zero => {}
            ConstKind::One => {
                for i in shift..h {
                    lo[i] = lo[i].add(hi[i - shift]);
                }
            }
            ConstKind::PowX(e) => {
                for i in shift..h {
                    lo[i] = lo[i].add(hi[i - shift].mul_pow_x(e));
                }
            }
            ConstKind::General(gv) => {
                for i in shift..h {
                    lo[i] = lo[i].add(gv.mul(hi[i - shift]));
                }
            }
        }
    }
}

/// [verify-time] Iterative level-major g-split descent over a buffer of
/// independent 2^d-coefficient polynomials: each poly's coefficients
/// become its own values on V_d, in place. Depth t: windows of
/// W = 2^(d-t); per window the in-place divide (A = lo, B = hi), then
/// hi = A + gtv*hi with gtv = g_{dm-1}(tau(dm-1)) (the library's own
/// gtau_tables constant), then the hi half Taylor-shifted by tau(dm-1) —
/// constants SHARED by every window at that depth, so the butterfly is a
/// contiguous axc pass per level. Same operations as `rs::eval_into`'s
/// recursion (pinned by `descent_blocks_matches_eval_into`; the pure-
/// python replica pins the schedule end to end), zero recursion, zero
/// scratch, zero unshuffles.
pub(crate) fn descent_blocks(buf: &mut [K], clen: usize, d: usize) {
    debug_assert_eq!(clen, 1usize << d);
    debug_assert_eq!(buf.len() % clen, 0);
    for t in 0..d {
        let wsize = clen >> t;
        let m = wsize / 2;
        let dm = d - t;
        let tc = tower::tau((dm - 1) as u32);
        let (gtv, _) = crate::rs::gtau_tables()[dm - 1];
        let fconsts = frob_consts(tc, dm - 1);
        for o in (0..buf.len()).step_by(wsize) {
            let win = &mut buf[o..o + wsize];
            divide_g_window(win, dm);
            let (lo, hi) = win.split_at_mut(m);
            axc_slice(hi, lo, gtv);
            shift_butterfly_batch(hi, 1, m, &fconsts);
        }
    }
}

// ---------------- the sweep ----------------

/// Group-size choice for a level with `e` expansion levels (k - d):
/// groups of 2^g blocks with >= ~3*threads groups (load balance) and
/// g <= 8 (working set 2^g * 3 * clen K-elts <= 3 MiB at clen = 256).
/// MAGNETAR_LAG_G overrides (tuning knob for Beelink sweeps).
fn group_log(e: usize, threads: usize) -> usize {
    if let Ok(v) = std::env::var("MAGNETAR_LAG_G") {
        if let Ok(g) = v.parse::<usize>() {
            return g.min(e).min(8);
        }
    }
    let mut g = e.min(8);
    while g > 0 && (1usize << (e - g)) < 3 * threads {
        g -= 1;
    }
    g
}

/// [verify-time] The SIMD terminal sweep: same F256 result as
/// `lag_rational_eq_fold`'s fused-coset kernel (pinned), computed with
/// per-level shared-constant butterflies over coset-block groups. See the
/// module doc for the schedule and the byte-identity argument.
pub(crate) fn sweep(g_poly: &[K], n_lo: &[K], n_hi: &[K], k: usize, c: &[F256]) -> F256 {
    debug_assert_eq!(c.len(), k);
    let s1 = g_poly.len();
    let clen = s1.next_power_of_two().max(2);
    debug_assert_eq!(n_lo.len(), s1 - 1);
    debug_assert_eq!(n_hi.len(), s1 - 1);
    let d = clen.trailing_zeros() as usize;
    debug_assert!(d <= k, "coefficient bound exceeds the level domain");
    let pad = |p: &[K]| -> Vec<K> {
        let mut v = vec![K::ZERO; clen];
        v[..p.len().min(clen)].copy_from_slice(&p[..p.len().min(clen)]);
        v
    };
    // Base triple [N_lo | N_hi | G] (the fused kernel's layout).
    let mut base = vec![K::ZERO; 3 * clen];
    base[..clen].copy_from_slice(&pad(n_lo));
    base[clen..2 * clen].copy_from_slice(&pad(n_hi));
    base[2 * clen..3 * clen].copy_from_slice(&pad(g_poly));
    let eq_lo: Vec<F256> = eq_table256(&c[..d]);
    let e = k - d;
    let eq_hi: Vec<F256> = eq_table256(&c[d..]);
    let g = group_log(e, crate::commit::worker_count_pub(1 << e.min(12)).max(1));
    let top = e - g;
    let groups = 1usize << top;
    let nbg = 1usize << g; // blocks per group
                           // Shared per-expansion-level butterfly constants (tau(d+m) Frobenius
                           // chains) and per-group high-bit offsets, both precomputed once.
    let tau_consts: Vec<Vec<K>> = (0..g)
        .map(|m| frob_consts(tower::tau((d + m) as u32), d))
        .collect();
    let roots: Vec<K> = (0..groups)
        .map(|gi| {
            let mut acc = K::ZERO;
            for j in 0..top {
                if (gi >> j) & 1 == 1 {
                    acc = acc + tower::tau((d + g + j) as u32);
                }
            }
            acc
        })
        .collect();
    let threads = crate::commit::worker_count_pub(groups).min(groups).max(1);
    let chunk = groups.div_ceil(threads);
    let mut totals = vec![F256::ZERO; groups.div_ceil(chunk)];
    let timing = std::env::var("MAGNETAR_TIMING").is_ok();
    std::thread::scope(|sc| {
        for (w, tot) in totals.iter_mut().enumerate() {
            let range = (w * chunk)..((w + 1) * chunk).min(groups);
            let base = &base[..];
            let eq_lo = &eq_lo[..];
            let eq_hi = &eq_hi[..];
            let tau_consts = &tau_consts[..];
            let roots = &roots[..];
            sc.spawn(move || {
                // Per-thread buffers, hoisted across the thread's groups:
                // the group block array (now also holding the descent's
                // OUTPUT values in place), the G-value gather for the
                // group-wide Montgomery batch, and its scratch.
                let mut buf = vec![K::ZERO; nbg * 3 * clen];
                let mut gv = vec![K::ZERO; nbg * clen];
                let mut ginv = vec![K::ZERO; nbg * clen];
                let mut iprods = vec![K::ZERO; nbg * clen];
                let (mut t_a, mut t_b, mut t_d, mut t_e, mut ngr) = (0u64, 0u64, 0u64, 0u64, 0u64);
                for gi in range {
                    let t0 = std::time::Instant::now();
                    // Group root: the triple shifted by the HIGH coset bits
                    // (one general-constant butterfly; identity at zero).
                    buf[..3 * clen].copy_from_slice(base);
                    if roots[gi].0 != 0 {
                        let rc = frob_consts(roots[gi], d);
                        shift_butterfly_batch(&mut buf[..3 * clen], 3, clen, &rc);
                    }
                    // Expansion doubling: level m copies [0..2^m) blocks to
                    // [2^m..2^(m+1)) and shifts the copies by tau(d+m).
                    // Each "block" below is ONE polynomial: the region holds
                    // the whole triple (3 polys per coset block), so the
                    // batch covers 3*cur polynomials.
                    for m in 0..g {
                        let cur = 1usize << m;
                        let half = cur * 3 * clen;
                        let grown = &mut buf[..2 * half];
                        let (lo_half, hi_half) = grown.split_at_mut(half);
                        hi_half.copy_from_slice(lo_half);
                        shift_butterfly_batch(hi_half, 3 * cur, clen, &tau_consts[m]);
                    }
                    let t2 = std::time::Instant::now();
                    // Descent: the WHOLE group buffer level-major, in
                    // place — every window at a depth shares its tau/gtv
                    // constants and its butterfly constants.
                    descent_blocks(&mut buf, clen, d);
                    let t3 = std::time::Instant::now();
                    // Gather G's values (stride-2*clen within each block's
                    // triple) for one group-wide Montgomery batch.
                    for b in 0..nbg {
                        let src = b * 3 * clen + 2 * clen;
                        gv[b * clen..(b + 1) * clen].copy_from_slice(&buf[src..src + clen]);
                    }
                    ginv.copy_from_slice(&gv);
                    crate::evalarg::invert_slice(&mut ginv, &mut iprods);
                    let t4 = std::time::Instant::now();
                    let mut acc = F256::ZERO;
                    for b in 0..nbg {
                        let boff = b * 3 * clen;
                        let gbase = b * clen;
                        let mut dot = F256::ZERO;
                        for v in 0..clen {
                            let gi_v = ginv[gbase + v];
                            let t = F256 {
                                lo: buf[boff + v].mul(gi_v),
                                hi: buf[boff + clen + v].mul(gi_v),
                            };
                            dot = dot.add(eq_lo[v].mul(t));
                        }
                        acc = acc.add(eq_hi[gi * nbg + b].mul(dot));
                    }
                    // ACCUMULATE across this thread's groups (a thread owns
                    // a range of groups; overwrite would drop all but the
                    // last — python replica end-to-end pin guards this).
                    *tot = tot.add(acc);
                    let t5 = std::time::Instant::now();
                    t_a += (t2 - t0).as_nanos() as u64;
                    t_b += (t3 - t2).as_nanos() as u64;
                    t_d += (t4 - t3).as_nanos() as u64;
                    t_e += (t5 - t4).as_nanos() as u64;
                    ngr += 1;
                }
                if timing && ngr > 0 {
                    eprintln!(
                        "[lag-simd] groups {ngr} g {g} expand {} ms descent {} ms inv {} ms dot {} ms",
                        t_a / 1_000_000,
                        t_b / 1_000_000,
                        t_d / 1_000_000,
                        t_e / 1_000_000
                    );
                }
            });
        }
    });
    let mut out = F256::ZERO;
    for t in &totals {
        out = out.add(*t);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn splitmix(s: &mut u64) -> u64 {
        *s = s.wrapping_add(0x9E3779B97F4A7C15);
        let mut z = *s;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z ^ (z >> 31)
    }

    fn rand_k(s: &mut u64) -> K {
        let lo = splitmix(s) as u128;
        let hi = splitmix(s) as u128;
        K((hi << 64) | lo)
    }

    fn rand_f256(s: &mut u64) -> F256 {
        F256 {
            lo: rand_k(s),
            hi: rand_k(s),
        }
    }

    /// The elementwise primitive equals the scalar K product on every
    /// path it can take: the default scalar body always, and the 2-lane
    /// ymm body wherever the host can execute it (forced + feature-gated).
    #[test]
    fn axc_slice_matches_scalar() {
        let mut s = 0xA5A5_1234u64;
        let mut csts = vec![K::ZERO, K::ONE, K(2), K(1 << 100), rand_k(&mut s)];
        // include a power-of-two and a general constant from the tower
        csts.push(tower::tau(19));
        csts.push(tower::w_const(9).mul(tower::w_const(4).inv()));
        for len in [1usize, 2, 3, 4, 5, 7, 8, 16, 31, 32, 64] {
            for &cst in &csts {
                let a: Vec<K> = (0..len).map(|_| rand_k(&mut s)).collect();
                let b: Vec<K> = (0..len).map(|_| rand_k(&mut s)).collect();
                let mut simd = a.clone();
                axc_slice(&mut simd, &b, cst);
                let mut scal = a;
                for (d, &x) in scal.iter_mut().zip(b.iter()) {
                    *d = d.add(cst.mul(x));
                }
                assert!(simd == scal, "axc mismatch len {len}");
            }
        }
        #[cfg(target_arch = "x86_64")]
        {
            if std::arch::is_x86_feature_detected!("avx2")
                && std::arch::is_x86_feature_detected!("vpclmulqdq")
            {
                for len in [2usize, 4, 8, 16, 32, 64] {
                    for &cst in &csts {
                        let a: Vec<K> = (0..len).map(|_| rand_k(&mut s)).collect();
                        let b: Vec<K> = (0..len).map(|_| rand_k(&mut s)).collect();
                        let mut ymm = a.clone();
                        // Safety: features detected above.
                        unsafe { axc_slice_ymm_forced(&mut ymm, &b, cst) };
                        let mut scal = a;
                        for (d, &x) in scal.iter_mut().zip(b.iter()) {
                            *d = d.add(cst.mul(x));
                        }
                        assert!(ymm == scal, "axc ymm mismatch len {len}");
                    }
                }
            }
        }
    }

    /// The batched iterative butterfly equals the recursive Taylor shift
    /// (`rs::shift_inplace`) per block, bit-for-bit, across block counts,
    /// lengths and shift points (including zero and tower constants).
    #[test]
    fn butterfly_batch_matches_shift_inplace() {
        let mut s = 0xC0FF_E001u64;
        let shifts = [
            K::ZERO,
            K::ONE,
            tower::tau(0),
            tower::tau(17),
            rand_k(&mut s),
        ];
        for log_len in 1usize..=8 {
            let len = 1usize << log_len;
            for &nb in &[1usize, 2, 3, 5, 8] {
                for &sh in &shifts {
                    let mut batch: Vec<K> = (0..nb * len).map(|_| rand_k(&mut s)).collect();
                    let mut reference = batch.clone();
                    let mut tmp = vec![K::ZERO; len];
                    for b in 0..nb {
                        rs::shift_inplace(&mut reference[b * len..(b + 1) * len], sh, &mut tmp);
                    }
                    let consts = frob_consts(sh, log_len);
                    shift_butterfly_batch(&mut batch, nb, len, &consts);
                    assert!(batch == reference, "butterfly mismatch len {len} nb {nb}");
                }
            }
        }
    }

    /// The iterative level-major descent equals `rs::eval_into` per
    /// polynomial, element for element, across depths shapes and buffer
    /// layouts (multiple polynomials in one buffer, as the sweep uses).
    #[test]
    fn descent_blocks_matches_eval_into() {
        let mut s = 0xD055_0000u64;
        for d in 2usize..=8 {
            let clen = 1usize << d;
            for npolys in [1usize, 3, 5, 9] {
                let mut buf: Vec<K> = (0..npolys * clen).map(|_| rand_k(&mut s)).collect();
                let mut reference = buf.clone();
                let mut scr = vec![K::ZERO; 4 * clen];
                for p in 0..npolys {
                    let vals = &mut reference[p * clen..(p + 1) * clen];
                    let src: Vec<K> = buf[p * clen..(p + 1) * clen].to_vec();
                    rs::eval_into(&src, d as u32, vals, &mut scr);
                }
                descent_blocks(&mut buf, clen, d);
                assert!(buf == reference, "descent mismatch d {d} npolys {npolys}");
            }
        }
    }

    /// The SIMD sweep equals the fused-coset kernel's exact F256 value on
    /// random terminal-shaped inputs: full production coefficient shape
    /// (s = 149 poles, clen = 256), a partial-d shape (clen = 128), and a
    /// second level size — the kernel dispatch byte-identity pin (verify
    /// acceptance decisions are a function of this value alone).
    #[test]
    fn sweep_matches_fused() {
        let _g = crate::commit::ENCODE_THREADS_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for &(threads, k, spoles) in &[
            (1usize, 15usize, 149usize),
            (3, 15, 90),
            (2, 16, 149),
            (5, 16, 9),
        ] {
            crate::commit::set_encode_threads(threads);
            let mut s = 0xF00D_0000u64 ^ (k as u64).wrapping_mul(7919) ^ (spoles as u64) * 131;
            // poles outside V_k (non-delta rows), mirroring production
            let mut poles: Vec<K> = Vec::new();
            while poles.len() < spoles {
                let x = rand_k(&mut s);
                if tower::index_of(k as u32, x).is_none() {
                    poles.push(x);
                }
            }
            let c: Vec<F256> = (0..k).map(|_| rand_f256(&mut s)).collect();
            let mut apow_lo: Vec<K> = Vec::new();
            let mut apow_hi: Vec<K> = Vec::new();
            let mut w = rand_f256(&mut s);
            let alpha = rand_f256(&mut s);
            for _ in 0..spoles {
                apow_lo.push(w.lo);
                apow_hi.push(w.hi);
                w = w.mul(alpha);
            }
            let winv = tower::w_const(k as u32).inv();
            // G and N exactly as lag_level_sum builds them (pole product;
            // synthetic division per pole).
            let mut g_poly = vec![K::ZERO; spoles + 1];
            g_poly[0] = K::ONE;
            for &x in &poles {
                for i in (1..=spoles).rev() {
                    g_poly[i] = g_poly[i - 1].add(x.mul(g_poly[i]));
                }
                g_poly[0] = x.mul(g_poly[0]);
            }
            let build_numer = |a: &[K]| -> Vec<K> {
                let mut n = vec![K::ZERO; spoles];
                for (t, &x) in poles.iter().enumerate() {
                    let mut q = vec![K::ZERO; spoles];
                    q[spoles - 1] = g_poly[spoles];
                    for j in (1..spoles).rev() {
                        q[j - 1] = g_poly[j].add(x.mul(q[j]));
                    }
                    for (nj, &qj) in n.iter_mut().zip(q.iter()) {
                        *nj = nj.add(a[t].mul(qj));
                    }
                }
                n
            };
            let cx = |x: K| tower::g_eval(k as u32, x).mul(winv);
            let a_lo: Vec<K> = apow_lo
                .iter()
                .zip(poles.iter())
                .map(|(&a, &x)| a.mul(cx(x)))
                .collect();
            let a_hi: Vec<K> = apow_hi
                .iter()
                .zip(poles.iter())
                .map(|(&a, &x)| a.mul(cx(x)))
                .collect();
            let n_lo = build_numer(&a_lo);
            let n_hi = build_numer(&a_hi);
            let fused = crate::evalarg::lag_rational_eq_fold_fused(&g_poly, &n_lo, &n_hi, k, &c);
            let simd = sweep(&g_poly, &n_lo, &n_hi, k, &c);
            assert!(
                fused == simd,
                "sweep != fused at k {k} s {spoles} threads {threads}"
            );
            // g-driven geometry variation: exercise a second group split
            // against the same reference value.
            if k == 15 {
                std::env::set_var("MAGNETAR_LAG_G", "1");
                let simd2 = sweep(&g_poly, &n_lo, &n_hi, k, &c);
                std::env::remove_var("MAGNETAR_LAG_G");
                assert!(fused == simd2, "sweep (g=1) != fused at k 15");
            }
        }
        crate::commit::set_encode_threads(0);
    }
}
