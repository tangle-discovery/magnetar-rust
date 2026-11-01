//! mpcs::ringswitch — ring switching GF(2) -> GF(2^256), docs/pcs-design.md §6
//! (F256 composition per §9/D6; from binius-pcs-2024-504 §1.3; the garbled
//! paper text is superseded by the design doc, and the identities here are
//! the pre-verified ones from §6 with the challenge field escalated to F256).
//!
//! Setting: G: {0,1}^l -> GF(2) as a bit table (LSB-first variables, variable
//! 0 = LSB of the index). The FIRST 8 variables are the packing position u and
//! the F256-packed view P~_G: {0,1}^{l'} -> F256 (l' = l - 8) is
//!     P~_G(w) = sum_{u in {0,1}^8} G(u || w) * beta_u,
//! with beta_u the F256 packing basis (beta_u = x^u for u < 128, tau * x^{u-128}
//! for u >= 128; an F256 element is the pair (lo, hi) of K elements). The
//! COMMITTED table P_G stays exactly the F128 packing (128 bits per K element,
//! `pack_bits`): P~_G(w) = P_G(2w) + tau * P_G(2w+1) — the pair view of the
//! committed table (`pair_view`). d = 8, PACK_SIZE = 256 bits per F256 element.
//!
//! Packing convention (pinned; see `pack_bits`): for the global index idx of
//! G, the packing position is u = idx mod 256, taken from the low 8 bits
//! LSB-first (bit j of u is G's variable j), and the packed element index is
//! w = idx / 256 (G's variables 8..l, LSB-first). Bit j of the lo u128
//! underlying P~_G(w) is G[256*w + j]; bit j of the hi u128 is
//! G[256*w + 128 + j].
//!
//! Claim reduced: Ghat(r) = v for r in F256^l  ==>  the pair of claims
//! MLE_{P_G}(0 || rho) = v*_lo, MLE_{P_G}(1 || rho) = v*_hi (the pair
//! components of v* = P~_G(rho)), folded into ONE evaluation claim
//! MLE_{P_G}(gamma || rho) = v_eval on the committed F128 table, proven by
//! the Ligerito evaluation argument over F256 (§4).
//!
//! Protocol (dom PCS throughout; transcript threaded in by the caller, who is
//! responsible for absorbing the statement first):
//!  1. P sends s_v = Ghat(v || r_high) for the 256 points v in {0,1}^8
//!     (r_high = r[8..l)); absorb. Computed by eq-folding the high variables
//!     of the lifted bit table.
//!  2. V checks v == sum_v eq(r[0..8), v) * s_v.
//!  3. V bit-decomposes s_v (s_{u,v} = packing bit u of s_v), transposes the
//!     256x256 bit matrix and reads s_u := row u as an F256 packing
//!     combination (s_u = sum_v s_{u,v} * beta_v).
//!     Honest identity: s_u = sum_w bit_u(eq(r_high, w)) * P~_G(w).
//!  4. V draws alpha_u for u in [0,256). Sum-check (degree 2, l' rounds):
//!         sum_{w in {0,1}^{l'}} g(w) * P~_G(w) = sum_u alpha_u * s_u,
//!     with g(w) = sum_u alpha_u * bit_u(eq(r_high, w)) (byte-slice
//!     accumulated prover table). Challenges rho_0..rho_{l'-1}.
//!  5. P sends v* = P~_G(rho); absorb. V computes g(rho) = sum_u alpha_u *
//!     A^u(rho) by the transposition algorithm and checks g(rho) * v* == the
//!     last round polynomial at the last challenge. The terminal pair claim
//!     folds into the single F128-table evaluation claim
//!         MLE_{P_G}(c || rho) = A * v*,   c = 1 + tau/MU,  A = tau/MU,
//!     by the SELECTION IDENTITY (see `pair_fold_claim`): writing
//!     v* = q + tau*r with q = MLE(evens)(rho), r = MLE(odds)(rho) (both
//!     F256 values), MLE_{P_G}(x0 || rho) = (1+x0) q + x0 r for every x0,
//!     and (c, A) solve (1+c) = A, A*tau = c; hence the verifier-computed
//!     value A*v* equals the table's MLE at the PUBLIC point (c, rho)
//!     EXACTLY, with no extra challenge (a false v* gives a false claimed
//!     value, caught by the evaluation argument itself).
//!
//! Transposition algorithm (§6 step 5): maintain the 256x256 bit matrix
//! M = E_{0,0} whose row u holds the packing bits of A^u(rho); per round i,
//!     M <- M + colscale(M, r_{8+i}) + rowscale(M, rho_i),
//! where rowscale multiplies each row (read as an F256 packing element) by
//! the scalar and colscale does the same per column via
//! transpose/multiply/transpose-back. The pinned ground truth is the identity
//!     A^u(rho) = sum_w eq(rho, w) * bit_u(eq(r_high, w)),
//! tested against the naive sum in `transposition_matches_naive`.
//!
//! Determinism: purely sequential, fixed order everywhere.

use mfield::tower256::F256;
use mfield::K;
use mhash::{dom, Transcript};
use mpoly::eq_table256;
use std::mem::MaybeUninit;

/// log2 of the F128 packing width (the COMMITTED table packs 2^7 bits per K).
pub const PACK_VARS: usize = 7;
/// F128 packing size (bits per committed K element).
pub const PACK_SIZE: usize = 1 << PACK_VARS; // 128
/// log2 of the F256 packing width (protocol packing position u in [0, 2^8)).
pub const F256_PACK_VARS: usize = 8;
/// F256 packing size (bits per F256 element).
pub const F256_PACK_SIZE: usize = 1 << F256_PACK_VARS; // 256

/// Absorb a slice of F256 as one blob: concatenated canonical 32B lo||hi.
/// Exactly what an `absorb_fields256` would be (mhash framing is
/// length-prefixed absorb_raw); pinned here so prover/verifier agree.
pub(crate) fn absorb_f256s(tr: &mut Transcript, dom_tag: u32, vs: &[F256]) {
    let mut buf = Vec::with_capacity(32 * vs.len());
    for v in vs {
        buf.extend_from_slice(&v.canonical_bytes());
    }
    tr.absorb_bytes(dom_tag, &buf);
}

// ---------------- packing ----------------

/// Pack a bit table (one byte per bit) into K elements: P_G(w) has bit j equal
/// to `bits[128*w + j]`. Equivalently each 16 LE bytes of the chunk
/// reinterpreted as a u128. `bits.len()` must be a positive multiple of 128.
/// Elements pack independently (parallel over fixed chunks; byte-identical).
pub fn pack_bits(bits: &[u8]) -> Vec<K> {
    assert!(
        !bits.is_empty() && bits.len() % PACK_SIZE == 0,
        "bit table length must be a positive multiple of 128"
    );
    let mut out = vec![K::ZERO; bits.len() / PACK_SIZE];
    let src = bits;
    crate::commit::for_each_chunk_mut_parallel_min(&mut out, 2, |start, end, dst| {
        for (w, slot) in (start..end).zip(dst.iter_mut()) {
            let base = w * PACK_SIZE;
            let mut buf = [0u8; 16];
            for (b, slot_b) in buf.iter_mut().enumerate() {
                let mut byte = 0u8;
                for i in 0..8 {
                    if src[base + 8 * b + i] & 1 == 1 {
                        byte |= 1 << i;
                    }
                }
                *slot_b = byte;
            }
            *slot = K(u128::from_le_bytes(buf));
        }
    });
    out
}

/// Inverse of `pack_bits`.
pub fn unpack_bits(packed: &[K]) -> Vec<u8> {
    let mut out = Vec::with_capacity(packed.len() * PACK_SIZE);
    for k in packed {
        for j in 0..128 {
            out.push(((k.0 >> j) & 1) as u8);
        }
    }
    out
}

/// Pack a bit table into F256 elements (the P~_G view): element w has
/// packing bit u = `bits[256*w + u]` (u < 128 in the lo limb, u >= 128 in the
/// hi limb). `bits.len()` must be a positive multiple of 256.
pub fn pack_bits256(bits: &[u8]) -> Vec<F256> {
    assert!(
        !bits.is_empty() && bits.len() % F256_PACK_SIZE == 0,
        "bit table length must be a positive multiple of 256"
    );
    let mut out = vec![F256::ZERO; bits.len() / F256_PACK_SIZE];
    let src = bits;
    crate::commit::for_each_chunk_mut_parallel_min(&mut out, 2, |start, end, dst| {
        for (w, slot) in (start..end).zip(dst.iter_mut()) {
            let base = w * F256_PACK_SIZE;
            let mut lo = [0u8; 16];
            let mut hi = [0u8; 16];
            for (buf, off) in [(&mut lo, 0usize), (&mut hi, 128)] {
                for (b, slot_b) in buf.iter_mut().enumerate() {
                    let mut byte = 0u8;
                    for i in 0..8 {
                        if src[base + off + 8 * b + i] & 1 == 1 {
                            byte |= 1 << i;
                        }
                    }
                    *slot_b = byte;
                }
            }
            *slot = F256 {
                lo: K(u128::from_le_bytes(lo)),
                hi: K(u128::from_le_bytes(hi)),
            };
        }
    });
    out
}

/// Inverse of `pack_bits256`.
pub fn unpack_bits256(packed: &[F256]) -> Vec<u8> {
    let mut out = Vec::with_capacity(packed.len() * F256_PACK_SIZE);
    for c in packed {
        for limb in [c.lo.0, c.hi.0] {
            for j in 0..128 {
                out.push(((limb >> j) & 1) as u8);
            }
        }
    }
    out
}

/// The F256 pair view of a committed F128-packed table: P~_G(w) =
/// P_G(2w) + tau * P_G(2w+1). `packed.len()` must be even and positive.
/// (`pack_bits256(bits) == pair_view(pack_bits(bits))` — tested.)
pub fn pair_view(packed: &[K]) -> Vec<F256> {
    assert!(
        !packed.is_empty() && packed.len() % 2 == 0,
        "packed table length must be a positive multiple of 2"
    );
    packed
        .chunks_exact(2)
        .map(|c| F256 { lo: c[0], hi: c[1] })
        .collect()
}

/// The K pair of an F256 element (component split; inverse of `pair_view`
/// entrywise).
pub fn pair_split(table: &[F256]) -> Vec<K> {
    let mut out = Vec::with_capacity(2 * table.len());
    for c in table {
        out.push(c.lo);
        out.push(c.hi);
    }
    out
}

/// Lift a bit table to F256 (each bit as an F256 element). Parallel over
/// fixed chunks (disjoint writes, elementwise — deterministic).
pub(crate) fn lift_bits256(bits: &[u8]) -> Vec<F256> {
    let mut out = vec![F256::ZERO; bits.len()];
    let src = bits;
    crate::commit::for_each_chunk_mut_parallel(&mut out, |start, end, dst| {
        for (o, &b) in dst.iter_mut().zip(src[start..end].iter()) {
            *o = F256 {
                lo: K((b & 1) as u128),
                hi: K::ZERO,
            };
        }
    });
    out
}

/// Parallel bind of variable j into a fresh half-size F256 vector.
pub(crate) fn bind_var_buf256(table: &[F256], j: usize, r: F256) -> Vec<F256> {
    let n = table.len();
    assert!(n.is_power_of_two() && n >= (1usize << (j + 1)) && j < 63);
    let low_mask = (1usize << j) - 1;
    let mut out = vec![F256::ZERO; n / 2];
    crate::commit::for_each_chunk_mut_parallel(&mut out, |start, end, dst| {
        for (o, slot) in (start..end).zip(dst.iter_mut()) {
            let low = o & low_mask;
            let hi = o >> j;
            let a = low | (hi << (j + 1));
            let b = a | (1 << j);
            let va = table[a];
            let vb = table[b];
            *slot = va.add(vb.add(va).mul(r));
        }
    });
    out
}

// ---------------- shared degree-2 sum-check helpers (F256) ----------------

/// Round polynomial of sum_x a(x)*b(x) over the current first variable:
/// coefficients (c0, c1, c2) of the univariate in X (values at X = 0, 1, 2).
/// Chunks run in parallel; partial sums combine by field addition, which is
/// XOR (order-free), so the result is identical for any thread count.
pub(crate) fn round_poly2(a: &[F256], b: &[F256]) -> [F256; 3] {
    use std::sync::Mutex;
    assert_eq!(a.len(), b.len());
    assert!(a.len() % 2 == 0 && !a.is_empty());
    let acc = Mutex::new([F256::ZERO, F256::ZERO, F256::ZERO]);
    crate::commit::for_each_chunk_parallel(a.len() / 2, |start, end| {
        let mut c = [F256::ZERO, F256::ZERO, F256::ZERO];
        let mut i = 2 * start;
        while i < 2 * end {
            let a0 = a[i];
            let a1 = a[i + 1];
            let b0 = b[i];
            let b1 = b[i + 1];
            // 3 products per pair: c0 = sum a0b0, c2 = sum (a0+a1)(b0+b1),
            // and c1 = c0 + c2 + sum a1b1 (expand both sides in char 2).
            c[0] = c[0].add(a0.mul(b0));
            c[2] = c[2].add(a1.add(a0).mul(b1.add(b0)));
            c[1] = c[1].add(a1.mul(b1));
            i += 2;
        }
        c[1] = c[1].add(c[0]).add(c[2]);
        let mut g = acc.lock().expect("round_poly2 lock");
        for k in 0..3 {
            g[k] = g[k].add(c[k]);
        }
    });
    acc.into_inner().expect("round_poly2 lock")
}

/// Evaluate the degree-2 round polynomial at `x`.
pub(crate) fn poly2_eval(c: &[F256; 3], x: F256) -> F256 {
    c[0].add(c[1].mul(x)).add(c[2].mul(x).mul(x))
}

/// Parallel bind of variable 0 (out[j] = a + (b + a)*r over pair (2j, 2j+1))
/// into `dst` (len src/2). Disjoint writes; identical for any thread count.
pub(crate) fn mle_bind_into(src: &[F256], dst: &mut [F256], r: F256) {
    assert_eq!(src.len() % 2, 0);
    assert_eq!(dst.len(), src.len() / 2);
    crate::commit::for_each_chunk_mut_parallel(dst, |start, end, out| {
        for (j, slot) in (start..end).zip(out.iter_mut()) {
            let va = src[2 * j];
            let vb = src[2 * j + 1];
            *slot = va.add(vb.add(va).mul(r));
        }
    });
}

/// Bind variable 0 of `src` into the SPARE (uninitialized) capacity of
/// `dst` (must be empty with capacity >= src.len()/2). Every slot is
/// written exactly once by the chunk workers before the length is set.
/// Parallel fixed chunks over disjoint writes: identical for any thread
/// count, and identical values to `mle_bind_into`.
pub(crate) fn mle_bind_into_spare(src: &[F256], dst: &mut Vec<F256>, r: F256) {
    assert_eq!(src.len() % 2, 0);
    let half = src.len() / 2;
    assert!(dst.is_empty() && dst.capacity() >= half);
    let spare = &mut dst.spare_capacity_mut()[..half];
    let threads = crate::commit::worker_count_pub(half);
    if threads <= 1 {
        for j in 0..half {
            let va = src[2 * j];
            let vb = src[2 * j + 1];
            spare[j].write(va.add(vb.add(va).mul(r)));
        }
    } else {
        let chunk = half.div_ceil(threads);
        let blocks: Vec<&mut [MaybeUninit<F256>]> = spare.chunks_mut(chunk).collect();
        std::thread::scope(|s| {
            for (bi, blk) in blocks.into_iter().enumerate() {
                let start = bi * chunk;
                let end = (start + chunk).min(half);
                s.spawn(move || {
                    for j in start..end {
                        let va = src[2 * j];
                        let vb = src[2 * j + 1];
                        blk[j - start].write(va.add(vb.add(va).mul(r)));
                    }
                });
            }
        });
    }
    unsafe { dst.set_len(half) };
}

/// Run the full degree-2 sum-check of sum a(x)*b(x) = (implicit claim) binding
/// both tables variable 0 first; returns (round messages, challenges).
/// Absorbs each message (one blob of the 3 coefficients) before drawing its
/// challenge. Round polynomials and binds run over parallel fixed chunks
/// (XOR-order-free, deterministic).
///
/// Buffers: the per-round bound tables ping-pong between `a`/`b` and the
/// two scratch Vecs, whose FULL capacity is allocated once up front — the
/// fresh half-size allocation per round (a 2^l-table sum-check previously
/// allocated and dropped ~2 GiB per round, page-faulting every page) is
/// gone. Values are identical for any thread count (disjoint writes).
pub(crate) fn sumcheck2_prove(
    t: &mut Transcript,
    dom_tag: u32,
    a: &mut Vec<F256>,
    b: &mut Vec<F256>,
) -> (Vec<[F256; 3]>, Vec<F256>) {
    assert_eq!(a.len(), b.len());
    assert!(a.len().is_power_of_two());
    let nrounds = a.len().trailing_zeros() as usize;
    let cap = a.len();
    let mut a_next: Vec<F256> = Vec::with_capacity(cap);
    let mut b_next: Vec<F256> = Vec::with_capacity(cap);
    let mut msgs = Vec::with_capacity(nrounds);
    let mut chals = Vec::with_capacity(nrounds);
    for _ in 0..nrounds {
        let c = round_poly2(a, b);
        absorb_f256s(t, dom_tag, &c);
        let r = t.challenge_field256(dom_tag);
        a_next.clear();
        b_next.clear();
        mle_bind_into_spare(a, &mut a_next, r);
        mle_bind_into_spare(b, &mut b_next, r);
        std::mem::swap(a, &mut a_next);
        std::mem::swap(b, &mut b_next);
        msgs.push(c);
        chals.push(r);
    }
    (msgs, chals)
}

/// Round polynomial of sum a(x)*b(x) when a is {0,1}-valued, given as bits:
/// multiplication by 0/1 is a masked XOR (branchless, both F256 limbs), so
/// round 0 needs no field multiplications at all. Same values as `round_poly2`
/// on the lifted table (products with 0/1 are exact).
pub(crate) fn round_poly2_bit0(bits: &[u8], b: &[F256]) -> [F256; 3] {
    use std::sync::Mutex;
    assert_eq!(bits.len(), b.len());
    assert!(b.len() % 2 == 0 && b.len() >= 2);
    let acc = Mutex::new([F256::ZERO, F256::ZERO, F256::ZERO]);
    crate::commit::for_each_chunk_parallel(bits.len() / 2, |start, end| {
        let mut c0 = (0u128, 0u128);
        let mut c1 = (0u128, 0u128);
        let mut c2 = (0u128, 0u128);
        let mut i = 2 * start;
        while i < 2 * end {
            let a0 = (bits[i] & 1) as u128;
            let a1 = (bits[i + 1] & 1) as u128;
            let b0 = (b[i].lo.0, b[i].hi.0);
            let b1 = (b[i + 1].lo.0, b[i + 1].hi.0);
            let m0 = 0u128.wrapping_sub(a0);
            let m1 = 0u128.wrapping_sub(a1);
            let md = 0u128.wrapping_sub(a0 ^ a1);
            // c0 += a0*b0; c2 += (a0+a1)*(b0+b1); c1 += a1*b1 (see round_poly2)
            c0.0 ^= m0 & b0.0;
            c0.1 ^= m0 & b0.1;
            c2.0 ^= md & (b0.0 ^ b1.0);
            c2.1 ^= md & (b0.1 ^ b1.1);
            c1.0 ^= m1 & b1.0;
            c1.1 ^= m1 & b1.1;
            i += 2;
        }
        // char-2 completion: c1 += c0 + c2 (p(0)+p(1) = c1+c2 = total)
        c1.0 ^= c0.0 ^ c2.0;
        c1.1 ^= c0.1 ^ c2.1;
        let mut g = acc.lock().expect("round_poly2_bit0 lock");
        for (gk, ck) in g.iter_mut().zip([c0, c1, c2]) {
            gk.lo = K(gk.lo.0 ^ ck.0);
            gk.hi = K(gk.hi.0 ^ ck.1);
        }
    });
    acc.into_inner().expect("round_poly2_bit0 lock")
}

/// Bind variable 0 of a {0,1}-valued table given as bits: out[j] =
/// a0 + (a1+a0)*r with (a1+a0) in {0,1} — masked XOR, no field
/// multiplication. Identical values to binding the lifted table.
pub(crate) fn bind_bits0(bits: &[u8], r: F256) -> Vec<F256> {
    assert!(bits.len() % 2 == 0 && !bits.is_empty());
    let mut out = vec![F256::ZERO; bits.len() / 2];
    let (rl, rh) = (r.lo.0, r.hi.0);
    crate::commit::for_each_chunk_mut_parallel(&mut out, |start, end, dst| {
        for (j, slot) in (start..end).zip(dst.iter_mut()) {
            let a0 = (bits[2 * j] & 1) as u128;
            let da = a0 ^ (bits[2 * j + 1] & 1) as u128;
            let m = 0u128.wrapping_sub(da);
            slot.lo = K(a0 ^ (m & rl));
            slot.hi = K(m & rh);
        }
    });
    out
}

/// Degree-2 sum-check of sum a(x)*b(x) where a starts as the {0,1} table
/// `a_bits` (no lift needed): round 0 runs mask-based, later rounds the
/// F256-valued path. Returns (round messages, challenges, a[0] at the end).
/// The bound tables ping-pong through spare-capacity scratch (allocated
/// once), as in [`sumcheck2_prove`]; values are bit-identical for any
/// thread count.
///
/// REFERENCE materialized path: no longer used by mosaic::prove_batch
/// (memory-bounded blockwise engine there); pinned as the bit-identity
/// oracle by mosaic's `blockwise_matches_materialized`.
#[allow(dead_code)]
pub(crate) fn sumcheck2_prove_bits_a(
    t: &mut Transcript,
    dom_tag: u32,
    a_bits: &[u8],
    b: &mut Vec<F256>,
) -> (Vec<[F256; 3]>, Vec<F256>, F256) {
    assert_eq!(a_bits.len(), b.len());
    assert!(b.len().is_power_of_two() && b.len() >= 2);
    let nrounds = b.len().trailing_zeros() as usize;
    let mut msgs = Vec::with_capacity(nrounds);
    let mut chals = Vec::with_capacity(nrounds);
    let c = round_poly2_bit0(a_bits, b);
    absorb_f256s(t, dom_tag, &c);
    let r = t.challenge_field256(dom_tag);
    msgs.push(c);
    chals.push(r);
    let mut a = bind_bits0(a_bits, r);
    let mut a_next: Vec<F256> = Vec::with_capacity(a.len());
    let mut b_next: Vec<F256> = Vec::with_capacity(b.len());
    b_next.clear();
    mle_bind_into_spare(b, &mut b_next, r);
    std::mem::swap(b, &mut b_next);
    crate::commit::batch_rmark(&format!("sc2:after r0 a={:e}", a.len() as f64));
    let mut round = 1usize;
    while a.len() > 1 {
        let c = round_poly2(&a, b);
        absorb_f256s(t, dom_tag, &c);
        let r = t.challenge_field256(dom_tag);
        a_next.clear();
        b_next.clear();
        mle_bind_into_spare(&a, &mut a_next, r);
        mle_bind_into_spare(b, &mut b_next, r);
        // rotate: bound values become current, the old buffer (full
        // capacity retained) becomes the next round's scratch
        let old_a = std::mem::replace(&mut a, a_next);
        a_next = old_a;
        std::mem::swap(b, &mut b_next);
        msgs.push(c);
        chals.push(r);
        if round <= 2 || round % 8 == 0 || a.len() == 1 {
            crate::commit::batch_rmark(&format!(
                "sc2:r{round} a_len=2^{} a_cap=2^{} b_len=2^{} b_cap=2^{}",
                a.len().trailing_zeros(),
                a.capacity().trailing_zeros(),
                b.len().trailing_zeros(),
                b.capacity().trailing_zeros()
            ));
        }
        round += 1;
    }
    debug_assert_eq!(a.len(), 1);
    (msgs, chals, a[0])
}

// ---------------- proof ----------------

/// Ring-switch proof: the 256 s_v values, the l' sum-check round messages
/// (3 coefficients each) and the final v* = P~_G(rho).
#[derive(Clone, Debug, PartialEq)]
pub struct RingSwitchProof {
    pub s: Vec<F256>,
    pub rounds: Vec<[F256; 3]>,
    pub final_value: F256,
}

impl RingSwitchProof {
    /// Canonical serialization: s || rounds || final, 32 canonical LE bytes
    /// (lo||hi) per F256.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(F256_PACK_SIZE * 32 + self.rounds.len() * 96 + 32);
        for k in &self.s {
            out.extend_from_slice(&k.canonical_bytes());
        }
        for c in &self.rounds {
            for k in c {
                out.extend_from_slice(&k.canonical_bytes());
            }
        }
        out.extend_from_slice(&self.final_value.canonical_bytes());
        out
    }

    /// Parse `to_bytes` output; `None` on malformed length.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let head = F256_PACK_SIZE * 32;
        if bytes.len() < head + 32 {
            return None;
        }
        let rest = bytes.len() - head - 32;
        if rest % 96 != 0 {
            return None;
        }
        let nrounds = rest / 96;
        let mut pos = 0usize;
        let mut s = Vec::with_capacity(F256_PACK_SIZE);
        for _ in 0..F256_PACK_SIZE {
            s.push(F256::from_canonical_bytes(
                bytes[pos..pos + 32].try_into().ok()?,
            ));
            pos += 32;
        }
        let mut rounds = Vec::with_capacity(nrounds);
        for _ in 0..nrounds {
            let mut c = [F256::ZERO; 3];
            for k in &mut c {
                *k = F256::from_canonical_bytes(bytes[pos..pos + 32].try_into().ok()?);
                pos += 32;
            }
            rounds.push(c);
        }
        let final_value = F256::from_canonical_bytes(bytes[pos..pos + 32].try_into().ok()?);
        Some(RingSwitchProof {
            s,
            rounds,
            final_value,
        })
    }
}

/// Bind variable j of a {0,1}-valued table given as bits, using the mask
/// trick (no field multiplications, no lift): out[o] =
/// bit(a) + (bit(a)^bit(b)) * r with the delta in {0,1}. Same values as
/// binding the lifted table.
pub(crate) fn bind_var_bits0(bits: &[u8], j: usize, r: F256) -> Vec<F256> {
    let n = bits.len();
    assert!(n.is_power_of_two() && n >= (1usize << (j + 1)) && j < 63);
    let low_mask = (1usize << j) - 1;
    let (rl, rh) = (r.lo.0, r.hi.0);
    let mut out = vec![F256::ZERO; n / 2];
    crate::commit::for_each_chunk_mut_parallel(&mut out, |start, end, dst| {
        for (o, slot) in (start..end).zip(dst.iter_mut()) {
            let low = o & low_mask;
            let hi = o >> j;
            let a = low | (hi << (j + 1));
            let b = a | (1 << j);
            let va = (bits[a] & 1) as u128;
            let da = va ^ (bits[b] & 1) as u128;
            let m = 0u128.wrapping_sub(da);
            slot.lo = K(va ^ (m & rl));
            slot.hi = K(m & rh);
        }
    });
    out
}

/// s_v = Ghat(v || r_high) for all 256 v. Direct streamed evaluation
/// against the eq(r_high, .) weights (factorized into sqrt-size tables):
///     s_v = sum_w eq(r_high, w) * bit(G[256*w + v]),
/// XOR-accumulated over w-chunks in parallel (order-free, byte-identical
/// for any thread count) — identical values to folding the lifted table
/// (binding at r_high is exactly this eq-weighted sum), with O(256)
/// memory instead of a 2^(l-1)-entry F256 fold chain.
fn s_vector(g_bits: &[u8], r: &[F256]) -> Vec<F256> {
    let packed = pack_bits(g_bits);
    s_vector_packed(&packed, r)
}

/// [`s_vector`] over the packed table (128 bits per K).
fn s_vector_packed(g: &[K], r: &[F256]) -> Vec<F256> {
    let l = r.len();
    assert!(
        l >= F256_PACK_VARS,
        "nothing to fold below the packing variables"
    );
    if l == F256_PACK_VARS {
        return lift_bits256(&unpack_bits(&g[..2]));
    }
    let r_high = &r[F256_PACK_VARS..];
    let nw = 1usize << r_high.len();
    assert_eq!(g.len() * 128, nw * F256_PACK_SIZE, "packed table length");
    // eq(r_high, w) = lo[w & mask] * hi[w >> t]
    let t = r_high.len() / 2;
    let lo = if t == 0 {
        vec![F256::ONE]
    } else {
        eq_table256(&r_high[..t])
    };
    let hi = if r_high.len() == t {
        vec![F256::ONE]
    } else {
        eq_table256(&r_high[t..])
    };
    let lo_mask = lo.len() - 1;
    let threads = crate::commit::worker_count_pub(nw);
    let chunk = nw.div_ceil(threads).max(1);
    type Acc256 = [[u128; 2]; F256_PACK_SIZE];
    let mut accs: Vec<Acc256> = vec![[[0u128; 2]; F256_PACK_SIZE]; threads];
    std::thread::scope(|s| {
        for (tid, acc) in accs.iter_mut().enumerate() {
            let start = tid * chunk;
            let end = ((tid + 1) * chunk).min(nw);
            if start >= end {
                continue;
            }
            let lo = &lo;
            let hi = &hi;
            s.spawn(move || {
                for w in start..end {
                    let e = if hi.len() == 1 {
                        lo[w & lo_mask]
                    } else {
                        lo[w & lo_mask].mul(hi[w >> t])
                    };
                    let base = w * F256_PACK_SIZE;
                    for (v, slot) in acc.iter_mut().enumerate().take(F256_PACK_SIZE) {
                        let bit = pbit(g, base + v) as u128;
                        let m = 0u128.wrapping_sub(bit);
                        slot[0] ^= m & e.lo.0;
                        slot[1] ^= m & e.hi.0;
                    }
                }
            });
        }
    });
    let mut out = Vec::with_capacity(F256_PACK_SIZE);
    for v in 0..F256_PACK_SIZE {
        let mut val = (0u128, 0u128);
        for acc in &accs {
            val.0 ^= acc[v][0];
            val.1 ^= acc[v][1];
        }
        out.push(F256 {
            lo: K(val.0),
            hi: K(val.1),
        });
    }
    out
}

/// Prover's g table: g(w) = sum_u alpha_u * bit_u(eq(r_high, w)), computed
/// from the eq table by byte-slice accumulation (32 bytes per entry).
fn g_table(alpha: &[F256], r_high: &[F256]) -> Vec<F256> {
    let e = eq_table256(r_high);
    // lut[j][b] = sum of alpha[8j + i] over the set bits i of byte value b
    let mut lut = [[F256::ZERO; 256]; 32];
    for j in 0..32 {
        for b in 1..256usize {
            let bit = b.trailing_zeros() as usize;
            lut[j][b] = lut[j][b ^ (1 << bit)].add(alpha[8 * j + bit]);
        }
    }
    e.iter()
        .map(|ew| {
            let bytes = ew.canonical_bytes();
            let mut acc = F256::ZERO;
            for (j, bj) in bytes.iter().enumerate() {
                acc = acc.add(lut[j][*bj as usize]);
            }
            acc
        })
        .collect()
}

/// [scale-memory] LUT for the closed-form g(w) evaluation (shared by the
/// streamed rounds): lut[j][b] as in [`g_table`].
fn g_lut(alpha: &[F256]) -> [[F256; 256]; 32] {
    let mut lut = [[F256::ZERO; 256]; 32];
    for j in 0..32 {
        for b in 1..256usize {
            let bit = b.trailing_zeros() as usize;
            lut[j][b] = lut[j][b ^ (1 << bit)].add(alpha[8 * j + bit]);
        }
    }
    lut
}

/// [scale-memory] factorized eq(r_high, ·): (lo, hi, t) with eq(w) =
/// lo[w & (2^t - 1)] * hi[w >> t] (sqrt-size tables; single-table for
/// short points). Same factorization as `s_vector_packed`.
fn eq_fac(r_high: &[F256]) -> (Vec<F256>, Vec<F256>, usize) {
    let t = r_high.len() / 2;
    let lo = if t == 0 {
        vec![F256::ONE]
    } else {
        eq_table256(&r_high[..t])
    };
    let hi = if r_high.len() == t {
        vec![F256::ONE]
    } else {
        eq_table256(&r_high[t..])
    };
    (lo, hi, t)
}

/// [scale-memory] number of LEADING sum-check rounds of the ring-switch
/// step-4 sum-check run in STREAMED mode (both sides evaluated from closed
/// forms — the packed table's pair view and the eq/LUT g(w) — instead of
/// materializing pg/gtab at 2^lp F256 each, 1 GiB apiece at fib 2^20 and
/// 8 GiB at 2^22, plus full-capacity ping-pong scratch). Default 2;
/// MAGNETAR_RS_STREAM_ROUNDS overrides (0 = the old fully-materialized
/// path; the identity pins compare 0 vs 2/3).
fn rs_stream_rounds() -> usize {
    static R: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    let o = RS_STREAM_ROUNDS_OVERRIDE.with(|c| c.get());
    if o != usize::MAX {
        return o;
    }
    *R.get_or_init(|| {
        std::env::var("MAGNETAR_RS_STREAM_ROUNDS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(2)
            .min(8)
    })
}

thread_local! {
    static RS_STREAM_ROUNDS_OVERRIDE: std::cell::Cell<usize> =
        const { std::cell::Cell::new(usize::MAX) };
}

/// Test hook: force the streamed-round count (usize::MAX = env/default).
pub fn set_rs_stream_rounds(n: usize) {
    RS_STREAM_ROUNDS_OVERRIDE.with(|c| c.set(n));
}

/// [scale-memory] the step-4 sum-check with streamed leading rounds.
///
/// Rounds 0..k-1 evaluate both factors from closed forms at 2^r-term
/// pattern sums per entry (the exact multilinear binds, char-2 order-free):
///   a_r(x) = sum_{p in 2^r} eq(chals[..r], p) * pg[(x << r) | p]
///     with pg(w) read straight from the packed K words (pair view),
///   b_r(x) = sum_{p in 2^r} eq(chals[..r], p) * gtab((x << r) | p)
///     with gtab(w) = LUT(bytes of eq(r_high, w)) via the factorized eq.
/// After round k-1's challenge the bound tables materialize at 2^(lp-k)
/// entries each and the remaining rounds run the materialized engine
/// (`sumcheck2_prove`, scratch sized to the bound length). Round messages
/// absorb the same coefficient triples over the same terms in any order —
/// bit-identical to the fully-materialized path for any k (pinned by
/// `ringswitch_streamed_matches_materialized`).
#[allow(clippy::too_many_arguments)]
fn sumcheck2_ringswitch(
    t: &mut Transcript,
    dom_tag: u32,
    g: &[K],
    alpha: &[F256],
    r_high: &[F256],
    lp: usize,
) -> (Vec<[F256; 3]>, Vec<F256>, F256) {
    let k = rs_stream_rounds().min(lp.saturating_sub(1)).min(lp);
    let nw = 1usize << lp; // pair-view length
    assert_eq!(g.len() * 128, nw * F256_PACK_SIZE);
    if k == 0 {
        // the old fully-materialized path, verbatim
        let mut pg = pair_view(g);
        let mut gtab = g_table(alpha, r_high);
        let (rounds, rho) = sumcheck2_prove(t, dom_tag, &mut pg, &mut gtab);
        return (rounds, rho, pg[0]);
    }
    let (lo, hi, tf) = eq_fac(r_high);
    let lo_mask = lo.len() - 1;
    let lut = g_lut(alpha);
    // closed-form evaluations
    let pg_at = |w: usize| -> F256 {
        // pair view: pg(w) = (g[2w], g[2w+1]) as F256
        F256 {
            lo: g[2 * w],
            hi: g[2 * w + 1],
        }
    };
    let gtab_at = |w: usize| -> F256 {
        let e = if hi.len() == 1 {
            lo[w & lo_mask]
        } else {
            lo[w & lo_mask].mul(hi[w >> tf])
        };
        let bytes = e.canonical_bytes();
        let mut acc = F256::ZERO;
        for (j, bj) in bytes.iter().enumerate() {
            acc = acc.add(lut[j][*bj as usize]);
        }
        acc
    };
    let mut msgs: Vec<[F256; 3]> = Vec::with_capacity(lp);
    let mut chals: Vec<F256> = Vec::with_capacity(lp);
    // eqk over the bound challenges of the streamed rounds (rebuilt per
    // round; at most 2^8 entries)
    let mut a_cur: Vec<F256> = Vec::new();
    let mut b_cur: Vec<F256> = Vec::new();
    for r in 0..k {
        let m = 1usize << r; // bound patterns so far
        let eqk: Vec<F256> = if r == 0 {
            vec![F256::ONE]
        } else {
            eq_table256(&chals[..r])
        };
        let rem = nw >> r; // entries at this round
        let eval_a = |x: usize| -> F256 {
            let base = x << r;
            let mut acc = (0u128, 0u128);
            for (p, &w) in eqk.iter().enumerate() {
                let v = pg_at(base | p);
                if w != F256::ZERO {
                    // masked XOR accumulation would need per-limb masks;
                    // field adds are cheap enough at these counts
                    let s = w.mul(v);
                    acc.0 ^= s.lo.0;
                    acc.1 ^= s.hi.0;
                }
            }
            F256 {
                lo: K(acc.0),
                hi: K(acc.1),
            }
        };
        let eval_b = |x: usize| -> F256 {
            let base = x << r;
            let mut acc = (0u128, 0u128);
            for (p, &w) in eqk.iter().enumerate() {
                if w != F256::ZERO {
                    let s = w.mul(gtab_at(base | p));
                    acc.0 ^= s.lo.0;
                    acc.1 ^= s.hi.0;
                }
            }
            F256 {
                lo: K(acc.0),
                hi: K(acc.1),
            }
        };
        let _ = rem;
        // round message over pairs (2x, 2x+1)
        use std::sync::Mutex;
        let half = rem / 2;
        let acc = Mutex::new([F256::ZERO, F256::ZERO, F256::ZERO]);
        crate::commit::for_each_chunk_parallel(half, |start, end| {
            let mut c = [F256::ZERO, F256::ZERO, F256::ZERO];
            for x in start..end {
                let a0 = eval_a(2 * x);
                let b0 = eval_b(2 * x);
                let a1 = eval_a(2 * x + 1);
                let b1 = eval_b(2 * x + 1);
                c[0] = c[0].add(a0.mul(b0));
                c[2] = c[2].add(a1.add(a0).mul(b1.add(b0)));
                c[1] = c[1].add(a1.mul(b1));
            }
            c[1] = c[1].add(c[0]).add(c[2]);
            let mut gl = acc.lock().expect("rs stream lock");
            for z in 0..3 {
                gl[z] = gl[z].add(c[z]);
            }
        });
        let c: [F256; 3] = acc.into_inner().expect("rs stream lock");
        absorb_f256s(t, dom_tag, &c);
        let ch = t.challenge_field256(dom_tag);
        msgs.push(c);
        chals.push(ch);
        if r == k - 1 {
            // materialize the bound tables at nw >> k for the materialized
            // remainder (identical values to the pattern expansion) — bound
            // at ALL k streamed challenges (the round's eqk holds only r =
            // k-1 of them)
            let eqk: Vec<F256> = if k == 0 {
                vec![F256::ONE]
            } else {
                eq_table256(&chals[..k])
            };
            let len = nw >> k;
            a_cur = vec![F256::ZERO; len];
            b_cur = vec![F256::ZERO; len];
            let threads = crate::commit::worker_count_pub(len).max(1);
            let chunk = len.div_ceil(threads);
            let a_chunks: Vec<&mut [F256]> = a_cur.chunks_mut(chunk).collect();
            let b_chunks: Vec<&mut [F256]> = b_cur.chunks_mut(chunk).collect();
            std::thread::scope(|sc| {
                let mut handles = Vec::new();
                for (ti, (da, db)) in a_chunks.into_iter().zip(b_chunks.into_iter()).enumerate() {
                    let s = ti * chunk;
                    let (eqk, g, lut, lo, hi) = (&eqk, g, &lut, &lo, &hi);
                    handles.push(sc.spawn(move || {
                        let e = s + da.len();
                        for (x, (sa, sb)) in (s..e).zip(da.iter_mut().zip(db.iter_mut())) {
                            let base = x << k;
                            let mut va = (0u128, 0u128);
                            let mut vb = (0u128, 0u128);
                            for (p, &w) in eqk.iter().enumerate() {
                                if w != F256::ZERO {
                                    let s1 = w.mul(F256 {
                                        lo: g[2 * (base | p)],
                                        hi: g[2 * (base | p) + 1],
                                    });
                                    va.0 ^= s1.lo.0;
                                    va.1 ^= s1.hi.0;
                                    let ew = if hi.len() == 1 {
                                        lo[(base | p) & lo_mask]
                                    } else {
                                        lo[(base | p) & lo_mask].mul(hi[(base | p) >> tf])
                                    };
                                    let bytes = ew.canonical_bytes();
                                    let mut acc = F256::ZERO;
                                    for (j, bj) in bytes.iter().enumerate() {
                                        acc = acc.add(lut[j][*bj as usize]);
                                    }
                                    let s2 = w.mul(acc);
                                    vb.0 ^= s2.lo.0;
                                    vb.1 ^= s2.hi.0;
                                }
                            }
                            *sa = F256 {
                                lo: K(va.0),
                                hi: K(va.1),
                            };
                            *sb = F256 {
                                lo: K(vb.0),
                                hi: K(vb.1),
                            };
                        }
                    }));
                }
                for h in handles {
                    let _ = h.join();
                }
            });
        }
    }
    // materialized remainder
    let (mut rounds_rest, rho_rest) = sumcheck2_prove(t, dom_tag, &mut a_cur, &mut b_cur);
    let final_a = a_cur[0];
    msgs.extend(rounds_rest.drain(..));
    chals.extend(rho_rest);
    (msgs, chals, final_a)
}

// ---------------- 256x256 bit-matrix machinery ----------------

/// A 256x256 bit matrix: 256 rows, each an F256 in the packing basis
/// (limbs [lo, hi]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BitMatrix256 {
    pub rows: [[u128; 2]; F256_PACK_SIZE],
}

impl BitMatrix256 {
    fn zero() -> Self {
        BitMatrix256 {
            rows: [[0u128; 2]; F256_PACK_SIZE],
        }
    }
}

/// Transpose a 256x256 bit matrix.
///
/// Bit-by-bit reference (kept for the equality pin below; it was the only
/// implementation until the butterfly landed and its cost grows with the
/// number of SET bits, which the ringswitch rounds densify).
pub fn transpose_bits256_ref(m: &BitMatrix256) -> BitMatrix256 {
    let mut out = BitMatrix256::zero();
    for (u, row) in m.rows.iter().enumerate() {
        for (limb, &word) in row.iter().enumerate() {
            let mut x = word;
            while x != 0 {
                let t = x.trailing_zeros() as usize;
                let v = 128 * limb + t;
                out.rows[v][u / 128] |= 1u128 << (u % 128);
                x &= x - 1;
            }
        }
    }
    out
}

/// In-place 64x64 bit transpose of one lane-column block (rows `base..`,
/// u64 lane `lane`): plain-swap butterfly. Level j in {32..1} swaps, for
/// every row pair (i, i|j), row i's HIGH j columns of each 2j column group
/// with row i|j's LOW j columns (shifted across the group boundary) — the
/// recursive block swap T([[P,Q],[R,S]]) = [[T(P),T(R)],[T(Q),T(S)]]
/// unrolled bottom-up: Q moves from top-right to bottom-left block
/// position, so its columns shift from high to low by j, and vice versa.
fn transpose_block64(w: &mut [[u64; 4]; 256], base: usize, lane: usize) {
    const MASKS: [u64; 6] = [
        0xFFFF_FFFF_0000_0000,
        0xFFFF_0000_FFFF_0000,
        0xFF00_FF00_FF00_FF00,
        0xF0F0_F0F0_F0F0_F0F0,
        0xCCCC_CCCC_CCCC_CCCC,
        0xAAAA_AAAA_AAAA_AAAA,
    ];
    for (lj, &j) in [32usize, 16, 8, 4, 2, 1].iter().enumerate() {
        let mask = MASKS[lj];
        for i in 0..64usize {
            if i & j == 0 {
                let a = w[base + i][lane];
                let b = w[base + i + j][lane];
                let q = a & mask;
                let r = b & !mask;
                w[base + i][lane] = (a & !mask) | (r << j);
                w[base + i + j][lane] = (b & mask) | (q >> j);
            }
        }
    }
}

/// Transpose a 256x256 bit matrix, constant-work: move the 4x4 grid of
/// 64x64-bit blocks (word moves), then internally transpose each block
/// (butterfly). Identical output to `transpose_bits256_ref`, pinned by test.
pub fn transpose_bits256(m: &BitMatrix256) -> BitMatrix256 {
    // unpack to u64 lanes
    let mut w = [[0u64; 4]; 256];
    for (r, row) in m.rows.iter().enumerate() {
        w[r][0] = row[0] as u64;
        w[r][1] = (row[0] >> 64) as u64;
        w[r][2] = row[1] as u64;
        w[r][3] = (row[1] >> 64) as u64;
    }
    // grid transpose: out block (p, q) := in block (q, p)
    let mut t = [[0u64; 4]; 256];
    for p in 0..4usize {
        for q in 0..4usize {
            for i in 0..64usize {
                t[64 * p + i][q] = w[64 * q + i][p];
            }
        }
    }
    // internal 64x64 transpose of every block
    for p in 0..4usize {
        for q in 0..4usize {
            transpose_block64(&mut t, 64 * p, q);
        }
    }
    let mut out = BitMatrix256::zero();
    for (r, row) in t.iter().enumerate() {
        out.rows[r][0] = row[0] as u128 | ((row[1] as u128) << 64);
        out.rows[r][1] = row[2] as u128 | ((row[3] as u128) << 64);
    }
    out
}

/// Multiply every row (read as an F256 packing element) by the scalar.
fn rowscale_bits256(m: &BitMatrix256, s: F256) -> BitMatrix256 {
    let mut out = BitMatrix256::zero();
    for (u, row) in m.rows.iter().enumerate() {
        let r = F256 {
            lo: K(row[0]),
            hi: K(row[1]),
        }
        .mul(s);
        out.rows[u] = [r.lo.0, r.hi.0];
    }
    out
}

/// Multiply every column (read as an F256 packing element) by the scalar:
/// transpose, rowscale, transpose back.
fn colscale_bits256(m: &BitMatrix256, s: F256) -> BitMatrix256 {
    let t = transpose_bits256(m);
    let t2 = rowscale_bits256(&t, s);
    transpose_bits256(&t2)
}

/// The transposition algorithm: A^u(rho) for all u in [0,256), where
/// A^u(rho) = sum_w eq(rho, w) * bit_u(eq(r_high, w)).
/// Maintains M = E_{0,0}; per round i:
/// M ^= colscale(M, r_high[i]) ^ rowscale(M, rho_i); A^u = row u as F256.
pub fn a_rows_transposition(rho: &[F256], r_high: &[F256]) -> Vec<F256> {
    assert_eq!(rho.len(), r_high.len());
    let mut m = BitMatrix256::zero();
    m.rows[0][0] = 1; // E_{0,0}
    for i in 0..rho.len() {
        let cs = colscale_bits256(&m, r_high[i]);
        let rs = rowscale_bits256(&m, rho[i]);
        for u in 0..F256_PACK_SIZE {
            m.rows[u][0] ^= cs.rows[u][0] ^ rs.rows[u][0];
            m.rows[u][1] ^= cs.rows[u][1] ^ rs.rows[u][1];
        }
    }
    (0..F256_PACK_SIZE)
        .map(|u| F256 {
            lo: K(m.rows[u][0]),
            hi: K(m.rows[u][1]),
        })
        .collect()
}

/// Naive reference: A^u(rho) = sum_w eq(rho, w) * bit_u(eq(r_high, w))
/// directly.
pub fn a_rows_naive(rho: &[F256], r_high: &[F256]) -> Vec<F256> {
    let e = eq_table256(r_high);
    let eqr = eq_table256(rho);
    let mut out = vec![F256::ZERO; F256_PACK_SIZE];
    for w in 0..e.len() {
        let coeff = eqr[w];
        if coeff.is_zero() {
            continue;
        }
        let limbs = [e[w].lo.0, e[w].hi.0];
        for (limb, base) in limbs.iter().zip([0usize, 128]) {
            let mut x = *limb;
            while x != 0 {
                let u = base + x.trailing_zeros() as usize;
                out[u] = out[u].add(coeff);
                x &= x - 1;
            }
        }
    }
    out
}

/// The single F128-table evaluation claim the ring switch reduces to:
/// point r_eval = [c, rho_0..rho_{l'-1}] on P_G (l - 7 = l' + 1 coordinates;
/// coordinate 0 is the pair selector = P_G's variable 0), value
/// v_eval = A * v*.
///
/// Derivation (the SELECTION IDENTITY, tested in `pair_selection_identity`
/// and `ringswitch_completeness`): v* = MLE_{P~}(rho) where P~'s table is the
/// pair view of the committed P_G, so v* = q + tau*r with q = MLE of P_G's
/// even entries at rho and r = MLE of the odd entries (both F256 values —
/// folding K-valued entries at F256 coordinates leaves F256). For ANY x0:
/// MLE_{P_G}(x0 || rho) = (1 + x0)*q + x0*r (linearity of the coordinate-0
/// fold). Solving (1 + c)*? = A*(q + tau*r) coefficient-wise in (q, r):
/// A = 1 + c and A*tau = c, i.e. c*(1 + tau) = tau, c = tau/(1+tau) =
/// 1 + tau/MU (using tau^2 = tau + MU and (1+tau)*tau = MU), A = tau/MU.
/// Both are public constants; no Fiat-Shamir draw is needed and no extra
/// soundness term is incurred (the identity is exact).
pub fn pair_fold_claim(rho: &[F256], vstar: F256) -> (Vec<F256>, F256) {
    let mu_inv = mfield::tower256::MU.inv();
    let c_sel = F256 {
        lo: K(1),
        hi: mu_inv,
    };
    let alpha_sel = F256 {
        lo: K(0),
        hi: mu_inv,
    };
    let mut pt = Vec::with_capacity(rho.len() + 1);
    pt.push(c_sel);
    pt.extend_from_slice(rho);
    (pt, alpha_sel.mul(vstar))
}

thread_local! {
    /// Evaluation claim of the most recent prover run on this thread.
    static LAST_EVAL: std::cell::RefCell<Option<(Vec<F256>, F256)>> =
        const { std::cell::RefCell::new(None) };
}

/// Packed-table bit read (the storage the prover's G path keeps): bit i of
/// the table packed LSB-first 128-per-K ([scale-memory] the byte-per-bit
/// form is 8x this size — 2 GiB vs 256 MiB at T=2^18 — and no longer
/// exists on the G path).
#[inline]
pub fn pbit(g: &[K], i: usize) -> u8 {
    ((g[i >> 7].0 >> (i & 127)) & 1) as u8
}

/// Prover side. `g_bits` is the full bit table of G (len 2^l), (r, v) the
/// claim Ghat(r) = v (v only used for a debug consistency check). Continues
/// `transcript`. Byte-table convenience wrapper (tests, small bit-table
/// openings): packs once, then runs the packed core.
pub fn prove_ringswitch(
    transcript: &mut Transcript,
    g_bits: &[u8],
    r: &[F256],
    v: F256,
) -> RingSwitchProof {
    let packed = pack_bits(g_bits);
    prove_ringswitch_packed(transcript, &packed, r, v)
}

/// Packed core of [`prove_ringswitch`]: `g` is the table packed 128
/// bits-per-K (len 2^(l-7)). Transcript-identical to the byte path.
pub fn prove_ringswitch_packed(
    transcript: &mut Transcript,
    g: &[K],
    r: &[F256],
    v: F256,
) -> RingSwitchProof {
    #[allow(unused_variables)]
    let v = v;
    let l = r.len();
    assert!(l >= F256_PACK_VARS + 1, "ringswitch needs l >= 9 (l' >= 1)");
    assert_eq!(
        g.len(),
        1usize << (l - 7),
        "packed table length must be 2^(l-7)"
    );
    let lp = l - F256_PACK_VARS;

    let s = s_vector_packed(g, r);
    #[cfg(debug_assertions)]
    {
        let eq_low = eq_table256(&r[..F256_PACK_VARS]);
        let mut acc = F256::ZERO;
        for j in 0..F256_PACK_SIZE {
            acc = acc.add(eq_low[j].mul(s[j]));
        }
        debug_assert_eq!(acc, v, "prover: claim v inconsistent with Ghat(r)");
    }

    absorb_f256s(transcript, dom::PCS, &s);

    let mut alpha = vec![F256::ZERO; F256_PACK_SIZE];
    for u in 0..F256_PACK_SIZE {
        alpha[u] = transcript.challenge_field256(dom::PCS);
    }

    // [scale-memory] the step-4 sum-check: STREAMED leading rounds off the
    // packed table + closed-form g(w) (see `sumcheck2_ringswitch`); the old
    // path materialized pg = pair_view(g) AND gtab at 2^lp F256 each plus
    // full-capacity ping-pong scratch (up to 5 x 2^lp x 32 B — 5 GiB at
    // fib 2^20's lp=25, 20 GiB at 2^22's lp=27).
    let (rounds, rho, final_value) =
        sumcheck2_ringswitch(transcript, dom::PCS, g, &alpha, &r[F256_PACK_VARS..], lp);
    debug_assert_eq!(rounds.len(), lp);

    transcript.absorb_field256(dom::PCS, final_value);

    LAST_EVAL.with(|c| *c.borrow_mut() = Some(pair_fold_claim(&rho, final_value)));
    RingSwitchProof {
        s,
        rounds,
        final_value,
    }
}

/// Prover side that also returns the terminal evaluation claim (r_eval,
/// v_eval) on the committed F128 table P_G, so the caller can continue the
/// pipeline (the Ligerito evaluation argument opens P_G at r_eval).
/// Transcript-identical to [`prove_ringswitch`].
pub fn prove_ringswitch_with_eval(
    transcript: &mut Transcript,
    g_bits: &[u8],
    r: &[F256],
    v: F256,
) -> (RingSwitchProof, Vec<F256>, F256) {
    let proof = prove_ringswitch(transcript, g_bits, r, v);
    let (pt, val) = LAST_EVAL
        .with(|c| c.borrow().clone())
        .expect("eval recorded");
    (proof, pt, val)
}

/// [`prove_ringswitch_with_eval`] over the packed core.
pub fn prove_ringswitch_with_eval_packed(
    transcript: &mut Transcript,
    g: &[K],
    r: &[F256],
    v: F256,
) -> (RingSwitchProof, Vec<F256>, F256) {
    let proof = prove_ringswitch_packed(transcript, g, r, v);
    let (pt, val) = LAST_EVAL
        .with(|c| c.borrow().clone())
        .expect("eval recorded");
    (proof, pt, val)
}

/// Verifier side. Returns (r_eval, v_eval): the single evaluation claim
/// MLE_{P_G}(r_eval) = v_eval for the caller to hand to the large-field
/// evaluation argument. Continues `transcript`.
pub fn check_ringswitch(
    transcript: &mut Transcript,
    r: &[F256],
    v: F256,
    proof: &RingSwitchProof,
) -> Result<(Vec<F256>, F256), String> {
    let l = r.len();
    if l < F256_PACK_VARS + 1 {
        return Err(format!("ringswitch: need l >= 9, got {l}"));
    }
    let lp = l - F256_PACK_VARS;
    if proof.s.len() != F256_PACK_SIZE {
        return Err(format!(
            "ringswitch: s-vector must have {F256_PACK_SIZE} entries, got {}",
            proof.s.len()
        ));
    }
    if proof.rounds.len() != lp {
        return Err(format!(
            "ringswitch: expected {lp} round messages, got {}",
            proof.rounds.len()
        ));
    }

    // step 2: eq check over the low 8 coordinates
    let eq_low = eq_table256(&r[..F256_PACK_VARS]);
    let mut acc = F256::ZERO;
    for j in 0..F256_PACK_SIZE {
        acc = acc.add(eq_low[j].mul(proof.s[j]));
    }
    if acc != v {
        return Err("ringswitch: eq check failed (s inconsistent with claimed v)".into());
    }

    absorb_f256s(transcript, dom::PCS, &proof.s);
    let mut alpha = vec![F256::ZERO; F256_PACK_SIZE];
    for u in 0..F256_PACK_SIZE {
        alpha[u] = transcript.challenge_field256(dom::PCS);
    }

    // step 3: bit-decompose + transpose -> s_u (row u of the transposed bit
    // matrix, read as an F256 packing combination)
    let mut s_bits = BitMatrix256::zero(); // bit v of s_bits.rows[u] = bit u of s_v
    for vbit in 0..F256_PACK_SIZE {
        let limbs = [proof.s[vbit].lo.0, proof.s[vbit].hi.0];
        for (limb, base) in limbs.iter().zip([0usize, 128]) {
            let mut x = *limb;
            while x != 0 {
                let u = base + x.trailing_zeros() as usize;
                s_bits.rows[u][vbit / 128] |= 1u128 << (vbit % 128);
                x &= x - 1;
            }
        }
    }

    // sum-check claim: sum_u alpha_u * s_u
    let mut claim = F256::ZERO;
    for u in 0..F256_PACK_SIZE {
        claim = claim.add(alpha[u].mul(F256 {
            lo: K(s_bits.rows[u][0]),
            hi: K(s_bits.rows[u][1]),
        }));
    }
    crate::prof::mark("rs:setup+alphas");

    let mut rho = Vec::with_capacity(lp);
    for (i, cmsg) in proof.rounds.iter().enumerate() {
        absorb_f256s(transcript, dom::PCS, cmsg);
        // p(0) + p(1) == running claim (char 2: c1 + c2)
        if cmsg[1].add(cmsg[2]) != claim {
            return Err(format!("ringswitch: round {i} sum check failed"));
        }
        let ri = transcript.challenge_field256(dom::PCS);
        rho.push(ri);
        claim = poly2_eval(cmsg, ri);
    }

    transcript.absorb_field256(dom::PCS, proof.final_value);

    // step 5: g(rho) via the transposition algorithm; terminal check
    let a = a_rows_transposition(&rho, &r[F256_PACK_VARS..]);
    crate::prof::mark("rs:rounds");
    let mut g_rho = F256::ZERO;
    for u in 0..F256_PACK_SIZE {
        g_rho = g_rho.add(alpha[u].mul(a[u]));
    }
    if g_rho.mul(proof.final_value) != claim {
        return Err("ringswitch: final check failed".into());
    }
    crate::prof::mark("rs:transpose");
    Ok(pair_fold_claim(&rho, proof.final_value))
}

#[cfg(test)]
mod tests {
    use mpoly::{eq_table256, mle_eval256};

    use super::*;

    /// The butterfly transpose must equal the bit-by-bit reference on
    /// sparse, dense, and random matrices (the ringswitch rounds densify,
    /// so all three regimes occur).
    #[test]
    fn fast_transpose_matches_reference() {
        let mut s = 0x7807_7655_0F11_EE55u64;
        let mut nx = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        let mut mats = vec![BitMatrix256::zero()];
        // single-bit matrices: every position class (row limb, column limb)
        for u in [0usize, 1, 127, 128, 200, 255] {
            for v in [0usize, 1, 63, 64, 128, 129, 191, 255] {
                let mut m = BitMatrix256::zero();
                m.rows[u][v / 128] |= 1u128 << (v % 128);
                mats.push(m);
            }
        }
        // random densities
        for _ in 0..8 {
            let mut m = BitMatrix256::zero();
            for row in m.rows.iter_mut() {
                let mut lo = 0u128;
                let mut hi = 0u128;
                for b in 0..128 {
                    if nx() & 1 == 1 {
                        lo |= 1 << b;
                    }
                    if nx() & 1 == 1 {
                        hi |= 1 << b;
                    }
                }
                *row = [lo, hi];
            }
            mats.push(m);
        }
        for (i, m) in mats.iter().enumerate() {
            assert_eq!(transpose_bits256(m), transpose_bits256_ref(m), "matrix {i}");
        }
        // involution on a random matrix
        let m = mats.last().unwrap();
        assert_eq!(transpose_bits256(&transpose_bits256(m)), *m);
    }

    fn splitmix(s: &mut u64) -> u64 {
        *s = s.wrapping_add(0x9E3779B97F4A7C15);
        let z = *s;
        let z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB)
    }

    fn rand_f256(s: &mut u64) -> F256 {
        let lo = splitmix(s) as u128;
        let hi = splitmix(s) as u128;
        F256 {
            lo: K(lo),
            hi: K(hi),
        }
    }

    fn rand_bits(s: &mut u64, n: usize) -> Vec<u8> {
        (0..n).map(|_| (splitmix(s) & 1) as u8).collect()
    }

    fn bits_as_k(bits: &[u8]) -> Vec<K> {
        bits.iter().map(|&b| K((b & 1) as u128)).collect()
    }

    /// (a) Completeness at l = 10, 12, 14, 50 random instances each:
    /// prove+verify passes and (r_eval, v_eval) is consistent with direct
    /// F256 evaluation of the committed packed table at r_eval.
    #[test]
    /// [scale-memory] streamed leading rounds must be bit-identical to the
    /// fully-materialized path (k=0) across k = 1..=4 and thread counts.
    #[test]
    /// debug: round-0 message + first bind vs materialized
    #[test]
    fn rs_debug_round0() {
        let mut seed = 0xABCDu64;
        let mut nx = || {
            seed = seed.wrapping_add(0x9E3779B97F4A7C15);
            let z = seed;
            K(
                ((z ^ (z >> 31)).wrapping_mul(0xBF58476D1CE4E5B9) as u128) << 64
                    | (z.wrapping_mul(0x94D049BB133111EB) as u128),
            )
        };
        let lp = 6usize;
        let l = lp + F256_PACK_VARS;
        let g_bits: Vec<u8> = (0..(1usize << l)).map(|_| (nx().0 & 1) as u8).collect();
        let packed = pack_bits(&g_bits);
        let r_high: Vec<F256> = (0..lp).map(|_| F256 { lo: nx(), hi: nx() }).collect();
        let alpha: Vec<F256> = (0..F256_PACK_SIZE)
            .map(|_| F256 { lo: nx(), hi: nx() })
            .collect();
        // materialized reference
        let pg = pair_view(&packed);
        let gtab = g_table(&alpha, &r_high);
        let c0 = round_poly2(&pg, &gtab);
        // closed forms
        let (lo, hi, tf) = eq_fac(&r_high);
        let lo_mask = lo.len() - 1;
        let lut = g_lut(&alpha);
        let pg_at = |w: usize| F256 {
            lo: packed[2 * w],
            hi: packed[2 * w + 1],
        };
        let gtab_at = |w: usize| -> F256 {
            let e = if hi.len() == 1 {
                lo[w & lo_mask]
            } else {
                lo[w & lo_mask].mul(hi[w >> tf])
            };
            let bytes = e.canonical_bytes();
            let mut acc = F256::ZERO;
            for (j, bj) in bytes.iter().enumerate() {
                acc = acc.add(lut[j][*bj as usize]);
            }
            acc
        };
        // streamed message (serial)
        let nw = 1usize << lp;
        let mut c = [F256::ZERO, F256::ZERO, F256::ZERO];
        for x in 0..nw / 2 {
            let a0 = pg_at(2 * x);
            let b0 = gtab_at(2 * x);
            let a1 = pg_at(2 * x + 1);
            let b1 = gtab_at(2 * x + 1);
            c[0] = c[0].add(a0.mul(b0));
            c[2] = c[2].add(a1.add(a0).mul(b1.add(b0)));
            c[1] = c[1].add(a1.mul(b1));
        }
        c[1] = c[1].add(c[0]).add(c[2]);
        assert_eq!(c, c0, "round-0 message differs");
        // first bind comparison
        let ch = F256 { lo: nx(), hi: nx() };
        let mut a2 = vec![F256::ZERO; nw / 2];
        mle_bind_into(&pg, &mut a2, ch);
        let mut b2 = vec![F256::ZERO; nw / 2];
        mle_bind_into(&gtab, &mut b2, ch);
        let (sa, sb) = (&mut a2[..], &mut b2[..]);
        for x in 0..nw / 2 {
            let va = pg_at(2 * x).add(pg_at(2 * x + 1).add(pg_at(2 * x)).mul(ch));
            let ew0 = gtab_at(2 * x);
            let ew1 = gtab_at(2 * x + 1);
            let vb = ew0.add(ew1.add(ew0).mul(ch));
            assert_eq!(sa[x], va, "a2 differs at {x}");
            assert_eq!(sb[x], vb, "b2 differs at {x}");
        }
    }

    fn ringswitch_streamed_matches_materialized() {
        use mhash::Transcript;
        let mut seed = 0x5EED_2026u64;
        let mut nx = || {
            seed = seed.wrapping_add(0x9E3779B97F4A7C15);
            let z = seed;
            K(
                ((z ^ (z >> 31)).wrapping_mul(0xBF58476D1CE4E5B9) as u128) << 64
                    | (z ^ (z >> 22)).wrapping_mul(0x94D049BB133111EB) as u128,
            )
        };
        for lp in [6usize, 9, 12] {
            let l = lp + F256_PACK_VARS;
            let g_bits: Vec<u8> = (0..(1usize << l)).map(|_| (nx().0 & 1) as u8).collect();
            let packed = pack_bits(&g_bits);
            let r: Vec<F256> = (0..l).map(|_| F256 { lo: nx(), hi: nx() }).collect();
            let v = {
                let mut acc = F256::ZERO;
                for (w, ew) in eq_table256(&r).iter().enumerate() {
                    if g_bits[w] & 1 == 1 {
                        acc = acc.add(*ew);
                    }
                }
                acc
            };
            set_rs_stream_rounds(0);
            let mut t0 = Transcript::new("rs-pin");
            let p0 = prove_ringswitch_packed(&mut t0, &packed, &r, v);
            let mut tv0 = Transcript::new("rs-pin");
            check_ringswitch(&mut tv0, &r, v, &p0).expect("materialized verify");
            for k in [1usize, 2, 3, 4] {
                set_rs_stream_rounds(k);
                let mut tk = Transcript::new("rs-pin");
                let pk = prove_ringswitch_packed(&mut tk, &packed, &r, v);
                assert_eq!(p0, pk, "lp={lp} k={k} proof differs");
                let mut tvk = Transcript::new("rs-pin");
                check_ringswitch(&mut tvk, &r, v, &pk).expect("streamed verify");
            }
        }
        set_rs_stream_rounds(usize::MAX);
    }

    fn ringswitch_completeness() {
        for &l in &[10usize, 12, 14] {
            let lp = l - F256_PACK_VARS;
            for inst in 0..50u64 {
                let mut s = (l as u64).wrapping_mul(100_003) ^ inst.wrapping_mul(7919) ^ 0x5eed;
                let g_bits = rand_bits(&mut s, 1usize << l);
                let r: Vec<F256> = (0..l).map(|_| rand_f256(&mut s)).collect();
                let v = mle_eval256(&bits_as_k(&g_bits), &r);

                let mut tp = Transcript::new("ringswitch-test");
                let proof = prove_ringswitch(&mut tp, &g_bits, &r, v);
                let mut tv = Transcript::new("ringswitch-test");
                let (pt, val) = check_ringswitch(&mut tv, &r, v, &proof)
                    .unwrap_or_else(|e| panic!("verify failed l={l} inst={inst}: {e}"));
                assert_eq!(pt.len(), lp + 1, "l={l} inst={inst}");
                // the eval claim is on the COMMITTED F128 packing (d=7 view):
                // point [gamma, rho...] over P_G's l-7 variables.
                let packed = pack_bits(&g_bits);
                assert_eq!(
                    val,
                    mle_eval256(&packed, &pt),
                    "v_eval == MLE_{{P_G}}(gamma||rho) directly, l={l} inst={inst}"
                );
            }
        }
    }

    /// (b) The critical derivation test: the 256-wide transposition-algorithm
    /// matrix recurrence equals the naive direct sum, for random points and
    /// sizes.
    #[test]
    fn transposition_matches_naive() {
        let mut s = 0xC0FFEEu64;
        for lp in 1..=8usize {
            for _ in 0..8 {
                let rho: Vec<F256> = (0..lp).map(|_| rand_f256(&mut s)).collect();
                let r_high: Vec<F256> = (0..lp).map(|_| rand_f256(&mut s)).collect();
                let fast = a_rows_transposition(&rho, &r_high);
                let naive = a_rows_naive(&rho, &r_high);
                assert_eq!(fast, naive, "lp={lp}");
            }
        }
    }

    /// The §6 derivation-note identity: honest
    /// s_u = sum_w bit_u(eq(r_high,w)) * P~_G(w), where s_u is row u of the
    /// transposed bit matrix of the s_v vector (packing basis).
    #[test]
    fn s_u_identity() {
        let mut s = 0x1234_5678_9abc_u64;
        for &l in &[10usize, 11] {
            let lp = l - F256_PACK_VARS;
            let g_bits = rand_bits(&mut s, 1usize << l);
            let r: Vec<F256> = (0..l).map(|_| rand_f256(&mut s)).collect();

            let sv = s_vector(&g_bits, &r);
            // transpose bits exactly as the verifier does
            let mut s_bits = BitMatrix256::zero();
            for vbit in 0..F256_PACK_SIZE {
                let limbs = [sv[vbit].lo.0, sv[vbit].hi.0];
                for (limb, base) in limbs.iter().zip([0usize, 128]) {
                    let mut x = *limb;
                    while x != 0 {
                        let u = base + x.trailing_zeros() as usize;
                        s_bits.rows[u][vbit / 128] |= 1u128 << (vbit % 128);
                        x &= x - 1;
                    }
                }
            }
            let pg = pack_bits256(&g_bits);
            let e = eq_table256(&r[F256_PACK_VARS..]);
            for u in 0..F256_PACK_SIZE {
                let mut rhs = F256::ZERO;
                for w in 0..(1usize << lp) {
                    let bit = if u < 128 {
                        (e[w].lo.0 >> u) & 1
                    } else {
                        (e[w].hi.0 >> (u - 128)) & 1
                    };
                    if bit == 1 {
                        rhs = rhs.add(pg[w]);
                    }
                }
                assert_eq!(
                    F256 {
                        lo: K(s_bits.rows[u][0]),
                        hi: K(s_bits.rows[u][1]),
                    },
                    rhs,
                    "l={l} u={u}"
                );
            }
        }
    }

    /// (c) Soundness probes at l = 10: sweep every byte of a serialized proof,
    /// flipping one bit; every tampered proof must be rejected.
    #[test]
    fn tamper_every_byte_rejected() {
        let l = 10usize;
        let mut s = 0xfeed_beef_cafeu64;
        let g_bits = rand_bits(&mut s, 1usize << l);
        let r: Vec<F256> = (0..l).map(|_| rand_f256(&mut s)).collect();
        let v = mle_eval256(&bits_as_k(&g_bits), &r);

        let mut tp = Transcript::new("ringswitch-test");
        let proof = prove_ringswitch(&mut tp, &g_bits, &r, v);
        let bytes = proof.to_bytes();
        assert_eq!(
            bytes.len(),
            F256_PACK_SIZE * 32 + (l - F256_PACK_VARS) * 96 + 32
        );

        // tamper v directly
        let mut tv = Transcript::new("ringswitch-test");
        assert!(check_ringswitch(&mut tv, &r, v.add(F256::ONE), &proof).is_err());

        // sweep every byte of the serialized proof
        for i in 0..bytes.len() {
            let mut b2 = bytes.clone();
            b2[i] ^= 0x01;
            let bad = RingSwitchProof::from_bytes(&b2)
                .unwrap_or_else(|| panic!("parse failed at byte {i}"));
            let mut tv = Transcript::new("ringswitch-test");
            assert!(
                check_ringswitch(&mut tv, &r, v, &bad).is_err(),
                "tampered byte {i} accepted"
            );
        }

        // wrong round-message count is rejected
        let mut trunc = proof.clone();
        trunc.rounds.pop();
        let mut tv = Transcript::new("ringswitch-test");
        assert!(check_ringswitch(&mut tv, &r, v, &trunc).is_err());
    }

    /// (d) Packing convention: pack then unpack round-trips (128- and 256-bit
    /// views), P~_G(w) packing bits are exactly G bits at positions
    /// [256w, 256w + 256), and pair_view(pack_bits(bits)) == pack_bits256(bits).
    #[test]
    fn packing_roundtrip_and_convention() {
        let mut s = 7u64;
        for &n in &[1usize, 3, 8] {
            let bits = rand_bits(&mut s, 128 * n);
            let packed = pack_bits(&bits);
            assert_eq!(packed.len(), n);
            assert_eq!(unpack_bits(&packed), bits, "round trip n={n}");
            for w in 0..n {
                let mut want = 0u128;
                for j in 0..128 {
                    if bits[128 * w + j] & 1 == 1 {
                        want |= 1u128 << j;
                    }
                }
                assert_eq!(packed[w].0, want, "P_G({w}) bit convention");
            }
        }
        let mut s2 = 0x51u64;
        for &n in &[1usize, 3, 8] {
            let bits = rand_bits(&mut s2, 256 * n);
            let packed = pack_bits256(&bits);
            assert_eq!(packed.len(), n);
            assert_eq!(unpack_bits256(&packed), bits, "F256 round trip n={n}");
            for w in 0..n {
                let (mut wl, mut wh) = (0u128, 0u128);
                for j in 0..128 {
                    if bits[256 * w + j] & 1 == 1 {
                        wl |= 1u128 << j;
                    }
                    if bits[256 * w + 128 + j] & 1 == 1 {
                        wh |= 1u128 << j;
                    }
                }
                assert_eq!((packed[w].lo.0, packed[w].hi.0), (wl, wh), "P~_G({w})");
            }
            // pair view of the committed packing == direct 256-bit packing
            assert_eq!(pair_view(&pack_bits(&bits)), packed, "pair view n={n}");
            // pair_split inverts pair_view entrywise
            assert_eq!(pair_split(&packed), pack_bits(&bits), "pair split n={n}");
        }
    }

    /// Determinism: identical inputs produce byte-identical proofs (the layers
    /// are purely sequential with fixed order; this pins it).
    #[test]
    fn proofs_are_deterministic() {
        let l = 10usize;
        let mut s = 0xd00d_cafeu64;
        let g_bits = rand_bits(&mut s, 1usize << l);
        let r: Vec<F256> = (0..l).map(|_| rand_f256(&mut s)).collect();
        let v = mle_eval256(&bits_as_k(&g_bits), &r);
        let mut p1 = Transcript::new("ringswitch-test");
        let mut p2 = Transcript::new("ringswitch-test");
        let a = prove_ringswitch(&mut p1, &g_bits, &r, v);
        let b = prove_ringswitch(&mut p2, &g_bits, &r, v);
        assert_eq!(a, b);
        assert_eq!(a.to_bytes(), b.to_bytes());
    }

    /// The SELECTION IDENTITY on real tables: for random rho,
    /// MLE_{P_G}(c || rho) == A * MLE_{P~}(rho) with (c, A) the public
    /// constants of `pair_fold_claim` — the exact bridge from the packed-view
    /// claim to the committed-table claim.
    #[test]
    fn pair_selection_identity() {
        let lp = 3usize;
        let l = lp + F256_PACK_VARS;
        let mut s = 0x99u64;
        for _ in 0..25 {
            let g_bits = rand_bits(&mut s, 1usize << l);
            let packed = pack_bits(&g_bits);
            let ptilde = pack_bits256(&g_bits);
            let rho: Vec<F256> = (0..lp).map(|_| rand_f256(&mut s)).collect();
            let vstar = mpoly::fold_table256(&ptilde, &rho);
            let (pt, val) = pair_fold_claim(&rho, vstar);
            assert_eq!(pt.len(), l - PACK_VARS, "eval point spans P_G's variables");
            assert_eq!(pt.len(), lp + 1);
            assert_eq!(val, mle_eval256(&packed, &pt), "selection identity");
        }
    }
}
