//! mpcs::mosaic — MosaicPCS layout, free lift and batching (docs/pcs-design.md §7,
//! Magnetar paper §5.2, Eq. 4).
//!
//! Layout: components p_i: {0,1}^{l_i} -> GF(2); l = max l_i (optionally padded,
//! `with_log_len`); Boolean suffixes s_i in {0,1}^{l - l_i} with pairwise disjoint
//! subcubes {x || s_i}. Following the repo-wide LSB-first `||` convention (§6
//! packs G(u || w) with u = idx mod 128 = the LOW bits), x || s_i has x on the
//! low l_i variables and the suffix on the high l - l_i variables, so component
//! i occupies the contiguous index block [s_i << l_i, (s_i + 1) << l_i) of G's
//! table. G(x || s_i) = p_i(x); zero outside (enforced by the build: fill zeros,
//! then place components).
//!
//! Disjointness ("that exact condition", one suffix a suffix-compatible
//! extension of the other): s_a with |s_a| >= |s_b| (the SMALLER component,
//! longer suffix) overlaps s_b iff the extension end of s_a equals s_b — with
//! suffixes stored as integers whose bit k is variable l_i + k, this is
//! s_a >> (|s_a| - |s_b|) == s_b (equal lengths: equality). The property test
//! `overlap_predicate_matches_block_intersection` validates the predicate
//! against literal range intersection of the blocks.
//!
//! Free lift (Eq. 4): phat_i(r_i) = v_i lifts to Ghat(r_i || s_i) = v_i — the
//! verifier just appends the public suffix to the point.
//!
//! Batching: claims Ghat(r_i || s_i) = v_i; alpha_i challenges (dom
//! MOSAIC); degree-2 sum-check over l rounds of
//!     sum_x h(x) * Ghat(x) = sum_i alpha_i * v_i,
//! h(x) = sum_i alpha_i * eq(r_i || s_i, x), built in O(Nc * 2^l) by both sides
//! (verifier-evaluable); terminal claim Ghat(r_G) = v_G at the round challenges
//! r_G, then ring switching (§6) reduces to a claim on P_G.
//!
//! Transcript protocol (order pinned; caller absorbs the statement — the claims
//! (i, r_i, v_i) — before entering): alpha_i per claim in order
//! (challenge_field256); then per round: absorb the 3 round coefficients (one
//! blob of 3 canonical F256), draw the F256 challenge. v_G is NOT absorbed
//! here; it is bound downstream through the ring-switch s-vector check.
//!
//! Determinism: sequential, fixed order everywhere.

use mfield::tower256::F256;
use mhash::{dom, Transcript};
#[cfg(test)]
use mpoly::mle_bind_all256;
#[cfg(test)]
use mpoly::mle_eval256;
use mpoly::{eq_points256, eq_table256};

use crate::ringswitch::poly2_eval;

mod packed_prefix;
use packed_prefix::{PackedPrefix, WORD_VARIABLES};

/// Suffix-registry layout over one l-variable cube.
#[derive(Clone, Debug)]
pub struct MosaicLayout {
    log_lens: Vec<usize>,
    l: usize,
    suffixes: Vec<u64>,
}

impl MosaicLayout {
    /// l = max l_i, padded upward as needed (the design's "+pad"): with l equal
    /// to max l_i the largest component's suffix is empty, i.e. it occupies the
    /// whole cube and nothing else fits, so l is increased until the greedy
    /// assignment succeeds. `with_log_len` pins l explicitly instead.
    pub fn new(components: &[usize]) -> Result<Self, String> {
        let maxl = components
            .iter()
            .copied()
            .max()
            .ok_or_else(|| "mosaic: no components".to_string())?;
        let mut l = maxl;
        loop {
            match Self::with_log_len(components, l) {
                Ok(lay) => return Ok(lay),
                Err(e) => {
                    // keep padding only while it can possibly help
                    if l < 62 && !e.starts_with("mosaic: component log-len") {
                        l += 1;
                    } else {
                        return Err(e);
                    }
                }
            }
        }
    }

    /// Explicit l (>= max l_i); the design's "+pad" variant, used when callers
    /// want headroom (e.g. to keep every component strictly inside the cube).
    pub fn with_log_len(components: &[usize], l: usize) -> Result<Self, String> {
        if components.is_empty() {
            return Err("mosaic: no components".to_string());
        }
        if l == 0 || l >= 63 {
            return Err(format!("mosaic: l = {l} out of supported range"));
        }
        let mut log_lens = Vec::with_capacity(components.len());
        for &li in components {
            if li > l {
                return Err(format!("mosaic: component log-len {li} exceeds l = {l}"));
            }
            log_lens.push(li);
        }
        let total: u128 = log_lens.iter().map(|&li| 1u128 << li).sum();
        if total > (1u128 << l) {
            return Err("mosaic: components exceed table capacity".to_string());
        }

        // Greedy suffix assignment: decreasing l_i, ties by input order; canonical
        // Boolean suffixes (first free in increasing order).
        //
        // [verify-time] First-free by interval merging, not enumeration: a
        // candidate c for a block of suffix length sl conflicts with an
        // assigned (s2, sl2) iff c lands in [s2<<(sl-sl2), (s2+1)<<(sl-sl2))
        // (sl >= sl2) or c == s2>>(sl2-sl) (sl < sl2) — the same predicate as
        // suffix_subcubes_overlap, so the smallest conflict-free c is the
        // first integer gap of the merged conflict set. This replaces the
        // old `for c in 0..(1<<sl)` scan, which was O(2^{l - l_i}) per
        // component — ~O(2^l) across a nearly-full registry (seconds at the
        // T=2^20 mosaic) — with O(n log n) per component, byte-identical
        // placements (pinned by first_free_matches_brute_force).
        let n = log_lens.len();
        let mut order: Vec<usize> = (0..n).collect();
        order.sort_by(|&x, &y| log_lens[y].cmp(&log_lens[x]).then(x.cmp(&y)));
        let mut suffixes = vec![0u64; n];
        let mut assigned: Vec<(u64, usize)> = Vec::with_capacity(n);
        for &i in &order {
            let slen = l - log_lens[i];
            // Conflict set as integer intervals over candidates [0, 2^slen):
            // sl >= sl2: the whole dilation [s2<<(sl-sl2), (s2+1)<<(sl-sl2));
            // sl < sl2: the single candidate s2>>(sl2-sl).
            let mut ivs: Vec<(u64, u64)> = Vec::with_capacity(assigned.len());
            for &(s2, slen2) in &assigned {
                if slen >= slen2 {
                    let lo = s2 << (slen - slen2);
                    ivs.push((lo, lo + (1u64 << (slen - slen2))));
                } else {
                    let p = s2 >> (slen2 - slen);
                    ivs.push((p, p + 1));
                }
            }
            ivs.sort_unstable();
            let mut c: u64 = 0;
            let mut chosen: Option<u64> = None;
            for &(lo, hi) in &ivs {
                if c < lo {
                    chosen = Some(c);
                    break;
                }
                if hi > c {
                    c = hi;
                }
            }
            let c = chosen.unwrap_or(c);
            if c >= (1u64 << slen) {
                return Err(format!(
                    "mosaic: no free suffix for component {i} (log-len {})",
                    log_lens[i]
                ));
            }
            suffixes[i] = c;
            assigned.push((c, slen));
        }

        // Production disjointness check, O(Nc^2), on the final registry.
        for i in 0..n {
            for j in (i + 1)..n {
                if suffix_subcubes_overlap(
                    suffixes[i],
                    l - log_lens[i],
                    suffixes[j],
                    l - log_lens[j],
                ) {
                    return Err(format!(
                        "mosaic: subcubes of components {i} and {j} overlap"
                    ));
                }
            }
        }
        Ok(MosaicLayout {
            log_lens,
            l,
            suffixes,
        })
    }

    pub fn l(&self) -> usize {
        self.l
    }

    pub fn n_components(&self) -> usize {
        self.log_lens.len()
    }

    pub fn log_len(&self, i: usize) -> usize {
        self.log_lens[i]
    }

    pub fn suffix(&self, i: usize) -> u64 {
        self.suffixes[i]
    }

    pub fn suffix_len(&self, i: usize) -> usize {
        self.l - self.log_lens[i]
    }

    /// First index of component i's contiguous block in G's table.
    pub fn block_start(&self, i: usize) -> usize {
        (self.suffixes[i] as usize) << self.log_lens[i]
    }
}

/// Do the subcubes {x || s_a} and {y || s_b} overlap? The task's condition, in
/// the block geometry above: with |s_a| >= |s_b| (component a the smaller one),
/// they overlap iff the extension end of s_a equals s_b — stored as integers
/// (bit k of the suffix = variable l_comp + k, bit 0 adjacent to x) this is
/// s_a >> (len_a - len_b) == s_b; equivalently component b's block contains
/// component a's block iff the suffix of b extended by len_a - len_b low bits
/// gives the suffix of a. Equal lengths: overlap iff equal.
pub fn suffix_subcubes_overlap(s_a: u64, len_a: usize, s_b: u64, len_b: usize) -> bool {
    if len_a >= len_b {
        (s_a >> (len_a - len_b)) == s_b
    } else {
        (s_b >> (len_b - len_a)) == s_a
    }
}

/// Build G's bit table: zeros outside the components, p_i placed at component
/// i's block. Placement matches the registry exactly.
pub fn build_g(layout: &MosaicLayout, components: &[&[u8]]) -> Vec<u8> {
    assert_eq!(components.len(), layout.n_components());
    let mut g = vec![0u8; 1usize << layout.l()];
    for (i, p) in components.iter().enumerate() {
        let want = 1usize << layout.log_len(i);
        assert_eq!(p.len(), want, "component {i} size mismatch");
        let start = layout.block_start(i);
        g[start..start + want].copy_from_slice(p);
    }
    g
}

/// Free lift (Eq. 4): r = r_i || s_i, with r_i on the low l_i variables and the
/// Boolean suffix on the high variables; Ghat(r) = phat_i(r_i). Points are
/// F256 (D6 challenge field).
pub fn lift_claim(layout: &MosaicLayout, i: usize, r_i: &[F256]) -> Vec<F256> {
    assert_eq!(r_i.len(), layout.log_len(i), "component {i} point size");
    let sfx = layout.suffix(i);
    let mut r = Vec::with_capacity(layout.l());
    r.extend_from_slice(r_i);
    for k in 0..layout.suffix_len(i) {
        r.push(F256 {
            lo: mfield::K(((sfx >> k) & 1) as u128),
            hi: mfield::K::ZERO,
        });
    }
    r
}

/// h(x) = sum_i alpha_i * eq(r_i || s_i, x) over {0,1}^l. The suffix s_i is
/// Boolean, so eq(s_i, x_high) is the delta at s_i: h places
/// alpha_i * eq(r_i, .) into component i's block — O(2^{l_i}) per claim, not
/// O(2^l). Values are identical to the streamed form (same function).
///
/// Parallel over COMPONENTS (disjoint blocks): claims grouped by component
/// in claim order, one worker batch per group of blocks, += sequenced
/// within each block — bit-identical to the serial fill for any thread
/// count (writes never cross block boundaries; field addition is XOR).
/// REFERENCE materialized path (see `fill_h_block`).
#[allow(dead_code)]
fn h_table(
    layout: &MosaicLayout,
    claims: &[(usize, Vec<F256>, F256)],
    alphas: &[F256],
) -> Vec<F256> {
    crate::commit::batch_rmark("batch:h alloc");
    let mut h = vec![F256::ZERO; 1usize << layout.l()];
    crate::commit::batch_rmark("batch:h zeroed");
    // claim indices grouped by component, preserving claim order
    let mut by_comp: Vec<Vec<usize>> = vec![Vec::new(); layout.n_components()];
    for (ci, (i, _, _)) in claims.iter().enumerate() {
        by_comp[*i].push(ci);
    }
    // (component, ordered claim indices) for non-empty groups, blocks
    // sorted by start position so the mutable views split disjointly
    let mut groups: Vec<(usize, Vec<usize>)> = by_comp
        .into_iter()
        .enumerate()
        .filter(|(_, g)| !g.is_empty())
        .collect();
    groups.sort_by_key(|(comp, _)| layout.block_start(*comp));
    if groups.is_empty() {
        return h;
    }
    // split h into one mutable view per component block (safe std:
    // successive split_at_mut over sorted disjoint ranges)
    let mut views: Vec<&mut [F256]> = Vec::with_capacity(groups.len());
    let mut rest: &mut [F256] = h.as_mut_slice();
    let mut cursor = 0usize;
    for (comp, _) in &groups {
        let start = layout.block_start(*comp);
        let len: usize = 1usize << layout.log_len(*comp);
        debug_assert!(start >= cursor, "blocks must be sorted and disjoint");
        let (_, r2) = rest.split_at_mut(start - cursor);
        let (blk, r3) = r2.split_at_mut(len);
        views.push(blk);
        rest = r3;
        cursor = start + len;
    }
    // batch the groups over the worker threads (fixed boundaries)
    let threads = crate::commit::worker_count_pub(views.len());
    let batch = views.len().div_ceil(threads).max(1);
    std::thread::scope(|s| {
        for (bi, vbatch) in views.chunks_mut(batch).enumerate() {
            let groups_batch: Vec<&(usize, Vec<usize>)> = groups
                [bi * batch..((bi + 1) * batch).min(groups.len())]
                .iter()
                .collect();
            s.spawn(move || {
                for (view, g) in vbatch.iter_mut().zip(groups_batch.iter()) {
                    fill_h_block(view, layout, claims, alphas, g);
                }
            });
        }
    });
    crate::commit::batch_rmark("batch:h filled");
    h
}

/// Fill ONE component block: the ordered XOR of its claims' alpha_i * eq
/// tables (identical values to the serial claim loop for that block).
///
/// REFERENCE materialized path: no longer used by `prove_batch` (which runs
/// the memory-bounded `blockwise_batch`); kept as the bit-identity oracle for
/// `blockwise_matches_materialized` and the h(r_G) equivalence check in
/// `batch_roundtrip_and_tamper`.
#[allow(dead_code)]
fn fill_h_block(
    view: &mut [F256],
    layout: &MosaicLayout,
    claims: &[(usize, Vec<F256>, F256)],
    alphas: &[F256],
    group: &(usize, Vec<usize>),
) {
    let (comp, cis) = group;
    debug_assert_eq!(view.len(), 1usize << layout.log_len(*comp));
    for &ci in cis.iter() {
        let (_, r_i, _) = &claims[ci];
        let a = alphas[ci];
        let e = eq_table256(r_i);
        if a == F256::ONE {
            for (hj, ej) in view.iter_mut().zip(e.iter()) {
                *hj = hj.add(*ej);
            }
        } else {
            for (hj, ej) in view.iter_mut().zip(e.iter()) {
                *hj = hj.add(a.mul(*ej));
            }
        }
    }
}

fn validate_claims(
    layout: &MosaicLayout,
    claims: &[(usize, Vec<F256>, F256)],
) -> Result<(), String> {
    for (ci, &(i, ref r_i, _)) in claims.iter().enumerate() {
        if i >= layout.n_components() {
            return Err(format!("mosaic batch: claim {ci} references component {i}"));
        }
        if r_i.len() != layout.log_len(i) {
            return Err(format!(
                "mosaic batch: claim {ci} point has {} variables, component {i} has {}",
                r_i.len(),
                layout.log_len(i)
            ));
        }
    }
    Ok(())
}

// ---------------- blockwise (memory-bounded) batch sum-check ----------------
//
// The degree-2 sum-check of sum_x h(x)*Ghat(x) run WITHOUT materializing h or
// any full-cube table. Both sides decompose over the layout's disjoint
// component blocks, and h is kept in closed form per claim:
//
//   h_m,k(w) = R_m(k) * eq(p_m[k..], w_rem)   with the FULL claim point
//   p_m = (r_m, suffix bits of m's component), restricted to w inside m's
//   (compressed) component block, where
//   R_m(k) = alpha_m * prod_{j<k} (1 + p_m[j] + c_j)   (char 2: eq(a,b) =
//   1+a+b, so binding eq at challenge c scales by exactly this factor).
//
// Ghat is kept as per-component bound tables (round 0/1 straight off the
// shared bit table, from round 2 one Vec<F256> per still-active component,
// total sum_i 2^{l_i-k} entries — halving every round). When a component's
// table exhausts to a single entry its scalar is FOLDED into whichever
// surviving table covers its (compressed) position — or into a small sparse
// `ext` list in the zero gap. Folding is exact: binding a table with a value
// xored in at position p moves that value to p>>1 scaled by (1 + (p&1) + r),
// which is precisely the scalar's own dense-bind update, so the folded
// tables are always the DENSE bound-G table restricted to the blocks.
//
// Round messages are XORs of per-(component, claim) partial sums, each
// computed with the same value formulas as the materialized engine
// (`sumcheck2_prove_bits_a` over `h_table`), so every coefficient, challenge
// and the terminal v_G are bit-identical to it (pinned by
// `blockwise_matches_materialized`).

/// Factorized eq: E(j) = eq(point, j) as lo[j & mask] * hi[j >> t] (small
/// points keep a single table). Memory 2^ceil(m/2) entries instead of 2^m.
struct EqFac {
    lo: Vec<F256>,
    hi: Vec<F256>,
    t: usize,
}

impl EqFac {
    fn new(point: &[F256]) -> EqFac {
        let m = point.len();
        if m <= 14 {
            return EqFac {
                lo: eq_table256(point),
                hi: vec![F256::ONE],
                t: m,
            };
        }
        let t = m / 2;
        EqFac {
            lo: eq_table256(&point[..t]),
            hi: eq_table256(&point[t..]),
            t,
        }
    }

    #[inline]
    fn at(&self, j: usize) -> F256 {
        if self.hi.len() == 1 {
            self.lo[j]
        } else {
            self.lo[j & ((1usize << self.t) - 1)].mul(self.hi[j >> self.t])
        }
    }
}

/// bind of a {0,1} pair given as bits (mask form, no field mul on the bit
/// side): f(g0, g1; r) = g0 + (g1 + g0)*r.
#[inline]
fn bind2_bits(g0: u8, g1: u8, r: &F256) -> F256 {
    let a0 = (g0 & 1) as u128;
    let d = a0 ^ (g1 & 1) as u128;
    let m = 0u128.wrapping_sub(d);
    F256 {
        lo: mfield::K(a0 ^ (m & r.lo.0)),
        hi: mfield::K(m & r.hi.0),
    }
}

#[inline]
fn bit_f256(b: u64) -> F256 {
    F256 {
        lo: mfield::K((b & 1) as u128),
        hi: mfield::K::ZERO,
    }
}

/// Sparse dense-gap values: (position in the current compressed index space,
/// value). Positions halve (and values rescale) every round.
#[derive(Clone, Debug)]
struct ExtVal {
    pos: usize,
    val: F256,
}

/// [batch-bitplane] Largest bound-variable count served by the bit-plane
/// vectors (2^12 F256 = 128 KiB per claim); claims whose pre-materialization
/// round count exceeds it keep the per-round bit passes.
const BITPLANE_MAX_VARS: usize = 12;

/// [batch-bitplane] Per-claim bit-plane vectors for the rounds before the
/// materialization round. For claim m on component i with l_i >= 7 let
/// kb = min(k_mat, l_i) and split the component-local index x = (p, w) into
/// the low kb variables p and the high l_i - kb variables w. The vector
///     B_m[p] = sum_w eq(r_m[kb..], w) * G(base_i + (w << kb) + p)
/// is the multilinear extension of bit-plane p at the claim's high
/// coordinates. One pass over the component's packed words computes it
/// (per set bit: one 32-byte XOR into the plane's accumulator; the eq
/// weight is factorized lo x hi exactly as `EqFac`, with the hi factor
/// applied once per block of 2^t high values). For every round k < kb the
/// pair sums the batch needs for this claim,
///     t_s = sum_{x>k} eq(r_m[k+1..], x) * G_k(c_0..c_{k-1}, s, x),  s in {0,1},
/// depend on G only through B_m bound at c_0..c_{k-1}:
///     t_s = sum_q eq(r_m[k+1..kb], q) * Bk_m[2q + s],
/// by multilinearity of G in the low variables. The round polynomials are
/// the same field elements as the bit-pass form (an exact identity; char-2
/// sums reorder freely), so the transcript is unchanged; the work drops from
/// one pass over the component's bits per claim per round to one pass per
/// claim. Returns None for claims that keep the bit-pass path (l_i < 7 or
/// kb > BITPLANE_MAX_VARS). XOR accumulation is order-free, so the result
/// is identical for any thread count.
fn bitplane_vectors(
    layout: &MosaicLayout,
    g: &[mfield::K],
    claims: &[(usize, Vec<F256>, F256)],
    k_mat: usize,
) -> Vec<Option<Vec<F256>>> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    struct Plan {
        kb: usize,
        ef: EqFac,
        base_word: usize,
        words: usize,
        block_words: usize,
    }
    const CHUNK_WORDS: usize = 1 << 13;
    let mut plans: Vec<Option<Plan>> = Vec::with_capacity(claims.len());
    let mut items: Vec<(usize, usize, usize)> = Vec::new();
    let mut kb_max = 0usize;
    for (m, &(i, ref pt, _)) in claims.iter().enumerate() {
        let li = layout.log_len(i);
        let kb = k_mat.min(li);
        if li < WORD_VARIABLES || kb > BITPLANE_MAX_VARS {
            plans.push(None);
            continue;
        }
        debug_assert_eq!(pt.len(), li);
        debug_assert_eq!(layout.block_start(i) % 128, 0);
        let ef = EqFac::new(&pt[kb..li]);
        let words = 1usize << (li - 7);
        // Without a hi factor every chunk merges into B by XOR alone, so
        // chunks need no block alignment; with one, a chunk holds whole
        // blocks of 2^t high values (2^(t + kb - 7) words).
        let block_words = if ef.hi.len() == 1 {
            words.min(CHUNK_WORDS)
        } else {
            1usize << (ef.t + kb - 7)
        };
        let item_words = block_words.max(CHUNK_WORDS).min(words);
        debug_assert_eq!(item_words % block_words.min(item_words), 0);
        let mut w0 = 0usize;
        while w0 < words {
            let w1 = (w0 + item_words).min(words);
            items.push((m, w0, w1));
            w0 = w1;
        }
        kb_max = kb_max.max(kb);
        plans.push(Some(Plan {
            kb,
            ef,
            base_word: layout.block_start(i) >> 7,
            words,
            block_words,
        }));
    }
    let out: Vec<Option<Mutex<Vec<F256>>>> = plans
        .iter()
        .map(|p| p.as_ref().map(|p| Mutex::new(vec![F256::ZERO; 1usize << p.kb])))
        .collect();
    if !items.is_empty() {
        let next = AtomicUsize::new(0);
        let threads = crate::commit::worker_count_pub(items.len());
        std::thread::scope(|sc| {
            for _ in 0..threads {
                let (items, plans, out, next) = (&items, &plans, &out, &next);
                sc.spawn(move || {
                    let n_max = 1usize << kb_max;
                    let mut acc = vec![F256::ZERO; n_max];
                    let mut bloc = vec![F256::ZERO; n_max];
                    loop {
                        let it = next.fetch_add(1, Ordering::Relaxed);
                        if it >= items.len() {
                            break;
                        }
                        let (m, w0, w1) = items[it];
                        let plan = plans[m].as_ref().expect("planned claim");
                        let n = 1usize << plan.kb;
                        let shift = plan.kb - 7;
                        let sub_mask = (1usize << shift) - 1;
                        let lo = &plan.ef.lo;
                        let lo_mask = lo.len() - 1;
                        bloc[..n].fill(F256::ZERO);
                        if plan.ef.hi.len() == 1 {
                            for u in w0..w1 {
                                let mut word = g[plan.base_word + u].0;
                                if word == 0 {
                                    continue;
                                }
                                let e = lo[u >> shift];
                                let pb = (u & sub_mask) << 7;
                                while word != 0 {
                                    let b = word.trailing_zeros() as usize;
                                    word &= word - 1;
                                    bloc[pb | b] = bloc[pb | b].add(e);
                                }
                            }
                        } else {
                            debug_assert_eq!(w0 % plan.block_words, 0);
                            let mut bs = w0;
                            while bs < w1 {
                                let be = (bs + plan.block_words).min(w1);
                                acc[..n].fill(F256::ZERO);
                                for u in bs..be {
                                    let mut word = g[plan.base_word + u].0;
                                    if word == 0 {
                                        continue;
                                    }
                                    let e = lo[(u >> shift) & lo_mask];
                                    let pb = (u & sub_mask) << 7;
                                    while word != 0 {
                                        let b = word.trailing_zeros() as usize;
                                        word &= word - 1;
                                        acc[pb | b] = acc[pb | b].add(e);
                                    }
                                }
                                let hv = plan.ef.hi[(bs >> shift) >> plan.ef.t];
                                for p in 0..n {
                                    if acc[p] != F256::ZERO {
                                        bloc[p] = bloc[p].add(hv.mul(acc[p]));
                                    }
                                }
                                bs = be;
                            }
                        }
                        let _ = plan.words;
                        let mut dst = out[m].as_ref().expect("planned claim").lock().unwrap();
                        for p in 0..n {
                            dst[p] = dst[p].add(bloc[p]);
                        }
                    }
                });
            }
        });
    }
    out.into_iter()
        .map(|o| o.map(|mx| mx.into_inner().unwrap()))
        .collect()
}

/// [batch-merged-h] out[x] += scale * eq(point, x) for every x in
/// {0,1}^{point.len()}, chunk-parallel with the lo x hi factorization of eq
/// (one multiplication per entry). Used to merge every claim of a component
/// into its dense bound h table at the materialization round.
fn add_scaled_eq_into(out: &mut [F256], point: &[F256], scale: F256) {
    let n = point.len();
    debug_assert_eq!(out.len(), 1usize << n);
    let t = n.min(12);
    let lo = eq_table256(&point[..t]);
    let mut hi = eq_table256(&point[t..]);
    for h in hi.iter_mut() {
        *h = h.mul(scale);
    }
    let mask = lo.len() - 1;
    crate::commit::for_each_chunk_mut_parallel(out, |start, _end, slot| {
        for (x, o) in (start..).zip(slot.iter_mut()) {
            *o = o.add(lo[x & mask].mul(hi[x >> t]));
        }
    });
}

fn blockwise_batch(
    t: &mut Transcript,
    dom_tag: u32,
    layout: &MosaicLayout,
    g: &[mfield::K],
    claims: &[(usize, Vec<F256>, F256)],
    alphas: &[F256],
    tab_cap_log: usize,
) -> (Vec<[F256; 3]>, Vec<F256>, F256) {
    // [scale-memory] packed reads: g holds the committed bits 128-per-K;
    // gb(i) == the old byte table's g_bits[i] & 1, bit for bit.
    let gb = |i: usize| crate::ringswitch::pbit(g, i);
    use std::sync::Mutex;

    let l = layout.l();
    let ncomp = layout.n_components();
    let log_len = |i: usize| layout.log_len(i);
    let suffix = |i: usize| layout.suffix(i);
    let base = |i: usize| layout.block_start(i);

    // claims grouped by component (claim order preserved)
    let mut by_comp: Vec<Vec<usize>> = vec![Vec::new(); ncomp];
    for (ci, &(i, _, _)) in claims.iter().enumerate() {
        by_comp[i].push(ci);
    }
    // per-claim running scalar R_m(k) = alpha_m * prod_{j<k}(1 + p_m[j] + c_j)
    let mut rscal: Vec<F256> = alphas.to_vec();
    // per-component bound tables from round 2 on: Some(T) iff log_len(i) > k
    // and k >= 2 (rounds 0/1 read g_bits directly).
    let mut tabs: Vec<Option<Vec<F256>>> = vec![None; ncomp];
    // [batch-merged-h] per-component dense h tables from the materialization
    // round on: H_i(x) = sum_{m on i} R_m(k) eq(r_m[k..], x), so the
    // bound-table rounds cost per component, not per claim.
    let mut htabs: Vec<Option<Vec<F256>>> = vec![None; ncomp];
    // exhausted-component scalars living outside every active table
    let mut ext: Vec<ExtVal> = Vec::new();

    let ext_insert = |ext: &mut Vec<ExtVal>, pos: usize, val: F256| {
        if val == F256::ZERO {
            return;
        }
        for e in ext.iter_mut() {
            if e.pos == pos {
                e.val = e.val.add(val);
                return;
            }
        }
        ext.push(ExtVal { pos, val });
    };
    // components of log-len 0 are exhausted from the start
    for i in 0..ncomp {
        if log_len(i) == 0 {
            let g = bit_f256(gb(base(i)) as u64);
            ext_insert(&mut ext, suffix(i) as usize, g);
        }
    }

    // dense bound-G lookup at round k (used by the exhausted-h terms; active
    // blocks cover disjoint compressed ranges, so at most one table matches).
    // Before the materialization round k_mat the covering table does not
    // exist yet: the bound value is recomputed from the source bits (a
    // 2^k-term XOR of eq(p, chals[0..k]) — identical value by the bind
    // definition).
    let query_dense = |k: usize,
                       w: usize,
                       tabs: &Vec<Option<Vec<F256>>>,
                       ext: &Vec<ExtVal>,
                       c0: F256,
                       eqk: &[F256]|
     -> F256 {
        let mut v = F256::ZERO;
        for i in 0..ncomp {
            if log_len(i) > k {
                let b = (suffix(i) << (log_len(i) - k)) as usize;
                let len = 1usize << (log_len(i) - k);
                if w >= b && w < b + len {
                    v = match k {
                        0 => bit_f256(gb(w) as u64),
                        1 => bind2_bits(gb(2 * w), gb(2 * w + 1), &c0),
                        _ => match tabs[i].as_ref() {
                            Some(tab) => tab[w - b],
                            None => {
                                let rel = w - b;
                                let bi = base(i);
                                let mut acc = F256::ZERO;
                                for p in 0..(1usize << k) {
                                    if gb(bi + (rel << k) + p) & 1 == 1 {
                                        acc = acc.add(eqk[p]);
                                    }
                                }
                                acc
                            }
                        },
                    };
                    break;
                }
            }
        }
        for e in ext.iter() {
            if e.pos == w {
                v = v.add(e.val);
            }
        }
        v
    };

    let mut msgs: Vec<[F256; 3]> = Vec::with_capacity(l);
    let mut chals: Vec<F256> = Vec::with_capacity(l);

    // [scale-memory] tab materialization round: per-component bound-G tables
    // first exist at round k_mat (bound at chals[0..k_mat]); their total is
    // <= 2^(l-k_mat) entries, so k_mat = l - tab_cap_log caps them at
    // 2^tab_cap_log * 32 B. Rounds 2..k_mat STREAM the pair sums straight
    // off the shared bit table (bound value at compressed position x =
    // XOR of eq(p, chals[0..k]) over set source bits (x<<k)|p) — same sums
    // as the tab path in a different order, char-2 addition, byte-identical
    // round messages. k_mat == 2 reproduces the old eager behavior.
    // Preserve native-word Boolean fibers through their first seven variables
    // before lifting the remaining table to E. Early expansion after two/four
    // binds would store 32 bytes per scalar while the source fiber still fits
    // in a packed K word. This construction boundary reduces dense state by
    // up to 32x; the transcript and all round polynomials are unchanged.
    let k_mat = WORD_VARIABLES.max(l.saturating_sub(tab_cap_log)).min(l);
    assert!(k_mat <= 22, "eq-side table 2^k_mat too large (l={l})");
    // [batch-bitplane] one pass per claim replaces the per-round bit passes
    // of rounds k < kb(i) = min(k_mat, l_i) (see `bitplane_vectors`).
    crate::commit::batch_rmark("batch:bitplanes start");
    let mut bplanes: Vec<Option<Vec<F256>>> = bitplane_vectors(layout, g, claims, k_mat);
    crate::commit::batch_rmark("batch:bitplanes done");
    let kb_of = |i: usize| k_mat.min(log_len(i));

    // Pair-range parallel splitter: scoped threads over ceil(n/thr) chunks
    // with per-worker local accumulators combined by XOR (order-free,
    // byte-identical for any thread count — same policy as the encode
    // stages). Unlike commit::for_each_chunk_parallel this has no
    // small-count inline guard: the batch's work list is a few hundred
    // sub-chunks of heavy work, which MUST split.
    let par_pairs = |nsub: usize, f: &(dyn Fn(usize, usize, &mut [F256; 3]) + Sync)| -> [F256; 3] {
        let threads = crate::commit::worker_count_pub(nsub);
        if threads <= 1 || nsub == 0 {
            let mut local = [F256::ZERO, F256::ZERO, F256::ZERO];
            if nsub > 0 {
                f(0, nsub, &mut local);
            }
            return local;
        }
        let chunk = nsub.div_ceil(threads);
        let ranges: Vec<(usize, usize)> = (0..threads)
            .map(|t| (t * chunk, ((t + 1) * chunk).min(nsub)))
            .filter(|&(s, e)| s < e)
            .collect();
        let mut results: Vec<[F256; 3]> = vec![[F256::ZERO; 3]; ranges.len()];
        std::thread::scope(|s| {
            for ((&(st, en), res)) in ranges.iter().zip(results.iter_mut()) {
                let f = f;
                s.spawn(move || f(st, en, res));
            }
        });
        let mut total = [F256::ZERO, F256::ZERO, F256::ZERO];
        for r in &results {
            for z in 0..3 {
                total[z] = total[z].add(r[z]);
            }
        }
        total
    };
    // work granularity: sub-chunks of (component, claim) pair ranges
    const PAIR_CHUNK: usize = 1 << 19;

    for k in 0..l {
        let rt0 = crate::commit::batch_round_t0();
        crate::commit::batch_rmark(&format!("bw:r{k} start"));
        // eq over the already-bound source-bit patterns p < 2^k (the
        // streaming rounds' second factor; empty when tabs cover round k).
        let eqk: Vec<F256> = if k >= 2 && k < k_mat {
            eq_table256(&chals[..k])
        } else {
            Vec::new()
        };
        // ---- round message: c = [c0, c1, c2] ----
        let c0v = chals.first().copied().unwrap_or(F256::ZERO);
        let mut c = if k >= k_mat {
            // [batch-merged-h] two-table degree-2 round over the active
            // components: p(X) = sum_j A_j(X) B_j(X) with A_j from the bound
            // G table and B_j from the merged h table; coefficients
            // c0 = sum a0 b0, c2 = sum (a0+a1)(b0+b1), c1 = c0 + c2 + sum a1 b1.
            // Every active component has both tables here: a component with
            // l_i > k >= k_mat materialized at k_mat.
            let mut subs: Vec<(usize, usize, usize)> = Vec::new();
            for i in 0..ncomp {
                if log_len(i) > k {
                    let npairs = 1usize << (log_len(i) - k - 1);
                    let mut j0 = 0usize;
                    while j0 < npairs {
                        let j1 = (j0 + PAIR_CHUNK).min(npairs);
                        subs.push((i, j0, j1));
                        j0 = j1;
                    }
                }
            }
            let nsub = subs.len();
            let tot = par_pairs(nsub, &|s, e, local| {
                for wi in s..e {
                    let (i, jstart, jend) = subs[wi];
                    let tab = tabs[i].as_ref().expect("active table");
                    let ht = htabs[i].as_ref().expect("active h table");
                    debug_assert_eq!(tab.len(), ht.len());
                    let (mut s00, mut s11, mut s22) = ((0u128, 0u128), (0u128, 0u128), (0u128, 0u128));
                    for j in jstart..jend {
                        let a0 = tab[2 * j];
                        let a1 = tab[2 * j + 1];
                        let b0 = ht[2 * j];
                        let b1 = ht[2 * j + 1];
                        let p0 = a0.mul(b0);
                        let p1 = a1.mul(b1);
                        let p2 = a0.add(a1).mul(b0.add(b1));
                        s00.0 ^= p0.lo.0;
                        s00.1 ^= p0.hi.0;
                        s11.0 ^= p1.lo.0;
                        s11.1 ^= p1.hi.0;
                        s22.0 ^= p2.lo.0;
                        s22.1 ^= p2.hi.0;
                    }
                    local[0] = local[0].add(F256 { lo: mfield::K(s00.0), hi: mfield::K(s00.1) });
                    local[1] = local[1].add(F256 { lo: mfield::K(s11.0), hi: mfield::K(s11.1) });
                    local[2] = local[2].add(F256 { lo: mfield::K(s22.0), hi: mfield::K(s22.1) });
                }
            });
            [tot[0], tot[0].add(tot[1]).add(tot[2]), tot[2]]
        } else {
            // [rate-2e18] per-claim eq factors built ONCE per round and
            // shared immutably across workers: the old per-work-item
            // EqFac::new re-derived 2^t + 2^(m-t) muls per sub-chunk —
            // redundant megaseconds at the 274-claim scale point.
            let efs: Vec<EqFac> = claims
                .iter()
                .map(|&(i, ref pt, _)| {
                    let cut = (k + 1).min(pt.len());
                    EqFac::new(&pt[cut..])
                })
                .collect();
            // sub-chunked (component, claim, j0, j1) work items over ACTIVE
            // components' claims, largest-first for load balance.
            let mut subs: Vec<(usize, usize, usize, usize)> = Vec::new();
            for i in 0..ncomp {
                if log_len(i) > k {
                    let npairs = 1usize << (log_len(i) - k - 1);
                    for &m in &by_comp[i] {
                        if bplanes[m].is_some() && k < kb_of(i) {
                            continue; // closed form from the bit-plane vector below
                        }
                        let mut j0 = 0usize;
                        while j0 < npairs {
                            let j1 = (j0 + PAIR_CHUNK).min(npairs);
                            subs.push((i, m, j0, j1));
                            j0 = j1;
                        }
                    }
                }
            }
            subs.sort_by_key(|&(i, _, _, _)| std::cmp::Reverse(1usize << (log_len(i) - k)));
            let nsub = subs.len();
            let streaming = k >= 2 && k < k_mat;
            par_pairs(nsub, &|s, e, local| {
                for wi in s..e {
                    let (i, m, jstart, jend) = subs[wi];
                    let li = log_len(i);
                    let b = base(i);
                    let r_m = &claims[m].1;
                    let rk = r_m[k];
                    let ef = &efs[m];
                    // per-claim raw-limb accumulators. t2 = t0 ^ t1 in every
                    // path: the third coefficient sums the SAME products
                    // pairwise — (a0+a1)*e = a0*e + a1*e (char-2
                    // distributivity) — so the limb XOR of the first two
                    // accumulators IS the third (bit-identical).
                    let (mut t0, mut t1) = ((0u128, 0u128), (0u128, 0u128));
                    if k == 0 {
                        if ef.hi.len() == 1 {
                            // G as bits: products are masked XORs (values
                            // exact). [attack-sumcheck W1] word-driven
                            // set-bit pass over the contiguous pair range:
                            // bit y -> j = (y-b)>>1, side = (y-b)&1 — the
                            // same XOR set as the per-pair masked form.
                            let y_lo = b + 2 * jstart;
                            let y_hi = b + 2 * jend;
                            let wi0 = y_lo >> 7;
                            let wi1 = y_hi.div_ceil(128);
                            for wi in wi0..wi1 {
                                let mut word = g[wi].0;
                                if word == 0 {
                                    continue;
                                }
                                let wbase = (wi << 7) as usize;
                                while word != 0 {
                                    let bit = word.trailing_zeros() as usize;
                                    word &= word - 1;
                                    let y = wbase + bit;
                                    if y < y_lo || y >= y_hi {
                                        continue;
                                    }
                                    let rel = y - b;
                                    let e = &ef.lo[rel >> 1];
                                    if rel & 1 == 0 {
                                        t0.0 ^= e.lo.0;
                                        t0.1 ^= e.hi.0;
                                    } else {
                                        t1.0 ^= e.lo.0;
                                        t1.1 ^= e.hi.0;
                                    }
                                }
                            }
                        } else {
                            // [rate-2e18] h-factorized round 0:
                            // t0 = XOR_h hi[h]*(XOR_{l: g0} lo[l]) — two muls
                            // per h-block instead of one per pair; the eq
                            // factor splits lo/hi at the same t and the
                            // products regroup by distributivity (XOR is
                            // order-free: identical limbs).
                            let t = ef.t;
                            let lt = 1usize << t;
                            debug_assert!(t <= 19 && jstart % lt == 0 && jend % lt == 0);
                            for h in (jstart >> t)..(jend >> t) {
                                let yh = b + (h << (t + 1));
                                let (mut a0, mut a1) = ((0u128, 0u128), (0u128, 0u128));
                                // [attack-sumcheck W1] word-driven set-bit
                                // pass: bit y -> l = (y-yh)>>1, side =
                                // (y-yh)&1 (the old loop read both bits of
                                // every pair via `pbit`; same XOR set).
                                let blk_bits = lt << 1;
                                let wi0 = yh >> 7;
                                let wi1 = (yh + blk_bits).div_ceil(128);
                                for wi in wi0..wi1 {
                                    let mut word = g[wi].0;
                                    if word == 0 {
                                        continue;
                                    }
                                    let wbase = (wi << 7) as usize;
                                    while word != 0 {
                                        let bit = word.trailing_zeros() as usize;
                                        word &= word - 1;
                                        let y = wbase + bit;
                                        if y < yh || y >= yh + blk_bits {
                                            continue;
                                        }
                                        let rel = y - yh;
                                        let e = &ef.lo[rel >> 1];
                                        if rel & 1 == 0 {
                                            a0.0 ^= e.lo.0;
                                            a0.1 ^= e.hi.0;
                                        } else {
                                            a1.0 ^= e.lo.0;
                                            a1.1 ^= e.hi.0;
                                        }
                                    }
                                }
                                let hv = ef.hi[h];
                                if a0.0 | a0.1 != 0 {
                                    let c = hv.mul(F256 {
                                        lo: mfield::K(a0.0),
                                        hi: mfield::K(a0.1),
                                    });
                                    t0.0 ^= c.lo.0;
                                    t0.1 ^= c.hi.0;
                                }
                                if a1.0 | a1.1 != 0 {
                                    let c = hv.mul(F256 {
                                        lo: mfield::K(a1.0),
                                        hi: mfield::K(a1.1),
                                    });
                                    t1.0 ^= c.lo.0;
                                    t1.1 ^= c.hi.0;
                                }
                            }
                        }
                    } else if k == 1 {
                        // [rate-2e18] s/t decomposition: a0 = s0 + t0*c0
                        // with bits s0 = g0, t0 = g0^g1 (bind2_bits
                        // expanded), so a0*e = (s0?e:0) ^ (t0?(c0*e):0) —
                        // masked products are exact (0*x = 0, 1*x = x).
                        if ef.hi.len() == 1 {
                            if b & 3 == 0 {
                                // [attack-sumcheck W1] word-driven quad pass:
                                // quads are 4-aligned in the word stream
                                // (production bases are >= 2^6; a misaligned
                                // base falls back to the per-pair loop
                                // below), one u128 load covers 32 pairs.
                                // Per quad v: g0..g3 = v&1, v>>1&1, v>>2&1,
                                // v>>3&1; contributions g0:e, g0^g1:u to t0
                                // and g2:e, g2^g3:u to t1 — the same XOR set
                                // as the masked per-pair form; u is built
                                // lazily (only both-parities-even quads skip
                                // it).
                                let y_lo = b + 4 * jstart;
                                let y_hi = b + 4 * jend;
                                let wi0 = y_lo >> 7;
                                let wi1 = y_hi.div_ceil(128);
                                for wi in wi0..wi1 {
                                    let mut word = g[wi].0;
                                    if word == 0 {
                                        continue;
                                    }
                                    let wbase = (wi << 7) as usize;
                                    while word != 0 {
                                        let bit = word.trailing_zeros() as usize;
                                        let v = ((word >> (bit & !3)) & 0xF) as usize;
                                        word &= !((0xFu128) << (bit & !3));
                                        let qy = wbase + (bit & !3);
                                        if qy < y_lo || qy >= y_hi {
                                            continue;
                                        }
                                        let j = (qy - b) >> 2;
                                        let e = &ef.lo[j];
                                        if e.lo.0 == 0 && e.hi.0 == 0 {
                                            continue;
                                        }
                                        let g0 = v & 1;
                                        let g1 = (v >> 1) & 1;
                                        let g2 = (v >> 2) & 1;
                                        let g3 = (v >> 3) & 1;
                                        let need_u = ((g0 ^ g1) | (g2 ^ g3)) == 1;
                                        let u = if need_u { c0v.mul(*e) } else { F256::ZERO };
                                        if g0 == 1 {
                                            t0.0 ^= e.lo.0;
                                            t0.1 ^= e.hi.0;
                                        }
                                        if g0 ^ g1 == 1 {
                                            t0.0 ^= u.lo.0;
                                            t0.1 ^= u.hi.0;
                                        }
                                        if g2 == 1 {
                                            t1.0 ^= e.lo.0;
                                            t1.1 ^= e.hi.0;
                                        }
                                        if g2 ^ g3 == 1 {
                                            t1.0 ^= u.lo.0;
                                            t1.1 ^= u.hi.0;
                                        }
                                    }
                                }
                            } else {
                                for j in jstart..jend {
                                    let e = ef.lo[j];
                                    let u = c0v.mul(e);
                                    let y = b + 4 * j;
                                    let g0 = gb(y) & 1;
                                    let g1 = gb(y + 1) & 1;
                                    let g2 = gb(y + 2) & 1;
                                    let g3 = gb(y + 3) & 1;
                                    let ms0 = 0u128.wrapping_sub(g0 as u128);
                                    let mt0 = 0u128.wrapping_sub((g0 ^ g1) as u128);
                                    let ms1 = 0u128.wrapping_sub(g2 as u128);
                                    let mt1 = 0u128.wrapping_sub((g2 ^ g3) as u128);
                                    t0.0 ^= (ms0 & e.lo.0) ^ (mt0 & u.lo.0);
                                    t0.1 ^= (ms0 & e.hi.0) ^ (mt0 & u.hi.0);
                                    t1.0 ^= (ms1 & e.lo.0) ^ (mt1 & u.lo.0);
                                    t1.1 ^= (ms1 & e.hi.0) ^ (mt1 & u.hi.0);
                                }
                            }
                        } else {
                            // [rate-2e18] h-factorized round 1:
                            // t0 ^= hi[h]*AccS0[h] ^ (c0*hi[h])*AccT0[h],
                            // the Accs conditional XORs of lo[l] over the
                            // quad bits — a few muls per h-block instead of
                            // four per pair.
                            let t = ef.t;
                            let lt = 1usize << t;
                            debug_assert!(t <= 19 && jstart % lt == 0 && jend % lt == 0);
                            for h in (jstart >> t)..(jend >> t) {
                                let yh = b + (h << (t + 2));
                                let (mut as0, mut at0) = ((0u128, 0u128), (0u128, 0u128));
                                let (mut as1, mut at1) = ((0u128, 0u128), (0u128, 0u128));
                                if b & 3 == 0 {
                                    // [attack-sumcheck W1] word-driven quad
                                    // pass (quads 4-aligned; each quad
                                    // processed once — all four of its bits
                                    // cleared together): v -> g0..g3; g0:e,
                                    // g0^g1:e into at0, g2:e, g2^g3:e into
                                    // at1 — the same conditional XORs as the
                                    // per-l masked form (misaligned bases
                                    // take the per-l loop below).
                                    let blk_bits = lt << 2;
                                    let wi0 = yh >> 7;
                                    let wi1 = (yh + blk_bits).div_ceil(128);
                                    for wi in wi0..wi1 {
                                        let mut word = g[wi].0;
                                        if word == 0 {
                                            continue;
                                        }
                                        let wbase = (wi << 7) as usize;
                                        while word != 0 {
                                            let bit = word.trailing_zeros() as usize;
                                            let v = ((word >> (bit & !3)) & 0xF) as usize;
                                            word &= !((0xFu128) << (bit & !3));
                                            let qy = wbase + (bit & !3);
                                            if qy < yh || qy >= yh + blk_bits {
                                                continue;
                                            }
                                            let l = (qy - yh) >> 2;
                                            let e = &ef.lo[l];
                                            let par = (v ^ (v >> 1)) & 0x5; // g0^g1 | g2^g3<<2
                                            if v & 1 != 0 {
                                                as0.0 ^= e.lo.0;
                                                as0.1 ^= e.hi.0;
                                            }
                                            if par & 1 != 0 {
                                                at0.0 ^= e.lo.0;
                                                at0.1 ^= e.hi.0;
                                            }
                                            if (v >> 2) & 1 != 0 {
                                                as1.0 ^= e.lo.0;
                                                as1.1 ^= e.hi.0;
                                            }
                                            if par & 4 != 0 {
                                                at1.0 ^= e.lo.0;
                                                at1.1 ^= e.hi.0;
                                            }
                                        }
                                    }
                                } else {
                                    for l in 0..lt {
                                        let y = yh + 4 * l;
                                        let g0 = gb(y) & 1;
                                        let g1 = gb(y + 1) & 1;
                                        let g2 = gb(y + 2) & 1;
                                        let g3 = gb(y + 3) & 1;
                                        if g0 | g1 | g2 | g3 != 0 {
                                            let e = &ef.lo[l];
                                            if g0 == 1 {
                                                as0.0 ^= e.lo.0;
                                                as0.1 ^= e.hi.0;
                                            }
                                            if (g0 ^ g1) == 1 {
                                                at0.0 ^= e.lo.0;
                                                at0.1 ^= e.hi.0;
                                            }
                                            if g2 == 1 {
                                                as1.0 ^= e.lo.0;
                                                as1.1 ^= e.hi.0;
                                            }
                                            if (g2 ^ g3) == 1 {
                                                at1.0 ^= e.lo.0;
                                                at1.1 ^= e.hi.0;
                                            }
                                        }
                                    }
                                }

                                let hv = ef.hi[h];
                                let ch = c0v.mul(hv);
                                if as0.0 | as0.1 != 0 {
                                    let c = hv.mul(F256 {
                                        lo: mfield::K(as0.0),
                                        hi: mfield::K(as0.1),
                                    });
                                    t0.0 ^= c.lo.0;
                                    t0.1 ^= c.hi.0;
                                }
                                if at0.0 | at0.1 != 0 {
                                    let c = ch.mul(F256 {
                                        lo: mfield::K(at0.0),
                                        hi: mfield::K(at0.1),
                                    });
                                    t0.0 ^= c.lo.0;
                                    t0.1 ^= c.hi.0;
                                }
                                if as1.0 | as1.1 != 0 {
                                    let c = hv.mul(F256 {
                                        lo: mfield::K(as1.0),
                                        hi: mfield::K(as1.1),
                                    });
                                    t1.0 ^= c.lo.0;
                                    t1.1 ^= c.hi.0;
                                }
                                if at1.0 | at1.1 != 0 {
                                    let c = ch.mul(F256 {
                                        lo: mfield::K(at1.0),
                                        hi: mfield::K(at1.1),
                                    });
                                    t1.0 ^= c.lo.0;
                                    t1.1 ^= c.hi.0;
                                }
                            }
                        }
                    } else if streaming {
                        // [rate-2e18] p-outer + h-factorized streaming: the
                        // bound value at compressed pair position x (side
                        // 0/1 of pair j) is XOR of eq(p, chals[0..k]) over
                        // the set source bits (x<<k)|p. Per source-bit
                        // pattern p, accumulate the XOR of the eq factors
                        // over set side bits (conditional adds — no
                        // per-pair field products), then flush
                        // eqk[p]*hi[h]*acc: the SAME products as the old
                        // per-pair e.mul(eqk[p]) loop, regrouped by
                        // distributivity; XOR is order-free (identical limbs).
                        let kp = 1usize << k;
                        if ef.hi.len() == 1 {
                            let mut acc0 = vec![(0u128, 0u128); kp];
                            let mut acc1 = vec![(0u128, 0u128); kp];
                            // [attack-sumcheck W1] word-driven set-bit pass
                            // over the work item's contiguous bit range:
                            // bit y -> j = (y-b)>>(k+1), side = (y-b)>>k & 1,
                            // p = (y-b) & (kp-1); same XOR set as the per-bit
                            // `pbit` loop (zero e lanes skipped as before).
                            let y_lo = b + (jstart << (k + 1));
                            let y_hi = b + (jend << (k + 1));
                            let wi0 = y_lo >> 7;
                            let wi1 = y_hi.div_ceil(128);
                            for wi in wi0..wi1 {
                                let mut word = g[wi].0;
                                if word == 0 {
                                    continue;
                                }
                                let wbase = (wi << 7) as usize;
                                while word != 0 {
                                    let bit = word.trailing_zeros() as usize;
                                    word &= word - 1;
                                    let y = wbase + bit;
                                    if y < y_lo || y >= y_hi {
                                        continue;
                                    }
                                    let rel = y - b;
                                    let e = &ef.lo[rel >> (k + 1)];
                                    if e.lo.0 == 0 && e.hi.0 == 0 {
                                        continue;
                                    }
                                    let p = rel & (kp - 1);
                                    if (rel >> k) & 1 == 0 {
                                        acc0[p].0 ^= e.lo.0;
                                        acc0[p].1 ^= e.hi.0;
                                    } else {
                                        acc1[p].0 ^= e.lo.0;
                                        acc1[p].1 ^= e.hi.0;
                                    }
                                }
                            }
                            for p in 0..kp {
                                let ep = eqk[p];
                                if acc0[p].0 | acc0[p].1 != 0 {
                                    let c = ep.mul(F256 {
                                        lo: mfield::K(acc0[p].0),
                                        hi: mfield::K(acc0[p].1),
                                    });
                                    t0.0 ^= c.lo.0;
                                    t0.1 ^= c.hi.0;
                                }
                                if acc1[p].0 | acc1[p].1 != 0 {
                                    let c = ep.mul(F256 {
                                        lo: mfield::K(acc1[p].0),
                                        hi: mfield::K(acc1[p].1),
                                    });
                                    t1.0 ^= c.lo.0;
                                    t1.1 ^= c.hi.0;
                                }
                            }
                        } else {
                            let t = ef.t;
                            let lt = 1usize << t;
                            debug_assert!(t <= 19 && jstart % lt == 0 && jend % lt == 0);
                            let mut acc0 = vec![(0u128, 0u128); kp];
                            let mut acc1 = vec![(0u128, 0u128); kp];
                            for h in (jstart >> t)..(jend >> t) {
                                let yh = b + ((h << t) << (k + 1));
                                for p in 0..kp {
                                    acc0[p] = (0, 0);
                                    acc1[p] = (0, 0);
                                }
                                // [attack-sumcheck W1] word-driven set-bit pass
                                // over the h-block's contiguous bit range (the
                                // old loop read every (l, p) bit via a `pbit`
                                // call per bit): bit y maps to
                                // l = (y-yh)>>(k+1), side = (y-yh)>>k & 1,
                                // p = (y-yh) & (kp-1); zero e-lanes skipped as
                                // before — the same XOR set per (side, p).
                                let blk_bits = lt << (k + 1);
                                let wi0 = yh >> 7;
                                let wi1 = (yh + blk_bits).div_ceil(128);
                                for wi in wi0..wi1 {
                                    let mut word = g[wi].0;
                                    if word == 0 {
                                        continue;
                                    }
                                    let wbase = (wi << 7) as usize;
                                    while word != 0 {
                                        let bit = word.trailing_zeros() as usize;
                                        word &= word - 1;
                                        let y = wbase + bit;
                                        if y < yh || y >= yh + blk_bits {
                                            continue;
                                        }
                                        let rel = y - yh;
                                        let e = &ef.lo[rel >> (k + 1)];
                                        if e.lo.0 == 0 && e.hi.0 == 0 {
                                            continue;
                                        }
                                        let p = rel & (kp - 1);
                                        if (rel >> k) & 1 == 0 {
                                            acc0[p].0 ^= e.lo.0;
                                            acc0[p].1 ^= e.hi.0;
                                        } else {
                                            acc1[p].0 ^= e.lo.0;
                                            acc1[p].1 ^= e.hi.0;
                                        }
                                    }
                                }
                                let hv = ef.hi[h];
                                // [w2-hfac] factor the constant hv OUT of the
                                // p-sum (char-2 distributivity): hv*(x^y) =
                                // hv*x ^ hv*y, so kp products collapse to
                                // kp eqk[p]*acc + ONE hv*(sum) per side —
                                // the same product multiset, identical limbs.
                                let (mut s0, mut s1) = ((0u128, 0u128), (0u128, 0u128));
                                for p in 0..kp {
                                    let eqp = eqk[p];
                                    if acc0[p].0 | acc0[p].1 != 0 {
                                        let c = eqp.mul(F256 {
                                            lo: mfield::K(acc0[p].0),
                                            hi: mfield::K(acc0[p].1),
                                        });
                                        s0.0 ^= c.lo.0;
                                        s0.1 ^= c.hi.0;
                                    }
                                    if acc1[p].0 | acc1[p].1 != 0 {
                                        let c = eqp.mul(F256 {
                                            lo: mfield::K(acc1[p].0),
                                            hi: mfield::K(acc1[p].1),
                                        });
                                        s1.0 ^= c.lo.0;
                                        s1.1 ^= c.hi.0;
                                    }
                                }
                                if s0.0 | s0.1 != 0 {
                                    let c = hv.mul(F256 {
                                        lo: mfield::K(s0.0),
                                        hi: mfield::K(s0.1),
                                    });
                                    t0.0 ^= c.lo.0;
                                    t0.1 ^= c.hi.0;
                                }
                                if s1.0 | s1.1 != 0 {
                                    let c = hv.mul(F256 {
                                        lo: mfield::K(s1.0),
                                        hi: mfield::K(s1.1),
                                    });
                                    t1.0 ^= c.lo.0;
                                    t1.1 ^= c.hi.0;
                                }
                            }
                        }
                    } else {
                        let tab = tabs[i].as_ref().expect("active table");
                        debug_assert_eq!(tab.len(), 2 * (1usize << (li - k - 1)));
                        if ef.hi.len() == 1 {
                            for j in jstart..jend {
                                let a0 = tab[2 * j];
                                let a1 = tab[2 * j + 1];
                                let e = ef.lo[j];
                                let p0 = a0.mul(e);
                                let p1 = a1.mul(e);
                                t0.0 ^= p0.lo.0;
                                t0.1 ^= p0.hi.0;
                                t1.0 ^= p1.lo.0;
                                t1.1 ^= p1.hi.0;
                            }
                        } else {
                            // [w2-hfac] h-factorized tab rounds: hi[j>>t] is
                            // constant per 2^t block of pair positions, so
                            // t0 = XOR_h hi[h] * (XOR_l tab[2j]*lo[l]) — two
                            // muls per pair plus one flush per block instead
                            // of three per pair (ef.at's hi product per j).
                            // Same product multiset regrouped by char-2
                            // distributivity; XOR is order-free.
                            let t = ef.t;
                            let lt = 1usize << t;
                            debug_assert!(t <= 19 && jstart % lt == 0 && jend % lt == 0);
                            for h in (jstart >> t)..(jend >> t) {
                                let (mut a0, mut a1) = ((0u128, 0u128), (0u128, 0u128));
                                for l in 0..lt {
                                    let e = ef.lo[l];
                                    if e.lo.0 == 0 && e.hi.0 == 0 {
                                        continue;
                                    }
                                    let j = (h << t) + l;
                                    let p0 = tab[2 * j].mul(e);
                                    let p1 = tab[2 * j + 1].mul(e);
                                    a0.0 ^= p0.lo.0;
                                    a0.1 ^= p0.hi.0;
                                    a1.0 ^= p1.lo.0;
                                    a1.1 ^= p1.hi.0;
                                }
                                let hv = ef.hi[h];
                                if a0.0 | a0.1 != 0 {
                                    let c = hv.mul(F256 {
                                        lo: mfield::K(a0.0),
                                        hi: mfield::K(a0.1),
                                    });
                                    t0.0 ^= c.lo.0;
                                    t0.1 ^= c.hi.0;
                                }
                                if a1.0 | a1.1 != 0 {
                                    let c = hv.mul(F256 {
                                        lo: mfield::K(a1.0),
                                        hi: mfield::K(a1.1),
                                    });
                                    t1.0 ^= c.lo.0;
                                    t1.1 ^= c.hi.0;
                                }
                            }
                        }
                    }
                    let t2 = (t0.0 ^ t1.0, t0.1 ^ t1.1);
                    let tk = F256 {
                        lo: mfield::K(t0.0),
                        hi: mfield::K(t0.1),
                    };
                    let uk = F256 {
                        lo: mfield::K(t1.0),
                        hi: mfield::K(t1.1),
                    };
                    let vk = F256 {
                        lo: mfield::K(t2.0),
                        hi: mfield::K(t2.1),
                    };
                    // scale: c0 ^= R(1+rk)t; c2 ^= R v; c1 ^= R rk u + c0 + c2
                    let rscal_m = rscal[m];
                    let cc0 = rscal_m.mul(rk.add(F256::ONE)).mul(tk);
                    let cc2 = rscal_m.mul(vk);
                    let cc1 = rscal_m.mul(rk).mul(uk).add(cc0).add(cc2);
                    local[0] = local[0].add(cc0);
                    local[1] = local[1].add(cc1);
                    local[2] = local[2].add(cc2);
                }
            })
        };

        // [batch-bitplane] closed-form pair sums for the bit-plane claims:
        // t_s = sum_q eq(r_m[k+1..kb], q) * Bk_m[2q + s]; then the same
        // R_m / r_k scaling as the bit-pass work items above.
        for (m, &(i, ref pt, _)) in claims.iter().enumerate() {
            let Some(bk) = bplanes[m].as_ref() else { continue };
            let kb = kb_of(i);
            if k >= kb {
                continue;
            }
            debug_assert_eq!(bk.len(), 1usize << (kb - k));
            let eqrest = eq_table256(&pt[k + 1..kb]);
            let (mut t0, mut t1) = (F256::ZERO, F256::ZERO);
            for (q, &e) in eqrest.iter().enumerate() {
                t0 = t0.add(bk[2 * q].mul(e));
                t1 = t1.add(bk[2 * q + 1].mul(e));
            }
            let rk = pt[k];
            let rscal_m = rscal[m];
            let cc0 = rscal_m.mul(rk.add(F256::ONE)).mul(t0);
            let cc2 = rscal_m.mul(t0.add(t1));
            let cc1 = rscal_m.mul(rk).mul(t1).add(cc0).add(cc2);
            c[0] = c[0].add(cc0);
            c[1] = c[1].add(cc1);
            c[2] = c[2].add(cc2);
        }

        // exhausted components' h terms: h_m(k) = R_m(k) exactly at the
        // compressed suffix position; pair against the dense a-values there.
        for i in 0..ncomp {
            if log_len(i) <= k {
                let mut h = F256::ZERO;
                for &m in &by_comp[i] {
                    h = h.add(rscal[m]);
                }
                if h == F256::ZERO {
                    continue;
                }
                let pos = (suffix(i) >> (k - log_len(i))) as usize;
                let pair = pos >> 1;
                let sigma = pos & 1;
                let a0 = query_dense(k, 2 * pair, &tabs, &ext, c0v, &eqk);
                let a1 = query_dense(k, 2 * pair + 1, &tabs, &ext, c0v, &eqk);
                let da = a0.add(a1);
                if sigma == 0 {
                    c[0] = c[0].add(a0.mul(h));
                    c[1] = c[1].add(a1.mul(h));
                } else {
                    c[1] = c[1].add(a0.mul(h));
                }
                c[2] = c[2].add(da.mul(h));
            }
        }

        crate::ringswitch::absorb_f256s(t, dom_tag, &c);
        let r = t.challenge_field256(dom_tag);
        msgs.push(c);
        chals.push(r);

        // ---- advance state k -> k+1 ----
        // claim scalars: R_m *= (1 + p_m[k] + r)
        for (m, &(i, ref pt, _)) in claims.iter().enumerate() {
            let li = log_len(i);
            let p = if k < li {
                pt[k]
            } else {
                bit_f256(suffix(i) >> (k - li))
            };
            rscal[m] = rscal[m].mul(p.add(r).add(F256::ONE));
        }
        // [batch-bitplane] bind the bit-plane vectors at r (variable k is
        // their lowest index bit): Bk[q] = Bk[2q] + r * (Bk[2q] + Bk[2q+1]).
        for (m, &(i, _, _)) in claims.iter().enumerate() {
            if let Some(bk) = bplanes[m].as_mut() {
                if k < kb_of(i) {
                    let half = bk.len() / 2;
                    for q in 0..half {
                        let a = bk[2 * q];
                        let b = bk[2 * q + 1];
                        bk[q] = a.add(b.add(a).mul(r));
                    }
                    bk.truncate(half);
                }
            }
        }
        // ext halving: (p, v) -> (p>>1, v * (1 + (p&1) + r))
        for e in ext.iter_mut() {
            let low = e.pos & 1;
            e.val = e.val.mul(bit_f256(low as u64).add(r).add(F256::ONE));
            e.pos >>= 1;
        }
        // per-component transitions
        for i in 0..ncomp {
            let li = log_len(i);
            if li > k + 1 {
                if k + 1 == k_mat {
                    // [scale-memory] materialize the k_mat-bound table
                    // straight off the bits: tab[w] = XOR of
                    // eq(p, chals[0..k_mat]) over the set source bits
                    // (w<<k_mat)|p (masked XOR, no field muls — the same
                    // values as the old bind2 composition at k_mat == 2).
                    // [attack-sumcheck W1] word-driven set-bit iteration:
                    // one u128 load covers 128 source bits (zero words
                    // skipped whole); same XOR set as the per-bit `pbit`
                    // loop, which cost a call + shift per bit over the
                    // whole component (~8 s of e16 wall on this one loop).
                    let b = base(i);
                    let n = 1usize << (li - k_mat);
                    let mut tab = vec![F256::ZERO; n];
                    if k_mat == WORD_VARIABLES {
                        let prefix = PackedPrefix::new(&chals[..k_mat]);
                        crate::commit::for_each_chunk_mut_parallel(&mut tab, |start, _end, out| {
                            for (position, value) in (start..).zip(out) {
                                *value = prefix.evaluate(g, b + (position << k_mat));
                            }
                        });
                    } else {
                        let eqm = eq_table256(&chals[..k_mat]);
                        let kp = 1usize << k_mat;
                        crate::commit::for_each_chunk_mut_parallel(&mut tab, |start, end, out| {
                            let y_lo = b + (start << k_mat);
                            let y_hi = b + (end << k_mat);
                            let wi0 = y_lo >> 7;
                            let wi1 = y_hi.div_ceil(128);
                            for wi in wi0..wi1 {
                                let mut word = g[wi].0;
                                if word == 0 {
                                    continue;
                                }
                                let wbase = (wi << 7) as usize;
                                while word != 0 {
                                    let bit = word.trailing_zeros() as usize;
                                    word &= word - 1;
                                    let y = wbase + bit;
                                    if y < y_lo || y >= y_hi {
                                        continue;
                                    }
                                    let w = (y - b) >> k_mat;
                                    let slot = &mut out[w - start];
                                    *slot = slot.add(eqm[(y - b) & (kp - 1)]);
                                }
                            }
                        });
                    }
                    tabs[i] = Some(tab);
                    // [batch-merged-h] H_i at k_mat: every claim of the
                    // component, scaled by its R_m(k_mat) (rscal was just
                    // advanced to round k+1 = k_mat above).
                    let mut ht = vec![F256::ZERO; n];
                    for &m in &by_comp[i] {
                        add_scaled_eq_into(&mut ht, &claims[m].1[k_mat..], rscal[m]);
                    }
                    htabs[i] = Some(ht);
                } else if k + 1 > k_mat {
                    // out-of-place bind into a fresh half-size Vec (parallel)
                    let old = tabs[i].take().expect("active table");
                    let mut next = vec![F256::ZERO; old.len() / 2];
                    crate::ringswitch::mle_bind_into(&old, &mut next, r);
                    tabs[i] = Some(next);
                    let old_h = htabs[i].take().expect("active h table");
                    let mut next_h = vec![F256::ZERO; old_h.len() / 2];
                    crate::ringswitch::mle_bind_into(&old_h, &mut next_h, r);
                    htabs[i] = Some(next_h);
                }
            } else if li == k + 1 {
                // exhausting now: final scalar, fold into a covering table
                // or the sparse ext list
                let b = base(i);
                let (g, pos) = match li {
                    1 => (bind2_bits(gb(b), gb(b + 1), &r), suffix(i) as usize),
                    2 => {
                        let v1 = bind2_bits(gb(b), gb(b + 1), &c0v);
                        let v2 = bind2_bits(gb(b + 2), gb(b + 3), &c0v);
                        (v1.add(v2.add(v1).mul(r)), suffix(i) as usize)
                    }
                    _ => {
                        // final bound value; before the materialization
                        // round it is computed directly from the source
                        // bits (li <= k_mat, so 2^li is small)
                        htabs[i].take();
                        match tabs[i].take() {
                            Some(old) => {
                                debug_assert_eq!(old.len(), 2);
                                (old[0].add(old[1].add(old[0]).mul(r)), suffix(i) as usize)
                            }
                            None => {
                                let eql = eq_table256(&chals[..li]);
                                let mut acc = F256::ZERO;
                                for p in 0..(1usize << li) {
                                    if gb(b + p) & 1 == 1 {
                                        acc = acc.add(eql[p]);
                                    }
                                }
                                (acc, suffix(i) as usize)
                            }
                        }
                    }
                };
                // fold into a surviving covering table, else ext
                let mut folded = false;
                for j2 in 0..ncomp {
                    if log_len(j2) > k + 1 && k + 1 >= 2 {
                        let bj = (suffix(j2) << (log_len(j2) - k - 1)) as usize;
                        let lenj = 1usize << (log_len(j2) - k - 1);
                        if pos >= bj && pos < bj + lenj {
                            if let Some(tab) = tabs[j2].as_mut() {
                                tab[pos - bj] = tab[pos - bj].add(g);
                                folded = true;
                            }
                            break;
                        }
                    }
                }
                if !folded {
                    ext_insert(&mut ext, pos, g);
                }
            }
        }
        crate::commit::batch_rmark(&format!("bw:r{k} end"));
        crate::commit::batch_round_mark(&rt0, &format!("bw:r{k}"));
    }

    // terminal: everything has folded into ext (positions all 0)
    let mut v_G = F256::ZERO;
    for e in &ext {
        debug_assert_eq!(e.pos, 0);
        v_G = v_G.add(e.val);
    }
    (msgs, chals, v_G)
}

/// Batch prover output: the terminal point r_G, the claimed Ghat(r_G) = v_G, and
/// the l round messages (3 coefficients each).
#[derive(Clone, Debug)]
pub struct BatchOutput {
    pub r_G: Vec<F256>,
    pub v_G: F256,
    pub round_msgs: Vec<[F256; 3]>,
}

/// Batching prover: reduces the claims (i, r_i, v_i) to one claim Ghat(r_G) = v_G
/// on the mosaic table. `g_bits` is the full G bit table (len 2^l). Continues
/// `transcript`. Byte-table convenience wrapper (tests, small bit-table
/// openings): packs once, then runs the packed core.
pub fn prove_batch(
    transcript: &mut Transcript,
    layout: &MosaicLayout,
    g_bits: &[u8],
    claims: &[(usize, Vec<F256>, F256)],
) -> BatchOutput {
    prove_batch_with_cap(transcript, layout, g_bits, claims, DEFAULT_TAB_CAP_LOG)
}

/// Packed-core [`prove_batch`]: `g` holds the same bits packed 128-per-K
/// (len 2^(l-7)). Transcript-identical to the byte path.
pub fn prove_batch_packed(
    transcript: &mut Transcript,
    layout: &MosaicLayout,
    g: &[mfield::K],
    claims: &[(usize, Vec<F256>, F256)],
) -> BatchOutput {
    prove_batch_with_cap_packed(transcript, layout, g, claims, DEFAULT_TAB_CAP_LOG)
}

/// [scale-memory] per-component bound-G tables are capped at
/// 2^DEFAULT_TAB_CAP_LOG entries total (32 B each): rounds before the cap
/// point stream straight off the bit table (see blockwise_batch).
pub const DEFAULT_TAB_CAP_LOG: usize = 25;

/// Cap-explicit batch prover (tests force a small cap to exercise the
/// streaming rounds; production uses DEFAULT_TAB_CAP_LOG).
pub fn prove_batch_with_cap(
    transcript: &mut Transcript,
    layout: &MosaicLayout,
    g_bits: &[u8],
    claims: &[(usize, Vec<F256>, F256)],
    tab_cap_log: usize,
) -> BatchOutput {
    let packed = crate::ringswitch::pack_bits(g_bits);
    prove_batch_with_cap_packed(transcript, layout, &packed, claims, tab_cap_log)
}

/// Packed-core [`prove_batch_with_cap`].
pub fn prove_batch_with_cap_packed(
    transcript: &mut Transcript,
    layout: &MosaicLayout,
    g: &[mfield::K],
    claims: &[(usize, Vec<F256>, F256)],
    tab_cap_log: usize,
) -> BatchOutput {
    assert_eq!(g.len() * 128, 1usize << layout.l(), "g table size");
    validate_claims(layout, claims).expect("prover: malformed claims");

    let alphas: Vec<F256> = claims
        .iter()
        .map(|_| transcript.challenge_field256(dom::MOSAIC))
        .collect();

    if std::env::var("MAGNETAR_MOSAIC_DEBUG").is_ok() {
        let mut cl = F256::ZERO;
        for ((_, _, v), a) in claims.iter().zip(alphas.iter()) {
            cl = cl.add(a.mul(*v));
        }
        let cb = cl.canonical_bytes();
        eprintln!(
            "PBATCH claims={} claim={:02x}{:02x}{:02x}{:02x}",
            claims.len(),
            cb[0],
            cb[1],
            cb[2],
            cb[3]
        );
        let mut per_comp = vec![0usize; layout.n_components()];
        let mut claim_weight: u128 = 0;
        for &(i, _, _) in claims.iter() {
            per_comp[i] += 1;
            claim_weight += 1u128 << layout.log_len(i);
        }
        let tot: u128 = (0..layout.n_components())
            .map(|i| 1u128 << layout.log_len(i))
            .sum();
        eprintln!(
            "PBATCH geom l={} comps={} sum_2^li={} claims_weight={} claims_per_comp(max/sum)={}/{}",
            layout.l(),
            layout.n_components(),
            tot,
            claim_weight,
            per_comp.iter().copied().max().unwrap_or(0),
            claims.len()
        );
    }
    let (round_msgs, _chals, v_G) = blockwise_batch(
        transcript,
        dom::MOSAIC,
        layout,
        g,
        claims,
        &alphas,
        tab_cap_log,
    );
    BatchOutput {
        r_G: _chals,
        v_G,
        round_msgs,
    }
}

/// Batching verifier: checks the rounds and the terminal identity
/// h(r_G) * v_G == last round polynomial at the last challenge, recomputing the
/// h table itself (verifier-evaluable, O(Nc * 2^l) + O(2^l * l)).
pub fn verify_batch(
    transcript: &mut Transcript,
    layout: &MosaicLayout,
    claims: &[(usize, Vec<F256>, F256)],
    round_msgs: &[[F256; 3]],
    v_G: F256,
) -> Result<Vec<F256>, String> {
    validate_claims(layout, claims)?;
    if round_msgs.len() != layout.l() {
        return Err(format!(
            "mosaic batch: expected {} round messages, got {}",
            layout.l(),
            round_msgs.len()
        ));
    }

    let alphas: Vec<F256> = claims
        .iter()
        .map(|_| transcript.challenge_field256(dom::MOSAIC))
        .collect();

    let mut claim = F256::ZERO;
    for ((_, _, v), &a) in claims.iter().zip(alphas.iter()) {
        claim = claim.add(a.mul(*v));
    }

    if std::env::var("MAGNETAR_MOSAIC_DEBUG").is_ok() {
        let mut cl = F256::ZERO;
        for ((_, _, v), a) in claims.iter().zip(alphas.iter()) {
            cl = cl.add(a.mul(*v));
        }
        let cb = cl.canonical_bytes();
        eprintln!(
            "VBATCH claims={} claim={:02x}{:02x}{:02x}{:02x}",
            claims.len(),
            cb[0],
            cb[1],
            cb[2],
            cb[3]
        );
    }
    let mut r_G = Vec::with_capacity(layout.l());
    for (ri, cmsg) in round_msgs.iter().enumerate() {
        crate::ringswitch::absorb_f256s(transcript, dom::MOSAIC, cmsg);
        if cmsg[1].add(cmsg[2]) != claim {
            if std::env::var("MAGNETAR_MOSAIC_DEBUG").is_ok() && ri == 0 {
                eprintln!(
                    "MOSAICDBG claims={} l={} round0 claim={:?} msg1+2={:?}",
                    claims.len(),
                    layout.l(),
                    claim,
                    cmsg[1].add(cmsg[2])
                );
                for (i, r_i, v_i) in claims.iter() {
                    eprintln!("MOSAICDBG comp {} rlen {} v {:?}", i, r_i.len(), v_i);
                }
            }
            return Err(format!("mosaic batch: round {ri} sum check failed"));
        }
        let rho = transcript.challenge_field256(dom::MOSAIC);
        r_G.push(rho);
        claim = poly2_eval(cmsg, rho);
    }

    // verifier recomputes h folded at r_G itself — directly, in time
    // O(n_claims * l) instead of materializing the 2^l table: h is the sum
    // over claims of alpha_i * eq(r_i) placed on the dyadic block
    // [suffix_i << |r_i|, (suffix_i + 1) << |r_i|), whose MLE at r_G is
    // eq_points(r_i, r_G[..|r_i|]) * eq_points(bits(suffix_i), r_G[|r_i|..]).
    let mut h_v = F256::ZERO;
    for ((i, r_i, _), &a) in claims.iter().zip(alphas.iter()) {
        let ll = layout.log_len(*i);
        let mut term = eq_points256(r_i, &r_G[..ll]);
        let suf_len = layout.l() - ll;
        if suf_len > 0 {
            let suffix = layout.suffix(*i);
            let suf_bits: Vec<F256> = (0..suf_len)
                .map(|k| {
                    if (suffix >> k) & 1 == 1 {
                        F256::ONE
                    } else {
                        F256::ZERO
                    }
                })
                .collect();
            term = term.mul(eq_points256(&suf_bits, &r_G[ll..]));
        }
        h_v = h_v.add(a.mul(term));
    }
    if h_v.mul(v_G) != claim {
        return Err("mosaic batch: terminal check failed".into());
    }
    // The derived round-challenge point is RETURNED so callers can bind the
    // wire's echoed r_G against it (a mismatching echo is a malleable
    // encoding: bytes the verifier would otherwise ignore).
    Ok(r_G)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ringswitch::{check_ringswitch, pack_bits, prove_ringswitch, F256_PACK_VARS};
    use mfield::K;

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

    fn absorb_statement(t: &mut Transcript, claims: &[(usize, Vec<F256>, F256)]) {
        for (i, r, v) in claims {
            t.absorb_u32(dom::MOSAIC, *i as u32);
            crate::ringswitch::absorb_f256s(t, dom::MOSAIC, r);
            t.absorb_field256(dom::MOSAIC, *v);
        }
    }

    /// The blockwise engine is bit-identical to the materialized reference
    /// (h_table + sumcheck2_prove_bits_a): identical round messages,
    /// challenges and terminal v_G, across thread counts, mixed component
    /// sizes (including the exhausting edge cases log-len 0/1/2), multiple
    /// claims per component and claim-free components.
    #[test]
    fn blockwise_matches_materialized() {
        use crate::commit::set_encode_threads;
        let _g = crate::commit::ENCODE_THREADS_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut s = 0xB10C_5EED_u64;
        let mut done = 0;
        while done < 14 {
            let ncomp = 3 + (splitmix(&mut s) as usize % 6);
            let l = 9usize;
            let comps: Vec<usize> = (0..ncomp)
                .map(|_| (splitmix(&mut s) as usize % 5).min(4))
                .collect();
            let lay = match MosaicLayout::with_log_len(&comps, l) {
                Ok(x) => x,
                Err(_) => continue,
            };
            let tables: Vec<Vec<u8>> = comps
                .iter()
                .map(|&li| rand_bits(&mut s, 1usize << li))
                .collect();
            let refs: Vec<&[u8]> = tables.iter().map(|t| t.as_slice()).collect();
            let g = build_g(&lay, &refs);

            // 1-3 claims on most components, some left claim-free
            let mut claims: Vec<(usize, Vec<F256>, F256)> = Vec::new();
            for (i, &li) in comps.iter().enumerate() {
                let nc = (splitmix(&mut s) as usize % 4) % 3; // 0..=2
                for _ in 0..nc {
                    let r_i: Vec<F256> = if li == 0 {
                        Vec::new()
                    } else {
                        (0..li).map(|_| rand_f256(&mut s)).collect()
                    };
                    let pk: Vec<K> = tables[i].iter().map(|&b| K((b & 1) as u128)).collect();
                    let v_i = if li == 0 {
                        F256 {
                            lo: mfield::K((tables[i][0] & 1) as u128),
                            hi: mfield::K::ZERO,
                        }
                    } else {
                        mpoly::mle_eval256(&pk, &r_i)
                    };
                    claims.push((i, r_i, v_i));
                }
            }
            if claims.is_empty() {
                continue;
            }
            done += 1;

            for &nthreads in &[1usize, 3, 8] {
                set_encode_threads(nthreads);
                let mut tp = Transcript::new("bw-mat");
                absorb_statement(&mut tp, &claims);
                let out_new = prove_batch(&mut tp, &lay, &g, &claims);

                let mut tr = Transcript::new("bw-mat");
                absorb_statement(&mut tr, &claims);
                let alphas: Vec<F256> = claims
                    .iter()
                    .map(|_| tr.challenge_field256(dom::MOSAIC))
                    .collect();
                let mut h = h_table(&lay, &claims, &alphas);
                let (msgs, chals, v_G) =
                    crate::ringswitch::sumcheck2_prove_bits_a(&mut tr, dom::MOSAIC, &g, &mut h);
                assert_eq!(
                    out_new.round_msgs, msgs,
                    "msgs inst {done} threads {nthreads}"
                );
                assert_eq!(out_new.r_G, chals, "chals inst {done} threads {nthreads}");
                assert_eq!(out_new.v_G, v_G, "v_G inst {done} threads {nthreads}");

                // and the whole thing still verifies
                let mut tv = Transcript::new("bw-mat");
                absorb_statement(&mut tv, &claims);
                assert!(
                    verify_batch(&mut tv, &lay, &claims, &out_new.round_msgs, out_new.v_G).is_ok(),
                    "verify inst {done} threads {nthreads}"
                );
            }
        }
        set_encode_threads(0);
    }

    /// [batch-bitplane] the bit-plane closed form (one pass per claim, then
    /// 2^(kb-k)-term inner products for every round before the
    /// materialization round) is byte-identical to the materialized
    /// reference prover and verifies, across caps that put kb below, at and
    /// above the component width and above BITPLANE_MAX_VARS (fallback to
    /// the bit passes), with claims on repeated components, and across
    /// thread counts. Shape: comps [14, 9, 7, 3] in l=16: cap 18 -> k_mat 7
    /// (kb = 7 for the three wide components); cap 6 -> k_mat 10 (li=14
    /// materializes at 10, li=9 and li=7 exhaust before it); cap 3 ->
    /// k_mat 13 (li=14 falls back to bit passes, li=9/7 keep kb = li).
    #[test]
    fn bitplane_rounds_match_materialized_reference() {
        use crate::commit::set_encode_threads;
        let _g = crate::commit::ENCODE_THREADS_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut s = 0x5EED_B17_u64;
        let comps = vec![14usize, 9, 7, 3];
        let lay = MosaicLayout::with_log_len(&comps, 16).unwrap();
        let tables: Vec<Vec<u8>> = comps
            .iter()
            .map(|&li| rand_bits(&mut s, 1usize << li))
            .collect();
        let refs: Vec<&[u8]> = tables.iter().map(|t| t.as_slice()).collect();
        let g = build_g(&lay, &refs);
        let mut claims: Vec<(usize, Vec<F256>, F256)> = Vec::new();
        for (i, &li) in comps.iter().enumerate() {
            let ncl = if li == 14 { 3 } else { 2 };
            for _ in 0..ncl {
                let r_i: Vec<F256> = (0..li).map(|_| rand_f256(&mut s)).collect();
                let pk: Vec<K> = tables[i].iter().map(|&b| K((b & 1) as u128)).collect();
                let v_i = mpoly::mle_eval256(&pk, &r_i);
                claims.push((i, r_i, v_i));
            }
        }
        // materialized reference (independent of the blockwise engine)
        let mut tr = Transcript::new("bw-bitplane");
        absorb_statement(&mut tr, &claims);
        let alphas: Vec<F256> = claims
            .iter()
            .map(|_| tr.challenge_field256(dom::MOSAIC))
            .collect();
        let mut h = h_table(&lay, &claims, &alphas);
        let (ref_msgs, ref_chals, ref_v) =
            crate::ringswitch::sumcheck2_prove_bits_a(&mut tr, dom::MOSAIC, &g, &mut h);
        let mut cases = 0;
        for &nthreads in &[1usize, 8] {
            set_encode_threads(nthreads);
            for &cap in &[18usize, 6, 3] {
                let mut tc = Transcript::new("bw-bitplane");
                absorb_statement(&mut tc, &claims);
                let got = prove_batch_with_cap(&mut tc, &lay, &g, &claims, cap);
                assert_eq!(ref_msgs, got.round_msgs, "msgs cap={cap} thr={nthreads}");
                assert_eq!(ref_chals, got.r_G, "chals cap={cap} thr={nthreads}");
                assert_eq!(ref_v, got.v_G, "v_G cap={cap} thr={nthreads}");
                let mut tv = Transcript::new("bw-bitplane");
                absorb_statement(&mut tv, &claims);
                assert!(
                    verify_batch(&mut tv, &lay, &claims, &got.round_msgs, got.v_G).is_ok(),
                    "verify cap={cap} thr={nthreads}"
                );
                cases += 1;
            }
        }
        set_encode_threads(0);
        println!("BITPLANE_BATCH_CASES={cases}");
    }

    /// [scale-memory] capped-tab engine (streaming rounds + delayed
    /// materialization + bit-side exhaust/query fallbacks) is byte-identical
    /// to the eager engine and the materialized reference across caps and
    /// thread counts, on a shape whose largest components materialize AFTER
    /// several streamed rounds (comps [8,7,5,3,0] in l=9: cap 4 -> k_mat 5,
    /// cap 3 -> k_mat 6; the li=8/7 components materialize at k_mat, the
    /// li=5/3/0 components exhaust pre-materialization via the direct
    /// bit-side sums).
    #[test]
    fn blockwise_capped_tabs_match_eager() {
        use crate::commit::set_encode_threads;
        let _g = crate::commit::ENCODE_THREADS_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut s = 0x5EED_C0_u64;
        let comps = vec![8usize, 7, 5, 3, 0];
        let lay = MosaicLayout::with_log_len(&comps, 9).unwrap();
        let tables: Vec<Vec<u8>> = comps
            .iter()
            .map(|&li| rand_bits(&mut s, 1usize << li))
            .collect();
        let refs: Vec<&[u8]> = tables.iter().map(|t| t.as_slice()).collect();
        let g = build_g(&lay, &refs);
        let mut claims: Vec<(usize, Vec<F256>, F256)> = Vec::new();
        for (i, &li) in comps.iter().enumerate() {
            for _ in 0..2 {
                let r_i: Vec<F256> = if li == 0 {
                    Vec::new()
                } else {
                    (0..li).map(|_| rand_f256(&mut s)).collect()
                };
                let pk: Vec<K> = tables[i].iter().map(|&b| K((b & 1) as u128)).collect();
                let v_i = if li == 0 {
                    F256 {
                        lo: mfield::K((tables[i][0] & 1) as u128),
                        hi: mfield::K::ZERO,
                    }
                } else {
                    mpoly::mle_eval256(&pk, &r_i)
                };
                claims.push((i, r_i, v_i));
            }
        }
        for &nthreads in &[1usize, 8] {
            set_encode_threads(nthreads);
            let mut te = Transcript::new("bw-cap");
            absorb_statement(&mut te, &claims);
            let eager = prove_batch(&mut te, &lay, &g, &claims);
            for &cap in &[4usize, 3, 2] {
                let mut tc = Transcript::new("bw-cap");
                absorb_statement(&mut tc, &claims);
                let capped = prove_batch_with_cap(&mut tc, &lay, &g, &claims, cap);
                assert_eq!(
                    eager.round_msgs, capped.round_msgs,
                    "msgs cap={cap} thr={nthreads}"
                );
                assert_eq!(eager.r_G, capped.r_G, "chals cap={cap} thr={nthreads}");
                assert_eq!(eager.v_G, capped.v_G, "v_G cap={cap} thr={nthreads}");
                let mut tv = Transcript::new("bw-cap");
                absorb_statement(&mut tv, &claims);
                assert!(
                    verify_batch(&mut tv, &lay, &claims, &capped.round_msgs, capped.v_G).is_ok(),
                    "verify cap={cap} thr={nthreads}"
                );
            }
            // materialized reference
            let mut tr = Transcript::new("bw-cap");
            absorb_statement(&mut tr, &claims);
            let alphas: Vec<F256> = claims
                .iter()
                .map(|_| tr.challenge_field256(dom::MOSAIC))
                .collect();
            let mut h = h_table(&lay, &claims, &alphas);
            let (msgs, chals, v_G) =
                crate::ringswitch::sumcheck2_prove_bits_a(&mut tr, dom::MOSAIC, &g, &mut h);
            assert_eq!(eager.round_msgs, msgs, "ref msgs thr={nthreads}");
            assert_eq!(eager.r_G, chals, "ref chals thr={nthreads}");
            assert_eq!(eager.v_G, v_G, "ref v_G thr={nthreads}");
        }
        set_encode_threads(0);
    }

    /// [rate-2e18] the h-factorized round-0/1/streaming paths (eq points
    /// longer than 14 coordinates split lo/hi, products regrouped per
    /// h-block by distributivity; round 1 additionally uses the s/t
    /// decomposition of bind2; every path derives the third coefficient as
    /// the limb XOR of the first two) are byte-identical to the eager
    /// engine and verify, across thread counts. Shape: comps [18, 12, 3]
    /// in l=20, cap 17 -> k_mat 3 (the li=18 claims stream round 2 with a
    /// 15-coordinate point AND take the factorized rounds 0/1; li=12 stays
    /// on the small-point paths; li=3 exercises the early exhaust).
    #[test]
    fn blockwise_big_factorized_match_eager() {
        use crate::commit::set_encode_threads;
        let _g = crate::commit::ENCODE_THREADS_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut s = 0x5EED_B1_u64;
        let comps = vec![18usize, 12, 3];
        let lay = MosaicLayout::with_log_len(&comps, 20).unwrap();
        let tables: Vec<Vec<u8>> = comps
            .iter()
            .map(|&li| rand_bits(&mut s, 1usize << li))
            .collect();
        let refs: Vec<&[u8]> = tables.iter().map(|t| t.as_slice()).collect();
        let g = build_g(&lay, &refs);
        let mut claims: Vec<(usize, Vec<F256>, F256)> = Vec::new();
        for (i, &li) in comps.iter().enumerate() {
            let ncl = if li == 18 { 2 } else { 1 };
            for _ in 0..ncl {
                let r_i: Vec<F256> = (0..li).map(|_| rand_f256(&mut s)).collect();
                let pk: Vec<K> = tables[i].iter().map(|&b| K((b & 1) as u128)).collect();
                let v_i = mpoly::mle_eval256(&pk, &r_i);
                claims.push((i, r_i, v_i));
            }
        }
        for &nthreads in &[1usize, 3, 8] {
            set_encode_threads(nthreads);
            let mut te = Transcript::new("bw-big");
            absorb_statement(&mut te, &claims);
            let eager = prove_batch_with_cap(&mut te, &lay, &g, &claims, 18);
            for &cap in &[17usize, 16] {
                let mut tc = Transcript::new("bw-big");
                absorb_statement(&mut tc, &claims);
                let capped = prove_batch_with_cap(&mut tc, &lay, &g, &claims, cap);
                assert_eq!(
                    eager.round_msgs, capped.round_msgs,
                    "msgs cap={cap} thr={nthreads}"
                );
                assert_eq!(eager.r_G, capped.r_G, "chals cap={cap} thr={nthreads}");
                assert_eq!(eager.v_G, capped.v_G, "v_G cap={cap} thr={nthreads}");
                let mut tv = Transcript::new("bw-big");
                absorb_statement(&mut tv, &claims);
                assert!(
                    verify_batch(&mut tv, &lay, &claims, &capped.round_msgs, capped.v_G).is_ok(),
                    "verify cap={cap} thr={nthreads}"
                );
            }
        }
        set_encode_threads(0);
    }

    /// EqFac (the factorized eq oracle of the blockwise engine) equals the
    /// full eq table entry-for-entry, including the factorized regime.
    #[test]
    fn eqfac_matches_eq_table() {
        let mut s = 0xFAC_701_u64;
        for &m in &[0usize, 1, 5, 13, 14, 15, 16, 17] {
            let pt: Vec<F256> = (0..m).map(|_| rand_f256(&mut s)).collect();
            let full = eq_table256(&pt);
            let ef = EqFac::new(&pt);
            if m <= 14 {
                assert_eq!(ef.hi.len(), 1, "small point takes the single-table path");
            } else {
                assert!(ef.hi.len() > 1, "large point factorizes");
            }
            let n = full.len();
            for j in 0..n {
                assert_eq!(ef.at(j), full[j], "m={m} j={j}");
            }
        }
        // factorized regime: check sampled j against the direct product
        // (eq_table[j] = eq_points(pt, j-bits)); full tables are GiB here
        for &m in &[20usize, 24, 25, 30] {
            let pt: Vec<F256> = (0..m).map(|_| rand_f256(&mut s)).collect();
            let ef = EqFac::new(&pt);
            assert!(ef.hi.len() > 1);
            let n = 1usize << m;
            let stride = 1 + n / 8192;
            let mut j = 0usize;
            while j < n {
                let jbits: Vec<F256> = (0..m)
                    .map(|b| {
                        if (j >> b) & 1 == 1 {
                            F256::ONE
                        } else {
                            F256::ZERO
                        }
                    })
                    .collect();
                assert_eq!(ef.at(j), mpoly::eq_points256(&pt, &jbits), "m={m} j={j}");
                j += stride;
            }
        }
    }

    /// The exact disjointness condition vs literal block-range intersection.
    #[test]
    fn overlap_predicate_matches_block_intersection() {
        let l = 8usize;
        let mut s = 11u64;
        for _ in 0..2000 {
            let li = 1 + (splitmix(&mut s) as usize % 7);
            let lj = 1 + (splitmix(&mut s) as usize % 7);
            let si = splitmix(&mut s) as u64 % (1u64 << (l - li));
            let sj = splitmix(&mut s) as u64 % (1u64 << (l - lj));
            let (a0, a1) = ((si as usize) << li, ((si + 1) as usize) << li);
            let (b0, b1) = ((sj as usize) << lj, ((sj + 1) as usize) << lj);
            let intersect = a0 < b1 && b0 < a1;
            assert_eq!(
                suffix_subcubes_overlap(si, l - li, sj, l - lj),
                intersect,
                "li={li} lj={lj} si={si} sj={sj}"
            );
        }
        // hand cases (blocks at l = 3: comp with suffix 0b10 (len 2) is the
        // smaller, block [4,6); suffix 0b1 (len 1) block [4,8))
        assert!(suffix_subcubes_overlap(0b11, 2, 0b1, 1)); // [6,8) in [4,8)
        assert!(suffix_subcubes_overlap(0b10, 2, 0b1, 1)); // [4,6) in [4,8)
        assert!(!suffix_subcubes_overlap(0b01, 2, 0b1, 1)); // [2,4) outside [4,8)
        assert!(suffix_subcubes_overlap(0b101, 3, 0b10, 2));
        assert!(suffix_subcubes_overlap(0b01, 2, 0b01, 2)); // equal lengths, equal
        assert!(!suffix_subcubes_overlap(0b01, 2, 0b10, 2)); // equal lengths, differ
    }

    /// Layout: canonical greedy assignment, production disjointness, capacity
    /// rejection.
    #[test]
    fn layout_disjoint_canonical() {
        let comps = vec![6, 5, 5, 4, 4, 3, 2, 2, 2];
        let lay = MosaicLayout::new(&comps).unwrap();
        assert_eq!(lay.l(), 8); // padded 6 -> 8 (at 6 the 6 fills the cube; the
                                // two 5s alone would fit at 7 but the 4s do not)
        assert_eq!(lay.n_components(), comps.len());
        for (i, &li) in comps.iter().enumerate() {
            assert_eq!(lay.log_len(i), li);
            assert!(lay.suffix(i) < (1u64 << lay.suffix_len(i)));
            assert_eq!(lay.block_start(i), (lay.suffix(i) as usize) << li);
        }
        // greedy canonical order: the biggest (6) gets suffix 0; the two 5s (in
        // input order) get the first free suffixes 2 and 3
        assert_eq!(lay.suffix(0), 0);
        assert_eq!(lay.suffix(1), 2);
        assert_eq!(lay.suffix(2), 3);

        // pairwise disjointness (the production check must hold)
        for i in 0..lay.n_components() {
            for j in (i + 1)..lay.n_components() {
                assert!(
                    !suffix_subcubes_overlap(
                        lay.suffix(i),
                        lay.suffix_len(i),
                        lay.suffix(j),
                        lay.suffix_len(j)
                    ),
                    "components {i},{j} overlap"
                );
            }
        }

        // capacity overflow rejected at a pinned l (new() would pad instead)
        assert!(MosaicLayout::with_log_len(&[4, 4, 4, 4, 4], 4).is_err());
        assert!(MosaicLayout::with_log_len(&[3, 3, 3, 3, 3, 3, 3, 3, 3], 3).is_err());
        // padded layout
        let lay2 = MosaicLayout::with_log_len(&comps, 10).unwrap();
        assert_eq!(lay2.l(), 10);
        for i in 0..lay2.n_components() {
            assert!(lay2.suffix_len(i) >= 2);
        }
        // component larger than l rejected
        assert!(MosaicLayout::with_log_len(&[5], 4).is_err());
        assert!(MosaicLayout::new(&[]).is_err());
    }

    /// [verify-time] The interval first-free assignment is EXACTLY the old
    /// brute-force `for c in 0..(1<<slen)` scan: same greedy order, same
    /// conflict predicate (suffix_subcubes_overlap), same smallest-free-c
    /// choice — differential-pinned over near-full registries (the T=2^20
    /// mosaic shape: many components, total filling the cube) and random
    /// shapes, plus the no-fit failure parity.
    #[test]
    fn first_free_matches_brute_force() {
        let brute = |comps: &[usize], l: usize| -> Result<Vec<u64>, String> {
            let n = comps.len();
            let mut order: Vec<usize> = (0..n).collect();
            order.sort_by(|&x, &y| comps[y].cmp(&comps[x]).then(x.cmp(&y)));
            let mut suffixes = vec![0u64; n];
            let mut assigned: Vec<(u64, usize)> = Vec::new();
            for &i in &order {
                let slen = l - comps[i];
                let mut chosen: Option<u64> = None;
                'cand: for c in 0..(1u64 << slen) {
                    for &(s2, slen2) in &assigned {
                        if suffix_subcubes_overlap(c, slen, s2, slen2) {
                            continue 'cand;
                        }
                    }
                    chosen = Some(c);
                    break;
                }
                let c = chosen.ok_or("no free suffix")?;
                suffixes[i] = c;
                assigned.push((c, slen));
            }
            Ok(suffixes)
        };
        // near-full registries (the mosaic shapes: total filling the cube)
        // and random shapes. Brute-force sizes stay small (the reference
        // scan is the O(2^slen) pathology this replaces); the interval
        // logic is size-independent.
        let mut s = 0xC0FFEEu64;
        let mut nx = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        let mut shapes: Vec<(Vec<usize>, usize)> = Vec::new();
        // dense mosaic-like: fill a cube of l with mixed sizes
        for l in [4usize, 6, 8, 10, 12, 14] {
            let mut comps = Vec::new();
            let mut used = 0usize;
            let cap = 1usize << l;
            while used < cap {
                let li = (nx() as usize) % (l / 2).max(1) + 1;
                if used + (1 << li) > cap {
                    if cap - used > 1 || used == cap {
                        break;
                    }
                    comps.push(0);
                    used += 1;
                    continue;
                }
                comps.push(li);
                used += 1 << li;
            }
            if !comps.is_empty() {
                shapes.push((comps, l));
            }
        }
        // random small shapes
        for _ in 0..300 {
            let l = 3 + (nx() as usize) % 10;
            let ncomp = 1 + (nx() as usize) % 12;
            let comps: Vec<usize> = (0..ncomp).map(|_| (nx() as usize) % l).collect();
            shapes.push((comps, l));
        }
        let mut checked = 0usize;
        for (comps, l) in shapes {
            let fast = MosaicLayout::with_log_len(&comps, l);
            let slow = brute(&comps, l);
            match (fast, slow) {
                (Ok(f), Ok(sl)) => {
                    assert_eq!(f.suffixes, sl, "comps {comps:?} l {l}");
                    checked += 1;
                }
                (Err(_), Err(_)) => checked += 1,
                (f, sl) => panic!("outcome mismatch {comps:?} l {l}: {f:?} vs {sl:?}"),
            }
        }
        assert!(
            checked > 300,
            "expected many differential cases, got {checked}"
        );
    }

    /// build_g placement matches the registry bit-for-bit (and zero outside).
    #[test]
    fn build_g_matches_registry() {
        let comps = vec![6, 6, 5, 3, 2];
        let mut s = 0xabcdefu64;
        let lay = MosaicLayout::with_log_len(&comps, 9).unwrap();
        assert_eq!(lay.l(), 9);
        let tables: Vec<Vec<u8>> = comps
            .iter()
            .map(|&li| rand_bits(&mut s, 1usize << li))
            .collect();
        let refs: Vec<&[u8]> = tables.iter().map(|t| t.as_slice()).collect();
        let g = build_g(&lay, &refs);
        assert_eq!(g.len(), 1usize << lay.l());
        let mut covered = vec![false; g.len()];
        for (i, t) in tables.iter().enumerate() {
            let start = lay.block_start(i);
            assert_eq!(&g[start..start + t.len()], t.as_slice(), "component {i}");
            for c in covered.iter_mut().take(start + t.len()).skip(start) {
                *c = true;
            }
        }
        for (idx, (&bit, &cov)) in g.iter().zip(covered.iter()).enumerate() {
            if !cov {
                assert_eq!(bit, 0, "index {idx} outside every subcube must be zero");
            }
        }
    }

    /// Free lift exactness: Ghat(r_i || s_i) == phat_i(r_i) via mpoly::mle_eval
    /// on both tables; 100 random instances, mixed sizes.
    #[test]
    fn lift_exactness() {
        let mut s = 0x1010_2020u64;
        for inst in 0..100u64 {
            let mut rng = s.wrapping_add(inst.wrapping_mul(0x9E37));
            let ncomp = 2 + (splitmix(&mut rng) as usize % 4);
            let comps: Vec<usize> = (0..ncomp)
                .map(|_| 2 + (splitmix(&mut rng) as usize % 4))
                .collect();
            let lay = MosaicLayout::with_log_len(&comps, 8).unwrap();
            let l = lay.l();
            let tables: Vec<Vec<u8>> = comps
                .iter()
                .map(|&li| rand_bits(&mut rng, 1usize << li))
                .collect();
            let refs: Vec<&[u8]> = tables.iter().map(|t| t.as_slice()).collect();
            let g = build_g(&lay, &refs);
            let gk: Vec<K> = g.iter().map(|&b| K((b & 1) as u128)).collect();
            for i in 0..ncomp {
                let r_i: Vec<F256> = (0..comps[i]).map(|_| rand_f256(&mut rng)).collect();
                let pk: Vec<K> = tables[i].iter().map(|&b| K((b & 1) as u128)).collect();
                let r = lift_claim(&lay, i, &r_i);
                assert_eq!(r.len(), l);
                assert_eq!(
                    mle_eval256(&gk, &r),
                    mle_eval256(&pk, &r_i),
                    "lift inst={inst} comp={i}"
                );
            }
        }
    }

    /// Batch round-trip + tamper: random mosaic of 20+ mixed-size components;
    /// honest batch verifies; flipping one bit of any component makes the
    /// dishonest transcript rejected end-to-end.
    #[test]
    fn batch_roundtrip_and_tamper() {
        let comps: Vec<usize> = vec![8, 7, 7, 6, 6, 6, 5, 5, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2];
        let l = 10usize;
        let mut rng = 0x5eed_1234u64;
        let lay = MosaicLayout::with_log_len(&comps, l).unwrap();
        let tables: Vec<Vec<u8>> = comps
            .iter()
            .map(|&li| rand_bits(&mut rng, 1usize << li))
            .collect();
        let refs: Vec<&[u8]> = tables.iter().map(|t| t.as_slice()).collect();
        let g = build_g(&lay, &refs);
        let gk: Vec<K> = g.iter().map(|&b| K((b & 1) as u128)).collect();

        // claims on every component at random points
        let mut claims: Vec<(usize, Vec<F256>, F256)> = Vec::new();
        for (i, &li) in comps.iter().enumerate() {
            let r_i: Vec<F256> = (0..li).map(|_| rand_f256(&mut rng)).collect();
            let pk: Vec<K> = tables[i].iter().map(|&b| K((b & 1) as u128)).collect();
            let v_i = mle_eval256(&pk, &r_i);
            claims.push((i, r_i, v_i));
        }

        let mut tp = Transcript::new("mosaic-test");
        absorb_statement(&mut tp, &claims);
        let out = prove_batch(&mut tp, &lay, &g, &claims);
        assert_eq!(out.v_G, mle_eval256(&gk, &out.r_G), "v_G == Ghat(r_G)");
        let mut tv = Transcript::new("mosaic-test");
        absorb_statement(&mut tv, &claims);
        assert!(verify_batch(&mut tv, &lay, &claims, &out.round_msgs, out.v_G).is_ok());

        // The verifier's direct (polylog) h~(r_G) must equal the
        // materialized h_table folded at r_G — random-point equivalence.
        {
            let mut rng2 = rng.wrapping_mul(0x1234567) | 1;
            let alphas: Vec<F256> = (0..claims.len()).map(|_| rand_f256(&mut rng2)).collect();
            let mut h = h_table(&lay, &claims, &alphas);
            mle_bind_all256(&mut h, &out.r_G);
            let mut direct = F256::ZERO;
            for ((i, r_i, _), &a) in claims.iter().zip(alphas.iter()) {
                let ll = lay.log_len(*i);
                let mut term = eq_points256(r_i, &out.r_G[..ll]);
                let suf_len = lay.l() - ll;
                if suf_len > 0 {
                    let suffix = lay.suffix(*i);
                    let suf_bits: Vec<F256> = (0..suf_len)
                        .map(|k| {
                            if (suffix >> k) & 1 == 1 {
                                F256::ONE
                            } else {
                                F256::ZERO
                            }
                        })
                        .collect();
                    term = term.mul(eq_points256(&suf_bits, &out.r_G[ll..]));
                }
                direct = direct.add(a.mul(term));
            }
            assert_eq!(h[0], direct, "direct h~(r_G) != materialized fold");
        }

        // wrong v_G rejected
        let mut tv = Transcript::new("mosaic-test");
        absorb_statement(&mut tv, &claims);
        assert!(verify_batch(
            &mut tv,
            &lay,
            &claims,
            &out.round_msgs,
            out.v_G.add(F256::ONE)
        )
        .is_err());

        // tamper: flip one bit of any component; dishonest transcript rejected
        for k in 0..comps.len() {
            let mut bad = tables.clone();
            bad[k][0] ^= 1;
            let bad_refs: Vec<&[u8]> = bad.iter().map(|t| t.as_slice()).collect();
            let g_bad = build_g(&lay, &bad_refs);
            let mut tp = Transcript::new("mosaic-test");
            absorb_statement(&mut tp, &claims);
            let out_bad = prove_batch(&mut tp, &lay, &g_bad, &claims);
            let mut tv = Transcript::new("mosaic-test");
            absorb_statement(&mut tv, &claims);
            assert!(
                verify_batch(&mut tv, &lay, &claims, &out_bad.round_msgs, out_bad.v_G).is_err(),
                "tampered component {k} accepted"
            );
        }

        // tamper one round message byte-wise: any single-byte change rejected
        for ri in 0..out.round_msgs.len() {
            for ci in 0..3 {
                for limb in 0..2 {
                    let mut msgs = out.round_msgs.clone();
                    if limb == 0 {
                        msgs[ri][ci].lo = K(msgs[ri][ci].lo.0 ^ 1);
                    } else {
                        msgs[ri][ci].hi = K(msgs[ri][ci].hi.0 ^ (1 << 100));
                    }
                    let mut tv = Transcript::new("mosaic-test");
                    absorb_statement(&mut tv, &claims);
                    assert!(
                        verify_batch(&mut tv, &lay, &claims, &msgs, out.v_G).is_err(),
                        "tampered round {ri} coeff {ci} limb {limb} accepted"
                    );
                }
            }
        }
    }

    /// Parallel folds are byte-identical across thread counts: the full
    /// batch + ring-switch transcript must not depend on ENCODE_THREADS
    /// (field addition is XOR, chunks are disjoint).
    #[test]
    fn batch_and_ringswitch_deterministic_across_threads() {
        use crate::commit::set_encode_threads;
        let _g = crate::commit::ENCODE_THREADS_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let comps: Vec<usize> = vec![10, 10, 10, 10];
        let l = 12usize;
        let mut rng = 0xD11u64;
        let lay = MosaicLayout::with_log_len(&comps, l).unwrap();
        let tables: Vec<Vec<u8>> = comps
            .iter()
            .map(|&li| rand_bits(&mut rng, 1usize << li))
            .collect();
        let refs: Vec<&[u8]> = tables.iter().map(|t| t.as_slice()).collect();
        let g = build_g(&lay, &refs);

        let mut claims: Vec<(usize, Vec<F256>, F256)> = Vec::new();
        for (i, &li) in comps.iter().enumerate() {
            let r_i: Vec<F256> = (0..li).map(|_| rand_f256(&mut rng)).collect();
            let pk: Vec<K> = tables[i].iter().map(|&b| K((b & 1) as u128)).collect();
            let v = mle_eval256(&pk, &r_i);
            claims.push((i, r_i, v));
        }

        let run = |nthreads: usize| -> Vec<u8> {
            set_encode_threads(nthreads);
            let mut tp = Transcript::new("mosaic-det");
            absorb_statement(&mut tp, &claims);
            let batch = prove_batch(&mut tp, &lay, &g, &claims);
            let rs = prove_ringswitch(&mut tp, &g, &batch.r_G, batch.v_G);
            let mut out = Vec::new();
            for m in &batch.round_msgs {
                for k in m {
                    out.extend_from_slice(&k.canonical_bytes());
                }
            }
            out.extend_from_slice(&rs.to_bytes());
            out
        };
        let b1 = run(1);
        for nthreads in [2usize, 7, 16] {
            let bn = run(nthreads);
            assert_eq!(b1, bn, "thread count {nthreads} changed the proof bytes");
        }
        set_encode_threads(0);
    }

    /// End-to-end: 20+ mixed-size components -> batch -> ring switch, with the
    /// ring-switch output claim checked against direct evaluation of P_G.
    #[test]
    fn end_to_end_mosaic_then_ringswitch() {
        let comps: Vec<usize> = vec![8, 7, 7, 6, 6, 6, 5, 5, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2];
        let l = 10usize;
        let mut rng = 0x1234_abcd_u64;
        let lay = MosaicLayout::with_log_len(&comps, l).unwrap();
        let tables: Vec<Vec<u8>> = comps
            .iter()
            .map(|&li| rand_bits(&mut rng, 1usize << li))
            .collect();
        let refs: Vec<&[u8]> = tables.iter().map(|t| t.as_slice()).collect();
        let g = build_g(&lay, &refs);
        let gk: Vec<K> = g.iter().map(|&b| K((b & 1) as u128)).collect();
        let packed = pack_bits(&g);

        let mut claims: Vec<(usize, Vec<F256>, F256)> = Vec::new();
        for (i, &li) in comps.iter().enumerate() {
            let r_i: Vec<F256> = (0..li).map(|_| rand_f256(&mut rng)).collect();
            let pk: Vec<K> = tables[i].iter().map(|&b| K((b & 1) as u128)).collect();
            let v_i = mle_eval256(&pk, &r_i);
            claims.push((i, r_i, v_i));
        }

        // honest chain
        let mut tp = Transcript::new("mosaic-e2e");
        absorb_statement(&mut tp, &claims);
        let batch = prove_batch(&mut tp, &lay, &g, &claims);
        assert_eq!(batch.v_G, mle_eval256(&gk, &batch.r_G));
        let rs = prove_ringswitch(&mut tp, &g, &batch.r_G, batch.v_G);

        let mut tv = Transcript::new("mosaic-e2e");
        absorb_statement(&mut tv, &claims);
        verify_batch(&mut tv, &lay, &claims, &batch.round_msgs, batch.v_G).expect("batch verify");
        let (r_eval, v_eval) =
            check_ringswitch(&mut tv, &batch.r_G, batch.v_G, &rs).expect("ringswitch verify");
        assert_eq!(r_eval.len(), l - F256_PACK_VARS + 1);
        assert_eq!(
            v_eval,
            mle_eval256(&packed, &r_eval),
            "v_eval == MLE_{{P_G}}(gamma||rho) directly"
        );

        // dishonest chain: flip one bit of any component -> rejected end-to-end
        let mut bad = tables.clone();
        bad[3][1] ^= 1;
        let bad_refs: Vec<&[u8]> = bad.iter().map(|t| t.as_slice()).collect();
        let g_bad = build_g(&lay, &bad_refs);
        let mut tp = Transcript::new("mosaic-e2e");
        absorb_statement(&mut tp, &claims);
        let batch_bad = prove_batch(&mut tp, &lay, &g_bad, &claims);
        let mut tv = Transcript::new("mosaic-e2e");
        absorb_statement(&mut tv, &claims);
        assert!(
            verify_batch(&mut tv, &lay, &claims, &batch_bad.round_msgs, batch_bad.v_G).is_err(),
            "dishonest transcript must be rejected by the batch identity"
        );
    }
}
