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
//! (i, r_i, v_i) — before entering): alpha_i per claim in order; then per round:
//! absorb the 3 round coefficients, draw the challenge. v_G is NOT absorbed
//! here; it is bound downstream through the ring-switch s-vector check.
//!
//! Determinism: sequential, fixed order everywhere.

use mfield::K;
use mhash::{dom, Transcript};
use mpoly::{eq_table, mle_bind_all};
#[cfg(test)]
use mpoly::mle_eval;

use crate::ringswitch::poly2_eval;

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
                return Err(format!(
                    "mosaic: component log-len {li} exceeds l = {l}"
                ));
            }
            log_lens.push(li);
        }
        let total: u128 = log_lens.iter().map(|&li| 1u128 << li).sum();
        if total > (1u128 << l) {
            return Err("mosaic: components exceed table capacity".to_string());
        }

        // Greedy suffix assignment: decreasing l_i, ties by input order; canonical
        // Boolean suffixes (first free in increasing order).
        let n = log_lens.len();
        let mut order: Vec<usize> = (0..n).collect();
        order.sort_by(|&x, &y| log_lens[y].cmp(&log_lens[x]).then(x.cmp(&y)));
        let mut suffixes = vec![0u64; n];
        let mut assigned: Vec<(u64, usize)> = Vec::with_capacity(n);
        for &i in &order {
            let slen = l - log_lens[i];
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
            let c = chosen.ok_or_else(|| {
                format!(
                    "mosaic: no free suffix for component {i} (log-len {})",
                    log_lens[i]
                )
            })?;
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
        Ok(MosaicLayout { log_lens, l, suffixes })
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
/// Boolean suffix on the high variables; Ghat(r) = phat_i(r_i).
pub fn lift_claim(layout: &MosaicLayout, i: usize, r_i: &[K]) -> Vec<K> {
    assert_eq!(r_i.len(), layout.log_len(i), "component {i} point size");
    let sfx = layout.suffix(i);
    let mut r = Vec::with_capacity(layout.l());
    r.extend_from_slice(r_i);
    for k in 0..layout.suffix_len(i) {
        r.push(K(((sfx >> k) & 1) as u128));
    }
    r
}

/// h(x) = sum_i alpha_i * eq(r_i || s_i, x) over {0,1}^l. The suffix s_i is
/// Boolean, so eq(s_i, x_high) is the delta at s_i: h places
/// alpha_i * eq(r_i, .) into component i's block — O(2^{l_i}) per claim, not
/// O(2^l). Values are identical to the streamed form (same function).
fn h_table(layout: &MosaicLayout, claims: &[(usize, Vec<K>, K)], alphas: &[K]) -> Vec<K> {
    let mut h = vec![K::ZERO; 1usize << layout.l()];
    for ((i, r_i, _), &a) in claims.iter().zip(alphas.iter()) {
        let e = eq_table(r_i);
        let start = layout.block_start(*i);
        let block = &mut h[start..start + e.len()];
        if a == K::ONE {
            for (hj, ej) in block.iter_mut().zip(e.iter()) {
                *hj = *hj + *ej;
            }
        } else {
            for (hj, ej) in block.iter_mut().zip(e.iter()) {
                *hj = *hj + a.mul(*ej);
            }
        }
    }
    h
}

fn validate_claims(layout: &MosaicLayout, claims: &[(usize, Vec<K>, K)]) -> Result<(), String> {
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

/// Batch prover output: the terminal point r_G, the claimed Ghat(r_G) = v_G, and
/// the l round messages (3 coefficients each).
#[derive(Clone, Debug)]
pub struct BatchOutput {
    pub r_G: Vec<K>,
    pub v_G: K,
    pub round_msgs: Vec<[K; 3]>,
}

/// Batching prover: reduces the claims (i, r_i, v_i) to one claim Ghat(r_G) = v_G
/// on the mosaic table. `g_bits` is the full G bit table (len 2^l). Continues
/// `transcript`.
pub fn prove_batch(
    transcript: &mut Transcript,
    layout: &MosaicLayout,
    g_bits: &[u8],
    claims: &[(usize, Vec<K>, K)],
) -> BatchOutput {
    assert_eq!(g_bits.len(), 1usize << layout.l(), "g table size");
    validate_claims(layout, claims).expect("prover: malformed claims");

    let alphas: Vec<K> = claims
        .iter()
        .map(|_| transcript.challenge_field(dom::MOSAIC))
        .collect();

    let mut b = h_table(layout, claims, &alphas);
    // a starts as the {0,1} table g_bits: the bit0 round runs mask-based.
    let (round_msgs, _chals, v_G) =
        crate::ringswitch::sumcheck2_prove_bits_a(transcript, dom::MOSAIC, g_bits, &mut b);
    BatchOutput { r_G: _chals, v_G, round_msgs }
}

/// Batching verifier: checks the rounds and the terminal identity
/// h(r_G) * v_G == last round polynomial at the last challenge, recomputing the
/// h table itself (verifier-evaluable, O(Nc * 2^l) + O(2^l * l)).
pub fn verify_batch(
    transcript: &mut Transcript,
    layout: &MosaicLayout,
    claims: &[(usize, Vec<K>, K)],
    round_msgs: &[[K; 3]],
    v_G: K,
) -> Result<(), String> {
    validate_claims(layout, claims)?;
    if round_msgs.len() != layout.l() {
        return Err(format!(
            "mosaic batch: expected {} round messages, got {}",
            layout.l(),
            round_msgs.len()
        ));
    }

    let alphas: Vec<K> = claims
        .iter()
        .map(|_| transcript.challenge_field(dom::MOSAIC))
        .collect();

    let mut claim = K::ZERO;
    for ((_, _, v), &a) in claims.iter().zip(alphas.iter()) {
        claim = claim + a.mul(*v);
    }

    let mut r_G = Vec::with_capacity(layout.l());
    for (ri, cmsg) in round_msgs.iter().enumerate() {
        transcript.absorb_fields(dom::MOSAIC, cmsg);
        if cmsg[1] + cmsg[2] != claim {
            return Err(format!("mosaic batch: round {ri} sum check failed"));
        }
        let rho = transcript.challenge_field(dom::MOSAIC);
        r_G.push(rho);
        claim = poly2_eval(cmsg, rho);
    }

    // verifier recomputes h folded at r_G itself
    let mut h = h_table(layout, claims, &alphas);
    mle_bind_all(&mut h, &r_G);
    if h[0].mul(v_G) != claim {
        return Err("mosaic batch: terminal check failed".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ringswitch::{check_ringswitch, pack_bits, prove_ringswitch};

    fn splitmix(s: &mut u64) -> u64 {
        *s = s.wrapping_add(0x9E3779B97F4A7C15);
        let z = *s;
        let z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB)
    }

    fn rand_k(s: &mut u64) -> K {
        let lo = splitmix(s) as u128;
        let hi = splitmix(s) as u128;
        K((hi << 64) | lo)
    }

    fn rand_bits(s: &mut u64, n: usize) -> Vec<u8> {
        (0..n).map(|_| (splitmix(s) & 1) as u8).collect()
    }

    fn absorb_statement(t: &mut Transcript, claims: &[(usize, Vec<K>, K)]) {
        for (i, r, v) in claims {
            t.absorb_u32(dom::MOSAIC, *i as u32);
            t.absorb_fields(dom::MOSAIC, r);
            t.absorb_field(dom::MOSAIC, *v);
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
            let comps: Vec<usize> = (0..ncomp).map(|_| 2 + (splitmix(&mut rng) as usize % 4)).collect();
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
                let r_i: Vec<K> = (0..comps[i]).map(|_| rand_k(&mut rng)).collect();
                let pk: Vec<K> = tables[i].iter().map(|&b| K((b & 1) as u128)).collect();
                let r = lift_claim(&lay, i, &r_i);
                assert_eq!(r.len(), l);
                assert_eq!(
                    mle_eval(&gk, &r),
                    mle_eval(&pk, &r_i),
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
        let mut claims: Vec<(usize, Vec<K>, K)> = Vec::new();
        for (i, &li) in comps.iter().enumerate() {
            let r_i: Vec<K> = (0..li).map(|_| rand_k(&mut rng)).collect();
            let pk: Vec<K> = tables[i].iter().map(|&b| K((b & 1) as u128)).collect();
            let v_i = mle_eval(&pk, &r_i);
            claims.push((i, r_i, v_i));
        }

        let mut tp = Transcript::new("mosaic-test");
        absorb_statement(&mut tp, &claims);
        let out = prove_batch(&mut tp, &lay, &g, &claims);
        assert_eq!(out.v_G, mle_eval(&gk, &out.r_G), "v_G == Ghat(r_G)");
        let mut tv = Transcript::new("mosaic-test");
        absorb_statement(&mut tv, &claims);
        assert!(verify_batch(&mut tv, &lay, &claims, &out.round_msgs, out.v_G).is_ok());

        // wrong v_G rejected
        let mut tv = Transcript::new("mosaic-test");
        absorb_statement(&mut tv, &claims);
        assert!(verify_batch(&mut tv, &lay, &claims, &out.round_msgs, out.v_G + K::ONE).is_err());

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

        // tamper one round message byte-wise: any single-coefficient change rejected
        for ri in 0..out.round_msgs.len() {
            for ci in 0..3 {
                let mut msgs = out.round_msgs.clone();
                msgs[ri][ci] = msgs[ri][ci] + K::ONE;
                let mut tv = Transcript::new("mosaic-test");
                absorb_statement(&mut tv, &claims);
                assert!(
                    verify_batch(&mut tv, &lay, &claims, &msgs, out.v_G).is_err(),
                    "tampered round {ri} coeff {ci} accepted"
                );
            }
        }
    }

    /// Parallel folds are byte-identical across thread counts: the full
    /// batch + ring-switch transcript must not depend on ENCODE_THREADS
    /// (field addition is XOR, chunks are disjoint).
    #[test]
    fn batch_and_ringswitch_deterministic_across_threads() {
        use crate::commit::set_encode_threads;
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

        let mut claims: Vec<(usize, Vec<K>, K)> = Vec::new();
        for (i, &li) in comps.iter().enumerate() {
            let r_i: Vec<K> = (0..li).map(|_| rand_k(&mut rng)).collect();
            let pk: Vec<K> = tables[i].iter().map(|&b| K((b & 1) as u128)).collect();
            let v = mle_eval(&pk, &r_i);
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

        let mut claims: Vec<(usize, Vec<K>, K)> = Vec::new();
        for (i, &li) in comps.iter().enumerate() {
            let r_i: Vec<K> = (0..li).map(|_| rand_k(&mut rng)).collect();
            let pk: Vec<K> = tables[i].iter().map(|&b| K((b & 1) as u128)).collect();
            let v_i = mle_eval(&pk, &r_i);
            claims.push((i, r_i, v_i));
        }

        // honest chain
        let mut tp = Transcript::new("mosaic-e2e");
        absorb_statement(&mut tp, &claims);
        let batch = prove_batch(&mut tp, &lay, &g, &claims);
        assert_eq!(batch.v_G, mle_eval(&gk, &batch.r_G));
        let rs = prove_ringswitch(&mut tp, &g, &batch.r_G, batch.v_G);

        let mut tv = Transcript::new("mosaic-e2e");
        absorb_statement(&mut tv, &claims);
        verify_batch(&mut tv, &lay, &claims, &batch.round_msgs, batch.v_G)
            .expect("batch verify");
        let (rho, vstar) =
            check_ringswitch(&mut tv, &batch.r_G, batch.v_G, &rs).expect("ringswitch verify");
        assert_eq!(rho.len(), l - 7);
        assert_eq!(vstar, mle_eval(&packed, &rho), "v* == P_G(rho) directly");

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
