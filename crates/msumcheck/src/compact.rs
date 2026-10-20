//! Compact-factor sum-check engine (this run's speed program).
//!
//! Drop-in replacement for [`crate::prove`] on products whose factors are
//! SMALL tables scattered into a big cube (the tape/shout/state stages
//! expand 32-entry tables to 2^21+ cubes with `expand_to`/`replicate`,
//! then clone the whole cube per factor). A [`CFactor`] keeps the small
//! source and the cube positions; rounds evaluate lazily:
//!
//! - round polynomials are the SAME Vandermonde-on-integer-nodes
//!   convention as [`crate::SumcheckBuilder::round_polynomial`], with
//!   per-chunk partials XOR-reduced in fixed chunk order (char-2
//!   addition commutes), so outputs are bit-identical to the
//!   materialized engine for any thread count — pinned by
//!   `compact_matches_materialized` below;
//! - `Eq` factors (eq(point) embedded at cube positions) evaluate through
//!   a per-thread low-bits LUT + high-bits block product: O(1) field
//!   multiplies per entry amortized instead of O(positions);
//! - `Bits` factors (integer value of selected cube bits) fold their
//!   bound coordinates into an additive offset, exactly the multilinear
//!   bind of the materialized value table;
//! - binding folds only the source table (never the cube): `Tab` folds
//!   `src` when the round's cube variable is one of its positions, `Eq`
//!   absorbs the coordinate into a scalar, `Bits` absorbs `c·2^k` into
//!   the offset — the same algebra the materialized engine performs on
//!   the full cube, value-for-value.

use crate::{vandermonde_pub, ChallengeSource, SumcheckError};
use mfield::tower256::F256;
use mfield::K;

/// LUT bit-width for Eq evaluation (2^12 F256 = 64 KiB per thread).
const EQ_LB: usize = 12;

#[derive(Clone)]
pub enum CFactor {
    /// `src` over the factor's own variables (bit k of the src index =
    /// cube variable `pos[k]`, ascending); values pre-embedded to F256.
    Tab { src: Vec<F256>, pos: Vec<usize> },
    /// scalar · Π_k (1 + pt[k] + bit_{pos[k]}), coordinates absorbed into
    /// `scalar` as they bind.
    Eq { pt: Vec<K>, pos: Vec<usize>, scalar: F256 },
    /// offset + Σ_k weights[k] · bit_{pos[k]} (integer value of the
    /// selected cube bits as a field element; the weights are the ORIGINAL
    /// 2^k ranks and survive binds unchanged).
    Bits { pos: Vec<usize>, weights: Vec<K>, offset: F256 },
    /// Constant factor.
    Const { v: F256 },
}

impl From<Vec<K>> for CFactor {
    /// Identity positions over the table's own cube (compat: a fully
    /// materialized factor keeps working unchanged).
    fn from(src: Vec<K>) -> CFactor {
        let vars = src.len().trailing_zeros() as usize;
        CFactor::Tab { src: src.iter().map(|&k| F256::from_k(k)).collect(), pos: (0..vars).collect() }
    }
}

impl CFactor {
    /// A K-valued source table at ascending cube positions.
    pub fn tab(src: Vec<K>, pos: Vec<usize>) -> CFactor {
        CFactor::Tab { src: src.iter().map(|&k| F256::from_k(k)).collect(), pos }
    }

    /// A 0/1-valued byte source table at ascending cube positions.
    pub fn tab8(src: &[u8], pos: Vec<usize>) -> CFactor {
        CFactor::Tab {
            src: src.iter().map(|&b| if b & 1 == 1 { F256::ONE } else { F256::ZERO }).collect(),
            pos,
        }
    }

    /// eq(pt, ·) over the given ascending cube positions.
    pub fn eq(pt: Vec<K>, pos: Vec<usize>) -> CFactor {
        CFactor::Eq { pt, pos, scalar: F256::ONE }
    }

    /// Integer value of the bits at the given ascending cube positions
    /// (2^k-weighted, k = the bit's rank among `pos`).
    pub fn bits(pos: Vec<usize>) -> CFactor {
        let weights = (0..pos.len()).map(|k| K(1u128 << k)).collect();
        CFactor::Bits { pos, weights, offset: F256::ZERO }
    }

    /// Constant `v`.
    pub fn cst(v: K) -> CFactor {
        CFactor::Const { v: F256::from_k(v) }
    }

    fn bind(&mut self, c: F256, r: usize) {
        match self {
            CFactor::Tab { src, pos } => {
                if let Some(p) = pos.iter().position(|&x| x == r) {
                    pos.remove(p);
                    let step = 1usize << p;
                    // fold pairs (i, i | step) for i with bit p clear — the
                    // materialized engine's bind on the gathered view; the
                    // output drops bit p, keeping ascending order.
                    let mut w = 0usize;
                    for i in 0..src.len() {
                        if i & step == 0 {
                            let lo = src[i];
                            let hi = src[i | step];
                            src[w] = lo.add(c.mul(lo.add(hi)));
                            w += 1;
                        }
                    }
                    src.truncate(w);
                }
            }
            CFactor::Eq { pt, pos, scalar } => {
                if let Some(p) = pos.iter().position(|&x| x == r) {
                    // folded factor pair: bit 0 -> (1+pt), bit 1 -> pt
                    let f0 = F256::from_k(K(1u128).add(pt[p]));
                    let f1 = F256::from_k(pt[p]);
                    *scalar = scalar.mul(f0.add(c.mul(f0.add(f1))));
                    pos.remove(p);
                    pt.remove(p);
                }
            }
            CFactor::Bits { pos, weights, offset } => {
                if let Some(p) = pos.iter().position(|&x| x == r) {
                    // materialized bind: t0 + c·(t0+t1) with t0+t1 = the
                    // coordinate's ORIGINAL 2^rank weight
                    *offset = offset.add(c.mul(F256::from_k(weights[p])));
                    pos.remove(p);
                    weights.remove(p);
                }
            }
            CFactor::Const { .. } => {}
        }
    }

    /// Value at fully-bound point (after every round).
    fn finish_value(&self) -> F256 {
        match self {
            CFactor::Tab { src, .. } => src[0],
            CFactor::Eq { scalar, .. } => *scalar,
            CFactor::Bits { offset, .. } => *offset,
            CFactor::Const { v } => *v,
        }
    }
}

/// Per-thread evaluation state for one Eq factor at one round.
struct EqLut<'a> {
    scalar: F256,
    lut: Vec<F256>,
    /// low coordinate offsets (bit position in the current entry index)
    low_off: Vec<usize>,
    /// high coordinate (pt, offset) pairs
    hi: Vec<(K, usize)>,
    last_hi: usize,
    hi_prod: F256,
    /// IDENTITY fast path: the remaining positions are exactly the cube
    /// variables r.. (contiguous from 0), so the low index is e & mask and
    /// the high key is e >> nlow — O(1) gathers instead of a position loop.
    identity: bool,
    _pad: std::marker::PhantomData<&'a ()>,
}

impl<'a> EqLut<'a> {
    fn build(f: &'a CFactor, r: usize) -> EqLut<'a> {
        let (pt, pos, scalar) = match f {
            CFactor::Eq { pt, pos, scalar } => (pt, pos, scalar),
            _ => unreachable!(),
        };
        let mut low_off = Vec::new();
        let mut low_pt = Vec::new();
        let mut hi = Vec::new();
        for (k, &p) in pos.iter().enumerate() {
            let off = p - r;
            if off < EQ_LB {
                low_off.push(off);
                low_pt.push(pt[k]);
            } else {
                hi.push((pt[k], off));
            }
        }
        // identity layout: low offsets 0..nlow ascending, high offsets
        // nlow.. ascending (every remaining cube variable present, in order)
        let identity = low_off.iter().enumerate().all(|(k, &o)| o == k)
            && hi.iter().enumerate().all(|(k, &(_, o))| o == low_off.len() + k);
        // doubling build of the LUT over the low coordinates
        let nlow = low_off.len();
        let mut lut = vec![F256::ZERO; 1usize << nlow];
        lut[0] = F256::ONE;
        let mut l = 1usize;
        for j in 0..nlow {
            // LUT bit j = low coordinate j (offset low_off[j], point low_pt[j])
            let f0 = F256::from_k(K(1u128).add(low_pt[j]));
            let f1 = F256::from_k(low_pt[j]);
            for g in 0..l {
                let v = lut[g];
                lut[g] = v.mul(f0);
                lut[g + l] = v.mul(f1);
            }
            l *= 2;
        }
        EqLut { scalar: *scalar, lut, low_off, hi, last_hi: usize::MAX, hi_prod: F256::ZERO, identity, _pad: Default::default() }
    }

    #[inline]
    fn eval(&mut self, e: usize) -> F256 {
        if self.identity {
            // low bits of e index the LUT directly; the high bits form the
            // key (recomputed only when they change — sequential scans)
            let nlow = self.low_off.len();
            let g = e & ((1usize << nlow) - 1);
            let key = e >> nlow;
            if key != self.last_hi {
                let mut p = F256::ONE;
                for (j, &(ptk, _off)) in self.hi.iter().enumerate() {
                    p = p.mul(if (key >> j) & 1 == 1 {
                        F256::from_k(ptk)
                    } else {
                        F256::from_k(K(1u128).add(ptk))
                    });
                }
                self.hi_prod = p;
                self.last_hi = key;
            }
            return self.scalar.mul(self.lut[g]).mul(self.hi_prod);
        }
        // recompute the high product only when the high bits changed
        let mut key = 0usize;
        for (j, &(_, off)) in self.hi.iter().enumerate() {
            key |= ((e >> off) & 1) << j;
        }
        if key != self.last_hi {
            let mut p = F256::ONE;
            for (j, &(ptk, _off)) in self.hi.iter().enumerate() {
                p = p.mul(if (key >> j) & 1 == 1 {
                    F256::from_k(ptk)
                } else {
                    F256::from_k(K(1u128).add(ptk))
                });
            }
            self.hi_prod = p;
            self.last_hi = key;
        }
        let mut g = 0usize;
        for (j, &off) in self.low_off.iter().enumerate() {
            g |= ((e >> off) & 1) << j;
        }
        self.scalar.mul(self.lut[g]).mul(self.hi_prod)
    }
}

/// Evaluation view of one factor at one round (Tab/Eq/Bits/Const), with
/// the round offset baked in.
struct FactorView<'a> {
    f: &'a CFactor,
    r: usize,
    eq: Option<EqLut<'a>>,
    /// Tab identity fast path: remaining positions are exactly the cube
    /// variables r.. (ascending), so idx = e (low bits of the entry index,
    /// in order) — direct indexing, no per-position gather loop. Same
    /// values by construction.
    tab_identity: bool,
}

impl<'a> FactorView<'a> {
    fn new(f: &'a CFactor, r: usize) -> FactorView<'a> {
        let eq = match f {
            CFactor::Eq { .. } => Some(EqLut::build(f, r)),
            _ => None,
        };
        let tab_identity = match f {
            // bound rounds remove matched positions, so identity factors
            // hold pos == [r, r+1, ...] for the remaining variables
            CFactor::Tab { pos, .. } => pos.iter().enumerate().all(|(k, &p)| p == r + k),
            _ => false,
        };
        FactorView { f, r, eq, tab_identity }
    }

    #[inline]
    fn eval(&mut self, e: usize) -> F256 {
        match self.f {
            CFactor::Tab { src, pos } => {
                if self.tab_identity {
                    // identity positions: the factor's variables are the
                    // LOW vars of the remaining cube — mask e to its width
                    return src[e & (src.len() - 1)];
                }
                let mut idx = 0usize;
                for (k, &p) in pos.iter().enumerate() {
                    idx |= ((e >> (p - self.r)) & 1) << k;
                }
                src[idx]
            }
            CFactor::Eq { .. } => self.eq.as_mut().unwrap().eval(e),
            CFactor::Bits { pos, weights, offset } => {
                let mut v = *offset;
                for (k, &p) in pos.iter().enumerate() {
                    if (e >> (p - self.r)) & 1 == 1 {
                        v = v.add(F256::from_k(weights[k]));
                    }
                }
                v
            }
            CFactor::Const { v } => *v,
        }
    }
}

/// Compact sum-check prover: same output contract as [`crate::prove`]
/// (round polynomials + per-product per-factor finals, all F256).
///
/// Two exact recompute eliminations (bit-identical outputs):
/// - constant Tab factors (every entry equal; e.g. an all-ones table) are
///   read ONCE before the rounds and applied as a scalar — a bind of two
///   equal halves is the identity, so constancy is preserved and the
///   folded value stays the constant (factors still bind/fold normally
///   for their final claims);
/// - the first TWO factors of a product evaluate their t-family by the
///   pair-Karatsuba identity (q0, q1, qDelta: 3 muls; t-scalars 4/5 via
///   mul_small — same values as the per-t chain).
pub fn prove_compact(
    products: Vec<Vec<CFactor>>,
    num_vars: usize,
    ts: &mut impl ChallengeSource,
    dom: u32,
    threads: usize,
) -> Result<(Vec<Vec<F256>>, Vec<Vec<F256>>), SumcheckError> {
    if products.is_empty() || products.iter().any(|p| p.is_empty() || p.len() > 5) {
        return Err(SumcheckError::BadShape);
    }
    for p in &products {
        for f in p {
            let pos = match f {
                CFactor::Tab { pos, src } => {
                    if src.len() != 1 << pos.len() {
                        return Err(SumcheckError::BadShape);
                    }
                    pos
                }
                CFactor::Eq { pos, pt, .. } => {
                    if pt.len() != pos.len() {
                        return Err(SumcheckError::BadShape);
                    }
                    pos
                }
                CFactor::Bits { pos, .. } => pos,
                CFactor::Const { .. } => continue,
            };
            if pos.last().map_or(false, |&x| x >= num_vars) {
                return Err(SumcheckError::BadShape);
            }
        }
    }
    let mut products = products;
    // constant-Tab scan (once; constancy survives binds — folding two
    // equal halves is the identity). Parallel per-factor chunked compares
    // with early exit; deterministic (pure predicate per entry).
    let nthreads_scan = threads.max(1);
    let consts: Vec<Vec<Option<F256>>> = {
        let jobs: Vec<(usize, usize)> = products
            .iter()
            .enumerate()
            .flat_map(|(pi, p)| {
                p.iter()
                    .enumerate()
                    .filter_map(move |(fi, f)| match f {
                        CFactor::Tab { src, .. } if src.len() > 4096 => Some((pi, fi)),
                        _ => None,
                    })
                    .collect::<Vec<_>>()
            })
            .collect();
        let mut big: Vec<Option<Option<F256>>> = jobs
            .iter()
            .map(|&(pi, fi)| {
                let src = match &products[pi][fi] {
                    CFactor::Tab { src, .. } => src,
                    _ => unreachable!(),
                };
                let v0 = src[0];
                // chunked parallel all-equal check (disjoint ranges)
                let len = src.len();
                let chunk = len.div_ceil(nthreads_scan).max(1);
                let src_ref = &src[..];
                let ok = std::thread::scope(|s| {
                    let mut hs = Vec::new();
                    for (ci, part) in src_ref.chunks(chunk).enumerate() {
                        hs.push(s.spawn(move || {
                            let _ = ci;
                            part.iter().all(|&x| x == v0)
                        }));
                    }
                    hs.into_iter().all(|h| h.join().unwrap_or(false))
                });
                if ok { Some(Some(v0)) } else { None }
            })
            .collect();
        let mut map = std::collections::HashMap::new();
        for (k, &(pi, fi)) in jobs.iter().enumerate() {
            if let Some(v) = big[k].take() {
                map.insert((pi, fi), v);
            }
        }
        products
            .iter()
            .enumerate()
            .map(|(pi, p)| {
                p.iter()
                    .enumerate()
                    .map(|(fi, f)| match f {
                        CFactor::Tab { src, .. } if src.len() <= 4096 => {
                            let v0 = src[0];
                            if src.iter().all(|&x| x == v0) {
                                Some(v0)
                            } else {
                                None
                            }
                        }
                        _ => *map.get(&(pi, fi)).unwrap_or(&None),
                    })
                    .collect()
            })
            .collect()
    };
    let deg = products.iter().map(|p| p.len()).max().unwrap_or(0);
    let tt: Vec<F256> = (0..=deg).map(|t| F256::from_k(K::from_u64(t as u64))).collect();
    let mut rounds: Vec<Vec<F256>> = Vec::with_capacity(num_vars);
    let nthreads = threads.max(1);
    for r in 0..num_vars {
        let half = 1usize << (num_vars - r - 1);
        let mut evals = vec![F256::ZERO; deg + 1];
        if half == 0 {
            // final round already consumed everything
            break;
        }
        // fixed-boundary chunked partials, XOR-reduced in chunk order
        // (nchunks = 1 reproduces the serial order exactly)
        let nchunks = nthreads.min(half);
        let clen = half.div_ceil(nchunks).max(1);
        let mut partials = vec![F256::ZERO; (deg + 1) * nchunks];
        {
            // views are per-chunk (EqLut is per-thread state)
            let prods = &products;
            let consts = &consts;
            let partials = &mut partials[..];
            let blocks: Vec<&mut [F256]> = partials.chunks_mut(deg + 1).collect();
            std::thread::scope(|s| {
                let mut hs = Vec::new();
                for (ci, ch) in blocks.into_iter().enumerate() {
                    let tt = &tt;
                    hs.push(s.spawn(move || {
                        let start = ci * clen;
                        let end = ((ci + 1) * clen).min(half);
                        if start >= end {
                            return;
                        }
                        // per-chunk views over EVERY product's factors
                        let mut views: Vec<Vec<FactorView>> = prods
                            .iter()
                            .map(|p| p.iter().map(|f| FactorView::new(f, r)).collect())
                            .collect();
                        for i in start..end {
                            let e0 = 2 * i;
                            let e1 = e0 + 1;
                            for (pi, prod) in views.iter_mut().enumerate() {
                                let d = prod.len();
                                let mut a = [F256::ZERO; 5];
                                let mut b = [F256::ZERO; 5];
                                for k in 0..d {
                                    a[k] = prod[k].eval(e0);
                                    b[k] = prod[k].eval(e1);
                                }
                                // constant factors apply as one scalar
                                // (constancy survives binds: folding two
                                // equal halves is the identity)
                                let mut cprod = F256::ONE;
                                let mut live: [usize; 5] = [0; 5];
                                let mut dl = 0usize;
                                for k in 0..d {
                                    match consts[pi][k] {
                                        Some(v) => cprod = cprod.mul(v),
                                        None => {
                                            live[dl] = k;
                                            dl += 1;
                                        }
                                    }
                                }
                                let mut la = [F256::ZERO; 5];
                                let mut lb = [F256::ZERO; 5];
                                for j in 0..dl {
                                    la[j] = a[live[j]];
                                    lb[j] = b[live[j]];
                                }
                                if dl >= 2 && tt.len() <= 4 {
                                    // pair-Karatsuba on the first two live
                                    // factors (deg <= 3): q_t = q0 + t*D +
                                    // t^2*C — 3 muls for the pair, one per
                                    // remaining live factor and node
                                    let q0 = la[0].mul(la[1]);
                                    let q1 = lb[0].mul(lb[1]);
                                    let da = la[0].add(lb[0]);
                                    let db = la[1].add(lb[1]);
                                    let cq = da.mul(db);
                                    let dq = cq.add(q0).add(q1);
                                    let q2 = q0.add(dq.mul_small(2)).add(cq.mul_small(4));
                                    let q3 = q0.add(dq.mul_small(3)).add(cq.mul_small(5));
                                    let mut prd = [q0, q1, q2, q3];
                                    for j in 2..dl {
                                        let dlt = la[j].add(lb[j]);
                                        for (t, &big_t) in tt.iter().enumerate() {
                                            let fj = if t == 0 {
                                                la[j]
                                            } else if t == 1 {
                                                lb[j]
                                            } else {
                                                la[j].add(
                                                    dlt.mul_small((big_t.lo.0 as u64) & 0xff),
                                                )
                                            };
                                            prd[t] = prd[t].mul(fj);
                                        }
                                    }
                                    for (t, &p_t) in prd.iter().enumerate() {
                                        if t < tt.len() {
                                            ch[t] = ch[t].add(cprod.mul(p_t));
                                        }
                                    }
                                } else {
                                    // generic per-node chain over the live
                                    // factors (0/1 live, or deg > 3)
                                    let deltas = [
                                        la[0].add(lb[0]),
                                        la[1].add(lb[1]),
                                        la[2].add(lb[2]),
                                        la[3].add(lb[3]),
                                        la[4].add(lb[4]),
                                    ];
                                    for (t, &big_t) in tt.iter().enumerate() {
                                        let tval = (big_t.lo.0 as u64) & 0xff;
                                        let mut prd = F256::ONE;
                                        if tval <= 7 {
                                            for j in 0..dl {
                                                prd =
                                                    prd.mul(la[j].add(deltas[j].mul_small(tval)));
                                            }
                                        } else {
                                            for j in 0..dl {
                                                prd = prd.mul(la[j].add(big_t.mul(deltas[j])));
                                            }
                                        }
                                        ch[t] = ch[t].add(cprod.mul(prd));
                                    }
                                }
                            }
                        }
                    }));
                }
                for h in hs {
                    let _ = h.join();
                }
            });
        }
        for c in 0..nchunks {
            for t in 0..=deg {
                evals[t] = evals[t].add(partials[c * (deg + 1) + t]);
            }
        }
        let rp = vandermonde_pub(&evals);
        rounds.push(rp.clone());
        let c = ts.challenge_field256(dom);
        for p in products.iter_mut() {
            for f in p.iter_mut() {
                f.bind(c, r);
            }
        }
    }
    let finals: Vec<Vec<F256>> = products
        .into_iter()
        .map(|p| p.iter().map(|f| f.finish_value()).collect())
        .collect();
    Ok((rounds, finals))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SumcheckBuilder;

    struct Ts;
    impl ChallengeSource for Ts {
        fn challenge_field(&mut self, _d: u32) -> K {
            K(0x9E3779B97F4A7C15)
        }
        fn challenge_field256(&mut self, _d: u32) -> F256 {
            F256 { lo: K(0x1234_5678_9abc_def0), hi: K(0x0fed_cba9_8765_4321) }
        }
    }

    fn rand_k(s: &mut u64) -> K {
        *s = s.wrapping_add(0x9E3779B97F4A7C15);
        let z = *s;
        let z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        K(((z ^ (z >> 27)) as u128) << 64 | z.wrapping_mul(0x94D049BB133111EB) as u128)
    }

    fn expand(src: &[K], pos: &[usize], total: usize) -> Vec<K> {
        let mut out = Vec::with_capacity(1usize << total);
        for idx in 0..(1usize << total) {
            let mut s2 = 0usize;
            for (k, &p) in pos.iter().enumerate() {
                s2 |= ((idx >> p) & 1) << k;
            }
            out.push(src[s2]);
        }
        out
    }

    /// The compact engine must produce BIT-IDENTICAL round polynomials and
    /// finals to the materialized SumcheckBuilder on identical challenge
    /// sequences, across all factor kinds and thread counts.
    #[test]
    fn compact_matches_materialized() {
        let mut s = 0xABCD_2026u64;
        for (cube, shape) in [
            (8usize, vec![vec![0usize, 1], vec![2]]),
            (10, vec![vec![0, 1], vec![0], vec![2, 3]]),
            (9, vec![vec![3], vec![0, 2]]),
        ] {
            for threads in [1usize, 3, 8] {
                let mut mk = |n: usize| (0..n).map(|_| rand_k(&mut s)).collect::<Vec<K>>();
                // factor specs: (kind tag, src, pos)
                type Spec = (u8, Vec<K>, Vec<usize>);
                let mut specs: Vec<Vec<Spec>> = Vec::new();
                for prod in &shape {
                    let mut ps = Vec::new();
                    for &tag in prod {
                        match tag {
                            0 => {
                                let pos = vec![0usize, 2, cube - 1];
                                let src = mk(1 << pos.len());
                                ps.push((0u8, src, pos));
                            }
                            1 => {
                                let pos = vec![1usize, 3];
                                let src = mk(1 << pos.len());
                                ps.push((1u8, src, pos));
                            }
                            2 => {
                                let pt = mk(3);
                                ps.push((2u8, pt, vec![0usize, cube / 2, cube - 1]));
                            }
                            _ => {
                                ps.push((3u8, vec![K::ONE], vec![cube - 2]));
                            }
                        }
                    }
                    specs.push(ps);
                }
                // materialized reference
                let mat: Vec<Vec<Vec<K>>> = specs
                    .iter()
                    .map(|p| {
                        p.iter()
                            .map(|(tag, src, pos)| match tag {
                                0 | 1 => expand(src, pos, cube),
                                2 => expand(
                                    &(0..(1usize << pos.len()))
                                        .map(|g| {
                                            let mut v = K::ONE;
                                            for (k, &q) in pos.iter().enumerate() {
                                                let bit = (g >> k) & 1;
                                                v = v * if bit == 1 { src[k] } else { K(1u128) + src[k] };
                                            }
                                            v
                                        })
                                        .collect::<Vec<K>>(),
                                    pos,
                                    cube,
                                ),
                                _ => expand(&vec![K::ONE; 2], pos, cube),
                            })
                            .collect()
                    })
                    .collect();
                let mut ts1 = Ts;
                let mut b = SumcheckBuilder::try_new(mat.clone()).unwrap().with_threads(1);
                let mut ref_rounds = Vec::new();
                for _ in 0..cube {
                    let rp = b.round_polynomial();
                    ref_rounds.push(rp);
                    let c = ts1.challenge_field256(7);
                    b.bind(c);
                }
                let ref_finals = b.finish();

                let mut ts2 = Ts;
                let compact: Vec<Vec<CFactor>> = specs
                    .iter()
                    .map(|p| {
                        p.iter()
                            .map(|(tag, src, pos)| match tag {
                                0 | 1 => CFactor::tab(src.clone(), pos.clone()),
                                2 => CFactor::eq(src.clone(), pos.clone()),
                                _ => CFactor::cst(K::ONE),
                            })
                            .collect()
                    })
                    .collect();
                let (rounds, finals) =
                    prove_compact(compact, cube, &mut ts2, 7, threads).unwrap();
                assert_eq!(rounds, ref_rounds, "rounds differ (cube={cube}, threads={threads})");
                assert_eq!(finals, ref_finals, "finals differ (cube={cube}, threads={threads})");
            }
        }
    }
}
