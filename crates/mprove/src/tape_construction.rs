//! Exact construction of the cycle-first tape reductions.
//!
//! Public selector tensors are contracted before walking execution rows.
//! Packed witness columns become runs, never T times a selector cube of
//! F256 values. This changes no sumcheck polynomial, framing, degree,
//! final claim, component layout, or verifier. The small suffix is expanded
//! only after every cycle variable is bound. No honest-witness assumption
//! enters the contraction: arbitrary packed bits are handled identically.

use crate::memstages::{FacKind, ScProof, ScSpec};
use mfield::{tower256::F256, K};
use mhash::Transcript;
use msumcheck::{BitTab, CFactor};
use std::collections::HashMap;
use std::sync::Arc;

type Runs = Vec<(usize, F256)>;
type PairRuns = Vec<(usize, F256, F256)>;
type Claims = Vec<(u32, Vec<F256>, F256)>;

fn gather(pos: &[usize], assignment: usize) -> usize {
    pos.iter().enumerate().fold(0, |v, (i, &p)| v | (((assignment >> p) & 1) << i))
}

fn positions(f: &CFactor) -> &[usize] {
    match f {
        CFactor::Tab { pos, .. } | CFactor::Tab8 { pos, .. }
        | CFactor::Tab8p { pos, .. } | CFactor::Sparse8 { pos, .. }
        | CFactor::Eq { pos, .. } | CFactor::Bits { pos, .. } => pos,
        CFactor::Const { .. } => &[],
    }
}

fn boolean(f: &CFactor, assignment: usize) -> F256 {
    match f {
        CFactor::Tab { src, pos } => src[gather(pos, assignment)],
        CFactor::Tab8 { src, pos } => F256::from_k(K(src[gather(pos, assignment)] as u128)),
        CFactor::Tab8p { src, pos } => F256::from_k(K(src.bit(gather(pos, assignment)) as u128)),
        CFactor::Sparse8 { sup, pos } => {
            let i = gather(pos, assignment) as u64;
            sup.binary_search_by_key(&i, |(j, _)| *j).map_or(F256::ZERO, |j| sup[j].1)
        }
        CFactor::Eq { pt, pos, scalar } => pos.iter().zip(pt).fold(*scalar, |a, (&p, &r)| {
            a.mul(if assignment >> p & 1 == 0 { F256::ONE.add(r) } else { r })
        }),
        CFactor::Bits { pos, weights, offset } => pos.iter().zip(weights).fold(*offset, |a, (&p, &w)| {
            if assignment >> p & 1 == 0 { a } else { a.add(F256::from_k(w)) }
        }),
        CFactor::Const { v } => *v,
    }
}

fn append(runs: &mut Runs, end: usize, value: F256) {
    if let Some(last) = runs.last_mut() {
        if last.1 == value { last.0 = end; return; }
    }
    runs.push((end, value));
}

/// Pair boundaries are projections of run boundaries. A boundary at an odd
/// source index affects just that pair; its neighbours stay whole runs.
fn pairs(runs: &Runs, len: usize) -> PairRuns {
    let mut boundaries = vec![0, len / 2];
    for &(end, _) in runs {
        boundaries.push(end / 2);
        boundaries.push(end.div_ceil(2));
    }
    boundaries.sort_unstable();
    boundaries.dedup();
    let mut out: PairRuns = Vec::with_capacity(boundaries.len());
    let (mut lo_index, mut hi_index) = (0, 0);
    for w in boundaries.windows(2) {
        let (start, end) = (w[0], w[1]);
        if start == end { continue; }
        while runs[lo_index].0 <= 2 * start { lo_index += 1; }
        while runs[hi_index].0 <= 2 * start + 1 { hi_index += 1; }
        let (lo, hi) = (runs[lo_index].1, runs[hi_index].1);
        if let Some(last) = out.last_mut() {
            if last.1 == lo && last.2 == hi { last.0 = end; continue; }
        }
        out.push((end, lo, hi));
    }
    out
}

#[derive(Clone)]
enum View {
    /// Fully public suffix values, with the common cycle equality removed.
    Public { values: Vec<F256>, cycle_eq: bool },
    /// Original factor's own suffix order, mapped to pooled cycle columns.
    Witness { columns: Vec<usize>, suffix_pos: Vec<usize> },
}

struct Prepared {
    columns: Vec<Runs>,
    views: Vec<Vec<View>>,
    groups: Vec<(Vec<usize>, F256)>,
    cycle_point: Vec<F256>,
    degrees: Vec<usize>,
}

/// This preparer accepts only the seven tape shapes with a full cycle
/// equality and packed committed factors. Other shapes retain their driver.
fn prepare(spec: &ScSpec, lt: usize) -> Option<Prepared> {
    if lt > spec.num_vars || spec.num_vars - lt > 13 { return None; }
    let (t, suffix) = (1usize << lt, 1usize << (spec.num_vars - lt));
    let mut columns: Vec<Runs> = Vec::new();
    let mut column_pool: HashMap<Vec<(usize, bool)>, usize> = HashMap::new();
    let mut table_pool: HashMap<(usize, Vec<usize>), (Vec<usize>, Vec<usize>)> = HashMap::new();
    let mut cycle_point: Option<Vec<F256>> = None;
    let mut views = Vec::new();
    let mut degrees = vec![1; spec.num_vars];
    for product in &spec.products {
        let mut pv = Vec::new();
        let mut eq_count = 0;
        for r in 0..spec.num_vars {
            degrees[r] = degrees[r].max(product.iter().filter(|f| positions(&f.cf).contains(&r)).count());
        }
        for factor in product {
            match (&factor.kind, &factor.cf) {
                (FacKind::Base(_, _), CFactor::Tab8p { src, pos }) => {
                    if (0..lt).any(|u| pos.iter().filter(|&&p| p == u).count() != 1)
                        || src.bits != 1usize.checked_shl(pos.len() as u32)? { return None; }
                    let key = (Arc::as_ptr(src) as usize, pos.clone());
                    let (ids, suffix_pos) = if let Some(v) = table_pool.get(&key) { v.clone() } else {
                        let sp: Vec<usize> = pos.iter().copied().filter(|&p| p >= lt).collect();
                        let up: Vec<usize> = (0..lt).map(|u| pos.iter().position(|&p| p == u).unwrap()).collect();
                        // One O(T) integer index construction, without F256 rows.
                        let mut row = vec![0usize; t];
                        for u in 1..t {
                            let k = u.trailing_zeros() as usize;
                            row[u] = row[u & (u - 1)] | (1usize << up[k]);
                        }
                        let mut ids = Vec::with_capacity(1 << sp.len());
                        for c in 0..1usize << sp.len() {
                            let base = pos.iter().enumerate().filter(|(_, p)| **p >= lt)
                                .enumerate().fold(0, |b, (k, (i, _))| b | (((c >> k) & 1) << i));
                            let mut bit_runs = Vec::new();
                            let mut previous = src.bit(base | row[0]);
                            for (u, &r) in row.iter().enumerate().skip(1) {
                                let bit = src.bit(base | r);
                                if bit != previous { bit_runs.push((u, previous)); previous = bit; }
                            }
                            bit_runs.push((t, previous));
                            let id = if let Some(&id) = column_pool.get(&bit_runs) { id } else {
                                let id = columns.len();
                                columns.push(bit_runs.iter().map(|&(e, b)| (e, if b { F256::ONE } else { F256::ZERO })).collect());
                                column_pool.insert(bit_runs, id);
                                id
                            };
                            ids.push(id);
                        }
                        table_pool.insert(key, (ids.clone(), sp.clone()));
                        (ids, sp)
                    };
                    pv.push(View::Witness { columns: ids, suffix_pos });
                }
                (FacKind::Public, CFactor::Eq { pt, pos, scalar }) if (0..lt).all(|u| pos.contains(&u)) => {
                    let cp: Vec<F256> = (0..lt).map(|u| pt[pos.iter().position(|&p| p == u).unwrap()]).collect();
                    if let Some(ref p) = cycle_point { if p != &cp { return None; } }
                    else { cycle_point = Some(cp); }
                    eq_count += 1;
                    let mut values = Vec::with_capacity(suffix);
                    for s in 0..suffix {
                        let mut v = *scalar;
                        for (&p, &r) in pos.iter().zip(pt) {
                            if p >= lt { v = v.mul(if s >> (p - lt) & 1 == 0 { F256::ONE.add(r) } else { r }); }
                        }
                        values.push(v);
                    }
                    pv.push(View::Public { values, cycle_eq: true });
                }
                (FacKind::Public, cf) if positions(cf).iter().all(|&p| p >= lt) => {
                    pv.push(View::Public { values: (0..suffix).map(|s| boolean(cf, s << lt)).collect(), cycle_eq: false });
                }
                _ => return None,
            }
        }
        if eq_count != 1 { return None; }
        views.push(pv);
    }
    let mut group_map: HashMap<Vec<usize>, F256> = HashMap::new();
    for product in &views {
        for s in 0..suffix {
            let mut weight = F256::ONE;
            let mut ids = Vec::new();
            for view in product {
                match view {
                    View::Public { values, .. } => weight = weight.mul(values[s]),
                    View::Witness { columns, suffix_pos } => ids.push(columns[gather(suffix_pos, s << lt)]),
                }
            }
            if weight == F256::ZERO { continue; }
            ids.sort_unstable();
            group_map.entry(ids).and_modify(|v| *v = v.add(weight)).or_insert(weight);
        }
    }
    let mut groups: Vec<_> = group_map.into_iter().filter(|(_, v)| *v != F256::ZERO).collect();
    groups.sort_by(|a, b| a.0.cmp(&b.0));
    Some(Prepared { columns, views, groups, cycle_point: cycle_point?, degrees })
}

/// Integrate a product of affine pair values against the remaining cycle
/// equality. Interval sums read an O(T) prefix; no small-selector Cartesian
/// product is evaluated at each cycle row.
fn integrate(ids: &[usize], pairs: &[PairRuns], prefix: &[F256]) -> Vec<F256> {
    let mut out = vec![F256::ZERO; ids.len() + 1];
    let mut at = vec![0; ids.len()];
    let mut start = 0;
    let half = prefix.len() - 1;
    while start < half {
        let mut end = half;
        let mut polynomial = vec![F256::ONE];
        for (k, &id) in ids.iter().enumerate() {
            let (e, lo, hi) = pairs[id][at[k]];
            end = end.min(e);
            let delta = lo.add(hi);
            let mut next = vec![F256::ZERO; polynomial.len() + 1];
            for (j, &v) in polynomial.iter().enumerate() {
                next[j] = next[j].add(v.mul(lo));
                next[j + 1] = next[j + 1].add(v.mul(delta));
            }
            polynomial = next;
        }
        let weight = prefix[start].add(prefix[end]);
        for (dst, value) in out.iter_mut().zip(polynomial) { *dst = dst.add(value.mul(weight)); }
        start = end;
        for (k, &id) in ids.iter().enumerate() {
            if pairs[id][at[k]].0 == end { at[k] += 1; }
        }
    }
    out
}

/// Return None for a non-cycle-first shape. Callers keep the original sparse
/// driver for those shapes. The returned proof uses the existing verifier.
pub(crate) fn prove(spec: &ScSpec, lt: usize, ts: &mut Transcript) -> Option<(ScProof, Claims)> {
    let mut prepared = prepare(spec, lt)?;
    let mut rho = Vec::with_capacity(spec.num_vars);
    let mut rounds = Vec::with_capacity(spec.num_vars);
    let mut equality_bound = F256::ONE;
    for r in 0..lt {
        let pair_runs: Vec<_> = prepared.columns.iter().map(|c| pairs(c, 1 << (lt - r))).collect();
        let eq = mpoly::eq_table256(&prepared.cycle_point[r + 1..]);
        let mut prefix = Vec::with_capacity(eq.len() + 1);
        prefix.push(F256::ZERO);
        for v in eq { prefix.push(prefix.last().unwrap().add(v)); }
        let dr = prepared.degrees[r];
        let mut polynomial = vec![F256::ZERO; dr + 1];
        let e0 = F256::ONE.add(prepared.cycle_point[r]);
        for (ids, weight) in &prepared.groups {
            let partial = integrate(ids, &pair_runs, &prefix);
            let w = weight.mul(equality_bound);
            for (i, value) in partial.into_iter().enumerate() {
                polynomial[i] = polynomial[i].add(value.mul(w).mul(e0));
                polynomial[i + 1] = polynomial[i + 1].add(value.mul(w));
            }
        }
        msumcheck::absorb_round(ts, spec.domv, spec.num_vars, r, dr, &polynomial);
        let challenge = ts.challenge_field256(spec.domv);
        rho.push(challenge);
        rounds.push(polynomial);
        equality_bound = equality_bound.mul(e0.add(challenge));
        for (column, pair) in prepared.columns.iter_mut().zip(pair_runs) {
            let mut next = Vec::with_capacity(pair.len());
            for (end, lo, hi) in pair { append(&mut next, end, lo.add(challenge.mul(lo.add(hi)))); }
            *column = next;
        }
    }
    // Only a <=2^13 suffix remains. Expand ORIGINAL factors, including
    // their individual public finals, and retain the original tight degrees.
    let suffix = 1usize << (spec.num_vars - lt);
    let materialized: Vec<Vec<Vec<F256>>> = prepared.views.iter().map(|product| product.iter().map(|view| {
        (0..suffix).map(|s| match view {
            View::Public { values, cycle_eq } => if *cycle_eq { values[s].mul(equality_bound) } else { values[s] },
            View::Witness { columns, suffix_pos } => prepared.columns[columns[gather(suffix_pos, s << lt)]][0].1,
        }).collect()
    }).collect()).collect();
    let mut builder = msumcheck::SumcheckBuilder::new256(materialized);
    for r in lt..spec.num_vars {
        let dr = prepared.degrees[r];
        let mut polynomial = builder.round_polynomial();
        assert!(polynomial.iter().skip(dr + 1).all(|v| *v == F256::ZERO));
        polynomial.resize(dr + 1, F256::ZERO);
        msumcheck::absorb_round(ts, spec.domv, spec.num_vars, r, dr, &polynomial);
        let challenge = ts.challenge_field256(spec.domv);
        builder.bind(challenge);
        rho.push(challenge);
        rounds.push(polynomial);
    }
    let finals: Vec<F256> = builder.finish().into_iter().flatten().collect();
    let mut claims = Vec::new();
    for (factor, &value) in spec.products.iter().flatten().zip(&finals) {
        if let FacKind::Base(code, pos) = &factor.kind {
            claims.push((*code, pos.iter().map(|&p| rho[p]).collect(), value));
        }
    }
    Some((ScProof { rounds, finals }, claims))
}

/// Existing transcript/PCS contract, with an explicit diagnostic baseline.
pub(crate) fn prove_or_legacy(spec: &ScSpec, lt: usize,
    tape_map: Option<(u32, usize, usize, usize)>, ts: &mut Transcript) -> (ScProof, Claims) {
    if std::env::var_os("MAGNETAR_TAPE_LEGACY").is_none() {
        if let Some(result) = prove(spec, lt, ts) { return result; }
    }
    crate::memstages::sc_prove(spec, tape_map, ts)
}
