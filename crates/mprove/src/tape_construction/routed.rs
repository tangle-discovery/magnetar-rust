//! Packed-run construction for the q-first coverage and public-byte checks.
//! The original pair-closed routing hints bound only the prefix walk.
//! After q/[b]/j bind, the cycle rounds contract only the 16-way length
//! suffix; every EQM/PB8/LH column stays in runs, including dense output.
use super::{append, gather, integrate, pairs, positions, Claims, PairRuns, Runs};
use crate::memstages::{FacKind, ScProof, ScSpec};
use mfield::{tower256::F256, K};
use mhash::Transcript;
use msumcheck::CFactor;
use rayon::prelude::*;
use std::collections::HashMap;

#[derive(Clone)]
enum State {
    Eq {
        pt: Vec<F256>,
        pos: Vec<usize>,
        scalar: F256,
    },
    Dense {
        values: Vec<F256>,
        pos: Vec<usize>,
    },
    Tensor {
        columns: Vec<Runs>,
        pos: Vec<usize>,
    },
}
impl State {
    fn value(&self, e: usize, u: usize) -> F256 {
        match self {
            Self::Eq { pt, pos, scalar } => pos.iter().zip(pt).fold(*scalar, |v, (&p, &x)| {
                v.mul(if e >> p & 1 == 0 { F256::ONE.add(x) } else { x })
            }),
            Self::Dense { values, pos } => values[gather(pos, e)],
            Self::Tensor { columns, pos } => {
                let c = &columns[gather(pos, e)];
                c[c.partition_point(|&(end, _)| end <= u)].1
            }
        }
    }
    fn bind_small(&mut self, r: usize, challenge: F256) {
        match self {
            Self::Eq { pt, pos, scalar } => {
                if let Some(k) = pos.iter().position(|&p| p == r) {
                    *scalar = scalar.mul(F256::ONE.add(pt[k]).add(challenge));
                    pos.remove(k);
                    pt.remove(k);
                }
            }
            Self::Dense { values, pos } => {
                if let Some(k) = pos.iter().position(|&p| p == r) {
                    let step = 1usize << k;
                    *values = (0..values.len())
                        .filter(|i| i & step == 0)
                        .map(|i| values[i].add(challenge.mul(values[i].add(values[i | step]))))
                        .collect();
                    pos.remove(k);
                }
            }
            Self::Tensor { columns, pos } => {
                if let Some(k) = pos.iter().position(|&p| p == r) {
                    let step = 1usize << k;
                    *columns = (0..columns.len())
                        .filter(|i| i & step == 0)
                        .map(|i| {
                            let (lo, hi) = (&columns[i], &columns[i | step]);
                            let (mut a, mut b, mut start) = (0, 0, 0);
                            let len = lo.last().unwrap().0;
                            let mut result = Vec::new();
                            while start < len {
                                let end = lo[a].0.min(hi[b].0);
                                append(
                                    &mut result,
                                    end,
                                    lo[a].1.add(challenge.mul(lo[a].1.add(hi[b].1))),
                                );
                                start = end;
                                if lo[a].0 == end {
                                    a += 1;
                                }
                                if hi[b].0 == end {
                                    b += 1;
                                }
                            }
                            result
                        })
                        .collect();
                    pos.remove(k);
                }
            }
        }
    }
}

fn prepare(spec: &ScSpec, start: usize, lt: usize) -> (Vec<State>, Vec<Vec<usize>>) {
    let t = 1usize << lt;
    let mut pool = Vec::new();
    let mut keys: HashMap<(usize, Vec<usize>), usize> = HashMap::new();
    let products = spec
        .products
        .iter()
        .map(|product| {
            product
                .iter()
                .map(|f| {
                    let key = if let CFactor::Tab8p { src, pos } = &f.cf {
                        Some((std::sync::Arc::as_ptr(src) as usize, pos.clone()))
                    } else {
                        None
                    };
                    if let Some(ref k) = key {
                        if let Some(&id) = keys.get(k) {
                            return id;
                        }
                    }
                    let state = match &f.cf {
                        CFactor::Eq { pt, pos, scalar } => State::Eq {
                            pt: pt.clone(),
                            pos: pos.clone(),
                            scalar: *scalar,
                        },
                        CFactor::Tab8p { src, pos } if pos.contains(&start) => {
                            assert!((start..start + lt).all(|u| pos
                                .iter()
                                .filter(|&&p| p == u)
                                .count()
                                == 1));
                            let small: Vec<_> = pos
                                .iter()
                                .copied()
                                .filter(|p| !(start..start + lt).contains(p))
                                .collect();
                            let up: Vec<_> = (start..start + lt)
                                .map(|u| pos.iter().position(|&p| p == u).unwrap())
                                .collect();
                            let mut rows = vec![0; t];
                            for u in 1..t {
                                rows[u] =
                                    rows[u & (u - 1)] | (1 << up[u.trailing_zeros() as usize]);
                            }
                            let columns = (0..1usize << small.len())
                                .map(|c| {
                                    let base = pos
                                        .iter()
                                        .enumerate()
                                        .filter(|(_, p)| !(start..start + lt).contains(p))
                                        .enumerate()
                                        .fold(0, |b, (k, (p, _))| b | (((c >> k) & 1) << p));
                                    let mut result = Vec::new();
                                    let mut previous = src.bit(base | rows[0]);
                                    for (u, &row) in rows.iter().enumerate().skip(1) {
                                        let value = src.bit(base | row);
                                        if value != previous {
                                            result.push((
                                                u,
                                                if previous { F256::ONE } else { F256::ZERO },
                                            ));
                                            previous = value;
                                        }
                                    }
                                    result.push((t, if previous { F256::ONE } else { F256::ZERO }));
                                    result
                                })
                                .collect();
                            State::Tensor {
                                columns,
                                pos: small,
                            }
                        }
                        cf => {
                            assert!(positions(cf)
                                .iter()
                                .all(|p| !(start..start + lt).contains(p)));
                            let pos = positions(cf).to_vec();
                            let values = (0..1usize << pos.len())
                                .map(|i| {
                                    let assignment = pos
                                        .iter()
                                        .enumerate()
                                        .fold(0, |e, (k, &p)| e | (((i >> k) & 1) << p));
                                    super::boolean(cf, assignment)
                                })
                                .collect();
                            State::Dense { values, pos }
                        }
                    };
                    let id = pool.len();
                    pool.push(state);
                    if let Some(k) = key {
                        keys.insert(k, id);
                    }
                    id
                })
                .collect()
        })
        .collect();
    (pool, products)
}

fn degree(spec: &ScSpec, r: usize) -> usize {
    spec.products
        .iter()
        .map(|p| p.iter().filter(|f| positions(&f.cf).contains(&r)).count())
        .max()
        .unwrap()
        .max(1)
}

/// Enumerate exactly the original hint projection and its free lanes. The
/// pair-closure premise is the existing tape router premise, unchanged.
fn prefix_pairs(hint: &CFactor, r: usize, n: usize) -> Vec<usize> {
    let CFactor::Sparse8 { sup, pos } = hint else {
        panic!("tape router requires sparse hint")
    };
    let free: Vec<_> = (r + 1..n).filter(|p| !pos.contains(p)).collect();
    let mut entries = Vec::with_capacity(sup.len().saturating_mul(1 << free.len()));
    for &(i, _) in sup.iter() {
        let base = pos
            .iter()
            .enumerate()
            .filter(|(_, p)| **p > r)
            .fold(0, |e, (k, &p)| e | ((((i as usize) >> k) & 1) << p));
        for f in 0..1usize << free.len() {
            entries.push(
                free.iter()
                    .enumerate()
                    .fold(base, |e, (k, &p)| e | (((f >> k) & 1) << p)),
            );
        }
    }
    entries.sort_unstable();
    entries.dedup();
    entries
}

pub(super) fn prove(spec: &ScSpec, lt: usize, ts: &mut Transcript) -> (ScProof, Claims) {
    // Both shapes have a four-bit length suffix. The remaining prefix is
    // q,j (coverage) or q,b,j (bytes), before the contiguous cycle lane.
    let start = spec.num_vars - lt - 4;
    assert_eq!(spec.products.len(), 2);
    assert_eq!(spec.drivers.len(), 2);
    let (mut pool, products) = prepare(spec, start, lt);
    if std::env::var_os("MAGNETAR_TAPE_CONSTRUCTION_REPORT").is_some() {
        let (mut columns, mut runs) = (0, 0);
        for state in &pool {
            if let State::Tensor { columns: c, .. } = state {
                columns += c.len();
                runs += c.iter().map(Vec::len).sum::<usize>();
            }
        }
        eprintln!("[tape-routed] lt={lt} prefix={start} columns={columns} initial_runs={runs}");
    }
    let mut rho = Vec::new();
    let mut rounds = Vec::new();
    for r in 0..start {
        let dr = degree(spec, r);
        let mut polynomial = vec![F256::ZERO; dr + 1];
        for (pi, product) in products.iter().enumerate() {
            let hint = spec.drivers[pi].as_ref().expect("routed tape hint");
            // The empty-output construction has lq=0, LH at l=0 and
            // LT(j,0)=0 for all j. Thus its prefix messages are exactly
            // zero; the length suffix is still checked with real finals.
            let mut order: Vec<_> = product
                .iter()
                .copied()
                .zip(&spec.products[pi])
                .map(|(id, f)| (id, positions(&f.cf).contains(&r)))
                .collect();
            order.sort_by_key(|(id, _)| match pool[*id] {
                State::Tensor { .. } => 0,
                State::Dense { .. } => 1,
                State::Eq { .. } => 2,
            });
            let entries = prefix_pairs(hint, r, spec.num_vars);
            crate::rayon_pool_init();
            // Independent exact field sums on fixed support chunks. All
            // transcript mutation remains in the serial round boundary.
            let partials: Vec<Vec<F256>> = entries
                .par_chunks(4096)
                .map(|chunk| {
                    let mut sum = vec![F256::ZERO; dr + 1];
                    for &e in chunk {
                        let u = (e >> start) & ((1 << lt) - 1);
                        let mut product_poly = vec![F256::ONE];
                        for &(id, dependent) in &order {
                            let lo = pool[id].value(e, u);
                            let hi = pool[id].value(e | (1 << r), u);
                            if lo == F256::ZERO && hi == F256::ZERO {
                                product_poly.clear();
                                break;
                            }
                            let mut next =
                                vec![F256::ZERO; product_poly.len() + usize::from(dependent)];
                            for (i, &v) in product_poly.iter().enumerate() {
                                next[i] = next[i].add(v.mul(lo));
                                if dependent {
                                    next[i + 1] = next[i + 1].add(v.mul(lo.add(hi)));
                                } else {
                                    assert_eq!(lo, hi);
                                }
                            }
                            product_poly = next;
                        }
                        for (a, b) in sum.iter_mut().zip(product_poly) {
                            *a = a.add(b);
                        }
                    }
                    sum
                })
                .collect();
            for sum in partials {
                for (a, b) in polynomial.iter_mut().zip(sum) {
                    *a = a.add(b);
                }
            }
        }
        msumcheck::absorb_round(ts, spec.domv, spec.num_vars, r, dr, &polynomial);
        let challenge = ts.challenge_field256(spec.domv);
        for state in &mut pool {
            state.bind_small(r, challenge);
        }
        rho.push(challenge);
        rounds.push(polynomial);
    }
    for r in start..start + lt {
        let remaining = start + lt - r;
        let half = 1usize << (remaining - 1);
        let dr = degree(spec, r);
        let mut polynomial = vec![F256::ZERO; dr + 1];
        let mut pair_columns: Vec<PairRuns> = Vec::new();
        let mut offsets = HashMap::new();
        for (id, state) in pool.iter().enumerate() {
            if let State::Tensor { columns, .. } = state {
                offsets.insert(id, pair_columns.len());
                pair_columns.extend(columns.iter().map(|c| pairs(c, half * 2)));
            }
        }
        for product in &products {
            let mut cycle_eq = None;
            for &id in product {
                if let State::Eq { pt, pos, .. } = &pool[id] {
                    if pos.contains(&r) {
                        assert!(cycle_eq.is_none());
                        let point: Vec<_> = (r..start + lt)
                            .map(|u| pt[pos.iter().position(|&p| p == u).unwrap()])
                            .collect();
                        cycle_eq = Some(point);
                    }
                }
            }
            let mut groups: HashMap<Vec<usize>, F256> = HashMap::new();
            for l in 0..16 {
                let e = l << (start + lt);
                let mut ids = Vec::new();
                let mut weight = F256::ONE;
                for &id in product {
                    match &pool[id] {
                        State::Tensor { pos, .. } => ids.push(offsets[&id] + gather(pos, e)),
                        State::Dense { .. } => weight = weight.mul(pool[id].value(e, 0)),
                        State::Eq { pt, pos, scalar } => {
                            weight = weight.mul(*scalar);
                            for (&p, &x) in pos.iter().zip(pt) {
                                if p >= start + lt {
                                    weight = weight.mul(if e >> p & 1 == 0 {
                                        F256::ONE.add(x)
                                    } else {
                                        x
                                    });
                                }
                            }
                        }
                    }
                }
                ids.sort_unstable();
                groups
                    .entry(ids)
                    .and_modify(|v| *v = v.add(weight))
                    .or_insert(weight);
            }
            let boundaries = groups
                .keys()
                .map(|ids| {
                    ids.iter()
                        .map(|&id| pair_columns[id].len())
                        .sum::<usize>()
                        .max(1)
                })
                .sum();
            let weights = super::intervals::Intervals::new(
                cycle_eq.as_ref().map(|p| &p[1..]),
                half,
                boundaries,
            );
            for (ids, weight) in groups {
                if weight == F256::ZERO {
                    continue;
                }
                let partial = integrate(&ids, &pair_columns, &weights);
                for (i, value) in partial.into_iter().enumerate() {
                    if let Some(ref p) = cycle_eq {
                        polynomial[i] =
                            polynomial[i].add(value.mul(weight).mul(F256::ONE.add(p[0])));
                        polynomial[i + 1] = polynomial[i + 1].add(value.mul(weight));
                    } else {
                        polynomial[i] = polynomial[i].add(value.mul(weight));
                    }
                }
            }
        }
        msumcheck::absorb_round(ts, spec.domv, spec.num_vars, r, dr, &polynomial);
        let challenge = ts.challenge_field256(spec.domv);
        for state in &mut pool {
            if let State::Tensor { columns, .. } = state {
                for column in columns {
                    let mut next = Vec::new();
                    for (end, lo, hi) in pairs(column, half * 2) {
                        append(&mut next, end, lo.add(challenge.mul(lo.add(hi))));
                    }
                    *column = next;
                }
            } else {
                state.bind_small(r, challenge);
            }
        }
        rho.push(challenge);
        rounds.push(polynomial);
    }
    let small: Vec<Vec<Vec<F256>>> = products
        .iter()
        .map(|p| {
            p.iter()
                .map(|&id| {
                    (0..16)
                        .map(|l| pool[id].value(l << (start + lt), 0))
                        .collect()
                })
                .collect()
        })
        .collect();
    let mut builder = msumcheck::SumcheckBuilder::new256(small);
    for r in start + lt..spec.num_vars {
        let dr = degree(spec, r);
        let mut p = builder.round_polynomial();
        assert!(p.iter().skip(dr + 1).all(|v| *v == F256::ZERO));
        p.resize(dr + 1, F256::ZERO);
        msumcheck::absorb_round(ts, spec.domv, spec.num_vars, r, dr, &p);
        let challenge = ts.challenge_field256(spec.domv);
        builder.bind(challenge);
        rho.push(challenge);
        rounds.push(p);
    }
    let finals: Vec<_> = builder.finish().into_iter().flatten().collect();
    let mut claims = Vec::new();
    for (f, &value) in spec.products.iter().flatten().zip(&finals) {
        if let FacKind::Base(code, pos) = &f.kind {
            claims.push((*code, pos.iter().map(|&p| rho[p]).collect(), value));
        }
    }
    (ScProof { rounds, finals }, claims)
}
