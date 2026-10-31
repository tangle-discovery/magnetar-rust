// Sum-check engine (STUB -> msumcheck at sync).
//
// Every reduction in mmem is an instance of: prove
//     Σ_{b ∈ {0,1}^m}  Σ_p Π_{f ∈ p} f(b)  =  c
// where the summand is a sum of products of multilinear factors:
//   - `Table` : an evaluation table over Boolean variables [first_var, num_vars),
//               LSB-first (its own index bit t = variable first_var + t). The
//               engine folds it; its final value becomes an evaluation claim on
//               the underlying polynomial at the challenge point (tagged `id`).
//               Public-structured factors (eq tables, G, Rsh, …) use the same
//               shape; the CALLER checks their claims against closed forms.
//   - `Eq`    : eq(tau, ·) over variables [first_var, num_vars) — the engine
//               materializes and folds it like a table, but no claim is emitted:
//               the verifier computes eq(tau, ρ) itself.
//   - `Const` : verifier-known constant factor.
// Variable order is LSB-first: round v binds variable v.
//
// Round polynomials are univariate of degree ≤ D_v; we evaluate the summand at
// D_v+1 distinct field points and Lagrange-interpolate (char 2 forbids integer
// interpolation points, so we use 0, 1, β_4, β_5, …).

use super::field::{add, mul, K};
use super::mle::{bind_leading, eq, eq_table};
use super::transcript::ChallengeSource;

#[derive(Clone, Debug)]
pub struct TableFactor {
    /// Claim tag; two Table factors may share an id (same underlying polynomial,
    /// e.g. Â appearing cubed) — the engine deduplicates output claims.
    pub id: usize,
    /// The instance variables this factor's table covers: index bit s ↔
    /// variable vars[s] (ascending). Windows may be disjoint unions of blocks
    /// (e.g. a (u, j)-shaped source table inside a (o, u, h, j) sum-check).
    pub vars: Vec<usize>,
    pub vals: Vec<K>,
}

impl TableFactor {
    /// Contiguous span [lo, lo + len_log).
    pub fn span(id: usize, lo: usize, len_log: usize, vals: Vec<K>) -> Self {
        debug_assert_eq!(vals.len(), 1 << len_log);
        TableFactor {
            id,
            vars: (lo..lo + len_log).collect(),
            vals,
        }
    }
}

#[derive(Clone, Debug)]
pub enum Factor {
    Table(TableFactor),
    /// eq(tau, ·) over variables [first_var, num_vars), tau aligned to them.
    Eq {
        tau: Vec<K>,
        first_var: usize,
    },
    Const(K),
}

#[derive(Clone, Debug)]
pub struct Product {
    pub factors: Vec<Factor>,
}

#[derive(Clone, Debug)]
pub struct SumcheckInstance {
    pub num_vars: usize,
    /// Claimed value of the full sum.
    pub claim: K,
    pub products: Vec<Product>,
}

/// Round message: coefficients of the univariate round polynomial, ascending.
#[derive(Clone, Debug)]
pub struct RoundMsg(pub Vec<K>);

/// Final evaluation claim on a table factor at the challenge point ρ.
#[derive(Clone, Debug)]
pub struct TableClaim {
    pub id: usize,
    pub value: K,
}

#[derive(Clone, Debug)]
pub struct SumcheckProof {
    pub rounds: Vec<RoundMsg>,
    pub claims: Vec<TableClaim>,
}

/// Distinct interpolation points: 0, 1, and basis constants β_4, β_5, ….
fn sample_point(j: usize) -> K {
    match j {
        0 => K::ZERO,
        1 => K::ONE,
        _ => super::field::from_u128(1u128 << (j + 2)),
    }
}

/// The variables an Eq factor spans: [first_var, first_var + tau.len()).
fn eq_vars(first_var: usize, tau_len: usize) -> Vec<usize> {
    (first_var..first_var + tau_len).collect()
}

/// Degree of the summand in the round variable at round v (structure only).
fn round_degree(inst: &SumcheckInstance, v: usize) -> usize {
    let mut d = 0;
    for p in &inst.products {
        let mut deg = 0;
        for f in &p.factors {
            match f {
                Factor::Table(t) => {
                    if t.vars.contains(&v) {
                        deg += 1;
                    }
                }
                Factor::Eq { tau, first_var } => {
                    if eq_vars(*first_var, tau.len()).contains(&v) {
                        deg += 1;
                    }
                }
                Factor::Const(_) => {}
            }
        }
        d = d.max(deg);
    }
    d
}

/// Materialize a factor as (vars, table) for folding.
fn materialize(f: &Factor, num_vars: usize) -> Option<(Vec<usize>, Vec<K>)> {
    match f {
        Factor::Table(t) => Some((t.vars.clone(), t.vals.clone())),
        Factor::Eq { tau, first_var } => {
            debug_assert!(first_var + tau.len() <= num_vars);
            Some((eq_vars(*first_var, tau.len()), eq_table(tau)))
        }
        Factor::Const(_) => None,
    }
}

/// Prover: produce round messages, final table claims, and the challenge point ρ.
pub fn prove(
    inst: &SumcheckInstance,
    challenges: &mut dyn ChallengeSource,
) -> (SumcheckProof, Vec<K>) {
    // Per product: folded (vars, vals) for Table and Eq factors, in order.
    // `vars` is the factor's ORIGINAL variable list; folding removes bound
    // variables from the front of `vals` (and from `vars`).
    struct Folded {
        vars: Vec<usize>,
        vals: Vec<K>,
        claim: Option<usize>,
    }
    let mut folded: Vec<Vec<Folded>> = inst
        .products
        .iter()
        .map(|p| {
            p.factors
                .iter()
                .filter_map(|f| match materialize(f, inst.num_vars) {
                    Some((vars, vals)) => Some(Folded {
                        vars,
                        vals,
                        claim: match f {
                            Factor::Table(t) => Some(t.id),
                            _ => None,
                        },
                    }),
                    None => None,
                })
                .collect()
        })
        .collect();
    // Constants per product, in order of appearance.
    let consts: Vec<Vec<K>> = inst
        .products
        .iter()
        .map(|p| {
            p.factors
                .iter()
                .filter_map(|f| match f {
                    Factor::Const(c) => Some(*c),
                    _ => None,
                })
                .collect()
        })
        .collect();

    let mut rounds = Vec::with_capacity(inst.num_vars);
    let mut rho = Vec::with_capacity(inst.num_vars);

    for v in 0..inst.num_vars {
        let remaining = inst.num_vars - v - 1;
        let d = round_degree(inst, v);
        let npts = d + 1;
        let n_entries = 1usize << remaining;
        let mut ys = vec![K::ZERO; npts];

        for (pi, p) in inst.products.iter().enumerate() {
            // Pre-collect folded factor views for this product, with the
            // gather plan for this round: (x_bit_pos or None, shifts, len).
            // gathers[s] = the e-bit feeding the factor's remaining index bit s.
            let ftab: Vec<(&Vec<K>, Option<usize>, Vec<usize>, usize)> = folded[pi]
                .iter()
                .map(|f| {
                    let rem: Vec<usize> = f.vars.iter().copied().filter(|&u| u >= v).collect();
                    let pos = rem.iter().position(|&u| u == v);
                    let gathers: Vec<usize> = rem
                        .iter()
                        .enumerate()
                        .filter(|(s, _)| Some(*s) != pos)
                        .map(|(s, &u)| (u - v - 1) + (s << 16)) // pack shift+slot
                        .collect();
                    (&f.vals, pos, gathers, rem.len())
                })
                .collect();
            for j in 0..npts {
                let x = sample_point(j);
                let mut tot: K = K::ZERO;
                for e in 0..n_entries {
                    let mut acc: K = K::ONE;
                    let mut ti = 0usize;
                    let mut ci = 0usize;
                    for f in &p.factors {
                        let val = match f {
                            Factor::Table(_) | Factor::Eq { .. } => {
                                let (vals, pos, gathers, rem_len) =
                                    (&ftab[ti].0, ftab[ti].1, &ftab[ti].2, ftab[ti].3);
                                let mut idx: usize = 0;
                                for g in gathers.iter().copied() {
                                    if (e >> (g & 0xFFFF)) & 1 == 1 {
                                        idx |= 1 << (g >> 16);
                                    }
                                }
                                match pos {
                                    Some(p) => {
                                        idx |= 1 << p;
                                        let hi = vals[idx];
                                        let lo = vals[idx ^ (1 << p)];
                                        add(lo, mul(x, add(hi, lo)))
                                    }
                                    None => {
                                        let _ = rem_len;
                                        vals[idx]
                                    }
                                }
                            }
                            Factor::Const(_) => consts[pi][ci],
                        };
                        match f {
                            Factor::Table(_) | Factor::Eq { .. } => {
                                ti += 1;
                            }
                            Factor::Const(_) => {
                                ci += 1;
                            }
                        }
                        acc = mul(acc, val);
                    }
                    tot = add(tot, acc);
                }
                ys[j] = add(ys[j], tot);
            }
        }
        rounds.push(RoundMsg(interpolate(&ys)));

        let r = challenges.challenge_field();
        rho.push(r);
        for prod in folded.iter_mut() {
            for t in prod.iter_mut() {
                if t.vars.first() == Some(&v) {
                    bind_leading(&mut t.vals, r);
                    t.vars.remove(0);
                }
            }
        }
    }

    let mut claims: Vec<TableClaim> = Vec::new();
    for prod in folded.iter() {
        for t in prod.iter() {
            if let Some(id) = t.claim {
                let value = t.vals[0];
                if let Some(existing) = claims.iter_mut().find(|c| c.id == id) {
                    debug_assert_eq!(
                        existing.value, value,
                        "inconsistent duplicate factor values"
                    );
                    existing.value = value;
                } else {
                    claims.push(TableClaim { id, value });
                }
            }
        }
    }
    (SumcheckProof { rounds, claims }, rho)
}

/// Lagrange interpolation on sample points 0..n-1 -> coefficients (ascending).
fn interpolate(ys: &[K]) -> Vec<K> {
    let n = ys.len();
    let xs: Vec<K> = (0..n).map(sample_point).collect();
    let mut coeffs = vec![K::ZERO; n];
    for j in 0..n {
        let mut num: Vec<K> = vec![K::ONE];
        let mut den: K = K::ONE;
        for k in 0..n {
            if k == j {
                continue;
            }
            let mut next = vec![K::ZERO; num.len() + 1];
            for (i, &c) in num.iter().enumerate() {
                next[i] = add(next[i], mul(c, xs[k]));
                next[i + 1] = add(next[i + 1], c);
            }
            num = next;
            den = mul(den, add(xs[j], xs[k]));
        }
        let scale = mul(ys[j], super::field::inv(den));
        for (i, &c) in num.iter().enumerate() {
            coeffs[i] = add(coeffs[i], mul(c, scale));
        }
    }
    coeffs
}

pub fn eval_poly(coeffs: &[K], x: K) -> K {
    let mut acc: K = K::ZERO;
    for &c in coeffs.iter().rev() {
        acc = add(mul(acc, x), c);
    }
    acc
}

/// Verifier: check all rounds and the final product identity; returns the challenge
/// point ρ for downstream claim wiring. Uses only instance structure, round
/// messages, table claims, and eq/const values — never table contents.
pub fn verify(
    inst: &SumcheckInstance,
    proof: &SumcheckProof,
    challenges: &mut dyn ChallengeSource,
) -> Result<Vec<K>, &'static str> {
    if proof.rounds.len() != inst.num_vars {
        return Err("round count mismatch");
    }
    let mut expected = inst.claim;
    let mut rho = Vec::with_capacity(inst.num_vars);
    for (v, msg) in proof.rounds.iter().enumerate() {
        let d = round_degree(inst, v);
        if msg.0.len() > d + 1 {
            return Err("round degree too high");
        }
        if msg.0.is_empty() {
            return Err("empty round message");
        }
        let p0 = msg.0[0];
        let p1 = eval_poly(&msg.0, K::ONE);
        if add(p0, p1) != expected {
            return Err("round endpoints do not telescope");
        }
        let r = challenges.challenge_field();
        rho.push(r);
        expected = eval_poly(&msg.0, r);
    }
    // Final: Σ_p Π factors at ρ must equal the carried sum.
    let mut claim_map = std::collections::HashMap::<usize, K>::new();
    for c in &proof.claims {
        claim_map.insert(c.id, c.value);
    }
    let mut total: K = K::ZERO;
    for p in inst.products.iter() {
        let mut acc: K = K::ONE;
        for f in &p.factors {
            let val = match f {
                Factor::Table(t) => *claim_map
                    .get(&t.id)
                    .ok_or("missing table claim for factor id")?,
                Factor::Eq { tau, first_var } => {
                    debug_assert!(first_var + tau.len() <= inst.num_vars);
                    eq(tau, &rho[*first_var..*first_var + tau.len()])
                }
                Factor::Const(c) => *c,
            };
            acc = mul(acc, val);
        }
        total = add(total, acc);
    }
    if total != expected {
        return Err("final product does not match the carried sum");
    }
    Ok(rho)
}

#[cfg(test)]
mod tests {
    use super::super::mle::eval_mle;
    use super::super::transcript::RngSource;
    use super::*;

    #[test]
    fn interpolate_matches_polynomials() {
        let mut s = RngSource::new(7);
        for n in 1..=8 {
            let mut coeffs: Vec<K> = (0..n).map(|_| s.challenge_field()).collect();
            coeffs[0] = K::ONE;
            let xs: Vec<K> = (0..n).map(sample_point).collect();
            let ys: Vec<K> = xs.iter().map(|&x| eval_poly(&coeffs, x)).collect();
            assert_eq!(interpolate(&ys), coeffs);
        }
    }

    #[test]
    fn roundtrip_and_tamper() {
        // Σ_b eq(τ,b)·A(b)·B(b) + Σ_b eq(τ,b)·C(b)  (two products, degree-3 rounds)
        let m = 6;
        let mut src = RngSource::new(0xABCD);
        let tau: Vec<K> = (0..m).map(|_| src.challenge_field()).collect();
        let a: Vec<K> = (0..(1 << m)).map(|_| src.challenge_field()).collect();
        let b: Vec<K> = (0..(1 << m)).map(|_| src.challenge_field()).collect();
        let c: Vec<K> = (0..(1 << m)).map(|_| src.challenge_field()).collect();
        let mut want: K = K::ZERO;
        for idx in 0..(1usize << m) {
            let bits: Vec<K> = (0..m)
                .map(|i| crate::dep::field::from_u128((((idx >> i) & 1) as u8) as u128))
                .collect();
            let e = eq(&tau, &bits);
            want = add(want, add(mul(mul(e, a[idx]), b[idx]), mul(e, c[idx])));
        }
        let inst = SumcheckInstance {
            num_vars: m,
            claim: want,
            products: vec![
                Product {
                    factors: vec![
                        Factor::Eq {
                            tau: tau.clone(),
                            first_var: 0,
                        },
                        Factor::Table(TableFactor::span(
                            0,
                            0,
                            a.clone().len().trailing_zeros() as usize,
                            a.clone(),
                        )),
                        Factor::Table(TableFactor::span(
                            1,
                            0,
                            b.clone().len().trailing_zeros() as usize,
                            b.clone(),
                        )),
                    ],
                },
                Product {
                    factors: vec![
                        Factor::Eq {
                            tau: tau.clone(),
                            first_var: 0,
                        },
                        Factor::Table(TableFactor::span(
                            2,
                            0,
                            c.clone().len().trailing_zeros() as usize,
                            c.clone(),
                        )),
                    ],
                },
            ],
        };
        let mut ch = RngSource::new(0x1234);
        let (proof, _) = prove(&inst, &mut ch);
        let mut ch2 = RngSource::new(0x1234);
        let rho = verify(&inst, &proof, &mut ch2).expect("honest proof verifies");
        assert_eq!(rho.len(), m);
        assert!(rho.iter().all(|x| x.hi != mfield::K::ZERO));
        assert!(proof
            .rounds
            .iter()
            .flat_map(|r| &r.0)
            .any(|x| x.hi != mfield::K::ZERO));
        let c0 = proof.claims.iter().find(|c| c.id == 0).unwrap();
        assert_eq!(c0.value, eval_mle(&a, &rho));

        for round in 0..m {
            for coeff in 0..proof.rounds[round].0.len() {
                let mut tp = proof.clone();
                tp.rounds[round].0[coeff] = add(tp.rounds[round].0[coeff], K::ONE);
                let mut ch3 = RngSource::new(0x1234);
                assert!(
                    verify(&inst, &tp, &mut ch3).is_err(),
                    "tampered round {} coeff {} must fail",
                    round,
                    coeff
                );
            }
        }
        let mut tc = proof.clone();
        tc.claims[0].value = add(tc.claims[0].value, K::ONE);
        let mut ch4 = RngSource::new(0x1234);
        assert!(verify(&inst, &tc, &mut ch4).is_err());

        // A high-half-only change must affect the carried equation just as a
        // low-half change does. There is no final F128 embedding in this path.
        let high = K {
            lo: mfield::K::ZERO,
            hi: mfield::K::ONE,
        };
        for round in 0..m {
            for coeff in 0..proof.rounds[round].0.len() {
                let mut bad = proof.clone();
                bad.rounds[round].0[coeff] = add(bad.rounds[round].0[coeff], high);
                assert!(verify(&inst, &bad, &mut RngSource::new(0x1234)).is_err());
            }
        }
        for claim in 0..proof.claims.len() {
            let mut bad = proof.clone();
            bad.claims[claim].value = add(bad.claims[claim].value, high);
            assert!(verify(&inst, &bad, &mut RngSource::new(0x1234)).is_err());
        }

        // Match every low limb but erase each high limb: the obsolete challenge
        // behavior cannot replay an honest F256 proof.
        struct LowOnly(RngSource);
        impl ChallengeSource for LowOnly {
            fn challenge_field(&mut self) -> K {
                K::from_k(self.0.challenge_field().lo)
            }
        }
        assert!(verify(&inst, &proof, &mut LowOnly(RngSource::new(0x1234))).is_err());
    }

    #[test]
    fn late_start_tables_do_not_duplicate() {
        // G spanning only the last two of four variables; eq over all four.
        let m = 4;
        let mut src = RngSource::new(0x99);
        let tau: Vec<K> = (0..m).map(|_| src.challenge_field()).collect();
        let g_small: Vec<K> = (0..(1 << 2)).map(|_| src.challenge_field()).collect();
        let x: Vec<K> = (0..(1 << m)).map(|_| src.challenge_field()).collect();
        let mut want: K = K::ZERO;
        let eqt = super::super::mle::eq_table(&tau);
        for idx in 0..(1usize << m) {
            let g = g_small[idx >> 2];
            want = add(want, mul(mul(eqt[idx], x[idx]), g));
        }
        let inst = SumcheckInstance {
            num_vars: m,
            claim: want,
            products: vec![Product {
                factors: vec![
                    Factor::Eq {
                        tau: tau.clone(),
                        first_var: 0,
                    },
                    Factor::Table(TableFactor::span(
                        5,
                        2,
                        g_small.clone().len().trailing_zeros() as usize,
                        g_small.clone(),
                    )),
                    Factor::Table(TableFactor::span(
                        6,
                        0,
                        x.clone().len().trailing_zeros() as usize,
                        x.clone(),
                    )),
                ],
            }],
        };
        let mut ch = RngSource::new(5);
        let (proof, _) = prove(&inst, &mut ch);
        let mut ch2 = RngSource::new(5);
        let rho = verify(&inst, &proof, &mut ch2).expect("verifies");
        let gclaim = proof.claims.iter().find(|c| c.id == 5).unwrap();
        assert_eq!(gclaim.value, eval_mle(&g_small, &rho[2..]));
        let xclaim = proof.claims.iter().find(|c| c.id == 6).unwrap();
        assert_eq!(xclaim.value, eval_mle(&x, &rho));
    }

    #[test]
    fn eq_factor_spanning_a_suffix() {
        // eq only over the last two variables (as if binding a later block).
        let m = 4;
        let mut src = RngSource::new(0x77);
        let tau: Vec<K> = (0..2).map(|_| src.challenge_field()).collect();
        let x: Vec<K> = (0..(1 << m)).map(|_| src.challenge_field()).collect();
        let mut want: K = K::ZERO;
        for idx in 0..(1usize << m) {
            let e = eq(
                &tau,
                &[
                    crate::dep::field::from_u128((((idx >> 2) & 1) as u8) as u128),
                    crate::dep::field::from_u128((((idx >> 3) & 1) as u8) as u128),
                ],
            );
            want = add(want, mul(e, x[idx]));
        }
        let inst = SumcheckInstance {
            num_vars: m,
            claim: want,
            products: vec![Product {
                factors: vec![
                    Factor::Eq {
                        tau: tau.clone(),
                        first_var: 2,
                    },
                    Factor::Table(TableFactor::span(
                        9,
                        0,
                        x.clone().len().trailing_zeros() as usize,
                        x.clone(),
                    )),
                ],
            }],
        };
        let mut ch = RngSource::new(9);
        let (proof, _) = prove(&inst, &mut ch);
        let mut ch2 = RngSource::new(9);
        let rho = verify(&inst, &proof, &mut ch2).expect("verifies");
        let xclaim = proof.claims.iter().find(|c| c.id == 9).unwrap();
        assert_eq!(xclaim.value, eval_mle(&x, &rho));
    }

    #[test]
    fn repeated_factor_cubed() {
        // Σ eq·Â³ — degree-4 rounds; same table listed thrice (one-hot ∆⋆ shape).
        let m = 5;
        let mut src = RngSource::new(0x55);
        let tau: Vec<K> = (0..m).map(|_| src.challenge_field()).collect();
        let a: Vec<K> = (0..(1 << m)).map(|_| src.challenge_field()).collect();
        let mut want: K = K::ZERO;
        let eqt = super::super::mle::eq_table(&tau);
        for idx in 0..(1usize << m) {
            let a3 = mul(mul(a[idx], a[idx]), a[idx]);
            want = add(want, mul(eqt[idx], a3));
        }
        let inst = SumcheckInstance {
            num_vars: m,
            claim: want,
            products: vec![Product {
                factors: vec![
                    Factor::Eq {
                        tau: tau.clone(),
                        first_var: 0,
                    },
                    Factor::Table(TableFactor::span(
                        3,
                        0,
                        a.clone().len().trailing_zeros() as usize,
                        a.clone(),
                    )),
                    Factor::Table(TableFactor::span(
                        3,
                        0,
                        a.clone().len().trailing_zeros() as usize,
                        a.clone(),
                    )),
                    Factor::Table(TableFactor::span(
                        3,
                        0,
                        a.clone().len().trailing_zeros() as usize,
                        a.clone(),
                    )),
                ],
            }],
        };
        let mut ch = RngSource::new(3);
        let (proof, _) = prove(&inst, &mut ch);
        let mut ch2 = RngSource::new(3);
        let rho = verify(&inst, &proof, &mut ch2).expect("verifies");
        let claim = proof.claims.iter().find(|c| c.id == 3).unwrap();
        assert_eq!(claim.value, eval_mle(&a, &rho));
    }
}

#[cfg(test)]
mod two_eq_tests {
    use super::super::mle::{eq_table, eval_mle};
    use super::super::transcript::RngSource;
    use super::*;

    #[test]
    fn two_eq_blocks_suffix() {
        let (a, n) = (4usize, 3usize);
        let m = a + n;
        let mut src = RngSource::new(0x4242);
        let rk: Vec<K> = (0..a).map(|_| src.challenge_field()).collect();
        let rj: Vec<K> = (0..n).map(|_| src.challenge_field()).collect();
        let t1: Vec<K> = (0..(1 << m)).map(|_| src.challenge_field()).collect();
        let t2: Vec<K> = (0..(1 << m)).map(|_| src.challenge_field()).collect();
        let ek = eq_table(&rk);
        let ej = eq_table(&rj);
        let mut want: K = K::ZERO;
        for idx in 0..(1usize << m) {
            let e = mul(ek[idx & ((1 << a) - 1)], ej[idx >> a]);
            want = add(want, mul(e, mul(t1[idx], t2[idx])));
        }
        let inst = SumcheckInstance {
            num_vars: m,
            claim: want,
            products: vec![Product {
                factors: vec![
                    Factor::Eq {
                        tau: rk.clone(),
                        first_var: 0,
                    },
                    Factor::Eq {
                        tau: rj.clone(),
                        first_var: a,
                    },
                    Factor::Table(TableFactor::span(
                        0,
                        0,
                        t1.clone().len().trailing_zeros() as usize,
                        t1.clone(),
                    )),
                    Factor::Table(TableFactor::span(
                        1,
                        0,
                        t2.clone().len().trailing_zeros() as usize,
                        t2.clone(),
                    )),
                ],
            }],
        };
        let mut ch = RngSource::new(77);
        let (proof, _) = prove(&inst, &mut ch);
        let mut ch2 = RngSource::new(77);
        let rho = verify(&inst, &proof, &mut ch2).expect("two-eq instance verifies");
        let c0 = proof.claims.iter().find(|c| c.id == 0).unwrap();
        assert_eq!(c0.value, eval_mle(&t1, &rho));
    }
}
