// One-hotness checks (paper §4.4): the refined collision check ∆⋆ and the
// non-emptiness sum-to-one check, per address component.
//
// A component is a bit table A: {0,1}^w × {0,1}^n → B (w = a/d cell-chunk bits,
// n = log T cycle bits), LSB-first (index bit t = variable t; variables
// [0,w) address the chunk, [w, w+n) the cycle).
//
// ── Refined one-hotness (∆⋆) ─────────────────────────────────────────────────
// The naive collision polynomial
//   ∆(j; r, s) = Â(r,j)·Â(s,j) − Σ_u Â(u,j)·eq(r,u)·eq(s,u)
// is the zero polynomial in (r,s) iff every row has Hamming weight ≤ 1.
// Refinement: set s_h = r_h². The Frobenius map x ↦ x² is an automorphism of
// GF(2^256) fixing GF(2) (squaring is coordinate-wise: (Σ c_i β_i)² = Σ c_i β_i²,
// and on Boolean-indexed sums Â(s,j) = Σ_u eq(s,u)A(u,j) = (Σ_u eq(r,u)A(u,j))²
// = Â(r,j)²), so the first product collapses to Â(r,j)³. For the diagonal term,
// with c_h = 1 + r_h + r_h², r′_h = r_h³/c_h, C(r) = Π_h c_h:
//   eq(r,u)³ = C(r)·eq(r′,u)  for every Boolean u
// (per coordinate: u_h = 0 gives (1+r)³ = 1+r+r²+r³ = c_h + r³ = c_h(1+r′_h);
// u_h = 1 gives r³ = c_h·r′_h). Hence
//   ∆⋆(j; r) = Â(r,j)³ + C(r)·Â(r′,j).
// c_h = 0 exactly when r_h is a primitive cube root of unity (the roots of
// 1+x+x² lie in GF(4) ⊂ GF(2^256)), so the verifier resamples r on a zero
// denominator — probability ≤ 2w/|K| per attempt.
// Sum-check over the cycle variables:
//   Σ_{j∈{0,1}^n} eq(ρ,j)·[Â(r,·,j)³ + C·Â(r′,·,j)] = 0
// n rounds, degree 4 (eq + Â³), outputs claims Â(r, ρ*) and Â(r′, ρ*) where ρ*
// is the engine's challenge point over the cycle block.
//
// ── Non-emptiness (Twist only; Shout inherits it from α0) ────────────────────
//   Σ_{u,j} eq(ρ′,j)·A(u,j) = 1
// w + n rounds, degree ≤ 2, output: one claim on the component at ρ′*.

use crate::dep::field::{add, frobenius, inv, mul, K};
use crate::dep::mle::{eq_table, eval_mle};
use crate::dep::sumcheck::{
    prove, verify, Factor, Product, SumcheckInstance, SumcheckProof, TableFactor,
};
use crate::dep::ChallengeSource;

pub type Component = Vec<K>;

pub struct DeltaStarParams {
    pub r: Vec<K>,
    pub r_prime: Vec<K>,
    pub c: Vec<K>,
    pub big_c: K,
}

/// Sample r ∈ K^w until every c_h = 1+r_h+r_h² is nonzero; derive r′ and C(r).
pub fn sample_delta_star_params(w: usize, challenges: &mut dyn ChallengeSource) -> DeltaStarParams {
    loop {
        let r: Vec<K> = (0..w).map(|_| challenges.challenge_field()).collect();
        let c: Vec<K> = r
            .iter()
            .map(|&x| add(add(K::ONE, x), frobenius(x)))
            .collect();
        if c.iter().all(|&x| x != K::ZERO) {
            let r_prime: Vec<K> = r
                .iter()
                .zip(c.iter())
                .map(|(&x, &ch)| mul(mul(frobenius(x), x), inv(ch)))
                .collect();
            let mut big_c: K = K::ONE;
            for &ch in &c {
                big_c = mul(big_c, ch);
            }
            return DeltaStarParams {
                r,
                r_prime,
                c,
                big_c,
            };
        }
    }
}

/// Fold the address block at point r: B[j] = Σ_u eq(r,u)·A(u,j) (multilinear in j,
/// so B's MLE is the function j ↦ Â(r,j)).
pub fn fix_address_block(comp: &Component, w: usize, n: usize, r: &[K]) -> Vec<K> {
    assert_eq!(r.len(), w);
    let mut out = vec![K::ZERO; 1 << n];
    let eqa = eq_table(r);
    for idx in 0..(1usize << (w + n)) {
        if comp[idx] != K::ZERO {
            let u = idx & ((1 << w) - 1);
            let j = idx >> w;
            out[j] = add(out[j], eqa[u]);
        }
    }
    out
}

pub struct OnehotProof {
    pub sc: SumcheckProof,
    /// eq point over cycles.
    pub rho: Vec<K>,
    /// engine challenge point over cycles.
    pub rho_star: Vec<K>,
}

/// Prove ∆⋆ for one component. Claim ids: 0 → Â(r, ρ*), 1 → Â(r′, ρ*).
pub fn prove_onehot(
    comp: &Component,
    w: usize,
    n: usize,
    params: &DeltaStarParams,
    challenges: &mut dyn ChallengeSource,
) -> OnehotProof {
    assert_eq!(comp.len(), 1 << (w + n));
    let rho: Vec<K> = (0..n).map(|_| challenges.challenge_field()).collect();
    let a_r = fix_address_block(comp, w, n, &params.r);
    let a_rp = fix_address_block(comp, w, n, &params.r_prime);
    let inst = SumcheckInstance {
        num_vars: n,
        claim: K::ZERO,
        products: vec![
            Product {
                factors: vec![
                    Factor::Eq {
                        tau: rho.clone(),
                        first_var: 0,
                    },
                    Factor::Table(TableFactor::span(
                        0,
                        0,
                        a_r.clone().len().trailing_zeros() as usize,
                        a_r.clone(),
                    )),
                    Factor::Table(TableFactor::span(
                        0,
                        0,
                        a_r.clone().len().trailing_zeros() as usize,
                        a_r.clone(),
                    )),
                    Factor::Table(TableFactor::span(
                        0,
                        0,
                        a_r.clone().len().trailing_zeros() as usize,
                        a_r.clone(),
                    )),
                ],
            },
            Product {
                factors: vec![
                    Factor::Eq {
                        tau: rho.clone(),
                        first_var: 0,
                    },
                    Factor::Const(params.big_c),
                    Factor::Table(TableFactor::span(
                        1,
                        0,
                        a_rp.clone().len().trailing_zeros() as usize,
                        a_rp.clone(),
                    )),
                ],
            },
        ],
    };
    let (sc, rho_star) = prove(&inst, challenges);
    OnehotProof { sc, rho, rho_star }
}

/// Verify ∆⋆: checks the sum-check; the caller checks the two claims (synthetic
/// tests evaluate the component directly; production sends them to the PCS as
/// claims at the points (r, ρ*) and (r′, ρ*)).
pub fn verify_onehot(
    w: usize,
    n: usize,
    params: &DeltaStarParams,
    proof: &OnehotProof,
    challenges: &mut dyn ChallengeSource,
) -> Result<(), &'static str> {
    let rho: Vec<K> = (0..n).map(|_| challenges.challenge_field()).collect();
    if rho != proof.rho {
        return Err("rho mismatch: challenge stream diverged");
    }
    let a_r = vec![K::ZERO; 1 << n]; // structure only; verifier never sees tables
    let a_rp = vec![K::ZERO; 1 << n];
    let inst = SumcheckInstance {
        num_vars: n,
        claim: K::ZERO,
        products: vec![
            Product {
                factors: vec![
                    Factor::Eq {
                        tau: proof.rho.clone(),
                        first_var: 0,
                    },
                    Factor::Table(TableFactor::span(
                        0,
                        0,
                        a_r.len().trailing_zeros() as usize,
                        a_r,
                    )),
                    Factor::Table(TableFactor::span(
                        0,
                        0,
                        vec![K::ZERO; 1 << n].len().trailing_zeros() as usize,
                        vec![K::ZERO; 1 << n],
                    )),
                    Factor::Table(TableFactor::span(
                        0,
                        0,
                        vec![K::ZERO; 1 << n].len().trailing_zeros() as usize,
                        vec![K::ZERO; 1 << n],
                    )),
                ],
            },
            Product {
                factors: vec![
                    Factor::Eq {
                        tau: proof.rho.clone(),
                        first_var: 0,
                    },
                    Factor::Const(params.big_c),
                    Factor::Table(TableFactor::span(
                        1,
                        0,
                        a_rp.len().trailing_zeros() as usize,
                        a_rp,
                    )),
                ],
            },
        ],
    };
    let got = verify(&inst, &proof.sc, challenges)?;
    if got != proof.rho_star {
        return Err("rho* mismatch");
    }
    Ok(())
}

/// Check the two ∆⋆ output claims against the component (test/PCS side).
pub fn check_onehot_claims(
    comp: &Component,
    w: usize,
    params: &DeltaStarParams,
    proof: &OnehotProof,
) -> Result<(), &'static str> {
    let mut pt_r = params.r.clone();
    pt_r.extend(proof.rho_star.iter().copied());
    let mut pt_p = params.r_prime.clone();
    pt_p.extend(proof.rho_star.iter().copied());
    let c0 = proof.sc.claims.iter().find(|c| c.id == 0).unwrap();
    let c1 = proof.sc.claims.iter().find(|c| c.id == 1).unwrap();
    if eval_mle(comp, &pt_r) != c0.value {
        return Err("claim Â(r, ρ*) wrong");
    }
    if eval_mle(comp, &pt_p) != c1.value {
        return Err("claim Â(r′, ρ*) wrong");
    }
    Ok(())
}

pub struct NonemptyProof {
    pub sc: SumcheckProof,
    pub rho: Vec<K>,
    pub rho_star: Vec<K>,
}

/// Prove every row sums to one: Σ_{u,j} eq(ρ′,j)·A(u,j) = 1. Claim id 0 → the
/// component at ρ*.
pub fn prove_nonempty(
    comp: &Component,
    w: usize,
    n: usize,
    challenges: &mut dyn ChallengeSource,
) -> NonemptyProof {
    assert_eq!(comp.len(), 1 << (w + n));
    let rho: Vec<K> = (0..n).map(|_| challenges.challenge_field()).collect();
    let inst = SumcheckInstance {
        num_vars: w + n,
        claim: K::ONE,
        products: vec![Product {
            factors: vec![
                // eq spans only the cycle block [w, w+n)
                Factor::Eq {
                    tau: rho.clone(),
                    first_var: w,
                },
                Factor::Table(TableFactor::span(
                    0,
                    0,
                    comp.clone().len().trailing_zeros() as usize,
                    comp.clone(),
                )),
            ],
        }],
    };
    let (sc, rho_star) = prove(&inst, challenges);
    NonemptyProof { sc, rho, rho_star }
}

pub fn verify_nonempty(
    w: usize,
    n: usize,
    proof: &NonemptyProof,
    challenges: &mut dyn ChallengeSource,
) -> Result<(), &'static str> {
    let rho: Vec<K> = (0..n).map(|_| challenges.challenge_field()).collect();
    if rho != proof.rho {
        return Err("rho mismatch");
    }
    let inst = SumcheckInstance {
        num_vars: w + n,
        claim: K::ONE,
        products: vec![Product {
            factors: vec![
                Factor::Eq {
                    tau: proof.rho.clone(),
                    first_var: w,
                },
                Factor::Table(TableFactor::span(
                    0,
                    0,
                    vec![K::ZERO; 1 << (w + n)].len().trailing_zeros() as usize,
                    vec![K::ZERO; 1 << (w + n)],
                )),
            ],
        }],
    };
    let got = verify(&inst, &proof.sc, challenges)?;
    if got != proof.rho_star {
        return Err("rho* mismatch");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dep::transcript::RngSource;

    fn synth_component(w: usize, n: usize, seed: u64, collisions: bool) -> Component {
        // random address per cycle; optionally introduce a weight-2 row or a
        // weight-0 row to break one-hotness.
        let mut s = seed;
        let mut comp = vec![K::ZERO; 1 << (w + n)];
        let mut set =
            |u: usize, j: usize, v: u128| comp[(j << w) | u] = crate::dep::field::from_u128(v);
        for j in 0..(1usize << n) {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let u = ((s >> 33) as usize) % (1usize << w);
            set(u, j, 1);
            if collisions && j == 3 {
                let u2 = (u + 1) % (1usize << w);
                set(u2, j, 1);
            }
        }
        if collisions && n >= 2 {
            // empty row
            for u in 0..(1usize << w) {
                set(u, 5, 0);
            }
            let j = 5;
            let _ = j;
            comp[(5 << w)..((5 + 1) << w)].fill(K::ZERO);
            let u = 1 % (1usize << w);
            comp[(5 << w) | u] = K::ONE; // keep it weight-1; collision only in row 3
        }
        comp
    }

    #[test]
    fn delta_star_honest_and_tampered() {
        let (w, n) = (3usize, 4usize);
        let comp = synth_component(w, n, 42, false);
        // row sums ≤ 1 everywhere
        for j in 0..(1usize << n) {
            let weight: u32 = (0..(1usize << w))
                .filter(|&u| comp[(j << w) | u] == K::ONE)
                .count() as u32;
            assert!(weight <= 1);
        }
        let mut ch = RngSource::new(1);
        let params = sample_delta_star_params(w, &mut ch);
        let proof = prove_onehot(&comp, w, n, &params, &mut ch);
        let mut chv = RngSource::new(1);
        // verifier redraws params identically
        let params_v = sample_delta_star_params(w, &mut chv);
        assert_eq!(params_v.r, params.r);
        assert_eq!(params_v.big_c, params.big_c);
        verify_onehot(w, n, &params_v, &proof, &mut chv).expect("honest verifies");
        check_onehot_claims(&comp, w, &params, &proof).expect("claims consistent");

        // colliding component: ∆⋆ must fail at the sum-check or the claims
        let bad = synth_component(w, n, 42, true);
        let mut ch2 = RngSource::new(2);
        let params2 = sample_delta_star_params(w, &mut ch2);
        let bad_proof = prove_onehot(&bad, w, n, &params2, &mut ch2);
        let mut ch2v = RngSource::new(2);
        let params2v = sample_delta_star_params(w, &mut ch2v);
        let sc_ok = verify_onehot(w, n, &params2v, &bad_proof, &mut ch2v).is_ok();
        let claims_ok = check_onehot_claims(&bad, w, &params2, &bad_proof).is_ok();
        assert!(!sc_ok || !claims_ok, "collision must be caught");
    }

    #[test]
    fn nonempty_honest_and_holes() {
        let (w, n) = (3usize, 4usize);
        let comp = synth_component(w, n, 7, false);
        let mut ch = RngSource::new(3);
        let proof = prove_nonempty(&comp, w, n, &mut ch);
        let mut chv = RngSource::new(3);
        verify_nonempty(w, n, &proof, &mut chv).expect("honest verifies");
        // claim matches the component at rho*
        let c0 = proof.sc.claims.iter().find(|c| c.id == 0).unwrap();
        assert_eq!(c0.value, eval_mle(&comp, &proof.rho_star));

        // a zero row breaks the sum-to-one (the prover cannot prove claim 1)
        let mut holed = comp.clone();
        holed[(2 << w)..((3) << w)].fill(K::ZERO);
        let mut ch2 = RngSource::new(4);
        let bad = prove_nonempty(&holed, w, n, &mut ch2);
        // honest prover of a FALSE claim: the engine will emit round messages that
        // telescope to the TRUE sum (0 for the holed row included) — verification
        // must fail at the claim-1 check.
        let mut ch2v = RngSource::new(4);
        assert!(verify_nonempty(w, n, &bad, &mut ch2v).is_err());
    }

    #[test]
    fn frobenius_and_eq_cube_identity() {
        // eq(r,u)³ = C(r)·eq(r′,u) for Boolean u, with c_h = 1+r+r², r′=r³/c.
        let mut ch = RngSource::new(0xF00D);
        for w in [1usize, 2, 4] {
            let params = sample_delta_star_params(w, &mut ch);
            assert!(params.r.iter().all(|x| x.hi != mfield::K::ZERO));
            assert!(params.r_prime.iter().any(|x| x.hi != mfield::K::ZERO));
            let eqr = eq_table(&params.r);
            let eqrp = eq_table(&params.r_prime);
            for u in 0..(1usize << w) {
                let lhs = {
                    let x = eqr[u];
                    mul(mul(x, x), x)
                };
                let rhs = mul(params.big_c, eqrp[u]);
                assert_eq!(lhs, rhs, "eq³ identity at w={}, u={}", w, u);
            }
        }
    }
}
