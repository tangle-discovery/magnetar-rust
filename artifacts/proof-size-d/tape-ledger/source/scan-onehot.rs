//! Native F256 shapes for the active sparse memory reductions.
//! Field arithmetic, transcript and multilinear operations are the shared crates.
use mfield::{tower256::F256, K as Base};
use mhash::{dom, Transcript};
pub type K = F256;
pub fn k(v: u128) -> K {
    F256::from_k(Base(v))
}
pub trait Value {
    fn field(self) -> K;
}
impl Value for K {
/// ∆⋆ refined collision check for one component: sample (r, r′, C), draw ρ,
/// prove Σ_j eq(ρ,j)·[Â(r,j)³ + C·Â(r′,j)] = 0. Output claims: id 0 = Â(r,ρ*),
/// id 1 = Â(r′,ρ*).
pub fn onehot_verify(
    tr: &mut Transcript,
    comp_w: usize,
    n: usize,
    proof: &OnehotSc,
) -> Result<(), String> {
    let params = delta_params(tr, comp_w);
    if params.r != proof.r || params.r_prime != proof.r_prime || params.big_c != proof.big_c {
        return Err("∆⋆ params mismatch".into());
    }
    let rho = challenge_vec(tr, dom::TWIST, n);
    // Structure-only placeholders: sc_verify_bound reads ids/vars and the
    // CLAIM VALUES, never table contents — the old vec![K::ZERO; 1<<n] zero
    // tables (a per-T allocation per component per sequence) are pure
    // cost. The checked equations are unchanged.
    let ph0 = TableFactor {
        id: 0,
        vars: (0..n).collect(),
        vals: Vec::new(),
    };
    let ph1 = TableFactor {
        id: 1,
        vars: (0..n).collect(),
        vals: Vec::new(),
    };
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
                    Factor::Table(ph0.clone()),
                    Factor::Table(ph0.clone()),
                    Factor::Table(ph0),
                ],
            },
            Product {
                factors: vec![
                    Factor::Eq {
                        tau: rho,
                        first_var: 0,
                    },
                    Factor::Const(proof.big_c),
                    Factor::Table(ph1),
                ],
            },
        ],
    };
    let got = sc_verify_bound(tr, dom::TWIST, &inst, &proof.sc.sc)?;
    if got != proof.sc.rho {
        return Err("∆⋆ ρ* mismatch".into());
    }
    Ok(())
}

/// Non-emptiness: draw ρ′, prove Σ_{u,j} eq(ρ′,j)·A(u,j) = 1. Claim id 0 is
/// the component at ρ′*.
pub fn nonempty_verify(
    tr: &mut Transcript,
    w: usize,
    n: usize,
    proof: &BoundSc,
) -> Result<(), String> {
    let rho = challenge_vec(tr, dom::TWIST, n);
    // Structure-only (see onehot_verify): no table values enter the check.
    let inst = SumcheckInstance {
        num_vars: w + n,
        claim: K::ONE,
        products: vec![Product {
            factors: vec![
                Factor::Eq {
                    tau: rho,
                    first_var: w,
                },
                Factor::Table(TableFactor {
                    id: 0,
                    vars: (0..w + n).collect(),
                    vals: Vec::new(),
                }),
            ],
        }],
    };
    let got = sc_verify_bound(tr, dom::TWIST, &inst, &proof.sc)?;
    if got != proof.rho {
        return Err("nonempty ρ* mismatch".into());
    }
    Ok(())
}
        .map(|u| {
            let bits: Vec<K> = (0..n).map(|t| k(((u >> t) & 1) as u128)).collect();
            lt_mle(&bits, r_j)
        })
        .collect()
}

struct DeltaParams {
    r: Vec<K>,
    r_prime: Vec<K>,
    big_c: K,
}
fn delta_params(tr: &mut Transcript, w: usize) -> DeltaParams {
    loop {
        let r = challenge_vec(tr, dom::TWIST, w);
        let c: Vec<K> = r.iter().map(|&x| K::ONE.add(x).add(x.square())).collect();
        if c.iter().any(|x| x.is_zero()) {
            continue;
        }
        let r_prime = r
            .iter()
            .zip(&c)
            .map(|(&x, &d)| x.square().mul(x).mul(d.inv()))
            .collect();
        let big_c = c.iter().fold(K::ONE, |a, &x| a.mul(x));
        return DeltaParams { r, r_prime, big_c };
    }
}
