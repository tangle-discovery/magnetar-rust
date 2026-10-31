// Address virtualization (V) and address-bit binding (B) — paper §4.4.
//
// Shared address representation: the full-address one-hot ra: {0,1}^a × {0,1}^n
// is VIRTUAL; the prover commits to d components ra_i: {0,1}^w × {0,1}^n,
// w = a/d, with ra(k, j) = Π_i ra_i(k^(i), j) on Boolean points (k^(i) = bits
// [i·w, (i+1)·w) of k). Component tables are LSB-first: index bit t = variable t
// over the w chunk bits followed by the n cycle bits.
//
// ── V (virtualization) ────────────────────────────────────────────────────────
// Given a claim êra(r_k, r_j) = c on the FULL address polynomial, prove
//   Σ_{k,j} eq(r_k,k)·eq(r_j,j)·Π_i ra_i(k^(i),j) = c
// over a + n variables ([0,a) = k, [a,a+n) = j). Component i enters as a factor
// spanning [i·w, a+n). Rounds: a+n. Degree: 2 on k-rounds (eq + one component),
// d+1 on j-rounds (eq + d components). Outputs d component claims at ρ*.
// Knowledge error: (a·2 + n·(d+1))/|K|. For d = 1 the claim is already a
// component claim and V is skipped.
//
// ── B (bit binding) ───────────────────────────────────────────────────────────
// The address-bit polynomials raf_t(j) = Σ_k k_t·ra(k,j) carry the INDEX the
// one-hot selects; claims on them at a cycle point ρ are how Twist/Shout connect
// one-hots to datapath-computed addresses or bytecode fields. Batching with
// random γ ∈ K^a, prove
//   Σ_{k,j} eq(ρ,j)·W_γ(k)·Π_i ra_i(k^(i),j) = Σ_t γ_t·v_t,   W_γ(k) = Σ_t γ_t k_t,
// over a + n variables. Rounds a+n, degree 2 (k-rounds: W + one component) and
// d+2 (j-rounds). Outputs: d component claims, the W claim (checked against the
// closed form Σ_t γ_t·ρ*_t by the verifier), and the values v_t become the
// address-bit claims.

use crate::dep::field::{add, mul, K};
use crate::dep::mle::{eq, eq_table, eval_mle};
use crate::dep::sumcheck::{
    prove, verify, Factor, Product, SumcheckInstance, SumcheckProof, TableFactor,
};
use crate::dep::ChallengeSource;
use crate::onehot::Component;

/// Full-address claim: êra(r_k, r_j) = value.
pub struct FullAddressClaim {
    pub r_k: Vec<K>,
    pub r_j: Vec<K>,
    pub value: K,
}

pub struct VirtProof {
    pub sc: SumcheckProof,
    pub rho_star: Vec<K>,
}

/// Prove V: reduce a full-address claim to d component claims (ids 0..d).
pub fn prove_virtualize(
    comps: &[Component],
    a: usize,
    n: usize,
    claim: &FullAddressClaim,
    challenges: &mut dyn ChallengeSource,
) -> VirtProof {
    let d = comps.len();
    assert_eq!(a % d, 0, "d must divide a");
    let w = a / d;
    for c in comps {
        assert_eq!(c.len(), 1 << (w + n));
    }
    let inst = SumcheckInstance {
        num_vars: a + n,
        claim: claim.value,
        products: vec![Product {
            factors: factors_for(comps, &claim.r_k, &claim.r_j, a, n),
        }],
    };
    let (sc, rho_star) = prove(&inst, challenges);
    VirtProof { sc, rho_star }
}

/// Expand component `i` to a table over the full (k, j) cube by duplicating along
/// the other chunks' address bits. Duplication is claim-preserving: eq sums to one
/// over each duplicated variable, so the expanded factor's MLE at any point equals
/// the component's MLE at the restriction. (Production: the real msumcheck holds
/// joined factors natively; the stub expands at synthetic sizes.)
pub fn expand_component(comp: &Component, i: usize, w: usize, a: usize, n: usize) -> Vec<K> {
    let d = a / w;
    let _ = d;
    let mut t = vec![K::ZERO; 1 << (a + n)];
    for idx in 0..(1usize << (a + n)) {
        let k = idx & ((1 << a) - 1);
        let j = idx >> a;
        let chi = (k >> (i * w)) & ((1 << w) - 1);
        t[idx] = comp[(j << w) | chi];
    }
    t
}

/// Common factor list: eq(r_k) over [0,a), eq(r_j) over [a,a+n), components
/// expanded to full-cube tables (ids 0..d).
fn factors_for(comps: &[Component], r_k: &[K], r_j: &[K], a: usize, n: usize) -> Vec<Factor> {
    let d = comps.len();
    let w = a / d;
    let mut fs = Vec::with_capacity(d + 2);
    fs.push(Factor::Eq {
        tau: r_k.to_vec(),
        first_var: 0,
    });
    fs.push(Factor::Eq {
        tau: r_j.to_vec(),
        first_var: a,
    });
    for (i, c) in comps.iter().enumerate() {
        fs.push(Factor::Table(TableFactor::span(
            i,
            0,
            expand_component(c, i, w, a, n).len().trailing_zeros() as usize,
            expand_component(c, i, w, a, n),
        )));
    }
    fs
}

/// Verify V (structure + round messages); the caller checks the d component
/// claims against the committed tables (PCS in production).
pub fn verify_virtualize(
    comps_len: usize,
    a: usize,
    n: usize,
    claim: &FullAddressClaim,
    proof: &VirtProof,
    challenges: &mut dyn ChallengeSource,
) -> Result<(), &'static str> {
    let d = comps_len;
    assert_eq!(a % d, 0);
    let w = a / d;
    let placeholder = vec![K::ZERO; 1 << (a + n)];
    let comps_ph: Vec<Component> = (0..d).map(|_| placeholder.clone()).collect();
    let inst = SumcheckInstance {
        num_vars: a + n,
        claim: claim.value,
        products: vec![Product {
            factors: factors_for(&comps_ph, &claim.r_k, &claim.r_j, a, n),
        }],
    };
    let got = verify(&inst, &proof.sc, challenges)?;
    if got != proof.rho_star {
        return Err("rho* mismatch");
    }
    Ok(())
}

/// Reconstruct the full one-hot table (synthetic/testing; never in the protocol).
pub fn full_onehot(comps: &[Component], a: usize, n: usize) -> Vec<K> {
    let d = comps.len();
    let w = a / d;
    let mut t = vec![K::ZERO; 1 << (a + n)];
    for idx in 0..(1usize << (a + n)) {
        let k = idx & ((1 << a) - 1);
        let j = idx >> a;
        let mut v: K = K::ONE;
        for (i, c) in comps.iter().enumerate() {
            let chi = (k >> (i * w)) & ((1 << w) - 1);
            v = mul(v, c[(j << w) | chi]);
        }
        t[idx] = v;
    }
    t
}

pub struct BitBindProof {
    pub sc: SumcheckProof,
    pub rho: Vec<K>,
    pub rho_star: Vec<K>,
    pub gamma: Vec<K>,
    /// prover-claimed address-bit values v_t (become the bit claims).
    pub bits: Vec<K>,
}

/// Prove B: the one-hot selects the indices v_t = êraf_t(ρ). Returns component
/// claims (ids 0..d) and the W claim (id d).
pub fn prove_bitbind(
    comps: &[Component],
    a: usize,
    n: usize,
    rho: &[K],
    challenges: &mut dyn ChallengeSource,
) -> BitBindProof {
    let d = comps.len();
    let w = a / d;
    let gamma: Vec<K> = (0..a).map(|_| challenges.challenge_field()).collect();
    // W_γ(k) = Σ_t γ_t k_t as a table over the a k-vars.
    let mut wtab = vec![K::ZERO; 1 << a];
    for k in 0..(1usize << a) {
        let mut acc: K = K::ZERO;
        for t in 0..a {
            if (k >> t) & 1 == 1 {
                acc = add(acc, gamma[t]);
            }
        }
        wtab[k] = acc;
    }
    // v_t = êraf_t(ρ) from the full table.
    let full = full_onehot(comps, a, n);
    let mut bits = Vec::with_capacity(a);
    for t in 0..a {
        // raf_t(j) = Σ_k k_t·ra(k,j); fold to a j-table then evaluate at ρ.
        let mut jt = vec![K::ZERO; 1 << n];
        for idx in 0..(1usize << (a + n)) {
            if full[idx] != K::ZERO {
                let k = idx & ((1 << a) - 1);
                let j = idx >> a;
                if (k >> t) & 1 == 1 {
                    jt[j] = add(jt[j], full[idx]);
                }
            }
        }
        bits.push(eval_mle(&jt, rho));
    }
    let claim: K = bits
        .iter()
        .zip(gamma.iter())
        .fold(K::ZERO, |acc, (v, g)| add(acc, mul(*v, *g)));
    let mut fs = Vec::with_capacity(d + 2);
    fs.push(Factor::Eq {
        tau: rho.to_vec(),
        first_var: a,
    });
    fs.push(Factor::Table(TableFactor::span(
        d,
        0,
        wtab.len().trailing_zeros() as usize,
        wtab,
    )));
    for (i, c) in comps.iter().enumerate() {
        fs.push(Factor::Table(TableFactor::span(
            i,
            0,
            expand_component(c, i, w, a, n).len().trailing_zeros() as usize,
            expand_component(c, i, w, a, n),
        )));
    }
    let inst = SumcheckInstance {
        num_vars: a + n,
        claim,
        products: vec![Product { factors: fs }],
    };
    let (sc, rho_star) = prove(&inst, challenges);
    BitBindProof {
        sc,
        rho: rho.to_vec(),
        rho_star,
        gamma,
        bits,
    }
}

/// Verify B: the sum-check, the W claim against its closed form, and the γ-combo
/// of the bit claims.
pub fn verify_bitbind(
    comps_len: usize,
    a: usize,
    n: usize,
    proof: &BitBindProof,
    challenges: &mut dyn ChallengeSource,
) -> Result<(), &'static str> {
    let d = comps_len;
    assert_eq!(a % d, 0);
    let w = a / d;
    let gamma: Vec<K> = (0..a).map(|_| challenges.challenge_field()).collect();
    if gamma != proof.gamma {
        return Err("gamma mismatch");
    }
    let mut wtab = vec![K::ZERO; 1 << a];
    for k in 0..(1usize << a) {
        let mut acc: K = K::ZERO;
        for t in 0..a {
            if (k >> t) & 1 == 1 {
                acc = add(acc, gamma[t]);
            }
        }
        wtab[k] = acc;
    }
    let mut fs = Vec::with_capacity(d + 2);
    fs.push(Factor::Eq {
        tau: proof.rho.clone(),
        first_var: a,
    });
    fs.push(Factor::Table(TableFactor::span(
        d,
        0,
        wtab.clone().len().trailing_zeros() as usize,
        wtab.clone(),
    )));
    for i in 0..d {
        fs.push(Factor::Table(TableFactor::span(
            i,
            0,
            vec![K::ZERO; 1 << (a + n)].len().trailing_zeros() as usize,
            vec![K::ZERO; 1 << (a + n)],
        )));
    }
    let claim: K = proof
        .bits
        .iter()
        .zip(proof.gamma.iter())
        .fold(K::ZERO, |acc, (v, g)| add(acc, mul(*v, *g)));
    let inst = SumcheckInstance {
        num_vars: a + n,
        claim,
        products: vec![Product { factors: fs }],
    };
    let rho_star = verify(&inst, &proof.sc, challenges)?;
    if rho_star != proof.rho_star {
        return Err("rho* mismatch");
    }
    // W claim vs closed form at the k-part of ρ*.
    let wclaim = proof.sc.claims.iter().find(|c| c.id == d).unwrap();
    let mut closed: K = K::ZERO;
    for t in 0..a {
        if wclaim_dummy_bit(&rho_star, t) {
            closed = add(closed, gamma[t]);
        }
    }
    // k-part of ρ* is NOT Boolean: W_γ's MLE at a general point is
    // Σ_t γ_t·ρ*_t (multilinear in k!). Check exactly that.
    let closed_mle: K = (0..a).fold(K::ZERO, |acc, t| add(acc, mul(gamma[t], rho_star[t])));
    let _ = closed;
    if wclaim.value != closed_mle {
        return Err("W claim does not match Σ γ_t ρ*_t");
    }
    Ok(())
}

fn wclaim_dummy_bit(_rho: &[K], _t: usize) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dep::transcript::RngSource;

    fn synth_comps(a: usize, d: usize, n: usize, seed: u64) -> Vec<Component> {
        let w = a / d;
        let mut s = seed;
        let mut comps = Vec::new();
        for _ in 0..d {
            let mut c = vec![K::ZERO; 1 << (w + n)];
            for j in 0..(1usize << n) {
                s = s
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                let u = ((s >> 33) as usize) % (1usize << w);
                c[(j << w) | u] = K::ONE;
            }
            comps.push(c);
        }
        comps
    }

    #[test]
    fn virtualization_roundtrip_and_tamper() {
        let (a, d, n) = (6usize, 2usize, 4usize);
        let comps = synth_comps(a, d, n, 11);
        // r_k, r_j are protocol INPUTS (prior transcript state); both sides share
        // them. The round challenges are drawn from identical streams.
        let mut prior = RngSource::new(5);
        let r_k: Vec<K> = (0..a).map(|_| prior.challenge_field()).collect();
        let r_j: Vec<K> = (0..n).map(|_| prior.challenge_field()).collect();
        let full = full_onehot(&comps, a, n);
        let mut pt = r_k.clone();
        pt.extend(r_j.iter().copied());
        let value = eval_mle(&full, &pt);
        // brute-force cross-check of the claim
        let ek = crate::dep::mle::eq_table(&r_k);
        let ej = crate::dep::mle::eq_table(&r_j);
        let mut brute = K::ZERO;
        for idx in 0..(1usize << (a + n)) {
            brute = crate::dep::field::add(
                brute,
                crate::dep::field::mul(
                    crate::dep::field::mul(ek[idx & ((1 << a) - 1)], ej[idx >> a]),
                    full[idx],
                ),
            );
        }
        assert_eq!(value, brute, "claim convention mismatch");
        let claim = FullAddressClaim { r_k, r_j, value };
        let proof = prove_virtualize(&comps, a, n, &claim, &mut RngSource::new(0xABC));
        verify_virtualize(d, a, n, &claim, &proof, &mut RngSource::new(0xABC)).expect("verifies");
        // component claims consistent
        let w = a / d;
        for i in 0..d {
            let c = proof.sc.claims.iter().find(|c| c.id == i).unwrap();
            let mut sub_pt: Vec<K> = proof.rho_star[i * w..(i + 1) * w].to_vec();
            sub_pt.extend(proof.rho_star[a..].iter().copied());
            assert_eq!(c.value, eval_mle(&comps[i], &sub_pt));
        }
        // tamper the claim value: verifier must reject
        let bad = FullAddressClaim {
            r_k: claim.r_k.clone(),
            r_j: claim.r_j.clone(),
            value: add(claim.value, K::ONE),
        };
        assert!(verify_virtualize(d, a, n, &bad, &proof, &mut RngSource::new(0xABC)).is_err());
        // tampered component (wrong table): claims fail
        let mut tampered = comps.clone();
        let j = 2;
        tampered[0][(j << w) | 0] = add(tampered[0][(j << w) | 0], K::ONE);
        let mut ch3 = RngSource::new(6);
        let r_k2: Vec<K> = (0..a).map(|_| ch3.challenge_field()).collect();
        let r_j2: Vec<K> = (0..n).map(|_| ch3.challenge_field()).collect();
        let full2 = full_onehot(&tampered, a, n);
        let mut pt2 = r_k2.clone();
        pt2.extend(r_j2.iter().copied());
        let claim2 = FullAddressClaim {
            r_k: r_k2,
            r_j: r_j2,
            value: eval_mle(&full2, &pt2),
        };
        let proof2 = prove_virtualize(&tampered, a, n, &claim2, &mut ch3);
        // claims from proof2 against the ORIGINAL comps must mismatch somewhere
        let c0 = proof2.sc.claims.iter().find(|c| c.id == 0).unwrap();
        let mut sub_pt: Vec<K> = proof2.rho_star[0..w].to_vec();
        sub_pt.extend(proof2.rho_star[a..].iter().copied());
        assert_ne!(c0.value, eval_mle(&comps[0], &sub_pt));
    }

    #[test]
    fn bitbind_roundtrip_and_lie() {
        let (a, d, n) = (6usize, 3usize, 4usize);
        let comps = synth_comps(a, d, n, 21);
        let mut prior = RngSource::new(9);
        let rho: Vec<K> = (0..n).map(|_| prior.challenge_field()).collect();
        let proof = prove_bitbind(&comps, a, n, &rho, &mut RngSource::new(0xF00));
        verify_bitbind(d, a, n, &proof, &mut RngSource::new(0xF00)).expect("verifies");
        // lying about a bit value must fail the gamma-combo claim
        let mut liar = BitBindProof {
            sc: proof.sc.clone(),
            rho: proof.rho.clone(),
            rho_star: proof.rho_star.clone(),
            gamma: proof.gamma.clone(),
            bits: proof.bits.clone(),
        };
        liar.bits[0] = add(liar.bits[0], K::ONE);
        let _ = eq(&proof.rho, &proof.rho);
        let _ = eq_table(&proof.rho);
        assert!(verify_bitbind(d, a, n, &liar, &mut RngSource::new(0xF00)).is_err());
    }
}
