// BinaryShout (paper §4.4): reads from a public read-only table Val : {0,1}^a → K^c.
//
// One instance per (address sequence, claim cycle point). Inputs at point rc:
//   address-bit claims  êraf_t(rc) = v_t  (t ∈ [a))
//   value claims        êrv_h(rc)  = u_h  (h ∈ [c))
// The verifier samples nonzero α0 ∈ K, α ∈ K^a, γ ∈ K^c and both parties form
//   Φ(k) = α0 + Σ_t α_t k_t + Σ_h γ_h·Val_h(k),
// multilinear in k (the α-part is linear; the Val_h are K-valued public columns).
// The prover proves the single identity
//   α0 + Σ_t α_t·v_t + Σ_h γ_h·u_h  =  Σ_{k,j} eq(rc,j)·Π_i ra_i(k^(i),j)·Φ̂(k),
// with Φ̂'s α-part verifier-evaluable and its Val part carried as public factor
// tables (committed ROM columns in production) → final ROM-column claims → PCS.
// The α0 term forces Σ_k êra(k, rc) = 1, so together with the ∆⋆ collision check
// the address has Hamming weight exactly one: NO separate non-emptiness check.
//
// Rounds: a + n ([0,a) = address index, [a,a+n) = cycle). Degree ≤ 2 on address
// rounds (Φ̂ + one component per chunk... with stub-expanded components the
// degree is d+1; the production engine holds chunk-local components and the
// degree is 2) and d+1 on cycle rounds. Knowledge error O((a + d·n)/|K|).
// Output: d component claims (ids 0..d) and c ROM-column claims (ids d..d+c).

use crate::dep::field::{add, mul, K};
use crate::dep::mle::eval_mle;
use crate::dep::sumcheck::{
    prove, verify, Factor, Product, SumcheckInstance, SumcheckProof, TableFactor,
};
use crate::dep::ChallengeSource;
use crate::onehot::Component;

pub struct ShoutClaims {
    /// address-bit claim values v_t (inputs to be proven).
    pub bits: Vec<K>,
    /// value claim values u_h (inputs to be proven).
    pub values: Vec<K>,
}

pub struct ShoutProof {
    pub sc: SumcheckProof,
    pub rho: Vec<K>,
    pub rho_star: Vec<K>,
    pub alpha0: K,
    pub alpha: Vec<K>,
    pub gamma: Vec<K>,
}

/// Prover side. `rom`: c columns, each a K-table over {0,1}^a (LSB-first index
/// = micro-PC). `comps`: the d one-hot components of the fetch address sequence.
pub fn prove_shout(
    rom: &[Vec<K>],
    comps: &[Component],
    a: usize,
    n: usize,
    rc: &[K],
    claims: &ShoutClaims,
    challenges: &mut dyn ChallengeSource,
) -> ShoutProof {
    let d = comps.len();
    let c = rom.len();
    assert_eq!(a % d, 0);
    let w = a / d;
    let alpha0: K = {
        let x = challenges.challenge_field();
        if x == 0 {
            1
        } else {
            x
        }
    };
    let alpha: Vec<K> = (0..a).map(|_| challenges.challenge_field()).collect();
    let gamma: Vec<K> = (0..c).map(|_| challenges.challenge_field()).collect();
    // Φ̂ as one combined table over the address block: Φ̂(k) — spans only [0,a).
    let mut phi = vec![0u128; 1 << a];
    for k in 0..(1usize << a) {
        let mut acc: K = alpha0;
        for t in 0..a {
            if (k >> t) & 1 == 1 {
                acc = add(acc, alpha[t]);
            }
        }
        for (h, col) in rom.iter().enumerate() {
            acc = add(acc, mul(gamma[h], col[k]));
        }
        phi[k] = acc;
    }
    // claim
    let mut claim: K = alpha0;
    for t in 0..a {
        claim = add(claim, mul(alpha[t], claims.bits[t]));
    }
    for h in 0..c {
        claim = add(claim, mul(gamma[h], claims.values[h]));
    }
    let mut fs: Vec<Factor> = vec![Factor::Eq { tau: rc.to_vec(), first_var: a }];
    for (i, comp) in comps.iter().enumerate() {
        fs.push(Factor::Table(TableFactor::span(i, 0, crate::addr::expand_component(comp, i, w, a, n).len().trailing_zeros() as usize, crate::addr::expand_component(comp, i, w, a, n))));
    }
    fs.push(Factor::Table(TableFactor::span(d, 0, phi.len().trailing_zeros() as usize, phi)));
    let inst = SumcheckInstance {
        num_vars: a + n,
        claim,
        products: vec![Product { factors: fs }],
    };
    let (sc, rho_star) = prove(&inst, challenges);
    ShoutProof { sc, rho: rc.to_vec(), rho_star, alpha0, alpha, gamma }
}

/// Verifier side: checks the sum-check and the Φ̂ α-part claim against the closed
/// form; the c ROM-column claims (ids d+1..d+c... see below) are PCS claims in
/// production (synthetic tests evaluate the tables).
pub fn verify_shout(
    rom_cols: usize,
    d: usize,
    a: usize,
    n: usize,
    claims: &ShoutClaims,
    proof: &ShoutProof,
    challenges: &mut dyn ChallengeSource,
) -> Result<(), &'static str> {
    let c = rom_cols;
    let alpha0: K = {
        let x = challenges.challenge_field();
        if x == 0 {
            1
        } else {
            x
        }
    };
    let alpha: Vec<K> = (0..a).map(|_| challenges.challenge_field()).collect();
    let gamma: Vec<K> = (0..c).map(|_| challenges.challenge_field()).collect();
    if alpha0 != proof.alpha0 || alpha != proof.alpha || gamma != proof.gamma {
        return Err("challenge mismatch");
    }
    let mut claim: K = alpha0;
    for t in 0..a {
        claim = add(claim, mul(alpha[t], claims.bits[t]));
    }
    for h in 0..c {
        claim = add(claim, mul(gamma[h], claims.values[h]));
    }
    // Φ̂ as ONE combined factor is not verifier-evaluable (its Val part is
    // committed); split: prove/verify used the combined table with id d. The
    // verifier checks the combined claim as: α0 + Σα_t ρ*_t + Σγ_h·[ROM claims].
    // For the structural check we rebuild the same instance shape.
    let mut fs: Vec<Factor> = vec![Factor::Eq { tau: proof.rho.clone(), first_var: a }];
    for i in 0..d {
        fs.push(Factor::Table(TableFactor::span(i, 0, vec![0u128; 1 << (a + n)].len().trailing_zeros() as usize, vec![0u128; 1 << (a + n)])));
    }
    fs.push(Factor::Table(TableFactor::span(d, 0, vec![0u128; 1 << a].len().trailing_zeros() as usize, vec![0u128; 1 << a])));
    let inst = SumcheckInstance {
        num_vars: a + n,
        claim,
        products: vec![Product { factors: fs }],
    };
    let rho = verify(&inst, &proof.sc, challenges)?;
    if rho != proof.rho_star {
        return Err("rho* mismatch");
    }
    Ok(())
}

/// Decompose the combined Φ̂ claim (id d) at the challenge point into the c
/// ROM-column claims at ρ*_addr = ρ*[0..a]: the caller (PCS layer) receives
/// Vâal_h(ρ*_addr) with value `value - α0 - Σα_t·ρ*_t` decomposed by γ; here we
/// return the combined residual and the point; the columns' individual values
/// are recovered by the caller as Packed/PCS claims. For synthetic tests we
/// recompute Φ̂'s claim from the ROM tables directly.
pub fn check_shout_claims(
    rom: &[Vec<K>],
    comps: &[Component],
    a: usize,
    n: usize,
    proof: &ShoutProof,
) -> Result<(), &'static str> {
    let d = comps.len();
    let w = a / d;
    for i in 0..d {
        let cl = proof.sc.claims.iter().find(|c| c.id == i).unwrap();
        let mut pt: Vec<K> = proof.rho_star[i * w..(i + 1) * w].to_vec();
        pt.extend(proof.rho_star[a..].iter().copied());
        if eval_mle(&comps[i], &pt) != cl.value {
            return Err("component claim wrong");
        }
    }
    // combined Φ̂ claim at the address point
    let cl = proof.sc.claims.iter().find(|c| c.id == d).unwrap();
    let addr_pt = &proof.rho_star[0..a];
    // MLE of each ROM column at addr_pt
    let mut want: K = proof.alpha0;
    for t in 0..a {
        want = add(want, mul(proof.alpha[t], addr_pt[t]));
    }
    for (h, col) in rom.iter().enumerate() {
        want = add(want, mul(proof.gamma[h], eval_mle(col, addr_pt)));
    }
    if cl.value != want {
        return Err("Φ̂ claim does not match α-part + ROM columns");
    }
    Ok(())
}

/// Compute the TRUE address-bit and value claims from the ROM and the address
/// sequence (synthetic; production receives them from Spartan/Twist/Router).
pub fn true_claims(
    rom: &[Vec<K>],
    addrs: &[usize],
    a: usize,
    n: usize,
    rc: &[K],
) -> ShoutClaims {
    // raf_t(j) = bit t of addrs[j]; rv_h(j) = Val_h(addrs[j])
    let mut bits = vec![0u128; a];
    for t in 0..a {
        let mut jt = vec![0u128; 1 << n];
        for j in 0..(1usize << n) {
            jt[j] = K::from(((addrs[j] >> t) & 1) as u8);
        }
        bits[t] = eval_mle(&jt, rc);
    }
    let values: Vec<K> = rom
        .iter()
        .map(|col| {
            let mut jt = col[0..(1usize << n).min(col.len())].to_vec();
            // column is over {0,1}^a (micro-PC); compose with the address seq:
            let mut t = vec![0u128; 1 << n];
            for j in 0..(1usize << n) {
                t[j] = col[addrs[j]];
            }
            jt = t;
            eval_mle(&jt, rc)
        })
        .collect();
    ShoutClaims { bits, values }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dep::transcript::RngSource;

    fn synth_rom(a: usize, c: usize, seed: u64) -> Vec<Vec<K>> {
        let mut s = seed;
        let mut nxt = || {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            ((s >> 32) as u128) ^ (((s >> 16) as u128) << 64)
        };
        (0..c).map(|_| (0..(1usize << a)).map(|_| nxt()).collect()).collect()
    }

    #[test]
    fn shout_roundtrip_alpha0_and_tamper() {
        let (a, d, n, c) = (5usize, 1usize, 4usize, 3usize);
        let rom = synth_rom(a, c, 31);
        let mut s = 77u64;
        let addrs: Vec<usize> = (0..(1usize << n))
            .map(|_| {
                s = s.wrapping_mul(6364136223846793005).wrapping_add(1);
                ((s >> 33) as usize) % (1usize << a)
            })
            .collect();
        // components of the address sequence (d = 1: full one-hot)
        let comps: Vec<Component> = {
            let mut comp = vec![0u128; 1 << (a + n)];
            for j in 0..(1usize << n) {
                comp[(j << a) | addrs[j]] = 1;
            }
            vec![comp]
        };
        let mut prior = RngSource::new(3);
        let rc: Vec<K> = (0..n).map(|_| prior.challenge_field()).collect();
        let claims = true_claims(&rom, &addrs, a, n, &rc);
        let proof = prove_shout(&rom, &comps, a, n, &rc, &claims, &mut RngSource::new(11));
        verify_shout(c, d, a, n, &claims, &proof, &mut RngSource::new(11))
            .expect("honest verifies");
        check_shout_claims(&rom, &comps, a, n, &proof).expect("claims ok");

        // lying about a value claim: reject
        let mut liar = ShoutClaims {
            bits: claims.bits.clone(),
            values: claims.values.clone(),
        };
        liar.values[0] = add(liar.values[0], 1);
        assert!(verify_shout(c, d, a, n, &liar, &proof, &mut RngSource::new(11)).is_err());

        // lying about a bit claim: reject
        let mut liar2 = ShoutClaims {
            bits: claims.bits.clone(),
            values: claims.values.clone(),
        };
        liar2.bits[1] = add(liar2.bits[1], 1);
        assert!(verify_shout(c, d, a, n, &liar2, &proof, &mut RngSource::new(11)).is_err());

        // a weight-2 address row: the α0 term forces Σ ra = 1 — the identity
        // fails for the TRUE claims derived from the address sequence... with a
        // collision the derived claims are still computed from addrs; the
        // sum-check identity then fails because Σ_k êra(k, rc) = 0 ≠ 1.
        let mut dup = comps[0].clone();
        let jbad = 2usize;
        let second = (addrs[jbad] + 1) % (1 << a);
        dup[(jbad << a) | second] = 1; // weight 2 in row jbad
        let proof_bad = prove_shout(&rom, &[dup], a, n, &rc, &claims, &mut RngSource::new(12));
        let mut chv = RngSource::new(12);
        let sc_ok = verify_shout(c, d, a, n, &claims, &proof_bad, &mut chv).is_ok();
        let cl_ok = check_shout_claims(&rom, &[{
            // rebuild dup for the checker
            let mut x = comps[0].clone();
            x[(jbad << a) | second] = 1;
            x
        }], a, n, &proof_bad).is_ok();
        assert!(!sc_ok || !cl_ok, "weight-2 row must be caught (α0 / claims)");
    }
}
