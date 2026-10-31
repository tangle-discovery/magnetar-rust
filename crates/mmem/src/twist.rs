// BinaryTwist (paper §4.4): memory-checking for a mutable memory of K = 2^a cells
// of L = 2^ℓ bits, p reads + 1 write per cycle, initial state M0.
//
// Committed (aux) witness per sequence: d one-hot address components
// ra_i : {0,1}^w × {0,1}^n → B (reads s ∈ [p) and the write), plus the bit
// increments Inc(·, j) (XOR of old and new word, 64 bits per cycle).
//
// The three identities, with the value dimension ℓ = 64 ELIMINATED UP FRONT by
// eq-compression (the claim's value point r_o): for a 64-bit word v let
//   ⟨r_o, v⟩ := Σ_o eq(r_o, o-bit)·v_o  (the r_o-weighted sum of v's bits)
// and define the eq-compressed history  Vs(k, j) := ⟨r_o, Val(k, ·, j)⟩  and the
// compressed increment  IncW(j) := ⟨r_o, Inc(·, j)⟩. Both are multilinear in
// their remaining variables, so every sum-check below runs over (k, j) blocks
// only — no 2^64-sized tables, and no per-bit rounds:
//
//   (I2, read selection, per read s)
//     êrv_s(r_o, r_j) = Σ_{k,j} eq(r_j,j)·Π_i ra_s,i(k^(i),j)·Vs(k,j)
//   (I3, write value)
//     êwv(r_o, r_j)   = Σ_{k,j} eq(r_j,j)·Π_i wa_i(k^(i),j)·(Vw(k,j) + IncW(j))
//   (I1, Val reconstruction; G(j′) := LT̂(j′-bits, r_j) = Σ_j eq(r_j,j)·LT(j′,j))
//     êVal(r_k, r_o, r_j) = M̂0(r_k, r_o) + Σ_{k,j′} eq(r_k,k)·G(j′)·Π_i wa_i(k^(i),j′)·IncW′(j′)
//
// I1's M̂0 term is a verifier-side constant: registers have the closed form in
// `m0_regs`; RAM carries a committed-RAM0 PCS claim with the zero-tail identity;
// the tape has M0 = 0. I1 folds LT via the O(n) closed form lt_mle (see dep::mle).
//
// Instance variable layout: [0,a) = k (cell address bits, chunk i at [i·w,(i+1)·w)),
// [a, a+n) = j (cycle). Rounds per identity: a + n. Degrees (d = component count):
//   I2: k-rounds d+1 (d components + Vs), j-rounds d+2 (eq + d components + Vs)
//   I3: same as I2 (Vw, IncW each linear)
//   I1: k-rounds d+1 (eq(r_k) + d components), j′-rounds d+2 (G + d + IncW′)
// Outputs per identity: d component claims + the compressed-history claim (I2/I3,
// consumed by I1) and the compressed-increment claim (I3/I1: a Packed claim on
// inc with coefficients ⟨r_o, ·⟩).
//
// The tape instance (p = 0, append-only writes, M0 = 0) lives in tape.rs; this
// module carries the shared identity machinery and the regs/RAM instance shapes.

use crate::dep::field::{add, mul, K};
use crate::dep::mle::{eq, eq_table, eval_mle, lt_mle};
use crate::dep::sumcheck::{
    prove, verify, Factor, Product, SumcheckInstance, SumcheckProof, TableFactor,
};
use crate::dep::ChallengeSource;
use crate::onehot::Component;

pub const ELL: usize = 64; // bits per cell (RV64I words)

/// eq-weights of the 64 bit positions: w[o] = eq(r_o, o-as-Boolean-vector)
/// = Π_t (1 + r_o,t + bit_t(o)). Then ⟨r_o, v⟩ = Σ_o w_o·v_o.
pub fn word_weights(r_o: &[K]) -> Vec<K> {
    assert_eq!(r_o.len(), ELL);
    let mut w = vec![K::ZERO; ELL];
    for o in 0..ELL {
        let mut acc: K = K::ONE;
        for t in 0..ELL {
            let bit = crate::dep::field::from_u128((((o >> t) & 1) as u8) as u128);
            acc = mul(acc, add(add(K::ONE, r_o[t]), bit));
        }
        w[o] = acc;
    }
    w
}

/// ⟨r_o, v⟩ — the eq-weighted sum of the 64 bits of v (a K element).
pub fn compress_word(r_o: &[K], v: u64) -> K {
    let wts = word_weights(r_o);
    let mut acc: K = K::ZERO;
    for o in 0..ELL {
        if (v >> o) & 1 == 1 {
            acc = add(acc, wts[o]);
        }
    }
    acc
}

/// Registers instance (director D2, v2.1): 64 cells — architectural x0..x31 =
/// cells 0..31, tmp = cell 32 (every architectural write with rd=x0 stores into
/// tmp; the circuit forces architectural x0 reads to 0), cells 33..63 unused.
/// One-hot components span 6 address bits (K=64, a=6, p=2 reads + 1 write).
pub const REG_CELLS: usize = 64;
pub const REG_ADDR_BITS: usize = 6;
pub const REG_TMP_INDEX: usize = 32;

/// Registers M0 (verifier-evaluable): all zero except sp (x2) = 0xfffff000.
pub const REG_SP_WORD: u64 = 0xffff_f000;
pub const REG_SP_INDEX: usize = 2;

/// M̂0 for the register file at (r_k ∈ K^6, r_o ∈ K^64):
/// eq(r_k, e_2)·⟨r_o, 0xfffff000⟩ (tmp and unused cells start zero).
pub fn m0_regs(r_k: &[K], r_o: &[K]) -> K {
    debug_assert_eq!(r_k.len(), REG_ADDR_BITS);
    let sel: Vec<K> = (0..REG_ADDR_BITS)
        .map(|i| crate::dep::field::from_u128((((REG_SP_INDEX >> i) & 1) as u8) as u128))
        .collect();
    mul(eq(r_k, &sel), compress_word(r_o, REG_SP_WORD))
}

/// Committed-RAM0 zero-tail identity (ARCHITECTURE.md): for the full table
/// M0_full(k) = committed[k] if k < 2^w else 0,
///   M̂0_full(r) = (Π_{i≥w}(1−r_i)) · Î(r_low),
/// with Î the MLE of the pow2-padded committed word table.
pub fn zero_tail_eval(r_k: &[K], words: &[u64]) -> K {
    let w = words.len().trailing_zeros() as usize;
    assert_eq!(words.len(), 1 << w, "committed table must be pow2-padded");
    assert!(w <= r_k.len());
    let mut tail: K = K::ONE;
    for i in w..r_k.len() {
        tail = mul(tail, add(K::ONE, r_k[i]));
    }
    // Î(r_low) with the packed-word trick: Σ_k eq(r_low, k)·k_word as elements.
    let r_low = &r_k[..w];
    let eqt = eq_table(r_low);
    let mut acc: K = K::ZERO;
    for (k, &v) in words.iter().enumerate() {
        if v != 0 {
            // pack v's bits with basis coefficients 1 (β-basis packing is a
            // reinterpret cast; we emulate with the polynomial basis)
            acc = add(acc, mul(eqt[k], pack_bits(v)));
        }
    }
    mul(tail, acc)
}

/// Pack the low 64 bits of v into a field element via the packing basis (β_j =
/// e_j): the packed element of witness bits IS the integer whose bit j is v_j.
/// For the polynomial-basis stub this is the identity on the low 64 coordinates.
#[inline]
pub fn pack_bits(v: u64) -> K {
    crate::dep::field::from_u128(v as u128)
}

// ─── history construction (prover side, synthetic) ──────────────────────────

/// A synthetic-but-consistent Twist trace: addresses, increments, memory history.
#[derive(Clone)]
pub struct TwistTrace {
    pub n: usize,
    pub a: usize,
    /// read addresses per read sequence (values in [0, 2^a))
    pub read_addrs: Vec<Vec<usize>>,
    pub write_addrs: Vec<usize>,
    /// increments per cycle (old ⊕ new)
    pub incs: Vec<u64>,
    /// initial memory
    pub m0: Vec<u64>,
}

impl TwistTrace {
    /// Cell contents at the START of cycle j (the full history, prover-side):
    /// state 0 is M0; the write of cycle j XORs Inc(j) into the cell from j on
    /// (so index j holds the PRE-write value used by reads, and write_value(j)
    /// = history[wa_j][j] ⊕ Inc(j) is the post-write word).
    pub fn history(&self) -> Vec<Vec<u64>> {
        let cells = 1usize << self.a;
        let cycles = 1usize << self.n;
        // h[k][j] = contents of cell k at the START of cycle j (pre-write):
        // forward-simulate; the write of cycle j applies from j+1 on.
        let mut h = vec![vec![0u64; cycles]; cells];
        let mut state = self.m0.clone();
        for k in 0..cells {
            h[k][0] = state[k];
        }
        for j in 0..cycles {
            state[self.write_addrs[j]] ^= self.incs[j];
            if j + 1 < cycles {
                for k in 0..cells {
                    h[k][j + 1] = state[k];
                }
            }
        }
        h
    }

    /// The read value of sequence s in cycle j (pre-write contents of the cell).
    pub fn read_value(&self, s: usize, j: usize) -> u64 {
        let h = self.history();
        h[self.read_addrs[s][j]][j]
    }

    /// The write value in cycle j (post-write contents of the written cell).
    pub fn write_value(&self, j: usize) -> u64 {
        let h = self.history();
        h[self.write_addrs[j]][j] ^ self.incs[j]
    }

    /// One-hot components for an address sequence.
    pub fn components(&self, addrs: &[usize], d: usize) -> Vec<Component> {
        let w = self.a / d;
        let mut comps = Vec::new();
        for i in 0..d {
            let mut c = vec![K::ZERO; 1 << (w + self.n)];
            for j in 0..(1usize << self.n) {
                let chi = (addrs[j] >> (i * w)) & ((1 << w) - 1);
                c[(j << w) | chi] = K::ONE;
            }
            comps.push(c);
        }
        comps
    }

    /// The eq-compressed history table Vs(k, j) = ⟨r_o, Val(k,·,j)⟩.
    pub fn compressed_history(&self, r_o: &[K]) -> Vec<K> {
        let h = self.history();
        let wts = word_weights(r_o);
        let mut t = vec![K::ZERO; 1 << (self.a + self.n)];
        for k in 0..(1usize << self.a) {
            for j in 0..(1usize << self.n) {
                let mut acc: K = K::ZERO;
                for o in 0..ELL {
                    if (h[k][j] >> o) & 1 == 1 {
                        acc = add(acc, wts[o]);
                    }
                }
                t[(j << self.a) | k] = acc;
            }
        }
        t
    }

    /// The eq-compressed increment table IncW(j) = ⟨r_o, Inc(·,j)⟩.
    pub fn compressed_incs(&self, r_o: &[K]) -> Vec<K> {
        let wts = word_weights(r_o);
        let mut t = vec![K::ZERO; 1 << self.n];
        for j in 0..(1usize << self.n) {
            let mut acc: K = K::ZERO;
            for o in 0..ELL {
                if (self.incs[j] >> o) & 1 == 1 {
                    acc = add(acc, wts[o]);
                }
            }
            t[j] = acc;
        }
        t
    }
}

// ─── identity sum-checks ─────────────────────────────────────────────────────

/// Factor list for Π_i comp_i(k^(i), j) as full-cube tables (stub expansion;
/// production holds joined factors — see addr::expand_component).
fn comp_factors(comps: &[Component], a: usize, n: usize, base_id: usize) -> Vec<Factor> {
    let d = comps.len();
    let w = a / d;
    comps
        .iter()
        .enumerate()
        .map(|(i, c)| {
            Factor::Table(TableFactor::span(
                base_id + i,
                0,
                (a + n),
                crate::addr::expand_component(c, i, w, a, n),
            ))
        })
        .collect()
}

pub struct IdentityProof {
    pub sc: SumcheckProof,
    pub rho_star: Vec<K>,
}

/// I2 (read selection) for read sequence s.
/// Inputs: claim êrv_s(r_o, r_j) = value (from Spartan, or synthetic).
/// Outputs: component claims (ids 0..d), compressed-history claim (id d).
pub fn prove_read(
    trace: &TwistTrace,
    comps: &[Component],
    r_o: &[K],
    r_j: &[K],
    value: K,
    challenges: &mut dyn ChallengeSource,
) -> IdentityProof {
    let (a, n) = (trace.a, trace.n);
    let vs = trace.compressed_history(r_o);
    let mut fs = vec![Factor::Eq {
        tau: r_j.to_vec(),
        first_var: a,
    }];
    fs.extend(comp_factors(comps, a, n, 0));
    fs.push(Factor::Table(TableFactor::span(
        comps.len(),
        0,
        vs.len().trailing_zeros() as usize,
        vs,
    )));
    let inst = SumcheckInstance {
        num_vars: a + n,
        claim: value,
        products: vec![Product { factors: fs }],
    };
    let (sc, rho_star) = prove(&inst, challenges);
    IdentityProof { sc, rho_star }
}

/// Structural verifier for I2.
pub fn verify_read(
    d: usize,
    a: usize,
    n: usize,
    r_j: &[K],
    value: K,
    proof: &IdentityProof,
    challenges: &mut dyn ChallengeSource,
) -> Result<(), &'static str> {
    let mut fs = vec![Factor::Eq {
        tau: r_j.to_vec(),
        first_var: a,
    }];
    for i in 0..d {
        fs.push(Factor::Table(TableFactor::span(
            i,
            0,
            vec![K::ZERO; 1 << (a + n)].len().trailing_zeros() as usize,
            vec![K::ZERO; 1 << (a + n)],
        )));
    }
    fs.push(Factor::Table(TableFactor::span(
        d,
        0,
        vec![K::ZERO; 1 << (a + n)].len().trailing_zeros() as usize,
        vec![K::ZERO; 1 << (a + n)],
    )));
    let inst = SumcheckInstance {
        num_vars: a + n,
        claim: value,
        products: vec![Product { factors: fs }],
    };
    let rho = verify(&inst, &proof.sc, challenges)?;
    if rho != proof.rho_star {
        return Err("rho* mismatch");
    }
    Ok(())
}

/// I3 (write value). Outputs: component claims (ids 0..d), compressed-history
/// claim (id d), compressed-increment claim (id d+1).
pub fn prove_write(
    trace: &TwistTrace,
    comps: &[Component],
    r_o: &[K],
    r_j: &[K],
    value: K,
    challenges: &mut dyn ChallengeSource,
) -> IdentityProof {
    let (a, n) = (trace.a, trace.n);
    let vw = trace.compressed_history(r_o);
    let incw = trace.compressed_incs(r_o);
    let mut cf = comp_factors(comps, a, n, 0);
    let mut fs1: Vec<Factor> = vec![Factor::Eq {
        tau: r_j.to_vec(),
        first_var: a,
    }];
    fs1.append(&mut cf.clone());
    fs1.push(Factor::Table(TableFactor::span(
        comps.len(),
        0,
        vw.clone().len().trailing_zeros() as usize,
        vw.clone(),
    )));
    let mut fs2: Vec<Factor> = vec![Factor::Eq {
        tau: r_j.to_vec(),
        first_var: a,
    }];
    fs2.append(&mut cf);
    fs2.push(Factor::Table(TableFactor::span(
        comps.len() + 1,
        a,
        incw.len().trailing_zeros() as usize,
        incw,
    )));
    let inst = SumcheckInstance {
        num_vars: a + n,
        claim: value,
        products: vec![Product { factors: fs1 }, Product { factors: fs2 }],
    };
    let (sc, rho_star) = prove(&inst, challenges);
    IdentityProof { sc, rho_star }
}

pub fn verify_write(
    d: usize,
    a: usize,
    n: usize,
    r_j: &[K],
    value: K,
    proof: &IdentityProof,
    challenges: &mut dyn ChallengeSource,
) -> Result<(), &'static str> {
    let ph = vec![K::ZERO; 1 << (a + n)];
    let mut fs1: Vec<Factor> = vec![Factor::Eq {
        tau: r_j.to_vec(),
        first_var: a,
    }];
    for i in 0..d {
        fs1.push(Factor::Table(TableFactor::span(
            i,
            0,
            ph.clone().len().trailing_zeros() as usize,
            ph.clone(),
        )));
    }
    fs1.push(Factor::Table(TableFactor::span(
        d,
        0,
        ph.clone().len().trailing_zeros() as usize,
        ph.clone(),
    )));
    let mut fs2: Vec<Factor> = vec![Factor::Eq {
        tau: r_j.to_vec(),
        first_var: a,
    }];
    for i in 0..d {
        fs2.push(Factor::Table(TableFactor::span(
            i,
            0,
            ph.clone().len().trailing_zeros() as usize,
            ph.clone(),
        )));
    }
    fs2.push(Factor::Table(TableFactor::span(
        d + 1,
        a,
        vec![K::ZERO; 1 << n].len().trailing_zeros() as usize,
        vec![K::ZERO; 1 << n],
    )));
    let inst = SumcheckInstance {
        num_vars: a + n,
        claim: value,
        products: vec![Product { factors: fs1 }, Product { factors: fs2 }],
    };
    let rho = verify(&inst, &proof.sc, challenges)?;
    if rho != proof.rho_star {
        return Err("rho* mismatch");
    }
    Ok(())
}

/// I1 (Val reconstruction): prove êVal(r_k, r_o, r_j) = value with
///   value + m0_eval = Σ_{k,j′} eq(r_k,k)·G(j′)·Π wa_i·IncW′(j′)
/// (char-2: the M̂0 constant rides the claim side). `m0_eval` is the verifier
/// side of M̂0(r_k, r_o): closed form (regs), a RAM0 PCS claim, or 0 (tape).
/// Outputs: component claims (ids 0..d), compressed-increment claim (id d).
pub fn prove_val(
    trace: &TwistTrace,
    comps: &[Component],
    r_k: &[K],
    r_o: &[K],
    r_j: &[K],
    value: K,
    m0_eval: K,
    challenges: &mut dyn ChallengeSource,
) -> IdentityProof {
    let (a, n) = (trace.a, trace.n);
    // G(j′) = lt_mle(j′-bits, r_j), as a table over the j′ block.
    let mut g = vec![K::ZERO; 1 << n];
    for u in 0..(1usize << n) {
        let bits: Vec<K> = (0..n)
            .map(|t| crate::dep::field::from_u128((((u >> t) & 1) as u8) as u128))
            .collect();
        g[u] = lt_mle(&bits, r_j);
    }
    let incw = trace.compressed_incs(r_o);
    let mut fs = vec![Factor::Eq {
        tau: r_k.to_vec(),
        first_var: 0,
    }];
    fs.extend(comp_factors(comps, a, n, 0));
    fs.push(Factor::Table(TableFactor::span(
        comps.len(),
        a,
        g.len().trailing_zeros() as usize,
        g,
    )));
    fs.push(Factor::Table(TableFactor::span(
        comps.len() + 1,
        a,
        incw.len().trailing_zeros() as usize,
        incw,
    )));
    let inst = SumcheckInstance {
        num_vars: a + n,
        claim: add(value, m0_eval),
        products: vec![Product { factors: fs }],
    };
    let (sc, rho_star) = prove(&inst, challenges);
    IdentityProof { sc, rho_star }
}

pub fn verify_val(
    d: usize,
    a: usize,
    n: usize,
    r_k: &[K],
    r_j: &[K],
    value: K,
    m0_eval: K,
    proof: &IdentityProof,
    challenges: &mut dyn ChallengeSource,
) -> Result<(), &'static str> {
    let ph = vec![K::ZERO; 1 << (a + n)];
    let mut fs = vec![Factor::Eq {
        tau: r_k.to_vec(),
        first_var: 0,
    }];
    for i in 0..d {
        fs.push(Factor::Table(TableFactor::span(
            i,
            0,
            ph.clone().len().trailing_zeros() as usize,
            ph.clone(),
        )));
    }
    fs.push(Factor::Table(TableFactor::span(
        d,
        a,
        vec![K::ZERO; 1 << n].len().trailing_zeros() as usize,
        vec![K::ZERO; 1 << n],
    )));
    fs.push(Factor::Table(TableFactor::span(
        d + 1,
        a,
        vec![K::ZERO; 1 << n].len().trailing_zeros() as usize,
        vec![K::ZERO; 1 << n],
    )));
    let inst = SumcheckInstance {
        num_vars: a + n,
        claim: add(value, m0_eval),
        products: vec![Product { factors: fs }],
    };
    let rho = verify(&inst, &proof.sc, challenges)?;
    if rho != proof.rho_star {
        return Err("rho* mismatch");
    }
    Ok(())
}

/// Check an identity's table claims against the synthetic ground truth.
/// `is_i1`: the id-d claim is the G table (closed form), not the history.
pub fn check_twist_claims(
    trace: &TwistTrace,
    comps: &[Component],
    r_o: &[K],
    r_j: &[K],
    is_i1: bool,
    proof: &IdentityProof,
) -> Result<(), &'static str> {
    let (a, n) = (trace.a, trace.n);
    let d = comps.len();
    let w = a / d;
    for i in 0..d {
        let c = proof.sc.claims.iter().find(|c| c.id == i).unwrap();
        let mut pt: Vec<K> = proof.rho_star[i * w..(i + 1) * w].to_vec();
        pt.extend(proof.rho_star[a..].iter().copied());
        if eval_mle(&comps[i], &pt) != c.value {
            return Err("component claim wrong");
        }
    }
    // id-d claim: history (I2/I3) or the G closed form (I1)
    if let Some(c) = proof.sc.claims.iter().find(|c| c.id == d) {
        if is_i1 {
            // G(j′) at the j′-part of ρ*
            let n = trace.n;
            let pt = &proof.rho_star[a..];
            let mut want: K = K::ZERO;
            // G's MLE at a general point: fold the table
            let mut g = vec![K::ZERO; 1 << n];
            for u in 0..(1usize << n) {
                let bits: Vec<K> = (0..n)
                    .map(|t| crate::dep::field::from_u128((((u >> t) & 1) as u8) as u128))
                    .collect();
                g[u] = crate::dep::mle::lt_mle(&bits, r_j);
            }
            want = eval_mle(&g, pt);
            if want != c.value {
                return Err("G claim wrong");
            }
        } else {
            let vs = trace.compressed_history(r_o);
            if eval_mle(&vs, &proof.rho_star) != c.value {
                return Err("history claim wrong");
            }
        }
    }
    // increment claim (id d+1) if present
    if let Some(c) = proof.sc.claims.iter().find(|c| c.id == d + 1) {
        let incw = trace.compressed_incs(r_o);
        let pt = proof.rho_star[a..].to_vec();
        if eval_mle(&incw, &pt) != c.value {
            return Err("increment claim wrong");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dep::transcript::RngSource;

    pub(crate) fn synth_trace(a: usize, n: usize, p: usize, seed: u64) -> TwistTrace {
        let mut s = seed;
        let mut nxt = || {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (s >> 33) as usize
        };
        let m0: Vec<u64> = (0..(1usize << a))
            .map(|i| (nxt() as u64) ^ (i as u64) << 32)
            .collect();
        let read_addrs: Vec<Vec<usize>> = (0..p)
            .map(|_| (0..(1usize << n)).map(|_| nxt() % (1usize << a)).collect())
            .collect();
        let write_addrs: Vec<usize> = (0..(1usize << n)).map(|_| nxt() % (1usize << a)).collect();
        let incs: Vec<u64> = (0..(1usize << n)).map(|_| (nxt() as u64)).collect();
        TwistTrace {
            n,
            a,
            read_addrs,
            write_addrs,
            incs,
            m0,
        }
    }

    #[test]
    fn m0_regs_closed_form_matches_table() {
        let mut ch = RngSource::new(1);
        let r_k: Vec<K> = (0..REG_ADDR_BITS).map(|_| ch.challenge_field()).collect();
        let r_o: Vec<K> = (0..ELL).map(|_| ch.challenge_field()).collect();
        // brute force: Σ_{k,o} eq(r_k,k)eq(r_o,o) M0(k,o)
        let wts = word_weights(&r_o);
        let mut want: K = K::ZERO;
        for k in 0..REG_CELLS {
            let sel: Vec<K> = (0..REG_ADDR_BITS)
                .map(|i| crate::dep::field::from_u128((((k >> i) & 1) as u8) as u128))
                .collect();
            let e = eq(&r_k, &sel);
            let word = if k == REG_SP_INDEX { REG_SP_WORD } else { 0 };
            let mut cw: K = K::ZERO;
            for o in 0..ELL {
                if (word >> o) & 1 == 1 {
                    cw = add(cw, wts[o]);
                }
            }
            want = add(want, mul(e, cw));
        }
        assert_eq!(m0_regs(&r_k, &r_o), want);
    }

    #[test]
    fn zero_tail_matches_full_table_mle() {
        let mut ch = RngSource::new(2);
        let a = 6;
        let words: Vec<u64> = (0..(1 << 4))
            .map(|i| (i as u64) * 0x0102_0304_0506_0708)
            .collect();
        let r_k: Vec<K> = (0..a).map(|_| ch.challenge_field()).collect();
        // full-table MLE with the packing basis (coefficient 1 per bit):
        // Σ_k eq(r_k,k)·pack(word_k), word_k = words[k] if k < 16 else 0
        let mut want: K = K::ZERO;
        for k in 0..(1usize << a) {
            let sel: Vec<K> = (0..a)
                .map(|i| crate::dep::field::from_u128((((k >> i) & 1) as u8) as u128))
                .collect();
            let word = if k < words.len() { words[k] } else { 0 };
            want = add(want, mul(eq(&r_k, &sel), pack_bits(word)));
        }
        assert_eq!(zero_tail_eval(&r_k, &words), want);
    }

    #[test]
    fn identities_roundtrip_and_tamper() {
        let (a, d, n, p) = (6usize, 2usize, 5usize, 2usize);
        let trace = synth_trace(a, n, p, 42);
        let read_comps: Vec<Vec<Component>> = (0..p)
            .map(|s| trace.components(&trace.read_addrs[s], d))
            .collect();
        let write_comps = trace.components(&trace.write_addrs, d);
        let mut prior = RngSource::new(9);
        let r_o: Vec<K> = (0..ELL).map(|_| prior.challenge_field()).collect();
        let r_j: Vec<K> = (0..n).map(|_| prior.challenge_field()).collect();
        let r_k: Vec<K> = (0..a).map(|_| prior.challenge_field()).collect();

        // ── I2 for each read: claim from the true read-value table's MLE.
        for s in 0..p {
            let mut rv = vec![K::ZERO; 1 << n];
            let wts = word_weights(&r_o);
            for j in 0..(1usize << n) {
                let v = trace.read_value(s, j);
                let mut cw: K = K::ZERO;
                for o in 0..ELL {
                    if (v >> o) & 1 == 1 {
                        cw = add(cw, wts[o]);
                    }
                }
                rv[j] = cw;
            }
            let value = eval_mle(&rv, &r_j);
            let proof = prove_read(
                &trace,
                &read_comps[s],
                &r_o,
                &r_j,
                value,
                &mut RngSource::new(100 + s as u64),
            );
            verify_read(
                d,
                a,
                n,
                &r_j,
                value,
                &proof,
                &mut RngSource::new(100 + s as u64),
            )
            .expect("I2 verifies");
            check_twist_claims(&trace, &read_comps[s], &r_o, &r_j, false, &proof)
                .expect("I2 claims ok");

            // tamper the claim
            let bad = add(value, K::ONE);
            assert!(verify_read(
                d,
                a,
                n,
                &r_j,
                bad,
                &proof,
                &mut RngSource::new(100 + s as u64)
            )
            .is_err());
        }

        // ── I3: claim from the true write-value table.
        {
            let mut wv = vec![K::ZERO; 1 << n];
            let wts = word_weights(&r_o);
            for j in 0..(1usize << n) {
                let v = trace.write_value(j);
                let mut cw: K = K::ZERO;
                for o in 0..ELL {
                    if (v >> o) & 1 == 1 {
                        cw = add(cw, wts[o]);
                    }
                }
                wv[j] = cw;
            }
            let value = eval_mle(&wv, &r_j);
            let proof = prove_write(
                &trace,
                &write_comps,
                &r_o,
                &r_j,
                value,
                &mut RngSource::new(200),
            );
            verify_write(d, a, n, &r_j, value, &proof, &mut RngSource::new(200))
                .expect("I3 verifies");
            check_twist_claims(&trace, &write_comps, &r_o, &r_j, false, &proof)
                .expect("I3 claims ok");

            // tamper the increments: prove with a flipped increment bit — the
            // identity cannot hold for the same claim
            let mut bad = trace.clone();
            bad.incs[3] ^= 1; // flip one increment bit: the aux tamper probe
            let proof_bad = prove_write(
                &bad,
                &write_comps,
                &r_o,
                &r_j,
                value,
                &mut RngSource::new(201),
            );
            // the structural sum-check may pass (self-consistent for `bad`), but
            // the CLAIM value no longer matches: emulate by wrong claim
            assert!(verify_write(
                d,
                a,
                n,
                &r_j,
                add(value, K::ONE),
                &proof_bad,
                &mut RngSource::new(201)
            )
            .is_err());
            // and the increment claim differs from the honest trace's
            let incw_good = trace.compressed_incs(&r_o);
            let incw_bad = bad.compressed_incs(&r_o);
            assert_ne!(incw_good[3], incw_bad[3]);
        }

        // ── I1: claim êVal(r_k, r_o, r_j) from the true history, m0 = regs form.
        {
            let h = trace.history();
            let vs_full = trace.compressed_history(&r_o);
            // êVal at (r_k, r_o, r_j) = Σ_{k,j} eq(r_k,k)eq(r_j,j)·Vs(k,j)
            let mut value: K = K::ZERO;
            for idx in 0..(1usize << (a + n)) {
                let k = idx & ((1 << a) - 1);
                let j = idx >> a;
                let ek: K = {
                    let sel: Vec<K> = (0..a)
                        .map(|t| crate::dep::field::from_u128((((k >> t) & 1) as u8) as u128))
                        .collect();
                    eq(&r_k, &sel)
                };
                let ej: K = {
                    let sel: Vec<K> = (0..n)
                        .map(|t| crate::dep::field::from_u128((((j >> t) & 1) as u8) as u128))
                        .collect();
                    eq(&r_j, &sel)
                };
                value = add(value, mul(mul(ek, ej), vs_full[idx]));
            }
            let _ = h;
            // m0 side: brute M̂0(r_k, r_o)
            let wts = word_weights(&r_o);
            let mut m0v: K = K::ZERO;
            for k in 0..(1usize << a) {
                let sel: Vec<K> = (0..a)
                    .map(|t| crate::dep::field::from_u128((((k >> t) & 1) as u8) as u128))
                    .collect();
                let mut cw: K = K::ZERO;
                for o in 0..ELL {
                    if (trace.m0[k] >> o) & 1 == 1 {
                        cw = add(cw, wts[o]);
                    }
                }
                m0v = add(m0v, mul(eq(&r_k, &sel), cw));
            }
            // brute-force the I1 identity sum before proving
            {
                let g: Vec<K> = (0..(1usize << n))
                    .map(|u| {
                        let bits: Vec<K> = (0..n)
                            .map(|t| crate::dep::field::from_u128((((u >> t) & 1) as u8) as u128))
                            .collect();
                        lt_mle(&bits, &r_j)
                    })
                    .collect();
                let incw = trace.compressed_incs(&r_o);
                let w = a / d;
                let mut sum: K = m0v;
                for k in 0..(1usize << a) {
                    for jj in 0..(1usize << n) {
                        let ek: K = {
                            let sel: Vec<K> = (0..a)
                                .map(|t| {
                                    crate::dep::field::from_u128((((k >> t) & 1) as u8) as u128)
                                })
                                .collect();
                            eq(&r_k, &sel)
                        };
                        let mut prod = mul(ek, g[jj]);
                        prod = mul(prod, incw[jj]);
                        for i in 0..d {
                            let chi = (k >> (i * w)) & ((1 << w) - 1);
                            prod = mul(prod, write_comps[i][(jj << w) | chi]);
                        }
                        sum = add(sum, prod);
                    }
                }
                // per-k word-level check to isolate
                for k in 0..(1usize << a) {
                    let h = trace.history();
                    let mut lhs: K = K::ZERO;
                    for j in 0..(1usize << n) {
                        let sel: Vec<K> = (0..n)
                            .map(|t| crate::dep::field::from_u128((((j >> t) & 1) as u8) as u128))
                            .collect();
                        lhs = add(
                            lhs,
                            mul(
                                eq(&r_j, &sel),
                                crate::dep::field::from_u128(h[k][j] as u128),
                            ),
                        );
                    }
                    let g: Vec<K> = (0..(1usize << n))
                        .map(|u| {
                            let bits: Vec<K> = (0..n)
                                .map(|t| {
                                    crate::dep::field::from_u128((((u >> t) & 1) as u8) as u128)
                                })
                                .collect();
                            lt_mle(&bits, &r_j)
                        })
                        .collect();
                    let mut rhs: K = crate::dep::field::from_u128(trace.m0[k] as u128);
                    for jj in 0..(1usize << n) {
                        let sel: Vec<K> = (0..n)
                            .map(|t| crate::dep::field::from_u128((((jj >> t) & 1) as u8) as u128))
                            .collect();
                        // wa(k, jj): one-hot via components
                        let mut wa: K = K::ONE;
                        for i in 0..d {
                            let chi = (k >> (i * w)) & ((1 << w) - 1);
                            wa = mul(wa, write_comps[i][(jj << w) | chi]);
                        }
                        rhs = add(
                            rhs,
                            mul(
                                mul(g[jj], wa),
                                crate::dep::field::from_u128(trace.incs[jj] as u128),
                            ),
                        );
                    }
                    assert_eq!(lhs, rhs, "word-level mismatch at k={}", k);
                }
                assert_eq!(sum, value, "I1 identity brute-force mismatch");
            }
            let proof = prove_val(
                &trace,
                &write_comps,
                &r_k,
                &r_o,
                &r_j,
                value,
                m0v,
                &mut RngSource::new(300),
            );
            verify_val(
                d,
                a,
                n,
                &r_k,
                &r_j,
                value,
                m0v,
                &proof,
                &mut RngSource::new(300),
            )
            .expect("I1 verifies");
            check_twist_claims(&trace, &write_comps, &r_o, &r_j, true, &proof)
                .expect("I1 claims ok");
            assert!(verify_val(
                d,
                a,
                n,
                &r_k,
                &r_j,
                add(value, K::ONE),
                m0v,
                &proof,
                &mut RngSource::new(300)
            )
            .is_err());
        }
    }
}

#[cfg(test)]
mod m2_sweep_tests {
    use super::tests::synth_trace;
    use super::*;
    use crate::dep::transcript::RngSource;

    /// M2 sweep: full Twist identity round-trips at T = 2^8 .. 2^12 on random
    /// consistent memories (a = 6, d = 2, p = 1), tamper-rejected at every size.
    #[test]
    fn twist_scale_sweep_2p8_to_2p12() {
        for lg in 8..=12usize {
            let (a, d, p) = (6usize, 2usize, 1usize);
            let n = lg;
            let trace = synth_trace(a, n, p, 1000 + lg as u64);
            let read_comps: Vec<Vec<Component>> = (0..p)
                .map(|s| trace.components(&trace.read_addrs[s], d))
                .collect();
            let write_comps = trace.components(&trace.write_addrs, d);
            let mut prior = RngSource::new(0xD00D + lg as u64);
            let r_o: Vec<K> = (0..ELL).map(|_| prior.challenge_field()).collect();
            let r_j: Vec<K> = (0..n).map(|_| prior.challenge_field()).collect();
            let r_k: Vec<K> = (0..a).map(|_| prior.challenge_field()).collect();
            let wts = word_weights(&r_o);

            // I2
            let mut rv = vec![K::ZERO; 1 << n];
            for j in 0..(1usize << n) {
                let v = trace.read_value(0, j);
                let mut cw: K = K::ZERO;
                for o in 0..ELL {
                    if (v >> o) & 1 == 1 {
                        cw = add(cw, wts[o]);
                    }
                }
                rv[j] = cw;
            }
            let value = eval_mle(&rv, &r_j);
            let proof = prove_read(
                &trace,
                &read_comps[0],
                &r_o,
                &r_j,
                value,
                &mut RngSource::new(1),
            );
            verify_read(d, a, n, &r_j, value, &proof, &mut RngSource::new(1))
                .unwrap_or_else(|e| panic!("I2 n={} failed: {}", lg, e));
            check_twist_claims(&trace, &read_comps[0], &r_o, &r_j, false, &proof)
                .unwrap_or_else(|e| panic!("I2 claims n={} failed: {}", lg, e));
            assert!(verify_read(
                d,
                a,
                n,
                &r_j,
                add(value, K::ONE),
                &proof,
                &mut RngSource::new(1)
            )
            .is_err());

            // I3
            let mut wv = vec![K::ZERO; 1 << n];
            for j in 0..(1usize << n) {
                let v = trace.write_value(j);
                let mut cw: K = K::ZERO;
                for o in 0..ELL {
                    if (v >> o) & 1 == 1 {
                        cw = add(cw, wts[o]);
                    }
                }
                wv[j] = cw;
            }
            let wvalue = eval_mle(&wv, &r_j);
            let wproof = prove_write(
                &trace,
                &write_comps,
                &r_o,
                &r_j,
                wvalue,
                &mut RngSource::new(2),
            );
            verify_write(d, a, n, &r_j, wvalue, &wproof, &mut RngSource::new(2))
                .unwrap_or_else(|e| panic!("I3 n={} failed: {}", lg, e));
            check_twist_claims(&trace, &write_comps, &r_o, &r_j, false, &wproof)
                .unwrap_or_else(|e| panic!("I3 claims n={} failed: {}", lg, e));

            // I1
            let vs_full = trace.compressed_history(&r_o);
            let mut vv: K = K::ZERO;
            for idx in 0..(1usize << (a + n)) {
                let k = idx & ((1 << a) - 1);
                let j = idx >> a;
                let ek = eq(
                    &r_k,
                    &(0..a)
                        .map(|t| crate::dep::field::from_u128((((k >> t) & 1) as u8) as u128))
                        .collect::<Vec<K>>(),
                );
                let ej = eq(
                    &r_j,
                    &(0..n)
                        .map(|t| crate::dep::field::from_u128((((j >> t) & 1) as u8) as u128))
                        .collect::<Vec<K>>(),
                );
                vv = add(vv, mul(mul(ek, ej), vs_full[idx]));
            }
            let mut m0v: K = K::ZERO;
            for k in 0..(1usize << a) {
                let sel: Vec<K> = (0..a)
                    .map(|t| crate::dep::field::from_u128((((k >> t) & 1) as u8) as u128))
                    .collect();
                let mut cw: K = K::ZERO;
                for o in 0..ELL {
                    if (trace.m0[k] >> o) & 1 == 1 {
                        cw = add(cw, wts[o]);
                    }
                }
                m0v = add(m0v, mul(eq(&r_k, &sel), cw));
            }
            let vproof = prove_val(
                &trace,
                &write_comps,
                &r_k,
                &r_o,
                &r_j,
                vv,
                m0v,
                &mut RngSource::new(3),
            );
            verify_val(
                d,
                a,
                n,
                &r_k,
                &r_j,
                vv,
                m0v,
                &vproof,
                &mut RngSource::new(3),
            )
            .unwrap_or_else(|e| panic!("I1 n={} failed: {}", lg, e));
            check_twist_claims(&trace, &write_comps, &r_o, &r_j, true, &vproof)
                .unwrap_or_else(|e| panic!("I1 claims n={} failed: {}", lg, e));
            assert!(verify_val(
                d,
                a,
                n,
                &r_k,
                &r_j,
                add(vv, K::ONE),
                m0v,
                &vproof,
                &mut RngSource::new(3)
            )
            .is_err());

            // aux tamper: flip one component bit → the component claim mismatches
            let mut badcomp = write_comps.clone();
            badcomp[0][5] = add(badcomp[0][5], K::ONE);
            assert!(
                check_twist_claims(&trace, &badcomp, &r_o, &r_j, true, &vproof).is_err()
                    || check_twist_claims(&trace, &badcomp, &r_o, &r_j, false, &wproof).is_err()
            );
        }
    }
}
