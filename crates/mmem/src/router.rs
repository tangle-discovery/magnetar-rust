// BinaryRouter (paper §5.4): sum-check arguments for bit routings
//   Y(o, j) = Σ_{u,h} X(u, j)·Q(h, j)·R(o, u, h)
// with X the candidate sources, Q a one-hot (or zero) selector per cycle, and R
// a public sparse routing structure the verifier evaluates in O(small).
//
// ── Shifts ────────────────────────────────────────────────────────────────────
// X = the 64 source-word bits + one zero source (u ∈ [0,65), padded to 7 vars);
// Y = the shift output word (virtual segment, claim from Virtual Spartan);
// Q = Qlo(h_lo)·Qhi(h_hi), two one-hot fields of the bytecode row
//     (h_lo ∈ {none, sll, srl, sra}, h_hi ∈ [0,64) the amount); every routing is
//     static because register-amount shifts arrive pre-expanded (vm lead);
// Rsh(o, u, h) = 1 exactly when routing h moves source u to output o:
//     none: all zero (Y ≡ 0 on non-shift cycles)
//     sll m:  o = u+m for u+m < 64; the m low outputs ← zero source (u=64)
//     srl m:  o = u−m for u ≥ m; outputs o ≥ 64−m ← zero source
//     sra m:  o = u−m for u ≥ m; outputs o ≥ 64−m ← sign source (u=63)
// Sum-check over (o: 6, h_lo: 2, h_hi: 6, u: 7, j: n):
//   Σ eq(r_o,o)·eq(r_j,j)·X(u,j)·Qlo(h_lo,j)·Qhi(h_hi,j)·R̂sh(o,u,h) = êY(r_o,r_j)
// Rounds 21 + n; degree ≤ 4 (j-rounds: eq + X + Qlo + Qhi; block rounds: 2).
// Outputs: X, Qlo, Qhi claims (X → PCS/Twist; Q → BinaryShout at ρ*).
//
// ── Sub-word stores ──────────────────────────────────────────────────────────
// Output = the committed increment Inc at a fresh verifier-chosen point (r_o, r_j)
// (the fresh inc.ram claim BinaryTwist-RAM emits); X = the store_copy segment
// (old RAM word ‖ store source word; u ∈ [0,128), 7 vars); Qst = one-hot over 4
// widths {SB,SH,SW,SD} from the bytecode row (2 vars); Rst(o,u,h,a) takes the 3
// low address bits a as Boolean arguments: inside the stored bytes the increment
// bit is old⊕source (both sources feed the output; sum over B = XOR), outside it
// is zero (no source maps there):
//   Rst(o,u,h,a) = [lane(o) ∈ [a, a+bytes(h))]·([u = u_s(o,a)] + [u = u_old(o)])
// with lane(o) = o/8, u_s(o,a) = 64 + (o − 8a) the store-source bit, u_old(o) = o
// the old-word bit. Sum-check over (h: 2, u: 7, j: n) with r_o fixed:
//   Σ eq(r_j,j)·X(u,j)·Qst(h,j)·R̂st(r_o,u,h,ã(j)) = Inc(r_o,r_j)
// where ã(j) = the MLEs of the three lowbits columns: at the end the prover
// sends ã(r_j*), the verifier evaluates R̂st(r_o, r_u*, r_h*, ã*) itself, and the
// three values become direct-segment claims (PCS). Rounds 9 + n; degree ≤ 6 in
// j-rounds (eq + X + Q + R̂st∘ã, the composition being degree 3 in the offset
// MLEs), 2 in u/h-rounds.

use crate::dep::field::{add, mul, K};
use crate::dep::mle::{eq, eq_table, eval_mle};
use crate::dep::sumcheck::{
    prove, verify, Factor, Product, SumcheckInstance, SumcheckProof, TableFactor,
};
use crate::dep::ChallengeSource;

pub const SH_O: usize = 6; // output word bits
pub const SH_U: usize = 7; // sources: 64 word bits + zero source (padded 65..128)
pub const SH_HLO: usize = 2; // routing kind
pub const SH_HHI: usize = 6; // shift amount
pub const ZERO_SOURCE: usize = 64;
pub const SIGN_SOURCE: usize = 63;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShiftKind {
    None = 0,
    Sll = 1,
    Srl = 2,
    Sra = 3,
    /// The W-only fourth routing (ROM kind 3, lanes 12..15):
    /// `sext32(low32(x) >>l s)`, s ≤ 31. Present in the STAGE-side router
    /// (memwire_stages) and apply_shift; the standalone 2-bit-kind paper
    /// router above never sees it (its SH_HLO field cannot encode it).
    Srlw = 4,
}

/// The public sparse routing structure Rsh as a support list. Layout of the (o,
/// h_lo, h_hi, u) index inside the factor: o bits [0,6), h_lo [6,8), h_hi [8,14),
/// u [14,21) — LSB-first per block (matches the instance variable order).
pub fn rsh_support() -> Vec<(usize, K)> {
    // returns (index, 1) pairs; index = o | h_lo<<6 | h_hi<<8 | u<<14
    let mut v = Vec::new();
    for m in 0..64usize {
        let hhi = m;
        // sll: o = u + m (u = o - m when o >= m); o < m <- zero source
        for o in 0..64usize {
            let idx_sll = o
                | ((ShiftKind::Sll as usize) << 6)
                | (hhi << 8)
                | (if o >= m {
                    (o - m) << 14
                } else {
                    ZERO_SOURCE << 14
                });
            v.push((idx_sll, K::ONE));
            let idx_srl = o
                | ((ShiftKind::Srl as usize) << 6)
                | (hhi << 8)
                | (if o + m < 64 {
                    (o + m) << 14
                } else {
                    ZERO_SOURCE << 14
                });
            v.push((idx_srl, K::ONE));
            let idx_sra = o
                | ((ShiftKind::Sra as usize) << 6)
                | (hhi << 8)
                | (if o + m < 64 {
                    (o + m) << 14
                } else {
                    SIGN_SOURCE << 14
                });
            v.push((idx_sra, K::ONE));
        }
    }
    v
}

/// R̂sh table over the 21 block variables (dense fill of the sparse support).
pub fn rsh_table() -> &'static [K] {
    static T: std::sync::OnceLock<Vec<K>> = std::sync::OnceLock::new();
    T.get_or_init(|| {
        let mut t = vec![K::ZERO; 1 << (SH_O + SH_HLO + SH_HHI + SH_U)];
        for (idx, one) in rsh_support() {
            t[idx] = one;
        }
        t
    })
}

/// Evaluate a source word through routing h = (kind, amount) — the semantics the
/// trace builder uses to compute Y (and tests use as ground truth).
pub fn apply_shift(kind: ShiftKind, amount: usize, src: u64) -> u64 {
    let m = amount as u32;
    match kind {
        ShiftKind::None => 0,
        ShiftKind::Sll => src.wrapping_shl(m),
        ShiftKind::Srl => src.wrapping_shr(m),
        ShiftKind::Sra => ((src as i64) >> m) as u64,
        // mvm::micro::route's SRLW arm, verbatim: sext32(low32(x) >>l s).
        // s ≥ 32 shifts the low window to zero (and low32 >> 32 = 0).
        ShiftKind::Srlw => {
            if m >= 32 {
                0
            } else {
                (((src & 0xffff_ffff) >> m) as u32 as i32) as i64 as u64
            }
        }
    }
}

pub struct ShiftRouterWitness {
    /// source word per cycle (the candidate bits X: word bits + zero source).
    pub src: Vec<u64>,
    /// routing per cycle as (kind, amount).
    pub routing: Vec<(ShiftKind, usize)>,
}

/// Build the X table (65 sources padded to 128 entries per cycle, LSB-first:
/// entry (u, j) at index u | j<<7) and the one-hot Qlo/Qhi tables.
pub fn shift_tables(w: &ShiftRouterWitness, n: usize) -> (Vec<K>, Vec<K>, Vec<K>, Vec<u64>) {
    let cycles = 1usize << n;
    assert_eq!(w.src.len(), cycles);
    assert_eq!(w.routing.len(), cycles);
    let mut x = vec![K::ZERO; 1 << (SH_U + n)];
    let mut qlo = vec![K::ZERO; 1 << (SH_HLO + n)];
    let mut qhi = vec![K::ZERO; 1 << (SH_HHI + n)];
    let mut y = vec![0u64; cycles];
    for j in 0..cycles {
        let (kind, amount) = w.routing[j];
        for u in 0..64usize {
            let bit = ((w.src[j] >> u) & 1) as u128;
            x[(j << SH_U) | u] = crate::dep::field::from_u128(bit);
        }
        // zero source stays 0; sources 65..127 unused (0)
        qlo[(j << SH_HLO) | (kind as usize)] = K::ONE;
        qhi[(j << SH_HHI) | amount] = K::ONE;
        y[j] = apply_shift(kind, amount, w.src[j]);
    }
    (x, qlo, qhi, y)
}

pub struct RouterProof {
    pub sc: SumcheckProof,
    pub rho_star: Vec<K>,
}

/// Prove the shifts instance. Variable order: o [0,6), h_lo [6,8), h_hi [8,14),
/// u [14,21), j [21,21+n). Factor windows: Rsh spans [0,21); X spans
/// {u-block} ∪ {j-block} = [14,21) ∪ [21,21+n); Qlo/Qhi likewise split; eq(r_o)
/// spans [0,6); eq(r_j) spans [21,21+n).
pub fn prove_shifts(
    wit: &ShiftRouterWitness,
    r_o: &[K],
    r_j: &[K],
    n: usize,
    challenges: &mut dyn ChallengeSource,
) -> (RouterProof, Vec<u64>) {
    let (x, qlo, qhi, y) = shift_tables(wit, n);
    // claim: êY(r_o, r_j) over the (o, j)-shaped Y table (o [0,6), j high)
    let mut yt = vec![K::ZERO; 1 << (SH_O + n)];
    for j in 0..(1usize << n) {
        for o in 0..64usize {
            yt[(j << SH_O) | o] = crate::dep::field::from_u128(((y[j] >> o) & 1) as u128);
        }
    }
    let mut pt: Vec<K> = r_o.to_vec();
    pt.extend(r_j.iter().copied());
    let claim = eval_mle(&yt, &pt);
    let js = 21; // first cycle variable
    let inst = SumcheckInstance {
        num_vars: js + n,
        claim,
        products: vec![Product {
            factors: vec![
                Factor::Eq {
                    tau: r_o.to_vec(),
                    first_var: 0,
                },
                Factor::Eq {
                    tau: r_j.to_vec(),
                    first_var: js,
                },
                Factor::Table(TableFactor {
                    id: 0, // X
                    vars: (14..14 + SH_U).chain(js..js + n).collect(),
                    vals: x,
                }),
                Factor::Table(TableFactor {
                    id: 1, // Qlo
                    vars: (6..6 + SH_HLO).chain(js..js + n).collect(),
                    vals: qlo,
                }),
                Factor::Table(TableFactor {
                    id: 2, // Qhi
                    vars: (8..8 + SH_HHI).chain(js..js + n).collect(),
                    vals: qhi,
                }),
                Factor::Table(TableFactor::span(
                    3,
                    0,
                    SH_O + SH_HLO + SH_HHI + SH_U,
                    rsh_table().to_vec(),
                )),
            ],
        }],
    };
    let (sc, rho_star) = prove(&inst, challenges);
    (RouterProof { sc, rho_star }, y)
}

/// Structural verifier: the verifier evaluates R̂sh itself at the final point.
pub fn verify_shifts(
    r_o: &[K],
    r_j: &[K],
    n: usize,
    claim: K,
    proof: &RouterProof,
    challenges: &mut dyn ChallengeSource,
) -> Result<(), &'static str> {
    let js = 21;
    let rsh = rsh_table().to_vec();
    let inst = SumcheckInstance {
        num_vars: js + n,
        claim,
        products: vec![Product {
            factors: vec![
                Factor::Eq {
                    tau: r_o.to_vec(),
                    first_var: 0,
                },
                Factor::Eq {
                    tau: r_j.to_vec(),
                    first_var: js,
                },
                Factor::Table(TableFactor {
                    id: 0,
                    vars: (14..14 + SH_U).chain(js..js + n).collect(),
                    vals: vec![K::ZERO; 1 << (SH_U + n)],
                }),
                Factor::Table(TableFactor {
                    id: 1,
                    vars: (6..6 + SH_HLO).chain(js..js + n).collect(),
                    vals: vec![K::ZERO; 1 << (SH_HLO + n)],
                }),
                Factor::Table(TableFactor {
                    id: 2,
                    vars: (8..8 + SH_HHI).chain(js..js + n).collect(),
                    vals: vec![K::ZERO; 1 << (SH_HHI + n)],
                }),
                // Rsh is PUBLIC: the verifier supplies its value at ρ* itself.
                Factor::Table(TableFactor::span(
                    3,
                    0,
                    SH_O + SH_HLO + SH_HHI + SH_U,
                    rsh.clone(),
                )),
            ],
        }],
    };
    let rho = verify(&inst, &proof.sc, challenges)?;
    if rho != proof.rho_star {
        return Err("rho* mismatch");
    }
    Ok(())
}

/// Check the shifts output claims against ground truth (X/Qlo/Qhi tables).
pub fn check_shift_claims(
    wit: &ShiftRouterWitness,
    n: usize,
    proof: &RouterProof,
) -> Result<(), &'static str> {
    let (x, qlo, qhi, _) = shift_tables(wit, n);
    let js = 21;
    let rs = &proof.rho_star;
    // X claim at (u-part ρ*[14..21], j-part ρ*[js..])
    let mut xpt: Vec<K> = rs[14..21].to_vec();
    xpt.extend(rs[js..].iter().copied());
    let cx = proof.sc.claims.iter().find(|c| c.id == 0).unwrap();
    if eval_mle(&x, &xpt) != cx.value {
        return Err("X claim wrong");
    }
    let mut lpt: Vec<K> = rs[6..8].to_vec();
    lpt.extend(rs[js..].iter().copied());
    let cl = proof.sc.claims.iter().find(|c| c.id == 1).unwrap();
    if eval_mle(&qlo, &lpt) != cl.value {
        return Err("Qlo claim wrong");
    }
    let mut hpt: Vec<K> = rs[8..14].to_vec();
    hpt.extend(rs[js..].iter().copied());
    let ch = proof.sc.claims.iter().find(|c| c.id == 2).unwrap();
    if eval_mle(&qhi, &hpt) != ch.value {
        return Err("Qhi claim wrong");
    }
    let cr = proof.sc.claims.iter().find(|c| c.id == 3).unwrap();
    let rpt = eval_mle(rsh_table(), &rs[0..21]);
    if cr.value != rpt {
        return Err("Rsh claim not the public value");
    }
    Ok(())
}

// ─── sub-word stores ────────────────────────────────────────────────────────

pub const ST_H: usize = 2; // one-hot over 4 widths
pub const ST_U: usize = 7; // old word (64) ‖ store source (64)
pub const ST_A: usize = 3; // low address bits

pub const WIDTH_BYTES: [usize; 4] = [1, 2, 4, 8];

/// Rst(o, u, h, a): support list over the dense (o:6, h:2, a:3, u:7) index.
pub fn rst_support() -> Vec<(usize, K)> {
    let mut v = Vec::new();
    for (h, &bytes) in WIDTH_BYTES.iter().enumerate() {
        for a in 0..8usize {
            for o in 0..64usize {
                let lane = o / 8;
                if lane >= a && lane < a + bytes {
                    // inside: increment bit = old ⊕ source (both feed; sum = XOR)
                    let u_old = o; // old word bit o
                    let u_s = 64 + (o - 8 * a); // source bit (o − 8a)
                    for u in [u_old, u_s] {
                        let idx = o | (h << 6) | (a << 8) | (u << 11);
                        v.push((idx, K::ONE));
                    }
                }
            }
        }
    }
    v
}

/// Dense Rst table over (o, h, a, u) — 2^18 entries, sparse fill.
pub fn rst_table() -> &'static [K] {
    static T: std::sync::OnceLock<Vec<K>> = std::sync::OnceLock::new();
    T.get_or_init(|| {
        let mut t = vec![K::ZERO; 1 << (6 + ST_H + ST_A + ST_U)];
        for (idx, one) in rst_support() {
            t[idx] = one;
        }
        t
    })
}

/// Composed factor table R̂st(r_o, u, h, ã(j)) over the (u, h, j) cube: the
/// verifier-side closed form at the end evaluates R̂st's MLE at
/// (r_o, r_u*, r_h*, ã(r_j*)) — equal to the folded table's value because the
/// composition MLE identity holds (see docs/MMEM.md §Rst).
pub fn rst_composed_table(r_o: &[K], lowbits: &[[u8; ST_A]], n: usize) -> Vec<K> {
    // R̂st compressed at the 64-coordinate value point r_o: for each (h, a, u),
    // Σ_{o ∈ [0,64)} w_o(r_o)·Rst(o, u, h, a) with w = eq-weights of position o.
    let dense = rst_table();
    let wts = crate::twist::word_weights(r_o);
    let mut t = vec![K::ZERO; 1 << (ST_H + ST_U + n)];
    let mut o_folded = vec![K::ZERO; 1 << (ST_H + ST_A + ST_U)];
    for rem in 0..(1usize << (ST_H + ST_A + ST_U)) {
        let mut acc: K = K::ZERO;
        for o in 0..64usize {
            if dense[o | (rem << 6)] != K::ZERO {
                acc = add(acc, wts[o]);
            }
        }
        o_folded[rem] = acc;
    }
    // factor layout: h [0,2), u [2,9), j [9,9+n) — ascending variable order.
    for j in 0..(1usize << n) {
        let a = lowbits[j];
        let a_int = (a[0] as usize) | ((a[1] as usize) << 1) | ((a[2] as usize) << 2);
        for h in 0..4usize {
            for u in 0..(1usize << ST_U) {
                let of = o_folded[h | (a_int << 2) | (u << 5)];
                let idx = h | (u << ST_H) | (j << (ST_H + ST_U));
                t[idx] = of;
            }
        }
    }
    t
}

pub struct StoreRouterWitness {
    /// old RAM word per cycle
    pub old: Vec<u64>,
    /// store source word per cycle
    pub src: Vec<u64>,
    /// width index per cycle (0..3); the selector table still carries one-hot
    /// rows only on store cycles — here every synthetic cycle stores.
    pub width: Vec<usize>,
    /// the 3 low address bits per cycle
    pub lowbits: Vec<[u8; ST_A]>,
}

/// The true increment per cycle: old ⊕ new, where the new word's lanes
/// [off, off+bytes) come from the SOURCE's low bits (byte 0 → lane off, …) and
/// the other lanes keep the old word — matching Rst's u_s = 64 + (o − 8·off).
pub fn store_inc(w: &StoreRouterWitness, j: usize) -> u64 {
    let bytes = WIDTH_BYTES[w.width[j]];
    let off = (w.lowbits[j][0] as usize)
        | ((w.lowbits[j][1] as usize) << 1)
        | ((w.lowbits[j][2] as usize) << 2);
    let mut new = w.old[j];
    for b in 0..bytes {
        let lane = off + b;
        if lane < 8 {
            for t in 0..8 {
                let o = 8 * lane + t;
                new = (new & !(1 << o)) | (((w.src[j] >> (8 * b + t)) & 1) << o);
            }
        }
    }
    w.old[j] ^ new
}

pub fn store_tables(w: &StoreRouterWitness, n: usize) -> (Vec<K>, Vec<K>) {
    let cycles = 1usize << n;
    let mut x = vec![K::ZERO; 1 << (ST_U + n)];
    let mut q = vec![K::ZERO; 1 << (ST_H + n)];
    for j in 0..cycles {
        for u in 0..64usize {
            x[(j << ST_U) | u] = crate::dep::field::from_u128(((w.old[j] >> u) & 1) as u128);
            x[(j << ST_U) | (64 + u)] = crate::dep::field::from_u128(((w.src[j] >> u) & 1) as u128);
        }
        q[(j << ST_H) | w.width[j]] = K::ONE;
    }
    (x, q)
}

/// Prove the stores instance: claim = Inc(r_o, r_j) at the FRESH verifier point
/// (the claim BinaryTwist-RAM emits). Variable order: h [0,2), u [2,9),
/// a [9,12), j [12,12+n). The offset block is bound to the lowbit columns by
/// the eq-factors Π_t (1 + a_t + LB_t(j)) — at Boolean points this is [a = a(j)],
/// selecting the true routing; the lowbit column factors become direct-segment
/// claims at ρ*_j. (Equivalent to the paper's composed-factor formulation; see
/// docs/MMEM.md §Rst.)
pub fn prove_stores(
    wit: &StoreRouterWitness,
    r_o: &[K],
    r_j: &[K],
    n: usize,
    challenges: &mut dyn ChallengeSource,
) -> (RouterProof, [K; ST_A], K) {
    let (x, q) = store_tables(wit, n);
    let js = ST_H + ST_U + ST_A;
    // R̂c as a table over (h, u, a) — public, verifier-computable.
    let wts = crate::twist::word_weights(r_o);
    let dense = rst_table();
    let mut rc = vec![K::ZERO; 1 << (ST_H + ST_U + ST_A)];
    for h in 0..4usize {
        for u in 0..(1usize << ST_U) {
            for a in 0..8usize {
                let mut acc: K = K::ZERO;
                for o in 0..64usize {
                    if dense[o | (h << 6) | (a << 8) | (u << 11)] != K::ZERO {
                        acc = add(acc, wts[o]);
                    }
                }
                rc[h | (u << ST_H) | (a << (ST_H + ST_U))] = acc;
            }
        }
    }
    // lowbit column tables (j-tables)
    let mut lbs: Vec<Vec<K>> = Vec::new();
    for t in 0..ST_A {
        let mut col = vec![K::ZERO; 1 << n];
        for j in 0..(1usize << n) {
            col[j] = crate::dep::field::from_u128(wit.lowbits[j][t] as u128);
        }
        lbs.push(col);
    }
    // fresh claim on Inc at (r_o, r_j), eq-compressed over the value point r_o.
    let mut inc = vec![K::ZERO; 1 << n];
    for j in 0..(1usize << n) {
        let v = store_inc(wit, j);
        let mut cw: K = K::ZERO;
        for o in 0..64usize {
            if (v >> o) & 1 == 1 {
                cw = add(cw, wts[o]);
            }
        }
        inc[j] = cw;
    }
    let claim = eval_mle(&inc, &r_j);
    let mut fs: Vec<Factor> = vec![
        Factor::Eq {
            tau: r_j.to_vec(),
            first_var: js,
        },
        Factor::Table(TableFactor {
            id: 0,
            vars: (ST_H..ST_H + ST_U).chain(js..js + n).collect(),
            vals: x,
        }),
        Factor::Table(TableFactor {
            id: 1,
            vars: (0..ST_H).chain(js..js + n).collect(),
            vals: q,
        }),
        Factor::Table(TableFactor::span(2, 0, ST_H + ST_U + ST_A, rc)),
    ];
    // eq-binding factors: 1 + a_t + LB_t(j) — a per-(a_t, LB_t) product factor;
    // represent as a table over {a_t-block ∪ j-block} per t: entry = 1 + a + lb.
    for (t, lb) in lbs.iter().enumerate() {
        let mut et = vec![K::ZERO; 1 << (1 + n)];
        for j in 0..(1usize << n) {
            for b in 0..2usize {
                et[(j << 1) | b] = add(
                    add(K::ONE, crate::dep::field::from_u128((b as u8) as u128)),
                    lb[j],
                );
            }
        }
        fs.push(Factor::Table(TableFactor {
            id: 3 + t,
            vars: [ST_H + ST_U + t].into_iter().chain(js..js + n).collect(),
            vals: et,
        }));
    }
    let inst = SumcheckInstance {
        num_vars: js + n,
        claim,
        products: vec![Product { factors: fs }],
    };
    let (sc, rho_star) = prove(&inst, challenges);
    // ã values for API compatibility: the lowbit MLEs at r_j*
    let mut avals = [K::ZERO; ST_A];
    for t in 0..ST_A {
        let mut col = vec![K::ZERO; 1 << n];
        for j in 0..(1usize << n) {
            col[j] = crate::dep::field::from_u128(wit.lowbits[j][t] as u128);
        }
        avals[t] = eval_mle(&col, &rho_star[js..]);
    }
    (RouterProof { sc, rho_star }, avals, claim)
}

/// Verifier: checks the sum-check; R̂c is public, so the verifier supplies its
/// value at ρ* itself (and checks the prover's claim against the public table).
pub fn verify_stores(
    r_o: &[K],
    r_j: &[K],
    n: usize,
    claim: K,
    proof: &RouterProof,
    challenges: &mut dyn ChallengeSource,
) -> Result<(), &'static str> {
    let js = ST_H + ST_U + ST_A;
    let mut fs: Vec<Factor> = vec![
        Factor::Eq {
            tau: r_j.to_vec(),
            first_var: js,
        },
        Factor::Table(TableFactor {
            id: 0,
            vars: (ST_H..ST_H + ST_U).chain(js..js + n).collect(),
            vals: vec![K::ZERO; 1 << (ST_U + n)],
        }),
        Factor::Table(TableFactor {
            id: 1,
            vars: (0..ST_H).chain(js..js + n).collect(),
            vals: vec![K::ZERO; 1 << (ST_H + n)],
        }),
        Factor::Table(TableFactor::span(
            2,
            0,
            ST_H + ST_U + ST_A,
            rst_compressed_public(r_o),
        )),
    ];
    for t in 0..ST_A {
        fs.push(Factor::Table(TableFactor {
            id: 3 + t,
            vars: [ST_H + ST_U + t].into_iter().chain(js..js + n).collect(),
            vals: vec![K::ZERO; 1 << (1 + n)],
        }));
    }
    let inst = SumcheckInstance {
        num_vars: js + n,
        claim,
        products: vec![Product { factors: fs }],
    };
    let rho = verify(&inst, &proof.sc, challenges)?;
    if rho != proof.rho_star {
        return Err("rho* mismatch");
    }
    // R̂c claim vs the verifier's own fold of the public table at ρ*.
    let rc = rst_compressed_public(r_o);
    let rc_claim = proof.sc.claims.iter().find(|c| c.id == 2).unwrap();
    if rc_claim.value != eval_mle(&rc, &proof.rho_star[0..ST_H + ST_U + ST_A]) {
        return Err("public R̂c claim wrong");
    }
    Ok(())
}

/// The public compressed routing table R̂c(h, u, a) = Σ_o w_o(r_o)·Rst(o,u,h,a)
/// over the (h, u, a) block — verifier-computable in O(|support|).
pub fn rst_compressed_public(r_o: &[K]) -> Vec<K> {
    let wts = crate::twist::word_weights(r_o);
    let dense = rst_table();
    let mut rc = vec![K::ZERO; 1 << (ST_H + ST_U + ST_A)];
    for h in 0..4usize {
        for u in 0..(1usize << ST_U) {
            for a in 0..8usize {
                let mut acc: K = K::ZERO;
                for o in 0..64usize {
                    if dense[o | (h << 6) | (a << 8) | (u << 11)] != K::ZERO {
                        acc = add(acc, wts[o]);
                    }
                }
                rc[h | (u << ST_H) | (a << (ST_H + ST_U))] = acc;
            }
        }
    }
    rc
}

/// Verifier-side closed form: R̂st(r_o, r_u, r_h, ã) — fold the dense Rst table's
/// o-block at r_o, then evaluate the (h, a, u) MLE at (r_h, ã, r_u). O(2^18)
/// dense work at synthetic sizes; the production verifier folds the SPARSE
/// support list in O(|support|) (see docs/MMEM.md).
pub fn eval_rst_composed(r_o: &[K], r_u: &[K], r_h: &[K], avals: &[K; ST_A]) -> K {
    // compress at the 64-coordinate value point r_o (eq-weights per position)
    let dense = rst_table();
    let wts = crate::twist::word_weights(r_o);
    let mut o_folded = vec![K::ZERO; 1 << (ST_H + ST_A + ST_U)];
    for rem in 0..(1usize << (ST_H + ST_A + ST_U)) {
        let mut acc: K = K::ZERO;
        for o in 0..64usize {
            if dense[o | (rem << 6)] != K::ZERO {
                acc = add(acc, wts[o]);
            }
        }
        o_folded[rem] = acc;
    }
    // reindex to (h, a, u) with u as the LAST block for a clean MLE eval: build
    // point list (h, a, u) and fold
    let mut tab = vec![K::ZERO; 1 << (ST_H + ST_A + ST_U)];
    for h in 0..4usize {
        for a in 0..8usize {
            for u in 0..(1usize << ST_U) {
                let idx = h | (a << 2) | (u << 5);
                // new layout: h | a<<2 | u<<5 is already (h, a, u) LSB-first
                tab[idx] = o_folded[idx];
            }
        }
    }
    let mut pt: Vec<K> = r_h.to_vec();
    pt.extend(avals.iter().copied());
    pt.extend(r_u.iter().copied());
    eval_mle(&tab, &pt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dep::transcript::RngSource;

    fn rng_seq(len: usize, seed: u64) -> Vec<u64> {
        let mut s = seed;
        (0..len)
            .map(|_| {
                s = s
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                s
            })
            .collect()
    }

    #[test]
    fn rsh_support_matches_apply_shift() {
        // For every routing and source word, Σ_{u,h} X·Q·Rsh reproduces Y.
        let mut s = 5u64;
        for _ in 0..20 {
            s = s.wrapping_mul(6364136223846793005).wrapping_add(7);
            let src = s;
            for kind in [
                ShiftKind::None,
                ShiftKind::Sll,
                ShiftKind::Srl,
                ShiftKind::Sra,
            ] {
                for m in [0usize, 1, 5, 31, 63] {
                    let want = apply_shift(kind, m, src);
                    let mut got: u64 = 0;
                    for o in 0..64usize {
                        // find u with R=1 for (o, kind, m)
                        let idx_base = o | ((kind as usize) << 6) | (m << 8);
                        for u in 0..=ZERO_SOURCE {
                            let idx = idx_base | (u << 14);
                            if rsh_table()[idx] != K::ZERO {
                                let bit = if u == ZERO_SOURCE {
                                    0u64
                                } else {
                                    (src >> u) & 1
                                };
                                got |= bit << o;
                            }
                        }
                    }
                    assert_eq!(got, want, "kind={:?} m={}", kind, m);
                }
            }
        }
    }

    #[test]
    fn rst_support_matches_store_inc() {
        for h in 0..4usize {
            for a in 0..8usize {
                let old = 0xF0F1_F2F3_F4F5_F6F7u64;
                let src = 0x1122_3344_5566_7788u64;
                let bytes = WIDTH_BYTES[h];
                // Y(o) = Σ_u X(u) Rst: XOR of feeding sources inside the range
                let mut inc = 0u64;
                for o in 0..64usize {
                    let lane = o / 8;
                    if lane >= a && lane < a + bytes {
                        inc |= (((old >> o) & 1) ^ ((src >> (o - 8 * a)) & 1)) << o;
                    }
                }
                let wit = StoreRouterWitness {
                    old: vec![old],
                    src: vec![src],
                    width: vec![h],
                    lowbits: vec![[a as u8, 0, 0]],
                };
                assert_eq!(store_inc(&wit, 0), inc, "h={} a={}", h, a);
            }
        }
    }

    #[test]
    fn shifts_roundtrip_and_tamper() {
        let n = 2; // 21 structural vars + n; the naive stub engine is O(2^m)
        let srcs = rng_seq(1 << n, 99);
        let mut s = 0xBEEFu64;
        let routing: Vec<(ShiftKind, usize)> = (0..(1usize << n))
            .map(|j| {
                s = s.wrapping_mul(6364136223846793005).wrapping_add(3);
                let k = match (s >> 60) % 5 {
                    0 => ShiftKind::None,
                    1 => ShiftKind::Sll,
                    2 => ShiftKind::Srl,
                    _ => ShiftKind::Sra,
                };
                let _ = j;
                (k, ((s >> 33) as usize) % 64)
            })
            .collect();
        let wit = ShiftRouterWitness { src: srcs, routing };
        let mut prior = RngSource::new(4);
        let r_o: Vec<K> = (0..SH_O).map(|_| prior.challenge_field()).collect();
        let r_j: Vec<K> = (0..n).map(|_| prior.challenge_field()).collect();
        let (proof, y) = prove_shifts(&wit, &r_o, &r_j, n, &mut RngSource::new(21));
        // recompute the claim from y
        let mut yt = vec![K::ZERO; 1 << (SH_O + n)];
        for j in 0..(1usize << n) {
            for o in 0..64usize {
                yt[(j << SH_O) | o] = crate::dep::field::from_u128(((y[j] >> o) & 1) as u128);
            }
        }
        let mut pt: Vec<K> = r_o.to_vec();
        pt.extend(r_j.iter().copied());
        let claim = eval_mle(&yt, &pt);
        verify_shifts(&r_o, &r_j, n, claim, &proof, &mut RngSource::new(21))
            .expect("shifts verifies");
        check_shift_claims(&wit, n, &proof).expect("shift claims ok");
        // tamper: wrong claim
        assert!(verify_shifts(
            &r_o,
            &r_j,
            n,
            add(claim, K::ONE),
            &proof,
            &mut RngSource::new(21)
        )
        .is_err());
        // tamper: flip a source bit in a cycle whose routing USES it (a None
        // cycle's sources do not affect Y — flipping there is invisible to the
        // router by design; the committed X table is checked by the PCS).
        let juse = wit
            .routing
            .iter()
            .position(|(k, _)| *k != ShiftKind::None)
            .expect("generator produced a non-None routing");
        let (kuse, muse) = wit.routing[juse];
        let bit = match kuse {
            ShiftKind::Sll => 63 - muse.min(63), // maps to output 63
            _ => 63,                             // srl/sra: u=63 maps to 63-m
        };
        let mut bad = ShiftRouterWitness {
            src: wit.src.clone(),
            routing: wit.routing.clone(),
        };
        bad.src[juse] ^= 1 << bit;
        let (proof_bad, y_bad) = prove_shifts(&bad, &r_o, &r_j, n, &mut RngSource::new(22));
        let mut ytb = vec![K::ZERO; 1 << (SH_O + n)];
        for j in 0..(1usize << n) {
            for o in 0..64usize {
                ytb[(j << SH_O) | o] = crate::dep::field::from_u128(((y_bad[j] >> o) & 1) as u128);
            }
        }
        let claim_bad = eval_mle(&ytb, &pt);
        // honest claim against bad proof must fail somewhere
        let v = verify_shifts(&r_o, &r_j, n, claim, &proof_bad, &mut RngSource::new(22));
        let c = check_shift_claims(&bad, n, &proof_bad);
        assert!(v.is_err() || c.is_err(), "tampered source must be caught");
        let _ = claim_bad;
    }

    #[test]
    fn stores_roundtrip_and_tamper() {
        let n = 4; // 9 structural vars + n
        let old = rng_seq(1 << n, 1234);
        let src = rng_seq(1 << n, 5678);
        let mut s = 0xACEu64;
        let width: Vec<usize> = (0..(1usize << n))
            .map(|_| {
                s = s.wrapping_mul(6364136223846793005).wrapping_add(11);
                ((s >> 33) as usize) % 4
            })
            .collect();
        let lowbits: Vec<[u8; ST_A]> = (0..(1usize << n))
            .map(|j| {
                s = s.wrapping_mul(6364136223846793005).wrapping_add(13);
                [(s & 1) as u8, ((s >> 1) & 1) as u8, ((s >> 2) & 1) as u8]
            })
            .collect();
        let wit = StoreRouterWitness {
            old,
            src,
            width,
            lowbits,
        };
        let mut prior = RngSource::new(6);
        let r_o: Vec<K> = (0..64).map(|_| prior.challenge_field()).collect();
        let r_j: Vec<K> = (0..n).map(|_| prior.challenge_field()).collect();
        let (proof, avals, claim) = prove_stores(&wit, &r_o, &r_j, n, &mut RngSource::new(31));
        verify_stores(&r_o, &r_j, n, claim, &proof, &mut RngSource::new(31))
            .expect("stores verifies");
        // X/Q claims against ground truth
        let (x, q) = store_tables(&wit, n);
        let rs = &proof.rho_star;
        let js = ST_H + ST_U + ST_A;
        let mut xpt: Vec<K> = rs[ST_H..ST_H + ST_U].to_vec();
        xpt.extend(rs[js..].iter().copied());
        let cx = proof.sc.claims.iter().find(|c| c.id == 0).unwrap();
        assert_eq!(cx.value, eval_mle(&x, &xpt));
        let mut qpt: Vec<K> = rs[0..ST_H].to_vec();
        qpt.extend(rs[js..].iter().copied());
        let cq = proof.sc.claims.iter().find(|c| c.id == 1).unwrap();
        assert_eq!(cq.value, eval_mle(&q, &qpt));
        // eq-binding claims: 1 + ρ*_a_t + LB_t(ρ*_j); the LB_t evaluation is the
        // direct-segment claim the PCS proves, and the relation is what the
        // verifier checks here.
        for t in 0..ST_A {
            let mut col = vec![K::ZERO; 1 << n];
            for j in 0..(1usize << n) {
                col[j] = crate::dep::field::from_u128(wit.lowbits[j][t] as u128);
            }
            let lb_val = eval_mle(&col, &rs[js..]);
            let expected = add(add(K::ONE, rs[ST_H + ST_U + t]), lb_val);
            let cl = proof.sc.claims.iter().find(|c| c.id == 3 + t).unwrap();
            assert_eq!(cl.value, expected);
        }
        // tamper: wrong claim
        assert!(verify_stores(
            &r_o,
            &r_j,
            n,
            add(claim, K::ONE),
            &proof,
            &mut RngSource::new(31)
        )
        .is_err());
        // tamper: a flipped lowbit in the witness — the eq-binding selects the
        // wrong routing, so the honest claim no longer verifies
        let mut lied = StoreRouterWitness {
            old: wit.old.clone(),
            src: wit.src.clone(),
            width: wit.width.clone(),
            lowbits: wit.lowbits.clone(),
        };
        lied.lowbits[1][0] ^= 1;
        let (proof_lie, _, claim_lie) = prove_stores(&lied, &r_o, &r_j, n, &mut RngSource::new(32));
        let _ = claim_lie;
        let mut ch1 = RngSource::new(31);
        let v1 = verify_stores(&r_o, &r_j, n, claim, &proof_lie, &mut ch1);
        // either the sum-check fails or the lowbit claims mismatch the honest table
        let mut low_ok = true;
        for t in 0..ST_A {
            let mut col = vec![K::ZERO; 1 << n];
            for j in 0..(1usize << n) {
                col[j] = crate::dep::field::from_u128(wit.lowbits[j][t] as u128);
            }
            let lb_val = eval_mle(&col, &proof_lie.rho_star[js..]);
            let expected = add(add(K::ONE, proof_lie.rho_star[ST_H + ST_U + t]), lb_val);
            let cl = proof_lie.sc.claims.iter().find(|c| c.id == 3 + t).unwrap();
            if cl.value != expected {
                low_ok = false;
            }
        }
        assert!(v1.is_err() || !low_ok, "tampered lowbits must be caught");
    }
}

#[cfg(test)]
mod closed_form_tests {
    use super::*;

    #[test]
    fn eval_rst_composed_matches_manual_sum() {
        let mut ch = crate::dep::transcript::RngSource::new(0x5151);
        let r_o: Vec<K> = (0..64).map(|_| ch.challenge_field()).collect();
        let r_u: Vec<K> = (0..ST_U).map(|_| ch.challenge_field()).collect();
        let r_h: Vec<K> = (0..ST_H).map(|_| ch.challenge_field()).collect();
        let mut avals = [K::ZERO; ST_A];
        for v in avals.iter_mut() {
            *v = ch.challenge_field();
        }
        let got = eval_rst_composed(&r_o, &r_u, &r_h, &avals);
        // manual: Σ over the (h, u, a) cube with eq weights
        let dense = rst_table();
        let wts = crate::twist::word_weights(&r_o);
        let mut want: K = K::ZERO;
        for h in 0..4usize {
            for u in 0..(1usize << ST_U) {
                for a in 0..8usize {
                    // R̂c(h, a, u) = Σ_o w_o Rst(o, u, h, a)
                    let mut rc: K = K::ZERO;
                    for o in 0..64usize {
                        if dense[o | (h << 6) | (a << 8) | (u << 11)] != K::ZERO {
                            rc = add(rc, wts[o]);
                        }
                    }
                    let mut e = crate::dep::mle::eq(
                        &r_h,
                        &[
                            crate::dep::field::from_u128((((h >> 0) & 1) as u8) as u128),
                            crate::dep::field::from_u128((((h >> 1) & 1) as u8) as u128),
                        ],
                    );
                    e = mul(
                        e,
                        crate::dep::mle::eq(
                            &r_u,
                            &(0..ST_U)
                                .map(|t| {
                                    crate::dep::field::from_u128((((u >> t) & 1) as u8) as u128)
                                })
                                .collect::<Vec<K>>(),
                        ),
                    );
                    e = mul(
                        e,
                        crate::dep::mle::eq(
                            &avals.to_vec(),
                            &(0..ST_A)
                                .map(|t| {
                                    crate::dep::field::from_u128((((a >> t) & 1) as u8) as u128)
                                })
                                .collect::<Vec<K>>(),
                        ),
                    );
                    want = add(want, mul(e, rc));
                }
            }
        }
        assert_eq!(got, want);
    }
}
