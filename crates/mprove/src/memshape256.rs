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
    fn field(self) -> K {
        self
    }
}
impl Value for u128 {
    fn field(self) -> K {
        k(self)
    }
}
impl Value for i32 {
    fn field(self) -> K {
        k(self as u128)
    }
}
#[inline]
pub fn add(a: impl Value, b: impl Value) -> K {
    a.field().add(b.field())
}
#[inline]
pub fn mul(a: impl Value, b: impl Value) -> K {
    a.field().mul(b.field())
}
#[inline]
pub fn inv(a: K) -> K {
    a.inv()
}
pub use mpoly::{
    eq_points256 as eq, eq_table256 as eq_table, fold_table256 as eval_mle,
    mle_bind256 as bind_leading,
};
#[derive(Clone, Debug)]
pub struct TableFactor {
    pub id: usize,
    pub vars: Vec<usize>,
    pub vals: Vec<K>,
}
impl TableFactor {
    pub fn span(id: usize, lo: usize, n: usize, vals: Vec<K>) -> Self {
        assert_eq!(vals.len(), 1usize << n);
        Self {
            id,
            vars: (lo..lo + n).collect(),
            vals,
        }
    }
}
#[derive(Clone, Debug)]
pub enum Factor {
    Table(TableFactor),
    Eq { tau: Vec<K>, first_var: usize },
    Const(K),
}
#[derive(Clone, Debug)]
pub struct Product {
    pub factors: Vec<Factor>,
}
#[derive(Clone, Debug)]
pub struct SumcheckInstance {
    pub num_vars: usize,
    pub claim: K,
    pub products: Vec<Product>,
}
#[derive(Clone, Debug)]
pub struct RoundMsg(pub Vec<K>);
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
fn eval_poly(cs: &[K], x: K) -> K {
    cs.iter().rev().fold(K::ZERO, |v, &c| v.mul(x).add(c))
}
fn absorb_flds(tr: &mut Transcript, d: u32, vs: &[K]) {
    let mut b = Vec::with_capacity(vs.len() * 32);
    for v in vs {
        b.extend_from_slice(&v.canonical_bytes());
    }
    tr.absorb_bytes(d, &b);
}
fn challenge_fld(tr: &mut Transcript, d: u32) -> K {
    tr.challenge_field256(d)
}
fn challenge_vec(tr: &mut Transcript, d: u32, n: usize) -> Vec<K> {
    (0..n).map(|_| challenge_fld(tr, d)).collect()
}
/// Public interpolation nodes used only to recover round coefficients.
pub fn sample_point(j: usize) -> K {
    k(j as u128)
}
pub fn interpolate(v: &[K]) -> Vec<K> {
    msumcheck::vandermonde_pub(v)
}
/// Multilinear less-than kernel, LSB-first. Boolean source table is [x<y].
pub fn lt_mle(x: &[K], y: &[K]) -> K {
    assert_eq!(x.len(), y.len());
    let mut total = K::ZERO;
    let mut prefix = K::ONE;
    for i in (0..x.len()).rev() {
        total = total.add(prefix.mul(y[i]).mul(K::ONE.add(x[i])));
        prefix = prefix.mul(K::ONE.add(y[i]).add(x[i]));
    }
    total
}
// ─── transcript-bound sum-check driver ──────────────────────────────────────

struct Gather {
    e_bit: u32,
    tab_bit: u32,
}
fn absorb_fld(tr: &mut Transcript, d: u32, v: K) {
    tr.absorb_field256(d, v);
}
struct FoldedFactor {
    vars: Vec<usize>,
    vals: Vec<K>,
    claim: Option<usize>,
}

/// A bound sum-check: the proof plus its challenge point ρ*.
#[derive(Clone, Debug)]
pub struct BoundSc {
    pub sc: SumcheckProof,
    pub rho: Vec<K>,
}

impl BoundSc {
    pub fn claim(&self, id: usize) -> Result<K, String> {
        self.sc
            .claims
            .iter()
            .find(|c| c.id == id)
            .map(|c| c.value)
            .ok_or_else(|| format!("claim id {id} missing"))
    }
}

fn materialize(f: &Factor) -> Option<(Vec<usize>, Vec<K>, Option<usize>)> {
    match f {
        Factor::Table(t) => Some((t.vars.clone(), t.vals.clone(), Some(t.id))),
        Factor::Eq { tau, first_var } => Some((
            (*first_var..first_var + tau.len()).collect(),
            eq_table(tau),
            None,
        )),
        Factor::Const(_) => None,
    }
}

fn round_degree(inst: &SumcheckInstance, v: usize) -> usize {
    let mut d = 0;
    for p in &inst.products {
        let mut deg = 0;
        for f in &p.factors {
            match f {
                Factor::Table(t) => deg += t.vars.contains(&v) as usize,
                Factor::Eq { tau, first_var } => {
                    deg += (*first_var..first_var + tau.len()).contains(&v) as usize
                }
                Factor::Const(_) => {}
            }
        }
        d = d.max(deg);
    }
    d
}

/// Round polynomial: the summand at the interpolation points with variable
/// `v` fixed to the point value, summed over the remaining cube. One table
/// pass per cube entry evaluates every factor at all points (degree cap 7).
fn round_message(
    folded: &[Vec<FoldedFactor>],
    consts: &[Vec<K>],
    inst: &SumcheckInstance,
    v: usize,
    d: usize,
) -> Vec<K> {
    assert!(d < 8, "driver degree cap 7 exceeded");
    let remaining = inst.num_vars - v - 1;
    let n_entries = 1usize << remaining;
    let mut ys = vec![K::ZERO; d + 1];
    for (pi, p) in inst.products.iter().enumerate() {
        let mut plans: Vec<(&FoldedFactor, Option<u32>, Vec<Gather>)> = Vec::new();
        for f in &folded[pi] {
            let pos = f.vars.iter().position(|&u| u == v).map(|x| x as u32);
            let g: Vec<Gather> = f
                .vars
                .iter()
                .enumerate()
                .filter(|(_, &u)| u != v)
                .map(|(t, &u)| Gather {
                    e_bit: (u - v - 1) as u32,
                    tab_bit: t as u32,
                })
                .collect();
            plans.push((f, pos, g));
        }
        let mut slots: Vec<[K; 8]> = vec![[K::ZERO; 8]; p.factors.len()];
        let mut const_vals: Vec<K> = vec![K::ZERO; p.factors.len()];
        for e in 0..n_entries {
            let mut fi = 0usize;
            let mut ci = 0usize;
            for (k, f) in p.factors.iter().enumerate() {
                match f {
                    Factor::Const(_) => {
                        const_vals[k] = consts[pi][ci];
                        ci += 1;
                    }
                    _ => {
                        let (ff, pos, g) = &plans[fi];
                        fi += 1;
                        let mut idx = 0usize;
                        for gr in g {
                            if (e >> gr.e_bit) & 1 == 1 {
                                idx |= 1 << gr.tab_bit;
                            }
                        }
                        match pos {
                            Some(pb) => {
                                let hi = ff.vals[idx | (1 << pb)];
                                let lo = ff.vals[idx];
                                let delta = add(hi, lo);
                                let slot = &mut slots[k];
                                slot[0] = lo;
                                slot[1] = add(lo, delta);
                                for j in 2..8 {
                                    slot[j] = add(lo, mul(sample_point(j), delta));
                                }
                            }
                            None => {
                                let val = ff.vals[idx];
                                slots[k] = [val; 8];
                            }
                        }
                    }
                }
            }
            for (j, y) in ys.iter_mut().enumerate() {
                let mut acc: K = K::ONE;
                for (k, f) in p.factors.iter().enumerate() {
                    let val = match f {
                        Factor::Const(_) => const_vals[k],
                        _ => slots[k][j],
                    };
                    acc = mul(acc, val);
                }
                *y = add(*y, acc);
            }
        }
    }
    interpolate(&ys)
}

fn fold_all(folded: &mut [Vec<FoldedFactor>], v: usize, r: K) {
    for prod in folded.iter_mut() {
        for f in prod.iter_mut() {
            if f.vars.first() == Some(&v) {
                bind_leading(&mut f.vals, r);
                f.vars.remove(0);
            }
        }
    }
}

fn dedup_claims(folded: &[Vec<FoldedFactor>]) -> Vec<TableClaim> {
    let mut claims: Vec<TableClaim> = Vec::new();
    for prod in folded {
        for f in prod {
            if let Some(id) = f.claim {
                match claims.iter_mut().find(|c| c.id == id) {
                    Some(existing) => existing.value = f.vals[0],
                    None => claims.push(TableClaim {
                        id,
                        value: f.vals[0],
                    }),
                }
            }
        }
    }
    claims
}

fn absorb_claims(tr: &mut Transcript, d: u32, claims: &[TableClaim]) {
    let mut sorted: Vec<&TableClaim> = claims.iter().collect();
    sorted.sort_by_key(|c| c.id);
    for c in sorted {
        tr.absorb_u32(d, c.id as u32);
        absorb_fld(tr, d, c.value);
    }
}

/// Bound prover: absorb each round message before its challenge; absorb the
/// deduplicated table claims (id ascending) after the final round.
pub fn sc_prove_bound(tr: &mut Transcript, d: u32, inst: &SumcheckInstance) -> BoundSc {
    let mut folded: Vec<Vec<FoldedFactor>> = inst
        .products
        .iter()
        .map(|p| {
            p.factors
                .iter()
                .filter_map(|f| {
                    materialize(f).map(|(vars, vals, claim)| FoldedFactor { vars, vals, claim })
                })
                .collect()
        })
        .collect();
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
        let deg = round_degree(inst, v);
        let msg = round_message(&folded, &consts, inst, v, deg);
        absorb_flds(tr, d, &msg);
        rounds.push(RoundMsg(msg));
        let r = challenge_fld(tr, d);
        rho.push(r);
        fold_all(&mut folded, v, r);
    }
    let claims = dedup_claims(&folded);
    absorb_claims(tr, d, &claims);
    BoundSc {
        sc: SumcheckProof { rounds, claims },
        rho,
    }
}

/// Bound verifier: mirrors the absorbs; checks degree, telescoping, and the
/// final product identity from the claimed values.
pub fn sc_verify_bound(
    tr: &mut Transcript,
    d: u32,
    inst: &SumcheckInstance,
    proof: &SumcheckProof,
) -> Result<Vec<K>, String> {
    if proof.rounds.len() != inst.num_vars {
        return Err("round count mismatch".into());
    }
    let mut expected = inst.claim;
    let mut rho = Vec::with_capacity(inst.num_vars);
    for (v, msg) in proof.rounds.iter().enumerate() {
        let deg = round_degree(inst, v);
        if msg.0.is_empty() || msg.0.len() > deg + 1 {
            return Err(format!("round {v} degree out of bounds"));
        }
        absorb_flds(tr, d, &msg.0);
        let p0 = msg.0[0];
        let p1 = eval_poly(&msg.0, K::ONE);
        if add(p0, p1) != expected {
            return Err(format!("round {v} does not telescope"));
        }
        let r = challenge_fld(tr, d);
        rho.push(r);
        expected = eval_poly(&msg.0, r);
    }
    let required: std::collections::BTreeSet<_> = inst
        .products
        .iter()
        .flat_map(|p| p.factors.iter())
        .filter_map(|f| {
            if let Factor::Table(t) = f {
                Some(t.id)
            } else {
                None
            }
        })
        .collect();
    let ids: Vec<_> = proof.claims.iter().map(|c| c.id).collect();
    if ids != required.iter().copied().collect::<Vec<_>>() {
        return Err("terminal claim inventory/order".into());
    }
    let claim_map: std::collections::HashMap<usize, K> =
        proof.claims.iter().map(|c| (c.id, c.value)).collect();
    let mut total: K = K::ZERO;
    for p in &inst.products {
        let mut acc: K = K::ONE;
        for f in &p.factors {
            let val = match f {
                Factor::Table(t) => *claim_map.get(&t.id).ok_or("missing table claim")?,
                Factor::Eq { tau, first_var } => eq(tau, &rho[*first_var..first_var + tau.len()]),
                Factor::Const(c) => *c,
            };
            acc = mul(acc, val);
        }
        total = add(total, acc);
    }
    if total != expected {
        return Err("final product does not match the carried sum".into());
    }
    absorb_claims(tr, d, &proof.claims);
    Ok(rho)
}

/// Same instance with all table values zeroed (verifier-side: table VALUES
#[derive(Clone, Debug)]
pub struct OnehotSc {
    pub sc: BoundSc,
    pub r: Vec<K>,
    pub r_prime: Vec<K>,
    pub big_c: K,
}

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

// ─── sparse (address-sequence) ∆⋆ / nonempty drivers [scale-memory] ─────────
//
// The wired twist stages call these per (sequence, chunk) on the ADDRESS
// SEQUENCE itself. The one-hot component A(u, j) = 1 iff u = chunk_i(addrs[j])
// is never materialized as a Vec<K> (the old path built d × 2^(w+n) × 16 B
// tables — 6 GiB at T=2^18 for the RAM stage, and the 2^20 OOM point); every
// factor value is recomputed from `addrs` in O(1). Round messages, claims and
// ρ* are the same sums as the materialized drivers in a different summation
// order — additions are XOR in char 2, so the transcript bytes are identical
// (pinned by onehot_nonempty_sparse_matches_materialized).

/// chunk_i of addrs[j].
#[inline]
fn chunk_of(addrs: &[usize], j: usize, i: usize, w: usize) -> usize {
    (addrs[j] >> (i * w)) & ((1usize << w) - 1)
}

/// Address block folded at point r: B[j] = eq(r, chunk_i(addrs[j])) — exactly
/// `onehot::fix_address_block` on the materialized component.
fn fix_address_block_at(addrs: &[usize], i: usize, w: usize, n: usize, r: &[K]) -> Vec<K> {
    let eqa = eq_table(r);
    (0..(1usize << n))
        .map(|j| eqa[chunk_of(addrs, j, i, w)])
        .collect()
}

/// ∆⋆ on sequence chunk i (see onehot_prove; identical output).
pub fn onehot_prove_at(
    tr: &mut Transcript,
    addrs: &[usize],
    i: usize,
    w: usize,
    n: usize,
) -> OnehotSc {
    let params = delta_params(tr, w);
    let rho = challenge_vec(tr, dom::TWIST, n);
    let a_r = fix_address_block_at(addrs, i, w, n, &params.r);
    let a_rp = fix_address_block_at(addrs, i, w, n, &params.r_prime);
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
                    Factor::Table(TableFactor::span(0, 0, n, a_r.clone())),
                    Factor::Table(TableFactor::span(0, 0, n, a_r.clone())),
                    Factor::Table(TableFactor::span(0, 0, n, a_r)),
                ],
            },
            Product {
                factors: vec![
                    Factor::Eq {
                        tau: rho,
                        first_var: 0,
                    },
                    Factor::Const(params.big_c),
                    Factor::Table(TableFactor::span(1, 0, n, a_rp)),
                ],
            },
        ],
    };
    let sc = sc_prove_bound(tr, dom::TWIST, &inst);
    OnehotSc {
        sc,
        r: params.r,
        r_prime: params.r_prime,
        big_c: params.big_c,
    }
}

/// Non-emptiness on sequence chunk i (see nonempty_prove; identical output).
///
/// Sparse derivation: over the u-block (rounds v < w) the lanes are still
/// Boolean, so for each j the only surviving u-lane is u = chi_j and its
/// pre-bound table value factors as c_j = eq(chals_u[<v], chi_{j,<v}) times
/// the round-v MLE factor (1 + X + chi_{j,v}); the eq(rho, j) factor is
/// untouched by u-rounds. After the u-block the table value per j is the
/// constant C_j = eq(chals_u, chi_j) and the j-rounds are the standard
/// (eq, table) pair fold of two T-sized vectors.
pub fn nonempty_prove_at(
    tr: &mut Transcript,
    addrs: &[usize],
    i: usize,
    w: usize,
    n: usize,
) -> BoundSc {
    let rho = challenge_vec(tr, dom::TWIST, n);
    let t = 1usize << n;
    let mut rounds: Vec<RoundMsg> = Vec::with_capacity(w + n);
    let mut rho_all: Vec<K> = Vec::with_capacity(w + n);
    let deg = 2usize;
    let pts: Vec<K> = (0..=deg).map(sample_point).collect();
    let mut eqf = eq_table(&rho);
    let mut cvals: Vec<K> = vec![K::ONE; t];
    // ---- u rounds (variables 0..w): degree 1, table factor only ----
    for v in 0..w {
        let mut m0: K = K::ZERO;
        let mut m1: K = K::ZERO;
        for j in 0..t {
            let e = mul(eqf[j], cvals[j]);
            if e != K::ZERO {
                m0 = add(
                    m0,
                    mul(e, add(1, ((chunk_of(addrs, j, i, w) >> v) & 1) as u128)),
                );
                m1 = add(m1, e);
            }
        }
        let ys = [m0, add(m0, m1)];
        let msg = interpolate(&ys);
        let r = round_io_pub(tr, &msg);
        rounds.push(RoundMsg(msg));
        rho_all.push(r);
        for (j, c) in cvals.iter_mut().enumerate() {
            *c = mul(
                *c,
                add(add(1, r), ((chunk_of(addrs, j, i, w) >> v) & 1) as u128),
            );
        }
    }
    // ---- j rounds (variables w..w+n): degree 2, (eq, C) pair fold ----
    for _ in 0..n {
        let mut ys = vec![K::ZERO; deg + 1];
        let half = eqf.len() / 2;
        for e in 0..half {
            let (elo, ehi) = (eqf[2 * e], eqf[2 * e + 1]);
            let (clo, chi) = (cvals[2 * e], cvals[2 * e + 1]);
            for (pi, &x) in pts.iter().enumerate().take(deg + 1) {
                let fe = add(elo, mul(x, add(ehi, elo)));
                let fc = add(clo, mul(x, add(chi, clo)));
                ys[pi] = add(ys[pi], mul(fe, fc));
            }
        }
        let msg = interpolate(&ys);
        let r = round_io_pub(tr, &msg);
        rounds.push(RoundMsg(msg));
        rho_all.push(r);
        bind_leading(&mut eqf, r);
        bind_leading(&mut cvals, r);
    }
    let claims = vec![TableClaim {
        id: 0,
        value: cvals[0],
    }];
    absorb_claims(tr, dom::TWIST, &claims);
    BoundSc {
        sc: SumcheckProof { rounds, claims },
        rho: rho_all,
    }
}

/// absorb-then-draw (the FS order Q1 requires; local twin of sparse_kv's
/// round_io in memwire.rs, public-crate visibility).
pub(crate) fn round_io_pub(tr: &mut Transcript, msg: &[K]) -> K {
    absorb_flds(tr, dom::TWIST, msg);
    challenge_fld(tr, dom::TWIST)
}

pub fn g_table(n: usize, r_j: &[K]) -> Vec<K> {
    (0..(1usize << n))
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
