//! memstages — memory-argument stage assembly (Construction 3 steps 2–7).
//!
//! One prove/verify function pair per stage, in [`mprove::protocol::STAGE_ORDER`],
//! every stage threaded by ONE `mhash::Transcript` and the [`mprove::ledger`]
//! claim ledger. Property tests: `tests/memstages_props.rs`.
//!
//! FIAT–SHAMIR BINDING (why this module carries its own sum-check driver):
//! mmem's reductions run on the `dep::ChallengeSource` trait whose stub draws
//! challenges WITHOUT absorbing the round messages — wired straight to a hash
//! transcript that is unsound (round polynomials could be telescoped to any
//! final claim). Until mmem swaps its engine for `msumcheck` over
//! `mhash::Transcript` (dep/mod.rs sync plan), this module drives the SAME
//! `SumcheckInstance` shapes with [`sc_prove_bound`]/[`sc_verify_bound`]:
//! absorb each round message, THEN draw the challenge; absorb table claims
//! (id ascending) after the final round. Outputs are identical to mmem's
//! engine at equal challenge sequences (cross-checked in tests), so mmem's
//! ground-truth checkers keep working.
//!
//! Per-stage transcript order is documented on each prove function; P and V
//! mirror it exactly. Claims flow producer→consumer through the ledger:
//! component/segment/packed claims → Mosaic; fresh inc.ram → RouterStore;
//! index/selector claims → Shout; Î/ROM claims → Mosaic openings.

use crate::ledger::{ClaimLedger, Stage};
use crate::memwire::fk256;
use crate::wire::{put_u32, SectionReader, WireError};
use mfield::tower256::F256;
use mfield::K as FK;
use mhash::{dom, Transcript};
use mmem::addr::expand_component;
use mmem::dep::field::{add, inv, mul};
use mmem::dep::mle::{bind_leading, eq, eq_table, eval_mle, lt_mle};
use mmem::dep::sumcheck::{
    eval_poly, Factor, Product, RoundMsg, SumcheckInstance, SumcheckProof, TableClaim, TableFactor,
};
use mmem::dep::sumcheck::{SumcheckProof as _SP2, TableClaim as _TC2};
use mmem::dep::ChallengeSource;
use mmem::onehot::Component;
use mmem::onehot::{self, DeltaStarParams};
use mmem::router;
use mmem::shout;
use mmem::tape::StateTapeWitness;
use mmem::twist::{self, TwistTrace, ELL};
use mpoly::{PolyId, VirtualClaim};

type K = u128; // mmem stub field == mfield::K bits (mmem claims.rs cross-check)
#[allow(unused_imports)]
use _SP2 as _;
#[allow(unused_imports)]
use _TC2 as _;

fn f256_to_k(x: F256) -> K {
    x.to_k().expect("ledger claims embed K canonically").0
}

/// Simple dims schedule for a 2^n K-element table (preprocess.rs shape).
pub fn toy_commit_params(len: usize) -> LigeritoParams {
    assert!(len.is_power_of_two() && len >= 64);
    let mut dims: Vec<(u32, u32)> = Vec::new();
    let mut cur = len.trailing_zeros();
    while cur > 6 {
        let nu = cur / 2;
        let mu = cur - nu;
        dims.push((mu, nu));
        cur = mu;
    }
    if dims.is_empty() {
        let nu = cur / 2;
        let mu = cur - nu;
        dims.push((mu, nu));
    }
    LigeritoParams::new(dims, 16)
}

fn f256_words(x: F256) -> [K; 2] {
    [x.lo.0, x.hi.0]
}

fn flip_f256_limb(x: &mut F256, limb: usize) {
    if limb % 2 == 0 {
        x.lo = FK(x.lo.0 ^ 1);
    } else {
        x.hi = FK(x.hi.0 ^ (1 << 100));
    }
}

fn put_k(b: &mut Vec<u8>, v: K) {
    b.extend_from_slice(&FK(v).canonical_bytes());
}

fn put_f256(b: &mut Vec<u8>, v: F256) {
    b.extend_from_slice(&v.canonical_bytes());
}

fn put_ks(b: &mut Vec<u8>, vs: &[K]) {
    for &v in vs {
        put_k(b, v);
    }
}

fn get_ks(r: &mut SectionReader, n: usize) -> Result<Vec<K>, WireError> {
    // wire-input hygiene: every element is 16 bytes; refuse counts that
    // cannot fit in the remaining section (prevents allocation DoS).
    if n > (r.buf.len() - r.pos) / 16 {
        return Err(WireError::BadLength);
    }
    Ok(r.fields(n)?.iter().map(|&x| x.0).collect())
}

fn put_sc(b: &mut Vec<u8>, sc: &SumcheckProof) {
    put_u32(b, sc.rounds.len() as u32);
    for r in &sc.rounds {
        put_u32(b, r.0.len() as u32);
        put_ks(b, &r.0);
    }
    put_u32(b, sc.claims.len() as u32);
    for c in &sc.claims {
        put_u32(b, c.id as u32);
        put_k(b, c.value);
    }
}

fn get_sc(rd: &mut SectionReader) -> Result<SumcheckProof, WireError> {
    let nr = rd.u32()? as usize;
    let mut rounds = Vec::new();
    for _ in 0..nr {
        let nc = rd.u32()? as usize;
        rounds.push(RoundMsg(get_ks(rd, nc)?));
    }
    let ncl = rd.u32()? as usize;
    let mut claims = Vec::new();
    for _ in 0..ncl {
        let id = rd.u32()? as usize;
        let value = rd.field()?.0;
        claims.push(TableClaim { id, value });
    }
    Ok(SumcheckProof { rounds, claims })
}

fn put_bound(b: &mut Vec<u8>, x: &BoundSc) {
    put_sc(b, &x.sc);
    put_u32(b, x.rho.len() as u32);
    put_ks(b, &x.rho);
}

fn get_bound(rd: &mut SectionReader) -> Result<BoundSc, WireError> {
    let sc = get_sc(rd)?;
    let n = rd.u32()? as usize;
    let rho = get_ks(rd, n)?;
    Ok(BoundSc { sc, rho })
}

fn put_onehot(b: &mut Vec<u8>, x: &OnehotSc) {
    put_bound(b, &x.sc);
    put_u32(b, x.r.len() as u32);
    put_ks(b, &x.r);
    put_u32(b, x.r_prime.len() as u32);
    put_ks(b, &x.r_prime);
    put_k(b, x.big_c);
}

fn get_onehot(rd: &mut SectionReader) -> Result<OnehotSc, WireError> {
    let sc = get_bound(rd)?;
    let n1 = rd.u32()? as usize;
    let rr = get_ks(rd, n1)?;
    let n2 = rd.u32()? as usize;
    let rp = get_ks(rd, n2)?;
    let big_c = rd.field()?.0;
    Ok(OnehotSc {
        sc,
        r: rr,
        r_prime: rp,
        big_c,
    })
}

fn put_bitbind(b: &mut Vec<u8>, x: &BitBindSc) {
    put_bound(b, &x.sc);
    put_u32(b, x.gamma.len() as u32);
    put_ks(b, &x.gamma);
    put_u32(b, x.bits.len() as u32);
    put_ks(b, &x.bits);
}

fn get_bitbind(rd: &mut SectionReader) -> Result<BitBindSc, WireError> {
    let sc = get_bound(rd)?;
    let n1 = rd.u32()? as usize;
    let gamma = get_ks(rd, n1)?;
    let n2 = rd.u32()? as usize;
    let bits = get_ks(rd, n2)?;
    Ok(BitBindSc { sc, gamma, bits })
}
pub fn twist_state_to_bytes(p: &TwistStateProof) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&p.final_state.to_le_bytes());
    put_u32(&mut b, p.inc_bits.len() as u32);
    put_ks(&mut b, &p.inc_bits);
    put_bound(&mut b, &p.sc);
    b
}

pub fn twist_state_from_bytes(bytes: &[u8]) -> Result<TwistStateProof, WireError> {
    let mut r = SectionReader::new(bytes);
    let final_state = u64::from_le_bytes(r.take(8)?.try_into().unwrap());
    let n = r.u32()? as usize;
    let inc_bits = get_ks(&mut r, n)?;
    let sc = get_bound(&mut r)?;
    if !r.done() {
        return Err(WireError::BadLength);
    }
    Ok(TwistStateProof {
        final_state,
        inc_bits,
        sc,
    })
}

pub fn router_shift_to_bytes(p: &RouterShiftProof) -> Vec<u8> {
    let mut b = Vec::new();
    put_k(&mut b, p.claim);
    put_bound(&mut b, &p.sc);
    b
}

pub fn router_shift_from_bytes(bytes: &[u8]) -> Result<RouterShiftProof, WireError> {
    let mut r = SectionReader::new(bytes);
    let claim = r.field()?.0;
    let sc = get_bound(&mut r)?;
    if !r.done() {
        return Err(WireError::BadLength);
    }
    Ok(RouterShiftProof { claim, sc })
}

pub fn router_store_to_bytes(p: &RouterStoreProof) -> Vec<u8> {
    let mut b = Vec::new();
    put_bound(&mut b, &p.sc);
    put_ks(&mut b, &p.lb);
    b
}

pub fn router_store_from_bytes(bytes: &[u8]) -> Result<RouterStoreProof, WireError> {
    let mut r = SectionReader::new(bytes);
    let sc = get_bound(&mut r)?;
    let lb = [r.field()?.0, r.field()?.0, r.field()?.0];
    if !r.done() {
        return Err(WireError::BadLength);
    }
    Ok(RouterStoreProof { sc, lb })
}

pub fn shout_to_bytes(p: &ShoutStageProof) -> Vec<u8> {
    let mut b = Vec::new();
    put_u32(&mut b, p.claims.bits.len() as u32);
    put_ks(&mut b, &p.claims.bits);
    put_u32(&mut b, p.claims.values.len() as u32);
    put_ks(&mut b, &p.claims.values);
    put_k(&mut b, p.alpha0);
    put_u32(&mut b, p.alpha.len() as u32);
    put_ks(&mut b, &p.alpha);
    put_u32(&mut b, p.gamma.len() as u32);
    put_ks(&mut b, &p.gamma);
    put_bound(&mut b, &p.sc);
    put_u32(&mut b, p.rom_cols.len() as u32);
    put_ks(&mut b, &p.rom_cols);
    b
}

pub fn shout_from_bytes(bytes: &[u8]) -> Result<ShoutStageProof, WireError> {
    let mut r = SectionReader::new(bytes);
    let n1 = r.u32()? as usize;
    let bits = get_ks(&mut r, n1)?;
    let n2 = r.u32()? as usize;
    let values = get_ks(&mut r, n2)?;
    let alpha0 = r.field()?.0;
    let n3 = r.u32()? as usize;
    let alpha = get_ks(&mut r, n3)?;
    let n4 = r.u32()? as usize;
    let gamma = get_ks(&mut r, n4)?;
    let sc = get_bound(&mut r)?;
    let n5 = r.u32()? as usize;
    let rom_cols = get_ks(&mut r, n5)?;
    if !r.done() {
        return Err(WireError::BadLength);
    }
    Ok(ShoutStageProof {
        claims: shout::ShoutClaims { bits, values },
        alpha0,
        alpha,
        gamma,
        sc,
        rom_cols,
    })
}

/// Mosaic payload: needs the LigeritoParams of the commitments (carried in
/// the vk/proof header by the CLI) for eval-arg (de)serialization.
pub fn mosaic_to_bytes(
    p: &MosaicStageProof,
    g_params: &LigeritoParams,
    rom_params: &LigeritoParams,
    ram0_params: &LigeritoParams,
) -> Vec<u8> {
    let mut b = Vec::new();
    put_u32(&mut b, p.comp_points.len() as u32);
    for pt in &p.comp_points {
        put_u32(&mut b, pt.len() as u32);
        put_ks(&mut b, pt);
    }
    put_ks(&mut b, &p.comp_values);
    put_u32(&mut b, p.batch.round_msgs.len() as u32);
    for m in &p.batch.round_msgs {
        for x in m {
            put_f256(&mut b, *x);
        }
    }
    put_f256(&mut b, p.batch.v_G);
    put_u32(&mut b, p.batch.r_G.len() as u32);
    for x in &p.batch.r_G {
        put_f256(&mut b, *x);
    }
    let rs_b = p.rs.to_bytes();
    put_u32(&mut b, rs_b.len() as u32);
    b.extend_from_slice(&rs_b);
    let eg_b = p.eval_g.to_bytes(g_params);
    put_u32(&mut b, eg_b.len() as u32);
    b.extend_from_slice(&eg_b);
    put_u32(&mut b, p.eval_rom.len() as u32);
    for (pt, v, pf) in &p.eval_rom {
        put_u32(&mut b, pt.len() as u32);
        put_ks(&mut b, pt);
        put_k(&mut b, *v);
        let pb = pf.to_bytes(rom_params);
        put_u32(&mut b, pb.len() as u32);
        b.extend_from_slice(&pb);
    }
    put_u32(&mut b, p.eval_ram0.len() as u32);
    for (pt, v, pf) in &p.eval_ram0 {
        put_u32(&mut b, pt.len() as u32);
        put_ks(&mut b, pt);
        put_k(&mut b, *v);
        let pb = pf.to_bytes(ram0_params);
        put_u32(&mut b, pb.len() as u32);
        b.extend_from_slice(&pb);
    }
    b
}

pub fn mosaic_from_bytes(
    bytes: &[u8],
    g_params: &LigeritoParams,
    rom_params: &LigeritoParams,
    ram0_params: &LigeritoParams,
) -> Result<MosaicStageProof, WireError> {
    let mut r = SectionReader::new(bytes);
    let npc = r.u32()? as usize;
    let mut comp_points = Vec::new();
    for _ in 0..npc {
        let n = r.u32()? as usize;
        comp_points.push(get_ks(&mut r, n)?);
    }
    let comp_values = get_ks(&mut r, npc)?;
    let nrm = r.u32()? as usize;
    let mut round_msgs = Vec::new();
    for _ in 0..nrm {
        round_msgs.push([r.field256()?, r.field256()?, r.field256()?]);
    }
    let v_G = r.field256()?;
    let nrg = r.u32()? as usize;
    let r_G = r.fields256(nrg)?;
    let rs_len = r.u32()? as usize;
    let rs_bytes = r.take(rs_len)?;
    let rs = RingSwitchProof::from_bytes(rs_bytes).ok_or(WireError::BadLength)?;
    let eg_len = r.u32()? as usize;
    let eg_bytes = r.take(eg_len)?;
    let eval_g = LigeritoProof::from_bytes(eg_bytes, g_params).ok_or(WireError::BadLength)?;
    let ner = r.u32()? as usize;
    let mut eval_rom = Vec::new();
    for _ in 0..ner {
        let n = r.u32()? as usize;
        let pt = get_ks(&mut r, n)?;
        let v = r.field()?.0;
        let pl = r.u32()? as usize;
        let pb = r.take(pl)?;
        let pf = LigeritoProof::from_bytes(pb, rom_params).ok_or(WireError::BadLength)?;
        eval_rom.push((pt, v, pf));
    }
    let nea = r.u32()? as usize;
    let mut eval_ram0 = Vec::new();
    for _ in 0..nea {
        let n = r.u32()? as usize;
        let pt = get_ks(&mut r, n)?;
        let v = r.field()?.0;
        let pl = r.u32()? as usize;
        let pb = r.take(pl)?;
        let pf = LigeritoProof::from_bytes(pb, ram0_params).ok_or(WireError::BadLength)?;
        eval_ram0.push((pt, v, pf));
    }
    if !r.done() {
        return Err(WireError::BadLength);
    }
    Ok(MosaicStageProof {
        comp_points,
        comp_values,
        batch: mosaic::BatchOutput {
            r_G,
            v_G,
            round_msgs,
        },
        rs,
        eval_g,
        eval_rom,
        eval_ram0,
    })
}

fn absorb_flds(tr: &mut Transcript, d: u32, vs: &[K]) {
    let owned: Vec<FK> = vs.iter().map(|&x| FK(x)).collect();
    tr.absorb_fields(d, &owned);
}

fn absorb_fld(tr: &mut Transcript, d: u32, v: K) {
    tr.absorb_field(d, FK(v));
}

fn challenge_fld(tr: &mut Transcript, d: u32) -> K {
    tr.challenge_field(d).0
}

fn challenge_vec(tr: &mut Transcript, d: u32, n: usize) -> Vec<K> {
    (0..n).map(|_| challenge_fld(tr, d)).collect()
}

/// mmem `ChallengeSource` adapter over the hash transcript — for mmem helpers
/// that only draw challenges (e.g. `sample_delta_star_params`).
pub struct FsChallenges<'a> {
    pub tr: &'a mut Transcript,
    pub dom_tag: u32,
}

impl ChallengeSource for FsChallenges<'_> {
    fn challenge_field(&mut self) -> u128 {
        challenge_fld(self.tr, self.dom_tag)
    }
}

// ─── transcript-bound sum-check driver ──────────────────────────────────────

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

/// Per-round degree of a bound sum-check instance round v (max over
/// products of factors covering v). pub(crate): the memwire stage-units
/// pin reads it as the Sum d_r authority (RS-0 accounting).
pub(crate) fn round_degree(inst: &SumcheckInstance, v: usize) -> usize {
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

pub(crate) fn sample_point(j: usize) -> K {
    match j {
        0 => 0,
        1 => 1,
        _ => 1u128 << (j + 2),
    }
}

pub(crate) fn interpolate(ys: &[K]) -> Vec<K> {
    let n = ys.len();
    let xs: Vec<K> = (0..n).map(sample_point).collect();
    let mut coeffs = vec![0u128; n];
    for j in 0..n {
        let mut num: Vec<K> = vec![1u128];
        let mut den: K = 1;
        for k in 0..n {
            if k == j {
                continue;
            }
            let mut next = vec![0u128; num.len() + 1];
            for (i, &c) in num.iter().enumerate() {
                next[i] = add(next[i], mul(c, xs[k]));
                next[i + 1] = add(next[i + 1], c);
            }
            num = next;
            den = mul(den, add(xs[j], xs[k]));
        }
        let scale = mul(ys[j], inv(den));
        for (i, &c) in num.iter().enumerate() {
            coeffs[i] = add(coeffs[i], mul(c, scale));
        }
    }
    coeffs
}

struct Gather {
    e_bit: u32,
    tab_bit: u32,
}

/// Round polynomial: the summand at the interpolation points with variable
/// `v` fixed to the point value, summed over the remaining cube. One table
/// pass per cube entry evaluates every factor at all points (degree cap 11
/// — [repr stage 2] the OWT's product is 9 comps + eq + IncW = 11).
fn round_message(
    folded: &[Vec<FoldedFactor>],
    consts: &[Vec<K>],
    inst: &SumcheckInstance,
    v: usize,
    d: usize,
) -> Vec<K> {
    assert!(d < 12, "driver degree cap 11 exceeded");
    let remaining = inst.num_vars - v - 1;
    let n_entries = 1usize << remaining;
    let mut ys = vec![0u128; d + 1];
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
        let mut slots: Vec<[K; 12]> = vec![[0u128; 12]; p.factors.len()];
        let mut const_vals: Vec<K> = vec![0u128; p.factors.len()];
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
                                for j in 2..12 {
                                    slot[j] = add(lo, mul(sample_point(j), delta));
                                }
                            }
                            None => {
                                let val = ff.vals[idx];
                                slots[k] = [val; 12];
                            }
                        }
                    }
                }
            }
            for (j, y) in ys.iter_mut().enumerate() {
                let mut acc: K = 1;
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
        let p1 = eval_poly(&msg.0, 1);
        if add(p0, p1) != expected {
            return Err(format!("round {v} does not telescope"));
        }
        let r = challenge_fld(tr, d);
        rho.push(r);
        expected = eval_poly(&msg.0, r);
    }
    let mut claim_map = std::collections::HashMap::<usize, K>::new();
    for c in &proof.claims {
        claim_map.insert(c.id, c.value);
    }
    let mut total: K = 0;
    for p in &inst.products {
        let mut acc: K = 1;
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
/// never enter the checks, only windows/ids/lengths).
// ─── stage context: ledger + id allocation + G-component registry ────────────

#[derive(Default)]
pub struct IdAlloc {
    pub next_aux: u32,
    pub next_packed: u32,
    pub next_virt: u32,
}

/// Toy segment-id registry (production maps marith::layout SegIds; Q1).
pub const SEG_RS1V: u32 = 0;
pub const SEG_RS2V: u32 = 1;
pub const SEG_RDV: u32 = 2;
pub const SEG_SHIFT_OUT: u32 = 3;
pub const SEG_STORE_COPY_X: u32 = 4;
pub const SEG_STORE_COPY: u32 = 5;
pub const SEG_LOWBITS: u32 = 6;
pub const SEG_TAPE: u32 = 7;
pub const SEG_RAM_R: u32 = 8;
pub const SEG_RAM_WA: u32 = 9;
pub const SEG_RAM_WV: u32 = 10;

/// A MosaicPCS component: a BIT table with an MLE claim (point, value).
pub struct GComponent {
    pub poly: PolyId,
    pub bits: Vec<u8>,
    pub point: Vec<K>,
    pub value: K,
}

pub struct StageCtx {
    pub ledger: ClaimLedger,
    pub ids: IdAlloc,
    pub g: Vec<GComponent>,
}

impl StageCtx {
    pub fn new() -> StageCtx {
        StageCtx {
            ledger: ClaimLedger::new(),
            ids: IdAlloc::default(),
            g: Vec::new(),
        }
    }

    pub fn record(
        &mut self,
        poly: PolyId,
        point: &[K],
        value: K,
        producer: Stage,
        consumer: Stage,
    ) {
        self.ledger.record(
            VirtualClaim {
                poly,
                point: point.iter().map(|&x| fk256(x)).collect(),
                value: fk256(value),
            },
            producer,
            consumer,
        );
    }

    /// Claim produced and consumed inside one stage.
    pub fn record_internal(&mut self, point: &[K], value: K, stage: Stage) {
        let poly = PolyId::MosaicG(self.ids.next_virt);
        self.ids.next_virt += 1;
        self.record(poly, point, value, stage, stage);
        let idx = self
            .ledger
            .entries()
            .iter()
            .rposition(|e| e.claim.poly == poly && e.claim.value == fk256(value))
            .expect("just recorded");
        self.ledger.discharge(idx);
    }

    /// Consume the first undischarged entry headed to `consumer` matching
    /// (poly, value).
    pub fn discharge_matching(&mut self, consumer: Stage, poly: PolyId, value: K) -> bool {
        let found = self.ledger.entries().iter().position(|e| {
            !e.discharged
                && e.consumer == consumer
                && e.claim.poly == poly
                && e.claim.value == fk256(value)
        });
        match found {
            Some(i) => {
                self.ledger.discharge(i);
                true
            }
            None => false,
        }
    }

    /// All claims whose consumer is `stage`, discharge state ignored — used
    /// for transcript binding (the set is fixed at record time).
    pub fn claims_for(&self, stage: Stage) -> Vec<(PolyId, Vec<K>, K)> {
        self.ledger
            .entries()
            .iter()
            .filter(|e| e.consumer == stage)
            .map(|e| {
                (
                    e.claim.poly,
                    e.claim.point.iter().map(|&x| f256_to_k(x)).collect(),
                    f256_to_k(e.claim.value),
                )
            })
            .collect()
    }

    /// All undischarged claims whose consumer is `stage`, in record order.
    pub fn outstanding_for(&self, stage: Stage) -> Vec<(PolyId, Vec<K>, K)> {
        self.ledger
            .entries()
            .iter()
            .filter(|e| !e.discharged && e.consumer == stage)
            .map(|e| {
                (
                    e.claim.poly,
                    e.claim.point.iter().map(|&x| f256_to_k(x)).collect(),
                    f256_to_k(e.claim.value),
                )
            })
            .collect()
    }

    pub fn discharge_all_for(&mut self, stage: Stage) {
        for i in 0..self.ledger.entries().len() {
            let c = self.ledger.entries()[i].consumer;
            let d = self.ledger.entries()[i].discharged;
            if !d && c == stage {
                self.ledger.discharge(i);
            }
        }
    }

    pub fn push_g(&mut self, poly: PolyId, bits: Vec<u8>, point: &[K], value: K) {
        self.g.push(GComponent {
            poly,
            bits,
            point: point.to_vec(),
            value,
        });
    }

    /// Deep copy (ledger state, id allocators, G registry) — tamper tests
    /// verify against an unmutated fork per attempt.
    pub fn fork(&self) -> StageCtx {
        let mut l = ClaimLedger::new();
        for e in self.ledger.entries() {
            let idx = l.record(e.claim.clone(), e.producer, e.consumer);
            if e.discharged {
                l.discharge(idx);
            }
        }
        StageCtx {
            ledger: l,
            ids: IdAlloc {
                next_aux: self.ids.next_aux,
                next_packed: self.ids.next_packed,
                next_virt: self.ids.next_virt,
            },
            g: self
                .g
                .iter()
                .map(|c| GComponent {
                    poly: c.poly,
                    bits: c.bits.clone(),
                    point: c.point.clone(),
                    value: c.value,
                })
                .collect(),
        }
    }
}

fn eq_weight(r_o: &[K], o: usize) -> K {
    let mut acc: K = 1;
    for t in 0..ELL {
        let bit = ((o >> t) & 1) as u128;
        acc = mul(acc, add(add(1, r_o[t]), bit));
    }
    acc
}

fn pack_weight(o: usize) -> K {
    1u128 << o
}

fn bit_col(incs: &[u64], o: usize) -> Vec<u8> {
    incs.iter().map(|&v| ((v >> o) & 1) as u8).collect()
}

fn bits_of(tab: &[K]) -> Vec<u8> {
    tab.iter().map(|&x| (x & 1) as u8).collect()
}

// ─── one-hot / non-emptiness / bit-binding wrappers ──────────────────────────

#[derive(Clone)]
pub struct OnehotSc {
    pub sc: BoundSc,
    pub r: Vec<K>,
    pub r_prime: Vec<K>,
    pub big_c: K,
}

/// ∆⋆ refined collision check for one component: sample (r, r′, C), draw ρ,
/// prove Σ_j eq(ρ,j)·[Â(r,j)³ + C·Â(r′,j)] = 0. Output claims: id 0 = Â(r,ρ*),
/// id 1 = Â(r′,ρ*).
pub fn onehot_prove(tr: &mut Transcript, comp: &Component, w: usize, n: usize) -> OnehotSc {
    let mut ch = FsChallenges {
        tr,
        dom_tag: dom::TWIST,
    };
    let params: DeltaStarParams = onehot::sample_delta_star_params(w, &mut ch);
    let rho = challenge_vec(tr, dom::TWIST, n);
    let a_r = onehot::fix_address_block(comp, w, n, &params.r);
    let a_rp = onehot::fix_address_block(comp, w, n, &params.r_prime);
    let inst = SumcheckInstance {
        num_vars: n,
        claim: 0,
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

pub fn onehot_verify(
    tr: &mut Transcript,
    comp_w: usize,
    n: usize,
    proof: &OnehotSc,
) -> Result<(), String> {
    let mut ch = FsChallenges {
        tr,
        dom_tag: dom::TWIST,
    };
    let params: DeltaStarParams = onehot::sample_delta_star_params(comp_w, &mut ch);
    if params.r != proof.r || params.r_prime != proof.r_prime || params.big_c != proof.big_c {
        return Err("∆⋆ params mismatch".into());
    }
    let rho = challenge_vec(tr, dom::TWIST, n);
    // Structure-only placeholders: sc_verify_bound reads ids/vars and the
    // CLAIM VALUES, never table contents — the old vec![0; 1<<n] zero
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
        claim: 0,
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
pub fn nonempty_prove(tr: &mut Transcript, comp: &Component, w: usize, n: usize) -> BoundSc {
    let rho = challenge_vec(tr, dom::TWIST, n);
    let inst = SumcheckInstance {
        num_vars: w + n,
        claim: 1,
        products: vec![Product {
            factors: vec![
                Factor::Eq {
                    tau: rho,
                    first_var: w,
                },
                Factor::Table(TableFactor::span(0, 0, w + n, comp.clone())),
            ],
        }],
    };
    sc_prove_bound(tr, dom::TWIST, &inst)
}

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
        claim: 1,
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
    let mut ch = FsChallenges {
        tr,
        dom_tag: dom::TWIST,
    };
    let params: DeltaStarParams = onehot::sample_delta_star_params(w, &mut ch);
    let rho = challenge_vec(tr, dom::TWIST, n);
    let a_r = fix_address_block_at(addrs, i, w, n, &params.r);
    let a_rp = fix_address_block_at(addrs, i, w, n, &params.r_prime);
    let inst = SumcheckInstance {
        num_vars: n,
        claim: 0,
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
    let mut cvals: Vec<K> = vec![1u128; t];
    // ---- u rounds (variables 0..w): degree 1, table factor only ----
    for v in 0..w {
        let mut m0: K = 0;
        let mut m1: K = 0;
        for j in 0..t {
            let e = mul(eqf[j], cvals[j]);
            if e != 0 {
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
        let mut ys = vec![0u128; deg + 1];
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

#[derive(Clone)]
pub struct BitBindSc {
    pub sc: BoundSc,
    pub gamma: Vec<K>,
    pub bits: Vec<K>,
}

/// Bit-binding at a fresh cycle point ρ: absorb the address-bit claims v_t,
/// draw γ, prove Σ eq(ρ,j)·W_γ(k)·Π ra_i = Σ γ_t v_t (W claim id d checked
/// against the closed form Σ γ_t ρ*_t).
pub fn bitbind_prove(tr: &mut Transcript, comps: &[Component], a: usize, n: usize) -> BitBindSc {
    let d = comps.len();
    let rho = challenge_vec(tr, dom::TWIST, n);
    let full = mmem::addr::full_onehot(comps, a, n);
    let mut bits = Vec::with_capacity(a);
    for t in 0..a {
        let mut jt = vec![0u128; 1 << n];
        for idx in 0..(1usize << (a + n)) {
            if full[idx] != 0 {
                let k = idx & ((1 << a) - 1);
                if (k >> t) & 1 == 1 {
                    jt[idx >> a] = add(jt[idx >> a], full[idx]);
                }
            }
        }
        bits.push(eval_mle(&jt, &rho));
    }
    absorb_flds(tr, dom::TWIST, &bits);
    let gamma = challenge_vec(tr, dom::TWIST, a);
    let claim: K = bits
        .iter()
        .zip(gamma.iter())
        .fold(0, |acc, (v, g)| add(acc, mul(*v, *g)));
    let mut wtab = vec![0u128; 1 << a];
    for k in 0..(1usize << a) {
        let mut acc: K = 0;
        for t in 0..a {
            if (k >> t) & 1 == 1 {
                acc = add(acc, gamma[t]);
            }
        }
        wtab[k] = acc;
    }
    let mut fs = vec![Factor::Eq {
        tau: rho,
        first_var: a,
    }];
    fs.push(Factor::Table(TableFactor::span(d, 0, a, wtab)));
    fs.extend(comp_table_factors(comps, a, n, 0));
    let inst = SumcheckInstance {
        num_vars: a + n,
        claim,
        products: vec![Product { factors: fs }],
    };
    let sc = sc_prove_bound(tr, dom::TWIST, &inst);
    BitBindSc { sc, gamma, bits }
}

pub fn bitbind_verify(
    tr: &mut Transcript,
    d: usize,
    a: usize,
    n: usize,
    proof: &BitBindSc,
) -> Result<(), String> {
    let rho = challenge_vec(tr, dom::TWIST, n);
    absorb_flds(tr, dom::TWIST, &proof.bits);
    let gamma = challenge_vec(tr, dom::TWIST, a);
    if gamma != proof.gamma {
        return Err("γ mismatch".into());
    }
    if proof.bits.len() != a {
        return Err("bit count mismatch".into());
    }
    let claim: K = proof
        .bits
        .iter()
        .zip(proof.gamma.iter())
        .fold(0, |acc, (v, g)| add(acc, mul(*v, *g)));
    let mut wtab = vec![0u128; 1 << a];
    for k in 0..(1usize << a) {
        let mut acc: K = 0;
        for t in 0..a {
            if (k >> t) & 1 == 1 {
                acc = add(acc, gamma[t]);
            }
        }
        wtab[k] = acc;
    }
    let mut fs = vec![Factor::Eq {
        tau: rho,
        first_var: a,
    }];
    fs.push(Factor::Table(TableFactor::span(d, 0, a, wtab)));
    for i in 0..d {
        fs.push(Factor::Table(TableFactor::span(
            i,
            0,
            a + n,
            vec![0u128; 1 << (a + n)],
        )));
    }
    let inst = SumcheckInstance {
        num_vars: a + n,
        claim,
        products: vec![Product { factors: fs }],
    };
    let got = sc_verify_bound(tr, dom::TWIST, &inst, &proof.sc.sc)?;
    if got != proof.sc.rho {
        return Err("bitbind ρ* mismatch".into());
    }
    let wclaim = proof.sc.claim(d)?;
    let closed: K = (0..a).fold(0, |acc, t| add(acc, mul(gamma[t], got[t])));
    if wclaim != closed {
        return Err("W claim ≠ Σ γ_t ρ*_t".into());
    }
    Ok(())
}

// ─── twist instance builders (mirror mmem::twist shapes) ─────────────────────

fn comp_table_factors(comps: &[Component], a: usize, n: usize, base: usize) -> Vec<Factor> {
    let w = a / comps.len();
    comps
        .iter()
        .enumerate()
        .map(|(i, c)| {
            Factor::Table(TableFactor::span(
                base + i,
                0,
                a + n,
                expand_component(c, i, w, a, n),
            ))
        })
        .collect()
}

pub fn i2_instance(
    comps: &[Component],
    vs: &[K],
    r_j: &[K],
    value: K,
    a: usize,
    n: usize,
) -> SumcheckInstance {
    let d = comps.len();
    let mut fs = vec![Factor::Eq {
        tau: r_j.to_vec(),
        first_var: a,
    }];
    fs.extend(comp_table_factors(comps, a, n, 0));
    fs.push(Factor::Table(TableFactor::span(d, 0, a + n, vs.to_vec())));
    SumcheckInstance {
        num_vars: a + n,
        claim: value,
        products: vec![Product { factors: fs }],
    }
}

pub fn i3_instance(
    comps: &[Component],
    vw: &[K],
    incw: &[K],
    r_j: &[K],
    value: K,
    a: usize,
    n: usize,
) -> SumcheckInstance {
    let d = comps.len();
    let mut fs1 = vec![Factor::Eq {
        tau: r_j.to_vec(),
        first_var: a,
    }];
    fs1.extend(comp_table_factors(comps, a, n, 0));
    fs1.push(Factor::Table(TableFactor::span(d, 0, a + n, vw.to_vec())));
    let mut fs2 = vec![Factor::Eq {
        tau: r_j.to_vec(),
        first_var: a,
    }];
    fs2.extend(comp_table_factors(comps, a, n, 0));
    fs2.push(Factor::Table(TableFactor::span(d + 1, a, n, incw.to_vec())));
    SumcheckInstance {
        num_vars: a + n,
        claim: value,
        products: vec![Product { factors: fs1 }, Product { factors: fs2 }],
    }
}

/// G table of the Val-reconstruction discharger: G(j') = LT̂(j'-bits, r_j).
pub fn g_table(n: usize, r_j: &[K]) -> Vec<K> {
    (0..(1usize << n))
        .map(|u| {
            let bits: Vec<K> = (0..n).map(|t| ((u >> t) & 1) as u128).collect();
            lt_mle(&bits, r_j)
        })
        .collect()
}

pub fn i1_instance(
    comps: &[Component],
    g: &[K],
    incw: &[K],
    r_k: &[K],
    claim: K,
    a: usize,
    n: usize,
) -> SumcheckInstance {
    let d = comps.len();
    let mut fs = vec![Factor::Eq {
        tau: r_k.to_vec(),
        first_var: 0,
    }];
    fs.extend(comp_table_factors(comps, a, n, 0));
    fs.push(Factor::Table(TableFactor::span(d, a, n, g.to_vec())));
    fs.push(Factor::Table(TableFactor::span(d + 1, a, n, incw.to_vec())));
    SumcheckInstance {
        num_vars: a + n,
        claim,
        products: vec![Product { factors: fs }],
    }
}

// ─── twist memory stage (Regs p=2 / Ram p=1) ─────────────────────────────────

pub enum M0Kind {
    Regs,
    Ram { log_words: usize },
}

pub struct TwistMemParams {
    pub a: usize,
    pub d: usize,
    pub n: usize,
    pub p: usize,
    pub m0: M0Kind,
}

#[derive(Clone)]
pub struct TwistMemProof {
    /// êrv_s per read then êwv — prior claims (VS stand-ins).
    pub prior: Vec<K>,
    /// the fresh claim's points (RAM only): (r_o', r_j').
    pub fresh_pts: Option<(Vec<K>, Vec<K>)>,
    pub i2: Vec<BoundSc>,
    pub i3: BoundSc,
    /// one I1 discharger per emitted Vs claim (reads first, then the write).
    pub i1: Vec<BoundSc>,
    /// Î(r_low) message per RAM discharger (empty for regs).
    pub ram0_iota: Vec<K>,
    /// RAM only: commitment to the r_o-compressed RAM0 table (Q3) + the
    /// committed table itself (prover-side artifact, not a message).
    pub ram0_cm: Option<[u8; 32]>,
    pub ram0_table: Option<Vec<FK>>,
    pub r_o: Vec<K>,
    pub r_j: Vec<K>,
    /// 64 bit-column claims per emitted IncW claim (I3 first, then each I1).
    pub incw_bits: Vec<Vec<K>>,
    /// fresh packed inc claim (RAM only): value + 64 bit claims.
    pub fresh: Option<(K, Vec<K>)>,
    pub onehot: Vec<Vec<OnehotSc>>,
    pub nonempty: Vec<Vec<BoundSc>>,
    pub bitbind: Vec<BitBindSc>,
}

impl TwistMemProof {
    pub fn messages(&self) -> Vec<K> {
        let mut v = self.prior.clone();
        for x in &self.i2 {
            v.extend(sc_msgs(&x.sc));
        }
        v.extend(sc_msgs(&self.i3.sc));
        for x in &self.i1 {
            v.extend(sc_msgs(&x.sc));
        }
        v.extend(self.ram0_iota.clone());
        for b in &self.incw_bits {
            v.extend(b.clone());
        }
        if let Some((v0, bits)) = &self.fresh {
            v.push(*v0);
            v.extend(bits.clone());
        }
        for ohs in &self.onehot {
            for oh in ohs {
                v.extend(oh.r.clone());
                v.extend(oh.r_prime.clone());
                v.push(oh.big_c);
                v.extend(sc_msgs(&oh.sc.sc));
            }
        }
        for nes in &self.nonempty {
            for ne in nes {
                v.extend(sc_msgs(&ne.sc));
            }
        }
        for bb in &self.bitbind {
            v.extend(bb.gamma.clone());
            v.extend(bb.bits.clone());
            v.extend(sc_msgs(&bb.sc.sc));
        }
        v
    }
    pub fn n_messages(&self) -> usize {
        self.messages().len()
    }
    pub fn flip_message(&mut self, i: usize) -> bool {
        let mut msgs: Vec<&mut K> = Vec::new();
        msgs.extend(self.prior.iter_mut());
        for x in &mut self.i2 {
            bound_msgs_mut(x, &mut msgs);
        }
        bound_msgs_mut(&mut self.i3, &mut msgs);
        for x in &mut self.i1 {
            bound_msgs_mut(x, &mut msgs);
        }
        msgs.extend(self.ram0_iota.iter_mut());
        for b in &mut self.incw_bits {
            msgs.extend(b.iter_mut());
        }
        if let Some((v0, bits)) = &mut self.fresh {
            msgs.push(v0);
            msgs.extend(bits.iter_mut());
        }
        for ohs in &mut self.onehot {
            for oh in ohs {
                msgs.extend(oh.r.iter_mut());
                msgs.extend(oh.r_prime.iter_mut());
                msgs.push(&mut oh.big_c);
                bound_msgs_mut(&mut oh.sc, &mut msgs);
            }
        }
        for nes in &mut self.nonempty {
            for ne in nes {
                bound_msgs_mut(ne, &mut msgs);
            }
        }
        for bb in &mut self.bitbind {
            msgs.extend(bb.gamma.iter_mut());
            msgs.extend(bb.bits.iter_mut());
            bound_msgs_mut(&mut bb.sc, &mut msgs);
        }
        if i >= msgs.len() {
            return false;
        }
        *msgs[i] = add(*msgs[i], 1);
        true
    }
}

fn sc_msgs(sc: &SumcheckProof) -> Vec<K> {
    let mut v: Vec<K> = sc.rounds.iter().flat_map(|r| r.0.clone()).collect();
    v.extend(sc.claims.iter().map(|c| c.value));
    v
}

fn bound_msgs_mut<'a>(b: &'a mut BoundSc, out: &mut Vec<&'a mut K>) {
    for r in &mut b.sc.rounds {
        out.extend(r.0.iter_mut());
    }
    for c in &mut b.sc.claims {
        out.push(&mut c.value);
    }
}

/// Iota_c (Î) part of the zero-tail M̂0: the MLE of the packed word table at
/// r_low — the RAM0 claim opened by Mosaic (Q3).
fn fresh_pts_ref(pts: &Option<(Vec<K>, Vec<K>)>) -> &(Vec<K>, Vec<K>) {
    pts.as_ref().expect("fresh pts")
}

fn compressed_iota_at(words: &[u64], r_o: &[K], r_low: &[K]) -> K {
    let wts = twist::word_weights(r_o);
    let tab: Vec<K> = words
        .iter()
        .map(|&v| {
            let mut acc: K = 0;
            for o in 0..ELL {
                if (v >> o) & 1 == 1 {
                    acc = add(acc, wts[o]);
                }
            }
            acc
        })
        .collect();
    eval_mle(&tab, r_low)
}

/// Tail product of the zero-tail identity: Π_{i≥w}(1 + r_i).
fn ram0_tail(r_k: &[K], log_words: usize) -> K {
    let mut tail: K = 1;
    for i in log_words..r_k.len() {
        tail = mul(tail, add(1, r_k[i]));
    }
    tail
}

fn push_component_claim(ctx: &mut StageCtx, comp: &Component, point: &[K], value: K, stage: Stage) {
    let poly = PolyId::Aux(ctx.ids.next_aux);
    ctx.ids.next_aux += 1;
    ctx.push_g(
        poly,
        comp.iter().map(|&x| (x & 1) as u8).collect(),
        point,
        value,
    );
    ctx.record(poly, point, value, stage, Stage::Mosaic);
}

fn push_inc_bits(ctx: &mut StageCtx, incs: &[u64], bits: &[K], point: &[K], stage: Stage) {
    for (o, &b) in bits.iter().enumerate() {
        let poly = PolyId::Packed(ctx.ids.next_packed);
        ctx.ids.next_packed += 1;
        ctx.push_g(poly, bit_col(incs, o), point, b);
        ctx.record(poly, point, b, stage, Stage::Mosaic);
    }
}

/// Component-claim points of an identity proof at its ρ*.
fn comp_points(rho: &[K], i: usize, w: usize, a: usize) -> Vec<K> {
    let mut pt = rho[i * w..(i + 1) * w].to_vec();
    pt.extend(rho[a..].iter().copied());
    pt
}

/// Prove side. Transcript order: (r_o, r_j) · prior claims · I2 per read · I3 ·
/// I1 discharger per Vs claim (Î absorbed first for RAM) · bit decomposition
/// per IncW claim · [RAM: fresh packed inc claim + bits] · per sequence per
/// component ∆⋆ then non-emptiness · one bit-binding per sequence.
pub fn twist_mem_prove(
    tr: &mut Transcript,
    trace: &TwistTrace,
    params: &TwistMemParams,
    ram_words: &[u64],
    ctx: &mut StageCtx,
    stage: Stage,
) -> TwistMemProof {
    let (a, d, n, p) = (params.a, params.d, params.n, params.p);
    assert_eq!(trace.a, a);
    assert_eq!(trace.n, n);
    assert_eq!(trace.read_addrs.len(), p);
    let w = a / d;
    let read_comps: Vec<Vec<Component>> = (0..p)
        .map(|s| trace.components(&trace.read_addrs[s], d))
        .collect();
    let write_comps = trace.components(&trace.write_addrs, d);

    let r_o = challenge_vec(tr, dom::TWIST, ELL);
    let r_j = challenge_vec(tr, dom::TWIST, n);

    // prior claims (VS stand-ins): êrv_s and êwv.
    let wts = twist::word_weights(&r_o);
    let compress = |v: u64| -> K {
        let mut acc: K = 0;
        for o in 0..ELL {
            if (v >> o) & 1 == 1 {
                acc = add(acc, wts[o]);
            }
        }
        acc
    };
    let mut prior = Vec::with_capacity(p + 1);
    for s in 0..p {
        let rv: Vec<K> = (0..(1usize << n))
            .map(|j| compress(trace.read_value(s, j)))
            .collect();
        prior.push(eval_mle(&rv, &r_j));
    }
    let wv: Vec<K> = (0..(1usize << n))
        .map(|j| compress(trace.write_value(j)))
        .collect();
    prior.push(eval_mle(&wv, &r_j));
    absorb_flds(tr, dom::TWIST, &prior);
    let prior_polys: Vec<PolyId> = if stage == Stage::TwistRegs {
        (0..p)
            .map(|s| PolyId::Segment(SEG_RS1V + s as u32))
            .chain([PolyId::Segment(SEG_RDV)])
            .collect()
    } else {
        // p read-value claims then the write-value claim; the write-ADDRESS
        // is bound by the bit-binding reduction (index claims → Shout).
        (0..p)
            .map(|s| PolyId::Segment(SEG_RAM_R + s as u32))
            .chain([PolyId::Segment(SEG_RAM_WV)])
            .collect()
    };
    for (val, poly) in prior.iter().zip(prior_polys) {
        ctx.record(poly, &r_j, *val, Stage::VirtualSpartan, stage);
    }

    // I2 per read.
    let vs = trace.compressed_history(&r_o);
    let mut i2 = Vec::with_capacity(p);
    for s in 0..p {
        let inst = i2_instance(&read_comps[s], &vs, &r_j, prior[s], a, n);
        i2.push(sc_prove_bound(tr, dom::TWIST, &inst));
    }

    // I3.
    let incw = trace.compressed_incs(&r_o);
    let i3_inst = i3_instance(&write_comps, &vs, &incw, &r_j, prior[p], a, n);
    let i3 = sc_prove_bound(tr, dom::TWIST, &i3_inst);

    // I1 dischargers: one per emitted Vs claim (reads then write). For RAM
    // the M0 side must be the r_o-COMPRESSED table (zero_tail_eval is the
    // packed MLE — see Q3): commit compress_{r_o}(RAM0) here and bound iota.
    let mut i1 = Vec::with_capacity(p + 1);
    let mut ram0_iota = Vec::new();
    let mut ram0_cm = None;
    let mut ram0_table = None;
    if let M0Kind::Ram { log_words } = params.m0 {
        let wts0 = twist::word_weights(&r_o);
        let mut tab: Vec<FK> = (0..(1usize << log_words))
            .map(|k| {
                let word = ram_words.get(k).copied().unwrap_or(0);
                let mut acc: K = 0;
                for o in 0..ELL {
                    if (word >> o) & 1 == 1 {
                        acc = add(acc, wts0[o]);
                    }
                }
                FK(acc)
            })
            .collect();
        while tab.len() < 64 {
            tab.push(FK::ZERO);
        }
        let (root, _) = mpcs::commit::commit(&tab, &toy_commit_params(tab.len()));
        tr.absorb_bytes(dom::RAM0, &root);
        ram0_cm = Some(root);
        ram0_table = Some(tab);
    }
    let mut src_points: Vec<Vec<K>> = i2.iter().map(|x| x.rho.clone()).collect();
    src_points.push(i3.rho.clone());
    let mut vs_values: Vec<K> = i2.iter().map(|x| x.claim(d).unwrap()).collect();
    vs_values.push(i3.claim(d).unwrap());
    for k in 0..=p {
        let r_k = src_points[k][..a].to_vec();
        let r_j_d = src_points[k][a..].to_vec();
        let g = g_table(n, &r_j_d);
        let m0_eval = match &params.m0 {
            M0Kind::Regs => twist::m0_regs(&r_k, &r_o),
            M0Kind::Ram { log_words } => {
                let iota = compressed_iota_at(ram_words, &r_o, &r_k[..*log_words]);
                absorb_fld(tr, dom::TWIST, iota);
                ram0_iota.push(iota);
                mul(ram0_tail(&r_k, *log_words), iota)
            }
        };
        let inst = i1_instance(
            &write_comps,
            &g,
            &incw,
            &r_k,
            add(vs_values[k], m0_eval),
            a,
            n,
        );
        let bound = sc_prove_bound(tr, dom::TWIST, &inst);
        ctx.record_internal(&src_points[k], vs_values[k], stage);
        i1.push(bound);
    }

    // Bit decomposition per IncW claim (I3 then each I1).
    let mut incw_bits = Vec::new();
    let mut incw_points: Vec<Vec<K>> = vec![i3.rho[a..].to_vec()];
    for x in &i1 {
        incw_points.push(x.rho[a..].to_vec());
    }
    let mut incw_values: Vec<K> = vec![i3.claim(d + 1).unwrap()];
    for x in &i1 {
        incw_values.push(x.claim(d + 1).unwrap());
    }
    for k in 0..incw_points.len() {
        let mut bits = Vec::with_capacity(ELL);
        for o in 0..ELL {
            let col: Vec<K> = (0..(1usize << n))
                .map(|j| ((trace.incs[j] >> o) & 1) as u128)
                .collect();
            bits.push(eval_mle(&col, &incw_points[k]));
        }
        absorb_flds(tr, dom::TWIST, &bits);
        let chk: K = (0..ELL).fold(0, |acc, o| add(acc, mul(eq_weight(&r_o, o), bits[o])));
        assert_eq!(chk, incw_values[k], "IncW bit decomposition mismatch");
        push_inc_bits(ctx, &trace.incs, &bits, &incw_points[k], stage);
        ctx.record_internal(&incw_points[k], incw_values[k], stage);
        incw_bits.push(bits);
    }

    // Fresh packed inc claim (RAM only).
    let mut fresh = None;
    let mut fresh_pts = None;
    if matches!(params.m0, M0Kind::Ram { .. }) {
        let fr_o = challenge_vec(tr, dom::TWIST, ELL);
        let fr_j = challenge_vec(tr, dom::TWIST, n);
        let packed: Vec<K> = trace.incs.iter().map(|&v| v as K).collect();
        let v = eval_mle(&packed, &fr_j);
        let mut bits = Vec::with_capacity(ELL);
        for o in 0..ELL {
            let col: Vec<K> = (0..(1usize << n))
                .map(|j| ((trace.incs[j] >> o) & 1) as u128)
                .collect();
            bits.push(eval_mle(&col, &fr_j));
        }
        absorb_fld(tr, dom::TWIST, v);
        absorb_flds(tr, dom::TWIST, &bits);
        let pack: K = (0..ELL).fold(0, |acc, o| add(acc, mul(pack_weight(o), bits[o])));
        assert_eq!(pack, v, "fresh claim packing check");
        // the consumed claim is the eq-compressed inc at (fr_o, fr_j); the
        // packed value stays bound by the packing check above.
        let compressed: K = (0..ELL).fold(0, |acc, o| add(acc, mul(eq_weight(&fr_o, o), bits[o])));
        ctx.record(
            PolyId::Packed(ctx.ids.next_packed),
            &fr_j,
            compressed,
            stage,
            Stage::RouterStore,
        );
        ctx.ids.next_packed += 1;
        push_inc_bits(ctx, &trace.incs, &bits, &fr_j, stage);
        fresh = Some((v, bits));
        fresh_pts = Some((fr_o, fr_j));
    }

    // ∆⋆ + non-emptiness per sequence per component; bit-binding per sequence.
    let mut seqs: Vec<Vec<Component>> = read_comps;
    seqs.push(write_comps.clone());
    let mut onehot = Vec::with_capacity(seqs.len());
    let mut nonempty = Vec::with_capacity(seqs.len());
    let mut bitbind = Vec::with_capacity(seqs.len());
    for comps in &seqs {
        let mut ohs = Vec::with_capacity(d);
        for c in comps {
            ohs.push(onehot_prove(tr, c, w, n));
        }
        let mut nes = Vec::with_capacity(d);
        for c in comps {
            nes.push(nonempty_prove(tr, c, w, n));
        }
        onehot.push(ohs);
        nonempty.push(nes);
        bitbind.push(bitbind_prove(tr, comps, a, n));
    }

    // Ledger + G components: identity component claims, ∆⋆ claims at
    // (r, ρ*)/(r′, ρ*), nonempty claims, bitbind component claims, index
    // claims (consumer Shout), RAM0 Î claims.
    for (s, x) in i2.iter().enumerate() {
        for i in 0..d {
            push_component_claim(
                ctx,
                &seqs[s][i],
                &comp_points(&x.rho, i, w, a),
                x.claim(i).unwrap(),
                stage,
            );
        }
    }
    for i in 0..d {
        push_component_claim(
            ctx,
            &seqs[p][i],
            &comp_points(&i3.rho, i, w, a),
            i3.claim(i).unwrap(),
            stage,
        );
    }
    for x in &i1 {
        for i in 0..d {
            push_component_claim(
                ctx,
                &seqs[p][i],
                &comp_points(&x.rho, i, w, a),
                x.claim(i).unwrap(),
                stage,
            );
        }
    }
    // (component selection for ∆⋆/nonempty claims uses per-component proofs)
    for (si, ohs) in onehot.iter().enumerate() {
        for (ci, oh) in ohs.iter().enumerate() {
            let mut pt_r = oh.r.clone();
            pt_r.extend(oh.sc.rho.iter().copied());
            push_component_claim(ctx, &seqs[si][ci], &pt_r, oh.sc.claim(0).unwrap(), stage);
            let mut pt_rp = oh.r_prime.clone();
            pt_rp.extend(oh.sc.rho.iter().copied());
            push_component_claim(ctx, &seqs[si][ci], &pt_rp, oh.sc.claim(1).unwrap(), stage);
        }
    }
    for (si, nes) in nonempty.iter().enumerate() {
        for (ci, ne) in nes.iter().enumerate() {
            push_component_claim(ctx, &seqs[si][ci], &ne.rho, ne.claim(0).unwrap(), stage);
        }
    }
    for (si, bb) in bitbind.iter().enumerate() {
        for i in 0..d {
            push_component_claim(
                ctx,
                &seqs[si][i],
                &comp_points(&bb.sc.rho, i, w, a),
                bb.sc.claim(i).unwrap(),
                stage,
            );
        }
        for &b in &bb.bits {
            let poly = PolyId::MosaicG(ctx.ids.next_virt);
            ctx.ids.next_virt += 1;
            ctx.record(poly, &bb.sc.rho[a..], b, stage, Stage::Shout);
        }
    }
    if let M0Kind::Ram { log_words } = params.m0 {
        // the claim sits at the SOURCE Vs-claim's k-part (that is the r_k the
        // discharger bound), not the discharger's own challenge point.
        for (i, iota) in ram0_iota.iter().enumerate() {
            ctx.record(
                PolyId::Ram0,
                &src_points[i][..log_words],
                *iota,
                stage,
                Stage::Mosaic,
            );
        }
    }

    TwistMemProof {
        prior,
        fresh_pts,
        i2,
        i3,
        i1,
        ram0_iota,
        ram0_cm,
        ram0_table,
        r_o,
        r_j,
        incw_bits,
        fresh,
        onehot,
        nonempty,
        bitbind,
    }
}

/// Verify side: mirrors every absorb; checks the sum-checks, the G/Î/m0
/// closed forms, the eq-weight and packing identities, and the bit-binding W
/// claim. Discharges the claims this stage consumes.
pub fn twist_mem_verify(
    tr: &mut Transcript,
    params: &TwistMemParams,
    proof: &TwistMemProof,
    ctx: &mut StageCtx,
    stage: Stage,
) -> Result<Option<(Vec<K>, Vec<K>)>, String> {
    let (a, d, n, p) = (params.a, params.d, params.n, params.p);
    let w = a / d;

    let r_o = challenge_vec(tr, dom::TWIST, ELL);
    let r_j = challenge_vec(tr, dom::TWIST, n);
    absorb_flds(tr, dom::TWIST, &proof.prior);
    let prior_polys: Vec<PolyId> = if stage == Stage::TwistRegs {
        (0..p)
            .map(|s| PolyId::Segment(SEG_RS1V + s as u32))
            .chain([PolyId::Segment(SEG_RDV)])
            .collect()
    } else {
        // p read-value claims then the write-value claim; the write-ADDRESS
        // is bound by the bit-binding reduction (index claims → Shout).
        (0..p)
            .map(|s| PolyId::Segment(SEG_RAM_R + s as u32))
            .chain([PolyId::Segment(SEG_RAM_WV)])
            .collect()
    };
    if proof.prior.len() != prior_polys.len() {
        return Err("prior claim count".into());
    }
    for (val, poly) in proof.prior.iter().zip(prior_polys) {
        if !ctx.discharge_matching(stage, poly, *val) {
            return Err("prior claim not found in ledger".into());
        }
    }
    if proof.i2.len() != p || proof.i1.len() != p + 1 {
        return Err("identity proof count".into());
    }

    // Structure-only instances (memwire's _v builders): table values never
    // enter verify-side checks — the old 2^(w+n)/2^(a+n) zero tables were
    // pure allocation cost.
    for (s, x) in proof.i2.iter().enumerate() {
        let inst = crate::memwire::i2_inst_v(a, d, n, &r_j, proof.prior[s]);
        let rho =
            sc_verify_bound(tr, dom::TWIST, &inst, &x.sc).map_err(|e| format!("I2[{s}]: {e}"))?;
        if rho != x.rho {
            return Err("I2 ρ* mismatch".into());
        }
    }
    {
        let inst = crate::memwire::i3_inst_v(a, d, n, &r_j, proof.prior[p]);
        let rho =
            sc_verify_bound(tr, dom::TWIST, &inst, &proof.i3.sc).map_err(|e| format!("I3: {e}"))?;
        if rho != proof.i3.rho {
            return Err("I3 ρ* mismatch".into());
        }
    }

    // I1 dischargers: G closed form + m0 side (Î message for RAM).
    if let Some(root) = proof.ram0_cm {
        tr.absorb_bytes(dom::RAM0, &root);
    } else if matches!(params.m0, M0Kind::Ram { .. }) {
        return Err("RAM stage missing its RAM0 commitment".into());
    }
    let mut src_points: Vec<Vec<K>> = proof.i2.iter().map(|x| x.rho.clone()).collect();
    src_points.push(proof.i3.rho.clone());
    let mut iota_seen = 0usize;
    for (k, x) in proof.i1.iter().enumerate() {
        let r_k = &src_points[k][..a];
        let r_j_d = &src_points[k][a..];
        let vsv = if k < p {
            proof.i2[k].claim(d)?
        } else {
            proof.i3.claim(d)?
        };
        // G closed form (see memwire::twist_stage_verify): lt_mle IS the
        // MLE of the g_table — no O(2^n) materialization.
        let gclaim = x.claim(d)?;
        if gclaim != lt_mle(&x.rho[a..], r_j_d) {
            return Err("I1 G claim ≠ closed form".into());
        }
        let m0_eval = match &params.m0 {
            M0Kind::Regs => twist::m0_regs(r_k, &r_o),
            M0Kind::Ram { log_words } => {
                if iota_seen >= proof.ram0_iota.len() {
                    return Err("Î message missing".into());
                }
                let iota = proof.ram0_iota[iota_seen];
                iota_seen += 1;
                absorb_fld(tr, dom::TWIST, iota);
                mul(ram0_tail(r_k, *log_words), iota)
            }
        };
        let inst = crate::memwire::i1_inst_v(a, d, n, r_k, add(vsv, m0_eval));
        let rho =
            sc_verify_bound(tr, dom::TWIST, &inst, &x.sc).map_err(|e| format!("I1[{k}]: {e}"))?;
        if rho != x.rho {
            return Err("I1 ρ* mismatch".into());
        }
    }
    if iota_seen != proof.ram0_iota.len() {
        return Err("Î message count mismatch".into());
    }

    // IncW bit decompositions: eq-weight check per claim.
    let mut incw_points: Vec<Vec<K>> = vec![proof.i3.rho[a..].to_vec()];
    for x in &proof.i1 {
        incw_points.push(x.rho[a..].to_vec());
    }
    if proof.incw_bits.len() != incw_points.len() {
        return Err("IncW bit-claim count mismatch".into());
    }
    let incw_vals: Vec<K> = {
        let mut v = vec![proof.i3.claim(d + 1)?];
        for x in &proof.i1 {
            v.push(x.claim(d + 1)?);
        }
        v
    };
    for (k, bits) in proof.incw_bits.iter().enumerate() {
        if bits.len() != ELL {
            return Err("IncW bit width".into());
        }
        absorb_flds(tr, dom::TWIST, bits);
        let chk: K = (0..ELL).fold(0, |acc, o| add(acc, mul(eq_weight(&r_o, o), bits[o])));
        if chk != incw_vals[k] {
            return Err("IncW eq-weight check failed".into());
        }
    }

    // Fresh packed claim + packing check.
    let mut fresh_pts = None;
    if let Some((v, bits)) = &proof.fresh {
        let fr_o = challenge_vec(tr, dom::TWIST, ELL);
        let fr_j = challenge_vec(tr, dom::TWIST, n);
        fresh_pts = Some((fr_o, fr_j));
        absorb_fld(tr, dom::TWIST, *v);
        absorb_flds(tr, dom::TWIST, bits);
        if bits.len() != ELL {
            return Err("fresh bit width".into());
        }
        let pack: K = (0..ELL).fold(0, |acc, o| add(acc, mul(pack_weight(o), bits[o])));
        if pack != *v {
            return Err("fresh claim packing check failed".into());
        }
        let compressed: K = (0..ELL).fold(0, |acc, o| {
            add(
                acc,
                mul(eq_weight(&fresh_pts_ref(&fresh_pts).0, o), bits[o]),
            )
        });
        // the claim itself is consumed (discharged) by RouterStore — here we
        // only check that it is pending for that stage.
        let pending = ctx.ledger.entries().iter().any(|e| {
            !e.discharged
                && e.consumer == Stage::RouterStore
                && e.claim.value == fk256(compressed)
                && matches!(e.claim.poly, PolyId::Packed(_))
        });
        if !pending {
            return Err("fresh inc claim not found in ledger".into());
        }
    } else if matches!(params.m0, M0Kind::Ram { .. }) {
        return Err("RAM stage must emit the fresh inc claim".into());
    }

    // ∆⋆, non-emptiness, bit-binding per sequence.
    let nseq = p + 1;
    if proof.onehot.len() != nseq || proof.nonempty.len() != nseq || proof.bitbind.len() != nseq {
        return Err("sequence count mismatch".into());
    }
    // per sequence: ∆⋆ components, non-emptiness components, bit-binding
    // (mirrors the prove order exactly).
    for si in 0..nseq {
        if proof.onehot[si].len() != d || proof.nonempty[si].len() != d {
            return Err("∆⋆/nonempty component count".into());
        }
        for oh in &proof.onehot[si] {
            onehot_verify(tr, w, n, oh).map_err(|e| format!("∆⋆[{si}]: {e}"))?;
        }
        for ne in &proof.nonempty[si] {
            nonempty_verify(tr, w, n, ne).map_err(|e| format!("nonempty[{si}]: {e}"))?;
        }
        bitbind_verify(tr, d, a, n, &proof.bitbind[si])
            .map_err(|e| format!("bitbind[{si}]: {e}"))?;
    }
    Ok(fresh_pts)
}

// ─── twist state stage (v2.1 state tape) ─────────────────────────────────────

pub const STATE_HALTED_BIT: usize = 32;
pub const STATE_RETIRED_SHIFT: usize = 33;
pub const STATE_RETIRED_BITS: usize = 24;

pub fn pack_state(micro_pc: u32, halted: bool, retired: u32) -> u64 {
    (micro_pc as u64 & 0xffff_ffff)
        | ((halted as u64) << STATE_HALTED_BIT)
        | ((retired as u64) << STATE_RETIRED_SHIFT)
}

pub fn state_halted(s: u64) -> bool {
    (s >> STATE_HALTED_BIT) & 1 == 1
}

pub fn state_retired(s: u64) -> u64 {
    (s >> STATE_RETIRED_SHIFT) & ((1u64 << STATE_RETIRED_BITS) - 1)
}

#[derive(Clone)]
pub struct TwistStateProof {
    pub final_state: u64,
    pub inc_bits: Vec<K>,
    pub sc: BoundSc,
}

impl TwistStateProof {
    pub fn messages(&self) -> Vec<K> {
        let mut v = vec![self.final_state as K];
        v.extend(self.inc_bits.clone());
        v.extend(sc_msgs(&self.sc.sc));
        v
    }
    pub fn n_messages(&self) -> usize {
        self.messages().len()
    }
    pub fn flip_message(&mut self, i: usize) -> bool {
        if i == 0 {
            self.final_state ^= 1;
            return true;
        }
        let mut msgs: Vec<&mut K> = Vec::new();
        msgs.extend(self.inc_bits.iter_mut());
        bound_msgs_mut(&mut self.sc, &mut msgs);
        let j = i - 1;
        if j >= msgs.len() {
            return false;
        }
        *msgs[j] = add(*msgs[j], 1);
        true
    }
}

/// Prove the all-cycles prefix-XOR final binding on inc.state plus the
/// packed-bit decomposition. Order: absorb (m0, final) · sum-check (claim =
/// pack(final) ⊕ pack(m0), verifier-side) · 64 bit claims.
pub fn twist_state_prove(
    tr: &mut Transcript,
    wit: &StateTapeWitness,
    ctx: &mut StageCtx,
) -> TwistStateProof {
    let n = wit.n;
    tr.absorb_bytes(dom::TWIST, &wit.m0.to_le_bytes());
    let final_state = wit.final_state();
    tr.absorb_bytes(dom::TWIST, &final_state.to_le_bytes());
    let incs_k: Vec<K> = wit.incs().iter().map(|&v| v as K).collect();
    let claim = add(final_state as K, wit.m0 as K);
    let inst = SumcheckInstance {
        num_vars: n,
        claim,
        products: vec![Product {
            factors: vec![Factor::Table(TableFactor::span(0, 0, n, incs_k.clone()))],
        }],
    };
    let sc = sc_prove_bound(tr, dom::TWIST, &inst);
    let raw = wit.incs();
    let mut inc_bits = Vec::with_capacity(ELL);
    for o in 0..ELL {
        let col: Vec<K> = (0..(1usize << n))
            .map(|j| ((raw[j] >> o) & 1) as u128)
            .collect();
        inc_bits.push(eval_mle(&col, &sc.rho));
    }
    absorb_flds(tr, dom::TWIST, &inc_bits);
    let pack: K = (0..ELL).fold(0, |acc, o| add(acc, mul(pack_weight(o), inc_bits[o])));
    assert_eq!(pack, sc.claim(0).unwrap(), "state inc packing check");
    push_inc_bits(ctx, &raw, &inc_bits, &sc.rho, Stage::TwistState);
    TwistStateProof {
        final_state,
        inc_bits,
        sc,
    }
}

pub fn twist_state_verify(
    tr: &mut Transcript,
    n: usize,
    m0: u64,
    cycles: u64,
    proof: &TwistStateProof,
    _ctx: &mut StageCtx,
) -> Result<(), String> {
    tr.absorb_bytes(dom::TWIST, &m0.to_le_bytes());
    tr.absorb_bytes(dom::TWIST, &proof.final_state.to_le_bytes());
    if !state_halted(proof.final_state) {
        return Err("final state not halted".into());
    }
    if state_retired(proof.final_state) > cycles {
        return Err("retired exceeds --cycles".into());
    }
    let claim = add(proof.final_state as K, m0 as K);
    let inst = SumcheckInstance {
        num_vars: n,
        claim,
        products: vec![Product {
            factors: vec![Factor::Table(TableFactor::span(
                0,
                0,
                n,
                vec![0u128; 1 << n],
            ))],
        }],
    };
    let rho = sc_verify_bound(tr, dom::TWIST, &inst, &proof.sc.sc)?;
    if rho != proof.sc.rho {
        return Err("state ρ* mismatch".into());
    }
    if proof.inc_bits.len() != ELL {
        return Err("state inc bit width".into());
    }
    absorb_flds(tr, dom::TWIST, &proof.inc_bits);
    let pack: K = (0..ELL).fold(0, |acc, o| add(acc, mul(pack_weight(o), proof.inc_bits[o])));
    if pack != proof.sc.claim(0)? {
        return Err("state inc packing check failed".into());
    }
    Ok(())
}

// ─── router shift stage ──────────────────────────────────────────────────────

#[derive(Clone)]
pub struct RouterShiftProof {
    pub claim: K,
    pub sc: BoundSc,
}

impl RouterShiftProof {
    pub fn messages(&self) -> Vec<K> {
        let mut v = vec![self.claim];
        v.extend(sc_msgs(&self.sc.sc));
        v
    }
    pub fn n_messages(&self) -> usize {
        self.messages().len()
    }
}

impl RouterShiftProof {
    pub fn flip_message(&mut self, i: usize) -> bool {
        let mut msgs: Vec<&mut K> = vec![&mut self.claim];
        bound_msgs_mut(&mut self.sc, &mut msgs);
        if i >= msgs.len() {
            return false;
        }
        *msgs[i] = add(*msgs[i], 1);
        true
    }
}

/// Prove side. Order: draw (r_o, r_j) · absorb êY · routing sum-check (factors
/// X/Qlo/Qhi windows ∪ j, public R̂sh). R̂sh claim checked in verify against
/// the public table. Outputs: X → store_copy-style segment, Qlo/Qhi → Shout.
pub fn router_shift_prove(
    tr: &mut Transcript,
    wit: &router::ShiftRouterWitness,
    n: usize,
    ctx: &mut StageCtx,
) -> RouterShiftProof {
    let r_o = challenge_vec(tr, dom::ROUTER, router::SH_O);
    let r_j = challenge_vec(tr, dom::ROUTER, n);
    let (x, qlo, qhi, y) = router::shift_tables(wit, n);
    let mut yt = vec![0u128; 1 << (router::SH_O + n)];
    for j in 0..(1usize << n) {
        for o in 0..64usize {
            yt[(j << router::SH_O) | o] = ((y[j] >> o) & 1) as u128;
        }
    }
    let mut pt = r_o.clone();
    pt.extend(r_j.iter().copied());
    let claim = eval_mle(&yt, &pt);
    absorb_fld(tr, dom::ROUTER, claim);
    ctx.record(
        PolyId::Segment(SEG_SHIFT_OUT),
        &pt,
        claim,
        Stage::VirtualSpartan,
        Stage::RouterShift,
    );

    let js = 21;
    let inst = SumcheckInstance {
        num_vars: js + n,
        claim,
        products: vec![Product {
            factors: vec![
                Factor::Eq {
                    tau: r_o.clone(),
                    first_var: 0,
                },
                Factor::Eq {
                    tau: r_j.clone(),
                    first_var: js,
                },
                Factor::Table(TableFactor {
                    id: 0,
                    vars: (14..14 + router::SH_U).chain(js..js + n).collect(),
                    vals: x.clone(),
                }),
                Factor::Table(TableFactor {
                    id: 1,
                    vars: (6..6 + router::SH_HLO).chain(js..js + n).collect(),
                    vals: qlo.clone(),
                }),
                Factor::Table(TableFactor {
                    id: 2,
                    vars: (8..8 + router::SH_HHI).chain(js..js + n).collect(),
                    vals: qhi.clone(),
                }),
                Factor::Table(TableFactor::span(
                    3,
                    0,
                    router::SH_O + router::SH_HLO + router::SH_HHI + router::SH_U,
                    router::rsh_table().to_vec(),
                )),
            ],
        }],
    };
    let sc = sc_prove_bound(tr, dom::ROUTER, &inst);

    // Ledger + components: X (bit table) → segment; Qlo/Qhi → Shout.
    let rho = &sc.rho;
    let mut xpt = rho[14..21].to_vec();
    xpt.extend(rho[js..].iter().copied());
    let xv = sc.claim(0).unwrap();
    ctx.push_g(PolyId::Segment(SEG_STORE_COPY_X), bits_of(&x), &xpt, xv);
    ctx.record(
        PolyId::Segment(SEG_STORE_COPY_X),
        &xpt,
        xv,
        Stage::RouterShift,
        Stage::Mosaic,
    );
    for (id, _table, range) in [(1usize, &qlo, 6..8), (2usize, &qhi, 8..14)] {
        let val = sc.claim(id).unwrap();
        let poly = PolyId::MosaicG(ctx.ids.next_virt);
        ctx.ids.next_virt += 1;
        let mut qpt = rho[range].to_vec();
        qpt.extend(rho[js..].iter().copied());
        // selector tables are Shout-bound (absorbed there; production proves
        // them via Shout over the selector ROM columns) — no G component.
        ctx.record(poly, &qpt, val, Stage::RouterShift, Stage::Shout);
    }
    RouterShiftProof { claim, sc }
}

pub fn router_shift_verify(
    tr: &mut Transcript,
    n: usize,
    proof: &RouterShiftProof,
    ctx: &mut StageCtx,
) -> Result<(), String> {
    let r_o = challenge_vec(tr, dom::ROUTER, router::SH_O);
    let r_j = challenge_vec(tr, dom::ROUTER, n);
    let mut pt = r_o.clone();
    pt.extend(r_j.iter().copied());
    absorb_fld(tr, dom::ROUTER, proof.claim);
    if !ctx.discharge_matching(
        Stage::RouterShift,
        PolyId::Segment(SEG_SHIFT_OUT),
        proof.claim,
    ) {
        return Err("êY prior claim not found".into());
    }
    let js = 21;
    // structure-only factor table; the public claim is checked via the
    // sparse closed form (eval_rsh_public).
    let rsh = vec![0u128; 1 << 21];
    let inst = SumcheckInstance {
        num_vars: js + n,
        claim: proof.claim,
        products: vec![Product {
            factors: vec![
                Factor::Eq {
                    tau: r_o,
                    first_var: 0,
                },
                Factor::Eq {
                    tau: r_j,
                    first_var: js,
                },
                Factor::Table(TableFactor {
                    id: 0,
                    vars: (14..14 + router::SH_U).chain(js..js + n).collect(),
                    vals: vec![0u128; 1 << (router::SH_U + n)],
                }),
                Factor::Table(TableFactor {
                    id: 1,
                    vars: (6..6 + router::SH_HLO).chain(js..js + n).collect(),
                    vals: vec![0u128; 1 << (router::SH_HLO + n)],
                }),
                Factor::Table(TableFactor {
                    id: 2,
                    vars: (8..8 + router::SH_HHI).chain(js..js + n).collect(),
                    vals: vec![0u128; 1 << (router::SH_HHI + n)],
                }),
                Factor::Table(TableFactor::span(3, 0, 21, rsh.clone())),
            ],
        }],
    };
    let rho = sc_verify_bound(tr, dom::ROUTER, &inst, &proof.sc.sc)?;
    if rho != proof.sc.rho {
        return Err("shift ρ* mismatch".into());
    }
    let rsh_claim = proof.sc.claim(3)?;
    if rsh_claim != eval_rsh_public(&rho[..21]) {
        return Err("R̂sh claim ≠ public table".into());
    }
    Ok(())
}

/// Rsh at a general 21-var point from the sparse support list
/// (index = o | h_lo<<6 | h_hi<<8 | u<<14): O(|support|) eq weights instead
/// of a 2^21 dense-table evaluation (the verifier never touches the table).
pub fn eval_rsh_public(pt: &[K]) -> K {
    assert_eq!(pt.len(), 21);
    let mut acc: K = 0;
    for (idx, one) in router::rsh_support() {
        if one == 1 {
            let mut e: K = 1;
            for t in 0..21 {
                e = mul(e, add(add(1, pt[t]), ((idx >> t) & 1) as u128));
            }
            acc = add(acc, e);
        }
    }
    acc
}

// ─── router store stage ──────────────────────────────────────────────────────

#[derive(Clone)]
pub struct RouterStoreProof {
    pub sc: BoundSc,
    /// LB_t(ρ*_j): the direct lowbits-segment claims.
    pub lb: [K; router::ST_A],
}

impl RouterStoreProof {
    pub fn messages(&self) -> Vec<K> {
        let mut v = self.lb.to_vec();
        v.extend(sc_msgs(&self.sc.sc));
        v
    }
    pub fn n_messages(&self) -> usize {
        self.messages().len()
    }
}

impl RouterStoreProof {
    pub fn flip_message(&mut self, i: usize) -> bool {
        let mut msgs: Vec<&mut K> = Vec::new();
        msgs.extend(self.lb.iter_mut());
        bound_msgs_mut(&mut self.sc, &mut msgs);
        if i >= msgs.len() {
            return false;
        }
        *msgs[i] = add(*msgs[i], 1);
        true
    }
}

/// Prove side. The claim (the fresh inc.ram claim Σ w_o b_o) is derived from
/// the TwistRam messages — not re-absorbed. Order: sum-check · absorb LB_t ·
/// eq-binding identity checks. Outputs: store_copy X, selector (→Shout),
/// lowbits (×3, direct).
pub fn router_store_prove(
    tr: &mut Transcript,
    wit: &router::StoreRouterWitness,
    r_o: &[K],
    r_j: &[K],
    n: usize,
    ctx: &mut StageCtx,
) -> RouterStoreProof {
    let (x, q) = router::store_tables(wit, n);
    let wts = twist::word_weights(r_o);
    let mut inc = vec![0u128; 1 << n];
    for j in 0..(1usize << n) {
        let v = router::store_inc(wit, j);
        let mut cw: K = 0;
        for o in 0..64usize {
            if (v >> o) & 1 == 1 {
                cw = add(cw, wts[o]);
            }
        }
        inc[j] = cw;
    }
    let claim = eval_mle(&inc, &r_j);
    let js = router::ST_H + router::ST_U + router::ST_A;
    let rc = router::rst_compressed_public(r_o);
    let mut fs: Vec<Factor> = vec![
        Factor::Eq {
            tau: r_j.to_vec(),
            first_var: js,
        },
        Factor::Table(TableFactor {
            id: 0,
            vars: (router::ST_H..router::ST_H + router::ST_U)
                .chain(js..js + n)
                .collect(),
            vals: x.clone(),
        }),
        Factor::Table(TableFactor {
            id: 1,
            vars: (0..router::ST_H).chain(js..js + n).collect(),
            vals: q.clone(),
        }),
        Factor::Table(TableFactor::span(2, 0, js, rc)),
    ];
    for t in 0..router::ST_A {
        let mut et = vec![0u128; 1 << (1 + n)];
        for j in 0..(1usize << n) {
            for b in 0..2usize {
                et[(j << 1) | b] = add(add(1, b as u128), wit.lowbits[j][t] as u128);
            }
        }
        fs.push(Factor::Table(TableFactor {
            id: 3 + t,
            vars: [router::ST_H + router::ST_U + t]
                .into_iter()
                .chain(js..js + n)
                .collect(),
            vals: et,
        }));
    }
    let inst = SumcheckInstance {
        num_vars: js + n,
        claim,
        products: vec![Product { factors: fs }],
    };
    let sc = sc_prove_bound(tr, dom::ROUTER, &inst);
    let rho = &sc.rho;
    let mut lb = [0u128; router::ST_A];
    for t in 0..router::ST_A {
        let col: Vec<K> = (0..(1usize << n))
            .map(|j| wit.lowbits[j][t] as u128)
            .collect();
        lb[t] = eval_mle(&col, &rho[js..]);
    }
    absorb_flds(tr, dom::ROUTER, &lb);
    for t in 0..router::ST_A {
        let expected = add(add(1, rho[router::ST_H + router::ST_U + t]), lb[t]);
        assert_eq!(sc.claim(3 + t).unwrap(), expected, "lowbits eq-binding");
    }

    // Ledger + components.
    let mut xpt = rho[router::ST_H..router::ST_H + router::ST_U].to_vec();
    xpt.extend(rho[js..].iter().copied());
    let xv = sc.claim(0).unwrap();
    ctx.push_g(PolyId::Segment(SEG_STORE_COPY), bits_of(&x), &xpt, xv);
    ctx.record(
        PolyId::Segment(SEG_STORE_COPY),
        &xpt,
        xv,
        Stage::RouterStore,
        Stage::Mosaic,
    );
    let qv = sc.claim(1).unwrap();
    let mut qpt = rho[..router::ST_H].to_vec();
    qpt.extend(rho[js..].iter().copied());
    let vpoly = PolyId::MosaicG(ctx.ids.next_virt);
    ctx.ids.next_virt += 1;
    // selector claim: Shout-bound, no G component (see router_shift_prove).
    ctx.record(vpoly, &qpt, qv, Stage::RouterStore, Stage::Shout);
    for (t, &l) in lb.iter().enumerate() {
        let col: Vec<u8> = wit.lowbits.iter().map(|w| w[t]).collect();
        let poly = PolyId::Segment(SEG_LOWBITS);
        ctx.push_g(poly, col, &rho[js..], l);
        ctx.record(poly, &rho[js..], l, Stage::RouterStore, Stage::Mosaic);
    }
    RouterStoreProof { sc, lb }
}

pub fn router_store_verify(
    tr: &mut Transcript,
    r_o: &[K],
    r_j: &[K],
    n: usize,
    fresh_claim: K,
    proof: &RouterStoreProof,
    ctx: &mut StageCtx,
) -> Result<(), String> {
    let js = router::ST_H + router::ST_U + router::ST_A;
    let rc = router::rst_compressed_public(r_o);
    let mut fs: Vec<Factor> = vec![
        Factor::Eq {
            tau: r_j.to_vec(),
            first_var: js,
        },
        Factor::Table(TableFactor {
            id: 0,
            vars: (router::ST_H..router::ST_H + router::ST_U)
                .chain(js..js + n)
                .collect(),
            vals: vec![0u128; 1 << (router::ST_U + n)],
        }),
        Factor::Table(TableFactor {
            id: 1,
            vars: (0..router::ST_H).chain(js..js + n).collect(),
            vals: vec![0u128; 1 << (router::ST_H + n)],
        }),
        Factor::Table(TableFactor::span(2, 0, js, rc.clone())),
    ];
    for t in 0..router::ST_A {
        fs.push(Factor::Table(TableFactor {
            id: 3 + t,
            vars: [router::ST_H + router::ST_U + t]
                .into_iter()
                .chain(js..js + n)
                .collect(),
            vals: vec![0u128; 1 << (1 + n)],
        }));
    }
    let inst = SumcheckInstance {
        num_vars: js + n,
        claim: fresh_claim,
        products: vec![Product { factors: fs }],
    };
    let rho = sc_verify_bound(tr, dom::ROUTER, &inst, &proof.sc.sc)?;
    if rho != proof.sc.rho {
        return Err("store ρ* mismatch".into());
    }
    let rc_claim = proof.sc.claim(2)?;
    if rc_claim != eval_mle(&rc, &rho[..js]) {
        return Err("R̂c claim ≠ public table".into());
    }
    absorb_flds(tr, dom::ROUTER, &proof.lb);
    for t in 0..router::ST_A {
        let expected = add(add(1, rho[router::ST_H + router::ST_U + t]), proof.lb[t]);
        if proof.sc.claim(3 + t)? != expected {
            return Err("lowbits eq-binding failed".into());
        }
    }
    let found = ctx.ledger.entries().iter().position(|e| {
        !e.discharged
            && e.consumer == Stage::RouterStore
            && e.claim.value == fk256(fresh_claim)
            && matches!(e.claim.poly, PolyId::Packed(_))
    });
    match found {
        Some(i) => ctx.ledger.discharge(i),
        None => return Err("fresh inc claim not found for store stage".into()),
    }
    Ok(())
}

// ─── shout stage ─────────────────────────────────────────────────────────────

pub struct ShoutStageProof {
    pub claims: shout::ShoutClaims,
    pub alpha0: K,
    pub alpha: Vec<K>,
    pub gamma: Vec<K>,
    pub sc: BoundSc,
    /// ROM-column claims at ρ*_addr (decomposing the Φ̂ claim).
    pub rom_cols: Vec<K>,
}

impl ShoutStageProof {
    pub fn messages(&self) -> Vec<K> {
        let mut v = self.claims.bits.clone();
        v.extend(self.claims.values.clone());
        v.push(self.alpha0);
        v.extend(self.alpha.clone());
        v.extend(self.gamma.clone());
        v.extend(sc_msgs(&self.sc.sc));
        v.extend(self.rom_cols.clone());
        v
    }
    pub fn n_messages(&self) -> usize {
        self.messages().len()
    }
    pub fn flip_message(&mut self, i: usize) -> bool {
        let mut msgs: Vec<&mut K> = Vec::new();
        msgs.extend(self.claims.bits.iter_mut());
        msgs.extend(self.claims.values.iter_mut());
        msgs.push(&mut self.alpha0);
        msgs.extend(self.alpha.iter_mut());
        msgs.extend(self.gamma.iter_mut());
        bound_msgs_mut(&mut self.sc, &mut msgs);
        msgs.extend(self.rom_cols.iter_mut());
        if i >= msgs.len() {
            return false;
        }
        *msgs[i] = add(*msgs[i], 1);
        true
    }
}

fn nonzero_fld(tr: &mut Transcript, d: u32) -> K {
    loop {
        let x = challenge_fld(tr, d);
        if x != 0 {
            return x;
        }
    }
}

/// Absorb every outstanding consumer=Shout claim (index/selector claims from
/// the twist/router stages) into the transcript and discharge it. Production
/// proves those by additional Shout instances over the selector columns; the
/// absorb binds them end-to-end meanwhile (Q2 in questions.md).
fn absorb_outstanding_shout(tr: &mut Transcript, ctx: &mut StageCtx) {
    for (_, _, v) in ctx.claims_for(Stage::Shout) {
        absorb_fld(tr, dom::SHOUT, v);
    }
    ctx.discharge_all_for(Stage::Shout);
}

/// Prove side. Order: absorb outstanding Shout-bound claims · draw rc ·
/// absorb (bit, value) claims · draw α0, α, γ · bytecode sum-check · absorb
/// the c ROM-column claims + Φ̂ combination check.
pub fn shout_stage_prove(
    tr: &mut Transcript,
    rom: &[Vec<K>],
    comps: &[Component],
    n: usize,
    col_bits: usize,
    ctx: &mut StageCtx,
) -> ShoutStageProof {
    let a = rom[0].len().trailing_zeros() as usize;
    let d = comps.len();
    assert_eq!(a % d, 0);
    let w = a / d;
    let c = rom.len();
    absorb_outstanding_shout(tr, ctx);
    let rc = challenge_vec(tr, dom::SHOUT, n);
    let addrs = fetch_addrs(comps, w, n);
    let claims = shout::true_claims(rom, &addrs, a, n, &rc);
    absorb_flds(tr, dom::SHOUT, &claims.bits);
    absorb_flds(tr, dom::SHOUT, &claims.values);
    let alpha0 = nonzero_fld(tr, dom::SHOUT);
    let alpha = challenge_vec(tr, dom::SHOUT, a);
    let gamma = challenge_vec(tr, dom::SHOUT, c);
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
    let mut claim: K = alpha0;
    for t in 0..a {
        claim = add(claim, mul(alpha[t], claims.bits[t]));
    }
    for h in 0..c {
        claim = add(claim, mul(gamma[h], claims.values[h]));
    }
    let mut fs = vec![Factor::Eq {
        tau: rc,
        first_var: a,
    }];
    fs.extend(comp_table_factors(comps, a, n, 0));
    fs.push(Factor::Table(TableFactor::span(d, 0, a, phi)));
    let inst = SumcheckInstance {
        num_vars: a + n,
        claim,
        products: vec![Product { factors: fs }],
    };
    let sc = sc_prove_bound(tr, dom::SHOUT, &inst);
    let addr_pt = sc.rho[..a].to_vec();
    let mut rom_cols = Vec::with_capacity(c);
    for col in rom {
        rom_cols.push(eval_mle(col, &addr_pt));
    }
    absorb_flds(tr, dom::SHOUT, &rom_cols);
    let mut want: K = alpha0;
    for t in 0..a {
        want = add(want, mul(alpha[t], addr_pt[t]));
    }
    for (h, &rcv) in rom_cols.iter().enumerate() {
        want = add(want, mul(gamma[h], rcv));
    }
    assert_eq!(sc.claim(d).unwrap(), want, "Φ̂ combination check");

    // Ledger + components: comps → Aux(oh.pc); ROM cols → Rom(col).
    for (i, comp) in comps.iter().enumerate() {
        push_component_claim(
            ctx,
            comp,
            &comp_points(&sc.rho, i, w, a),
            sc.claim(i).unwrap(),
            Stage::Shout,
        );
    }
    // ROM claims: the statement point is (ρ*_addr || column-selector bits)
    // over the committed concatenation of c K-valued columns (Q3 layout).
    for (h, &rcv) in rom_cols.iter().enumerate() {
        let mut pt = addr_pt.clone();
        for b in 0..col_bits {
            pt.push(((h >> b) & 1) as u128);
        }
        ctx.record(PolyId::Rom(h as u32), &pt, rcv, Stage::Shout, Stage::Mosaic);
    }
    ShoutStageProof {
        claims,
        alpha0,
        alpha,
        gamma,
        sc,
        rom_cols,
    }
}

fn fetch_addrs(comps: &[Component], w: usize, n: usize) -> Vec<usize> {
    let comp = &comps[0];
    let mut addrs = vec![0usize; 1 << n];
    for j in 0..(1usize << n) {
        for u in 0..(1usize << w) {
            if comp[(j << w) | u] == 1 {
                addrs[j] = u;
            }
        }
    }
    addrs
}

pub fn shout_stage_verify(
    tr: &mut Transcript,
    rom_cols_count: usize,
    a: usize,
    d: usize,
    n: usize,
    proof: &ShoutStageProof,
    ctx: &mut StageCtx,
) -> Result<(), String> {
    let c = rom_cols_count;
    absorb_outstanding_shout(tr, ctx);
    let rc = challenge_vec(tr, dom::SHOUT, n);
    if proof.claims.bits.len() != a || proof.claims.values.len() != c {
        return Err("shout claim shape".into());
    }
    absorb_flds(tr, dom::SHOUT, &proof.claims.bits);
    absorb_flds(tr, dom::SHOUT, &proof.claims.values);
    let alpha0 = nonzero_fld(tr, dom::SHOUT);
    let alpha = challenge_vec(tr, dom::SHOUT, a);
    let gamma = challenge_vec(tr, dom::SHOUT, c);
    if alpha0 != proof.alpha0 || alpha != proof.alpha || gamma != proof.gamma {
        return Err("shout challenge mismatch".into());
    }
    let mut claim: K = alpha0;
    for t in 0..a {
        claim = add(claim, mul(alpha[t], proof.claims.bits[t]));
    }
    for h in 0..c {
        claim = add(claim, mul(gamma[h], proof.claims.values[h]));
    }
    let mut fs = vec![Factor::Eq {
        tau: rc,
        first_var: a,
    }];
    for i in 0..d {
        fs.push(Factor::Table(TableFactor::span(
            i,
            0,
            a + n,
            vec![0u128; 1 << (a + n)],
        )));
    }
    fs.push(Factor::Table(TableFactor::span(
        d,
        0,
        a,
        vec![0u128; 1 << a],
    )));
    let inst = SumcheckInstance {
        num_vars: a + n,
        claim,
        products: vec![Product { factors: fs }],
    };
    let rho = sc_verify_bound(tr, dom::SHOUT, &inst, &proof.sc.sc)?;
    if rho != proof.sc.rho {
        return Err("shout ρ* mismatch".into());
    }
    let addr_pt = rho[..a].to_vec();
    if proof.rom_cols.len() != c {
        return Err("ROM column claim count".into());
    }
    absorb_flds(tr, dom::SHOUT, &proof.rom_cols);
    let mut want: K = alpha0;
    for t in 0..a {
        want = add(want, mul(alpha[t], addr_pt[t]));
    }
    for (h, &rcv) in proof.rom_cols.iter().enumerate() {
        want = add(want, mul(gamma[h], rcv));
    }
    if proof.sc.claim(d)? != want {
        return Err("Φ̂ combination check failed".into());
    }
    Ok(())
}

// ─── mosaic stage ────────────────────────────────────────────────────────────

use mpcs::commit::{commit, LigeritoParams};
use mpcs::evalarg::{verify as eval_verify, LigeritoProof, LigeritoProver};
use mpcs::mosaic::{self, MosaicLayout};
use mpcs::ringswitch::{check_ringswitch, pack_bits, prove_ringswitch_with_eval, RingSwitchProof};

/// P_G needs ≥ 2^6 K-elements for the Ligerito eval-arg: l ≥ 13, and the
/// layout must fit Σ 2^{l_i} ≤ 2^l.
const MOSAIC_MIN_L: usize = 13;

fn mosaic_log_len(log_lens: &[usize]) -> usize {
    let total: u128 = log_lens.iter().map(|&li| 1u128 << li).sum();
    let need = usize::try_from(128 - total.leading_zeros()).unwrap_or(63);
    log_lens
        .iter()
        .copied()
        .max()
        .unwrap_or(0)
        .max(MOSAIC_MIN_L)
        .max(need)
}

#[derive(Clone)]
pub struct MosaicStageProof {
    /// Component statements in registry order (cross-checked vs the ledger).
    pub comp_points: Vec<Vec<K>>,
    pub comp_values: Vec<K>,
    pub batch: mosaic::BatchOutput,
    pub rs: RingSwitchProof,
    pub eval_g: LigeritoProof,
    /// ROM openings: (statement point, value, eval-arg) per ROM column claim.
    pub eval_rom: Vec<(Vec<K>, K, LigeritoProof)>,
    /// RAM0 openings: (statement point, value, eval-arg) per Î claim.
    pub eval_ram0: Vec<(Vec<K>, K, LigeritoProof)>,
}

impl MosaicStageProof {
    pub fn messages(&self) -> Vec<K> {
        let mut v = Vec::new();
        for p in &self.comp_points {
            v.extend(p.clone());
        }
        v.extend(self.comp_values.clone());
        for m in &self.batch.round_msgs {
            v.extend(m.iter().flat_map(|&x| f256_words(x)));
        }
        v.extend(f256_words(self.batch.v_G));
        v.extend(self.rs.s.iter().flat_map(|&x| f256_words(x)));
        for r in &self.rs.rounds {
            v.extend(r.iter().flat_map(|&x| f256_words(x)));
        }
        v.extend(f256_words(self.rs.final_value));
        v.extend(
            self.eval_g
                .rounds
                .iter()
                .flat_map(|r| r.iter().flat_map(|&x| f256_words(x))),
        );
        v.extend(f256_words(self.eval_g.w));
        for (pt, val, _) in &self.eval_rom {
            v.extend(pt.clone());
            v.push(*val);
        }
        for (pt, val, _) in &self.eval_ram0 {
            v.extend(pt.clone());
            v.push(*val);
        }
        v
    }
    pub fn n_messages(&self) -> usize {
        self.messages().len()
    }
    pub fn flip_message(&mut self, i: usize) -> bool {
        // Segment layout: header fields, then per-opening (point..., value).
        let mut segs: Vec<(usize, usize)> = Vec::new(); // (pt len, 1 value) pairs
        for p in &self.comp_points {
            segs.push((p.len(), 0));
        }
        segs.push((0, 1)); // comp_values block start marker
        let mut count = 0usize;
        // comp_points then comp_values
        for p in &self.comp_points {
            count += p.len();
        }
        count += self.comp_values.len();
        count += (self.batch.round_msgs.len() * 3 + 1) * 2;
        count += (self.rs.s.len() + self.rs.rounds.len() * 3 + 1) * 2;
        count += (self.eval_g.rounds.len() * 3 + 1) * 2;
        let mut open_offs: Vec<usize> = Vec::new();
        for (pt, _, _) in self.eval_rom.iter().chain(self.eval_ram0.iter()) {
            open_offs.push(count);
            count += pt.len() + 1;
        }
        if i >= count {
            return false;
        }
        let mut idx = i;
        for (p_i, p) in self.comp_points.iter_mut().enumerate() {
            let _ = p_i;
            if idx < p.len() {
                p[idx] = add(p[idx], 1);
                return true;
            }
            idx -= p.len();
        }
        if idx < self.comp_values.len() {
            let c = &mut self.comp_values[idx];
            *c = add(*c, 1);
            return true;
        }
        idx -= self.comp_values.len();
        {
            let n = (self.batch.round_msgs.len() * 3 + 1) * 2;
            if idx < n {
                if idx / 2 == self.batch.round_msgs.len() * 3 {
                    flip_f256_limb(&mut self.batch.v_G, idx);
                } else {
                    let flat = idx / 2;
                    flip_f256_limb(&mut self.batch.round_msgs[flat / 3][flat % 3], idx);
                }
                return true;
            }
            idx -= n;
        }
        {
            let base = self.rs.s.len() * 2;
            let nrs = base + (self.rs.rounds.len() * 3 + 1) * 2;
            if idx < nrs {
                if idx < base {
                    flip_f256_limb(&mut self.rs.s[idx / 2], idx);
                } else {
                    let j = idx - base;
                    if j / 2 == self.rs.rounds.len() * 3 {
                        flip_f256_limb(&mut self.rs.final_value, idx);
                    } else {
                        let flat = j / 2;
                        flip_f256_limb(&mut self.rs.rounds[flat / 3][flat % 3], idx);
                    }
                }
                return true;
            }
            idx -= nrs;
        }
        {
            let neg = (self.eval_g.rounds.len() * 3 + 1) * 2;
            if idx < neg {
                if idx / 2 == self.eval_g.rounds.len() * 3 {
                    flip_f256_limb(&mut self.eval_g.w, idx);
                } else {
                    let flat = idx / 2;
                    flip_f256_limb(&mut self.eval_g.rounds[flat / 3][flat % 3], idx);
                }
                return true;
            }
            idx -= neg;
        }
        for (k, off) in open_offs.iter().enumerate() {
            let _ = off;
            let total_open = self.eval_rom.len() + self.eval_ram0.len();
            let _ = total_open;
            let rom_len = self.eval_rom.len();
            let (pt, val) = if k < rom_len {
                let (pt, val, _) = &mut self.eval_rom[k];
                (pt, val)
            } else {
                let (pt, val, _) = &mut self.eval_ram0[k - rom_len];
                (pt, val)
            };
            if idx < pt.len() {
                pt[idx] = add(pt[idx], 1);
                return true;
            }
            if idx == pt.len() {
                *val = add(*val, 1);
                return true;
            }
            idx -= pt.len() + 1;
        }
        false
    }
}

/// Verifier-side public inputs: preprocess commitments + params.
pub struct MosaicPublic {
    pub rom_params: LigeritoParams,
    pub cm_rom: [u8; 32],
    pub ram0_params: LigeritoParams,
    pub cm_ram0: [u8; 32],
    /// committed table log-len (for statement padding).
    pub rom_log_len: usize,
    pub ram0_log_len: usize,
}

/// Prover-side committed tables backing [`MosaicPublic`].
pub struct MosaicProverTables {
    pub rom: Vec<FK>,
    pub ram0: Vec<FK>,
}
// ─── OWT: the OUTPUT-WINDOW TELESCOPE ([repr stage 2], page 05) ──────────────
//
// The paper has NO output tape (§5.1 l.1288-1293 + Remark 4: outputs bind
// as public data at the boundary via an extra sum-check over the instance
// coordinates): ECALL-3 emissions are byte-granular sub-word stores into
// the machine-reserved output window of the RAM instance (the store Router
// places the lanes per §5.4, "commits to no additional polynomials"), and
// THIS stage binds the window's final content to the PUBLIC output `out`:
//
//   v* = Σ_j eq(rho_j, j) · Π_{c<RAM_D} comp_c(σ_c, j) · IncW(j)
//
// with ρ27 = [rho_k(17) ‖ 0…01] the window-word point (rho_k drawn over
// the window's 2^17 words; the high address bits are the base OUTW = 2^26),
// σ_c = ρ27's 3-bit slices, comp_c the TwistRam WRITE-sequence one-hot
// components (the factor column eq3(σ_c, compval_c(j)); the one-hot lift
// makes the factor's final a DIRECT claim on the committed comp table at
// [σ_c ‖ rho_j]), IncW the packed write increment. The fixed high slices
// zero every non-window write's factor product, so the honest summand
// lives exactly on the emissions' stores. The claim:
//
//   v* = fold(out')(rho_k) ⊕ eq(rho_k, wl) · H*
//
// with out' = out zero-padded to the window (the verifier folds it), wl =
// (|out|−1) >> 3, and H* the final pending word — the last emission's
// overflow, never stored; prover-claimed, validated by this equation (a
// wrong H* shifts v* off what the committed increments sum to). EXACT:
// append-only disjoint lanes ⇒ XOR = concatenation inside the increments
// (the retired tape's own argument, MMEM §2.3), and the random rho_k makes
// the bind position-exact — misplaced, duplicated or permuted bytes all
// break it, which subsumes the retired scan link's duty (page 05 §2).

/// The output window's word base in the RAM word space (bit 26; the window
/// [OUTW, OUTW + 2^17) holds 1 MiB of bytes = OUTPUT_CAP).
pub const OUTW: usize = 1 << 26;
/// log2 of the window's word count.
pub const OUTW_LOG: usize = 17;

/// wl — the last output word index (no H-term for the empty output).
fn owt_last_word(out_len: usize) -> Option<usize> {
    out_len.checked_sub(1).map(|i| i >> 3)
}

/// The verifier-side fold of `out` zero-padded to the window, at rho_k.
pub fn owt_fold_out(out: &[u8], rho_k: &[K]) -> K {
    debug_assert_eq!(rho_k.len(), OUTW_LOG);
    let mut words = vec![0u64; 1usize << OUTW_LOG];
    for (i, &b) in out.iter().enumerate() {
        words[i >> 3] |= (b as u64) << (8 * (i & 7));
    }
    let eqw = eq_table(rho_k);
    let mut acc: K = 0;
    for (wk, &w) in words.iter().enumerate() {
        if w != 0 && eqw[wk] != 0 {
            acc = add(acc, mul(eqw[wk], w as u128));
        }
    }
    acc
}

/// eq(rho, idx).
fn owt_eq_at(rho: &[K], idx: usize) -> K {
    let mut acc: K = 1;
    for (i, &r) in rho.iter().enumerate() {
        let bit = ((idx >> i) & 1) as u128;
        acc = mul(acc, add(add(1, r), bit));
    }
    acc
}

/// The public claim constant v* (both sides compute it identically).
pub fn owt_public_claim(out: &[u8], rho_k: &[K], h_star: u64) -> K {
    let mut v = owt_fold_out(out, rho_k);
    if let Some(wl) = owt_last_word(out.len()) {
        v = add(v, mul(owt_eq_at(rho_k, wl), h_star as u128));
    }
    v
}

/// The OWT wire proof: H* + the bound sum-check + the 64 IncW bit claims.
#[derive(Clone)]
pub struct OwtProof {
    pub h_star: u128,
    pub sc: BoundSc,
    pub inc_bits: Vec<K>,
}

/// The per-comp slice points σ_c of ρ27 = [rho_k ‖ OUTW's bits].
fn owt_slice_points(rho_k: &[K]) -> Vec<Vec<K>> {
    let (a, d) = owt_dims();
    let w = a / d;
    let mut rho27: Vec<K> = rho_k.to_vec();
    for i in OUTW_LOG..a {
        rho27.push(((i == a - 1) as u128));
    }
    (0..d).map(|c| rho27[c * w..(c + 1) * w].to_vec()).collect()
}

fn owt_dims() -> (usize, usize) {
    (crate::memwire::RAM_A, crate::memwire::RAM_D)
}

/// compval_c(j): chunk c of cycle j's write address.
fn owt_compval(write_addrs: &[usize], j: usize, c: usize) -> usize {
    let (a, d) = owt_dims();
    let w = a / d;
    (write_addrs[j] >> (c * w)) & ((1usize << w) - 1)
}

/// The sum-check instance (tables filled for the prover; empty for the
/// verifier — the bound verifier reads only ids/windows/lengths).
fn owt_instance(
    n: usize,
    claim: K,
    slices: &[Vec<K>],
    tables: Option<(&[usize], &[u64])>,
) -> SumcheckInstance {
    let (a, d) = owt_dims();
    let _ = a;
    // [the PLAIN-SUM form] the summand is Π_c eq3(σ_c, compval_c(j))·inc_j
    // with NO eq(rho_j,·) factor: the j-rounds sum the increments PLAINLY
    // (Σ_j eq27·inc = the window MLE at rho_k — an eq factor would turn
    // the sum into a random-point MLE of the wrong column).
    let vars: Vec<usize> = (0..n).collect();
    let mut factors: Vec<Factor> = Vec::with_capacity(d + 1);
    for c in 0..d {
        let vals = match tables {
            Some((addrs, _)) => {
                let tab = eq_table(&slices[c]);
                (0..1usize << n)
                    .map(|j| tab[owt_compval(addrs, j, c)])
                    .collect()
            }
            None => Vec::new(),
        };
        factors.push(Factor::Table(TableFactor {
            id: c,
            vars: vars.clone(),
            vals,
        }));
    }
    let inc_vals: Vec<K> = match tables {
        Some((_, incs)) => incs[..1usize << n].iter().map(|&v| v as u128).collect(),
        None => Vec::new(),
    };
    factors.push(Factor::Table(TableFactor {
        id: d,
        vars,
        vals: inc_vals,
    }));
    SumcheckInstance {
        num_vars: n,
        claim,
        products: vec![Product { factors }],
    }
}

pub struct OwtStageOut {
    pub proof: OwtProof,
    /// 9 comp claims at [σ_c ‖ rho_j] + 64 IncW bit claims at [c ‖ rho_j].
    pub claims: Vec<(u32, Vec<K>, K)>,
}

pub fn owt_stage_prove(
    tr: &mut Transcript,
    write_addrs: &[usize],
    incs: &[u64],
    out: &[u8],
    log_t: u32,
    h_star: u64,
) -> OwtStageOut {
    let n = log_t as usize;
    let (a, d) = owt_dims();
    let t = 1usize << n;
    // transcript order: absorb H*, draw rho_k, compute+absorb v*, draw
    // rho_j, run the bound sum-check, absorb the inc bits.
    tr.absorb_field(dom::TWIST, FK(h_star as u128));
    let rho_k: Vec<K> = (0..OUTW_LOG).map(|_| challenge_fld(tr, dom::TWIST)).collect();
    let slices = owt_slice_points(&rho_k);
    let v_star = owt_public_claim(out, &rho_k, h_star);
    tr.absorb_field(dom::TWIST, FK(v_star));
    let rho_j: Vec<K> = Vec::new();
    let inst = owt_instance(n, v_star, &slices, Some((write_addrs, incs)));
    let sc = sc_prove_bound(tr, dom::TWIST, &inst);
    OnehotSc {
        sc,
        r: params.r,
        r_prime: params.r_prime,
        big_c: params.big_c,
    }
}

pub fn onehot_verify(
    tr: &mut Transcript,
    comp_w: usize,
    n: usize,
    proof: &OnehotSc,
) -> Result<(), String> {
    let mut ch = FsChallenges {
        tr,
        dom_tag: dom::TWIST,
    };
    let params: DeltaStarParams = onehot::sample_delta_star_params(comp_w, &mut ch);
    if params.r != proof.r || params.r_prime != proof.r_prime || params.big_c != proof.big_c {
        return Err("∆⋆ params mismatch".into());
    }
    let rho = challenge_vec(tr, dom::TWIST, n);
    // Structure-only placeholders: sc_verify_bound reads ids/vars and the
    // CLAIM VALUES, never table contents — the old vec![0; 1<<n] zero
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
        claim: 0,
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
pub fn nonempty_prove(tr: &mut Transcript, comp: &Component, w: usize, n: usize) -> BoundSc {
    let rho = challenge_vec(tr, dom::TWIST, n);
    let inst = SumcheckInstance {
        num_vars: w + n,
        claim: 1,
        products: vec![Product {
            factors: vec![
                Factor::Eq {
                    tau: rho,
                    first_var: w,
                },
                Factor::Table(TableFactor::span(0, 0, w + n, comp.clone())),
            ],
        }],
    };
    sc_prove_bound(tr, dom::TWIST, &inst)
}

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
        claim: 1,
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
    let mut ch = FsChallenges {
        tr,
        dom_tag: dom::TWIST,
    };
    let params: DeltaStarParams = onehot::sample_delta_star_params(w, &mut ch);
    let rho = challenge_vec(tr, dom::TWIST, n);
    let a_r = fix_address_block_at(addrs, i, w, n, &params.r);
    let a_rp = fix_address_block_at(addrs, i, w, n, &params.r_prime);
    let inst = SumcheckInstance {
        num_vars: n,
        claim: 0,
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
    let mut cvals: Vec<K> = vec![1u128; t];
    // ---- u rounds (variables 0..w): degree 1, table factor only ----
    for v in 0..w {
        let mut m0: K = 0;
        let mut m1: K = 0;
        for j in 0..t {
            let e = mul(eqf[j], cvals[j]);
            if e != 0 {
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
        let mut ys = vec![0u128; deg + 1];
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

#[derive(Clone)]
pub struct BitBindSc {
    pub sc: BoundSc,
    pub gamma: Vec<K>,
    pub bits: Vec<K>,
}

/// Bit-binding at a fresh cycle point ρ: absorb the address-bit claims v_t,
/// draw γ, prove Σ eq(ρ,j)·W_γ(k)·Π ra_i = Σ γ_t v_t (W claim id d checked
/// against the closed form Σ γ_t ρ*_t).
pub fn bitbind_prove(tr: &mut Transcript, comps: &[Component], a: usize, n: usize) -> BitBindSc {
    let d = comps.len();
    let rho = challenge_vec(tr, dom::TWIST, n);
    let full = mmem::addr::full_onehot(comps, a, n);
    let mut bits = Vec::with_capacity(a);
    for t in 0..a {
        let mut jt = vec![0u128; 1 << n];
        for idx in 0..(1usize << (a + n)) {
            if full[idx] != 0 {
                let k = idx & ((1 << a) - 1);
                if (k >> t) & 1 == 1 {
                    jt[idx >> a] = add(jt[idx >> a], full[idx]);
                }
            }
        }
        bits.push(eval_mle(&jt, &rho));
    }
    absorb_flds(tr, dom::TWIST, &bits);
    let gamma = challenge_vec(tr, dom::TWIST, a);
    let claim: K = bits
        .iter()
        .zip(gamma.iter())
        .fold(0, |acc, (v, g)| add(acc, mul(*v, *g)));
    let mut wtab = vec![0u128; 1 << a];
    for k in 0..(1usize << a) {
        let mut acc: K = 0;
        for t in 0..a {
            if (k >> t) & 1 == 1 {
                acc = add(acc, gamma[t]);
            }
        }
        wtab[k] = acc;
    }
    let mut fs = vec![Factor::Eq {
        tau: rho,
        first_var: a,
    }];
    fs.push(Factor::Table(TableFactor::span(d, 0, a, wtab)));
    fs.extend(comp_table_factors(comps, a, n, 0));
    let inst = SumcheckInstance {
        num_vars: a + n,
        claim,
        products: vec![Product { factors: fs }],
    };
    let sc = sc_prove_bound(tr, dom::TWIST, &inst);
    BitBindSc { sc, gamma, bits }
}

pub fn bitbind_verify(
    tr: &mut Transcript,
    d: usize,
    a: usize,
    n: usize,
    proof: &BitBindSc,
) -> Result<(), String> {
    let rho = challenge_vec(tr, dom::TWIST, n);
    absorb_flds(tr, dom::TWIST, &proof.bits);
    let gamma = challenge_vec(tr, dom::TWIST, a);
    if gamma != proof.gamma {
        return Err("γ mismatch".into());
    }
    if proof.bits.len() != a {
        return Err("bit count mismatch".into());
    }
    let claim: K = proof
        .bits
        .iter()
        .zip(proof.gamma.iter())
        .fold(0, |acc, (v, g)| add(acc, mul(*v, *g)));
    let mut wtab = vec![0u128; 1 << a];
    for k in 0..(1usize << a) {
        let mut acc: K = 0;
        for t in 0..a {
            if (k >> t) & 1 == 1 {
                acc = add(acc, gamma[t]);
            }
        }
        wtab[k] = acc;
    }
    let mut fs = vec![Factor::Eq {
        tau: rho,
        first_var: a,
    }];
    fs.push(Factor::Table(TableFactor::span(d, 0, a, wtab)));
    for i in 0..d {
        fs.push(Factor::Table(TableFactor::span(
            i,
            0,
            a + n,
            vec![0u128; 1 << (a + n)],
        )));
    }
    let inst = SumcheckInstance {
        num_vars: a + n,
        claim,
        products: vec![Product { factors: fs }],
    };
    let got = sc_verify_bound(tr, dom::TWIST, &inst, &proof.sc.sc)?;
    if got != proof.sc.rho {
        return Err("bitbind ρ* mismatch".into());
    }
    let wclaim = proof.sc.claim(d)?;
    let closed: K = (0..a).fold(0, |acc, t| add(acc, mul(gamma[t], got[t])));
    if wclaim != closed {
        return Err("W claim ≠ Σ γ_t ρ*_t".into());
    }
    Ok(())
}

// ─── twist instance builders (mirror mmem::twist shapes) ─────────────────────

fn comp_table_factors(comps: &[Component], a: usize, n: usize, base: usize) -> Vec<Factor> {
    let w = a / comps.len();
    comps
        .iter()
        .enumerate()
        .map(|(i, c)| {
            Factor::Table(TableFactor::span(
                base + i,
                0,
                a + n,
                expand_component(c, i, w, a, n),
            ))
        })
        .collect()
}

pub fn i2_instance(
    comps: &[Component],
    vs: &[K],
    r_j: &[K],
    value: K,
    a: usize,
    n: usize,
) -> SumcheckInstance {
    let d = comps.len();
    let mut fs = vec![Factor::Eq {
        tau: r_j.to_vec(),
        first_var: a,
    }];
    fs.extend(comp_table_factors(comps, a, n, 0));
    fs.push(Factor::Table(TableFactor::span(d, 0, a + n, vs.to_vec())));
    SumcheckInstance {
        num_vars: a + n,
        claim: value,
        products: vec![Product { factors: fs }],
    }
}

pub fn i3_instance(
    comps: &[Component],
    vw: &[K],
    incw: &[K],
    r_j: &[K],
    value: K,
    a: usize,
    n: usize,
) -> SumcheckInstance {
    let d = comps.len();
    let mut fs1 = vec![Factor::Eq {
        tau: r_j.to_vec(),
        first_var: a,
    }];
    fs1.extend(comp_table_factors(comps, a, n, 0));
    fs1.push(Factor::Table(TableFactor::span(d, 0, a + n, vw.to_vec())));
    let mut fs2 = vec![Factor::Eq {
        tau: r_j.to_vec(),
        first_var: a,
    }];
    fs2.extend(comp_table_factors(comps, a, n, 0));
    fs2.push(Factor::Table(TableFactor::span(d + 1, a, n, incw.to_vec())));
    SumcheckInstance {
        num_vars: a + n,
        claim: value,
        products: vec![Product { factors: fs1 }, Product { factors: fs2 }],
    }
}

/// G table of the Val-reconstruction discharger: G(j') = LT̂(j'-bits, r_j).
pub fn g_table(n: usize, r_j: &[K]) -> Vec<K> {
    (0..(1usize << n))
        .map(|u| {
            let bits: Vec<K> = (0..n).map(|t| ((u >> t) & 1) as u128).collect();
            lt_mle(&bits, r_j)
        })
        .collect()
}

pub fn i1_instance(
    comps: &[Component],
    g: &[K],
    incw: &[K],
    r_k: &[K],
    claim: K,
    a: usize,
    n: usize,
) -> SumcheckInstance {
    let d = comps.len();
    let mut fs = vec![Factor::Eq {
        tau: r_k.to_vec(),
        first_var: 0,
    }];
    fs.extend(comp_table_factors(comps, a, n, 0));
    fs.push(Factor::Table(TableFactor::span(d, a, n, g.to_vec())));
    fs.push(Factor::Table(TableFactor::span(d + 1, a, n, incw.to_vec())));
    SumcheckInstance {
        num_vars: a + n,
        claim,
        products: vec![Product { factors: fs }],
    }
}

// ─── twist memory stage (Regs p=2 / Ram p=1) ─────────────────────────────────

pub enum M0Kind {
    Regs,
    Ram { log_words: usize },
}

pub struct TwistMemParams {
    pub a: usize,
    pub d: usize,
    pub n: usize,
    pub p: usize,
    pub m0: M0Kind,
}

#[derive(Clone)]
pub struct TwistMemProof {
    /// êrv_s per read then êwv — prior claims (VS stand-ins).
    pub prior: Vec<K>,
    /// the fresh claim's points (RAM only): (r_o', r_j').
    pub fresh_pts: Option<(Vec<K>, Vec<K>)>,
    pub i2: Vec<BoundSc>,
    pub i3: BoundSc,
    /// one I1 discharger per emitted Vs claim (reads first, then the write).
    pub i1: Vec<BoundSc>,
    /// Î(r_low) message per RAM discharger (empty for regs).
    pub ram0_iota: Vec<K>,
    /// RAM only: commitment to the r_o-compressed RAM0 table (Q3) + the
    /// committed table itself (prover-side artifact, not a message).
    pub ram0_cm: Option<[u8; 32]>,
    pub ram0_table: Option<Vec<FK>>,
    pub r_o: Vec<K>,
    pub r_j: Vec<K>,
    /// 64 bit-column claims per emitted IncW claim (I3 first, then each I1).
    pub incw_bits: Vec<Vec<K>>,
    /// fresh packed inc claim (RAM only): value + 64 bit claims.
    pub fresh: Option<(K, Vec<K>)>,
    pub onehot: Vec<Vec<OnehotSc>>,
    pub nonempty: Vec<Vec<BoundSc>>,
    pub bitbind: Vec<BitBindSc>,
}

impl TwistMemProof {
    pub fn messages(&self) -> Vec<K> {
        let mut v = self.prior.clone();
        for x in &self.i2 {
            v.extend(sc_msgs(&x.sc));
        }
        v.extend(sc_msgs(&self.i3.sc));
        for x in &self.i1 {
            v.extend(sc_msgs(&x.sc));
        }
        v.extend(self.ram0_iota.clone());
        for b in &self.incw_bits {
            v.extend(b.clone());
        }
        if let Some((v0, bits)) = &self.fresh {
            v.push(*v0);
            v.extend(bits.clone());
        }
        for ohs in &self.onehot {
            for oh in ohs {
                v.extend(oh.r.clone());
                v.extend(oh.r_prime.clone());
                v.push(oh.big_c);
                v.extend(sc_msgs(&oh.sc.sc));
            }
        }
        for nes in &self.nonempty {
            for ne in nes {
                v.extend(sc_msgs(&ne.sc));
            }
        }
        for bb in &self.bitbind {
            v.extend(bb.gamma.clone());
            v.extend(bb.bits.clone());
            v.extend(sc_msgs(&bb.sc.sc));
        }
        v
    }
    pub fn n_messages(&self) -> usize {
        self.messages().len()
    }
    pub fn flip_message(&mut self, i: usize) -> bool {
        let mut msgs: Vec<&mut K> = Vec::new();
        msgs.extend(self.prior.iter_mut());
        for x in &mut self.i2 {
            bound_msgs_mut(x, &mut msgs);
        }
        bound_msgs_mut(&mut self.i3, &mut msgs);
        for x in &mut self.i1 {
            bound_msgs_mut(x, &mut msgs);
        }
        msgs.extend(self.ram0_iota.iter_mut());
        for b in &mut self.incw_bits {
            msgs.extend(b.iter_mut());
        }
        if let Some((v0, bits)) = &mut self.fresh {
            msgs.push(v0);
            msgs.extend(bits.iter_mut());
        }
        for ohs in &mut self.onehot {
            for oh in ohs {
                msgs.extend(oh.r.iter_mut());
                msgs.extend(oh.r_prime.iter_mut());
                msgs.push(&mut oh.big_c);
                bound_msgs_mut(&mut oh.sc, &mut msgs);
            }
        }
        for nes in &mut self.nonempty {
            for ne in nes {
                bound_msgs_mut(ne, &mut msgs);
            }
        }
        for bb in &mut self.bitbind {
            msgs.extend(bb.gamma.iter_mut());
            msgs.extend(bb.bits.iter_mut());
            bound_msgs_mut(&mut bb.sc, &mut msgs);
        }
        if i >= msgs.len() {
            return false;
        }
        *msgs[i] = add(*msgs[i], 1);
        true
    }
}

fn sc_msgs(sc: &SumcheckProof) -> Vec<K> {
    let mut v: Vec<K> = sc.rounds.iter().flat_map(|r| r.0.clone()).collect();
    v.extend(sc.claims.iter().map(|c| c.value));
    v
}

fn bound_msgs_mut<'a>(b: &'a mut BoundSc, out: &mut Vec<&'a mut K>) {
    for r in &mut b.sc.rounds {
        out.extend(r.0.iter_mut());
    }
    for c in &mut b.sc.claims {
        out.push(&mut c.value);
    }
}

/// Iota_c (Î) part of the zero-tail M̂0: the MLE of the packed word table at
/// r_low — the RAM0 claim opened by Mosaic (Q3).
fn fresh_pts_ref(pts: &Option<(Vec<K>, Vec<K>)>) -> &(Vec<K>, Vec<K>) {
    pts.as_ref().expect("fresh pts")
}

fn compressed_iota_at(words: &[u64], r_o: &[K], r_low: &[K]) -> K {
    let wts = twist::word_weights(r_o);
    let tab: Vec<K> = words
        .iter()
        .map(|&v| {
            let mut acc: K = 0;
            for o in 0..ELL {
                if (v >> o) & 1 == 1 {
                    acc = add(acc, wts[o]);
                }
            }
            acc
        })
        .collect();
    eval_mle(&tab, r_low)
}

/// Tail product of the zero-tail identity: Π_{i≥w}(1 + r_i).
fn ram0_tail(r_k: &[K], log_words: usize) -> K {
    let mut tail: K = 1;
    for i in log_words..r_k.len() {
        tail = mul(tail, add(1, r_k[i]));
    }
    tail
}

fn push_component_claim(ctx: &mut StageCtx, comp: &Component, point: &[K], value: K, stage: Stage) {
    let poly = PolyId::Aux(ctx.ids.next_aux);
    ctx.ids.next_aux += 1;
    ctx.push_g(
        poly,
        comp.iter().map(|&x| (x & 1) as u8).collect(),
        point,
        value,
    );
    ctx.record(poly, point, value, stage, Stage::Mosaic);
}

fn push_inc_bits(ctx: &mut StageCtx, incs: &[u64], bits: &[K], point: &[K], stage: Stage) {
    for (o, &b) in bits.iter().enumerate() {
        let poly = PolyId::Packed(ctx.ids.next_packed);
        ctx.ids.next_packed += 1;
        ctx.push_g(poly, bit_col(incs, o), point, b);
        ctx.record(poly, point, b, stage, Stage::Mosaic);
    }
}

/// Component-claim points of an identity proof at its ρ*.
fn comp_points(rho: &[K], i: usize, w: usize, a: usize) -> Vec<K> {
    let mut pt = rho[i * w..(i + 1) * w].to_vec();
    pt.extend(rho[a..].iter().copied());
    pt
}

/// Prove side. Transcript order: (r_o, r_j) · prior claims · I2 per read · I3 ·
/// I1 discharger per Vs claim (Î absorbed first for RAM) · bit decomposition
/// per IncW claim · [RAM: fresh packed inc claim + bits] · per sequence per
/// component ∆⋆ then non-emptiness · one bit-binding per sequence.
pub fn twist_mem_prove(
    tr: &mut Transcript,
    trace: &TwistTrace,
    params: &TwistMemParams,
    ram_words: &[u64],
    ctx: &mut StageCtx,
    stage: Stage,
) -> TwistMemProof {
    let (a, d, n, p) = (params.a, params.d, params.n, params.p);
    assert_eq!(trace.a, a);
    assert_eq!(trace.n, n);
    assert_eq!(trace.read_addrs.len(), p);
    let w = a / d;
    let read_comps: Vec<Vec<Component>> = (0..p)
        .map(|s| trace.components(&trace.read_addrs[s], d))
        .collect();
    let write_comps = trace.components(&trace.write_addrs, d);

    let r_o = challenge_vec(tr, dom::TWIST, ELL);
    let r_j = challenge_vec(tr, dom::TWIST, n);

    // prior claims (VS stand-ins): êrv_s and êwv.
    let wts = twist::word_weights(&r_o);
    let compress = |v: u64| -> K {
        let mut acc: K = 0;
        for o in 0..ELL {
            if (v >> o) & 1 == 1 {
                acc = add(acc, wts[o]);
            }
        }
        acc
    };
    let mut prior = Vec::with_capacity(p + 1);
    for s in 0..p {
        let rv: Vec<K> = (0..(1usize << n))
            .map(|j| compress(trace.read_value(s, j)))
            .collect();
        prior.push(eval_mle(&rv, &r_j));
    }
    let wv: Vec<K> = (0..(1usize << n))
        .map(|j| compress(trace.write_value(j)))
        .collect();
    prior.push(eval_mle(&wv, &r_j));
    absorb_flds(tr, dom::TWIST, &prior);
    let prior_polys: Vec<PolyId> = if stage == Stage::TwistRegs {
        (0..p)
            .map(|s| PolyId::Segment(SEG_RS1V + s as u32))
            .chain([PolyId::Segment(SEG_RDV)])
            .collect()
    } else {
        // p read-value claims then the write-value claim; the write-ADDRESS
        // is bound by the bit-binding reduction (index claims → Shout).
        (0..p)
            .map(|s| PolyId::Segment(SEG_RAM_R + s as u32))
            .chain([PolyId::Segment(SEG_RAM_WV)])
            .collect()
    };
    for (val, poly) in prior.iter().zip(prior_polys) {
        ctx.record(poly, &r_j, *val, Stage::VirtualSpartan, stage);
    }

    // I2 per read.
    let vs = trace.compressed_history(&r_o);
    let mut i2 = Vec::with_capacity(p);
    for s in 0..p {
        let inst = i2_instance(&read_comps[s], &vs, &r_j, prior[s], a, n);
        i2.push(sc_prove_bound(tr, dom::TWIST, &inst));
    }

    // I3.
    let incw = trace.compressed_incs(&r_o);
    let i3_inst = i3_instance(&write_comps, &vs, &incw, &r_j, prior[p], a, n);
    let i3 = sc_prove_bound(tr, dom::TWIST, &i3_inst);

    // I1 dischargers: one per emitted Vs claim (reads then write). For RAM
    // the M0 side must be the r_o-COMPRESSED table (zero_tail_eval is the
    // packed MLE — see Q3): commit compress_{r_o}(RAM0) here and bound iota.
    let mut i1 = Vec::with_capacity(p + 1);
    let mut ram0_iota = Vec::new();
    let mut ram0_cm = None;
    let mut ram0_table = None;
    if let M0Kind::Ram { log_words } = params.m0 {
        let wts0 = twist::word_weights(&r_o);
        let mut tab: Vec<FK> = (0..(1usize << log_words))
            .map(|k| {
                let word = ram_words.get(k).copied().unwrap_or(0);
                let mut acc: K = 0;
                for o in 0..ELL {
                    if (word >> o) & 1 == 1 {
                        acc = add(acc, wts0[o]);
                    }
                }
                FK(acc)
            })
            .collect();
        while tab.len() < 64 {
            tab.push(FK::ZERO);
        }
        let (root, _) = mpcs::commit::commit(&tab, &toy_commit_params(tab.len()));
        tr.absorb_bytes(dom::RAM0, &root);
        ram0_cm = Some(root);
        ram0_table = Some(tab);
    }
    let mut src_points: Vec<Vec<K>> = i2.iter().map(|x| x.rho.clone()).collect();
    src_points.push(i3.rho.clone());
    let mut vs_values: Vec<K> = i2.iter().map(|x| x.claim(d).unwrap()).collect();
    vs_values.push(i3.claim(d).unwrap());
    for k in 0..=p {
        let r_k = src_points[k][..a].to_vec();
        let r_j_d = src_points[k][a..].to_vec();
        let g = g_table(n, &r_j_d);
        let m0_eval = match &params.m0 {
            M0Kind::Regs => twist::m0_regs(&r_k, &r_o),
            M0Kind::Ram { log_words } => {
                let iota = compressed_iota_at(ram_words, &r_o, &r_k[..*log_words]);
                absorb_fld(tr, dom::TWIST, iota);
                ram0_iota.push(iota);
                mul(ram0_tail(&r_k, *log_words), iota)
            }
        };
        let inst = i1_instance(
            &write_comps,
            &g,
            &incw,
            &r_k,
            add(vs_values[k], m0_eval),
            a,
            n,
        );
        let bound = sc_prove_bound(tr, dom::TWIST, &inst);
        ctx.record_internal(&src_points[k], vs_values[k], stage);
        i1.push(bound);
    }

    // Bit decomposition per IncW claim (I3 then each I1).
    let mut incw_bits = Vec::new();
    let mut incw_points: Vec<Vec<K>> = vec![i3.rho[a..].to_vec()];
    for x in &i1 {
        incw_points.push(x.rho[a..].to_vec());
    }
    let mut incw_values: Vec<K> = vec![i3.claim(d + 1).unwrap()];
    for x in &i1 {
        incw_values.push(x.claim(d + 1).unwrap());
    }
    for k in 0..incw_points.len() {
        let mut bits = Vec::with_capacity(ELL);
        for o in 0..ELL {
            let col: Vec<K> = (0..(1usize << n))
                .map(|j| ((trace.incs[j] >> o) & 1) as u128)
                .collect();
            bits.push(eval_mle(&col, &incw_points[k]));
        }
        absorb_flds(tr, dom::TWIST, &bits);
        let chk: K = (0..ELL).fold(0, |acc, o| add(acc, mul(eq_weight(&r_o, o), bits[o])));
        assert_eq!(chk, incw_values[k], "IncW bit decomposition mismatch");
        push_inc_bits(ctx, &trace.incs, &bits, &incw_points[k], stage);
        ctx.record_internal(&incw_points[k], incw_values[k], stage);
        incw_bits.push(bits);
    }

    // Fresh packed inc claim (RAM only).
    let mut fresh = None;
    let mut fresh_pts = None;
    if matches!(params.m0, M0Kind::Ram { .. }) {
        let fr_o = challenge_vec(tr, dom::TWIST, ELL);
        let fr_j = challenge_vec(tr, dom::TWIST, n);
        let packed: Vec<K> = trace.incs.iter().map(|&v| v as K).collect();
        let v = eval_mle(&packed, &fr_j);
        let mut bits = Vec::with_capacity(ELL);
        for o in 0..ELL {
            let col: Vec<K> = (0..(1usize << n))
                .map(|j| ((trace.incs[j] >> o) & 1) as u128)
                .collect();
            bits.push(eval_mle(&col, &fr_j));
        }
        absorb_fld(tr, dom::TWIST, v);
        absorb_flds(tr, dom::TWIST, &bits);
        let pack: K = (0..ELL).fold(0, |acc, o| add(acc, mul(pack_weight(o), bits[o])));
        assert_eq!(pack, v, "fresh claim packing check");
        // the consumed claim is the eq-compressed inc at (fr_o, fr_j); the
        // packed value stays bound by the packing check above.
        let compressed: K = (0..ELL).fold(0, |acc, o| add(acc, mul(eq_weight(&fr_o, o), bits[o])));
        ctx.record(
            PolyId::Packed(ctx.ids.next_packed),
            &fr_j,
            compressed,
            stage,
            Stage::RouterStore,
        );
        ctx.ids.next_packed += 1;
        push_inc_bits(ctx, &trace.incs, &bits, &fr_j, stage);
        fresh = Some((v, bits));
        fresh_pts = Some((fr_o, fr_j));
    }

    // ∆⋆ + non-emptiness per sequence per component; bit-binding per sequence.
    let mut seqs: Vec<Vec<Component>> = read_comps;
    seqs.push(write_comps.clone());
    let mut onehot = Vec::with_capacity(seqs.len());
    let mut nonempty = Vec::with_capacity(seqs.len());
    let mut bitbind = Vec::with_capacity(seqs.len());
    for comps in &seqs {
        let mut ohs = Vec::with_capacity(d);
        for c in comps {
            ohs.push(onehot_prove(tr, c, w, n));
        }
        let mut nes = Vec::with_capacity(d);
        for c in comps {
            nes.push(nonempty_prove(tr, c, w, n));
        }
        onehot.push(ohs);
        nonempty.push(nes);
        bitbind.push(bitbind_prove(tr, comps, a, n));
    }

    // Ledger + G components: identity component claims, ∆⋆ claims at
    // (r, ρ*)/(r′, ρ*), nonempty claims, bitbind component claims, index
    // claims (consumer Shout), RAM0 Î claims.
    for (s, x) in i2.iter().enumerate() {
        for i in 0..d {
            push_component_claim(
                ctx,
                &seqs[s][i],
                &comp_points(&x.rho, i, w, a),
                x.claim(i).unwrap(),
                stage,
            );
        }
    }
    for i in 0..d {
        push_component_claim(
            ctx,
            &seqs[p][i],
            &comp_points(&i3.rho, i, w, a),
            i3.claim(i).unwrap(),
            stage,
        );
    }
    for x in &i1 {
        for i in 0..d {
            push_component_claim(
                ctx,
                &seqs[p][i],
                &comp_points(&x.rho, i, w, a),
                x.claim(i).unwrap(),
                stage,
            );
        }
    }
    // (component selection for ∆⋆/nonempty claims uses per-component proofs)
    for (si, ohs) in onehot.iter().enumerate() {
        for (ci, oh) in ohs.iter().enumerate() {
            let mut pt_r = oh.r.clone();
            pt_r.extend(oh.sc.rho.iter().copied());
            push_component_claim(ctx, &seqs[si][ci], &pt_r, oh.sc.claim(0).unwrap(), stage);
            let mut pt_rp = oh.r_prime.clone();
            pt_rp.extend(oh.sc.rho.iter().copied());
            push_component_claim(ctx, &seqs[si][ci], &pt_rp, oh.sc.claim(1).unwrap(), stage);
        }
    }
    for (si, nes) in nonempty.iter().enumerate() {
        for (ci, ne) in nes.iter().enumerate() {
            push_component_claim(ctx, &seqs[si][ci], &ne.rho, ne.claim(0).unwrap(), stage);
        }
    }
    for (si, bb) in bitbind.iter().enumerate() {
        for i in 0..d {
            push_component_claim(
                ctx,
                &seqs[si][i],
                &comp_points(&bb.sc.rho, i, w, a),
                bb.sc.claim(i).unwrap(),
                stage,
            );
        }
        for &b in &bb.bits {
            let poly = PolyId::MosaicG(ctx.ids.next_virt);
            ctx.ids.next_virt += 1;
            ctx.record(poly, &bb.sc.rho[a..], b, stage, Stage::Shout);
        }
    }
    if let M0Kind::Ram { log_words } = params.m0 {
        // the claim sits at the SOURCE Vs-claim's k-part (that is the r_k the
        // discharger bound), not the discharger's own challenge point.
        for (i, iota) in ram0_iota.iter().enumerate() {
            ctx.record(
                PolyId::Ram0,
                &src_points[i][..log_words],
                *iota,
                stage,
                Stage::Mosaic,
            );
        }
    }

    TwistMemProof {
        prior,
        fresh_pts,
        i2,
        i3,
        i1,
        ram0_iota,
        ram0_cm,
        ram0_table,
        r_o,
        r_j,
        incw_bits,
        fresh,
        onehot,
        nonempty,
        bitbind,
    }
}

/// Verify side: mirrors every absorb; checks the sum-checks, the G/Î/m0
/// closed forms, the eq-weight and packing identities, and the bit-binding W
/// claim. Discharges the claims this stage consumes.
pub fn twist_mem_verify(
    tr: &mut Transcript,
    params: &TwistMemParams,
    proof: &TwistMemProof,
    ctx: &mut StageCtx,
    stage: Stage,
) -> Result<Option<(Vec<K>, Vec<K>)>, String> {
    let (a, d, n, p) = (params.a, params.d, params.n, params.p);
    let w = a / d;

    let r_o = challenge_vec(tr, dom::TWIST, ELL);
    let r_j = challenge_vec(tr, dom::TWIST, n);
    absorb_flds(tr, dom::TWIST, &proof.prior);
    let prior_polys: Vec<PolyId> = if stage == Stage::TwistRegs {
        (0..p)
            .map(|s| PolyId::Segment(SEG_RS1V + s as u32))
            .chain([PolyId::Segment(SEG_RDV)])
            .collect()
    } else {
        // p read-value claims then the write-value claim; the write-ADDRESS
        // is bound by the bit-binding reduction (index claims → Shout).
        (0..p)
            .map(|s| PolyId::Segment(SEG_RAM_R + s as u32))
            .chain([PolyId::Segment(SEG_RAM_WV)])
            .collect()
    };
    if proof.prior.len() != prior_polys.len() {
        return Err("prior claim count".into());
    }
    for (val, poly) in proof.prior.iter().zip(prior_polys) {
        if !ctx.discharge_matching(stage, poly, *val) {
            return Err("prior claim not found in ledger".into());
        }
    }
    if proof.i2.len() != p || proof.i1.len() != p + 1 {
        return Err("identity proof count".into());
    }

    // Structure-only instances (memwire's _v builders): table values never
    // enter verify-side checks — the old 2^(w+n)/2^(a+n) zero tables were
    // pure allocation cost.
    for (s, x) in proof.i2.iter().enumerate() {
        let inst = crate::memwire::i2_inst_v(a, d, n, &r_j, proof.prior[s]);
        let rho =
            sc_verify_bound(tr, dom::TWIST, &inst, &x.sc).map_err(|e| format!("I2[{s}]: {e}"))?;
        if rho != x.rho {
            return Err("I2 ρ* mismatch".into());
        }
    }
    {
        let inst = crate::memwire::i3_inst_v(a, d, n, &r_j, proof.prior[p]);
        let rho =
            sc_verify_bound(tr, dom::TWIST, &inst, &proof.i3.sc).map_err(|e| format!("I3: {e}"))?;
        if rho != proof.i3.rho {
            return Err("I3 ρ* mismatch".into());
        }
    }

    // I1 dischargers: G closed form + m0 side (Î message for RAM).
    if let Some(root) = proof.ram0_cm {
        tr.absorb_bytes(dom::RAM0, &root);
    } else if matches!(params.m0, M0Kind::Ram { .. }) {
        return Err("RAM stage missing its RAM0 commitment".into());
    }
    let mut src_points: Vec<Vec<K>> = proof.i2.iter().map(|x| x.rho.clone()).collect();
    src_points.push(proof.i3.rho.clone());
    let mut iota_seen = 0usize;
    for (k, x) in proof.i1.iter().enumerate() {
        let r_k = &src_points[k][..a];
        let r_j_d = &src_points[k][a..];
        let vsv = if k < p {
            proof.i2[k].claim(d)?
        } else {
            proof.i3.claim(d)?
        };
        // G closed form (see memwire::twist_stage_verify): lt_mle IS the
        // MLE of the g_table — no O(2^n) materialization.
        let gclaim = x.claim(d)?;
        if gclaim != lt_mle(&x.rho[a..], r_j_d) {
            return Err("I1 G claim ≠ closed form".into());
        }
        let m0_eval = match &params.m0 {
            M0Kind::Regs => twist::m0_regs(r_k, &r_o),
            M0Kind::Ram { log_words } => {
                if iota_seen >= proof.ram0_iota.len() {
                    return Err("Î message missing".into());
                }
                let iota = proof.ram0_iota[iota_seen];
                iota_seen += 1;
                absorb_fld(tr, dom::TWIST, iota);
                mul(ram0_tail(r_k, *log_words), iota)
            }
        };
        let inst = crate::memwire::i1_inst_v(a, d, n, r_k, add(vsv, m0_eval));
        let rho =
            sc_verify_bound(tr, dom::TWIST, &inst, &x.sc).map_err(|e| format!("I1[{k}]: {e}"))?;
        if rho != x.rho {
            return Err("I1 ρ* mismatch".into());
        }
    }
    if iota_seen != proof.ram0_iota.len() {
        return Err("Î message count mismatch".into());
    }

    // IncW bit decompositions: eq-weight check per claim.
    let mut incw_points: Vec<Vec<K>> = vec![proof.i3.rho[a..].to_vec()];
    for x in &proof.i1 {
        incw_points.push(x.rho[a..].to_vec());
    }
    if proof.incw_bits.len() != incw_points.len() {
        return Err("IncW bit-claim count mismatch".into());
    }
    let incw_vals: Vec<K> = {
        let mut v = vec![proof.i3.claim(d + 1)?];
        for x in &proof.i1 {
            v.push(x.claim(d + 1)?);
        }
        v
    };
    for (k, bits) in proof.incw_bits.iter().enumerate() {
        if bits.len() != ELL {
            return Err("IncW bit width".into());
        }
        absorb_flds(tr, dom::TWIST, bits);
        let chk: K = (0..ELL).fold(0, |acc, o| add(acc, mul(eq_weight(&r_o, o), bits[o])));
        if chk != incw_vals[k] {
            return Err("IncW eq-weight check failed".into());
        }
    }

    // Fresh packed claim + packing check.
    let mut fresh_pts = None;
    if let Some((v, bits)) = &proof.fresh {
        let fr_o = challenge_vec(tr, dom::TWIST, ELL);
        let fr_j = challenge_vec(tr, dom::TWIST, n);
        fresh_pts = Some((fr_o, fr_j));
        absorb_fld(tr, dom::TWIST, *v);
        absorb_flds(tr, dom::TWIST, bits);
        if bits.len() != ELL {
            return Err("fresh bit width".into());
        }
        let pack: K = (0..ELL).fold(0, |acc, o| add(acc, mul(pack_weight(o), bits[o])));
        if pack != *v {
            return Err("fresh claim packing check failed".into());
        }
        let compressed: K = (0..ELL).fold(0, |acc, o| {
            add(
                acc,
                mul(eq_weight(&fresh_pts_ref(&fresh_pts).0, o), bits[o]),
            )
        });
        // the claim itself is consumed (discharged) by RouterStore — here we
        // only check that it is pending for that stage.
        let pending = ctx.ledger.entries().iter().any(|e| {
            !e.discharged
                && e.consumer == Stage::RouterStore
                && e.claim.value == fk256(compressed)
                && matches!(e.claim.poly, PolyId::Packed(_))
        });
        if !pending {
            return Err("fresh inc claim not found in ledger".into());
        }
    } else if matches!(params.m0, M0Kind::Ram { .. }) {
        return Err("RAM stage must emit the fresh inc claim".into());
    }

    // ∆⋆, non-emptiness, bit-binding per sequence.
    let nseq = p + 1;
    if proof.onehot.len() != nseq || proof.nonempty.len() != nseq || proof.bitbind.len() != nseq {
        return Err("sequence count mismatch".into());
    }
    // per sequence: ∆⋆ components, non-emptiness components, bit-binding
    // (mirrors the prove order exactly).
    for si in 0..nseq {
        if proof.onehot[si].len() != d || proof.nonempty[si].len() != d {
            return Err("∆⋆/nonempty component count".into());
        }
        for oh in &proof.onehot[si] {
            onehot_verify(tr, w, n, oh).map_err(|e| format!("∆⋆[{si}]: {e}"))?;
        }
        for ne in &proof.nonempty[si] {
            nonempty_verify(tr, w, n, ne).map_err(|e| format!("nonempty[{si}]: {e}"))?;
        }
        bitbind_verify(tr, d, a, n, &proof.bitbind[si])
            .map_err(|e| format!("bitbind[{si}]: {e}"))?;
    }
    Ok(fresh_pts)
}

// ─── twist state stage (v2.1 state tape) ─────────────────────────────────────

pub const STATE_HALTED_BIT: usize = 32;
pub const STATE_RETIRED_SHIFT: usize = 33;
pub const STATE_RETIRED_BITS: usize = 24;

pub fn pack_state(micro_pc: u32, halted: bool, retired: u32) -> u64 {
    (micro_pc as u64 & 0xffff_ffff)
        | ((halted as u64) << STATE_HALTED_BIT)
        | ((retired as u64) << STATE_RETIRED_SHIFT)
}

pub fn state_halted(s: u64) -> bool {
    (s >> STATE_HALTED_BIT) & 1 == 1
}

pub fn state_retired(s: u64) -> u64 {
    (s >> STATE_RETIRED_SHIFT) & ((1u64 << STATE_RETIRED_BITS) - 1)
}

#[derive(Clone)]
pub struct TwistStateProof {
    pub final_state: u64,
    pub inc_bits: Vec<K>,
    pub sc: BoundSc,
}

impl TwistStateProof {
    pub fn messages(&self) -> Vec<K> {
        let mut v = vec![self.final_state as K];
        v.extend(self.inc_bits.clone());
        v.extend(sc_msgs(&self.sc.sc));
        v
    }
    pub fn n_messages(&self) -> usize {
        self.messages().len()
    }
    pub fn flip_message(&mut self, i: usize) -> bool {
        if i == 0 {
            self.final_state ^= 1;
            return true;
        }
        let mut msgs: Vec<&mut K> = Vec::new();
        msgs.extend(self.inc_bits.iter_mut());
        bound_msgs_mut(&mut self.sc, &mut msgs);
        let j = i - 1;
        if j >= msgs.len() {
            return false;
        }
        *msgs[j] = add(*msgs[j], 1);
        true
    }
}

/// Prove the all-cycles prefix-XOR final binding on inc.state plus the
/// packed-bit decomposition. Order: absorb (m0, final) · sum-check (claim =
/// pack(final) ⊕ pack(m0), verifier-side) · 64 bit claims.
pub fn twist_state_prove(
    tr: &mut Transcript,
    wit: &StateTapeWitness,
    ctx: &mut StageCtx,
) -> TwistStateProof {
    let n = wit.n;
    tr.absorb_bytes(dom::TWIST, &wit.m0.to_le_bytes());
    let final_state = wit.final_state();
    tr.absorb_bytes(dom::TWIST, &final_state.to_le_bytes());
    let incs_k: Vec<K> = wit.incs().iter().map(|&v| v as K).collect();
    let claim = add(final_state as K, wit.m0 as K);
    let inst = SumcheckInstance {
        num_vars: n,
        claim,
        products: vec![Product {
            factors: vec![Factor::Table(TableFactor::span(0, 0, n, incs_k.clone()))],
        }],
    };
    let sc = sc_prove_bound(tr, dom::TWIST, &inst);
    let raw = wit.incs();
    let mut inc_bits = Vec::with_capacity(ELL);
    for o in 0..ELL {
        let col: Vec<K> = (0..(1usize << n))
            .map(|j| ((raw[j] >> o) & 1) as u128)
            .collect();
        inc_bits.push(eval_mle(&col, &sc.rho));
    }
    absorb_flds(tr, dom::TWIST, &inc_bits);
    let pack: K = (0..ELL).fold(0, |acc, o| add(acc, mul(pack_weight(o), inc_bits[o])));
    assert_eq!(pack, sc.claim(0).unwrap(), "state inc packing check");
    push_inc_bits(ctx, &raw, &inc_bits, &sc.rho, Stage::TwistState);
    TwistStateProof {
        final_state,
        inc_bits,
        sc,
    }
}

pub fn twist_state_verify(
    tr: &mut Transcript,
    n: usize,
    m0: u64,
    cycles: u64,
    proof: &TwistStateProof,
    _ctx: &mut StageCtx,
) -> Result<(), String> {
    tr.absorb_bytes(dom::TWIST, &m0.to_le_bytes());
    tr.absorb_bytes(dom::TWIST, &proof.final_state.to_le_bytes());
    if !state_halted(proof.final_state) {
        return Err("final state not halted".into());
    }
    if state_retired(proof.final_state) > cycles {
        return Err("retired exceeds --cycles".into());
    }
    let claim = add(proof.final_state as K, m0 as K);
    let inst = SumcheckInstance {
        num_vars: n,
        claim,
        products: vec![Product {
            factors: vec![Factor::Table(TableFactor::span(
                0,
                0,
                n,
                vec![0u128; 1 << n],
            ))],
        }],
    };
    let rho = sc_verify_bound(tr, dom::TWIST, &inst, &proof.sc.sc)?;
    if rho != proof.sc.rho {
        return Err("state ρ* mismatch".into());
    }
    if proof.inc_bits.len() != ELL {
        return Err("state inc bit width".into());
    }
    absorb_flds(tr, dom::TWIST, &proof.inc_bits);
    let pack: K = (0..ELL).fold(0, |acc, o| add(acc, mul(pack_weight(o), proof.inc_bits[o])));
    if pack != proof.sc.claim(0)? {
        return Err("state inc packing check failed".into());
    }
    Ok(())
}

// ─── router shift stage ──────────────────────────────────────────────────────

#[derive(Clone)]
pub struct RouterShiftProof {
    pub claim: K,
    pub sc: BoundSc,
}

impl RouterShiftProof {
    pub fn messages(&self) -> Vec<K> {
        let mut v = vec![self.claim];
        v.extend(sc_msgs(&self.sc.sc));
        v
    }
    pub fn n_messages(&self) -> usize {
        self.messages().len()
    }
}

impl RouterShiftProof {
    pub fn flip_message(&mut self, i: usize) -> bool {
        let mut msgs: Vec<&mut K> = vec![&mut self.claim];
        bound_msgs_mut(&mut self.sc, &mut msgs);
        if i >= msgs.len() {
            return false;
        }
        *msgs[i] = add(*msgs[i], 1);
        true
    }
}

/// Prove side. Order: draw (r_o, r_j) · absorb êY · routing sum-check (factors
/// X/Qlo/Qhi windows ∪ j, public R̂sh). R̂sh claim checked in verify against
/// the public table. Outputs: X → store_copy-style segment, Qlo/Qhi → Shout.
pub fn router_shift_prove(
    tr: &mut Transcript,
    wit: &router::ShiftRouterWitness,
    n: usize,
    ctx: &mut StageCtx,
) -> RouterShiftProof {
    let r_o = challenge_vec(tr, dom::ROUTER, router::SH_O);
    let r_j = challenge_vec(tr, dom::ROUTER, n);
    let (x, qlo, qhi, y) = router::shift_tables(wit, n);
    let mut yt = vec![0u128; 1 << (router::SH_O + n)];
    for j in 0..(1usize << n) {
        for o in 0..64usize {
            yt[(j << router::SH_O) | o] = ((y[j] >> o) & 1) as u128;
        }
    }
    let mut pt = r_o.clone();
    pt.extend(r_j.iter().copied());
    let claim = eval_mle(&yt, &pt);
    absorb_fld(tr, dom::ROUTER, claim);
    ctx.record(
        PolyId::Segment(SEG_SHIFT_OUT),
        &pt,
        claim,
        Stage::VirtualSpartan,
        Stage::RouterShift,
    );

    let js = 21;
    let inst = SumcheckInstance {
        num_vars: js + n,
        claim,
        products: vec![Product {
            factors: vec![
                Factor::Eq {
                    tau: r_o.clone(),
                    first_var: 0,
                },
                Factor::Eq {
                    tau: r_j.clone(),
                    first_var: js,
                },
                Factor::Table(TableFactor {
                    id: 0,
                    vars: (14..14 + router::SH_U).chain(js..js + n).collect(),
                    vals: x.clone(),
                }),
                Factor::Table(TableFactor {
                    id: 1,
                    vars: (6..6 + router::SH_HLO).chain(js..js + n).collect(),
                    vals: qlo.clone(),
                }),
                Factor::Table(TableFactor {
                    id: 2,
                    vars: (8..8 + router::SH_HHI).chain(js..js + n).collect(),
                    vals: qhi.clone(),
                }),
                Factor::Table(TableFactor::span(
                    3,
                    0,
                    router::SH_O + router::SH_HLO + router::SH_HHI + router::SH_U,
                    router::rsh_table().to_vec(),
                )),
            ],
        }],
    };
    let sc = sc_prove_bound(tr, dom::ROUTER, &inst);

    // Ledger + components: X (bit table) → segment; Qlo/Qhi → Shout.
    let rho = &sc.rho;
    let mut xpt = rho[14..21].to_vec();
    xpt.extend(rho[js..].iter().copied());
    let xv = sc.claim(0).unwrap();
    ctx.push_g(PolyId::Segment(SEG_STORE_COPY_X), bits_of(&x), &xpt, xv);
    ctx.record(
        PolyId::Segment(SEG_STORE_COPY_X),
        &xpt,
        xv,
        Stage::RouterShift,
        Stage::Mosaic,
    );
    for (id, _table, range) in [(1usize, &qlo, 6..8), (2usize, &qhi, 8..14)] {
        let val = sc.claim(id).unwrap();
        let poly = PolyId::MosaicG(ctx.ids.next_virt);
        ctx.ids.next_virt += 1;
        let mut qpt = rho[range].to_vec();
        qpt.extend(rho[js..].iter().copied());
        // selector tables are Shout-bound (absorbed there; production proves
        // them via Shout over the selector ROM columns) — no G component.
        ctx.record(poly, &qpt, val, Stage::RouterShift, Stage::Shout);
    }
    RouterShiftProof { claim, sc }
}

pub fn router_shift_verify(
    tr: &mut Transcript,
    n: usize,
    proof: &RouterShiftProof,
    ctx: &mut StageCtx,
) -> Result<(), String> {
    let r_o = challenge_vec(tr, dom::ROUTER, router::SH_O);
    let r_j = challenge_vec(tr, dom::ROUTER, n);
    let mut pt = r_o.clone();
    pt.extend(r_j.iter().copied());
    absorb_fld(tr, dom::ROUTER, proof.claim);
    if !ctx.discharge_matching(
        Stage::RouterShift,
        PolyId::Segment(SEG_SHIFT_OUT),
        proof.claim,
    ) {
        return Err("êY prior claim not found".into());
    }
    let js = 21;
    // structure-only factor table; the public claim is checked via the
    // sparse closed form (eval_rsh_public).
    let rsh = vec![0u128; 1 << 21];
    let inst = SumcheckInstance {
        num_vars: js + n,
        claim: proof.claim,
        products: vec![Product {
            factors: vec![
                Factor::Eq {
                    tau: r_o,
                    first_var: 0,
                },
                Factor::Eq {
                    tau: r_j,
                    first_var: js,
                },
                Factor::Table(TableFactor {
                    id: 0,
                    vars: (14..14 + router::SH_U).chain(js..js + n).collect(),
                    vals: vec![0u128; 1 << (router::SH_U + n)],
                }),
                Factor::Table(TableFactor {
                    id: 1,
                    vars: (6..6 + router::SH_HLO).chain(js..js + n).collect(),
                    vals: vec![0u128; 1 << (router::SH_HLO + n)],
                }),
                Factor::Table(TableFactor {
                    id: 2,
                    vars: (8..8 + router::SH_HHI).chain(js..js + n).collect(),
                    vals: vec![0u128; 1 << (router::SH_HHI + n)],
                }),
                Factor::Table(TableFactor::span(3, 0, 21, rsh.clone())),
            ],
        }],
    };
    let rho = sc_verify_bound(tr, dom::ROUTER, &inst, &proof.sc.sc)?;
    if rho != proof.sc.rho {
        return Err("shift ρ* mismatch".into());
    }
    let rsh_claim = proof.sc.claim(3)?;
    if rsh_claim != eval_rsh_public(&rho[..21]) {
        return Err("R̂sh claim ≠ public table".into());
    }
    Ok(())
}

/// Rsh at a general 21-var point from the sparse support list
/// (index = o | h_lo<<6 | h_hi<<8 | u<<14): O(|support|) eq weights instead
/// of a 2^21 dense-table evaluation (the verifier never touches the table).
pub fn eval_rsh_public(pt: &[K]) -> K {
    assert_eq!(pt.len(), 21);
    let mut acc: K = 0;
    for (idx, one) in router::rsh_support() {
        if one == 1 {
            let mut e: K = 1;
            for t in 0..21 {
                e = mul(e, add(add(1, pt[t]), ((idx >> t) & 1) as u128));
            }
            acc = add(acc, e);
        }
    }
    acc
}

// ─── router store stage ──────────────────────────────────────────────────────

#[derive(Clone)]
pub struct RouterStoreProof {
    pub sc: BoundSc,
    /// LB_t(ρ*_j): the direct lowbits-segment claims.
    pub lb: [K; router::ST_A],
}

impl RouterStoreProof {
    pub fn messages(&self) -> Vec<K> {
        let mut v = self.lb.to_vec();
        v.extend(sc_msgs(&self.sc.sc));
        v
    }
    pub fn n_messages(&self) -> usize {
        self.messages().len()
    }
}

impl RouterStoreProof {
    pub fn flip_message(&mut self, i: usize) -> bool {
        let mut msgs: Vec<&mut K> = Vec::new();
        msgs.extend(self.lb.iter_mut());
        bound_msgs_mut(&mut self.sc, &mut msgs);
        if i >= msgs.len() {
            return false;
        }
        *msgs[i] = add(*msgs[i], 1);
        true
    }
}

/// Prove side. The claim (the fresh inc.ram claim Σ w_o b_o) is derived from
/// the TwistRam messages — not re-absorbed. Order: sum-check · absorb LB_t ·
/// eq-binding identity checks. Outputs: store_copy X, selector (→Shout),
/// lowbits (×3, direct).
pub fn router_store_prove(
    tr: &mut Transcript,
    wit: &router::StoreRouterWitness,
    r_o: &[K],
    r_j: &[K],
    n: usize,
    ctx: &mut StageCtx,
) -> RouterStoreProof {
    let (x, q) = router::store_tables(wit, n);
    let wts = twist::word_weights(r_o);
    let mut inc = vec![0u128; 1 << n];
    for j in 0..(1usize << n) {
        let v = router::store_inc(wit, j);
        let mut cw: K = 0;
        for o in 0..64usize {
            if (v >> o) & 1 == 1 {
                cw = add(cw, wts[o]);
            }
        }
        inc[j] = cw;
    }
    let claim = eval_mle(&inc, &r_j);
    let js = router::ST_H + router::ST_U + router::ST_A;
    let rc = router::rst_compressed_public(r_o);
    let mut fs: Vec<Factor> = vec![
        Factor::Eq {
            tau: r_j.to_vec(),
            first_var: js,
        },
        Factor::Table(TableFactor {
            id: 0,
            vars: (router::ST_H..router::ST_H + router::ST_U)
                .chain(js..js + n)
                .collect(),
            vals: x.clone(),
        }),
        Factor::Table(TableFactor {
            id: 1,
            vars: (0..router::ST_H).chain(js..js + n).collect(),
            vals: q.clone(),
        }),
        Factor::Table(TableFactor::span(2, 0, js, rc)),
    ];
    for t in 0..router::ST_A {
        let mut et = vec![0u128; 1 << (1 + n)];
        for j in 0..(1usize << n) {
            for b in 0..2usize {
                et[(j << 1) | b] = add(add(1, b as u128), wit.lowbits[j][t] as u128);
            }
        }
        fs.push(Factor::Table(TableFactor {
            id: 3 + t,
            vars: [router::ST_H + router::ST_U + t]
                .into_iter()
                .chain(js..js + n)
                .collect(),
            vals: et,
        }));
    }
    let inst = SumcheckInstance {
        num_vars: js + n,
        claim,
        products: vec![Product { factors: fs }],
    };
    let sc = sc_prove_bound(tr, dom::ROUTER, &inst);
    let rho = &sc.rho;
    let mut lb = [0u128; router::ST_A];
    for t in 0..router::ST_A {
        let col: Vec<K> = (0..(1usize << n))
            .map(|j| wit.lowbits[j][t] as u128)
            .collect();
        lb[t] = eval_mle(&col, &rho[js..]);
    }
    absorb_flds(tr, dom::ROUTER, &lb);
    for t in 0..router::ST_A {
        let expected = add(add(1, rho[router::ST_H + router::ST_U + t]), lb[t]);
        assert_eq!(sc.claim(3 + t).unwrap(), expected, "lowbits eq-binding");
    }

    // Ledger + components.
    let mut xpt = rho[router::ST_H..router::ST_H + router::ST_U].to_vec();
    xpt.extend(rho[js..].iter().copied());
    let xv = sc.claim(0).unwrap();
    ctx.push_g(PolyId::Segment(SEG_STORE_COPY), bits_of(&x), &xpt, xv);
    ctx.record(
        PolyId::Segment(SEG_STORE_COPY),
        &xpt,
        xv,
        Stage::RouterStore,
        Stage::Mosaic,
    );
    let qv = sc.claim(1).unwrap();
    let mut qpt = rho[..router::ST_H].to_vec();
    qpt.extend(rho[js..].iter().copied());
    let vpoly = PolyId::MosaicG(ctx.ids.next_virt);
    ctx.ids.next_virt += 1;
    // selector claim: Shout-bound, no G component (see router_shift_prove).
    ctx.record(vpoly, &qpt, qv, Stage::RouterStore, Stage::Shout);
    for (t, &l) in lb.iter().enumerate() {
        let col: Vec<u8> = wit.lowbits.iter().map(|w| w[t]).collect();
        let poly = PolyId::Segment(SEG_LOWBITS);
        ctx.push_g(poly, col, &rho[js..], l);
        ctx.record(poly, &rho[js..], l, Stage::RouterStore, Stage::Mosaic);
    }
    RouterStoreProof { sc, lb }
}

pub fn router_store_verify(
    tr: &mut Transcript,
    r_o: &[K],
    r_j: &[K],
    n: usize,
    fresh_claim: K,
    proof: &RouterStoreProof,
    ctx: &mut StageCtx,
) -> Result<(), String> {
    let js = router::ST_H + router::ST_U + router::ST_A;
    let rc = router::rst_compressed_public(r_o);
    let mut fs: Vec<Factor> = vec![
        Factor::Eq {
            tau: r_j.to_vec(),
            first_var: js,
        },
        Factor::Table(TableFactor {
            id: 0,
            vars: (router::ST_H..router::ST_H + router::ST_U)
                .chain(js..js + n)
                .collect(),
            vals: vec![0u128; 1 << (router::ST_U + n)],
        }),
        Factor::Table(TableFactor {
            id: 1,
            vars: (0..router::ST_H).chain(js..js + n).collect(),
            vals: vec![0u128; 1 << (router::ST_H + n)],
        }),
        Factor::Table(TableFactor::span(2, 0, js, rc.clone())),
    ];
    for t in 0..router::ST_A {
        fs.push(Factor::Table(TableFactor {
            id: 3 + t,
            vars: [router::ST_H + router::ST_U + t]
                .into_iter()
                .chain(js..js + n)
                .collect(),
            vals: vec![0u128; 1 << (1 + n)],
        }));
    }
    let inst = SumcheckInstance {
        num_vars: js + n,
        claim: fresh_claim,
        products: vec![Product { factors: fs }],
    };
    let rho = sc_verify_bound(tr, dom::ROUTER, &inst, &proof.sc.sc)?;
    if rho != proof.sc.rho {
        return Err("store ρ* mismatch".into());
    }
    let rc_claim = proof.sc.claim(2)?;
    if rc_claim != eval_mle(&rc, &rho[..js]) {
        return Err("R̂c claim ≠ public table".into());
    }
    absorb_flds(tr, dom::ROUTER, &proof.lb);
    for t in 0..router::ST_A {
        let expected = add(add(1, rho[router::ST_H + router::ST_U + t]), proof.lb[t]);
        if proof.sc.claim(3 + t)? != expected {
            return Err("lowbits eq-binding failed".into());
        }
    }
    let found = ctx.ledger.entries().iter().position(|e| {
        !e.discharged
            && e.consumer == Stage::RouterStore
            && e.claim.value == fk256(fresh_claim)
            && matches!(e.claim.poly, PolyId::Packed(_))
    });
    match found {
        Some(i) => ctx.ledger.discharge(i),
        None => return Err("fresh inc claim not found for store stage".into()),
    }
    Ok(())
}

// ─── shout stage ─────────────────────────────────────────────────────────────

pub struct ShoutStageProof {
    pub claims: shout::ShoutClaims,
    pub alpha0: K,
    pub alpha: Vec<K>,
    pub gamma: Vec<K>,
    pub sc: BoundSc,
    /// ROM-column claims at ρ*_addr (decomposing the Φ̂ claim).
    pub rom_cols: Vec<K>,
}

impl ShoutStageProof {
    pub fn messages(&self) -> Vec<K> {
        let mut v = self.claims.bits.clone();
        v.extend(self.claims.values.clone());
        v.push(self.alpha0);
        v.extend(self.alpha.clone());
        v.extend(self.gamma.clone());
        v.extend(sc_msgs(&self.sc.sc));
        v.extend(self.rom_cols.clone());
        v
    }
    pub fn n_messages(&self) -> usize {
        self.messages().len()
    }
    pub fn flip_message(&mut self, i: usize) -> bool {
        let mut msgs: Vec<&mut K> = Vec::new();
        msgs.extend(self.claims.bits.iter_mut());
        msgs.extend(self.claims.values.iter_mut());
        msgs.push(&mut self.alpha0);
        msgs.extend(self.alpha.iter_mut());
        msgs.extend(self.gamma.iter_mut());
        bound_msgs_mut(&mut self.sc, &mut msgs);
        msgs.extend(self.rom_cols.iter_mut());
        if i >= msgs.len() {
            return false;
        }
        *msgs[i] = add(*msgs[i], 1);
        true
    }
}

fn nonzero_fld(tr: &mut Transcript, d: u32) -> K {
    loop {
        let x = challenge_fld(tr, d);
        if x != 0 {
            return x;
        }
    }
}

/// Absorb every outstanding consumer=Shout claim (index/selector claims from
/// the twist/router stages) into the transcript and discharge it. Production
/// proves those by additional Shout instances over the selector columns; the
/// absorb binds them end-to-end meanwhile (Q2 in questions.md).
fn absorb_outstanding_shout(tr: &mut Transcript, ctx: &mut StageCtx) {
    for (_, _, v) in ctx.claims_for(Stage::Shout) {
        absorb_fld(tr, dom::SHOUT, v);
    }
    ctx.discharge_all_for(Stage::Shout);
}

/// Prove side. Order: absorb outstanding Shout-bound claims · draw rc ·
/// absorb (bit, value) claims · draw α0, α, γ · bytecode sum-check · absorb
/// the c ROM-column claims + Φ̂ combination check.
pub fn shout_stage_prove(
    tr: &mut Transcript,
    rom: &[Vec<K>],
    comps: &[Component],
    n: usize,
    col_bits: usize,
    ctx: &mut StageCtx,
) -> ShoutStageProof {
    let a = rom[0].len().trailing_zeros() as usize;
    let d = comps.len();
    assert_eq!(a % d, 0);
    let w = a / d;
    let c = rom.len();
    absorb_outstanding_shout(tr, ctx);
    let rc = challenge_vec(tr, dom::SHOUT, n);
    let addrs = fetch_addrs(comps, w, n);
    let claims = shout::true_claims(rom, &addrs, a, n, &rc);
    absorb_flds(tr, dom::SHOUT, &claims.bits);
    absorb_flds(tr, dom::SHOUT, &claims.values);
    let alpha0 = nonzero_fld(tr, dom::SHOUT);
    let alpha = challenge_vec(tr, dom::SHOUT, a);
    let gamma = challenge_vec(tr, dom::SHOUT, c);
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
    let mut claim: K = alpha0;
    for t in 0..a {
        claim = add(claim, mul(alpha[t], claims.bits[t]));
    }
    for h in 0..c {
        claim = add(claim, mul(gamma[h], claims.values[h]));
    }
    let mut fs = vec![Factor::Eq {
        tau: rc,
        first_var: a,
    }];
    fs.extend(comp_table_factors(comps, a, n, 0));
    fs.push(Factor::Table(TableFactor::span(d, 0, a, phi)));
    let inst = SumcheckInstance {
        num_vars: a + n,
        claim,
        products: vec![Product { factors: fs }],
    };
    let sc = sc_prove_bound(tr, dom::SHOUT, &inst);
    let addr_pt = sc.rho[..a].to_vec();
    let mut rom_cols = Vec::with_capacity(c);
    for col in rom {
        rom_cols.push(eval_mle(col, &addr_pt));
    }
    absorb_flds(tr, dom::SHOUT, &rom_cols);
    let mut want: K = alpha0;
    for t in 0..a {
        want = add(want, mul(alpha[t], addr_pt[t]));
    }
    for (h, &rcv) in rom_cols.iter().enumerate() {
        want = add(want, mul(gamma[h], rcv));
    }
    assert_eq!(sc.claim(d).unwrap(), want, "Φ̂ combination check");

    // Ledger + components: comps → Aux(oh.pc); ROM cols → Rom(col).
    for (i, comp) in comps.iter().enumerate() {
        push_component_claim(
            ctx,
            comp,
            &comp_points(&sc.rho, i, w, a),
            sc.claim(i).unwrap(),
            Stage::Shout,
        );
    }
    // ROM claims: the statement point is (ρ*_addr || column-selector bits)
    // over the committed concatenation of c K-valued columns (Q3 layout).
    for (h, &rcv) in rom_cols.iter().enumerate() {
        let mut pt = addr_pt.clone();
        for b in 0..col_bits {
            pt.push(((h >> b) & 1) as u128);
        }
        ctx.record(PolyId::Rom(h as u32), &pt, rcv, Stage::Shout, Stage::Mosaic);
    }
    ShoutStageProof {
        claims,
        alpha0,
        alpha,
        gamma,
        sc,
        rom_cols,
    }
}

fn fetch_addrs(comps: &[Component], w: usize, n: usize) -> Vec<usize> {
    let comp = &comps[0];
    let mut addrs = vec![0usize; 1 << n];
    for j in 0..(1usize << n) {
        for u in 0..(1usize << w) {
            if comp[(j << w) | u] == 1 {
                addrs[j] = u;
            }
        }
    }
    addrs
}

pub fn shout_stage_verify(
    tr: &mut Transcript,
    rom_cols_count: usize,
    a: usize,
    d: usize,
    n: usize,
    proof: &ShoutStageProof,
    ctx: &mut StageCtx,
) -> Result<(), String> {
    let c = rom_cols_count;
    absorb_outstanding_shout(tr, ctx);
    let rc = challenge_vec(tr, dom::SHOUT, n);
    if proof.claims.bits.len() != a || proof.claims.values.len() != c {
        return Err("shout claim shape".into());
    }
    absorb_flds(tr, dom::SHOUT, &proof.claims.bits);
    absorb_flds(tr, dom::SHOUT, &proof.claims.values);
    let alpha0 = nonzero_fld(tr, dom::SHOUT);
    let alpha = challenge_vec(tr, dom::SHOUT, a);
    let gamma = challenge_vec(tr, dom::SHOUT, c);
    if alpha0 != proof.alpha0 || alpha != proof.alpha || gamma != proof.gamma {
        return Err("shout challenge mismatch".into());
    }
    let mut claim: K = alpha0;
    for t in 0..a {
        claim = add(claim, mul(alpha[t], proof.claims.bits[t]));
    }
    for h in 0..c {
        claim = add(claim, mul(gamma[h], proof.claims.values[h]));
    }
    let mut fs = vec![Factor::Eq {
        tau: rc,
        first_var: a,
    }];
    for i in 0..d {
        fs.push(Factor::Table(TableFactor::span(
            i,
            0,
            a + n,
            vec![0u128; 1 << (a + n)],
        )));
    }
    fs.push(Factor::Table(TableFactor::span(
        d,
        0,
        a,
        vec![0u128; 1 << a],
    )));
    let inst = SumcheckInstance {
        num_vars: a + n,
        claim,
        products: vec![Product { factors: fs }],
    };
    let rho = sc_verify_bound(tr, dom::SHOUT, &inst, &proof.sc.sc)?;
    if rho != proof.sc.rho {
        return Err("shout ρ* mismatch".into());
    }
    let addr_pt = rho[..a].to_vec();
    if proof.rom_cols.len() != c {
        return Err("ROM column claim count".into());
    }
    absorb_flds(tr, dom::SHOUT, &proof.rom_cols);
    let mut want: K = alpha0;
    for t in 0..a {
        want = add(want, mul(alpha[t], addr_pt[t]));
    }
    for (h, &rcv) in proof.rom_cols.iter().enumerate() {
        want = add(want, mul(gamma[h], rcv));
    }
    if proof.sc.claim(d)? != want {
        return Err("Φ̂ combination check failed".into());
    }
    Ok(())
}

// ─── mosaic stage ────────────────────────────────────────────────────────────

use mpcs::commit::{commit, LigeritoParams};
use mpcs::evalarg::{verify as eval_verify, LigeritoProof, LigeritoProver};
use mpcs::mosaic::{self, MosaicLayout};
use mpcs::ringswitch::{check_ringswitch, pack_bits, prove_ringswitch_with_eval, RingSwitchProof};

/// P_G needs ≥ 2^6 K-elements for the Ligerito eval-arg: l ≥ 13, and the
/// layout must fit Σ 2^{l_i} ≤ 2^l.
const MOSAIC_MIN_L: usize = 13;

fn mosaic_log_len(log_lens: &[usize]) -> usize {
    let total: u128 = log_lens.iter().map(|&li| 1u128 << li).sum();
    let need = usize::try_from(128 - total.leading_zeros()).unwrap_or(63);
    log_lens
        .iter()
        .copied()
        .max()
        .unwrap_or(0)
        .max(MOSAIC_MIN_L)
        .max(need)
}

#[derive(Clone)]
pub struct MosaicStageProof {
    /// Component statements in registry order (cross-checked vs the ledger).
    pub comp_points: Vec<Vec<K>>,
    pub comp_values: Vec<K>,
    pub batch: mosaic::BatchOutput,
    pub rs: RingSwitchProof,
    pub eval_g: LigeritoProof,
    /// ROM openings: (statement point, value, eval-arg) per ROM column claim.
    pub eval_rom: Vec<(Vec<K>, K, LigeritoProof)>,
    /// RAM0 openings: (statement point, value, eval-arg) per Î claim.
    pub eval_ram0: Vec<(Vec<K>, K, LigeritoProof)>,
}

impl MosaicStageProof {
    pub fn messages(&self) -> Vec<K> {
        let mut v = Vec::new();
        for p in &self.comp_points {
            v.extend(p.clone());
        }
        v.extend(self.comp_values.clone());
        for m in &self.batch.round_msgs {
            v.extend(m.iter().flat_map(|&x| f256_words(x)));
        }
        v.extend(f256_words(self.batch.v_G));
        v.extend(self.rs.s.iter().flat_map(|&x| f256_words(x)));
        for r in &self.rs.rounds {
            v.extend(r.iter().flat_map(|&x| f256_words(x)));
        }
        v.extend(f256_words(self.rs.final_value));
        v.extend(
            self.eval_g
                .rounds
                .iter()
                .flat_map(|r| r.iter().flat_map(|&x| f256_words(x))),
        );
        v.extend(f256_words(self.eval_g.w));
        for (pt, val, _) in &self.eval_rom {
            v.extend(pt.clone());
            v.push(*val);
        }
        for (pt, val, _) in &self.eval_ram0 {
            v.extend(pt.clone());
            v.push(*val);
        }
        v
    }
    pub fn n_messages(&self) -> usize {
        self.messages().len()
    }
    pub fn flip_message(&mut self, i: usize) -> bool {
        // Segment layout: header fields, then per-opening (point..., value).
        let mut segs: Vec<(usize, usize)> = Vec::new(); // (pt len, 1 value) pairs
        for p in &self.comp_points {
            segs.push((p.len(), 0));
        }
        segs.push((0, 1)); // comp_values block start marker
        let mut count = 0usize;
        // comp_points then comp_values
        for p in &self.comp_points {
            count += p.len();
        }
        count += self.comp_values.len();
        count += (self.batch.round_msgs.len() * 3 + 1) * 2;
        count += (self.rs.s.len() + self.rs.rounds.len() * 3 + 1) * 2;
        count += (self.eval_g.rounds.len() * 3 + 1) * 2;
        let mut open_offs: Vec<usize> = Vec::new();
        for (pt, _, _) in self.eval_rom.iter().chain(self.eval_ram0.iter()) {
            open_offs.push(count);
            count += pt.len() + 1;
        }
        if i >= count {
            return false;
        }
        let mut idx = i;
        for (p_i, p) in self.comp_points.iter_mut().enumerate() {
            let _ = p_i;
            if idx < p.len() {
                p[idx] = add(p[idx], 1);
                return true;
            }
            idx -= p.len();
        }
        if idx < self.comp_values.len() {
            let c = &mut self.comp_values[idx];
            *c = add(*c, 1);
            return true;
        }
        idx -= self.comp_values.len();
        {
            let n = (self.batch.round_msgs.len() * 3 + 1) * 2;
            if idx < n {
                if idx / 2 == self.batch.round_msgs.len() * 3 {
                    flip_f256_limb(&mut self.batch.v_G, idx);
                } else {
                    let flat = idx / 2;
                    flip_f256_limb(&mut self.batch.round_msgs[flat / 3][flat % 3], idx);
                }
                return true;
            }
            idx -= n;
        }
        {
            let base = self.rs.s.len() * 2;
            let nrs = base + (self.rs.rounds.len() * 3 + 1) * 2;
            if idx < nrs {
                if idx < base {
                    flip_f256_limb(&mut self.rs.s[idx / 2], idx);
                } else {
                    let j = idx - base;
                    if j / 2 == self.rs.rounds.len() * 3 {
                        flip_f256_limb(&mut self.rs.final_value, idx);
                    } else {
                        let flat = j / 2;
                        flip_f256_limb(&mut self.rs.rounds[flat / 3][flat % 3], idx);
                    }
                }
                return true;
            }
            idx -= nrs;
        }
        {
            let neg = (self.eval_g.rounds.len() * 3 + 1) * 2;
            if idx < neg {
                if idx / 2 == self.eval_g.rounds.len() * 3 {
                    flip_f256_limb(&mut self.eval_g.w, idx);
                } else {
                    let flat = idx / 2;
                    flip_f256_limb(&mut self.eval_g.rounds[flat / 3][flat % 3], idx);
                }
                return true;
            }
            idx -= neg;
        }
        for (k, off) in open_offs.iter().enumerate() {
            let _ = off;
            let total_open = self.eval_rom.len() + self.eval_ram0.len();
            let _ = total_open;
            let rom_len = self.eval_rom.len();
            let (pt, val) = if k < rom_len {
                let (pt, val, _) = &mut self.eval_rom[k];
                (pt, val)
            } else {
                let (pt, val, _) = &mut self.eval_ram0[k - rom_len];
                (pt, val)
            };
            if idx < pt.len() {
                pt[idx] = add(pt[idx], 1);
                return true;
            }
            if idx == pt.len() {
                *val = add(*val, 1);
                return true;
            }
            idx -= pt.len() + 1;
        }
        false
    }
}

/// Verifier-side public inputs: preprocess commitments + params.
pub struct MosaicPublic {
    pub rom_params: LigeritoParams,
    pub cm_rom: [u8; 32],
    pub ram0_params: LigeritoParams,
    pub cm_ram0: [u8; 32],
    /// committed table log-len (for statement padding).
    pub rom_log_len: usize,
    pub ram0_log_len: usize,
}

/// Prover-side committed tables backing [`MosaicPublic`].
pub struct MosaicProverTables {
    pub rom: Vec<FK>,
    pub ram0: Vec<FK>,
}
// ─── OWT: the OUTPUT-WINDOW TELESCOPE ([repr stage 2], page 05) ──────────────
//
// The paper has NO output tape (§5.1 l.1288-1293 + Remark 4: outputs bind
// as public data at the boundary via an extra sum-check over the instance
// coordinates): ECALL-3 emissions are byte-granular sub-word stores into
// the machine-reserved output window of the RAM instance (the store Router
// places the lanes per §5.4, "commits to no additional polynomials"), and
// THIS stage binds the window's final content to the PUBLIC output `out`:
//
//   v* = Σ_j eq(rho_j, j) · Π_{c<RAM_D} comp_c(σ_c, j) · IncW(j)
//
// with ρ27 = [rho_k(17) ‖ 0…01] the window-word point (rho_k drawn over
// the window's 2^17 words; the high address bits are the base OUTW = 2^26),
// σ_c = ρ27's 3-bit slices, comp_c the TwistRam WRITE-sequence one-hot
// components (the factor column eq3(σ_c, compval_c(j)); the one-hot lift
// makes the factor's final a DIRECT claim on the committed comp table at
// [σ_c ‖ rho_j]), IncW the packed write increment. The fixed high slices
// zero every non-window write's factor product, so the honest summand
// lives exactly on the emissions' stores. The claim:
//
//   v* = fold(out')(rho_k) ⊕ eq(rho_k, wl) · H*
//
// with out' = out zero-padded to the window (the verifier folds it), wl =
// (|out|−1) >> 3, and H* the final pending word — the last emission's
// overflow, never stored; prover-claimed, validated by this equation (a
// wrong H* shifts v* off what the committed increments sum to). EXACT:
// append-only disjoint lanes ⇒ XOR = concatenation inside the increments
// (the retired tape's own argument, MMEM §2.3), and the random rho_k makes
// the bind position-exact — misplaced, duplicated or permuted bytes all
// break it, which subsumes the retired scan link's duty (page 05 §2).

/// The output window's word base in the RAM word space (bit 26; the window
/// [OUTW, OUTW + 2^17) holds 1 MiB of bytes = OUTPUT_CAP).
pub const OUTW: usize = 1 << 26;
/// log2 of the window's word count.
pub const OUTW_LOG: usize = 17;

/// wl — the last output word index (no H-term for the empty output).
fn owt_last_word(out_len: usize) -> Option<usize> {
    out_len.checked_sub(1).map(|i| i >> 3)
}

/// The verifier-side fold of `out` zero-padded to the window, at rho_k.
pub fn owt_fold_out(out: &[u8], rho_k: &[K]) -> K {
    debug_assert_eq!(rho_k.len(), OUTW_LOG);
    let mut words = vec![0u64; 1usize << OUTW_LOG];
    for (i, &b) in out.iter().enumerate() {
        words[i >> 3] |= (b as u64) << (8 * (i & 7));
    }
    let eqw = eq_table(rho_k);
    let mut acc: K = 0;
    for (wk, &w) in words.iter().enumerate() {
        if w != 0 && eqw[wk] != 0 {
            acc = add(acc, mul(eqw[wk], w as u128));
        }
    }
    acc
}

/// eq(rho, idx).
fn owt_eq_at(rho: &[K], idx: usize) -> K {
    let mut acc: K = 1;
    for (i, &r) in rho.iter().enumerate() {
        let bit = ((idx >> i) & 1) as u128;
        acc = mul(acc, add(add(1, r), bit));
    }
    acc
}

/// The public claim constant v* (both sides compute it identically).
pub fn owt_public_claim(out: &[u8], rho_k: &[K], h_star: u64) -> K {
    let mut v = owt_fold_out(out, rho_k);
    if let Some(wl) = owt_last_word(out.len()) {
        v = add(v, mul(owt_eq_at(rho_k, wl), h_star as u128));
    }
    v
}

/// The OWT wire proof: H* + the bound sum-check + the 64 IncW bit claims.
#[derive(Clone)]
pub struct OwtProof {
    pub h_star: u128,
    pub sc: BoundSc,
    pub inc_bits: Vec<K>,
}

/// The per-comp slice points σ_c of ρ27 = [rho_k ‖ OUTW's bits].
fn owt_slice_points(rho_k: &[K]) -> Vec<Vec<K>> {
    let (a, d) = owt_dims();
    let w = a / d;
    let mut rho27: Vec<K> = rho_k.to_vec();
    for i in OUTW_LOG..a {
        rho27.push(((i == a - 1) as u128));
    }
    (0..d).map(|c| rho27[c * w..(c + 1) * w].to_vec()).collect()
}

fn owt_dims() -> (usize, usize) {
    (crate::memwire::RAM_A, crate::memwire::RAM_D)
}

/// compval_c(j): chunk c of cycle j's write address.
fn owt_compval(write_addrs: &[usize], j: usize, c: usize) -> usize {
    let (a, d) = owt_dims();
    let w = a / d;
    (write_addrs[j] >> (c * w)) & ((1usize << w) - 1)
}

/// The sum-check instance (tables filled for the prover; empty for the
/// verifier — the bound verifier reads only ids/windows/lengths).
fn owt_instance(
    n: usize,
    claim: K,
    slices: &[Vec<K>],
    tables: Option<(&[usize], &[u64])>,
) -> SumcheckInstance {
    let (a, d) = owt_dims();
    let _ = a;
    // [the PLAIN-SUM form] the summand is Π_c eq3(σ_c, compval_c(j))·inc_j
    // with NO eq(rho_j,·) factor: the j-rounds sum the increments PLAINLY
    // (Σ_j eq27·inc = the window MLE at rho_k — an eq factor would turn
    // the sum into a random-point MLE of the wrong column).
    let vars: Vec<usize> = (0..n).collect();
    let mut factors: Vec<Factor> = Vec::with_capacity(d + 1);
    for c in 0..d {
        let vals = match tables {
            Some((addrs, _)) => {
                let tab = eq_table(&slices[c]);
                (0..1usize << n)
                    .map(|j| tab[owt_compval(addrs, j, c)])
                    .collect()
            }
            None => Vec::new(),
        };
        factors.push(Factor::Table(TableFactor {
            id: c,
            vars: vars.clone(),
            vals,
        }));
    }
    let inc_vals: Vec<K> = match tables {
        Some((_, incs)) => incs[..1usize << n].iter().map(|&v| v as u128).collect(),
        None => Vec::new(),
    };
    factors.push(Factor::Table(TableFactor {
        id: d,
        vars,
        vals: inc_vals,
    }));
    SumcheckInstance {
        num_vars: n,
        claim,
        products: vec![Product { factors }],
    }
}

pub struct OwtStageOut {
    pub proof: OwtProof,
    /// 9 comp claims at [σ_c ‖ rho_j] + 64 IncW bit claims at [c ‖ rho_j].
    pub claims: Vec<(u32, Vec<K>, K)>,
}

pub fn owt_stage_prove(
    tr: &mut Transcript,
    write_addrs: &[usize],
    incs: &[u64],
    out: &[u8],
    log_t: u32,
    h_star: u64,
) -> OwtStageOut {
    let n = log_t as usize;
    let (a, d) = owt_dims();
    let t = 1usize << n;
    // transcript order: absorb H*, draw rho_k, compute+absorb v*, draw
    // rho_j, run the bound sum-check, absorb the inc bits.
    tr.absorb_field(dom::TWIST, FK(h_star as u128));
    let rho_k: Vec<K> = (0..OUTW_LOG).map(|_| challenge_fld(tr, dom::TWIST)).collect();
    let slices = owt_slice_points(&rho_k);
    let v_star = owt_public_claim(out, &rho_k, h_star);
    tr.absorb_field(dom::TWIST, FK(v_star));
    let rho_j: Vec<K> = Vec::new();
    let inst = owt_instance(n, v_star, &slices, Some((write_addrs, incs)));
    if std::env::var("OWT_DEBUG").is_ok() {
        // direct round-0 sum: Σ_j eq(rho_j,j)·Π_c eq3(σ_c, compval)·inc
        let t = 1usize << n;
        let eqj = eq_table(&rho_j);
        let mut direct: K = 0;
        for j in 0..t {
            let mut m: K = 1;
            for (c, sl) in slices.iter().enumerate() {
                let tab = eq_table(sl);
                m = mul(m, tab[owt_compval(write_addrs, j, c)]);
            }
            direct = add(direct, mul(mul(eqj[j], m), incs[j] as u128));
        }
        // window MLE straight from the writes (bypassing the comp factors)
        let mut wwin: K = 0;
        for j in 0..t {
            let a = write_addrs[j];
            if a >= OUTW && a < OUTW + (1usize << OUTW_LOG) {
                let k = a - OUTW;
                wwin = add(wwin, mul(owt_eq_at(&rho_k, k), incs[j] as u128));
            }
        }
        let foldv = owt_fold_out(out, &rho_k);
        let wl = owt_last_word(out.len());
        let eqwl = wl.map_or(0, |w| owt_eq_at(&rho_k, w));
        eprintln!(
            "OWTDBG v_star={v_star:x} direct={direct:x} wwin={wwin:x} fold={foldv:x} eqwl={eqwl:x} h={h_star:x}"
        );
    }
    let sc = sc_prove_bound(tr, dom::TWIST, &inst);
    // the IncW packed final decomposes into 64 bit claims (the fresh-claim
    // pattern): Σ 2^c·b_c == packed, bits absorbed then PCS-checked.
    let packed = sc.claim(d).expect("packed inc final");
    let bits: Vec<K> = (0..64)
        .map(|c| {
            let col: Vec<K> = (0..t).map(|j| ((incs[j] >> c) & 1) as u128).collect();
            eval_mle(&col, &sc.rho)
        })
        .collect();
    let mut wacc: K = 0;
    for (c, &b) in bits.iter().enumerate() {
        wacc = add(wacc, mul(1u128 << c, b));
    }
    assert_eq!(wacc, packed, "owt: inc packed identity");
    for &b in &bits {
        tr.absorb_field(dom::TWIST, FK(b));
    }
    let mut claims = Vec::with_capacity(d + 64);
    for c in 0..d {
        let val = sc.claim(c).expect("comp final");
        let mut pt = slices[c].clone();
        pt.extend(sc.rho.iter().copied());
        claims.push((crate::memwire::AUX_OH_RAMW + c as u32, pt, val));
    }
    for (c, &b) in bits.iter().enumerate() {
        let mut pt: Vec<K> = (0..6).map(|i| (((c as u64) >> i) & 1) as u128).collect();
        pt.extend(sc.rho.iter().copied());
        claims.push((crate::memwire::AUX_INC_RAM, pt, b));
    }
    OwtStageOut {
        proof: OwtProof {
            h_star: h_star as u128,
            sc,
            inc_bits: bits,
        },
        claims,
    }
}

pub fn owt_stage_verify(
    tr: &mut Transcript,
    out: &[u8],
    log_t: u32,
    proof: &OwtProof,
) -> Result<Vec<(u32, Vec<K>, K)>, String> {
    let n = log_t as usize;
    let (_a, d) = owt_dims();
    if proof.inc_bits.len() != 64 {
        return Err("owt: inc bit count".into());
    }
    tr.absorb_field(dom::TWIST, FK(proof.h_star));
    let rho_k: Vec<K> = (0..OUTW_LOG).map(|_| challenge_fld(tr, dom::TWIST)).collect();
    let slices = owt_slice_points(&rho_k);
    let v_star = owt_public_claim(out, &rho_k, proof.h_star as u64);
    tr.absorb_field(dom::TWIST, FK(v_star));
    let inst = owt_instance(n, v_star, &slices, None);
    let rho = sc_verify_bound(tr, dom::TWIST, &inst, &proof.sc.sc)?;
    if rho != proof.sc.rho {
        return Err("owt: rho echo mismatch".into());
    }
    let packed = proof.sc.claim(d)?;
    let mut wacc: K = 0;
    for (c, &b) in proof.inc_bits.iter().enumerate() {
        wacc = add(wacc, mul(1u128 << c, b));
        tr.absorb_field(dom::TWIST, FK(b));
    }
    if wacc != packed {
        return Err("owt: inc packed identity".into());
    }
    let mut claims = Vec::with_capacity(d + 64);
    for c in 0..d {
        let val = proof.sc.claim(c)?;
        let mut pt = slices[c].clone();
        pt.extend(rho.iter().copied());
        claims.push((crate::memwire::AUX_OH_RAMW + c as u32, pt, val));
    }
    for (c, &b) in proof.inc_bits.iter().enumerate() {
        let mut pt: Vec<K> = (0..6).map(|i| (((c as u64) >> i) & 1) as u128).collect();
        pt.extend(rho.iter().copied());
        claims.push((crate::memwire::AUX_INC_RAM, pt, b));
    }
    Ok(claims)
}

/// Codec: H* ‖ BoundSc ‖ 64 bits (the memwire put_sc/get_sc helpers).
pub fn owt_to_bytes(p: &OwtProof) -> Vec<u8> {
    let mut b = Vec::new();
    crate::memwire::fld256(&mut b, p.h_star);
    crate::memwire::put_sc(&mut b, &p.sc);
    crate::memwire::flds256(&mut b, &p.inc_bits);
    b
}

pub fn owt_from_bytes(bytes: &[u8]) -> Result<OwtProof, String> {
    let mut sr = SectionReader::new(bytes);
    let h = sr
        .fields256(1)
        .map_err(|e| e.to_string())?[0]
        .to_k()
        .ok_or("non-canonical H*")?
        .0;
    let sc = crate::memwire::get_sc(&mut sr)?;
    let fs = sr.fields256(64).map_err(|e| e.to_string())?;
    let mut inc_bits = Vec::with_capacity(64);
    for x in &fs {
        inc_bits.push(x.to_k().ok_or("non-canonical inc bit")?.0);
    }
    if !sr.done() {
        return Err("trailing bytes in owt".into());
    }
    Ok(OwtProof {
        h_star: h,
        sc,
        inc_bits,
    })
}

#[cfg(test)]
mod owt_tests {
    use super::*;

    fn fake_tr(_seed: u64) -> Transcript {
        Transcript::new("owt-test")
    }

    /// Round-trip + exactness + the full tamper matrix (page 05's P2 pin).
    #[test]
    fn owt_roundtrip_and_tamper() {
        let n = 6usize;
        let t = 1usize << n;
        // emissions: 8 bytes at λ=0 (word store); 3 bytes at λ=8; a
        // CROSSING 8-byte emission at λ=11 (a=3: the store covers lanes
        // [0,8) of word OUTW+1 — lanes [0,3) preserve, [3,8) place bytes
        // 0..5 — and bytes 5..8 overflow to H, never stored).
        let mut out: Vec<u8> = Vec::new();
        let mut addrs = vec![0usize; t];
        let mut incs = vec![0u64; t];
        out.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        addrs[1] = OUTW;
        incs[1] = 0x0807060504030201;
        out.extend_from_slice(&[0xaa, 0xbb, 0xcc]);
        addrs[2] = OUTW + 1;
        incs[2] = 0x00ccbbaa;
        let vals: Vec<u8> = (0x11..=0x18).collect();
        out.extend_from_slice(&vals);
        addrs[3] = OUTW + 1;
        let mut inc3: u64 = 0;
        for i in 0..5usize {
            inc3 |= (vals[i] as u64) << (8 * (3 + i));
        }
        incs[3] = inc3;
        let mut h = 0u64;
        for i in 5..8usize {
            h |= (vals[i] as u64) << (8 * (i - 5));
        }
        let mut ts = fake_tr(7);
        let o = owt_stage_prove(&mut ts, &addrs, &incs, &out, n as u32, h);
        let mut tv = fake_tr(7);
        let vc = owt_stage_verify(&mut tv, &out, n as u32, &o.proof).expect("verify");
        assert_eq!(o.claims, vc);
        // codec roundtrip.
        let rt = owt_from_bytes(&owt_to_bytes(&o.proof)).unwrap();
        let mut tv = fake_tr(7);
        assert_eq!(owt_stage_verify(&mut tv, &out, n as u32, &rt).unwrap(), vc);
        // wrong output rejects.
        let mut out2 = out.clone();
        out2[0] ^= 1;
        let mut tv = fake_tr(7);
        assert!(owt_stage_verify(&mut tv, &out2, n as u32, &o.proof).is_err());
        // a longer output rejects (the length moves wl and the fold).
        let mut out3 = out.clone();
        out3.push(0xff);
        let mut tv = fake_tr(7);
        assert!(owt_stage_verify(&mut tv, &out3, n as u32, &o.proof).is_err());
        // wrong H* rejects.
        let mut bad = o.proof.clone();
        bad.h_star ^= 1;
        let mut tv = fake_tr(7);
        assert!(owt_stage_verify(&mut tv, &out, n as u32, &bad).is_err());
        // every round-message flip rejects.
        let n_msgs = o.proof.sc.sc.rounds.len();
        for i in 0..n_msgs {
            let mut bad = owt_from_bytes(&owt_to_bytes(&o.proof)).unwrap();
            bad.sc.sc.rounds[i].0[0] = add(bad.sc.sc.rounds[i].0[0], 1);
            let mut tv = fake_tr(7);
            assert!(
                owt_stage_verify(&mut tv, &out, n as u32, &bad).is_err(),
                "flip {i} must reject"
            );
        }
        // every inc-bit flip rejects.
        for i in 0..64 {
            let mut bad = owt_from_bytes(&owt_to_bytes(&o.proof)).unwrap();
            bad.inc_bits[i] = add(bad.inc_bits[i], 1);
            let mut tv = fake_tr(7);
            assert!(
                owt_stage_verify(&mut tv, &out, n as u32, &bad).is_err(),
                "bit flip {i} must reject"
            );
        }
        // empty output: no H-term, all-zero window (zero increments).
        let zero_addrs = vec![0usize; addrs.len()];
        let zero_incs = vec![0u64; incs.len()];
        let mut ts = fake_tr(9);
        let o0 = owt_stage_prove(&mut ts, &zero_addrs, &zero_incs, &[], n as u32, 0);
        let mut tv = fake_tr(9);
        assert!(owt_stage_verify(&mut tv, &[], n as u32, &o0.proof).is_ok());
    }
}

/// Prove side: absorb cm_G + the statement · lift/batch · ring switch · ONE
/// evaluation argument on P_G · ROM/RAM0 openings against the preprocess
/// commitments. Discharges every Mosaic-bound ledger claim.
fn pad_point(point: &[K], log_len: usize) -> Vec<K> {
    let mut pt = point.to_vec();
    while pt.len() < log_len {
        pt.push(0);
    }
    pt
}

pub fn mosaic_stage_prove(
    tr: &mut Transcript,
    ctx: &mut StageCtx,
    public: &MosaicPublic,
    tables: &MosaicProverTables,
) -> (MosaicStageProof, [u8; 32]) {
    let components = &ctx.g;
    assert!(!components.is_empty(), "no components to batch");
    let log_lens: Vec<usize> = components
        .iter()
        .map(|c| c.bits.len().trailing_zeros() as usize)
        .collect();
    let l = mosaic_log_len(&log_lens);
    let layout = MosaicLayout::with_log_len(&log_lens, l).expect("mosaic layout");
    let tables_ref: Vec<&[u8]> = components.iter().map(|c| c.bits.as_slice()).collect();
    let g_bits = mosaic::build_g(&layout, &tables_ref);
    let packed = pack_bits(&g_bits);
    let g_params = toy_commit_params(packed.len());
    let (cm_g, matrix) = commit(&packed, &g_params);

    tr.absorb_bytes(dom::MOSAIC, &cm_g);
    let claims: Vec<(usize, Vec<F256>, F256)> = components
        .iter()
        .enumerate()
        .map(|(i, c)| {
            (
                i,
                c.point.iter().map(|&x| F256::from_k(FK(x))).collect(),
                F256::from_k(FK(c.value)),
            )
        })
        .collect();
    for (i, r, v) in &claims {
        tr.absorb_u32(dom::MOSAIC, *i as u32);
        for x in r {
            tr.absorb_field256(dom::MOSAIC, *x);
        }
        tr.absorb_field256(dom::MOSAIC, *v);
    }
    let batch = mosaic::prove_batch(tr, &layout, &g_bits, &claims);
    let (rs, r_eval, v_eval) = prove_ringswitch_with_eval(tr, &g_bits, &batch.r_G, batch.v_G);
    let mut prover = LigeritoProver::with_matrix(g_params, packed, matrix);
    let eval_g = prover.open(tr, &r_eval, v_eval);

    // ROM / RAM0 openings.
    let rom_claims = ctx
        .outstanding_for(Stage::Mosaic)
        .into_iter()
        .filter(|(p, _, _)| matches!(p, PolyId::Rom(_)))
        .collect::<Vec<_>>();
    let mut eval_rom = Vec::new();
    for (_poly, point, value) in &rom_claims {
        let pt = pad_point(point, public.rom_log_len);
        absorb_flds(tr, dom::ROM, &pt);
        absorb_fld(tr, dom::ROM, *value);
        let pt_k: Vec<F256> = pt.iter().map(|&x| F256::from_k(FK(x))).collect();
        let mut p = LigeritoProver::new(public.rom_params.clone(), tables.rom.clone());
        let pf = p.open(tr, &pt_k, F256::from_k(FK(*value)));
        eval_rom.push((pt, *value, pf));
    }
    let ram0_claims = ctx
        .outstanding_for(Stage::Mosaic)
        .into_iter()
        .filter(|(p, _, _)| matches!(p, PolyId::Ram0))
        .collect::<Vec<_>>();
    let mut eval_ram0 = Vec::new();
    for (_, point, value) in &ram0_claims {
        let pt = pad_point(point, public.ram0_log_len);
        absorb_flds(tr, dom::RAM0, &pt);
        absorb_fld(tr, dom::RAM0, *value);
        let pt_k: Vec<F256> = pt.iter().map(|&x| F256::from_k(FK(x))).collect();
        let mut p = LigeritoProver::new(public.ram0_params.clone(), tables.ram0.clone());
        let pf = p.open(tr, &pt_k, F256::from_k(FK(*value)));
        eval_ram0.push((pt, *value, pf));
    }

    let comp_points: Vec<Vec<K>> = components.iter().map(|c| c.point.clone()).collect();
    let comp_values: Vec<K> = components.iter().map(|c| c.value).collect();
    let _ = components;
    let proof = MosaicStageProof {
        comp_points,
        comp_values,
        batch,
        rs,
        eval_g,
        eval_rom,
        eval_ram0,
    };
    (proof, cm_g)
}

pub fn mosaic_stage_verify(
    tr: &mut Transcript,
    proof: &MosaicStageProof,
    cm_g: [u8; 32],
    public: &MosaicPublic,
    ctx: &mut StageCtx,
) -> Result<(), String> {
    // Statement vs ledger: exact ordered match of outstanding G claims.
    let outstanding = ctx.outstanding_for(Stage::Mosaic);
    let g_outstanding: Vec<&(PolyId, Vec<K>, K)> = outstanding
        .iter()
        .filter(|(p, _, _)| !matches!(p, PolyId::Rom(_) | PolyId::Ram0))
        .collect();
    if g_outstanding.len() != proof.comp_values.len() {
        return Err("component statement count ≠ ledger".into());
    }
    for (i, (_, pt, v)) in g_outstanding.iter().enumerate() {
        if *v != proof.comp_values[i] || *pt != proof.comp_points[i] {
            return Err(format!("component {i} statement ≠ ledger"));
        }
    }
    let log_lens: Vec<usize> = proof.comp_points.iter().map(|p| p.len()).collect();
    let l = mosaic_log_len(&log_lens);
    let layout = MosaicLayout::with_log_len(&log_lens, l).map_err(|e| e)?;
    let claims: Vec<(usize, Vec<F256>, F256)> = proof
        .comp_points
        .iter()
        .zip(proof.comp_values.iter())
        .enumerate()
        .map(|(i, (p, v))| {
            (
                i,
                p.iter().map(|&x| F256::from_k(FK(x))).collect(),
                F256::from_k(FK(*v)),
            )
        })
        .collect();
    tr.absorb_bytes(dom::MOSAIC, &cm_g);
    for (i, r, v) in &claims {
        tr.absorb_u32(dom::MOSAIC, *i as u32);
        for x in r {
            tr.absorb_field256(dom::MOSAIC, *x);
        }
        tr.absorb_field256(dom::MOSAIC, *v);
    }
    mosaic::verify_batch(
        tr,
        &layout,
        &claims,
        &proof.batch.round_msgs,
        proof.batch.v_G,
    )
    .map_err(|e| format!("mosaic batch: {e}"))?;
    let (r_eval, v_eval) = check_ringswitch(tr, &proof.batch.r_G, proof.batch.v_G, &proof.rs)
        .map_err(|e| format!("ringswitch: {e}"))?;
    let g_params = toy_commit_params(1usize << (l - 7));
    if !eval_verify(&g_params, &cm_g, &r_eval, v_eval, &proof.eval_g, tr) {
        return Err("P_G evaluation argument rejected".into());
    }

    // ROM / RAM0 openings vs the preprocess roots.
    let rom_claims = outstanding
        .iter()
        .filter(|(p, _, _)| matches!(p, PolyId::Rom(_)))
        .collect::<Vec<_>>();
    if rom_claims.len() != proof.eval_rom.len() {
        return Err("ROM opening count".into());
    }
    for ((_, point, value), (pt, v, pf)) in rom_claims.iter().zip(proof.eval_rom.iter()) {
        let want_pt = pad_point(point, public.rom_log_len);
        if *pt != want_pt || *v != *value {
            return Err("ROM statement mismatch".into());
        }
        absorb_flds(tr, dom::ROM, pt);
        absorb_fld(tr, dom::ROM, *v);
        let pt_k: Vec<F256> = pt.iter().map(|&x| F256::from_k(FK(x))).collect();
        if !eval_verify(
            &public.rom_params,
            &public.cm_rom,
            &pt_k,
            F256::from_k(FK(*v)),
            pf,
            tr,
        ) {
            return Err("ROM opening rejected".into());
        }
    }
    let ram0_claims = outstanding
        .iter()
        .filter(|(p, _, _)| matches!(p, PolyId::Ram0))
        .collect::<Vec<_>>();
    if ram0_claims.len() != proof.eval_ram0.len() {
        return Err("RAM0 opening count".into());
    }
    for ((_, point, value), (pt, v, pf)) in ram0_claims.iter().zip(proof.eval_ram0.iter()) {
        let want_pt = pad_point(point, public.ram0_log_len);
        if *pt != want_pt || *v != *value {
            return Err("RAM0 statement mismatch".into());
        }
        absorb_flds(tr, dom::RAM0, pt);
        absorb_fld(tr, dom::RAM0, *v);
        let pt_k: Vec<F256> = pt.iter().map(|&x| F256::from_k(FK(x))).collect();
        if !eval_verify(
            &public.ram0_params,
            &public.cm_ram0,
            &pt_k,
            F256::from_k(FK(*v)),
            pf,
            tr,
        ) {
            return Err("RAM0 opening rejected".into());
        }
    }
    ctx.discharge_all_for(Stage::Mosaic);
    Ok(())
}

pub fn twist_mem_to_bytes(p: &TwistMemProof) -> Vec<u8> {
    let mut b = Vec::new();
    put_u32(&mut b, p.prior.len() as u32);
    put_ks(&mut b, &p.prior);
    put_u32(&mut b, p.i2.len() as u32);
    for x in &p.i2 {
        put_bound(&mut b, x);
    }
    put_bound(&mut b, &p.i3);
    put_u32(&mut b, p.i1.len() as u32);
    for x in &p.i1 {
        put_bound(&mut b, x);
    }
    put_u32(&mut b, p.ram0_iota.len() as u32);
    put_ks(&mut b, &p.ram0_iota);
    if let Some(root) = p.ram0_cm {
        put_u32(&mut b, 1);
        b.extend_from_slice(&root);
    } else {
        put_u32(&mut b, 0);
    }
    put_u32(&mut b, p.r_o.len() as u32);
    put_ks(&mut b, &p.r_o);
    put_u32(&mut b, p.r_j.len() as u32);
    put_ks(&mut b, &p.r_j);
    put_u32(&mut b, p.incw_bits.len() as u32);
    for bits in &p.incw_bits {
        put_u32(&mut b, bits.len() as u32);
        put_ks(&mut b, bits);
    }
    match &p.fresh {
        Some((v, bits)) => {
            put_u32(&mut b, 1);
            put_k(&mut b, *v);
            put_u32(&mut b, bits.len() as u32);
            put_ks(&mut b, bits);
        }
        None => put_u32(&mut b, 0),
    }
    match &p.fresh_pts {
        Some((a, c)) => {
            put_u32(&mut b, 1);
            put_u32(&mut b, a.len() as u32);
            put_ks(&mut b, a);
            put_u32(&mut b, c.len() as u32);
            put_ks(&mut b, c);
        }
        None => put_u32(&mut b, 0),
    }
    put_u32(&mut b, p.onehot.len() as u32);
    for ohs in &p.onehot {
        put_u32(&mut b, ohs.len() as u32);
        for oh in ohs {
            put_onehot(&mut b, oh);
        }
    }
    put_u32(&mut b, p.nonempty.len() as u32);
    for nes in &p.nonempty {
        put_u32(&mut b, nes.len() as u32);
        for ne in nes {
            put_bound(&mut b, ne);
        }
    }
    put_u32(&mut b, p.bitbind.len() as u32);
    for bb in &p.bitbind {
        put_bitbind(&mut b, bb);
    }
    b
}

pub fn twist_mem_from_bytes(bytes: &[u8]) -> Result<TwistMemProof, WireError> {
    let mut r = SectionReader::new(bytes);
    let np = r.u32()? as usize;
    let prior = get_ks(&mut r, np)?;
    let ni = r.u32()? as usize;
    let mut i2 = Vec::new();
    for _ in 0..ni {
        i2.push(get_bound(&mut r)?);
    }
    let i3 = get_bound(&mut r)?;
    let n1 = r.u32()? as usize;
    let mut i1 = Vec::new();
    for _ in 0..n1 {
        i1.push(get_bound(&mut r)?);
    }
    let niota = r.u32()? as usize;
    let ram0_iota = get_ks(&mut r, niota)?;
    let has_cm = r.u32()?;
    let ram0_cm = if has_cm == 1 {
        Some(r.take(32)?.try_into().unwrap())
    } else {
        None
    };
    let no = r.u32()? as usize;
    let r_o = get_ks(&mut r, no)?;
    let nj = r.u32()? as usize;
    let r_j = get_ks(&mut r, nj)?;
    let nb = r.u32()? as usize;
    let mut incw_bits = Vec::new();
    for _ in 0..nb {
        let n = r.u32()? as usize;
        incw_bits.push(get_ks(&mut r, n)?);
    }
    let hf = r.u32()?;
    let fresh = if hf == 1 {
        let v = r.field()?.0;
        let n = r.u32()? as usize;
        Some((v, get_ks(&mut r, n)?))
    } else {
        None
    };
    let hfp = r.u32()?;
    let fresh_pts = if hfp == 1 {
        let na = r.u32()? as usize;
        let a = get_ks(&mut r, na)?;
        let nc = r.u32()? as usize;
        let c = get_ks(&mut r, nc)?;
        Some((a, c))
    } else {
        None
    };
    let noh = r.u32()? as usize;
    let mut onehot = Vec::new();
    for _ in 0..noh {
        let n = r.u32()? as usize;
        let mut ohs = Vec::with_capacity(n);
        for _ in 0..n {
            ohs.push(get_onehot(&mut r)?);
        }
        onehot.push(ohs);
    }
    let nne = r.u32()? as usize;
    let mut nonempty = Vec::new();
    for _ in 0..nne {
        let n = r.u32()? as usize;
        let mut nes = Vec::with_capacity(n);
        for _ in 0..n {
            nes.push(get_bound(&mut r)?);
        }
        nonempty.push(nes);
    }
    let nbb = r.u32()? as usize;
    let mut bitbind = Vec::new();
    for _ in 0..nbb {
        bitbind.push(get_bitbind(&mut r)?);
    }
    if !r.done() {
        return Err(WireError::BadLength);
    }
    Ok(TwistMemProof {
        prior,
        fresh_pts,
        i2,
        i3,
        i1,
        ram0_iota,
        ram0_cm,
        ram0_table: None,
        r_o,
        r_j,
        incw_bits,
        fresh,
        onehot,
        nonempty,
        bitbind,
    })
}
