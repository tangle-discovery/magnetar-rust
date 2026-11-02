//! The remaining memory-argument stages for Construction 3 (memory lead):
//! TwistState (STAGE 5), RouterShift (STAGE 6), RouterStore (STAGE 7).
//!
//! # Drivers
//!
//! TwistState is a degree-1 sum-check over the cycle variables only. The two
//! router stages run sparse drivers that emit EXACTLY the product-of-MLEs
//! round polynomials of their declared instances (the messages a dense
//! driver would emit), computed from per-cycle closed forms: the block
//! variables are bound block-by-block (shift: lo, hi, u, o; store: h, u, a)
//! with the public routing table's partial MLEs folded j-freely where it
//! does not depend on the cycle, and the cycle rounds then fold per-factor
//! arrays exactly like memwire's `sparse_kv`. Cross-terms between factors
//! sharing a block variable are carried by evaluating each factor's own MLE
//! at the mixed point and multiplying. Both router drivers are checked
//! message-for-message against the dense `mmem::dep` engine at small n in
//! `tests/memwire_props.rs` (the ruler for this module).
//!
//! Verification is the structure-only `sc_verify_bound` (table VALUES never
//! enter the verifier); challenges are drawn only after the preceding
//! messages are absorbed (Q1 order, P and V identical).
//!
//! # Column binding
//!
//! Every factor on committed columns is bound by a mosaic claim on its
//! SEGMENT component — a direct claim where the factor window is a whole
//! subcube (StoreCopy for X; the shift source through the zero-source
//! identity X-hat = (1+rho_u6)*Rs1v-hat), and unit-point claims (a 0/1
//! column point || rho*_j) for single columns (IncState sub-word bits, the
//! fetch hlo/hhi lanes, flags.store_en, lowbits). The public routing tables
//! (wired Rsh, the o-compressed Rst) are verifier-evaluated closed forms.

use crate::memshape256::{add, k as field, mul};
use crate::memshape256::{eq_table, eval_mle};
use crate::memshape256::{interpolate, sample_point, sc_verify_bound, BoundSc};
use crate::memshape256::{
    Factor, Product, RoundMsg, SumcheckInstance, SumcheckProof, TableClaim, TableFactor,
};
use crate::memwire256::{
    absorb_fld, absorb_flds, challenge_fld, challenge_vec, eqv, fk256, StageClaim, K,
};
use crate::wire::{put_field256, put_fields256, put_u32, SectionReader};
use mhash::{dom, Transcript};
use mmem::router::ShiftKind;

/// MLE of a 64-bit word's bits over 6 coordinates (u < 64; the zero source
/// u = 64 is 0 and enters via the caller's (1 + pt[6]) factor).
fn mle6_word(pt: &[K], word: u64) -> K {
    let mut acc: K = K::ZERO;
    for u in 0..64usize {
        if (word >> u) & 1 == 1 {
            let mut e: K = K::ONE;
            for t in 0..6 {
                e = mul(e, add(add(1, pt[t]), ((u >> t) & 1) as u128));
            }
            acc = add(acc, e);
        }
    }
    acc
}

/// MLE of a 128-bit pair (old || src) over 7 coordinates.
fn mle7_pair(pt: &[K], old: u64, src: u64) -> K {
    let mut acc: K = K::ZERO;
    for u in 0..128usize {
        let bit = if u < 64 {
            (old >> u) & 1
        } else {
            (src >> (u - 64)) & 1
        };
        if bit == 1 {
            let mut e: K = K::ONE;
            for t in 0..7 {
                e = mul(e, add(add(1, pt[t]), ((u >> t) & 1) as u128));
            }
            acc = add(acc, e);
        }
    }
    acc
}

/// A single-column MLE over the cycle vars: Sum_j eq(rho_j, j)*bit(j).
pub(crate) fn col_mle(bits: &[u8], rho_j: &[K]) -> K {
    let tab: Vec<K> = bits.iter().map(|&b| field((b & 1) as u128)).collect();
    eval_mle(&tab, rho_j)
}

fn ph(id: usize, vars: Vec<usize>) -> Factor {
    Factor::Table(TableFactor {
        id,
        vars,
        vals: Vec::new(),
    })
}

fn add_round(tr: &mut Transcript, dtag: u32, ys: &[K]) -> (Vec<K>, K) {
    let msg = interpolate(ys);
    absorb_flds(tr, dtag, &msg);
    let r = challenge_fld(tr, dtag);
    (msg, r)
}

/// Fold one j-round over per-factor arrays with a j-free constant factor.
fn j_round(
    tr: &mut Transcript,
    dtag: u32,
    arrays: &mut [Vec<K>],
    consts: K,
    deg: usize,
) -> (Vec<K>, K) {
    let pts: Vec<K> = (0..=deg).map(sample_point).collect();
    let half = arrays[0].len() / 2;
    let mut ys = vec![K::ZERO; deg + 1];
    for e in 0..half {
        let pairs: Vec<(K, K)> = arrays.iter().map(|f| (f[2 * e], f[2 * e + 1])).collect();
        for (pi, &x) in pts.iter().enumerate() {
            let mut term = consts;
            for &(lo, hi) in pairs.iter() {
                term = mul(term, add(lo, mul(x, add(hi, lo))));
            }
            ys[pi] = add(ys[pi], term);
        }
    }
    let (msg, r) = add_round(tr, dtag, &ys);
    for f in arrays.iter_mut() {
        let mut nv = Vec::with_capacity(f.len() / 2);
        for e in 0..f.len() / 2 {
            nv.push(add(f[2 * e], mul(r, add(f[2 * e + 1], f[2 * e]))));
        }
        *f = nv;
    }
    (msg, r)
}

// ─── TwistState (STAGE 5) ───────────────────────────────────────────────────
//
// All-cycles prefix-XOR final binding over the IncState segment's public
// sub-word bits [a_rom, a_rom+33) (the halted bit + the retired counter;
// the pc bits [0, a_rom) are owned by the s1 state chain and the fetch
// argument — documented deviation, pages/magnetar-rust/memory/):
//   Sum_j IncSub(j) = pack(1 | retired<<1)   (char-2 packing basis),
// IncSub(j) = Sum_k 2^k * incstate_col_{a_rom+k}(j). Degree 1, n rounds;
// the final claim decomposes into nw unit-point column claims on IncState.

#[derive(Clone)]
pub struct StateStageProof {
    pub rounds: Vec<[K; 2]>,
    /// nw column claims b_k = colMLE_{a_rom+k}(rho*_j).
    pub bits: Vec<K>,
}

pub struct StateStageOut {
    pub proof: StateStageProof,
    pub rho: Vec<K>,
    /// (column inside IncState [a_rom, a_rom+33), value) — unit claims.
    pub cols: Vec<(u32, K)>,
}

pub fn state_stage_prove(tr: &mut Transcript, bits: &[Vec<u8>], retired: u32) -> StateStageOut {
    tr.absorb_bytes(dom::TWIST, b"Magnetar/StateFinal/F256/v2");
    let n = bits.len().trailing_zeros() as usize;
    let nc = 1usize << n;
    let nw = bits[0].len();
    let mut cur: Vec<K> = (0..nc)
        .map(|j| {
            let mut v: u128 = 0;
            for k in 0..nw {
                if bits[j][k] == 1 {
                    v |= 1u128 << k;
                }
            }
            field(v)
        })
        .collect();
    let claim: K = field(1u128 | ((retired as u128) << 1));
    let mut rounds = Vec::with_capacity(n);
    let mut rho = Vec::with_capacity(n);
    // bind variable 0 FIRST (LSB-first table convention, matching eval_mle
    // and eq_table — pairs (2e, 2e+1), compacting the low bit each round).
    let mut cur = cur;
    let mut m = nc;
    for _ in 0..n {
        let half = m / 2;
        let mut y0: K = K::ZERO;
        let mut y1: K = K::ZERO;
        for e in 0..half {
            let lo = cur[2 * e];
            let hi = cur[2 * e + 1];
            y0 = add(y0, lo);
            y1 = add(y1, add(lo, mul(sample_point(1), add(hi, lo))));
        }
        let (msg, r) = add_round(tr, dom::TWIST, &[y0, y1]);
        rounds.push([msg[0], msg[1]]);
        rho.push(r);
        crate::memshape256::bind_leading(&mut cur, r);
        m = half;
    }
    let final_claim = cur[0];
    let cols_bits: Vec<Vec<u8>> = (0..nw)
        .map(|k| bits.iter().map(|b| b[k]).collect())
        .collect();
    let colvals: Vec<K> = cols_bits.iter().map(|c| col_mle(c, &rho)).collect();
    let mut acc: K = K::ZERO;
    for (k, &b) in colvals.iter().enumerate() {
        acc = add(acc, mul(1u128 << k, b));
    }
    assert_eq!(acc, final_claim, "state packed identity");
    absorb_flds(tr, dom::TWIST, &colvals);
    StateStageOut {
        proof: StateStageProof {
            rounds,
            bits: colvals.clone(),
        },
        rho,
        cols: (0..nw as u32).zip(colvals).collect(),
    }
}

pub fn state_stage_verify(
    tr: &mut Transcript,
    retired: u32,
    nw: usize,
    n: usize,
    proof: &StateStageProof,
) -> Result<(Vec<K>, Vec<(u32, K)>), String> {
    tr.absorb_bytes(dom::TWIST, b"Magnetar/StateFinal/F256/v2");
    if proof.rounds.len() != n || proof.bits.len() != nw {
        return Err("state shape mismatch".into());
    }
    let claim: K = field(1u128 | ((retired as u128) << 1));
    let mut expected = claim;
    let mut rho = Vec::with_capacity(n);
    for (v, r) in proof.rounds.iter().enumerate() {
        // p(x) = c0 + x·c1: telescope p(0)+p(1) = c1, carry p(ch) = c0+ch·c1.
        if add(r[0], add(r[0], r[1])) != expected {
            return Err(format!("state round {v} does not telescope"));
        }
        absorb_flds(tr, dom::TWIST, &[r[0], r[1]]);
        let ch = challenge_fld(tr, dom::TWIST);
        rho.push(ch);
        expected = add(r[0], mul(ch, r[1]));
    }
    absorb_flds(tr, dom::TWIST, &proof.bits);
    let mut acc: K = K::ZERO;
    for (k, &b) in proof.bits.iter().enumerate() {
        acc = add(acc, mul(1u128 << k, b));
    }
    if acc != expected {
        return Err("state packed identity failed".into());
    }
    Ok((
        rho,
        (0..nw as u32).zip(proof.bits.iter().copied()).collect(),
    ))
}

impl StateStageProof {
    pub fn n_messages(&self) -> usize {
        self.rounds.len() * 2 + self.bits.len()
    }
    pub fn flip_message(&mut self, i: usize) -> bool {
        let mut i = i;
        for r in self.rounds.iter_mut() {
            for c in r.iter_mut() {
                if i == 0 {
                    *c = add(*c, 1);
                    return true;
                }
                i -= 1;
            }
        }
        for b in self.bits.iter_mut() {
            if i == 0 {
                *b = add(*b, 1);
                return true;
            }
            i -= 1;
        }
        false
    }
}

pub fn state_stage_to_bytes(p: &StateStageProof) -> Vec<u8> {
    let mut b = Vec::new();
    put_u32(&mut b, 2);
    put_u32(&mut b, p.rounds.len() as u32);
    for r in &p.rounds {
        put_field256(&mut b, fk256(r[0]));
        put_field256(&mut b, fk256(r[1]));
    }
    put_u32(&mut b, p.bits.len() as u32);
    put_fields256(
        &mut b,
        &p.bits.iter().map(|&x| fk256(x)).collect::<Vec<_>>(),
    );
    b
}

pub fn state_stage_from_bytes(bytes: &[u8]) -> Result<StateStageProof, String> {
    let mut sr = SectionReader::new(bytes);
    if sr.u32().map_err(|e| e.to_string())? != 2 {
        return Err("StateFinal F256 codec version".into());
    }
    let rd = |sr: &mut SectionReader, n: usize| -> Result<Vec<K>, String> {
        let fs = sr.fields256(n).map_err(|e| e.to_string())?;
        let mut out = Vec::with_capacity(n);
        for x in fs.iter() {
            out.push(*x);
        }
        Ok(out)
    };
    let nr = read_count(&mut sr)?;
    let mut rounds = Vec::with_capacity(nr);
    for _ in 0..nr {
        let v = rd(&mut sr, 2)?;
        rounds.push([v[0], v[1]]);
    }
    let nb = read_count(&mut sr)?;
    let bits = rd(&mut sr, nb)?;
    if !sr.done() {
        return Err("trailing bytes in state stage".into());
    }
    Ok(StateStageProof { rounds, bits })
}

// ─── wired Rsh (public) ─────────────────────────────────────────────────────
//
// Blocks (lo:4, hi:4, u:7, o:6) over the row's OWN D2rev 16-lane one-hots
// (lane_lo = kind*4 + amount>>4, lane_hi = amount&15). R = 1 iff the lanes'
// (kind, amount) routes source u to output o (sll: o = u+m; srl: o = u-m;
// sra: o = u-m with o+m >= 64 feeding from the SIGN source u = 63; the zero
// source u = 64 carries the shifted-in zeros; X(64) = 0 so it is excluded
// from the support).

pub(crate) fn route_source(kind: usize, m: usize, o: usize) -> usize {
    match kind {
        1 => {
            if o >= m {
                o - m
            } else {
                64
            }
        }
        2 => {
            if o + m < 64 {
                o + m
            } else {
                64
            }
        }
        // SRLW (ROM kind 3, lanes 12..15): sext32(low32(x) >>l s). Output
        // bit o < 32 comes from x[o+m] while o+m < 32; bits above the
        // window are 0 (zero source), except bit 31 of the un-shifted
        // (m = 0) window, which sext replicates into bits 32..63. m ≥ 32
        // (unencodable from a faithful ROM) shifts the window to zero.
        4 => {
            if o < 32 {
                if o + m < 32 {
                    o + m
                } else {
                    64
                }
            } else if m == 0 {
                31
            } else {
                64
            }
        }
        _ => {
            if o + m < 64 {
                o + m
            } else {
                63
            }
        }
    }
}

pub(crate) fn lanes_of(kind: usize, m: usize) -> (usize, usize) {
    // kind is the ShiftKind DISCRIMINANT (Sll=1, Srl=2, Sra=3) but the ROM's
    // frozen lane encoding packs the VM numbering (SLL=0, SRL=1, SRA=2, no
    // None slot) — see decode_routing. This must INVERT decode_routing so
    // the Qlo/Qhi sumchecks reconstruct the ROM's actual lane bits.
    ((kind - 1) * 4 + (m >> 4), m & 15)
}

fn eq4(pt: &[K], lane: usize) -> K {
    let mut acc: K = K::ONE;
    for t in 0..4 {
        acc = mul(acc, add(add(1, pt[t]), ((lane >> t) & 1) as u128));
    }
    acc
}

/// MLE of the wired Rsh over the 21 block coordinates (verifier-evaluated;
/// point order lo(4), hi(4), u(7), o(6)).
/// pub re-exports for the ruler tests.
pub fn lanes_pub(kind: usize, m: usize) -> (usize, usize) {
    lanes_of(kind, m)
}

pub fn route_pub(kind: usize, m: usize, o: usize) -> usize {
    route_source(kind, m, o)
}

/// Tabulated evaluation of the same multilinear extension: the four eq
/// factors live on disjoint coordinate blocks (lo 4, hi 4, u 7, o 6), so
/// each block's factor is built once as a table (16 + 16 + 128 + 64
/// products) and every one of the 16,384 routing entries then costs one
/// multiplication and one addition. The sum is only regrouped (the field
/// is commutative and associative), so the value equals
/// `wired_rsh_mle_reference` exactly; `wired_rsh_mle_tabulated_matches_reference`
/// pins that on random and Boolean points. The reference form cost about
/// 230,000 multiplications, 5 ms of every verify (the whole v_shift mark).
pub fn wired_rsh_mle(pt: &[K]) -> K {
    fn eq_block(pt: &[K]) -> Vec<K> {
        let n = pt.len();
        let mut tab = vec![K::ONE; 1 << n];
        for (idx, slot) in tab.iter_mut().enumerate() {
            let mut e: K = K::ONE;
            for t in 0..n {
                e = mul(e, add(add(1, pt[t]), ((idx >> t) & 1) as u128));
            }
            *slot = e;
        }
        tab
    }
    let eq_lo = eq_block(&pt[0..4]);
    let eq_hi = eq_block(&pt[4..8]);
    let eq_u = eq_block(&pt[8..15]);
    let eq_o = eq_block(&pt[15..21]);
    let mut acc: K = K::ZERO;
    for kind in 1..=4usize {
        for m in 0..64usize {
            let (l_lo, l_hi) = lanes_of(kind, m);
            let mut inner: K = K::ZERO;
            for o in 0..64usize {
                let u = route_source(kind, m, o);
                if u == 64 {
                    continue;
                }
                inner = add(inner, mul(eq_o[o], eq_u[u]));
            }
            acc = add(acc, mul(mul(eq_lo[l_lo], eq_hi[l_hi]), inner));
        }
    }
    acc
}

/// The brute-force form of `wired_rsh_mle` (one product of fourteen eq
/// factors per routing entry); kept as the reference the tabulated form is
/// pinned against.
pub fn wired_rsh_mle_reference(pt: &[K]) -> K {
    let mut acc: K = K::ZERO;
    for kind in 1..=4usize {
        for m in 0..64usize {
            let (l_lo, l_hi) = lanes_of(kind, m);
            let w4 = eq4(&pt[0..4], l_lo);
            let wh4 = eq4(&pt[4..8], l_hi);
            for o in 0..64usize {
                let u = route_source(kind, m, o);
                if u == 64 {
                    continue;
                }
                let mut e = mul(w4, wh4);
                for t in 0..7 {
                    e = mul(e, add(add(1, pt[8 + t]), ((u >> t) & 1) as u128));
                }
                for t in 0..6 {
                    e = mul(e, add(add(1, pt[15 + t]), ((o >> t) & 1) as u128));
                }
                acc = add(acc, e);
            }
        }
    }
    acc
}

/// Sum_o eqo[o] * bit(route(kind,m,o), word) — the (kind,m) routing dot.
fn route_dot(kind: usize, m: usize, word: u64, eqo: &[K]) -> K {
    let mut acc: K = K::ZERO;
    for o in 0..64usize {
        let u = route_source(kind, m, o);
        if u == 64 {
            continue;
        }
        acc = add(acc, mul(eqo[o], ((word >> u) & 1) as u128));
    }
    acc
}

// ─── RouterShift (STAGE 6) ──────────────────────────────────────────────────
//
// Instance (variable order lo[0,4), hi[4,8), u[8,15), o[15,21), j[21,21+n)):
//   Sum eq(r_o,o)·eq(r_j,j)·X(u,j)·Qlo(lo,j)·Qhi(hi,j)·R(lo,hi,u,o) = Ŷ,
// X = Rs1v bits + zero source u=64 (X̂ = (1+ρ_u6)·Rs1v̂), Qlo/Qhi = the
// fetch segment's hlo/hhi 16-lane one-hots, R = the wired Rsh (public), and
// Ŷ is claimed on the ShiftOut segment at [r_o ‖ r_j].

#[derive(Clone)]
pub struct ShiftStageProof {
    pub y_claim: K,
    /// sum-check rounds + claims (0=X, 1=Qlo, 2=Qhi, 3=R).
    pub sc: BoundSc,
    pub rs1v_claim: K,
    pub hlo_lanes: Vec<K>,
    pub hhi_lanes: Vec<K>,
}

pub struct ShiftStageOut {
    pub proof: ShiftStageProof,
    pub r_o: Vec<K>,
    pub r_j: Vec<K>,
}

pub fn decode_lanes(h: (u16, u16)) -> (ShiftKind, usize) {
    crate::memwire256::decode_routing(h.0, h.1)
}

pub fn shift_stage_prove(
    tr: &mut Transcript,
    src_words: &[u64],
    // the ShiftOut SEGMENT words per cycle (0 on non-shift rows — the ROM
    // leaves hlo/hhi at 0 there, so the Q tables are genuinely zero).
    shift_outs: &[u64],
    lanes: &[(u16, u16)],
    n: usize,
) -> ShiftStageOut {
    tr.absorb_bytes(dom::ROUTER, b"Magnetar/RouterShift/F256/v2");
    let nc = 1usize << n;
    assert_eq!(src_words.len(), nc);
    assert_eq!(shift_outs.len(), nc);
    let r_o = challenge_vec(tr, dom::ROUTER, 6);
    let r_j = challenge_vec(tr, dom::ROUTER, n);
    let eqj = eq_table(&r_j);
    let eqo: Vec<K> = (0..64).map(|o| eqv(&r_o, o)).collect();
    // routing per cycle; None on non-shift rows (hlo == 0).
    let routes: Vec<Option<(usize, usize)>> = (0..nc)
        .map(|j| {
            if lanes[j].0 == 0 {
                assert_eq!(lanes[j].1, 0, "hhi set with hlo clear");
                assert_eq!(shift_outs[j], 0, "shift_out set on a non-shift row");
                None
            } else {
                let (k, m) = decode_lanes(lanes[j]);
                let out = mmem::router::apply_shift(k, m, src_words[j]);
                if out != shift_outs[j] {
                    eprintln!(
                        "SHIFTDBG j={j} lanes=({:#06x},{:#06x}) kind={k:?} m={m} src={:#018x} apply={:#018x} seg={:#018x}",
                        lanes[j].0, lanes[j].1, src_words[j], out, shift_outs[j]
                    );
                }
                assert_eq!(out, shift_outs[j], "apply_shift != ShiftOut segment at cycle {j}");
                Some((k as usize, m))
            }
        })
        .collect();
    // Y claim on ShiftOut at [r_o ‖ r_j].
    let outs: Vec<u64> = shift_outs.to_vec();
    // [DIET#13] the ytab materialization (nc x 64 K entries — ONE FIELD
    // ELEMENT PER OUTPUT BIT, 2 GiB at T=2^21) is GONE: eval_mle over
    // [r_o ‖ r_j] binds the six o-vars of each 64-block first, collapsing
    // block j to mle6_word(r_o, outs[j]) exactly, and the remaining j-fold
    // is Sum_j eq(r_j, j) * block_j. Identical value by the char-2
    // component-sum rearrangement (the same mle6_word the X claim uses).
    let y_claim: K = (0..nc)
        .map(|j| mul(eqj[j], mle6_word(&r_o, outs[j])))
        .fold(K::ZERO, add);
    absorb_fld(tr, dom::ROUTER, y_claim);

    let mut rho: Vec<K> = Vec::with_capacity(21 + n);
    let mut rounds: Vec<RoundMsg> = Vec::with_capacity(21 + n);
    let pts3: Vec<K> = (0..=2).map(sample_point).collect();

    // ---- lo rounds: Qlo mixed; hi and lo_{>tv} forced by the one-hots ----
    let mut lo_bnd: Vec<K> = Vec::new();
    let _sh_t0 = std::time::Instant::now();
    for tv in 0..4 {
        // Parallel over cycles with fixed chunk boundaries; per-chunk [K; 3]
        // partials XOR-reduce in chunk order (char-2 addition commutes), so
        // the round message is bit-identical for any thread count.
        let nthreads = crate::fill_threads().min(nc.max(1));
        let clen = nc.div_ceil(nthreads).max(1);
        let mut partials = vec![K::ZERO; 3 * nthreads];
        {
            let blocks: Vec<&mut [K]> = partials.chunks_mut(3).collect();
            std::thread::scope(|s| {
                let mut hs = Vec::new();
                for (ci, ch) in blocks.into_iter().enumerate() {
                    let lo_bnd = &lo_bnd;
                    let routes = &routes;
                    let eqo = &eqo;
                    let eqj = &eqj;
                    let pts3 = &pts3;
                    let src_words = &src_words;
                    hs.push(s.spawn(move || {
                        let start = ci * clen;
                        let end = ((ci + 1) * clen).min(nc);
                        for j in start..end {
                            let Some((kj, mj)) = routes[j] else { continue };
                            let (lane_lo, lane_hi) = lanes_of(kj, mj);
                            let mut cands: Vec<(K, u8, K)> = Vec::new();
                            for kind in 1..=4usize {
                                for m in 0..64usize {
                                    let (l_lo, l_hi) = lanes_of(kind, m);
                                    if l_hi != lane_hi
                                        || (l_lo >> (tv + 1)) != (lane_lo >> (tv + 1))
                                    {
                                        continue;
                                    }
                                    let mut w: K = K::ONE;
                                    for tp in 0..tv {
                                        w = mul(
                                            w,
                                            add(add(1, lo_bnd[tp]), ((l_lo >> tp) & 1) as u128),
                                        );
                                    }
                                    let d = route_dot(kind, m, src_words[j], eqo);
                                    cands.push((w, ((l_lo >> tv) & 1) as u8, d));
                                }
                            }
                            let mut qpre: K = K::ONE;
                            for tp in 0..tv {
                                qpre = mul(
                                    qpre,
                                    add(add(1, lo_bnd[tp]), ((lane_lo >> tp) & 1) as u128),
                                );
                            }
                            for (pi, &x) in pts3.iter().enumerate() {
                                let qlo_x = add(add(1, x), ((lane_lo >> tv) & 1) as u128);
                                let mut sum: K = K::ZERO;
                                for &(w, lb, d) in &cands {
                                    let r_t = add(add(1, x), lb as u128);
                                    sum = add(sum, mul(mul(w, r_t), d));
                                }
                                ch[pi] = add(ch[pi], mul(mul(mul(eqj[j], qpre), qlo_x), sum));
                            }
                        }
                    }));
                }
                for h in hs {
                    let _ = h.join();
                }
            });
        }
        let mut ys = vec![K::ZERO; 3];
        for c in 0..nthreads {
            for t in 0..3 {
                ys[t] = add(ys[t], partials[c * 3 + t]);
            }
        }
        let (msg, r) = add_round(tr, dom::ROUTER, &ys);
        rounds.push(RoundMsg(msg));
        rho.push(r);
        lo_bnd.push(r);
    }
    let rho_lo = lo_bnd.clone();
    // ---- hi rounds: Qhi mixed; lo bound; hi_{>tv} forced ----
    let mut hi_bnd: Vec<K> = Vec::new();
    for tv in 0..4 {
        let nthreads = crate::fill_threads().min(nc.max(1));
        let clen = nc.div_ceil(nthreads).max(1);
        let mut partials = vec![K::ZERO; 3 * nthreads];
        {
            let blocks: Vec<&mut [K]> = partials.chunks_mut(3).collect();
            std::thread::scope(|s| {
                let mut hs = Vec::new();
                for (ci, ch) in blocks.into_iter().enumerate() {
                    let hi_bnd = &hi_bnd;
                    let rho_lo = &rho_lo;
                    let routes = &routes;
                    let eqo = &eqo;
                    let eqj = &eqj;
                    let pts3 = &pts3;
                    let src_words = &src_words;
                    hs.push(s.spawn(move || {
                        let start = ci * clen;
                        let end = ((ci + 1) * clen).min(nc);
                        for j in start..end {
                            let Some((kj, mj)) = routes[j] else { continue };
                            let (_, lane_hi) = lanes_of(kj, mj);
                            let mut cands: Vec<(K, u8, K)> = Vec::new();
                            for kind in 1..=4usize {
                                for m in 0..64usize {
                                    let (l_lo, l_hi) = lanes_of(kind, m);
                                    if (l_hi >> (tv + 1)) != (lane_hi >> (tv + 1)) {
                                        continue;
                                    }
                                    let w_lo = eq4(rho_lo, l_lo);
                                    let mut w: K = K::ONE;
                                    for tp in 0..tv {
                                        w = mul(
                                            w,
                                            add(add(1, hi_bnd[tp]), ((l_hi >> tp) & 1) as u128),
                                        );
                                    }
                                    let d = route_dot(kind, m, src_words[j], eqo);
                                    cands.push((mul(w_lo, w), ((l_hi >> tv) & 1) as u8, d));
                                }
                            }
                            let (lane_lo, lane_hi) = lanes_of(kj, mj);
                            let qlo_s = eq4(rho_lo, lane_lo);
                            let mut qpre: K = K::ONE;
                            for tp in 0..tv {
                                qpre = mul(
                                    qpre,
                                    add(add(1, hi_bnd[tp]), ((lane_hi >> tp) & 1) as u128),
                                );
                            }
                            for (pi, &x) in pts3.iter().enumerate() {
                                let qhi_x = add(add(1, x), ((lane_hi >> tv) & 1) as u128);
                                let mut sum: K = K::ZERO;
                                for &(w, lb, d) in &cands {
                                    let r_t = add(add(1, x), lb as u128);
                                    sum = add(sum, mul(mul(w, r_t), d));
                                }
                                ch[pi] = add(
                                    ch[pi],
                                    mul(mul(mul(mul(eqj[j], qlo_s), qpre), qhi_x), sum),
                                );
                            }
                        }
                    }));
                }
                for h in hs {
                    let _ = h.join();
                }
            });
        }
        let mut ys = vec![K::ZERO; 3];
        for c in 0..nthreads {
            for t in 0..3 {
                ys[t] = add(ys[t], partials[c * 3 + t]);
            }
        }
        let (msg, r) = add_round(tr, dom::ROUTER, &ys);
        rounds.push(RoundMsg(msg));
        rho.push(r);
        hi_bnd.push(r);
    }
    let rho_hi = hi_bnd.clone();
    if std::env::var("MAGNETAR_TIMING").is_ok() {
        eprintln!(
            "[c3-timing]        shift:lohi {:>9.3} s",
            _sh_t0.elapsed().as_secs_f64()
        );
    }
    let _sh_t1 = std::time::Instant::now();
    let qlo_s: Vec<K> = (0..nc)
        .map(|j| match routes[j] {
            Some((k, m)) => eq4(&rho_lo, lanes_of(k, m).0),
            None => K::ZERO,
        })
        .collect();
    let qhi_s: Vec<K> = (0..nc)
        .map(|j| match routes[j] {
            Some((k, m)) => eq4(&rho_hi, lanes_of(k, m).1),
            None => K::ZERO,
        })
        .collect();
    let base: Vec<K> = (0..nc)
        .map(|j| mul(mul(eqj[j], qlo_s[j]), qhi_s[j]))
        .collect();
    // ---- u rounds: X mixed (per-j folded array); per-class R sums ----
    // [DIET#13] the xfold materialization (nc x 128 K entries — 4 GiB at
    // T=2^21, the shift stage's transient peak) is GONE. Entry i after tv
    // bindings is EXACTLY Sum_{low < 2^tv} eqw(low) * bit_u(src_words[j])
    // over u = (i << tv) | low (the bind chain folds the low u-bits at the
    // bound challenges; bits u >= 64 of the zero-extended word are 0), so
    // each round re-derives the two class entries it needs straight from
    // the source word — identical values, no table, no bind pass. The j
    // walk is chunk-parallel with ordered XOR reduction (the lo/hi rounds'
    // pattern; char-2 addition commutes), byte-identical for any thread
    // count.
    let mut u_bnd: Vec<K> = Vec::new();
    for tv in 0..7 {
        let nclass = 1usize << (6 - tv);
        // eqw[low] = Prod_{tp < tv} (1 + u_bnd[tp] + bit_tp(low)) — the
        // fold weights of the already-bound low u-bits.
        let eqw: Vec<K> = (0..(1usize << tv))
            .map(|low| {
                let mut w: K = K::ONE;
                for tp in 0..tv {
                    w = mul(w, add(add(1, u_bnd[tp]), ((low >> tp) & 1) as u128));
                }
                w
            })
            .collect();
        let mut rsums: Vec<Vec<K>> = Vec::with_capacity(3);
        for &x in pts3.iter() {
            let mut rsum = vec![K::ZERO; nclass];
            for kind in 1..=4usize {
                for m in 0..64usize {
                    let (l_lo, l_hi) = lanes_of(kind, m);
                    let w = mul(eq4(&rho_lo, l_lo), eq4(&rho_hi, l_hi));
                    for o in 0..64usize {
                        let u = route_source(kind, m, o);
                        if u == 64 {
                            continue;
                        }
                        let c = u >> (tv + 1);
                        let mut pu: K = K::ONE;
                        for tp in 0..tv {
                            pu = mul(pu, add(add(1, u_bnd[tp]), ((u >> tp) & 1) as u128));
                        }
                        let r_t = add(add(1, x), ((u >> tv) & 1) as u128);
                        rsum[c] = add(rsum[c], mul(mul(mul(w, eqo[o]), pu), r_t));
                    }
                }
            }
            rsums.push(rsum);
        }
        // per-j folded class values, streamed from src_words: val(i) for
        // i < 2^(7-tv) as defined above (only the (2e, 2e+1) pairs are
        // consumed, e < nclass).
        let val = |j: usize, i: usize| -> K {
            let mut v: K = K::ZERO;
            let ubase = i << tv;
            for (low, &w) in eqw.iter().enumerate() {
                let u = ubase | low;
                // u >= 64 is the ZERO extension of the 64-bit source word
                // (the old table stored explicit zeros there)
                if u < 64 {
                    v = add(v, mul(w, ((src_words[j] >> u) & 1) as u128));
                }
            }
            v
        };
        let nthreads = crate::fill_threads().min(nc.max(1));
        let clen = nc.div_ceil(nthreads).max(1);
        let mut partials = vec![K::ZERO; 3 * nthreads];
        {
            let blocks: Vec<&mut [K]> = partials.chunks_mut(3).collect();
            let base = &base;
            let rsums = &rsums;
            let eqw_val = &val;
            let pts3 = &pts3;
            std::thread::scope(|s| {
                let mut hs = Vec::new();
                for (ci, ch) in blocks.into_iter().enumerate() {
                    let start = ci * clen;
                    let end = ((ci + 1) * clen).min(nc);
                    hs.push(s.spawn(move || {
                        for j in start..end {
                            for (pi, &x) in pts3.iter().enumerate() {
                                let mut s_acc: K = K::ZERO;
                                for e in 0..nclass {
                                    let lo = eqw_val(j, 2 * e);
                                    let hi = eqw_val(j, 2 * e + 1);
                                    let xp = add(lo, mul(x, add(hi, lo)));
                                    s_acc = add(s_acc, mul(xp, rsums[pi][e]));
                                }
                                ch[pi] = add(ch[pi], mul(base[j], s_acc));
                            }
                        }
                    }));
                }
                for h in hs {
                    let _ = h.join();
                }
            });
        }
        let mut ys = vec![K::ZERO; 3];
        for c in 0..nthreads {
            for t in 0..3 {
                ys[t] = add(ys[t], partials[c * 3 + t]);
            }
        }
        let (msg, r) = add_round(tr, dom::ROUTER, &ys);
        rounds.push(RoundMsg(msg));
        rho.push(r);
        u_bnd.push(r);
    }
    let rho_u = u_bnd.clone();
    if std::env::var("MAGNETAR_TIMING").is_ok() {
        eprintln!(
            "[c3-timing]        shift:u_r {:>9.3} s",
            _sh_t1.elapsed().as_secs_f64()
        );
    }
    let _sh_t2 = std::time::Instant::now();
    // X scalar per cycle: X̂(ρ_u, j) = (1+ρ_u6)·mle6_word.
    let xs: Vec<K> = (0..nc)
        .map(|j| mul(add(1, rho_u[6]), mle6_word(&rho_u[0..6], src_words[j])))
        .collect();
    // ---- o rounds: eq_o mixed; everything else scalar (factorized) ----
    let sj: K = (0..nc)
        .map(|j| mul(mul(eqj[j], xs[j]), mul(qlo_s[j], qhi_s[j])))
        .fold(K::ZERO, add);
    let mut o_bnd: Vec<K> = Vec::new();
    for tv in 0..6 {
        let nidx = 1usize << (5 - tv);
        let mut eopre: K = K::ONE;
        for tp in 0..tv {
            eopre = mul(eopre, add(add(1, r_o[tp]), o_bnd[tp]));
        }
        let sfx: Vec<K> = (0..nidx)
            .map(|idx| {
                let mut s: K = K::ONE;
                for tp in (tv + 1)..6 {
                    s = mul(
                        s,
                        add(add(1, r_o[tp]), ((idx >> (tp - tv - 1)) & 1) as u128),
                    );
                }
                s
            })
            .collect();
        let mut ys = vec![K::ZERO; 3];
        for (pi, &x) in pts3.iter().enumerate() {
            let mut so: K = K::ZERO;
            for kind in 1..=4usize {
                for m in 0..64usize {
                    let (l_lo, l_hi) = lanes_of(kind, m);
                    let w = mul(eq4(&rho_lo, l_lo), eq4(&rho_hi, l_hi));
                    for o in 0..64usize {
                        let u = route_source(kind, m, o);
                        if u == 64 {
                            continue;
                        }
                        let mut wu: K = K::ONE;
                        for tp in 0..7 {
                            wu = mul(wu, add(add(1, rho_u[tp]), ((u >> tp) & 1) as u128));
                        }
                        let idx = o >> (tv + 1);
                        let mut po: K = K::ONE;
                        for tp in 0..tv {
                            po = mul(po, add(add(1, o_bnd[tp]), ((o >> tp) & 1) as u128));
                        }
                        let r_t = add(add(1, x), ((o >> tv) & 1) as u128);
                        so = add(so, mul(mul(mul(w, wu), mul(po, r_t)), sfx[idx]));
                    }
                }
            }
            let ox = add(add(1, r_o[tv]), x);
            ys[pi] = mul(mul(sj, eopre), mul(ox, so));
        }
        let (msg, r) = add_round(tr, dom::ROUTER, &ys);
        rounds.push(RoundMsg(msg));
        rho.push(r);
        o_bnd.push(r);
    }
    if std::env::var("MAGNETAR_TIMING").is_ok() {
        eprintln!(
            "[c3-timing]        shift:o_r {:>9.3} s",
            _sh_t2.elapsed().as_secs_f64()
        );
    }
    let _sh_t3 = std::time::Instant::now();
    let r_hat = wired_rsh_mle(&rho[..21]);
    let eo_hat: K = (0..6).fold(K::ONE, |a, t| mul(a, add(add(1, r_o[t]), rho[t + 15])));
    // ---- j rounds ----
    let mut arrays = vec![xs, qlo_s, qhi_s, eqj];
    for _ in 0..n {
        let (msg, r) = j_round(tr, dom::ROUTER, &mut arrays, mul(r_hat, eo_hat), 4);
        rounds.push(RoundMsg(msg));
        rho.push(r);
    }
    if std::env::var("MAGNETAR_TIMING").is_ok() {
        eprintln!(
            "[c3-timing]        shift:j_r {:>9.3} s",
            _sh_t3.elapsed().as_secs_f64()
        );
    }
    let claims = vec![
        TableClaim {
            id: 0,
            value: arrays[0][0],
        },
        TableClaim {
            id: 1,
            value: arrays[1][0],
        },
        TableClaim {
            id: 2,
            value: arrays[2][0],
        },
        TableClaim {
            id: 3,
            value: r_hat,
        },
    ];
    // (id, value) pairs, id-ascending — exactly sc_verify_bound's order.
    let mut sorted = claims.clone();
    sorted.sort_by_key(|c| c.id);
    for c in &sorted {
        tr.absorb_u32(dom::ROUTER, c.id as u32);
        absorb_fld(tr, dom::ROUTER, c.value);
    }
    let rho_final = rho;
    // ---- column claims + binding checks ----
    let eqrj = eq_table(&rho_final[21..]);
    let rs1v_claim: K = (0..nc)
        .map(|j| mul(eqrj[j], mle6_word(&rho_u[0..6], src_words[j])))
        .fold(K::ZERO, add);
    absorb_fld(tr, dom::ROUTER, rs1v_claim);
    assert_eq!(
        claims[0].value,
        mul(add(1, rho_u[6]), rs1v_claim),
        "shift X claim vs Rs1v"
    );
    let hlo_bits: Vec<Vec<u8>> = (0..16)
        .map(|l| (0..nc).map(|j| ((lanes[j].0 >> l) & 1) as u8).collect())
        .collect();
    let hhi_bits: Vec<Vec<u8>> = (0..16)
        .map(|l| (0..nc).map(|j| ((lanes[j].1 >> l) & 1) as u8).collect())
        .collect();
    let hlo: Vec<K> = hlo_bits
        .iter()
        .map(|c| col_mle(c, &rho_final[21..]))
        .collect();
    let hhi: Vec<K> = hhi_bits
        .iter()
        .map(|c| col_mle(c, &rho_final[21..]))
        .collect();
    absorb_flds(tr, dom::ROUTER, &hlo);
    absorb_flds(tr, dom::ROUTER, &hhi);
    let mut cl: K = K::ZERO;
    for l in 0..16 {
        cl = add(cl, mul(eq4(&rho_final[0..4], l), hlo[l]));
    }
    assert_eq!(cl, claims[1].value, "Qlo claim vs hlo lanes");
    let mut ch: K = K::ZERO;
    for l in 0..16 {
        ch = add(ch, mul(eq4(&rho_final[4..8], l), hhi[l]));
    }
    assert_eq!(ch, claims[2].value, "Qhi claim vs hhi lanes");
    assert_eq!(wired_rsh_mle(&rho_final[0..21]), claims[3].value);
    let sc = BoundSc {
        sc: SumcheckProof { rounds, claims },
        rho: rho_final,
    };
    ShiftStageOut {
        proof: ShiftStageProof {
            y_claim,
            sc,
            rs1v_claim,
            hlo_lanes: hlo,
            hhi_lanes: hhi,
        },
        r_o,
        r_j,
    }
}

/// Verifier side: returns everything c3 needs to build the mosaic claims.
pub struct ShiftChecks {
    pub rho: Vec<K>,
    pub r_o: Vec<K>,
    pub r_j: Vec<K>,
    pub y_claim: K,
    pub rs1v_claim: K,
    pub hlo_lanes: Vec<K>,
    pub hhi_lanes: Vec<K>,
}

pub fn shift_stage_verify(
    tr: &mut Transcript,
    n: usize,
    proof: &ShiftStageProof,
) -> Result<ShiftChecks, String> {
    tr.absorb_bytes(dom::ROUTER, b"Magnetar/RouterShift/F256/v2");
    let r_o = challenge_vec(tr, dom::ROUTER, 6);
    let r_j = challenge_vec(tr, dom::ROUTER, n);
    absorb_fld(tr, dom::ROUTER, proof.y_claim);
    let jj = 21;
    let inst = SumcheckInstance {
        num_vars: jj + n,
        claim: proof.y_claim,
        products: vec![Product {
            factors: vec![
                ph(0, (8..15).chain(jj..jj + n).collect()),
                ph(1, (0..4).chain(jj..jj + n).collect()),
                ph(2, (4..8).chain(jj..jj + n).collect()),
                ph(3, (0..21).collect()),
                Factor::Eq {
                    tau: r_o.clone(),
                    first_var: 15,
                },
                Factor::Eq {
                    tau: r_j.clone(),
                    first_var: jj,
                },
            ],
        }],
    };
    let rho = sc_verify_bound(tr, dom::ROUTER, &inst, &proof.sc.sc)?;
    crate::c3::tmark("shift:sc_verify");
    if rho != proof.sc.rho {
        return Err("shift rho* mismatch".into());
    }
    let x_claim = proof.sc.claim(0)?;
    let qlo_claim = proof.sc.claim(1)?;
    let qhi_claim = proof.sc.claim(2)?;
    let r_claim = proof.sc.claim(3)?;
    if r_claim != wired_rsh_mle(&rho[..21]) {
        return Err("shift R claim != public Rsh".into());
    }
    crate::c3::tmark("shift:wired_rsh_mle");
    absorb_fld(tr, dom::ROUTER, proof.rs1v_claim);
    if x_claim != mul(add(1, rho[14]), proof.rs1v_claim) {
        return Err("shift X claim does not match Rs1v".into());
    }
    absorb_flds(tr, dom::ROUTER, &proof.hlo_lanes);
    absorb_flds(tr, dom::ROUTER, &proof.hhi_lanes);
    if proof.hlo_lanes.len() != 16 || proof.hhi_lanes.len() != 16 {
        return Err("shift lane claim count".into());
    }
    let mut cl: K = K::ZERO;
    for l in 0..16 {
        cl = add(cl, mul(eq4(&rho[0..4], l), proof.hlo_lanes[l]));
    }
    if cl != qlo_claim {
        return Err("Qlo claim vs hlo lanes".into());
    }
    let mut ch: K = K::ZERO;
    for l in 0..16 {
        ch = add(ch, mul(eq4(&rho[4..8], l), proof.hhi_lanes[l]));
    }
    if ch != qhi_claim {
        return Err("Qhi claim vs hhi lanes".into());
    }
    Ok(ShiftChecks {
        rho,
        r_o,
        r_j,
        y_claim: proof.y_claim,
        rs1v_claim: proof.rs1v_claim,
        hlo_lanes: proof.hlo_lanes.clone(),
        hhi_lanes: proof.hhi_lanes.clone(),
    })
}

impl ShiftStageProof {
    pub fn n_messages(&self) -> usize {
        let mut c = 1 + 1 + self.hlo_lanes.len() + self.hhi_lanes.len();
        c += self.sc.sc.rounds.iter().map(|r| r.0.len()).sum::<usize>();
        c += self.sc.sc.claims.len();
        c
    }
    pub fn flip_message(&mut self, i: usize) -> bool {
        let mut i = i;
        let one = |i: &mut usize| -> bool {
            if *i == 0 {
                return true;
            }
            *i -= 1;
            false
        };
        if one(&mut i) {
            self.y_claim = add(self.y_claim, 1);
            return true;
        }
        for r in self.sc.sc.rounds.iter_mut() {
            if i < r.0.len() {
                r.0[i] = add(r.0[i], 1);
                return true;
            }
            i -= r.0.len();
        }
        if i < self.sc.sc.claims.len() {
            self.sc.sc.claims[i].value = add(self.sc.sc.claims[i].value, 1);
            return true;
        }
        i -= self.sc.sc.claims.len();
        if one(&mut i) {
            self.rs1v_claim = add(self.rs1v_claim, 1);
            return true;
        }
        for v in self.hlo_lanes.iter_mut() {
            if one(&mut i) {
                *v = add(*v, 1);
                return true;
            }
        }
        for v in self.hhi_lanes.iter_mut() {
            if one(&mut i) {
                *v = add(*v, 1);
                return true;
            }
        }
        false
    }
}

pub fn shift_stage_to_bytes(p: &ShiftStageProof) -> Vec<u8> {
    let mut b = Vec::new();
    put_u32(&mut b, 2);
    fld256s(&mut b, &[p.y_claim]);
    crate::memwire256::put_sc(&mut b, &p.sc);
    fld256s(&mut b, &[p.rs1v_claim]);
    fld256s(&mut b, &p.hlo_lanes);
    fld256s(&mut b, &p.hhi_lanes);
    b
}

pub fn shift_stage_from_bytes(bytes: &[u8]) -> Result<ShiftStageProof, String> {
    let mut sr = SectionReader::new(bytes);
    if sr.u32().map_err(|e| e.to_string())? != 2 {
        return Err("RouterShift F256 codec version".into());
    }
    let rd = |sr: &mut SectionReader, n: usize| -> Result<Vec<K>, String> {
        let fs = sr.fields256(n).map_err(|e| e.to_string())?;
        let mut out = Vec::with_capacity(n);
        for x in fs.iter() {
            out.push(*x);
        }
        Ok(out)
    };
    let y = rd(&mut sr, 1)?[0];
    let sc = crate::memwire256::get_sc(&mut sr)?;
    let rs1v = rd(&mut sr, 1)?[0];
    let hlo = rd(&mut sr, 16)?;
    let hhi = rd(&mut sr, 16)?;
    if !sr.done() {
        return Err("trailing bytes in shift stage".into());
    }
    Ok(ShiftStageProof {
        y_claim: y,
        sc,
        rs1v_claim: rs1v,
        hlo_lanes: hlo,
        hhi_lanes: hhi,
    })
}

fn fld256s(b: &mut Vec<u8>, vs: &[K]) {
    for &v in vs {
        put_field256(b, fk256(v));
    }
}

// ─── RouterStore (STAGE 7) ──────────────────────────────────────────────────
//
// Instance (variable order h[0,2), u[2,9), a[9,12), j[12,12+n)):
//   Sum eq(fj,j)·X(u,j)·G(j)·Wb0(h0,j)·Wb1(h1,j)·Ab0(a0,j)·Ab1(a1,j)
//       ·Ab2(a2,j)·R̂c(h,u,a) = IncCompressed(fq, fj),
// X = the StoreCopy segment (old ‖ src, 128 bits), G = flags.store_en
// (bit 14), Wb_b = (1 + h_b + lowbits_{3+b}), Ab_t = (1 + a_t + lowbits_t),
// R̂c = the o-compressed public store routing at the RAM stage's fresh value
// point fq. The claim is the RAM stage's fresh compressed increment (already
// in the transcript), so the store router consumes the TwistRam output
// exactly (input = Twist output, PCS-checked through the mosaic).

#[derive(Clone)]
pub struct StoreStageProof {
    /// rounds + claims (0=X, 1=G, 2=Wb0, 3=Wb1, 4=Ab0, 5=Ab1, 6=Ab2, 7=R̂c).
    pub sc: BoundSc,
    /// lowbits column MLEs at rho*_j: [lb0, lb1, lb2, lb3, lb4].
    pub lb: Vec<K>,
}

pub struct StoreStageOut {
    pub proof: StoreStageProof,
    pub rho: Vec<K>,
    /// G column MLE at rho*_j (the flags.store_en unit claim).
    pub g_claim: K,
    /// X claim (direct StoreCopy claim at [rho*_u ‖ rho*_j]).
    pub x_claim: K,
}

pub const WIDTH_BYTES: [usize; 4] = [1, 2, 4, 8];

/// R̂c's VALUE at Boolean (h, u, a): the eq6(fq)-compressed store routing.
fn rc_val(w: &[K], h: usize, u: usize, a: usize) -> K {
    if u < 64 {
        let byte = u >> 3;
        if byte < a || byte >= a + WIDTH_BYTES[h] {
            return K::ZERO;
        }
        w[u]
    } else {
        let sb = (u - 64) >> 3;
        if sb >= WIDTH_BYTES[h] || a + sb >= 8 {
            return K::ZERO;
        }
        w[(u - 64) + 8 * a]
    }
}

/// The public R̂c MLE at pt = [rho_h(2) ‖ rho_u(7) ‖ rho_a(3)] compressed at
/// fq — verifier-evaluated.
pub fn rc_mle(fq: &[K], pt: &[K]) -> K {
    let w: Vec<K> = (0..64).map(|o| eqv(fq, o)).collect();
    let mut acc: K = K::ZERO;
    for h in 0..4usize {
        for a in 0..8usize {
            for o in (8 * a)..(8 * a + 8 * WIDTH_BYTES[h]).min(64) {
                for &u in &[o, 64 + o - 8 * a] {
                    let e = mul(
                        mul(
                            mul(eqv(&pt[0..2], h), eqv(&pt[9..12], a)),
                            eqv(&pt[2..9], u),
                        ),
                        w[o],
                    );
                    acc = add(acc, e);
                }
            }
        }
    }
    acc
}

/// Store witness per cycle (view of MemWitness.stores).
pub struct StoreWit<'a> {
    pub old: &'a [u64],
    pub src: &'a [u64],
    /// width index 0..3 per cycle.
    pub width: &'a [usize],
    /// the 3 low address bits per cycle.
    pub low3: &'a [[u8; 3]],
    pub store: &'a [bool],
}

#[allow(clippy::needless_range_loop)]
pub fn store_stage_prove(
    tr: &mut Transcript,
    w: &StoreWit,
    fq: &[K],
    fj: &[K],
    claim: K,
    n: usize,
) -> StoreStageOut {
    tr.absorb_bytes(dom::ROUTER, b"Magnetar/RouterStore/F256/v2");
    let nc = 1usize << n;
    let wts: Vec<K> = (0..64).map(|o| eqv(fq, o)).collect();
    let eqj = eq_table(fj);
    let wbit = |j: usize, b: usize| -> u128 { ((w.width[j] >> b) & 1) as u128 };
    let lb = |j: usize, t: usize| -> u128 { w.low3[j][t] as u128 };
    let off = |j: usize| -> usize {
        (w.low3[j][0] as usize) | ((w.low3[j][1] as usize) << 1) | ((w.low3[j][2] as usize) << 2)
    };

    let mut rho: Vec<K> = Vec::with_capacity(12 + n);
    let mut rounds: Vec<RoundMsg> = Vec::with_capacity(12 + n);
    let pts3: Vec<K> = (0..=2).map(sample_point).collect();

    // ---- h rounds: Wb_tv mixed; the other Wb and R̂c prefix-fold; the Ab
    // product forces a = off(j); G and eq_j are per-cycle scalars ----
    let mut h_bnd: Vec<K> = Vec::new();
    for tv in 0..2 {
        let mut ys = vec![K::ZERO; 3];
        for j in 0..nc {
            // base: eq_j · G · bound Wb scalars
            let mut base = mul(eqj[j], w.store[j] as u128);
            for tp in 0..tv {
                base = mul(base, add(add(1, h_bnd[tp]), wbit(j, tp)));
            }
            let wx = |x: K| add(add(1, x), wbit(j, tv));
            for (pi, &x) in pts3.iter().enumerate() {
                let mut inner: K = K::ZERO;
                for u in 0..128usize {
                    let bit = if u < 64 {
                        (w.old[j] >> u) & 1
                    } else {
                        (w.src[j] >> (u - 64)) & 1
                    };
                    if bit == 0 {
                        continue;
                    }
                    for h in 0..4usize {
                        // R̂c MLE along h_tv at Boolean h_{1-tv} (prefix over
                        // bound h coords of the candidate h) × the unbound
                        // Wb_{1-tv} selector.
                        let mut wgo: K = K::ONE;
                        for tp in 0..tv {
                            wgo = mul(wgo, add(add(1, h_bnd[tp]), ((h >> tp) & 1) as u128));
                        }
                        if 1 - tv > tv {
                            // Wb_{1-tv} at Boolean h_{1-tv}
                            let ho = (h >> (1 - tv)) & 1;
                            wgo = mul(wgo, add(add(1, ho as u128), wbit(j, 1 - tv)));
                        }
                        let b = (h >> tv) & 1;
                        let r_t = add(add(1, x), b as u128);
                        inner = add(inner, mul(mul(wgo, r_t), rc_val(&wts, h, u, off(j))));
                    }
                }
                ys[pi] = add(ys[pi], mul(mul(base, wx(x)), inner));
            }
        }
        let (msg, r) = add_round(tr, dom::ROUTER, &ys);
        rounds.push(RoundMsg(msg));
        rho.push(r);
        h_bnd.push(r);
    }
    let rho_h = h_bnd.clone();
    let wb0_s: Vec<K> = (0..nc).map(|j| add(add(1, rho_h[0]), wbit(j, 0))).collect();
    let wb1_s: Vec<K> = (0..nc).map(|j| add(add(1, rho_h[1]), wbit(j, 1))).collect();
    // ---- u rounds: X mixed (per-j folded array); per-(a, class) R sums ----
    // [keccak-memory DIET#18] the 128-per-row xfold cache never
    // materializes: round 0 reads the (old,src) bits directly and the
    // post-round bind builds the HALF-length folded cache (64/row) that
    // later rounds reuse — halving the store stage's peak transient
    // (128*nc K = 8.6 GiB at fib e22 -> 4.3 GiB; 4.29 -> 2.15 GiB at
    // keccak e21, measured in 00-attribution.md). Identical values: the
    // same (lo,hi) pairs (the bits ARE xfold's entries), the same
    // bind_leading fold, the same j/e/pi order. The cache drops before
    // the a rounds (dead there: xs comes from the raw words).
    crate::c3::rmark_lite("st:xfold-pre");
    let xb = |j: usize, u: usize| -> K {
        if u < 64 {
            field(((w.old[j] >> u) & 1) as u128)
        } else {
            field(((w.src[j] >> (u - 64)) & 1) as u128)
        }
    };
    let mut xfold: Vec<Vec<K>> = Vec::new(); // populated by round 0's bind
    let mut u_bnd: Vec<K> = Vec::new();
    for tv in 0..7 {
        let nclass = 1usize << (6 - tv);
        let mut rsums: Vec<Vec<Vec<K>>> = Vec::with_capacity(3); // [sample][a][class]
        for &x in pts3.iter() {
            let mut rs = vec![vec![K::ZERO; nclass]; 8];
            for h in 0..4usize {
                let e2 = eqv(&rho_h, h);
                for a in 0..8usize {
                    for u in 0..128usize {
                        let v = rc_val(&wts, h, u, a);
                        if v == K::ZERO {
                            continue;
                        }
                        let c = u >> (tv + 1);
                        let mut pu: K = K::ONE;
                        for tp in 0..tv {
                            pu = mul(pu, add(add(1, u_bnd[tp]), ((u >> tp) & 1) as u128));
                        }
                        let r_t = add(add(1, x), ((u >> tv) & 1) as u128);
                        rs[a][c] = add(rs[a][c], mul(mul(e2, pu), mul(r_t, v)));
                    }
                }
            }
            rsums.push(rs);
        }
        let mut ys = vec![K::ZERO; 3];
        for j in 0..nc {
            let base = mul(mul(mul(eqj[j], w.store[j] as u128), wb0_s[j]), wb1_s[j]);
            for (pi, &x) in pts3.iter().enumerate() {
                let mut s: K = K::ZERO;
                for e in 0..nclass {
                    let (lo, hi) = if tv == 0 {
                        (xb(j, 2 * e), xb(j, 2 * e + 1))
                    } else {
                        (xfold[j][2 * e], xfold[j][2 * e + 1])
                    };
                    let xp = add(lo, mul(x, add(hi, lo)));
                    s = add(s, mul(xp, rsums[pi][off(j)][e]));
                }
                ys[pi] = add(ys[pi], mul(base, s));
            }
        }
        let (msg, r) = add_round(tr, dom::ROUTER, &ys);
        rounds.push(RoundMsg(msg));
        rho.push(r);
        if tv == 0 {
            // bind the virtual 128-array straight from the bits with the
            // SAME fold bind_leading applies (lo + r*(hi+lo)): the
            // materialized cache is born at half length
            xfold = (0..nc)
                .map(|j| {
                    (0..64usize)
                        .map(|e| {
                            let lo = xb(j, 2 * e);
                            let hi = xb(j, 2 * e + 1);
                            add(lo, mul(r, add(hi, lo)))
                        })
                        .collect()
                })
                .collect();
            crate::c3::rmark_lite("st:xfold-alloc");
        } else {
            for f in xfold.iter_mut() {
                crate::memshape256::bind_leading(f, r);
            }
        }
        u_bnd.push(r);
    }
    // [keccak-memory DIET#18] the folded cache is dead here (xs below
    // reads the raw words); drop it before the a/j rounds instead of
    // holding it to fn end.
    drop(xfold);
    crate::c3::rmark_lite("st:u-rounds-done");
    let rho_u = u_bnd.clone();
    let xs: Vec<K> = (0..nc)
        .map(|j| mle7_pair(&rho_u, w.old[j], w.src[j]))
        .collect();
    // ---- a rounds: Ab_tv mixed; the other Ab coords forced ----
    let mut a_bnd: Vec<K> = Vec::new();
    for tv in 0..3 {
        let mut rcvs: Vec<Vec<K>> = Vec::with_capacity(3);
        for &x in pts3.iter() {
            let _ = x;
            let mut rcv = vec![K::ZERO; 8];
            for h in 0..4usize {
                let e2 = eqv(&rho_h, h);
                for u in 0..128usize {
                    let mut wu: K = K::ONE;
                    for tp in 0..7 {
                        wu = mul(wu, add(add(1, rho_u[tp]), ((u >> tp) & 1) as u128));
                    }
                    for a in 0..8usize {
                        let v = rc_val(&wts, h, u, a);
                        if v == K::ZERO {
                            continue;
                        }
                        rcv[a] = add(rcv[a], mul(mul(e2, wu), v));
                    }
                }
            }
            rcvs.push(rcv);
        }
        let mut ys = vec![K::ZERO; 3];
        for j in 0..nc {
            let mut base = mul(
                mul(
                    mul(
                        mul(mul(eqj[j], w.store[j] as u128), mul(wb0_s[j], wb1_s[j])),
                        xs[j],
                    ),
                    1u128,
                ),
                1u128,
            );
            base = mul(
                mul(mul(mul(eqj[j], w.store[j] as u128), wb0_s[j]), wb1_s[j]),
                xs[j],
            );
            for tp in 0..tv {
                base = mul(base, add(add(1, a_bnd[tp]), lb(j, tp)));
            }
            let hi_mask = 7usize & !((1usize << (tv + 1)) - 1);
            for (pi, &x) in pts3.iter().enumerate() {
                let ab_x = add(add(1, x), lb(j, tv));
                let mut s: K = K::ZERO;
                for a2 in 0..8usize {
                    if (a2 & hi_mask) != (off(j) & hi_mask) {
                        continue;
                    }
                    let mut po: K = K::ONE;
                    for tp in 0..tv {
                        po = mul(po, add(add(1, a_bnd[tp]), ((a2 >> tp) & 1) as u128));
                    }
                    let r_t = add(add(1, x), ((a2 >> tv) & 1) as u128);
                    s = add(s, mul(mul(po, r_t), rcvs[pi][a2]));
                }
                ys[pi] = add(ys[pi], mul(mul(base, ab_x), s));
            }
        }
        let (msg, r) = add_round(tr, dom::ROUTER, &ys);
        rounds.push(RoundMsg(msg));
        rho.push(r);
        a_bnd.push(r);
    }
    let rho_a = a_bnd.clone();
    let rc_const = rc_mle(fq, &[rho_h.clone(), rho_u.clone(), rho_a.clone()].concat());
    // ---- j rounds: 8 arrays (X, G, Wb0, Wb1, Ab0, Ab1, Ab2, eq_j) ----
    let mut arrays: Vec<Vec<K>> = vec![
        xs,
        (0..nc).map(|j| field(w.store[j] as u128)).collect(),
        wb0_s,
        wb1_s,
        (0..nc).map(|j| add(add(1, rho_a[0]), lb(j, 0))).collect(),
        (0..nc).map(|j| add(add(1, rho_a[1]), lb(j, 1))).collect(),
        (0..nc).map(|j| add(add(1, rho_a[2]), lb(j, 2))).collect(),
        eqj,
    ];
    for _ in 0..n {
        let (msg, r) = j_round(tr, dom::ROUTER, &mut arrays, rc_const, 8);
        rounds.push(RoundMsg(msg));
        rho.push(r);
    }
    let claims: Vec<TableClaim> = vec![
        TableClaim {
            id: 0,
            value: arrays[0][0],
        },
        TableClaim {
            id: 1,
            value: arrays[1][0],
        },
        TableClaim {
            id: 2,
            value: arrays[2][0],
        },
        TableClaim {
            id: 3,
            value: arrays[3][0],
        },
        TableClaim {
            id: 4,
            value: arrays[4][0],
        },
        TableClaim {
            id: 5,
            value: arrays[5][0],
        },
        TableClaim {
            id: 6,
            value: arrays[6][0],
        },
        TableClaim {
            id: 7,
            value: rc_const,
        },
    ];
    let mut sorted = claims.clone();
    sorted.sort_by_key(|c| c.id);
    for c in &sorted {
        tr.absorb_u32(dom::ROUTER, c.id as u32);
        absorb_fld(tr, dom::ROUTER, c.value);
    }
    let rho_final = rho;
    // ---- lowbits column claims + binding checks ----
    let lbcols: Vec<Vec<u8>> = (0..5)
        .map(|c| {
            (0..nc)
                .map(|j| match c {
                    0 | 1 | 2 => w.low3[j][c] as u8,
                    _ => ((w.width[j] >> (c - 3)) & 1) as u8,
                })
                .collect()
        })
        .collect();
    let lbvals: Vec<K> = lbcols
        .iter()
        .map(|c| col_mle(c, &rho_final[12..]))
        .collect();
    absorb_flds(tr, dom::ROUTER, &lbvals);
    assert_eq!(
        claims[2].value,
        add(add(1, rho_h[0]), lbvals[3]),
        "Wb0 vs lowbits"
    );
    assert_eq!(
        claims[3].value,
        add(add(1, rho_h[1]), lbvals[4]),
        "Wb1 vs lowbits"
    );
    assert_eq!(
        claims[4].value,
        add(add(1, rho_a[0]), lbvals[0]),
        "Ab0 vs lowbits"
    );
    assert_eq!(
        claims[5].value,
        add(add(1, rho_a[1]), lbvals[1]),
        "Ab1 vs lowbits"
    );
    assert_eq!(
        claims[6].value,
        add(add(1, rho_a[2]), lbvals[2]),
        "Ab2 vs lowbits"
    );
    assert_eq!(
        rc_mle(fq, &[rho_h.clone(), rho_u.clone(), rho_a.clone()].concat()),
        claims[7].value
    );
    let sc = BoundSc {
        sc: SumcheckProof { rounds, claims },
        rho: rho_final,
    };
    let g_claim = sc.claim(1).unwrap();
    let x_claim = sc.claim(0).unwrap();
    let rho_out = sc.rho.clone();
    StoreStageOut {
        proof: StoreStageProof { sc, lb: lbvals },
        rho: rho_out,
        g_claim,
        x_claim,
    }
}

pub struct StoreChecks {
    pub rho: Vec<K>,
    pub g_claim: K,
    pub x_claim: K,
    pub lb: Vec<K>,
}

pub fn store_stage_verify(
    tr: &mut Transcript,
    fq: &[K],
    fj: &[K],
    claim: K,
    n: usize,
    proof: &StoreStageProof,
) -> Result<StoreChecks, String> {
    tr.absorb_bytes(dom::ROUTER, b"Magnetar/RouterStore/F256/v2");
    if fq.len() != 6 || fj.len() != n || proof.lb.len() != 5 {
        return Err("store statement/column dimensions".into());
    }
    let jj = 12;
    let inst = SumcheckInstance {
        num_vars: jj + n,
        claim,
        products: vec![Product {
            factors: vec![
                ph(0, (2..9).chain(jj..jj + n).collect()),
                ph(1, (jj..jj + n).collect()),
                ph(2, {
                    let mut v = vec![0usize];
                    v.extend(jj..jj + n);
                    v
                }),
                ph(3, {
                    let mut v = vec![1usize];
                    v.extend(jj..jj + n);
                    v
                }),
                ph(4, {
                    let mut v = vec![9usize];
                    v.extend(jj..jj + n);
                    v
                }),
                ph(5, {
                    let mut v = vec![10usize];
                    v.extend(jj..jj + n);
                    v
                }),
                ph(6, {
                    let mut v = vec![11usize];
                    v.extend(jj..jj + n);
                    v
                }),
                ph(7, (0..12).collect()),
                Factor::Eq {
                    tau: fj.to_vec(),
                    first_var: jj,
                },
            ],
        }],
    };
    let rho = sc_verify_bound(tr, dom::ROUTER, &inst, &proof.sc.sc)?;
    if rho != proof.sc.rho {
        return Err("store rho* mismatch".into());
    }
    if proof.lb.len() != 5 {
        return Err("store lowbits claim count".into());
    }
    if proof.sc.claim(7)? != rc_mle(fq, &rho[0..12]) {
        return Err("store Rc claim != public".into());
    }
    absorb_flds(tr, dom::ROUTER, &proof.lb);
    if proof.sc.claim(2)? != add(add(1, rho[0]), proof.lb[3]) {
        return Err("Wb0 vs lowbits".into());
    }
    if proof.sc.claim(3)? != add(add(1, rho[1]), proof.lb[4]) {
        return Err("Wb1 vs lowbits".into());
    }
    if proof.sc.claim(4)? != add(add(1, rho[9]), proof.lb[0]) {
        return Err("Ab0 vs lowbits".into());
    }
    if proof.sc.claim(5)? != add(add(1, rho[10]), proof.lb[1]) {
        return Err("Ab1 vs lowbits".into());
    }
    if proof.sc.claim(6)? != add(add(1, rho[11]), proof.lb[2]) {
        return Err("Ab2 vs lowbits".into());
    }
    Ok(StoreChecks {
        rho,
        g_claim: proof.sc.claim(1)?,
        x_claim: proof.sc.claim(0)?,
        lb: proof.lb.clone(),
    })
}

impl StoreStageProof {
    pub fn n_messages(&self) -> usize {
        let mut c = self.lb.len();
        c += self.sc.sc.rounds.iter().map(|r| r.0.len()).sum::<usize>();
        c += self.sc.sc.claims.len();
        c
    }
    pub fn flip_message(&mut self, i: usize) -> bool {
        let mut i = i;
        for r in self.sc.sc.rounds.iter_mut() {
            if i < r.0.len() {
                r.0[i] = add(r.0[i], 1);
                return true;
            }
            i -= r.0.len();
        }
        if i < self.sc.sc.claims.len() {
            self.sc.sc.claims[i].value = add(self.sc.sc.claims[i].value, 1);
            return true;
        }
        i -= self.sc.sc.claims.len();
        for v in self.lb.iter_mut() {
            if i == 0 {
                *v = add(*v, 1);
                return true;
            }
            i -= 1;
        }
        false
    }
}

pub fn store_stage_to_bytes(p: &StoreStageProof) -> Vec<u8> {
    let mut b = Vec::new();
    put_u32(&mut b, 2);
    crate::memwire256::put_sc(&mut b, &p.sc);
    fld256s(&mut b, &p.lb);
    b
}

pub fn store_stage_from_bytes(bytes: &[u8]) -> Result<StoreStageProof, String> {
    let mut sr = SectionReader::new(bytes);
    if sr.u32().map_err(|e| e.to_string())? != 2 {
        return Err("RouterStore F256 codec version".into());
    }
    let sc = crate::memwire256::get_sc(&mut sr)?;
    let rd = |sr: &mut SectionReader, n: usize| -> Result<Vec<K>, String> {
        let fs = sr.fields256(n).map_err(|e| e.to_string())?;
        let mut out = Vec::with_capacity(n);
        for x in fs.iter() {
            out.push(*x);
        }
        Ok(out)
    };
    let lb = rd(&mut sr, 5)?;
    if !sr.done() {
        return Err("trailing bytes in store stage".into());
    }
    Ok(StoreStageProof { sc, lb })
}

#[cfg(test)]
mod tests {
    #[test]
    fn wired_rsh_mle_tabulated_matches_reference() {
        use super::{wired_rsh_mle, wired_rsh_mle_reference, K};
        fn splitmix(s: &mut u64) -> u64 {
            *s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = *s;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        let mut seed = 0x5157_2026_1102u64;
        let rand_k = |seed: &mut u64| -> K {
            let lo = ((splitmix(seed) as u128) << 64) | splitmix(seed) as u128;
            let hi = ((splitmix(seed) as u128) << 64) | splitmix(seed) as u128;
            K { lo: mfield::K(lo), hi: mfield::K(hi) }
        };
        for _ in 0..8 {
            let pt: Vec<K> = (0..21).map(|_| rand_k(&mut seed)).collect();
            assert_eq!(wired_rsh_mle(&pt), wired_rsh_mle_reference(&pt));
        }
        // Boolean points: the MLE is the table entry itself (0 or 1).
        for idx in [0u32, 1, 0x1F_FFFF, 0x0A_5A5A, 0x15_3C3C, 0x07_8181] {
            let pt: Vec<K> = (0..21)
                .map(|t| if (idx >> t) & 1 == 1 { K::ONE } else { K::ZERO })
                .collect();
            let v = wired_rsh_mle(&pt);
            assert_eq!(v, wired_rsh_mle_reference(&pt));
            assert!(v == K::ZERO || v == K::ONE);
        }
    }

    use super::*;

    /// [keccak-memory DIET#18 pin] the half-lazy u-round fold is EXACTLY
    /// the old materialized path: materializing the 128 (old,src) bits and
    /// binding with `bind_leading` equals the inline round-0 build the
    /// diet uses (born at half length), and both shapes bind identically
    /// afterwards. Any drift of either side (bind shape lo + r*(hi+lo),
    /// bit order old=lo-64 / src=hi-64) fails here before it can move a
    /// proof byte.
    #[test]
    fn store_xfold_half_lazy_matches_materialized() {
        let mut s = 0x9E3779B97F4A7C15u64;
        for _ in 0..8 {
            s = s.wrapping_add(0xBF58476D1CE4E5B9);
            let old = s;
            let src = s.wrapping_mul(0x94D049BB133111EB);
            let bits = |u: usize| -> K {
                if u < 64 {
                    field(((old >> u) & 1) as u128)
                } else {
                    field(((src >> (u - 64)) & 1) as u128)
                }
            };
            let r0 = mfield::tower256::F256 {
                lo: mfield::K((s ^ (s >> 31)) as u128),
                hi: mfield::K(s as u128),
            };
            // old path: full 128-wide materialization, one bind_leading
            let mut mat: Vec<K> = (0..128).map(bits).collect();
            crate::memshape256::bind_leading(&mut mat, r0);
            // new path: the inline half-length build
            let mut lazy: Vec<K> = (0..64usize)
                .map(|e| {
                    let lo = bits(2 * e);
                    let hi = bits(2 * e + 1);
                    add(lo, mul(r0, add(hi, lo)))
                })
                .collect();
            assert_eq!(
                mat, lazy,
                "half-lazy round-0 fold drifted from bind_leading"
            );
            // later rounds: both shapes bind with the same helper and stay
            // equal element-for-element
            for rd in 1..7 {
                let r = mfield::tower256::F256 {
                    lo: mfield::K(((s >> rd) ^ (s << rd)) as u128),
                    hi: mfield::K(s as u128),
                };
                crate::memshape256::bind_leading(&mut mat, r);
                crate::memshape256::bind_leading(&mut lazy, r);
                assert_eq!(mat, lazy, "round {rd} bind diverged");
                if mat.is_empty() {
                    break;
                }
            }
        }
    }
}

fn read_count(sr: &mut SectionReader) -> Result<usize, String> {
    let n = sr.u32().map_err(|e| e.to_string())? as usize;
    if n > (sr.buf.len() - sr.pos) / 4 {
        return Err("count exceeds section bytes".into());
    }
    Ok(n)
}
