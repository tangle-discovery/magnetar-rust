//! Memory-stage wiring into Construction 3 (memory lead).
//!
//! Wires `Stage::TwistRegs`, `Stage::TwistRam`, `Stage::RouterShift`,
//! `Stage::RouterStore` into `prove_c3`/`verify_c3` in
//! [`crate::protocol::STAGE_ORDER`] order, plus the cm_RAM0 opening against
//! the preprocess commitment. Consumes the VS segment claims on
//! Rs1v/Rs2v/Rdv/RamR/RamWa/RamWv/ShiftOut (see `consumer_for_seg`) and emits
//! the stages' own mosaic component claims.
//!
//! # Sparse twist driver (Q1)
//!
//! `memstages_stages::twist_mem_prove` drives the BinaryTwist identities
//! through the dense FS-bound sum-check driver, materializing every factor at
//! the full (a+n) cube — 2^35 entries at the wired RAM instance (a = 27
//! word-indexed cells). The honest summands are supported on T points per
//! sequence (the one-hot product selects one cell per cycle), so the round
//! messages are computed here SPARSELY: the emitted `RoundMsg`s and
//! `TableClaim`s are identical to the dense driver's at equal challenge
//! sequences (checked message-for-message in `tests/memwire_props.rs` against
//! `twist_mem_prove`), and verification always runs the unchanged
//! structure-only `sc_verify_bound` (table VALUES never enter verification).
//! Challenges are drawn ONLY after absorbing the preceding round messages, on
//! P and V sides identically — the FS binding question Q1 is closed for these
//! stages without swapping mmem's dep engine.
//!
//! # Selector pinning
//!
//! Until the BinaryShout selector instances (iii)/(iv) land, every selector
//! the wired stages consume is pinned LINEARLY to committed columns:
//! - shifts use the row's own 16-lane one-hots HLO/HHI (same 4+4 block
//!   variables as the paper's Qlo/Qhi, same 21+n rounds) — exact bit-slices
//!   of the committed `fetch` segment; the source X pins to rs1v through
//!   X̂ = (1 + r_u[6])·Rs1v̂ (the zero source keeps X(u ≥ 64) = 0);
//! - stores gate the source by flags.store_en (X' = X·G, a j-table product
//!   pinned as the product of two mosaic claims) and select the width by the
//!   two lowbits width bits through eq-binding factors;
//! - TwistRegs read indices pin as v_t = fetch.rs1_t + [bit t of 17]·
//!   fetch.class[ECALL] (the ROM carries rs1 = 0 exactly on ECALL rows, where
//!   the segment rs1v carries the a7 port value from cell 17), likewise rs2;
//! - TwistRam write indices pin to the ram_wa segment columns (the one-hot
//!   cell IS the segment word address on stores; 0 = the never-written zero
//!   cell elsewhere).
//! Still unpinned (pages/magnetar-rust/memory/blockers.md): TwistRegs WRITE
//! index claims (the weff·rd mux — tmp cell 32 / a0 port cell 10 vs the ROM
//! rd field — is quadratic in committed columns) and TwistRam READ index
//! claims (no ram_ra segment; the load address lives only in alu temporaries).
//! Both sets are absorbed by the transcript with ledger consumer Stage::Shout
//! per the designed instance (ii).

use crate::memstages_stages::{
    g_table, interpolate, nonempty_batch_prove, nonempty_batch_verify, onehot_batch_prove,
    onehot_batch_verify, sample_point, sc_verify_bound, BoundSc, OnehotBatchArm,
};
use crate::wire::{put_field256, put_fields256, put_u32, SectionReader};
use mfield::tower256::F256;
use mfield::K as FK;
use mhash::{dom, Transcript};
use mmem::dep::field::{add, inv, mul};
use mmem::dep::mle::{bind_leading, eq_table, eval_mle, lt_mle};
use mmem::dep::sumcheck::{
    Factor, Product, RoundMsg, SumcheckInstance, SumcheckProof, TableClaim, TableFactor,
};
use mmem::onehot::Component;
use mmem::twist::{self, TwistTrace, ELL};
use mvm::micro::StepRecord;
use rayon::prelude::*;

// ---------------- [rc103 perf] deterministic row-block parallelism --------
//
// The sparse twist sum-check provers below were the largest SERIAL share of
// the prove wall (profile-rc102: 6.6 s of 46.9 s on sha256-merkle-path @
// 4096). Round messages are now computed over FIXED row blocks on the rayon
// pool: block boundaries depend only on the row count; every block writes
// its partial accumulators to its own slot (ordered collect); partials
// combine SEQUENTIALLY in block order afterwards. Field adds are XOR-limb
// associative/commutative anyway, but the fixed-order combine keeps outputs
// independent of the thread count by construction. Transcript
// absorbs/challenges stay on the serial outer path.

/// Fixed row blocks: boundaries are a pure function of the row count.
fn row_blocks(n: usize) -> Vec<(usize, usize)> {
    const TARGET_BLOCKS: usize = 64;
    const MIN_BLOCK: usize = 256;
    if n == 0 {
        return Vec::new();
    }
    if n < MIN_BLOCK {
        return vec![(0, n)];
    }
    let nb = TARGET_BLOCKS.min(n / MIN_BLOCK).max(1);
    let chunk = n.div_ceil(nb);
    (0..nb)
        .map(|b| (b * chunk, ((b + 1) * chunk).min(n)))
        .filter(|&(s, e)| s < e)
        .collect()
}

/// Deterministic parallel map into a fresh Vec<K> (disjoint indexed writes).
fn par_map_k<F>(n: usize, f: F) -> Vec<K>
where
    F: Fn(usize) -> K + Send + Sync,
{
    let mut out = vec![0u128; n];
    out.par_chunks_mut(1024)
        .enumerate()
        .for_each(|(bi, chunk)| {
            let base = bi * 1024;
            for (i, o) in chunk.iter_mut().enumerate() {
                *o = f(base + i);
            }
        });
    out
}

pub(crate) type K = u128;

pub fn fk256(x: K) -> F256 {
    F256::from_k(FK(x))
}

pub(crate) fn absorb_flds(tr: &mut Transcript, d: u32, vs: &[K]) {
    let owned: Vec<FK> = vs.iter().map(|&x| FK(x)).collect();
    tr.absorb_fields(d, &owned);
}

pub(crate) fn absorb_fld(tr: &mut Transcript, d: u32, v: K) {
    tr.absorb_field(d, FK(v));
}

pub(crate) fn challenge_fld(tr: &mut Transcript, d: u32) -> K {
    tr.challenge_field(d).0
}

pub(crate) fn challenge_vec(tr: &mut Transcript, d: u32, n: usize) -> Vec<K> {
    DRAW_COUNT.with(|c| c.set(c.get() + n));
    (0..n).map(|_| challenge_fld(tr, d)).collect()
}

thread_local! {
    pub static DRAW_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn absorb_claims_sorted(tr: &mut Transcript, d: u32, claims: &[TableClaim]) {
    let mut sorted: Vec<&TableClaim> = claims.iter().collect();
    sorted.sort_by_key(|c| c.id);
    for c in sorted {
        tr.absorb_u32(d, c.id as u32);
        absorb_fld(tr, d, c.value);
    }
}

// ─── aux component codes for the mosaic (extend the 101.. tape/OHF range) ──

pub const AUX_OH_RS1: u32 = 110;
pub const AUX_OH_RS2: u32 = 112;
pub const AUX_OH_RD: u32 = 114;
pub const AUX_OH_RAMR: u32 = 124;
/// Write-sequence component base: follows RAM_D so the (s*RAM_D + i)
/// layout in c3::stage_extra_lens and comp_reg stays contiguous
/// (124..124+2*RAM_D). Was the literal 127 when RAM_D was 3.
pub const AUX_OH_RAMW: u32 = AUX_OH_RAMR + RAM_D as u32;
pub const AUX_INC_REGS: u32 = 122;
pub const AUX_INC_RAM: u32 = 123;
/// Tape-scan instance: increment-word code (own code — the (6+n) geometry
/// is shared with the regs/ram increment tables).
pub const AUX_INC_SCAN: u32 = 150;

pub const REGS_A: usize = 6;
pub const REGS_D: usize = 2;
pub const RAM_A: usize = 27;
/// [representation stage 1, 2026-10-27; ruling review/repr-stage1-signoff.md]
/// The SS4.4 committed-aux slice depth d for the RAM address sequences.
/// d is a FREE parameter of the paper's own formula (committed aux
/// d·K^(1/d) bits/cycle; §4.4 l.1038-1051 — "the prover commits to
/// d·K^{1/d} bits per cycle rather than K"); d=3 was a legacy wiring
/// constant (first mmem instance), 21x off the optimum of the formula
/// at a=27. d=9 (w=3) is the derived near-optimum (d|27; d=27 is
/// excluded by the paper's own l.1052 — the ordinary address bits stay
/// virtual): 72 bits/cycle/seq vs 1,536. Committed content
/// 6,944 -> 4,016 bits/row-equiv; the 4,096 cube boundary is crossed
/// at fib-class shapes (l = log_t+13 -> +12; geom.py --diet ram9 is the
/// authority instrument, closure per-shape in the landing page).
pub const RAM_D: usize = 9;

const PORT_A7: usize = 17;
const PORT_A0: usize = 10;
pub const CLASS_ECALL_LANE: u32 = 11;
pub const FETCH_RS1: u32 = 22;
pub const FETCH_RS2: u32 = 28;
/// flags segment bit of store_en.
pub const FLAGS_STORE_EN: u32 = 14;
/// lowbits segment bits: low address [0,3), width mode [3,5).
pub const LOWBITS_WIDTH0: u32 = 3;

// ─── witness extraction ─────────────────────────────────────────────────────

pub struct MemWitness {
    pub regs: TwistTrace,
    pub ram: TwistTrace,
    pub ram_words: Vec<u64>,
    pub log_words: usize,
    pub shift_routing: Vec<(mmem::router::ShiftKind, usize)>,
    /// per cycle: (old word, src word, width_mode, low3, store_en)
    pub stores: Vec<(u64, u64, usize, [u8; 3], bool)>,
}

fn ram_word_addr(rec: &StepRecord) -> usize {
    ((((rec.ram_wa as u64) & !7u64) >> 3) as usize) & ((1usize << RAM_A) - 1)
}

/// LOAD-row word address: the load address lives in the ALU sum
/// (rs1v + imm), NOT in rec.ram_wa (which the micro engine sets on store
/// cycles only — micro.rs `rec.ram_wa = wa`). Mirrors trace.rs's aux
/// computation: u32-truncate the sum, align down to 8, index the word cell.
fn ram_load_word_addr(rec: &StepRecord) -> usize {
    let sum = rec.rs1v.wrapping_add(rec.row.imm) as u32;
    (((sum & !7u32) as usize) >> 3) & ((1usize << RAM_A) - 1)
}

fn weff_of(rec: &StepRecord) -> bool {
    use mvm::rom::class_lane::*;
    let c = rec.row.class;
    matches!(
        c,
        ALU | OPW | LUI | AUIPC | LOAD | SHIFTI | RSEL | JAL | JALR
    ) || (c == ECALL && (rec.ecall_kind == 1 || rec.ecall_kind == 2))
}

/// Decode (kind, amount) from the fetch row's selector one-hots
/// (D2rev: hlo lane = kind*4 + (amount>>4), hhi lane = amount&15).
pub fn decode_routing(hlo: u16, hhi: u16) -> (mmem::router::ShiftKind, usize) {
    let l = hlo.trailing_zeros() as usize;
    let m = hhi.trailing_zeros() as usize;
    // The ROM's frozen encoding (rom.rs set_routing) packs the VM's
    // shift_kind numbering: SLL=0, SRL=1, SRA=2, SRLW=3 (mvm::virt::
    // shift_kind — NO None slot; hlo == 0 is the non-shift row, filtered
    // before this). ShiftKind's discriminants are None=0, Sll=1, Srl=2,
    // Sra=3, Srlw=4 — the old l/4-as-discriminant mapping was off by one
    // and decoded every SRLI as SLL (caught on varint-decode cycle 22:
    // lanes (0x0010,0x0100) decoded Sll-8 against a segment holding
    // Srl-8); lanes 12..15 are the W-only fourth kind SRLW (VIRTUAL-ISA
    // §1.4: sext32(low32(x) >>l s)), which the `_ => Sra` catch-all used
    // to swallow — misproving every SRLIW/SRLW row (sha256 breaker #1).
    let kind = match l / 4 {
        0 => mmem::router::ShiftKind::Sll,
        1 => mmem::router::ShiftKind::Srl,
        2 => mmem::router::ShiftKind::Sra,
        3 => mmem::router::ShiftKind::Srlw,
        // l = 16 (hlo = 0, a non-shift row): callers filter hlo == 0.
        _ => mmem::router::ShiftKind::Sra,
    };
    (kind, (l % 4) * 16 + m)
}

/// Build the memory witness from the micro records. Register-file semantics
/// mirror the trace builder's aux convention (write cell = a0 port cell 10 on
/// ECALL kinds 1/2, rd — tmp = 32 when rd = 0 — on weff, the never-written
/// zero cell 0 otherwise); read indices are PORT-AWARE per Q-rom-1 so the
/// segment values (a7/a0 on ECALL rows) are the true selected cell contents.
pub fn build_mem_witness(records: &[StepRecord], log_t: u32) -> MemWitness {
    let n = log_t as usize;
    let t = 1usize << n;
    let mut cells = vec![0u64; 1 << REGS_A];
    cells[twist::REG_SP_INDEX] = twist::REG_SP_WORD;
    let mut r0 = Vec::with_capacity(t);
    let mut r1 = Vec::with_capacity(t);
    let mut rwa = Vec::with_capacity(t);
    let mut rinc = Vec::with_capacity(t);
    let mut ram_ra = Vec::with_capacity(t);
    let mut ram_wa = Vec::with_capacity(t);
    let mut ram_inc = Vec::with_capacity(t);
    let mut shifts = Vec::with_capacity(t);
    let mut stores = Vec::with_capacity(t);
    for rec in records.iter().take(t) {
        let ecall = rec.row.class == mvm::rom::class_lane::ECALL;
        r0.push(if ecall { PORT_A7 } else { rec.rs1_idx as usize });
        r1.push(if ecall { PORT_A0 } else { rec.rs2_idx as usize });
        let weff = weff_of(rec);
        let rdv_seg = if weff { rec.rdv } else { 0 };
        let wr_cell = if ecall && (rec.ecall_kind == 1 || rec.ecall_kind == 2) {
            PORT_A0
        } else if weff {
            if rec.rd_idx == 0 {
                32
            } else {
                rec.rd_idx as usize
            }
        } else {
            0
        };
        rwa.push(wr_cell);
        rinc.push(cells[wr_cell] ^ rdv_seg);
        cells[wr_cell] = rdv_seg;
        let store = rec.store_en;
        // [repr stage 2] emit rows (ecall kind 3) are store rows too: they
        // read the window word (the RamR prior) and write it back placed.
        let mem_row = rec.row.class == mvm::rom::class_lane::LOAD || rec.store_en;
        // read address: LOAD → the ALU-computed address; STORE/emit → the
        // store word address (both read the old word for the RamR prior).
        let ra = if rec.row.class == mvm::rom::class_lane::LOAD {
            ram_load_word_addr(rec)
        } else {
            ram_word_addr(rec)
        };
        ram_ra.push(if mem_row { ra } else { 0 });
        ram_wa.push(if store { ram_word_addr(rec) } else { 0 });
        ram_inc.push(if store {
            rec.store_copy.0 ^ rec.ram_wv
        } else {
            0
        });
        shifts.push(decode_routing(rec.row.hlo, rec.row.hhi));
        stores.push((
            rec.store_copy.0,
            rec.store_copy.1,
            ((rec.lowbits >> 3) & 7) as usize,
            [
                rec.lowbits & 1,
                (rec.lowbits >> 1) & 1,
                (rec.lowbits >> 2) & 1,
            ],
            store,
        ));
    }
    while r0.len() < t {
        r0.push(0);
        r1.push(0);
        rwa.push(0);
        rinc.push(0);
        ram_ra.push(0);
        ram_wa.push(0);
        ram_inc.push(0);
        shifts.push((mmem::router::ShiftKind::None, 0));
        stores.push((0, 0, 0, [0; 3], false));
    }
    let mut regs_m0 = vec![0u64; 1 << REGS_A];
    regs_m0[twist::REG_SP_INDEX] = twist::REG_SP_WORD;
    MemWitness {
        regs: TwistTrace {
            n,
            a: REGS_A,
            read_addrs: vec![r0, r1],
            write_addrs: rwa,
            incs: rinc,
            m0: regs_m0,
        },
        ram: TwistTrace {
            n,
            a: RAM_A,
            read_addrs: vec![ram_ra],
            write_addrs: ram_wa,
            incs: ram_inc,
            m0: vec![0],
        },
        ram_words: Vec::new(),
        log_words: 0,
        shift_routing: shifts,
        stores,
    }
}

pub fn attach_ram0(w: &mut MemWitness, words: &[u64], log_words: usize) {
    w.ram_words = words.to_vec();
    w.log_words = log_words;
}

// ─── sparse FS-bound sum-check core ─────────────────────────────────────────

/// Î0̂: the MLE over cells of the r_o-compressed initial image.
enum Iota0 {
    /// closed form over cells (regs): eq(pt, e_sp)·compress6(sp word).
    Regs { wts: Vec<K> },
    /// committed word table (RAM): Σ_{k<|words|} eq(pt, k)·compress(words[k]).
    Words {
        words: Vec<u64>,
        r_o: Vec<K>,
        wts: Vec<K>,
    },
}

impl Iota0 {
    fn eval(&self, pt: &[K]) -> K {
        match self {
            Iota0::Regs { wts } => {
                let mut e: K = 1;
                for (t, &mt) in pt.iter().enumerate() {
                    e = mul(e, add(add(1, mt), ((twist::REG_SP_INDEX >> t) & 1) as u128));
                }
                mul(e, compress(wts, twist::REG_SP_WORD))
            }
            Iota0::Words { words, r_o, wts } => {
                let _ = r_o;
                let mut acc: K = 0;
                for (k, &word) in words.iter().enumerate() {
                    if word == 0 {
                        continue;
                    }
                    let mut e: K = 1;
                    for (t, &mt) in pt.iter().enumerate() {
                        e = mul(e, add(add(1, mt), ((k >> t) & 1) as u128));
                    }
                    let mut cw: K = 0;
                    for o in 0..64 {
                        if (word >> o) & 1 == 1 {
                            cw = add(cw, wts[o]);
                        }
                    }
                    acc = add(acc, mul(e, cw));
                }
                acc
            }
        }
    }
}

/// eq(pt, x) for coordinate vector pt vs integer x.
pub(crate) fn eqv(pt: &[K], x: usize) -> K {
    let mut acc: K = 1;
    for (t, &mt) in pt.iter().enumerate() {
        acc = mul(acc, add(add(1, mt), ((x >> t) & 1) as u128));
    }
    acc
}

/// eq over the coordinate range [lo, hi) of two integers.
fn eq_range(u: usize, y: usize, lo: usize, hi: usize) -> K {
    let mut acc: K = 1;
    for t in lo..hi {
        acc = mul(
            acc,
            add(add(1, ((u >> t) & 1) as u128), ((y >> t) & 1) as u128),
        );
    }
    acc
}

/// Nonzero words of an Iota0::Words instance as (index, compressed weight),
/// computed once per sparse driver call (the compression is round-invariant).
struct IotaWords {
    entries: Vec<(usize, K)>,
}

impl IotaWords {
    fn new(iota0: &Iota0) -> Option<IotaWords> {
        match iota0 {
            Iota0::Words { words, wts, .. } => Some(IotaWords {
                entries: words
                    .iter()
                    .enumerate()
                    .filter(|(_, &wv)| wv != 0)
                    .map(|(k, &wv)| (k, compress(wts, wv)))
                    .collect(),
            }),
            Iota0::Regs { .. } => None,
        }
    }
}

/// Affine parts of Î0 at the mixed points (rho_{<v}, X, u_{>v}) for each
/// distinct read address u: Î0 = iw0 + X·iw1. (The v-coordinate factor is
/// (1 + X + bit), linear in X, so Î0 is affine in X at every fixed u.)
fn iota0_affine(
    iota0: &Iota0,
    iow: &Option<IotaWords>,
    r_vals: &[usize],
    rho: &[K],
    v: usize,
    a: usize,
) -> (Vec<K>, Vec<K>) {
    let mut iw0 = vec![0u128; r_vals.len()];
    let mut iw1 = vec![0u128; r_vals.len()];
    match (iota0, iow) {
        (Iota0::Regs { wts }, _) => {
            let cw = compress(wts, twist::REG_SP_WORD);
            for (b, &u) in r_vals.iter().enumerate() {
                let e = mul(
                    eqv(rho, twist::REG_SP_INDEX),
                    eq_range(u, twist::REG_SP_INDEX, v + 1, a),
                );
                iw0[b] = mul(e, mul(add(1, ((twist::REG_SP_INDEX >> v) & 1) as u128), cw));
                iw1[b] = mul(e, cw);
            }
        }
        (Iota0::Words { .. }, Some(words)) => {
            // eq(rho_{<v}, k_{<v}) per word: incremental across rounds is the
            // caller's job; here we recompute per word (O(v) each — W·a per
            // round, negligible against the kernel matrix).
            for &(k, cw) in words.entries.iter() {
                let lo = eqv(rho, k);
                let l0 = mul(lo, add(1, ((k >> v) & 1) as u128));
                let l1 = lo;
                if l0 == 0 && l1 == 0 {
                    continue;
                }
                for (b, &u) in r_vals.iter().enumerate() {
                    let e = eq_range(u, k, v + 1, a);
                    if e == 0 {
                        continue;
                    }
                    iw0[b] = add(iw0[b], mul(e, mul(l0, cw)));
                    iw1[b] = add(iw1[b], mul(e, mul(l1, cw)));
                }
            }
        }
        (Iota0::Words { .. }, None) => unreachable!("IotaWords::new mismatch"),
    }
    (iw0, iw1)
}

/// Bucket a usize key stream into dense indices (order of first appearance).
fn intern_buckets(keys: &[usize]) -> (Vec<usize>, Vec<usize>) {
    let mut map = std::collections::HashMap::with_capacity(keys.len());
    let mut bkt = Vec::with_capacity(keys.len());
    let mut vals = Vec::new();
    for &k in keys {
        let next = vals.len();
        let idx = *map.entry(k).or_insert(next);
        if idx == next {
            vals.push(k);
        }
        bkt.push(idx);
    }
    (bkt, vals)
}

/// Round message from per-sample-point sums at the declared degree.
fn round_from_ys(ys: &[K]) -> Vec<K> {
    interpolate(ys)
}

/// Absorb a round message, draw its challenge (the FS order Q1 requires).
fn round_io(tr: &mut Transcript, d: u32, msg: &[K]) -> K {
    absorb_flds(tr, d, msg);
    challenge_fld(tr, d)
}

/// sparse (k, j) identity driver: eq(r_j,j)·Π comp_i(k,j)·V(k,j) with an
/// optional second product eq·Π comp·W(j). Covers I2 (second = None) and I3.
#[allow(clippy::too_many_arguments)]
fn sparse_kv(
    tr: &mut Transcript,
    dtag: u32,
    a: usize,
    d: usize,
    n: usize,
    addrs: &[usize],
    iota0: &Iota0,
    wa: &[usize],
    incw: &[K],
    second: Option<&[K]>,
    claim: K,
    r_j: &[K],
) -> BoundSc {
    let w = a / d;
    let t = 1usize << n;
    let eqj = eq_table(r_j);
    let mut rounds: Vec<RoundMsg> = Vec::with_capacity(a + n);
    let mut rho: Vec<K> = Vec::with_capacity(a + n);
    let deg_k = d + 1; // declared (expanded windows): d comps + V
    let deg_j = d + 2; // eq + d comps + V
    let pts: Vec<K> = (0..=deg_k.max(deg_j)).map(sample_point).collect();
    // ---- k rounds (restructured: the per-row summand is affine in the
    // round-variable sample point X — every X-dependence is a (1+X+bit)
    // factor — so we accumulate coefficient triples (c0,c1,c2) over rows
    // and evaluate at the sample points at the end; the Vs coupling
    // sum_{j'<j} eq(m_j, wa[j'])·incw[j'] is evaluated through buckets of
    // DISTINCT read/write addresses with a running prefix, identical
    // field values at every sample point, so the round messages — and the
    // transcript bytes — are unchanged) ----
    let (r_bkt, r_vals) = intern_buckets(addrs);
    let (w_bkt, w_vals) = intern_buckets(wa);
    let r_n = r_vals.len();
    let w_n = w_vals.len();
    let iow = IotaWords::new(iota0);
    // pull (query scans write buckets) when D <= R, else push (writes fan
    // out to read buckets); both are exact prefix evaluations.
    let pull = w_n <= r_n;
    // incremental eq prefixes over the bound coordinates: rlo[j] =
    // eq(rho_{<v}, addrs[j]_{<v}), wlo[j] = eq(rho_{<v}, wa[j]_{<v}).
    let mut rlo: Vec<K> = vec![1; t];
    let mut wlo: Vec<K> = vec![1; t];
    // [rc103 perf] fixed row blocks: prefix-state offsets per block are
    // computed by a cheap delta pass, then the round message is accumulated
    // over blocks on the rayon pool with each block's query state seeded
    // from its entry offset — the value every row sees (offset + in-block
    // writes before j) is EXACTLY the serial state (all writes before j).
    let blocks = row_blocks(t);
    for v in 0..a {
        // kernel matrix: eh[b_r * w_n + b_w] = eq(u_{>v}, y_{>v}) — rows
        // filled in parallel (disjoint slices, deterministic values).
        let mut eh = vec![0u128; r_n * w_n];
        eh.par_chunks_mut(w_n).enumerate().for_each(|(bi, row)| {
            let u = r_vals[bi];
            for (bj, cell) in row.iter_mut().enumerate() {
                *cell = eq_range(u, w_vals[bj], v + 1, a);
            }
        });
        if std::env::var("MAGNETAR_KV_DEBUG").is_ok() {
            eprintln!("KVDBG a={a} n={n} v={v} r_n={r_n} w_n={w_n} pull={pull}");
        }
        let (iw0, iw1) = iota0_affine(iota0, &iow, &r_vals, &rho, v, a);
        let st_n = if pull { w_n } else { r_n };
        // ---- phase A (parallel): per-block state deltas (writes only; a
        // write with incw[j] == 0 contributes exact zeros and is skipped —
        // same sums, same values) ----
        let deltas: Vec<(Vec<K>, Vec<K>)> = blocks
            .par_iter()
            .map(|&(s, e)| {
                let (mut d0, mut d1) = (vec![0u128; st_n], vec![0u128; st_n]);
                for j in s..e {
                    if incw[j] == 0 {
                        continue;
                    }
                    let yb = w_bkt[j];
                    let wbase = wlo[j];
                    let e0 = mul(wbase, mul(add(1, ((wa[j] >> v) & 1) as u128), incw[j]));
                    let e1 = mul(wbase, incw[j]);
                    if pull {
                        d0[yb] = add(d0[yb], e0);
                        d1[yb] = add(d1[yb], e1);
                    } else {
                        for bi in 0..r_n {
                            let e = eh[bi * w_n + yb];
                            if e == 0 {
                                continue;
                            }
                            d0[bi] = add(d0[bi], mul(e, e0));
                            d1[bi] = add(d1[bi], mul(e, e1));
                        }
                    }
                }
                (d0, d1)
            })
            .collect();
        // ---- phase B (serial, cheap): running block-entry offsets ----
        let mut offs: Vec<(Vec<K>, Vec<K>)> = Vec::with_capacity(blocks.len());
        let (mut o0, mut o1) = (vec![0u128; st_n], vec![0u128; st_n]);
        for (d0, d1) in &deltas {
            offs.push((o0.clone(), o1.clone()));
            for b in 0..st_n {
                o0[b] = add(o0[b], d0[b]);
                o1[b] = add(o1[b], d1[b]);
            }
        }
        // ---- phase C (parallel): round message over blocks ----
        let parts: Vec<(K, K, K)> = blocks
            .par_iter()
            .enumerate()
            .map(|(bi, &(s, e))| {
                let (mut p0, mut p1) = offs[bi].clone();
                let (mut c0, mut c1, mut c2) = (0u128, 0u128, 0u128);
                for j in s..e {
                    // query: Vs(m_j, j) = Î0(m_j) ⊕ Σ_{j'<j} eq(m_j, wa[j'])·incw[j']
                    let b = r_bkt[j];
                    let (q0, q1) = if pull {
                        let mut a0: K = 0;
                        let mut a1: K = 0;
                        let row = &eh[b * w_n..b * w_n + w_n];
                        for bj in 0..w_n {
                            if p0[bj] == 0 && p1[bj] == 0 {
                                continue;
                            }
                            a0 = add(a0, mul(row[bj], p0[bj]));
                            a1 = add(a1, mul(row[bj], p1[bj]));
                        }
                        (a0, a1)
                    } else {
                        // push mode: pend[b] accumulates ALL inserts so far
                        // whose kernel against bucket b is nonzero — a prefix
                        // query must see every write before j, so it reads
                        // WITHOUT consuming.
                        (p0[b], p1[b])
                    };
                    let vs0 = add(iw0[b], q0);
                    let vs1 = add(iw1[b], q1);
                    let base = mul(eqj[j], rlo[j]);
                    let b0 = mul(base, add(1, ((addrs[j] >> v) & 1) as u128));
                    let b1 = base;
                    c0 = add(c0, mul(b0, vs0));
                    c1 = add(c1, add(mul(b0, vs1), mul(b1, vs0)));
                    c2 = add(c2, mul(b1, vs1));
                    if let Some(w2) = second {
                        c0 = add(c0, mul(b0, w2[j]));
                        c1 = add(c1, mul(b1, w2[j]));
                    }
                    // insert write j (feeds queries at rows > j only)
                    if incw[j] != 0 {
                        let yb = w_bkt[j];
                        let wbase = wlo[j];
                        let e0 = mul(wbase, mul(add(1, ((wa[j] >> v) & 1) as u128), incw[j]));
                        let e1 = mul(wbase, incw[j]);
                        if pull {
                            p0[yb] = add(p0[yb], e0);
                            p1[yb] = add(p1[yb], e1);
                        } else {
                            for bi2 in 0..r_n {
                                let e = eh[bi2 * w_n + yb];
                                if e == 0 {
                                    continue;
                                }
                                p0[bi2] = add(p0[bi2], mul(e, e0));
                                p1[bi2] = add(p1[bi2], mul(e, e1));
                            }
                        }
                    }
                }
                (c0, c1, c2)
            })
            .collect();
        let (mut c0, mut c1, mut c2) = (0u128, 0u128, 0u128);
        for &(x0, x1, x2) in &parts {
            c0 = add(c0, x0);
            c1 = add(c1, x1);
            c2 = add(c2, x2);
        }
        let mut ys = vec![0u128; deg_k + 1];
        for (pi, &x) in pts.iter().enumerate().take(deg_k + 1) {
            ys[pi] = add(add(c0, mul(x, c1)), mul(mul(x, x), c2));
        }
        let msg = round_from_ys(&ys);
        let r = round_io(tr, dtag, &msg);
        rounds.push(RoundMsg(msg));
        rho.push(r);
        // extend the incremental prefixes with coordinate v
        let rv = rho[v];
        for j in 0..t {
            rlo[j] = mul(rlo[j], add(add(1, rv), ((addrs[j] >> v) & 1) as u128));
            wlo[j] = mul(wlo[j], add(add(1, rv), ((wa[j] >> v) & 1) as u128));
        }
    }
    // ---- j rounds: fold (eq, d comps, Vs[, W2]) separately ----
    let rho_k = rho[..a].to_vec();
    let mut eqf = eq_table(r_j);
    let mut compf: Vec<Vec<K>> = (0..d)
        .map(|i| {
            let ch = &rho_k[i * w..(i + 1) * w];
            par_map_k(t, |j| eqv(ch, (addrs[j] >> (i * w)) & ((1 << w) - 1)))
        })
        .collect();
    // Vs at the fixed point rho_k is a plain prefix scan (m is
    // j-independent here): one O(T·a) pass, Î0 evaluated once.
    let iota_const = iota0.eval(&rho_k);
    let mut vsf: Vec<K> = Vec::with_capacity(t);
    let mut running: K = 0;
    for j in 0..t {
        vsf.push(add(iota_const, running));
        running = add(running, mul(eqv(&rho_k, wa[j]), incw[j]));
    }
    let mut w2f = second.map(|s| s.to_vec());
    for _ in 0..n {
        let half = eqf.len() / 2;
        // [rc103 perf] round message over fixed e-blocks; per-block partial
        // ys combined in block order (field adds are XOR-exact).
        let eblocks = row_blocks(half);
        let parts: Vec<Vec<K>> = eblocks
            .par_iter()
            .map(|&(s, e)| {
                let mut ys = vec![0u128; deg_j + 1];
                for e2 in s..e {
                    let pairs1: Vec<(K, K)> = std::iter::once((eqf[2 * e2], eqf[2 * e2 + 1]))
                        .chain(compf.iter().map(|c| (c[2 * e2], c[2 * e2 + 1])))
                        .chain(std::iter::once((vsf[2 * e2], vsf[2 * e2 + 1])))
                        .collect();
                    let pairs2: Vec<(K, K)> = if w2f.is_some() {
                        std::iter::once((eqf[2 * e2], eqf[2 * e2 + 1]))
                            .chain(compf.iter().map(|c| (c[2 * e2], c[2 * e2 + 1])))
                            .chain(w2f.iter().map(|c| (c[2 * e2], c[2 * e2 + 1])))
                            .collect()
                    } else {
                        Vec::new()
                    };
                    for (pi, &x) in pts.iter().enumerate().take(deg_j + 1) {
                        let ev = |pairs: &[(K, K)]| -> K {
                            let mut acc: K = 1;
                            for &(lo, hi) in pairs {
                                acc = mul(acc, add(lo, mul(x, add(hi, lo))));
                            }
                            acc
                        };
                        let mut term = ev(&pairs1);
                        if !pairs2.is_empty() {
                            term = add(term, ev(&pairs2));
                        }
                        ys[pi] = add(ys[pi], term);
                    }
                }
                ys
            })
            .collect();
        let mut ys = vec![0u128; deg_j + 1];
        for p in &parts {
            for z in 0..deg_j + 1 {
                ys[z] = add(ys[z], p[z]);
            }
        }
        let msg = round_from_ys(&ys);
        let r = round_io(tr, dtag, &msg);
        rounds.push(RoundMsg(msg));
        rho.push(r);
        bind_leading(&mut eqf, r);
        for c in compf.iter_mut() {
            bind_leading(c, r);
        }
        bind_leading(&mut vsf, r);
        if let Some(c) = w2f.as_mut() {
            bind_leading(c, r);
        }
    }
    let mut claims: Vec<TableClaim> = compf
        .iter()
        .enumerate()
        .map(|(i, c)| TableClaim { id: i, value: c[0] })
        .collect();
    claims.push(TableClaim {
        id: d,
        value: vsf[0],
    });
    if let Some(c) = &w2f {
        claims.push(TableClaim {
            id: d + 1,
            value: c[0],
        });
    }
    absorb_claims_sorted(tr, dtag, &claims);
    BoundSc {
        sc: SumcheckProof { rounds, claims },
        rho,
    }
}

/// [RS-2] ONE I1 discharger per emitted Vs claim, alpha-batched into ONE
/// walk (07-stage3-plan §1.1): arm k keeps EXACTLY its old summand
/// eq(r_k)·Π comp_i(write)·G_k·IncW at its own point r_k (the I2[k]/I3
/// terminal — the per-arm points CANNOT merge: the arms share the
/// polynomial and differ through their claims vs_k + m0_k, which are only
/// consistent at their own terminals). The comp/IncW folds are SHARED
/// (same write sequence); per-arm state is the bound-eq prefix (soft/bpre)
/// and the arm's own G_k table. After the k-rounds each arm's eq is the
/// constant ceq_k and the j-round summand is (Σ_k α_k·ceq_k)·Πcomp·G·IncW
/// with ONE shared product fold per point.
fn sparse_i1_batch(
    tr: &mut Transcript,
    dtag: u32,
    a: usize,
    d: usize,
    n: usize,
    wa: &[usize],
    incw: &[K],
    g_arms: &[Vec<K>],
    r_ks: &[Vec<K>],
    alphas: &[K],
) -> BoundSc {
    let w = a / d;
    let t = 1usize << n;
    let arms = g_arms.len();
    assert_eq!(r_ks.len(), arms);
    assert_eq!(alphas.len(), arms);
    let mut rounds: Vec<RoundMsg> = Vec::with_capacity(a + n);
    let mut rho: Vec<K> = Vec::with_capacity(a + n);
    let deg_k = d + 1;
    let deg_j = d + 2;
    let pts: Vec<K> = (0..=deg_k.max(deg_j)).map(sample_point).collect();
    // [rc103 perf] fixed row blocks; every row's summand is independent
    // (no prefix state in I1), so partials combine by field add.
    let blocks = row_blocks(t);
    for v in 0..a {
        // per-arm j-independent bound-eq prefixes Π_{t<v}(1+r_k[t]+ρ_t).
        let mut bpre = vec![1u128; arms];
        for k in 0..arms {
            for t2 in 0..v {
                bpre[k] = mul(bpre[k], add(add(1, r_ks[k][t2]), rho[t2]));
            }
        }
        let parts: Vec<Vec<(K, K, K)>> = blocks
            .par_iter()
            .map(|&(s, e)| {
                let mut tri = vec![(0u128, 0u128, 0u128); arms];
                for j in s..e {
                    let aj = wa[j];
                    let iw = incw[j];
                    for k in 0..arms {
                        // bound selectors, the BOUND eq-weight slots
                        // (1+r_t+ρ_t), and the UNBOUND coordinates'
                        // eq(r_k,·) evaluation at the selected address.
                        let mut soft = eqv(&rho, aj);
                        for t2 in (v + 1)..a {
                            soft = mul(soft, add(add(1, r_ks[k][t2]), ((aj >> t2) & 1) as u128));
                        }
                        let s = mul(mul(g_arms[k][j], iw), mul(soft, bpre[k]));
                        // (1 + r_k[v] + X)·(1 + X + A_v) = α + X·β + X²
                        let a1 = add(1, r_ks[k][v]);
                        let b1v = add(1, ((aj >> v) & 1) as u128);
                        let b0 = mul(s, mul(a1, b1v));
                        let b1 = mul(s, add(a1, b1v));
                        tri[k].0 = add(tri[k].0, b0);
                        tri[k].1 = add(tri[k].1, b1);
                        tri[k].2 = add(tri[k].2, s);
                    }
                }
                tri
            })
            .collect();
        let mut tris = vec![(0u128, 0u128, 0u128); arms];
        for p in &parts {
            for k in 0..arms {
                tris[k].0 = add(tris[k].0, p[k].0);
                tris[k].1 = add(tris[k].1, p[k].1);
                tris[k].2 = add(tris[k].2, p[k].2);
            }
        }
        // α-weighted combination of the arms' triples — one message.
        let (mut c0, mut c1, mut c2) = (0u128, 0u128, 0u128);
        for k in 0..arms {
            c0 = add(c0, mul(alphas[k], tris[k].0));
            c1 = add(c1, mul(alphas[k], tris[k].1));
            c2 = add(c2, mul(alphas[k], tris[k].2));
        }
        let mut ys = vec![0u128; deg_k + 1];
        for (pi, &x) in pts.iter().enumerate().take(deg_k + 1) {
            ys[pi] = add(add(c0, mul(x, c1)), mul(mul(x, x), c2));
        }
        let msg = round_from_ys(&ys);
        let r = round_io(tr, dtag, &msg);
        rounds.push(RoundMsg(msg));
        rho.push(r);
    }
    let rho_k = rho[..a].to_vec();
    // After the k-rounds the eq(r_k) slots are bound to ρ: their product is
    // a j-INDEPENDENT per-arm constant — fold each into its G. The
    // component folds carry the selectors only (SHARED across arms).
    let mut ceq = vec![1u128; arms];
    for k in 0..arms {
        for t2 in 0..a {
            ceq[k] = mul(ceq[k], add(add(1, r_ks[k][t2]), rho_k[t2]));
        }
    }
    let mut compf: Vec<Vec<K>> = (0..d)
        .map(|i| {
            let ch = &rho_k[i * w..(i + 1) * w];
            par_map_k(t, |j| eqv(ch, (wa[j] >> (i * w)) & ((1 << w) - 1)))
        })
        .collect();
    // The arms' G tables stay RAW here: their per-arm eq constant rides
    // the round-invariant weight wts[k] = α_k·ceq_k (folding ceq into gfs
    // too would square it — the parked-WIP bug the c3 battery caught:
    // round a (the first j-round) failed telescoping by ceq_k·(ceq_k+1)).
    // The terminal G claims are the RAW table values, matching the
    // verifier's final product identity (eq folds on the verifier side).
    let mut gfs: Vec<Vec<K>> = (0..arms).map(|k| g_arms[k].clone()).collect();
    // per-round α·ceq weights (the arms' shared-product coefficients).
    let wts: Vec<K> = (0..arms).map(|k| mul(alphas[k], ceq[k])).collect();
    let mut incwf = incw.to_vec();
    for _ in 0..n {
        let half = incwf.len() / 2;
        // [rc103 perf] round message over fixed e-blocks (as in sparse_kv).
        let eblocks = row_blocks(half);
        let parts: Vec<Vec<K>> = eblocks
            .par_iter()
            .map(|&(s, e)| {
                let mut ys = vec![0u128; deg_j + 1];
                for e2 in s..e {
                    let cpairs: Vec<(K, K)> =
                        compf.iter().map(|c| (c[2 * e2], c[2 * e2 + 1])).collect();
                    let (ilo, ihi) = (incwf[2 * e2], incwf[2 * e2 + 1]);
                    let gpairs: Vec<(K, K)> = (0..arms)
                        .map(|k| (gfs[k][2 * e2], gfs[k][2 * e2 + 1]))
                        .collect();
                    for (pi, &x) in pts.iter().enumerate().take(deg_j + 1) {
                        let mut cprod: K = 1;
                        for &(lo, hi) in &cpairs {
                            cprod = mul(cprod, add(lo, mul(x, add(hi, lo))));
                        }
                        let ip = add(ilo, mul(x, add(ihi, ilo)));
                        // Σ_k α_k·ceq_k·G_k(x) — the arms' only j-round state
                        // (their per-arm weights are round-invariant constants).
                        let mut gws: K = 0;
                        for (k, &(lo, hi)) in gpairs.iter().enumerate() {
                            let gx = add(lo, mul(x, add(hi, lo)));
                            gws = add(gws, mul(wts[k], gx));
                        }
                        ys[pi] = add(ys[pi], mul(cprod, mul(ip, gws)));
                    }
                }
                ys
            })
            .collect();
        let mut ys = vec![0u128; deg_j + 1];
        for p in &parts {
            for z in 0..deg_j + 1 {
                ys[z] = add(ys[z], p[z]);
            }
        }
        let msg = round_from_ys(&ys);
        let r = round_io(tr, dtag, &msg);
        rounds.push(RoundMsg(msg));
        rho.push(r);
        for c in compf.iter_mut() {
            bind_leading(c, r);
        }
        for g in gfs.iter_mut() {
            bind_leading(g, r);
        }
        bind_leading(&mut incwf, r);
    }
    let mut claims: Vec<TableClaim> = compf
        .iter()
        .enumerate()
        .map(|(i, c)| TableClaim { id: i, value: c[0] })
        .collect();
    // The G claim is the RAW table claim (the ceq constant folds out of the
    // final product identity): evaluate each arm's G MLE at the j-part of
    // ρ* — the arms share the terminal, their claims differ by the table.
    for (k, g) in g_arms.iter().enumerate() {
        claims.push(TableClaim {
            id: d + k,
            value: eval_mle(g, &rho[a..]),
        });
    }
    claims.push(TableClaim {
        id: d + arms,
        value: incwf[0],
    });
    absorb_claims_sorted(tr, dtag, &claims);
    BoundSc {
        sc: SumcheckProof { rounds, claims },
        rho,
    }
}

/// [RS-2] sparse bit-binding for ALL the family's sequences in ONE
/// alpha-batched walk (07-stage3-plan §1.1): arm s keeps EXACTLY its old
/// summand eq(ρ_s,j)·W_{γ_s}(k)·Π comp_i(k,j) at its own (ρ_s, γ_s, bits_s)
/// — drawn per arm BEFORE the αs, exactly as the per-sequence driver drew
/// them. Claims: arm s's components at ids s·d+i, arm s's W at id
/// (p+1)·d+s (unique ids inside the batch; the mosaic claim list maps them
/// back to the per-sequence aux codes).
fn sparse_bitbind_batch(
    tr: &mut Transcript,
    dtag: u32,
    a: usize,
    d: usize,
    n: usize,
    arms: &[(&[usize], &[K], &[K], K)], // (addrs_s, gamma_s, rho_cycle_s, claim_s)
    alphas: &[K],
) -> BoundSc {
    let w = a / d;
    let t = 1usize << n;
    let narrms = arms.len();
    assert_eq!(alphas.len(), narrms);
    let mut rounds: Vec<RoundMsg> = Vec::with_capacity(a + n);
    let mut rho: Vec<K> = Vec::with_capacity(a + n);
    let deg_k = 2; // W + one component
    let deg_j = d + 1;
    let pts: Vec<K> = (0..=deg_k.max(deg_j)).map(sample_point).collect();
    // per-arm eq(ρ_s, ·) tables (used by BOTH phases; one T-vector per arm).
    let mut eqfs: Vec<Vec<K>> = arms
        .iter()
        .map(|(_, _, rho_cycle, _)| eq_table(rho_cycle))
        .collect();
    // [rc103 perf] fixed row blocks; rows are independent (no prefix state).
    let blocks = row_blocks(t);
    for v in 0..a {
        let parts: Vec<Vec<(K, K, K)>> = blocks
            .par_iter()
            .map(|&(s, e)| {
                let mut tri = vec![(0u128, 0u128, 0u128); narrms];
                for j in s..e {
                    for (sa, (addrs, gamma, _rho_cycle, _claim)) in arms.iter().enumerate() {
                        let aj = addrs[j];
                        let soft = eqv(&rho, aj);
                        let base = mul(eqfs[sa][j], soft);
                        // Ŵ at the mixed point (rho, X, A_{>v}) = Σ_t γ_t·m_t
                        // is affine in X (only coordinate v carries X).
                        let mut psum: K = 0;
                        for (t2, &g) in gamma.iter().enumerate() {
                            let m_bit = if t2 < v {
                                rho[t2]
                            } else if t2 > v {
                                ((aj >> t2) & 1) as u128
                            } else {
                                0
                            };
                            psum = add(psum, mul(g, m_bit));
                        }
                        let gv = gamma[v];
                        let b0 = mul(base, add(1, ((aj >> v) & 1) as u128));
                        let b1 = base;
                        tri[sa].0 = add(tri[sa].0, mul(b0, psum));
                        tri[sa].1 = add(tri[sa].1, add(mul(b0, gv), mul(b1, psum)));
                        tri[sa].2 = add(tri[sa].2, mul(b1, gv));
                    }
                }
                tri
            })
            .collect();
        let mut tris = vec![(0u128, 0u128, 0u128); narrms];
        for p in &parts {
            for sa in 0..narrms {
                tris[sa].0 = add(tris[sa].0, p[sa].0);
                tris[sa].1 = add(tris[sa].1, p[sa].1);
                tris[sa].2 = add(tris[sa].2, p[sa].2);
            }
        }
        let (mut c0, mut c1, mut c2) = (0u128, 0u128, 0u128);
        for sa in 0..narrms {
            c0 = add(c0, mul(alphas[sa], tris[sa].0));
            c1 = add(c1, mul(alphas[sa], tris[sa].1));
            c2 = add(c2, mul(alphas[sa], tris[sa].2));
        }
        let mut ys = vec![0u128; deg_k + 1];
        for (pi, &x) in pts.iter().enumerate().take(deg_k + 1) {
            ys[pi] = add(add(c0, mul(x, c1)), mul(mul(x, x), c2));
        }
        let msg = round_from_ys(&ys);
        let r = round_io(tr, dtag, &msg);
        rounds.push(RoundMsg(msg));
        rho.push(r);
    }
    let rho_k = rho[..a].to_vec();
    // Each arm's bound W factor value Ŵ_s(ρ_k) = Σ γ_t ρ_k[t] is a
    // j-INDEPENDENT constant multiplying that arm's j-round polynomials.
    let wconsts: Vec<K> = arms
        .iter()
        .map(|(_, gamma, _, _)| {
            gamma
                .iter()
                .zip(rho_k.iter())
                .fold(0, |acc, (&g, &r)| add(acc, mul(g, r)))
        })
        .collect();
    let mut compfs: Vec<Vec<Vec<K>>> = arms
        .iter()
        .map(|(addrs, _, _, _)| {
            (0..d)
                .map(|i| {
                    let ch = &rho_k[i * w..(i + 1) * w];
                    par_map_k(t, |j| eqv(ch, (addrs[j] >> (i * w)) & ((1 << w) - 1)))
                })
                .collect()
        })
        .collect();
    for _ in 0..n {
        let half = eqfs[0].len() / 2;
        // [rc103 perf] round message over fixed e-blocks (as in sparse_kv).
        let eblocks = row_blocks(half);
        let parts: Vec<Vec<K>> = eblocks
            .par_iter()
            .map(|&(s, e)| {
                let mut ys = vec![0u128; deg_j + 1];
                for e2 in s..e {
                    for (pi, &x) in pts.iter().enumerate().take(deg_j + 1) {
                        let mut arm_sum: K = 0;
                        for sa in 0..narrms {
                            let mut acc: K = 1;
                            let ef = add(
                                eqfs[sa][2 * e2],
                                mul(x, add(eqfs[sa][2 * e2 + 1], eqfs[sa][2 * e2])),
                            );
                            acc = mul(acc, ef);
                            for c in compfs[sa].iter() {
                                let f = add(c[2 * e2], mul(x, add(c[2 * e2 + 1], c[2 * e2])));
                                acc = mul(acc, f);
                            }
                            arm_sum = add(arm_sum, mul(mul(alphas[sa], wconsts[sa]), acc));
                        }
                        ys[pi] = add(ys[pi], arm_sum);
                    }
                }
                ys
            })
            .collect();
        let mut ys = vec![0u128; deg_j + 1];
        for p in &parts {
            for z in 0..deg_j + 1 {
                ys[z] = add(ys[z], p[z]);
            }
        }
        let msg = round_from_ys(&ys);
        let r = round_io(tr, dtag, &msg);
        rounds.push(RoundMsg(msg));
        rho.push(r);
        for ef in eqfs.iter_mut() {
            bind_leading(ef, r);
        }
        for cf in compfs.iter_mut() {
            for c in cf.iter_mut() {
                bind_leading(c, r);
            }
        }
    }
    // Claims: arm s's components at ids s·d+i, arm s's W at (p+1)·d+s.
    let mut claims: Vec<TableClaim> = Vec::with_capacity(narrms * (d + 1));
    for (sa, cf) in compfs.iter().enumerate() {
        for (i, c) in cf.iter().enumerate() {
            claims.push(TableClaim {
                id: sa * d + i,
                value: c[0],
            });
        }
    }
    for (sa, &wc) in wconsts.iter().enumerate() {
        claims.push(TableClaim {
            id: narrms * d + sa,
            value: wc,
        });
    }
    absorb_claims_sorted(tr, dtag, &claims);
    BoundSc {
        sc: SumcheckProof { rounds, claims },
        rho,
    }
}

// ─── structure-only verifier instances (no table allocation) ────────────────

fn ph_expand(i: usize, a: usize, n: usize) -> TableFactor {
    TableFactor {
        id: i,
        vars: (0..a + n).collect(),
        vals: Vec::new(),
    }
}

fn ph_j(id: usize, a: usize, n: usize) -> TableFactor {
    TableFactor {
        id,
        vars: (a..a + n).collect(),
        vals: Vec::new(),
    }
}

pub(crate) fn i2_inst_v(a: usize, d: usize, n: usize, r_j: &[K], claim: K) -> SumcheckInstance {
    let mut fs = vec![Factor::Eq {
        tau: r_j.to_vec(),
        first_var: a,
    }];
    for i in 0..d {
        fs.push(Factor::Table(ph_expand(i, a, n)));
    }
    fs.push(Factor::Table(ph_expand(d, a, n)));
    SumcheckInstance {
        num_vars: a + n,
        claim,
        products: vec![Product { factors: fs }],
    }
}

pub(crate) fn i3_inst_v(a: usize, d: usize, n: usize, r_j: &[K], claim: K) -> SumcheckInstance {
    let mut p1 = vec![Factor::Eq {
        tau: r_j.to_vec(),
        first_var: a,
    }];
    let mut p2 = p1.clone();
    for i in 0..d {
        p1.push(Factor::Table(ph_expand(i, a, n)));
        p2.push(Factor::Table(ph_expand(i, a, n)));
    }
    p1.push(Factor::Table(ph_expand(d, a, n)));
    p2.push(Factor::Table(ph_j(d + 1, a, n)));
    SumcheckInstance {
        num_vars: a + n,
        claim,
        products: vec![Product { factors: p1 }, Product { factors: p2 }],
    }
}

pub(crate) fn i1_inst_v(a: usize, d: usize, n: usize, r_k: &[K], claim: K) -> SumcheckInstance {
    let mut fs = vec![Factor::Eq {
        tau: r_k.to_vec(),
        first_var: 0,
    }];
    for i in 0..d {
        fs.push(Factor::Table(ph_expand(i, a, n)));
    }
    fs.push(Factor::Table(ph_j(d, a, n)));
    fs.push(Factor::Table(ph_j(d + 1, a, n)));
    SumcheckInstance {
        num_vars: a + n,
        claim,
        products: vec![Product { factors: fs }],
    }
}

fn bitbind_inst_v(a: usize, d: usize, n: usize, rho_cycle: &[K], claim: K) -> SumcheckInstance {
    let mut fs = vec![Factor::Eq {
        tau: rho_cycle.to_vec(),
        first_var: a,
    }];
    fs.push(Factor::Table(TableFactor {
        id: d,
        vars: (0..a).collect(),
        vals: Vec::new(),
    }));
    for i in 0..d {
        fs.push(Factor::Table(ph_expand(i, a, n)));
    }
    SumcheckInstance {
        num_vars: a + n,
        claim,
        products: vec![Product { factors: fs }],
    }
}

/// [RS-2] batched I1 verifier instance: p+1 arms over the SHARED (a+n)
/// cube — arm k = [Const(α_k), eq(r_k), Π comp_i (shared ids 0..d-1),
/// G_k (id d+k), IncW (id d+arms)]. Claim = Σ_k α_k·claim_k.
pub(crate) fn i1_batch_inst_v(
    a: usize,
    d: usize,
    n: usize,
    r_ks: &[Vec<K>],
    alphas: &[K],
    claims: &[K],
) -> SumcheckInstance {
    let arms = r_ks.len();
    assert_eq!(alphas.len(), arms);
    assert_eq!(claims.len(), arms);
    let mut claim: K = 0;
    let mut products = Vec::with_capacity(arms);
    for k in 0..arms {
        claim = add(claim, mul(alphas[k], claims[k]));
        let mut fs = vec![
            Factor::Const(alphas[k]),
            Factor::Eq {
                tau: r_ks[k].clone(),
                first_var: 0,
            },
        ];
        for i in 0..d {
            fs.push(Factor::Table(ph_expand(i, a, n)));
        }
        fs.push(Factor::Table(ph_j(d + k, a, n)));
        fs.push(Factor::Table(ph_j(d + arms, a, n)));
        products.push(Product { factors: fs });
    }
    SumcheckInstance {
        num_vars: a + n,
        claim,
        products,
    }
}

/// [RS-2] batched bitbind verifier instance: one arm per sequence — arm s =
/// [Const(α_s), eq(ρ_cycle_s, j), W_s (id narms·d+s, a-vars), Π comp_i
/// (ids s·d+i)]. Claim = Σ_s α_s·claim_s.
fn bitbind_batch_inst_v(
    a: usize,
    d: usize,
    n: usize,
    arms: &[(&[K], K)], // (ρ_cycle_s, claim_s)
    alphas: &[K],
) -> SumcheckInstance {
    let narms = arms.len();
    assert_eq!(alphas.len(), narms);
    let mut claim: K = 0;
    let mut products = Vec::with_capacity(narms);
    for (s, (rho_cycle, clm)) in arms.iter().enumerate() {
        claim = add(claim, mul(alphas[s], *clm));
        let mut fs = vec![
            Factor::Const(alphas[s]),
            Factor::Eq {
                tau: rho_cycle.to_vec(),
                first_var: a,
            },
            Factor::Table(TableFactor {
                id: narms * d + s,
                vars: (0..a).collect(),
                vals: Vec::new(),
            }),
        ];
        for i in 0..d {
            fs.push(Factor::Table(TableFactor {
                id: s * d + i,
                vars: (0..a + n).collect(),
                vals: Vec::new(),
            }));
        }
        products.push(Product { factors: fs });
    }
    SumcheckInstance {
        num_vars: a + n,
        claim,
        products,
    }
}

// ─── value-column compression (eq6 at the 6-var column point q) ─────────────
//
// The wired instances compress the 64-bit value dimension at a 6-coordinate
// COLUMN point q (weights eq6(q, ·) over the 64 bit-columns) instead of the
// paper's 64-coordinate eq(r_o, ·): every identity is linear in the weights,
// and this way each compressed claim IS one mosaic MLE claim on the
// (bit-column, cycle) component — [q ‖ r_j] for segment priors, [e_c ‖ r_j]
// never needed. Documented in docs/MMEM.md §2 (wired deviation).

pub fn col_weights(q: &[K]) -> Vec<K> {
    let mut wts = vec![1u128; 64];
    for c in 0..64usize {
        for (t, &qt) in q.iter().enumerate() {
            wts[c] = mul(wts[c], add(add(1, qt), ((c >> t) & 1) as u128));
        }
    }
    wts
}

fn compress(wts: &[K], v: u64) -> K {
    let mut acc: K = 0;
    for c in 0..64 {
        if (v >> c) & 1 == 1 {
            acc = add(acc, wts[c]);
        }
    }
    acc
}

// ─── twist memory stage (sparse; regs and RAM) ───────────────────────────────

/// [RS-2] One bitbind batch arm (the sequence's γ and absorbed address-bit
/// claims; the ρ_cycle is redrawn by the verifier, the SC is shared).
#[derive(Clone)]
pub struct BitBindBatchArmSp {
    pub gamma: Vec<K>,
    pub bits: Vec<K>,
}

#[derive(Clone)]
pub struct TwistStageProof {
    pub prior: Vec<K>,
    pub i2: Vec<BoundSc>,
    pub i3: BoundSc,
    /// [RS-2] ONE alpha-batched I1 discharger (arms = p+1, shared terminal;
    /// the per-arm points/claims ride the i2/i3 terminals).
    pub i1b: BoundSc,
    pub ram0_iota: Vec<K>,
    pub incw_bits: Vec<Vec<K>>,
    pub fresh: Option<(K, Vec<K>)>,
    pub fresh_pts: Option<(Vec<K>, Vec<K>)>,
    /// [RS-2] ONE ∆⋆ batch per sequence (arms = d, shared ρ).
    pub onehot_b: Vec<(BoundSc, Vec<OnehotBatchArm>)>,
    /// [RS-2] ONE nonempty batch per sequence (arms = d, shared ρ).
    pub nonempty_b: Vec<BoundSc>,
    /// [RS-2] ONE bitbind batch per family (arms = p+1).
    pub bitbind_b: (BoundSc, Vec<BitBindBatchArmSp>),
    pub q: Vec<K>,
    pub r_j: Vec<K>,
}

/// Number of protocol messages (field elements) — for tamper sweeps.
impl TwistStageProof {
    pub fn n_messages(&self) -> usize {
        // q and r_j are redrawn by the verifier — flipping the stored echoes is
        // a no-op, so they are not part of the tamper enumeration.
        let mut n = self.prior.len() + self.ram0_iota.len();
        for x in self
            .i2
            .iter()
            .chain(std::iter::once(&self.i3))
            .chain(std::iter::once(&self.i1b))
        {
            n += x.sc.rounds.iter().map(|r| r.0.len()).sum::<usize>();
            n += x.sc.claims.len();
        }
        for bits in &self.incw_bits {
            n += bits.len();
        }
        if let Some((v, bits)) = &self.fresh {
            n += 1 + bits.len();
        }
        for (sc, arms) in &self.onehot_b {
            for arm in arms {
                n += arm.r.len() + arm.r_prime.len() + 1;
            }
            n += sc.sc.rounds.iter().map(|r| r.0.len()).sum::<usize>();
            n += sc.sc.claims.len();
        }
        for ne in &self.nonempty_b {
            n += ne.sc.rounds.iter().map(|r| r.0.len()).sum::<usize>() + ne.sc.claims.len();
        }
        let (bb, arms) = &self.bitbind_b;
        for arm in arms {
            n += arm.gamma.len() + arm.bits.len();
        }
        n += bb.sc.rounds.iter().map(|r| r.0.len()).sum::<usize>() + bb.sc.claims.len();
        n
    }

    /// Flip the i-th protocol message field (in the enumeration order of
    /// `n_messages`). Returns false when i is out of range.
    pub fn flip_message(&mut self, i: usize) -> bool {
        let mut i = i;
        let mut flip_slice = |sl: &mut [K], i: &mut usize| -> Option<()> {
            if *i < sl.len() {
                sl[*i] = add(sl[*i], 1);
                return Some(());
            }
            *i -= sl.len();
            None
        };
        for v in [&mut self.prior, &mut self.ram0_iota] {
            if flip_slice(v, &mut i).is_some() {
                return true;
            }
        }
        let all: Vec<&mut BoundSc> = self
            .i2
            .iter_mut()
            .chain(std::iter::once(&mut self.i3))
            .chain(std::iter::once(&mut self.i1b))
            .collect();
        for x in all {
            for r in x.sc.rounds.iter_mut() {
                if flip_slice(&mut r.0, &mut i).is_some() {
                    return true;
                }
            }
            let mut vals: Vec<K> = x.sc.claims.iter_mut().map(|c| c.value).collect();
            if flip_slice(&mut vals, &mut i).is_some() {
                for (c, v) in x.sc.claims.iter_mut().zip(vals.iter()) {
                    c.value = *v;
                }
                return true;
            }
        }
        for bits in self.incw_bits.iter_mut() {
            if flip_slice(bits, &mut i).is_some() {
                return true;
            }
        }
        if let Some((v, bits)) = self.fresh.as_mut() {
            if flip_slice(std::slice::from_mut(v), &mut i).is_some() {
                return true;
            }
            if flip_slice(bits, &mut i).is_some() {
                return true;
            }
        }
        for (sc, arms) in self.onehot_b.iter_mut() {
            for arm in arms.iter_mut() {
                if flip_slice(&mut arm.r, &mut i).is_some() {
                    return true;
                }
                if flip_slice(&mut arm.r_prime, &mut i).is_some() {
                    return true;
                }
                if i == 0 {
                    arm.big_c = add(arm.big_c, 1);
                    return true;
                }
                i -= 1;
            }
            for r in sc.sc.rounds.iter_mut() {
                if flip_slice(&mut r.0, &mut i).is_some() {
                    return true;
                }
            }
            let mut vals: Vec<K> = sc.sc.claims.iter_mut().map(|c| c.value).collect();
            if flip_slice(&mut vals, &mut i).is_some() {
                for (c, v) in sc.sc.claims.iter_mut().zip(vals.iter()) {
                    c.value = *v;
                }
                return true;
            }
        }
        for ne in self.nonempty_b.iter_mut() {
            for r in ne.sc.rounds.iter_mut() {
                if flip_slice(&mut r.0, &mut i).is_some() {
                    return true;
                }
            }
            let mut vals: Vec<K> = ne.sc.claims.iter_mut().map(|c| c.value).collect();
            if flip_slice(&mut vals, &mut i).is_some() {
                for (c, v) in ne.sc.claims.iter_mut().zip(vals.iter()) {
                    c.value = *v;
                }
                return true;
            }
        }
        {
            let (sc, arms) = (&mut self.bitbind_b.0, &mut self.bitbind_b.1);
            for arm in arms.iter_mut() {
                if flip_slice(&mut arm.gamma, &mut i).is_some() {
                    return true;
                }
                if flip_slice(&mut arm.bits, &mut i).is_some() {
                    return true;
                }
            }
            for r in sc.sc.rounds.iter_mut() {
                if flip_slice(&mut r.0, &mut i).is_some() {
                    return true;
                }
            }
            let mut vals: Vec<K> = sc.sc.claims.iter_mut().map(|c| c.value).collect();
            if flip_slice(&mut vals, &mut i).is_some() {
                for (c, v) in sc.sc.claims.iter_mut().zip(vals.iter()) {
                    c.value = *v;
                }
                return true;
            }
        }
        false
    }
}

pub struct TwistStageParams {
    pub a: usize,
    pub d: usize,
    pub n: usize,
    pub p: usize,
    pub log_words: usize,
    pub regs: bool,
    /// Increment-word aux component code. The increment tables of two
    /// twist-stage instances share the (6+n) geometry, so a THIRD instance
    /// (e.g. the tape scan) MUST use its own code or the (code, log_len)
    /// mosaic claim mapping collides (the lz4 lesson).
    pub inc_code: u32,
    /// Prior-claim point order against the cited component's OWN cube:
    /// false (segments: column vars are the LOW 6) pushes [q ‖ r_j];
    /// true (row-low aux tables, e.g. the tape-scan OFF/OFFS wrappers
    /// (u low n, i high 6)) pushes [r_j ‖ q]. The VALUE is the same
    /// eq6-compressed column MLE either way — only the cited geometry
    /// differs.
    pub prior_row_low: bool,
}

/// A derived mosaic claim: (component code, point, value).
#[derive(Clone)]
pub struct StageClaim {
    pub code: u32,
    pub point: Vec<K>,
    pub value: K,
}

/// The full stage output: proof + the aux bit tables to commit + claims.
pub struct TwistStageOut {
    pub proof: TwistStageProof,
    /// (code, bit table) aux components for the mosaic.
    /// [scale-memory DIET#9] packed one bit/entry (the byte-per-bit form
    /// was 6x2^30 B = 6 GiB for the RAM comps alone at fib e21).
    pub aux: Vec<(u32, msumcheck::BitTab)>,
    /// mosaic claims (priors on segments, components, increments, Î).
    pub claims: Vec<StageClaim>,
    /// segment codes of the prior claims (p reads then the write).
    pub prior_codes: Vec<u32>,
}

/// Component bit table for sequence `addrs`, chunk i (j-high, chunk-low).
/// [DIET#9] bit-packed.
pub(crate) fn comp_bits(addrs: &[usize], i: usize, w: usize, n: usize) -> msumcheck::BitTab {
    let mut b = msumcheck::BitTab::zeroed(1usize << (w + n));
    for (j, &a) in addrs.iter().enumerate() {
        b.set_bit((j << w) | ((a >> (i * w)) & ((1 << w) - 1)));
    }
    b
}

/// Increment word bit table ((c:6, j) with c low). [DIET#9] bit-packed.
fn inc_bits(incs: &[u64], n: usize) -> msumcheck::BitTab {
    let mut b = msumcheck::BitTab::zeroed(64usize << n);
    for (j, &v) in incs.iter().enumerate() {
        for c in 0..64 {
            if (v >> c) & 1 == 1 {
                b.set_bit((j << 6) | c);
            }
        }
    }
    b
}

/// Prove the twist memory stage (sparse driver). Transcript order (P and V
/// identical): q(6) · r_j(n) · priors(p+1) · I2 per read · I3 · per Vs claim:
/// [Î for RAM] I1 · IncW bit-claims (64) per IncW claim · [RAM: fresh q'(6),
/// r_j'(n), v, bits] · per sequence: ∆⋆ per component, nonempty per component,
/// bitbind (ρ, bits, γ, sum-check). Every challenge is drawn only after the
/// messages before it are absorbed (Q1).
#[allow(clippy::too_many_arguments)]
pub fn twist_stage_prove(
    tr: &mut Transcript,
    trace: &TwistTrace,
    params: &TwistStageParams,
    ram_words: &[u64],
    prior_codes: Vec<u32>,
) -> TwistStageOut {
    crate::rayon_pool_init();
    let _d0 = DRAW_COUNT.with(|c| c.replace(0));
    let (a, d, n, p) = (params.a, params.d, params.n, params.p);
    let w = a / d;
    let t = 1usize << n;
    let seqs: Vec<Vec<usize>> = trace
        .read_addrs
        .iter()
        .map(|s| s.clone())
        .chain(std::iter::once(trace.write_addrs.clone()))
        .collect();
    let q = challenge_vec(tr, dom::TWIST, 6);
    crate::c3::tmark("ram:presims");
    crate::c3::rmark_lite("ram:presims");
    let r_j = challenge_vec(tr, dom::TWIST, n);
    let wts = col_weights(&q);

    // priors: eq6-compressed value columns at (q, r_j) — one mosaic claim
    // each. Values come from a SPARSE forward simulation (never the dense
    // TwistTrace::history(), which materializes cells×cycles).
    let mut cells: std::collections::HashMap<usize, u64> = std::collections::HashMap::new();
    if params.regs {
        cells.insert(twist::REG_SP_INDEX, twist::REG_SP_WORD);
    } else {
        for (k, &wv) in ram_words.iter().enumerate() {
            if wv != 0 {
                cells.insert(k, wv);
            }
        }
    }
    let mut reads: Vec<Vec<u64>> = vec![Vec::with_capacity(t); p];
    let mut writes: Vec<u64> = Vec::with_capacity(t);
    for j in 0..t {
        for s in 0..p {
            reads[s].push(cells.get(&seqs[s][j]).copied().unwrap_or(0));
        }
        writes.push(cells.get(&trace.write_addrs[j]).copied().unwrap_or(0) ^ trace.incs[j]);
        let wr = trace.write_addrs[j];
        let nv = cells.get(&wr).copied().unwrap_or(0) ^ trace.incs[j];
        cells.insert(wr, nv);
    }
    let mut prior = Vec::with_capacity(p + 1);
    for s in 0..p {
        let vals: Vec<K> = (0..t).map(|j| compress(&wts, reads[s][j])).collect();
        prior.push(eval_mle(&vals, &r_j));
    }
    {
        let vals: Vec<K> = (0..t).map(|j| compress(&wts, writes[j])).collect();
        prior.push(eval_mle(&vals, &r_j));
    }
    absorb_flds(tr, dom::TWIST, &prior);
    crate::c3::tmark("ram:priors");
    crate::c3::rmark_lite("ram:priors");

    let iota0 = if params.regs {
        Iota0::Regs { wts: wts.clone() }
    } else {
        // eq6 weights over the 64 value bits, indexed by bit position.
        Iota0::Words {
            words: ram_words.to_vec(),
            r_o: q.clone(),
            wts: wts.clone(),
        }
    };
    let incw: Vec<K> = par_map_k(t, |j| compress(&wts, trace.incs[j]));

    let mut i2 = Vec::with_capacity(p);
    for s in 0..p {
        i2.push(sparse_kv(
            tr,
            dom::TWIST,
            a,
            d,
            n,
            &seqs[s],
            &iota0,
            &trace.write_addrs,
            &incw,
            None,
            prior[s],
            &r_j,
        ));
    }
    let i3 = sparse_kv(
        tr,
        dom::TWIST,
        a,
        d,
        n,
        &seqs[p],
        &iota0,
        &trace.write_addrs,
        &incw,
        Some(&incw),
        prior[p],
        &r_j,
    );

    let mut src_points: Vec<Vec<K>> = i2.iter().map(|x| x.rho.clone()).collect();
    src_points.push(i3.rho.clone());
    let mut vs_values: Vec<K> = i2.iter().map(|x| x.claim(d).unwrap()).collect();
    vs_values.push(i3.claim(d).unwrap());
    let mut ram0_iota = Vec::new();
    // [RS-2] ALL p+1 I1 dischargers in ONE alpha-batched walk: per arm k
    // the point r_k is the k-th I2/I3 terminal (the arms CANNOT share a
    // terminal — they share the polynomial and differ through their claims
    // vs_k + m0_k, each consistent only at its own terminal; derivation
    // page 07 §1.1); the claims and Î messages are fixed first, then the
    // αs, then the single walk (shared write-sequence comp/IncW folds).
    let mut g_arms: Vec<Vec<K>> = Vec::with_capacity(p + 1);
    let mut r_ks: Vec<Vec<K>> = Vec::with_capacity(p + 1);
    let mut i1_claims: Vec<K> = Vec::with_capacity(p + 1);
    for k in 0..=p {
        let r_k = src_points[k][..a].to_vec();
        let r_jd = src_points[k][a..].to_vec();
        let g = g_table(n, &r_jd);
        let m0 = if params.regs {
            let mut e: K = 1;
            for (t2, &rk) in r_k.iter().enumerate() {
                e = mul(
                    e,
                    add(add(1, rk), ((twist::REG_SP_INDEX >> t2) & 1) as u128),
                );
            }
            mul(e, compress(&wts, twist::REG_SP_WORD))
        } else {
            let lw = params.log_words.min(a);
            let pt = r_k[..lw].to_vec();
            let mut iota: K = 0;
            for (kw, &word) in ram_words.iter().enumerate() {
                if word == 0 {
                    continue;
                }
                iota = add(iota, mul(eqv(&pt, kw), compress(&wts, word)));
            }
            absorb_fld(tr, dom::TWIST, iota);
            ram0_iota.push(iota);
            let mut tail: K = 1;
            for i in lw..a {
                tail = mul(tail, add(1, r_k[i]));
            }
            mul(tail, iota)
        };
        i1_claims.push(add(vs_values[k], m0));
        r_ks.push(r_k);
        g_arms.push(g);
    }
    let alphas_i1: Vec<K> = (0..=p).map(|_| challenge_fld(tr, dom::TWIST)).collect();
    let i1b = sparse_i1_batch(
        tr,
        dom::TWIST,
        a,
        d,
        n,
        &trace.write_addrs,
        &incw,
        &g_arms,
        &r_ks,
        &alphas_i1,
    );

    // IncW bit decompositions (I3 then the batched I1): 64 absorbed bits +
    // one mosaic claim on the increment word table at [q ‖ pt_j].
    let mut incw_points: Vec<Vec<K>> = vec![i3.rho[a..].to_vec(), i1b.rho[a..].to_vec()];
    crate::c3::tmark("ram:i1i2i3");
    crate::c3::rmark_lite("ram:i1i2i3");
    let mut incw_values: Vec<K> = vec![i3.claim(d + 1).unwrap(), i1b.claim(d + (p + 1)).unwrap()];
    let mut incw_bits = Vec::with_capacity(incw_points.len());
    for (k, ptj) in incw_points.iter().enumerate() {
        let bits: Vec<K> = (0..64)
            .into_par_iter()
            .map(|c| {
                let col: Vec<K> = (0..t).map(|j| ((trace.incs[j] >> c) & 1) as u128).collect();
                eval_mle(&col, ptj)
            })
            .collect();
        absorb_flds(tr, dom::TWIST, &bits);
        let chk: K = bits
            .iter()
            .zip(wts.iter())
            .fold(0, |acc, (b, wt)| add(acc, mul(*wt, *b)));
        assert_eq!(chk, incw_values[k], "IncW bit decomposition mismatch");
        incw_bits.push(bits);
    }

    let mut fresh = None;
    crate::c3::tmark("ram:incw");
    crate::c3::rmark_lite("ram:incw");
    let mut fresh_pts = None;
    if !params.regs {
        let fq = challenge_vec(tr, dom::TWIST, 6);
        let fj = challenge_vec(tr, dom::TWIST, n);
        let packed: Vec<K> = trace.incs.iter().map(|&v| v as K).collect();
        let v = eval_mle(&packed, &fj);
        let bits: Vec<K> = (0..64)
            .into_par_iter()
            .map(|c| {
                let col: Vec<K> = (0..t).map(|j| ((trace.incs[j] >> c) & 1) as u128).collect();
                eval_mle(&col, &fj)
            })
            .collect();
        absorb_fld(tr, dom::TWIST, v);
        absorb_flds(tr, dom::TWIST, &bits);
        fresh = Some((v, bits));
        fresh_pts = Some((fq, fj));
    }

    // [RS-2] the ∆⋆/nonempty stacks become ONE batched walk per sequence
    // (arms = d, shared ρ, fresh α per arm — 07-stage3-plan §1.1); the
    // sparse per-point drivers stay (values recomputed from the address
    // sequence in O(1); the d × 2^(w+n) × 16 B materialized components are
    // still never built).
    let mut onehot_b = Vec::with_capacity(p + 1);
    let mut nonempty_b = Vec::with_capacity(p + 1);
    let mut bitbind_b: Option<(BoundSc, Vec<BitBindBatchArmSp>)> = None;
    for s in 0..=p {
        crate::c3::tmark_seq("seq:comps", s);
        crate::c3::rmark_lite(&format!("seq:comps[{s}]"));
        onehot_b.push(onehot_batch_prove(tr, &seqs[s], d, w, n));
        crate::c3::tmark_seq("seq:onehot", s);
        crate::c3::rmark_lite(&format!("seq:onehot[{s}]"));
        nonempty_b.push(nonempty_batch_prove(tr, &seqs[s], d, w, n));
        crate::c3::tmark_seq("seq:nonempty", s);
        crate::c3::rmark_lite(&format!("seq:nonempty[{s}]"));
    }
    // [RS-2] the family's bitbind sum-checks become ONE batched walk: per
    // sequence the (ρ_cycle, bits, γ, claim) are drawn/absorbed first
    // (exactly the per-sequence order), then the αs, then the single walk.
    let mut bb_rhos: Vec<Vec<K>> = Vec::with_capacity(p + 1);
    let mut bb_bits: Vec<Vec<K>> = Vec::with_capacity(p + 1);
    let mut bb_gammas: Vec<Vec<K>> = Vec::with_capacity(p + 1);
    let mut bb_claims: Vec<K> = Vec::with_capacity(p + 1);
    for s in 0..=p {
        let rho = challenge_vec(tr, dom::TWIST, n);
        let bits: Vec<K> = (0..a)
            .into_par_iter()
            .map(|tt| {
                let col: Vec<K> = (0..t).map(|j| ((seqs[s][j] >> tt) & 1) as u128).collect();
                eval_mle(&col, &rho)
            })
            .collect();
        absorb_flds(tr, dom::TWIST, &bits);
        let gamma = challenge_vec(tr, dom::TWIST, a);
        let claim: K = bits
            .iter()
            .zip(gamma.iter())
            .fold(0, |acc, (v, g)| add(acc, mul(*v, *g)));
        bb_rhos.push(rho);
        bb_bits.push(bits);
        bb_gammas.push(gamma);
        bb_claims.push(claim);
        crate::c3::tmark_seq("seq:bitbind", s);
        crate::c3::rmark_lite(&format!("seq:bitbind[{s}]"));
    }
    let alphas_bb: Vec<K> = (0..=p).map(|_| challenge_fld(tr, dom::TWIST)).collect();
    {
        let arms: Vec<(&[usize], &[K], &[K], K)> = (0..=p)
            .map(|s| {
                (
                    &seqs[s][..],
                    &bb_gammas[s][..],
                    &bb_rhos[s][..],
                    bb_claims[s],
                )
            })
            .collect();
        let sc = sparse_bitbind_batch(tr, dom::TWIST, a, d, n, &arms, &alphas_bb);
        bitbind_b = Some((
            sc,
            (0..=p)
                .map(|s| BitBindBatchArmSp {
                    gamma: bb_gammas[s].clone(),
                    bits: bb_bits[s].clone(),
                })
                .collect(),
        ));
    }

    let proof = TwistStageProof {
        prior: prior.clone(),
        i2,
        i3,
        i1b,
        ram0_iota,
        incw_bits,
        fresh,
        fresh_pts,
        onehot_b,
        nonempty_b,
        bitbind_b: bitbind_b.take().expect("bitbind batch built"),
        q: q.clone(),
        r_j: r_j.clone(),
    };

    // ---- aux tables + mosaic claims ----
    let mut aux: Vec<(u32, msumcheck::BitTab)> = Vec::new();
    let mut claims: Vec<StageClaim> = Vec::new();
    // priors: one claim per prior on its segment at [q ‖ r_j] (segments:
    // column vars low) or [r_j ‖ q] (row-low aux tables — the scan's
    // wrappers).
    let prior_point = |q: &[K], r_j: &[K]| -> Vec<K> {
        if params.prior_row_low {
            [r_j.to_vec(), q.to_vec()].concat()
        } else {
            [q.to_vec(), r_j.to_vec()].concat()
        }
    };
    for (s, &code) in prior_codes.iter().enumerate() {
        let _ = s;
        claims.push(StageClaim {
            code,
            point: prior_point(&q, &r_j),
            value: prior[s],
        });
    }
    // components per sequence (+inc word table) with all their claims.
    let comp_base = aux_code_base(params.regs);
    let mut comp_reg: Vec<(u32, msumcheck::BitTab)> = Vec::new();
    for s in 0..=p {
        for i in 0..d {
            comp_reg.push((comp_base + (s * d + i) as u32, comp_bits(&seqs[s], i, w, n)));
        }
    }
    let inc_code = params.inc_code;
    let inc_table = inc_bits(&trace.incs, n);
    let mut push_comp_claim =
        |code: u32, chunk: &[K], pt_j: &[K], val: K, claims: &mut Vec<StageClaim>| {
            claims.push(StageClaim {
                code,
                point: [chunk.to_vec(), pt_j.to_vec()].concat(),
                value: val,
            });
        };
    if std::env::var("MAGNETAR_SCAN_DEBUG").is_ok() { eprintln!("TWPCK after-i2 n={}", claims.len()); }
    for (s, x) in proof.i2.iter().enumerate() {
        for i in 0..d {
            let chunk = &x.rho[i * w..(i + 1) * w];
            push_comp_claim(
                comp_reg[s * d + i].0,
                chunk,
                &x.rho[a..],
                x.claim(i).unwrap(),
                &mut claims,
            );
        }
    }
    {
        let x = &proof.i3;
        for i in 0..d {
            let chunk = &x.rho[i * w..(i + 1) * w];
            push_comp_claim(
                comp_reg[p * d + i].0,
                chunk,
                &x.rho[a..],
                x.claim(i).unwrap(),
                &mut claims,
            );
        }
    }
    for x in std::iter::once(&proof.i3).chain(std::iter::once(&proof.i1b)) {
        for i in 0..d {
            let chunk = &x.rho[i * w..(i + 1) * w];
            push_comp_claim(
                comp_reg[p * d + i].0,
                chunk,
                &x.rho[a..],
                x.claim(i).unwrap(),
                &mut claims,
            );
        }
    }
    if std::env::var("MAGNETAR_SCAN_DEBUG").is_ok() { eprintln!("TWPCK after-i3i1b n={}", claims.len()); }
    for (si, (sc, arms)) in proof.onehot_b.iter().enumerate() {
        for (ci, arm) in arms.iter().enumerate() {
            let code = comp_reg[si * d + ci].0;
            let mut pt_r = arm.r.clone();
            pt_r.extend(sc.rho.iter().copied());
            claims.push(StageClaim {
                code,
                point: pt_r,
                value: sc.sc.claims.iter().find(|c| c.id == 2 * ci).unwrap().value,
            });
            let mut pt_rp = arm.r_prime.clone();
            pt_rp.extend(sc.rho.iter().copied());
            claims.push(StageClaim {
                code,
                point: pt_rp,
                value: sc
                    .sc
                    .claims
                    .iter()
                    .find(|c| c.id == 2 * ci + 1)
                    .unwrap()
                    .value,
            });
        }
    }
    if std::env::var("MAGNETAR_SCAN_DEBUG").is_ok() { eprintln!("TWPCK after-oh n={}", claims.len()); }
    for (si, ne) in proof.nonempty_b.iter().enumerate() {
        for ci in 0..d {
            let code = comp_reg[si * d + ci].0;
            claims.push(StageClaim {
                code,
                point: ne.rho.clone(),
                value: ne.claim(ci).unwrap(),
            });
        }
    }
    if std::env::var("MAGNETAR_SCAN_DEBUG").is_ok() { eprintln!("TWPCK after-ne n={}", claims.len()); }
    {
        let (sc, _) = &proof.bitbind_b;
        for si in 0..=p {
            for i in 0..d {
                let chunk = &sc.rho[i * w..(i + 1) * w];
                push_comp_claim(
                    comp_reg[si * d + i].0,
                    chunk,
                    &sc.rho[a..],
                    sc.claim(si * d + i).unwrap(),
                    &mut claims,
                );
            }
        }
    }
    // increment word claims at [q ‖ pt_j] per IncW point.
    for (k, ptj) in incw_points.iter().enumerate() {
        claims.push(StageClaim {
            code: inc_code,
            point: [q.clone(), ptj.clone()].concat(),
            value: incw_values[k],
        });
    }
    if let (Some((fq, fj)), Some((v, bits))) = (&proof.fresh_pts, &proof.fresh) {
        let wts_f = col_weights(fq);
        let compressed: K = bits
            .iter()
            .zip(wts_f.iter())
            .fold(0, |acc, (b, wt)| add(acc, mul(*wt, *b)));
        let _ = v;
        claims.push(StageClaim {
            code: inc_code,
            point: [fq.clone(), fj.clone()].concat(),
            value: compressed,
        });
    }
    if std::env::var("MAGNETAR_SCAN_DEBUG").is_ok() {
        let d = DRAW_COUNT.with(|c| c.get());
        eprintln!(
            "TWPDBG prove draws={d} (a={},d={},n={},p={},regs={})",
            params.a, params.d, params.n, params.p, params.regs
        );
        eprintln!(
            "TWPSEC prove i2={} i3=1 i1b=1 oh_b={:?} ne_b={:?} bb_arms={} claims={}",
            proof.i2.len(),
            proof.onehot_b.iter().map(|(_, a)| a.len()).collect::<Vec<_>>(),
            proof.nonempty_b.iter().map(|n| n.sc.claims.len()).collect::<Vec<_>>(),
            proof.bitbind_b.1.len(),
            claims.len()
        );
        for c in &claims {
            eprintln!("TWPC P {} {} {} {:?}", c.code, c.point.len(), c.value, c.point);
        }
        eprintln!("TWPRHO i3={:?} i1b={:?}", &proof.i3.rho[..4], &proof.i1b.rho[..4]);
        eprintln!("TWPRHO i3.claims={:?} i1b.claims={:?}", proof.i3.sc.claims.iter().map(|c| (c.id, c.value)).take(3).collect::<Vec<_>>(), proof.i1b.sc.claims.iter().map(|c| (c.id, c.value)).take(3).collect::<Vec<_>>());
    }
    aux.extend(comp_reg);
    aux.push((inc_code, inc_table));
    TwistStageOut {
        proof,
        aux,
        claims,
        prior_codes,
    }
}

fn aux_code_base(regs: bool) -> u32 {
    if regs {
        AUX_OH_RS1
    } else {
        AUX_OH_RAMR
    }
}

// ─── twist stage verify (structure-only instances; mirrors the prove order) ──

pub fn twist_stage_verify(
    tr: &mut Transcript,
    params: &TwistStageParams,
    prior_codes: &[u32],
    proof: &TwistStageProof,
) -> Result<Vec<StageClaim>, String> {
    let _d0 = DRAW_COUNT.with(|c| c.replace(0));
    let (a, d, n, p) = (params.a, params.d, params.n, params.p);
    let w = a / d;
    if proof.i2.len() != p {
        return Err("identity proof count".into());
    }
    if prior_codes.len() != p + 1 {
        return Err("prior code count".into());
    }
    let q = challenge_vec(tr, dom::TWIST, 6);
    let r_j = challenge_vec(tr, dom::TWIST, n);
    // The codec serializes the prover's q/r_j as echoes; the verifier
    // REDRAWS them — a mismatching echo (malleable encoding: a byte flip
    // the verifier would otherwise ignore) must reject loudly.
    if proof.q != q {
        return Err("twist stage: echoed q ≠ redrawn challenge".into());
    }
    if proof.r_j != r_j {
        return Err("twist stage: echoed r_j ≠ redrawn challenge".into());
    }
    absorb_flds(tr, dom::TWIST, &proof.prior);
    let wts = col_weights(&q);
    for (s, x) in proof.i2.iter().enumerate() {
        let inst = i2_inst_v(a, d, n, &r_j, proof.prior[s]);
        let rho =
            sc_verify_bound(tr, dom::TWIST, &inst, &x.sc).map_err(|e| format!("I2[{s}]: {e}"))?;
        if rho != x.rho {
            return Err("I2 ρ* mismatch".into());
        }
    }
    {
        let inst = i3_inst_v(a, d, n, &r_j, proof.prior[p]);
        let rho =
            sc_verify_bound(tr, dom::TWIST, &inst, &proof.i3.sc).map_err(|e| format!("I3: {e}"))?;
        if rho != proof.i3.rho {
            return Err("I3 ρ* mismatch".into());
        }
    }
    let mut src_points: Vec<Vec<K>> = proof.i2.iter().map(|x| x.rho.clone()).collect();
    src_points.push(proof.i3.rho.clone());
    let mut iota_seen = 0usize;
    // [RS-2] the p+1 I1 arms: claims/Î fixed first (same order as the
    // per-arm form), then the αs, then the ONE batched walk.
    {
        let mut r_ks: Vec<Vec<K>> = Vec::with_capacity(p + 1);
        let mut claims: Vec<K> = Vec::with_capacity(p + 1);
        for k in 0..=p {
            let r_k = &src_points[k][..a];
            let r_jd = &src_points[k][a..];
            let vsv = if k < p {
                proof.i2[k].claim(d)?
            } else {
                proof.i3.claim(d)?
            };
            let m0 = if params.regs {
                let mut e: K = 1;
                for (t2, &rk) in r_k.iter().enumerate() {
                    e = mul(
                        e,
                        add(add(1, rk), ((twist::REG_SP_INDEX >> t2) & 1) as u128),
                    );
                }
                mul(e, compress(&wts, twist::REG_SP_WORD))
            } else {
                if iota_seen >= proof.ram0_iota.len() {
                    return Err("Î message missing".into());
                }
                let iota = proof.ram0_iota[iota_seen];
                iota_seen += 1;
                absorb_fld(tr, dom::TWIST, iota);
                let lw = params.log_words.min(a);
                let mut tail: K = 1;
                for i in lw..a {
                    tail = mul(tail, add(1, r_k[i]));
                }
                mul(tail, iota)
            };
            r_ks.push(r_k.to_vec());
            claims.push(add(vsv, m0));
        }
        // G(j') = LT̂(j'-bits, r_jd) is ALREADY multilinear in its first
        // argument, so the MLE of the materialized g_table at the sumcheck
        // point is exactly lt_mle(point, r_jd) — O(n) closed form instead
        // of an O(2^n) table build + O(2^n) fold per discharger (the old
        // form was the dominant per-T verify term of this stage; the check
        // is IDENTICAL — see tests::g_table_closed_form_equivalence).
        for k in 0..=p {
            let r_jd = &src_points[k][a..];
            let gclaim = proof.i1b.claim(d + k)?;
            if gclaim != lt_mle(&proof.i1b.rho[a..], r_jd) {
                return Err("I1 G claim ≠ closed form".into());
            }
        }
        let alphas: Vec<K> = (0..=p).map(|_| challenge_fld(tr, dom::TWIST)).collect();
        let inst = i1_batch_inst_v(a, d, n, &r_ks, &alphas, &claims);
        let rho = sc_verify_bound(tr, dom::TWIST, &inst, &proof.i1b.sc)
            .map_err(|e| format!("I1 batch: {e}"))?;
        if rho != proof.i1b.rho {
            return Err("I1 batch ρ* mismatch".into());
        }
    }
    if iota_seen != proof.ram0_iota.len() {
        return Err("Î message count mismatch".into());
    }
    let incw_points: Vec<Vec<K>> = vec![proof.i3.rho[a..].to_vec(), proof.i1b.rho[a..].to_vec()];
    let incw_vals: Vec<K> = vec![proof.i3.claim(d + 1)?, proof.i1b.claim(d + (p + 1))?];
    if proof.incw_bits.len() != incw_points.len() {
        return Err("IncW bit-claim count mismatch".into());
    }
    for (k, bits) in proof.incw_bits.iter().enumerate() {
        if bits.len() != 64 {
            return Err("IncW bit width".into());
        }
        absorb_flds(tr, dom::TWIST, bits);
        let chk: K = bits
            .iter()
            .zip(wts.iter())
            .fold(0, |acc, (b, wt)| add(acc, mul(*wt, *b)));
        if chk != incw_vals[k] {
            return Err("IncW eq-weight check failed".into());
        }
    }
    if params.regs {
        if proof.fresh.is_some() || proof.fresh_pts.is_some() {
            return Err("regs must not emit a fresh claim".into());
        }
    } else {
        let (v, bits) = proof
            .fresh
            .as_ref()
            .ok_or("RAM must emit the fresh claim")?;
        let (fq, fj) = proof.fresh_pts.as_ref().ok_or("RAM fresh points")?;
        // NOTE: the verifier draws fq/fj AFTER the incw bits — mirror order:
        // the prove order draws them here.
        let fq2 = challenge_vec(tr, dom::TWIST, 6);
        let fj2 = challenge_vec(tr, dom::TWIST, n);
        if fq2 != *fq || fj2 != *fj {
            return Err("fresh point mismatch".into());
        }
        absorb_fld(tr, dom::TWIST, *v);
        absorb_flds(tr, dom::TWIST, bits);
        if bits.len() != 64 {
            return Err("fresh bit width".into());
        }
    }
    if proof.onehot_b.len() != p + 1 || proof.nonempty_b.len() != p + 1 {
        return Err("sequence count mismatch".into());
    }
    // [RS-2] per sequence: ONE ∆⋆ batch (d arms, shared ρ) then ONE
    // nonempty batch (d arms, shared ρ).
    for si in 0..=p {
        let (sc, arms) = &proof.onehot_b[si];
        if arms.len() != d {
            return Err("∆⋆ batch arm count".into());
        }
        onehot_batch_verify(tr, d, w, n, sc, arms).map_err(|e| format!("∆⋆[{si}]: {e}"))?;
        let ne = &proof.nonempty_b[si];
        nonempty_batch_verify(tr, d, w, n, ne).map_err(|e| format!("nonempty[{si}]: {e}"))?;
    }
    // [RS-2] ONE bitbind batch: per sequence (ρ_cycle, bits, γ) drawn in
    // order, then the αs, then the single walk. The per-arm W claims are
    // checked against the closed form Σ γ_t ρ*_t at the SHARED terminal's
    // k-part.
    {
        let (sc, arms) = &proof.bitbind_b;
        if arms.len() != p + 1 {
            return Err("bitbind batch arm count".into());
        }
        let mut rho_cycles: Vec<Vec<K>> = Vec::with_capacity(p + 1);
        let mut bb_claims: Vec<K> = Vec::with_capacity(p + 1);
        for arm in arms.iter() {
            let rho = challenge_vec(tr, dom::TWIST, n);
            absorb_flds(tr, dom::TWIST, &arm.bits);
            let gamma = challenge_vec(tr, dom::TWIST, a);
            if gamma != arm.gamma {
                return Err("γ mismatch".into());
            }
            if arm.bits.len() != a {
                return Err("bit count mismatch".into());
            }
            rho_cycles.push(rho);
            bb_claims.push(
                arm.bits
                    .iter()
                    .zip(arm.gamma.iter())
                    .fold(0, |acc, (v, g)| add(acc, mul(*v, *g))),
            );
        }
        let alphas: Vec<K> = (0..=p).map(|_| challenge_fld(tr, dom::TWIST)).collect();
        let inst_arms: Vec<(&[K], K)> = rho_cycles
            .iter()
            .zip(bb_claims.iter())
            .map(|(rc, &c)| (rc.as_slice(), c))
            .collect();
        let inst = bitbind_batch_inst_v(a, d, n, &inst_arms, &alphas);
        let got = sc_verify_bound(tr, dom::TWIST, &inst, &sc.sc)
            .map_err(|e| format!("bitbind batch: {e}"))?;
        if got != sc.rho {
            return Err("bitbind batch ρ* mismatch".into());
        }
        for (si, arm) in arms.iter().enumerate() {
            let wclaim = sc.claim((p + 1) * d + si)?;
            let closed: K = got[..a]
                .iter()
                .zip(arm.gamma.iter())
                .fold(0, |acc, (r, g)| add(acc, mul(*r, *g)));
            if wclaim != closed {
                return Err("W claim ≠ Σ γ_t ρ*_t".into());
            }
        }
    }
    // Derive the same claim list as the prover (points/values from the proof).
    // Component codes follow the prover's comp_reg numbering: sequence s
    // (reads 0..p-1, write = p) owns comp codes base + s*d + i. I2[s] runs
    // over read seq s; I3 and every I1 run over the WRITE sequence (p).
    let comp_base = aux_code_base(params.regs);
    let inc_code = params.inc_code;
    let prior_point = |q: &[K], r_j: &[K]| -> Vec<K> {
        if params.prior_row_low {
            [r_j.to_vec(), q.to_vec()].concat()
        } else {
            [q.to_vec(), r_j.to_vec()].concat()
        }
    };
    let mut claims: Vec<StageClaim> = Vec::new();
    claims.extend(
        proof
            .prior
            .iter()
            .zip(prior_codes.iter())
            .map(|(&v, &code)| StageClaim {
                code,
                point: prior_point(&q, &r_j),
                value: v,
            }),
    );
    for (s, x) in proof.i2.iter().enumerate() {
        for i in 0..d {
            claims.push(StageClaim {
                code: comp_base + (s * d + i) as u32,
                point: [x.rho[i * w..(i + 1) * w].to_vec(), x.rho[a..].to_vec()].concat(),
                value: x.claim(i).unwrap(),
            });
        }
    }
    for x in std::iter::once(&proof.i3).chain(std::iter::once(&proof.i1b)) {
        for i in 0..d {
            claims.push(StageClaim {
                code: comp_base + (p * d + i) as u32,
                point: [x.rho[i * w..(i + 1) * w].to_vec(), x.rho[a..].to_vec()].concat(),
                value: x.claim(i).unwrap(),
            });
        }
    }
    for (si, (sc, oh_arms)) in proof.onehot_b.iter().enumerate() {
        for (ci, arm) in oh_arms.iter().enumerate() {
            let code = comp_base + (si * d + ci) as u32;
            let mut pt_r = arm.r.clone();
            pt_r.extend(sc.rho.iter().copied());
            claims.push(StageClaim {
                code,
                point: pt_r,
                value: sc.sc.claims.iter().find(|c| c.id == 2 * ci).unwrap().value,
            });
            let mut pt_rp = arm.r_prime.clone();
            pt_rp.extend(sc.rho.iter().copied());
            claims.push(StageClaim {
                code,
                point: pt_rp,
                value: sc
                    .sc
                    .claims
                    .iter()
                    .find(|c| c.id == 2 * ci + 1)
                    .unwrap()
                    .value,
            });
        }
    }
    for (si, ne) in proof.nonempty_b.iter().enumerate() {
        for ci in 0..d {
            claims.push(StageClaim {
                code: comp_base + (si * d + ci) as u32,
                point: ne.rho.clone(),
                value: ne.claim(ci).unwrap(),
            });
        }
    }
    {
        let (sc, _) = &proof.bitbind_b;
        for si in 0..=p {
            for i in 0..d {
                claims.push(StageClaim {
                    code: comp_base + (si * d + i) as u32,
                    point: [sc.rho[i * w..(i + 1) * w].to_vec(), sc.rho[a..].to_vec()].concat(),
                    value: sc.claim(si * d + i).unwrap(),
                });
            }
        }
    }
    for (k, ptj) in incw_points.iter().enumerate() {
        claims.push(StageClaim {
            code: inc_code,
            point: [q.clone(), ptj.clone()].concat(),
            value: incw_vals[k],
        });
    }
    if let (Some((fq, _fj)), Some((_v, bits))) = (&proof.fresh_pts, &proof.fresh) {
        let wts_f = col_weights(fq);
        let compressed: K = bits
            .iter()
            .zip(wts_f.iter())
            .fold(0, |acc, (b, wt)| add(acc, mul(*wt, *b)));
        let fj = &proof.fresh_pts.as_ref().unwrap().1;
        claims.push(StageClaim {
            code: inc_code,
            point: [fq.clone(), fj.clone()].concat(),
            value: compressed,
        });
    }
    if std::env::var("MAGNETAR_SCAN_DEBUG").is_ok() {
        let d = DRAW_COUNT.with(|c| c.get());
        eprintln!(
            "TWPDBG verify draws={d} (a={},d={},n={},p={},regs={})",
            params.a, params.d, params.n, params.p, params.regs
        );
        eprintln!(
            "TWPSEC verify i2={} i3=1 i1b=1 oh_b={:?} ne_b_claims={:?} bb_arms={} claims={}",
            proof.i2.len(),
            proof.onehot_b.iter().map(|(_, a)| a.len()).collect::<Vec<_>>(),
            proof.nonempty_b.iter().map(|n| n.sc.claims.len()).collect::<Vec<_>>(),
            proof.bitbind_b.1.len(),
            claims.len()
        );
        for c in &claims {
            eprintln!("TWPC V {} {} {} {:?}", c.code, c.point.len(), c.value, c.point);
        }
    }
    Ok(claims)
}

pub(crate) fn fld256(b: &mut Vec<u8>, v: K) {
    put_field256(b, fk256(v));
}

pub(crate) fn flds256(b: &mut Vec<u8>, vs: &[K]) {
    for &v in vs {
        fld256(b, v);
    }
}

pub(crate) fn get_sc(sr: &mut SectionReader) -> Result<BoundSc, String> {
    let rd_k = |f: &mfield::tower256::F256| -> Result<K, String> {
        f.to_k()
            .map(|x| x.0)
            .ok_or_else(|| "non-canonical field element".to_string())
    };
    let nr = sr.u32().map_err(|e| e.to_string())? as usize;
    let mut rounds = Vec::with_capacity(nr);
    for _ in 0..nr {
        let m = sr.u32().map_err(|e| e.to_string())? as usize;
        let fs = sr.fields256(m).map_err(|e| e.to_string())?;
        let mut msg = Vec::with_capacity(m);
        for x in &fs {
            msg.push(rd_k(x)?);
        }
        rounds.push(RoundMsg(msg));
    }
    let nc = sr.u32().map_err(|e| e.to_string())? as usize;
    let mut claims = Vec::with_capacity(nc);
    for _ in 0..nc {
        let id = sr.u32().map_err(|e| e.to_string())? as usize;
        let v = rd_k(&sr.field256().map_err(|e| e.to_string())?)?;
        claims.push(TableClaim { id, value: v });
    }
    let nrho = sr.u32().map_err(|e| e.to_string())? as usize;
    let mut rho = Vec::with_capacity(nrho);
    for x in sr.fields256(nrho).map_err(|e| e.to_string())?.iter() {
        rho.push(rd_k(x)?);
    }
    Ok(BoundSc {
        sc: SumcheckProof { rounds, claims },
        rho,
    })
}

pub fn twist_stage_from_bytes(bytes: &[u8]) -> Result<TwistStageProof, String> {
    let mut sr = SectionReader::new(bytes);
    let rd_k = |sr: &mut SectionReader, n: usize| -> Result<Vec<K>, String> {
        let fs = sr.fields256(n).map_err(|e| e.to_string())?;
        let mut out = Vec::with_capacity(n);
        for x in fs.iter() {
            out.push(x.to_k().map(|v| v.0).ok_or("non-canonical field element")?);
        }
        Ok(out)
    };
    let q = rd_k(&mut sr, 6)?;
    let nj = sr.u32().map_err(|e| e.to_string())? as usize;
    let r_j = rd_k(&mut sr, nj)?;
    let np = sr.u32().map_err(|e| e.to_string())? as usize;
    let prior = rd_k(&mut sr, np)?;
    let n2 = sr.u32().map_err(|e| e.to_string())? as usize;
    let mut i2 = Vec::with_capacity(n2);
    for _ in 0..n2 {
        i2.push(get_sc(&mut sr)?);
    }
    let i3 = get_sc(&mut sr)?;
    let i1b = get_sc(&mut sr)?;
    let ni = sr.u32().map_err(|e| e.to_string())? as usize;
    let ram0_iota = rd_k(&mut sr, ni)?;
    let nb = sr.u32().map_err(|e| e.to_string())? as usize;
    let mut incw_bits = Vec::with_capacity(nb);
    for _ in 0..nb {
        let m = sr.u32().map_err(|e| e.to_string())? as usize;
        incw_bits.push(rd_k(&mut sr, m)?);
    }
    let (fresh, fresh_pts) = if sr.u32().map_err(|e| e.to_string())? == 1 {
        let fq = rd_k(&mut sr, 6)?;
        let nj2 = sr.u32().map_err(|e| e.to_string())? as usize;
        let fj = rd_k(&mut sr, nj2)?;
        let v = sr
            .field256()
            .map_err(|e| e.to_string())?
            .to_k()
            .map(|x| x.0)
            .ok_or("non-canonical field element")?;
        let bits = rd_k(&mut sr, 64)?;
        (Some((v, bits)), Some((fq, fj)))
    } else {
        (None, None)
    };
    let noh = sr.u32().map_err(|e| e.to_string())? as usize;
    let mut onehot_b = Vec::with_capacity(noh);
    for _ in 0..noh {
        let m = sr.u32().map_err(|e| e.to_string())? as usize;
        let mut arms = Vec::with_capacity(m);
        for _ in 0..m {
            let nr = sr.u32().map_err(|e| e.to_string())? as usize;
            let r = rd_k(&mut sr, nr)?;
            let r_prime = rd_k(&mut sr, nr)?;
            let big_c = sr
                .field256()
                .map_err(|e| e.to_string())?
                .to_k()
                .map(|x| x.0)
                .ok_or("non-canonical field element")?;
            arms.push(OnehotBatchArm { r, r_prime, big_c });
        }
        let sc = get_sc(&mut sr)?;
        onehot_b.push((sc, arms));
    }
    let nn = sr.u32().map_err(|e| e.to_string())? as usize;
    let mut nonempty_b = Vec::with_capacity(nn);
    for _ in 0..nn {
        nonempty_b.push(get_sc(&mut sr)?);
    }
    let nbb = sr.u32().map_err(|e| e.to_string())? as usize;
    let mut bb_arms = Vec::with_capacity(nbb);
    for _ in 0..nbb {
        let ng = sr.u32().map_err(|e| e.to_string())? as usize;
        let gamma = rd_k(&mut sr, ng)?;
        let m = sr.u32().map_err(|e| e.to_string())? as usize;
        let bits = rd_k(&mut sr, m)?;
        bb_arms.push(BitBindBatchArmSp { gamma, bits });
    }
    let bb_sc = get_sc(&mut sr)?;
    if !sr.done() {
        return Err("trailing bytes in twist stage section".into());
    }
    Ok(TwistStageProof {
        prior,
        i2,
        i3,
        i1b,
        ram0_iota,
        incw_bits,
        fresh,
        fresh_pts,
        onehot_b,
        nonempty_b,
        bitbind_b: (bb_sc, bb_arms),
        q,
        r_j,
    })
}

pub fn twist_stage_to_bytes(p: &TwistStageProof) -> Vec<u8> {
    let mut b = Vec::new();
    flds256(&mut b, &p.q);
    put_u32(&mut b, p.r_j.len() as u32);
    flds256(&mut b, &p.r_j);
    put_u32(&mut b, p.prior.len() as u32);
    flds256(&mut b, &p.prior);
    put_u32(&mut b, p.i2.len() as u32);
    for x in &p.i2 {
        put_sc(&mut b, x);
    }
    put_sc(&mut b, &p.i3);
    put_sc(&mut b, &p.i1b);
    put_u32(&mut b, p.ram0_iota.len() as u32);
    flds256(&mut b, &p.ram0_iota);
    put_u32(&mut b, p.incw_bits.len() as u32);
    for bits in &p.incw_bits {
        put_u32(&mut b, bits.len() as u32);
        flds256(&mut b, bits);
    }
    match (&p.fresh, &p.fresh_pts) {
        (Some((v, bits)), Some((fq, fj))) => {
            put_u32(&mut b, 1);
            flds256(&mut b, fq);
            put_u32(&mut b, fj.len() as u32);
            flds256(&mut b, fj);
            fld256(&mut b, *v);
            flds256(&mut b, bits);
        }
        _ => put_u32(&mut b, 0),
    }
    put_u32(&mut b, p.onehot_b.len() as u32);
    for (sc, arms) in &p.onehot_b {
        put_u32(&mut b, arms.len() as u32);
        for arm in arms {
            put_u32(&mut b, arm.r.len() as u32);
            flds256(&mut b, &arm.r);
            flds256(&mut b, &arm.r_prime);
            fld256(&mut b, arm.big_c);
        }
        put_sc(&mut b, sc);
    }
    put_u32(&mut b, p.nonempty_b.len() as u32);
    for ne in &p.nonempty_b {
        put_sc(&mut b, ne);
    }
    let (bb_sc, bb_arms) = &p.bitbind_b;
    put_u32(&mut b, bb_arms.len() as u32);
    for arm in bb_arms {
        put_u32(&mut b, arm.gamma.len() as u32);
        flds256(&mut b, &arm.gamma);
        put_u32(&mut b, arm.bits.len() as u32);
        flds256(&mut b, &arm.bits);
    }
    put_sc(&mut b, bb_sc);
    b
}

pub(crate) fn put_sc(b: &mut Vec<u8>, sc: &BoundSc) {
    put_u32(b, sc.sc.rounds.len() as u32);
    for r in &sc.sc.rounds {
        put_u32(b, r.0.len() as u32);
        flds256(b, &r.0);
    }
    put_u32(b, sc.sc.claims.len() as u32);
    for c in &sc.sc.claims {
        put_u32(b, c.id as u32);
        fld256(b, c.value);
    }
    put_u32(b, sc.rho.len() as u32);
    flds256(b, &sc.rho);
}

#[cfg(test)]
mod ram_reslice_tests {
    use super::*;

    /// Sum d_r over one instance's rounds (the RS-0 accounting authority:
    /// `round_degree` on the SAME structure-only instances the verifier
    /// enforces).
    fn inst_units(inst: &SumcheckInstance) -> usize {
        (0..inst.num_vars)
            .map(|v| crate::memstages_stages::round_degree(inst, v))
            .sum()
    }

    /// The TwistRam family's field units at the SOUNDNESS envelope
    /// (a=27, n=20, p=1): identities I2/I3/I1 x(p+1)/bitbind x(p+1) via
    /// the structure instances, ∆⋆ x (p+1)·d at 4n each (mmem onehot:
    /// [eq,A,A,A] deg 4 per round), nonempty x (p+1)·d at 2(w+n) each
    /// ([eq(j-block),A] deg 2 per round). THE authority for the
    /// [representation stage 1] SOUNDNESS dated note — no hand figures.
    #[test]
    fn ram_reslice_stage_units_pinned() {
        let (a, n, p) = (RAM_A, 20usize, 1usize);
        let rj: Vec<K> = (0..n).map(|i| sample_point(i + 2)).collect();
        let rk: Vec<K> = (0..a).map(|i| sample_point(i + 2)).collect();
        let rho: Vec<K> = (0..n).map(|i| sample_point(i + 2)).collect();
        let family_units = |d: usize| -> usize {
            let w = a / d;
            let mut u = 0;
            for _ in 0..p {
                u += inst_units(&i2_inst_v(a, d, n, &rj, 0));
            }
            u += inst_units(&i3_inst_v(a, d, n, &rj, 0));
            for _ in 0..=p {
                u += inst_units(&i1_inst_v(a, d, n, &rk, 0));
            }
            for _ in 0..=p {
                u += inst_units(&bitbind_inst_v_pub(a, d, n, &rho, 0));
            }
            u += (p + 1) * d * 4 * n; // ∆⋆
            u += (p + 1) * d * (w + 2 * n); // nonempty (u-rounds deg 1, j-rounds deg 2)
            u
        };
        let d3 = family_units(3);
        let d9 = family_units(RAM_D);
        // Exact per the instance shapes: I2/I3/I1 = a(d+1) + n(d+2) each
        // (identity products cover the full (a+n) cube), bitbind =
        // (a+n)(d+1), ∆⋆ = 4n per component, nonempty = w + 2n per
        // component (sparse driver: u-rounds deg 1, j-rounds deg 2).
        // d=3: 208 + 208 + 2·208 + 2·188 + 6·80 + 6·49 = 1,982.
        // d=9: 490 + 490 + 2·490 + 2·470 + 18·80 + 18·43 = 5,114.
        assert_eq!(d3, 1982, "d=3 family units (the pre-re-slice reference)");
        assert_eq!(d9, 5114, "d=9 family units (rows 4-8 dated note authority)");
    }

    /// [RS-2] The BATCHED family's field units at the same envelope
    /// (a=27, n=20, p=1): I2/I3 UNBATCHED (the I1-point chain — derivation
    /// page 07 §1.1), ONE I1 batch (p+1 arms), ONE ∆⋆ batch per sequence
    /// (4n each), ONE nonempty batch per sequence (w+2n each), ONE bitbind
    /// batch ((a+n)(d+1)). THE authority for the [representation stage 3]
    /// RS-2 SOUNDNESS dated note — no hand figures.
    #[test]
    fn rs2_stage_units_pinned() {
        let (a, n, p) = (RAM_A, 20usize, 1usize);
        let rj: Vec<K> = (0..n).map(|i| sample_point(i + 2)).collect();
        let rk: Vec<K> = (0..a).map(|i| sample_point(i + 2)).collect();
        let rho: Vec<K> = (0..n).map(|i| sample_point(i + 2)).collect();
        let alph: Vec<K> = (0..p + 1).map(|i| sample_point(i + 7)).collect();
        let family_units = |d: usize| -> usize {
            let w = a / d;
            let mut u = 0;
            // I2 x p + I3: unbatched (the chain keeps per-arm terminals).
            for _ in 0..p {
                u += inst_units(&i2_inst_v(a, d, n, &rj, 0));
            }
            u += inst_units(&i3_inst_v(a, d, n, &rj, 0));
            // I1 batch (p+1 arms, shared cube).
            let r_ks: Vec<Vec<K>> = (0..=p).map(|_| rk.clone()).collect();
            let cls: Vec<K> = vec![0; p + 1];
            u += inst_units(&i1_batch_inst_v(a, d, n, &r_ks, &alph, &cls));
            // ∆⋆ batches: (p+1) of them, one per sequence.
            let oh_alph: Vec<K> = (0..d).map(|i| sample_point(i + 7)).collect();
            let big_cs: Vec<K> = vec![0; d];
            for _ in 0..=p {
                u += inst_units(&crate::memstages_stages::onehot_batch_inst_v(
                    n, &oh_alph, &big_cs, &rho,
                ));
            }
            // nonempty batches: (p+1), one per sequence.
            for _ in 0..=p {
                u += inst_units(&crate::memstages_stages::nonempty_batch_inst_v(
                    w, n, &oh_alph, &rho,
                ));
            }
            // bitbind batch (p+1 arms, shared cube).
            let bb_arms: Vec<(&[K], K)> = (0..=p).map(|_| (rho.as_slice(), 0)).collect();
            let bb_alph: Vec<K> = (0..=p).map(|i| sample_point(i + 7)).collect();
            u += inst_units(&bitbind_batch_inst_v_pub(a, d, n, &bb_arms, &bb_alph));
            u
        };
        let d9 = family_units(RAM_D);
        // I2 490 + I3 490 + i1b 490 + ∆⋆ 2·80 + ne 2·43 + bbb 470 = 2,186.
        assert_eq!(
            d9, 2186,
            "d=9 BATCHED family units (RS-2 dated-note authority)"
        );
        // regs family (a=6, d=1, w=6, p=2): I2 x2 + I3 = 216, i1b 72,
        // ∆⋆b 80, neb 46, bbb 52 = 466.
        let (ra, rn, rp) = (6usize, 20usize, 2usize);
        let rj2: Vec<K> = (0..rn).map(|i| sample_point(i + 2)).collect();
        let rk2: Vec<K> = (0..ra).map(|i| sample_point(i + 2)).collect();
        let rho2: Vec<K> = (0..rn).map(|i| sample_point(i + 2)).collect();
        let a2: Vec<K> = (0..rp + 1).map(|i| sample_point(i + 7)).collect();
        let oh1: Vec<K> = vec![sample_point(9)];
        let mut regs_units = 0;
        for _ in 0..rp {
            regs_units += inst_units(&i2_inst_v(ra, 1, rn, &rj2, 0));
        }
        regs_units += inst_units(&i3_inst_v(ra, 1, rn, &rj2, 0));
        let r_ks2: Vec<Vec<K>> = (0..=rp).map(|_| rk2.clone()).collect();
        let cls2: Vec<K> = vec![0; rp + 1];
        regs_units += inst_units(&i1_batch_inst_v(ra, 1, rn, &r_ks2, &a2, &cls2));
        regs_units += inst_units(&crate::memstages_stages::onehot_batch_inst_v(
            rn,
            &oh1,
            &[0],
            &rho2,
        ));
        regs_units += inst_units(&crate::memstages_stages::nonempty_batch_inst_v(
            6, rn, &oh1, &rho2,
        ));
        let bb2: Vec<(&[K], K)> = (0..=rp).map(|_| (rho2.as_slice(), 0)).collect();
        regs_units += inst_units(&bitbind_batch_inst_v_pub(ra, 1, rn, &bb2, &a2));
        assert_eq!(regs_units, 466, "regs BATCHED family units");
    }

    /// [RS-2] The batch algebra pin: the bespoke batched ∆⋆/nonempty
    /// drivers produce round messages IDENTICAL to the generic compact
    /// engine (sc_prove_bound) on the MATERIALIZED batched instance at the
    /// same drawn params/ρ/αs — additions reorder freely in char 2.
    #[test]
    fn rs2_batch_matches_generic_pinned() {
        use crate::memstages_stages::sc_prove_bound;
        use mhash::dom;
        let mut s = 0x5EED_1234u64;
        let mut nx = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        let (w, n, d) = (3usize, 4usize, 3usize);
        let t = 1usize << n;
        let a = w * d;
        let addrs: Vec<usize> = (0..t).map(|_| (nx() as usize) % (1usize << a)).collect();
        // ---- ∆⋆ batch vs the generic engine on the materialized instance
        let mut tr1 = Transcript::new("rs2-pin");
        let (sc_b, arms) = onehot_batch_prove(&mut tr1, &addrs, d, w, n);
        // replay the same draws on a parallel transcript, then run the
        // generic engine on the materialized instance.
        let mut tr2 = Transcript::new("rs2-pin");
        let mut ch = crate::memstages_stages::FsChallenges {
            tr: &mut tr2,
            dom_tag: dom::TWIST,
        };
        let params: Vec<_> = (0..d)
            .map(|_| mmem::onehot::sample_delta_star_params(w, &mut ch))
            .collect();
        let rho = challenge_vec(&mut tr2, dom::TWIST, n);
        let alphas: Vec<K> = (0..d)
            .map(|_| challenge_fld(&mut tr2, dom::TWIST))
            .collect();
        for (arm, prm) in arms.iter().zip(params.iter()) {
            assert_eq!(
                (arm.r.as_slice(), arm.r_prime.as_slice(), arm.big_c),
                (prm.r.as_slice(), prm.r_prime.as_slice(), prm.big_c),
                "∆⋆ batch param echo"
            );
        }
        let tabs: Vec<(Vec<K>, Vec<K>)> = (0..d)
            .map(|c| {
                let av = (0..t)
                    .map(|j| {
                        let chi = (addrs[j] >> (c * w)) & ((1 << w) - 1);
                        eqv(&params[c].r, chi)
                    })
                    .collect();
                let ap = (0..t)
                    .map(|j| {
                        let chi = (addrs[j] >> (c * w)) & ((1 << w) - 1);
                        eqv(&params[c].r_prime, chi)
                    })
                    .collect();
                (av, ap)
            })
            .collect();
        let mut products = Vec::new();
        for c in 0..d {
            let ph0 = TableFactor {
                id: 2 * c,
                vars: (0..n).collect(),
                vals: tabs[c].0.clone(),
            };
            products.push(Product {
                factors: vec![
                    Factor::Const(alphas[c]),
                    Factor::Eq {
                        tau: rho.clone(),
                        first_var: 0,
                    },
                    Factor::Table(ph0.clone()),
                    Factor::Table(ph0.clone()),
                    Factor::Table(ph0),
                ],
            });
            products.push(Product {
                factors: vec![
                    Factor::Const(alphas[c]),
                    Factor::Eq {
                        tau: rho.clone(),
                        first_var: 0,
                    },
                    Factor::Const(params[c].big_c),
                    Factor::Table(TableFactor {
                        id: 2 * c + 1,
                        vars: (0..n).collect(),
                        vals: tabs[c].1.clone(),
                    }),
                ],
            });
        }
        let inst = SumcheckInstance {
            num_vars: n,
            claim: 0,
            products,
        };
        let sc_g = sc_prove_bound(&mut tr2, dom::TWIST, &inst);
        assert_eq!(
            sc_b.sc.rounds.len(),
            sc_g.sc.rounds.len(),
            "∆⋆ batch rounds"
        );
        for (rb, rg) in sc_b.sc.rounds.iter().zip(sc_g.sc.rounds.iter()) {
            assert_eq!(rb.0, rg.0, "∆⋆ batch round message vs generic");
        }
        assert_eq!(
            sc_b.sc
                .claims
                .iter()
                .map(|c| (c.id, c.value))
                .collect::<Vec<_>>(),
            sc_g.sc
                .claims
                .iter()
                .map(|c| (c.id, c.value))
                .collect::<Vec<_>>(),
            "∆⋆ batch claims vs generic"
        );
        // ---- nonempty batch vs generic
        let mut tr1 = Transcript::new("rs2-pin");
        let ne_b = nonempty_batch_prove(&mut tr1, &addrs, d, w, n);
        let mut tr2 = Transcript::new("rs2-pin");
        let rho2 = challenge_vec(&mut tr2, dom::TWIST, n);
        let alphas2: Vec<K> = (0..d)
            .map(|_| challenge_fld(&mut tr2, dom::TWIST))
            .collect();
        let comps: Vec<Vec<K>> = (0..d)
            .map(|c| {
                let mut v = vec![0u128; 1 << (w + n)];
                for (j, &ad) in addrs.iter().enumerate() {
                    v[(j << w) | ((ad >> (c * w)) & ((1 << w) - 1))] = 1;
                }
                v
            })
            .collect();
        let claim2: K = alphas2.iter().fold(0, |acc, &x| add(acc, x));
        let products2: Vec<Product> = (0..d)
            .map(|c| Product {
                factors: vec![
                    Factor::Const(alphas2[c]),
                    Factor::Eq {
                        tau: rho2.clone(),
                        first_var: w,
                    },
                    Factor::Table(TableFactor {
                        id: c,
                        vars: (0..w + n).collect(),
                        vals: comps[c].clone(),
                    }),
                ],
            })
            .collect();
        let inst2 = SumcheckInstance {
            num_vars: w + n,
            claim: claim2,
            products: products2,
        };
        let ne_g = sc_prove_bound(&mut tr2, dom::TWIST, &inst2);
        assert_eq!(
            ne_b.sc.rounds.len(),
            ne_g.sc.rounds.len(),
            "ne batch rounds"
        );
        for (rb, rg) in ne_b.sc.rounds.iter().zip(ne_g.sc.rounds.iter()) {
            assert_eq!(rb.0, rg.0, "ne batch round message vs generic");
        }
        assert_eq!(
            ne_b.sc
                .claims
                .iter()
                .map(|c| (c.id, c.value))
                .collect::<Vec<_>>(),
            ne_g.sc
                .claims
                .iter()
                .map(|c| (c.id, c.value))
                .collect::<Vec<_>>(),
            "ne batch claims vs generic"
        );
    }
}

/// test-only re-export of the private bitbind shape (units pin).
pub(crate) fn bitbind_inst_v_pub(a: usize, d: usize, n: usize, rho_cycle: &[K], claim: K) -> SumcheckInstance {
    bitbind_inst_v(a, d, n, rho_cycle, claim)
}

/// test-only re-export of the private batched bitbind shape (units pin).
#[cfg(test)]
fn bitbind_batch_inst_v_pub(
    a: usize,
    d: usize,
    n: usize,
    arms: &[(&[K], K)],
    alphas: &[K],
) -> SumcheckInstance {
    bitbind_batch_inst_v(a, d, n, arms, alphas)
}

/// [rc19 shadow-stage compatibility, restored verbatim from rc20] the
/// single-arm bit-bind driver the shadow output stage calls (its FS
/// order is the landed rc19 transcript shape — do NOT route through
/// sparse_bitbind_batch: the batch draws alpha AFTER the arm params and
/// ONE walk; a single-arm batch is NOT transcript-identical to this).
/// sparse bit-binding: eq(ρ,j)·W_γ(k)·Π comp_i(k,j) = Σ γ_t v_t.
pub(crate) fn sparse_bitbind(
    tr: &mut Transcript,
    dtag: u32,
    a: usize,
    d: usize,
    n: usize,
    addrs: &[usize],
    gamma: &[K],
    claim: K,
    rho_cycle: &[K],
) -> BoundSc {
    let w = a / d;
    let t = 1usize << n;
    let eqj = eq_table(rho_cycle);
    let mut rounds: Vec<RoundMsg> = Vec::with_capacity(a + n);
    let mut rho: Vec<K> = Vec::with_capacity(a + n);
    let deg_k = 2; // W + one component
    let deg_j = d + 1;
    let pts: Vec<K> = (0..=deg_k.max(deg_j)).map(sample_point).collect();
    let gpre: K = gamma.iter().fold(0, |acc, &g| acc); // placeholder unused
    let _ = gpre;
    // [rc103 perf] fixed row blocks; rows are independent (no prefix state).
    let blocks = row_blocks(t);
    for v in 0..a {
        let parts: Vec<(K, K, K)> = blocks
            .par_iter()
            .map(|&(s, e)| {
                let (mut c0, mut c1, mut c2) = (0u128, 0u128, 0u128);
                for j in s..e {
                    let aj = addrs[j];
                    let soft = eqv(&rho, aj);
                    let base = mul(eqj[j], soft);
                    // Ŵ at the mixed point (rho, X, A_{>v}) = Σ_t γ_t·m_t is affine
                    // in X (only coordinate v carries X): P + X·γ_v.
                    let mut psum: K = 0;
                    for (t2, &g) in gamma.iter().enumerate() {
                        let m_bit = if t2 < v {
                            rho[t2]
                        } else if t2 > v {
                            ((aj >> t2) & 1) as u128
                        } else {
                            0
                        };
                        psum = add(psum, mul(g, m_bit));
                    }
                    let gv = gamma[v];
                    let b0 = mul(base, add(1, ((aj >> v) & 1) as u128));
                    let b1 = base;
                    c0 = add(c0, mul(b0, psum));
                    c1 = add(c1, add(mul(b0, gv), mul(b1, psum)));
                    c2 = add(c2, mul(b1, gv));
                }
                (c0, c1, c2)
            })
            .collect();
        let (mut c0, mut c1, mut c2) = (0u128, 0u128, 0u128);
        for &(x0, x1, x2) in &parts {
            c0 = add(c0, x0);
            c1 = add(c1, x1);
            c2 = add(c2, x2);
        }
        let mut ys = vec![0u128; deg_k + 1];
        for (pi, &x) in pts.iter().enumerate().take(deg_k + 1) {
            ys[pi] = add(add(c0, mul(x, c1)), mul(mul(x, x), c2));
        }
        let msg = round_from_ys(&ys);
        let r = round_io(tr, dtag, &msg);
        rounds.push(RoundMsg(msg));
        rho.push(r);
    }
    let rho_k = rho[..a].to_vec();
    // The bound W factor's value Ŵ(ρ_k) = Σ γ_t ρ_k[t] is a j-INDEPENDENT
    // constant multiplying every j-round polynomial.
    let wconst: K = gamma
        .iter()
        .zip(rho_k.iter())
        .fold(0, |acc, (&g, &r)| add(acc, mul(g, r)));
    let mut eqf = eq_table(rho_cycle);
    let mut compf: Vec<Vec<K>> = (0..d)
        .map(|i| {
            let ch = &rho_k[i * w..(i + 1) * w];
            par_map_k(t, |j| eqv(ch, (addrs[j] >> (i * w)) & ((1 << w) - 1)))
        })
        .collect();
    for _ in 0..n {
        let half = eqf.len() / 2;
        // [rc103 perf] round message over fixed e-blocks (as in sparse_kv).
        let eblocks = row_blocks(half);
        let parts: Vec<Vec<K>> = eblocks
            .par_iter()
            .map(|&(s, e)| {
                let mut ys = vec![0u128; deg_j + 1];
                for e2 in s..e {
                    let pairs: Vec<(K, K)> = std::iter::once((eqf[2 * e2], eqf[2 * e2 + 1]))
                        .chain(compf.iter().map(|c| (c[2 * e2], c[2 * e2 + 1])))
                        .collect();
                    for (pi, &x) in pts.iter().enumerate().take(deg_j + 1) {
                        let mut acc: K = 1;
                        for &(lo, hi) in &pairs {
                            acc = mul(acc, add(lo, mul(x, add(hi, lo))));
                        }
                        ys[pi] = add(ys[pi], mul(wconst, acc));
                    }
                }
                ys
            })
            .collect();
        let mut ys = vec![0u128; deg_j + 1];
        for p in &parts {
            for z in 0..deg_j + 1 {
                ys[z] = add(ys[z], p[z]);
            }
        }
        let msg = round_from_ys(&ys);
        let r = round_io(tr, dtag, &msg);
        rounds.push(RoundMsg(msg));
        rho.push(r);
        bind_leading(&mut eqf, r);
        for c in compf.iter_mut() {
            bind_leading(c, r);
        }
    }
    let mut claims: Vec<TableClaim> = compf
        .iter()
        .enumerate()
        .map(|(i, c)| TableClaim { id: i, value: c[0] })
        .collect();
    let wclaim = gamma
        .iter()
        .zip(rho_k.iter())
        .fold(0, |acc, (&g, &r)| add(acc, mul(g, r)));
    claims.push(TableClaim {
        id: d,
        value: wclaim,
    });
    absorb_claims_sorted(tr, dtag, &claims);
    BoundSc {
        sc: SumcheckProof { rounds, claims },
        rho,
    }
}
