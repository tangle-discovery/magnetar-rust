//! F256 register, RAM and tape-scan Twist paths for Construction 3.
//! Port of memwire's sparse source identities: I2/I3 reads and writes, I1
//! reconstruction, increment encodings, refined one-hotness, nonempty rows
//! and address bit binding. Every sampled point/weight and claimed value is
//! shared mfield::tower256::F256; every message enters shared Transcript.
//! Claims require discharge by the common PCS or a sound virtual consumer.
//! Native activation is isolated in the companion c3.rs integration commit.

use crate::memshape256::{add, inv, k as field, mul};
use crate::memshape256::{bind_leading, eq_table, eval_mle, lt_mle};
use crate::memshape256::{
    g_table, interpolate, nonempty_prove_at, nonempty_verify, onehot_prove_at, onehot_verify,
    sample_point, sc_verify_bound, BoundSc, OnehotSc,
};
use crate::memshape256::{
    Factor, Product, RoundMsg, SumcheckInstance, SumcheckProof, TableClaim, TableFactor,
};
use crate::wire::{put_field256, put_fields256, put_u32, SectionReader};
use mfield::tower256::F256;
use mhash::{dom, Transcript};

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
    let mut out = vec![K::ZERO; n];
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

pub type K = F256;

pub fn fk256(x: K) -> F256 {
    x
}

pub(crate) fn absorb_flds(tr: &mut Transcript, d: u32, vs: &[K]) {
    let mut b = Vec::with_capacity(vs.len() * 32);
    for v in vs {
        b.extend_from_slice(&v.canonical_bytes());
    }
    tr.absorb_bytes(d, &b);
}

pub(crate) fn absorb_fld(tr: &mut Transcript, d: u32, v: K) {
    tr.absorb_field256(d, v);
}

pub(crate) fn challenge_fld(tr: &mut Transcript, d: u32) -> K {
    tr.challenge_field256(d)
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
pub const AUX_OH_RAMW: u32 = 127;
pub const AUX_INC_REGS: u32 = 122;
pub const AUX_INC_RAM: u32 = 123;
/// Tape-scan instance: increment-word code (own code — the (6+n) geometry
/// is shared with the regs/ram increment tables).
pub const AUX_INC_SCAN: u32 = 150;

pub const REGS_A: usize = 6;
pub const REGS_D: usize = 2;
/// 29 real word bits and one isolated inactive-port bit, in 3x10 chunks.
pub const RAM_A: usize = crate::ram_init::SELECTOR_BITS;
pub const RAM_D: usize = 3;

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
    (rec.ram_wa >> 3) as usize
}

/// LOAD-row word address: the load address lives in the ALU sum
/// (rs1v + imm), NOT in rec.ram_wa (which the micro engine sets on store
/// cycles only — micro.rs `rec.ram_wa = wa`). Mirrors trace.rs's aux
/// computation: u32-truncate the sum, align down to 8, index the word cell.
fn ram_load_word_addr(rec: &StepRecord) -> usize {
    let sum = rec.rs1v.wrapping_add(rec.row.imm) as u32;
    (sum >> 3) as usize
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
        let mem_row = rec.row.class == mvm::rom::class_lane::LOAD
            || rec.row.class == mvm::rom::class_lane::STORE;
        // read address: LOAD → the ALU-computed address; STORE → the store
        // word address (both read the old word for the RamR prior).
        let ra = if rec.row.class == mvm::rom::class_lane::LOAD {
            ram_load_word_addr(rec)
        } else {
            ram_word_addr(rec)
        };
        ram_ra.push(if mem_row { ra } else { crate::ram_init::IDLE_CELL });
        ram_wa.push(if store { ram_word_addr(rec) } else { crate::ram_init::IDLE_CELL });
        ram_inc.push(if store {
            rec.store_copy.0 ^ rec.ram_wv
        } else {
            0
        });
        shifts.push(decode_routing(rec.row.hlo, rec.row.hhi));
        stores.push((
            rec.store_copy.0,
            rec.store_copy.1,
            ((rec.lowbits >> 3) & 3) as usize,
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
        ram_ra.push(crate::ram_init::IDLE_CELL);
        ram_wa.push(crate::ram_init::IDLE_CELL);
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
        words: Vec<(usize, u64)>,
        r_o: Vec<K>,
        wts: Vec<K>,
    },
}

impl Iota0 {
    fn eval(&self, pt: &[K]) -> K {
        match self {
            Iota0::Regs { wts } => {
                let mut e: K = K::ONE;
                for (t, &mt) in pt.iter().enumerate() {
                    e = mul(e, add(add(1, mt), ((twist::REG_SP_INDEX >> t) & 1) as u128));
                }
                mul(e, compress(wts, twist::REG_SP_WORD))
            }
            Iota0::Words { words, r_o, wts } => {
                let _ = r_o;
                let mut acc: K = K::ZERO;
                for &(k, word) in words {
                    if word == 0 {
                        continue;
                    }
                    let mut e: K = K::ONE;
                    for (t, &mt) in pt.iter().enumerate() {
                        e = mul(e, add(add(1, mt), ((k >> t) & 1) as u128));
                    }
                    let mut cw: K = K::ZERO;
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
    let mut acc: K = K::ONE;
    for (t, &mt) in pt.iter().enumerate() {
        acc = mul(acc, add(add(1, mt), ((x >> t) & 1) as u128));
    }
    acc
}

/// eq over the coordinate range [lo, hi) of two integers.
fn eq_range(u: usize, y: usize, lo: usize, hi: usize) -> K {
    let mut acc: K = K::ONE;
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
                    .filter(|(_, wv)| *wv != 0)
                    .map(|&(k, wv)| (k, compress(wts, wv)))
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
    let mut iw0 = vec![K::ZERO; r_vals.len()];
    let mut iw1 = vec![K::ZERO; r_vals.len()];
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
                if l0 == K::ZERO && l1 == K::ZERO {
                    continue;
                }
                for (b, &u) in r_vals.iter().enumerate() {
                    let e = eq_range(u, k, v + 1, a);
                    if e == K::ZERO {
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
    let mut rlo: Vec<K> = vec![K::ONE; t];
    let mut wlo: Vec<K> = vec![K::ONE; t];
    // [rc103 perf] fixed row blocks: prefix-state offsets per block are
    // computed by a cheap delta pass, then the round message is accumulated
    // over blocks on the rayon pool with each block's query state seeded
    // from its entry offset — the value every row sees (offset + in-block
    // writes before j) is EXACTLY the serial state (all writes before j).
    let blocks = row_blocks(t);
    for v in 0..a {
        // kernel matrix: eh[b_r * w_n + b_w] = eq(u_{>v}, y_{>v}) — rows
        // filled in parallel (disjoint slices, deterministic values).
        let mut eh = vec![K::ZERO; r_n * w_n];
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
        // write with incw[j] == K::ZERO contributes exact zeros and is skipped —
        // same sums, same values) ----
        let deltas: Vec<(Vec<K>, Vec<K>)> = blocks
            .par_iter()
            .map(|&(s, e)| {
                let (mut d0, mut d1) = (vec![K::ZERO; st_n], vec![K::ZERO; st_n]);
                for j in s..e {
                    if incw[j] == K::ZERO {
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
                            if e == K::ZERO {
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
        let (mut o0, mut o1) = (vec![K::ZERO; st_n], vec![K::ZERO; st_n]);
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
                let (mut c0, mut c1, mut c2) = (K::ZERO, K::ZERO, K::ZERO);
                for j in s..e {
                    // query: Vs(m_j, j) = Î0(m_j) ⊕ Σ_{j'<j} eq(m_j, wa[j'])·incw[j']
                    let b = r_bkt[j];
                    let (q0, q1) = if pull {
                        let mut a0: K = K::ZERO;
                        let mut a1: K = K::ZERO;
                        let row = &eh[b * w_n..b * w_n + w_n];
                        for bj in 0..w_n {
                            if p0[bj] == K::ZERO && p1[bj] == K::ZERO {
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
                    if incw[j] != K::ZERO {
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
                                if e == K::ZERO {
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
        let (mut c0, mut c1, mut c2) = (K::ZERO, K::ZERO, K::ZERO);
        for &(x0, x1, x2) in &parts {
            c0 = add(c0, x0);
            c1 = add(c1, x1);
            c2 = add(c2, x2);
        }
        let mut ys = vec![K::ZERO; deg_k + 1];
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
    let mut running: K = K::ZERO;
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
                let mut ys = vec![K::ZERO; deg_j + 1];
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
                            let mut acc: K = K::ONE;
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
        let mut ys = vec![K::ZERO; deg_j + 1];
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

/// sparse I1: eq(r_k,k)·Π comp_i(k,j')·G(j')·IncW'(j').
fn sparse_i1(
    tr: &mut Transcript,
    dtag: u32,
    a: usize,
    d: usize,
    n: usize,
    wa: &[usize],
    incw: &[K],
    g: &[K],
    claim: K,
    r_k: &[K],
) -> BoundSc {
    let w = a / d;
    let t = 1usize << n;
    let mut rounds: Vec<RoundMsg> = Vec::with_capacity(a + n);
    let mut rho: Vec<K> = Vec::with_capacity(a + n);
    let deg_k = d + 1;
    let deg_j = d + 2;
    let pts: Vec<K> = (0..=deg_k.max(deg_j)).map(sample_point).collect();
    // [rc103 perf] fixed row blocks; every row's summand is independent
    // (no prefix state in I1), so partials combine by field add.
    let blocks = row_blocks(t);
    for v in 0..a {
        // j-independent bound-eq product for the first v coordinates.
        let mut bpre: K = K::ONE;
        for t2 in 0..v {
            bpre = mul(bpre, add(add(1, r_k[t2]), rho[t2]));
        }
        let parts: Vec<(K, K, K)> = blocks
            .par_iter()
            .map(|&(s, e)| {
                let (mut c0, mut c1, mut c2) = (K::ZERO, K::ZERO, K::ZERO);
                for j in s..e {
                    let aj = wa[j];
                    // bound selectors, the BOUND eq-weight slots (1+r_t+ρ_t), and the
                    // UNBOUND coordinates' eq(r_k, ·) evaluation at the selected address.
                    let mut soft = eqv(&rho, aj);
                    for t2 in (v + 1)..a {
                        soft = mul(soft, add(add(1, r_k[t2]), ((aj >> t2) & 1) as u128));
                    }
                    let gw = mul(g[j], incw[j]);
                    let s = mul(mul(gw, soft), bpre);
                    // (1 + r_k[v] + X)·(1 + X + A_v) = α + X·β + X²
                    let a1 = add(1, r_k[v]);
                    let b1v = add(1, ((aj >> v) & 1) as u128);
                    c0 = add(c0, mul(s, mul(a1, b1v)));
                    c1 = add(c1, mul(s, add(a1, b1v)));
                    c2 = add(c2, s);
                }
                (c0, c1, c2)
            })
            .collect();
        let (mut c0, mut c1, mut c2) = (K::ZERO, K::ZERO, K::ZERO);
        for &(x0, x1, x2) in &parts {
            c0 = add(c0, x0);
            c1 = add(c1, x1);
            c2 = add(c2, x2);
        }
        let mut ys = vec![K::ZERO; deg_k + 1];
        for (pi, &x) in pts.iter().enumerate().take(deg_k + 1) {
            ys[pi] = add(add(c0, mul(x, c1)), mul(mul(x, x), c2));
        }
        let msg = round_from_ys(&ys);
        let r = round_io(tr, dtag, &msg);
        rounds.push(RoundMsg(msg));
        rho.push(r);
    }
    let rho_k = rho[..a].to_vec();
    // After the k-rounds the eq(r_k) slots are bound to ρ: their product is a
    // j-INDEPENDENT constant — fold it into G. The component folds carry the
    // selectors only.
    let mut ceq: K = K::ONE;
    for t2 in 0..a {
        ceq = mul(ceq, add(add(1, r_k[t2]), rho_k[t2]));
    }
    let mut compf: Vec<Vec<K>> = (0..d)
        .map(|i| {
            let ch = &rho_k[i * w..(i + 1) * w];
            par_map_k(t, |j| eqv(ch, (wa[j] >> (i * w)) & ((1 << w) - 1)))
        })
        .collect();
    let mut gf: Vec<K> = g.iter().map(|&x| mul(x, ceq)).collect();
    let mut incwf = incw.to_vec();
    for _ in 0..n {
        let half = gf.len() / 2;
        // [rc103 perf] round message over fixed e-blocks (as in sparse_kv).
        let eblocks = row_blocks(half);
        let parts: Vec<Vec<K>> = eblocks
            .par_iter()
            .map(|&(s, e)| {
                let mut ys = vec![K::ZERO; deg_j + 1];
                for e2 in s..e {
                    let pairs: Vec<(K, K)> = compf
                        .iter()
                        .map(|c| (c[2 * e2], c[2 * e2 + 1]))
                        .chain(std::iter::once((gf[2 * e2], gf[2 * e2 + 1])))
                        .chain(std::iter::once((incwf[2 * e2], incwf[2 * e2 + 1])))
                        .collect();
                    for (pi, &x) in pts.iter().enumerate().take(deg_j + 1) {
                        let mut acc: K = K::ONE;
                        for &(lo, hi) in &pairs {
                            acc = mul(acc, add(lo, mul(x, add(hi, lo))));
                        }
                        ys[pi] = add(ys[pi], acc);
                    }
                }
                ys
            })
            .collect();
        let mut ys = vec![K::ZERO; deg_j + 1];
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
        bind_leading(&mut gf, r);
        bind_leading(&mut incwf, r);
    }
    let mut claims: Vec<TableClaim> = compf
        .iter()
        .enumerate()
        .map(|(i, c)| TableClaim { id: i, value: c[0] })
        .collect();
    // The G claim is the RAW table claim (the ceq constant folds out of the
    // final product identity): evaluate G's MLE at the j-part of ρ*.
    claims.push(TableClaim {
        id: d,
        value: eval_mle(g, &rho[a..]),
    });
    claims.push(TableClaim {
        id: d + 1,
        value: incwf[0],
    });
    absorb_claims_sorted(tr, dtag, &claims);
    BoundSc {
        sc: SumcheckProof { rounds, claims },
        rho,
    }
}

/// sparse bit-binding: eq(ρ,j)·W_γ(k)·Π comp_i(k,j) = Σ γ_t v_t.
fn sparse_bitbind(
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
    let gpre: K = gamma.iter().fold(K::ZERO, |acc, &g| acc); // placeholder unused
    let _ = gpre;
    // [rc103 perf] fixed row blocks; rows are independent (no prefix state).
    let blocks = row_blocks(t);
    for v in 0..a {
        let parts: Vec<(K, K, K)> = blocks
            .par_iter()
            .map(|&(s, e)| {
                let (mut c0, mut c1, mut c2) = (K::ZERO, K::ZERO, K::ZERO);
                for j in s..e {
                    let aj = addrs[j];
                    let soft = eqv(&rho, aj);
                    let base = mul(eqj[j], soft);
                    // Ŵ at the mixed point (rho, X, A_{>v}) = Σ_t γ_t·m_t is affine
                    // in X (only coordinate v carries X): P + X·γ_v.
                    let mut psum: K = K::ZERO;
                    for (t2, &g) in gamma.iter().enumerate() {
                        let m_bit = if t2 < v {
                            rho[t2]
                        } else if t2 > v {
                            field(((aj >> t2) & 1) as u128)
                        } else {
                            K::ZERO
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
        let (mut c0, mut c1, mut c2) = (K::ZERO, K::ZERO, K::ZERO);
        for &(x0, x1, x2) in &parts {
            c0 = add(c0, x0);
            c1 = add(c1, x1);
            c2 = add(c2, x2);
        }
        let mut ys = vec![K::ZERO; deg_k + 1];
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
        .fold(K::ZERO, |acc, (&g, &r)| add(acc, mul(g, r)));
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
                let mut ys = vec![K::ZERO; deg_j + 1];
                for e2 in s..e {
                    let pairs: Vec<(K, K)> = std::iter::once((eqf[2 * e2], eqf[2 * e2 + 1]))
                        .chain(compf.iter().map(|c| (c[2 * e2], c[2 * e2 + 1])))
                        .collect();
                    for (pi, &x) in pts.iter().enumerate().take(deg_j + 1) {
                        let mut acc: K = K::ONE;
                        for &(lo, hi) in &pairs {
                            acc = mul(acc, add(lo, mul(x, add(hi, lo))));
                        }
                        ys[pi] = add(ys[pi], mul(wconst, acc));
                    }
                }
                ys
            })
            .collect();
        let mut ys = vec![K::ZERO; deg_j + 1];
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
        .fold(K::ZERO, |acc, (&g, &r)| add(acc, mul(g, r)));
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

// ─── value-column compression (eq6 at the 6-var column point q) ─────────────
//
// The wired instances compress the 64-bit value dimension at a 6-coordinate
// COLUMN point q (weights eq6(q, ·) over the 64 bit-columns) instead of the
// paper's 64-coordinate eq(r_o, ·): every identity is linear in the weights,
// and this way each compressed claim IS one mosaic MLE claim on the
// (bit-column, cycle) component — [q ‖ r_j] for segment priors, [e_c ‖ r_j]
// never needed. Documented in docs/MMEM.md §2 (wired deviation).

pub fn col_weights(q: &[K]) -> Vec<K> {
    let mut wts = vec![K::ONE; 64];
    for c in 0..64usize {
        for (t, &qt) in q.iter().enumerate() {
            wts[c] = mul(wts[c], add(add(1, qt), ((c >> t) & 1) as u128));
        }
    }
    wts
}

fn compress(wts: &[K], v: u64) -> K {
    let mut acc: K = K::ZERO;
    for c in 0..64 {
        if (v >> c) & 1 == 1 {
            acc = add(acc, wts[c]);
        }
    }
    acc
}

// ─── twist memory stage (sparse; regs and RAM) ───────────────────────────────

#[derive(Clone)]
pub struct BitBindSp {
    pub sc: BoundSc,
    pub gamma: Vec<K>,
    pub bits: Vec<K>,
}

#[derive(Clone)]
pub struct TwistStageProof {
    pub prior: Vec<K>,
    pub i2: Vec<BoundSc>,
    pub i3: BoundSc,
    pub i1: Vec<BoundSc>,
    pub ram0_iota: Vec<K>,
    pub incw_bits: Vec<Vec<K>>,
    pub fresh: Option<(K, Vec<K>)>,
    pub fresh_pts: Option<(Vec<K>, Vec<K>)>,
    pub onehot: Vec<Vec<OnehotSc>>,
    pub nonempty: Vec<Vec<BoundSc>>,
    pub bitbind: Vec<BitBindSp>,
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
            .chain(self.i1.iter())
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
        for ohs in &self.onehot {
            for oh in ohs {
                n += oh.r.len() + oh.r_prime.len() + 1;
                n += oh.sc.sc.rounds.iter().map(|r| r.0.len()).sum::<usize>();
                n += oh.sc.sc.claims.len();
            }
        }
        for nes in &self.nonempty {
            for ne in nes {
                n += ne.sc.rounds.iter().map(|r| r.0.len()).sum::<usize>() + ne.sc.claims.len();
            }
        }
        for bb in &self.bitbind {
            n += bb.gamma.len() + bb.bits.len();
            n += bb.sc.sc.rounds.iter().map(|r| r.0.len()).sum::<usize>() + bb.sc.sc.claims.len();
        }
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
            .chain(self.i1.iter_mut())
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
        for ohs in self.onehot.iter_mut() {
            for oh in ohs.iter_mut() {
                if flip_slice(&mut oh.r, &mut i).is_some() {
                    return true;
                }
                if flip_slice(&mut oh.r_prime, &mut i).is_some() {
                    return true;
                }
                if i == 0 {
                    oh.big_c = add(oh.big_c, 1);
                    return true;
                }
                i -= 1;
                for r in oh.sc.sc.rounds.iter_mut() {
                    if flip_slice(&mut r.0, &mut i).is_some() {
                        return true;
                    }
                }
                let mut vals: Vec<K> = oh.sc.sc.claims.iter_mut().map(|c| c.value).collect();
                if flip_slice(&mut vals, &mut i).is_some() {
                    for (c, v) in oh.sc.sc.claims.iter_mut().zip(vals.iter()) {
                        c.value = *v;
                    }
                    return true;
                }
            }
        }
        for nes in self.nonempty.iter_mut() {
            for ne in nes.iter_mut() {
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
        }
        for bb in self.bitbind.iter_mut() {
            if flip_slice(&mut bb.gamma, &mut i).is_some() {
                return true;
            }
            if flip_slice(&mut bb.bits, &mut i).is_some() {
                return true;
            }
            for r in bb.sc.sc.rounds.iter_mut() {
                if flip_slice(&mut r.0, &mut i).is_some() {
                    return true;
                }
            }
            let mut vals: Vec<K> = bb.sc.sc.claims.iter_mut().map(|c| c.value).collect();
            if flip_slice(&mut vals, &mut i).is_some() {
                for (c, v) in bb.sc.sc.claims.iter_mut().zip(vals.iter()) {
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

/// Verifier-owned evaluation request, e.g. the common point produced by a
/// Virtual Spartan multi-query reduction. Every prior uses this same q,row.
pub struct TwistRequest {
    pub q: Vec<K>,
    pub row: Vec<K>,
    pub priors: Vec<K>,
}

fn request_shape(request: &TwistRequest, params: &TwistStageParams) -> Result<(), String> {
    if params.d == 0 || params.a == 0 || params.a > RAM_A || params.a % params.d != 0 || params.n > 24 || params.p > 3
        || request.q.len() != 6 || request.row.len() != params.n || request.priors.len() != params.p + 1 {
        return Err("Twist caller-owned request geometry".into());
    }
    Ok(())
}

fn bind_request(tr: &mut Transcript, params: &TwistStageParams, request: &TwistRequest) {
    msumcheck::absorb_frame(tr, dom::TWIST, b"twist-caller-owned-query-v1",
        &[params.a as u64, params.d as u64, params.n as u64, params.p as u64], 0,
        &[request.q.as_slice(), request.row.as_slice(), request.priors.as_slice()].concat());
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
    /// Verifier-reconstructed address queries, to be discharged against
    /// arithmetic trace columns by address_bind, never assumed from witness.
    pub addresses: Vec<crate::address_bind::AddressQuery>,
}

/// Component bit table for sequence `addrs`, chunk i (j-high, chunk-low).
/// [DIET#9] bit-packed.
fn comp_bits(addrs: &[usize], i: usize, w: usize, n: usize) -> msumcheck::BitTab {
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

/// Deterministic committed auxiliaries, shared by C3 precommit and proving.
/// No challenge-dependent value or transcript is an input to this function.
pub fn build_twist_aux(
    trace: &TwistTrace,
    params: &TwistStageParams,
) -> Vec<(u32, msumcheck::BitTab)> {
    let w = params.a / params.d;
    let base = aux_code_base(params.regs);
    let mut aux = Vec::with_capacity((params.p + 1) * params.d + 1);
    for (s, seq) in trace
        .read_addrs
        .iter()
        .chain(std::iter::once(&trace.write_addrs))
        .enumerate()
    {
        for i in 0..params.d {
            aux.push((
                base + (s * params.d + i) as u32,
                comp_bits(seq, i, w, params.n),
            ));
        }
    }
    aux.push((params.inc_code, inc_bits(&trace.incs, params.n)));
    aux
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
    let entries: Vec<_> = ram_words.iter().copied().enumerate().filter(|&(_, w)| w != 0).collect();
    twist_stage_prove_inner(tr, trace, params, &entries, prior_codes, false, None)
}

/// Full-width initial-image interface. Initial entries use actual word
/// indices, and every emitted Î value is over the complete address cube.
pub fn twist_stage_prove_sparse(
    tr: &mut Transcript, trace: &TwistTrace, params: &TwistStageParams,
    entries: &[(usize, u64)], prior_codes: Vec<u32>,
) -> TwistStageOut {
    twist_stage_prove_inner(tr, trace, params, entries, prior_codes, true, None)
}

/// Run the same sparse I1/I2/I3 construction at the caller's actual point.
/// No fresh point replaces the request. Returned address, component and RAM0
/// obligations still require their owning consumers/common PCS.
pub fn twist_stage_prove_at(
    tr: &mut Transcript, trace: &TwistTrace, params: &TwistStageParams,
    entries: &[(usize, u64)], prior_codes: Vec<u32>, sparse_initial: bool,
    request: &TwistRequest,
) -> Result<TwistStageOut, String> {
    request_shape(request, params)?;
    if prior_codes.len() != params.p + 1 || trace.a != params.a || trace.n != params.n
        || trace.read_addrs.len() != params.p || trace.write_addrs.len() != 1 << params.n
        || trace.incs.len() != 1 << params.n || trace.read_addrs.iter().any(|r| r.len() != 1 << params.n) {
        return Err("Twist caller-owned trace geometry".into());
    }
    let mut out = twist_stage_prove_inner(tr, trace, params, entries, prior_codes,
        sparse_initial, Some(request));
    if out.proof.prior != request.priors {
        return Err("Twist caller-owned prior differs from reconstructed memory".into());
    }
    // These are verifier-owned INPUT claims being discharged. Re-emitting
    // them as PCS obligations would commit the supposedly virtual segments.
    out.claims.drain(..params.p + 1);
    Ok(out)
}

fn twist_stage_prove_inner(
    tr: &mut Transcript, trace: &TwistTrace, params: &TwistStageParams,
    ram_words: &[(usize, u64)], prior_codes: Vec<u32>, sparse_initial: bool,
    request: Option<&TwistRequest>,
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
    tr.absorb_bytes(dom::TWIST, b"Magnetar/Twist/F256/v2");
    if let Some(request) = request { bind_request(tr, params, request); }
    let q = request.map(|r| r.q.clone()).unwrap_or_else(|| challenge_vec(tr, dom::TWIST, 6));
    crate::c3::tmark("ram:presims");
    crate::c3::rmark_lite("ram:presims");
    let r_j = request.map(|r| r.row.clone()).unwrap_or_else(|| challenge_vec(tr, dom::TWIST, n));
    let wts = col_weights(&q);

    // priors: eq6-compressed value columns at (q, r_j) — one mosaic claim
    // each. Values come from a SPARSE forward simulation (never the dense
    // TwistTrace::history(), which materializes cells×cycles).
    let mut cells: std::collections::HashMap<usize, u64> = std::collections::HashMap::new();
    if params.regs {
        cells.insert(twist::REG_SP_INDEX, twist::REG_SP_WORD);
    } else {
        for &(k, wv) in ram_words {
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
    let mut i1 = Vec::with_capacity(p + 1);
    let mut ram0_iota = Vec::new();
    for k in 0..=p {
        let r_k = src_points[k][..a].to_vec();
        let r_jd = src_points[k][a..].to_vec();
        let g = g_table(n, &r_jd);
        let m0 = if params.regs {
            let mut e: K = K::ONE;
            for (t2, &rk) in r_k.iter().enumerate() {
                e = mul(
                    e,
                    add(add(1, rk), ((twist::REG_SP_INDEX >> t2) & 1) as u128),
                );
            }
            mul(e, compress(&wts, twist::REG_SP_WORD))
        } else if sparse_initial {
            let iota = iota0.eval(&r_k);
            absorb_fld(tr, dom::TWIST, iota);
            ram0_iota.push(iota);
            iota
        } else {
            let lw = params.log_words.min(a);
            let pt = r_k[..lw].to_vec();
            let mut iota: K = K::ZERO;
            for &(kw, word) in ram_words {
                if word == 0 {
                    continue;
                }
                iota = add(iota, mul(eqv(&pt, kw), compress(&wts, word)));
            }
            absorb_fld(tr, dom::TWIST, iota);
            ram0_iota.push(iota);
            let mut tail: K = K::ONE;
            for i in lw..a {
                tail = mul(tail, add(1, r_k[i]));
            }
            mul(tail, iota)
        };
        let claim = add(vs_values[k], m0);
        i1.push(sparse_i1(
            tr,
            dom::TWIST,
            a,
            d,
            n,
            &trace.write_addrs,
            &incw,
            &g,
            claim,
            &r_k,
        ));
    }

    // IncW bit decompositions (I3 then each I1): 64 absorbed bits + one
    // mosaic claim on the increment word table at [q ‖ pt_j].
    let mut incw_points: Vec<Vec<K>> = vec![i3.rho[a..].to_vec()];
    crate::c3::tmark("ram:i1i2i3");
    crate::c3::rmark_lite("ram:i1i2i3");
    for x in &i1 {
        incw_points.push(x.rho[a..].to_vec());
    }
    let mut incw_values: Vec<K> = vec![i3.claim(d + 1).unwrap()];
    for x in &i1 {
        incw_values.push(x.claim(d + 1).unwrap());
    }
    let mut incw_bits = Vec::with_capacity(incw_points.len());
    for (k, ptj) in incw_points.iter().enumerate() {
        let bits: Vec<K> = (0..64)
            .into_par_iter()
            .map(|c| {
                let col: Vec<K> = (0..t)
                    .map(|j| field(((trace.incs[j] >> c) & 1) as u128))
                    .collect();
                eval_mle(&col, ptj)
            })
            .collect();
        absorb_flds(tr, dom::TWIST, &bits);
        let chk: K = bits
            .iter()
            .zip(wts.iter())
            .fold(K::ZERO, |acc, (b, wt)| add(acc, mul(*wt, *b)));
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
        let packed: Vec<K> = trace.incs.iter().map(|&v| field(v as u128)).collect();
        let v = eval_mle(&packed, &fj);
        let bits: Vec<K> = (0..64)
            .into_par_iter()
            .map(|c| {
                let col: Vec<K> = (0..t)
                    .map(|j| field(((trace.incs[j] >> c) & 1) as u128))
                    .collect();
                eval_mle(&col, &fj)
            })
            .collect();
        absorb_fld(tr, dom::TWIST, v);
        absorb_flds(tr, dom::TWIST, &bits);
        fresh = Some((v, bits));
        fresh_pts = Some((fq, fj));
    }

    let mut onehot = Vec::with_capacity(p + 1);
    let mut nonempty = Vec::with_capacity(p + 1);
    let mut bitbind = Vec::with_capacity(p + 1);
    let mut addresses = Vec::with_capacity(p + 1);
    for s in 0..=p {
        // [scale-memory] ∆⋆/nonempty run on the ADDRESS SEQUENCE (sparse
        // drivers): the d × 2^(w+n) × 16 B materialized components — 6 GiB
        // at T=2^18 on the RAM stage, the 2^20 OOM point — are gone;
        // outputs byte-identical (onehot_nonempty_sparse_matches_materialized).
        crate::c3::tmark_seq("seq:comps", s);
        crate::c3::rmark_lite(&format!("seq:comps[{s}]"));
        let mut ohs = Vec::with_capacity(d);
        for c in 0..d {
            ohs.push(onehot_prove_at(tr, &seqs[s], c, w, n));
        }
        let mut nes = Vec::with_capacity(d);
        crate::c3::tmark_seq("seq:onehot", s);
        crate::c3::rmark_lite(&format!("seq:onehot[{s}]"));
        for c in 0..d {
            nes.push(nonempty_prove_at(tr, &seqs[s], c, w, n));
        }
        onehot.push(ohs);
        nonempty.push(nes);
        let rho = challenge_vec(tr, dom::TWIST, n);
        crate::c3::tmark_seq("seq:nonempty", s);
        crate::c3::rmark_lite(&format!("seq:nonempty[{s}]"));
        let bits: Vec<K> = (0..a)
            .into_par_iter()
            .map(|tt| {
                let col: Vec<K> = (0..t)
                    .map(|j| field(((seqs[s][j] >> tt) & 1) as u128))
                    .collect();
                eval_mle(&col, &rho)
            })
            .collect();
        absorb_flds(tr, dom::TWIST, &bits);
        let gamma = challenge_vec(tr, dom::TWIST, a);
        let claim: K = bits
            .iter()
            .zip(gamma.iter())
            .fold(K::ZERO, |acc, (v, g)| add(acc, mul(*v, *g)));
        let sc = sparse_bitbind(tr, dom::TWIST, a, d, n, &seqs[s], &gamma, claim, &rho);
        if let Some(port) = address_port(params, s) {
            addresses.push(crate::address_bind::AddressQuery {
                port, point: rho, bits: bits.clone(), gamma: gamma.clone(),
            });
        }
        bitbind.push(BitBindSp { sc, gamma, bits });
        crate::c3::tmark_seq("seq:bitbind", s);
        crate::c3::rmark_lite(&format!("seq:bitbind[{s}]"));
    }

    let proof = TwistStageProof {
        prior: prior.clone(),
        i2,
        i3,
        i1,
        ram0_iota,
        incw_bits,
        fresh,
        fresh_pts,
        onehot,
        nonempty,
        bitbind,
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
    let mut comp_reg = build_twist_aux(trace, params);
    let (inc_code, inc_table) = comp_reg.pop().expect("increment auxiliary");
    let mut push_comp_claim =
        |code: u32, chunk: &[K], pt_j: &[K], val: K, claims: &mut Vec<StageClaim>| {
            claims.push(StageClaim {
                code,
                point: [chunk.to_vec(), pt_j.to_vec()].concat(),
                value: val,
            });
        };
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
    for x in proof.i1.iter() {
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
    for (si, ohs) in proof.onehot.iter().enumerate() {
        for (ci, oh) in ohs.iter().enumerate() {
            let code = comp_reg[si * d + ci].0;
            let mut pt_r = oh.r.clone();
            pt_r.extend(oh.sc.rho.iter().copied());
            claims.push(StageClaim {
                code,
                point: pt_r,
                value: oh.sc.claim(0).unwrap(),
            });
            let mut pt_rp = oh.r_prime.clone();
            pt_rp.extend(oh.sc.rho.iter().copied());
            claims.push(StageClaim {
                code,
                point: pt_rp,
                value: oh.sc.claim(1).unwrap(),
            });
        }
    }
    for (si, nes) in proof.nonempty.iter().enumerate() {
        for (ci, ne) in nes.iter().enumerate() {
            let code = comp_reg[si * d + ci].0;
            claims.push(StageClaim {
                code,
                point: ne.rho.clone(),
                value: ne.claim(0).unwrap(),
            });
        }
    }
    for (si, bb) in proof.bitbind.iter().enumerate() {
        for i in 0..d {
            let chunk = &bb.sc.rho[i * w..(i + 1) * w];
            push_comp_claim(
                comp_reg[si * d + i].0,
                chunk,
                &bb.sc.rho[a..],
                bb.sc.claim(i).unwrap(),
                &mut claims,
            );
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
            .fold(K::ZERO, |acc, (b, wt)| add(acc, mul(*wt, *b)));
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
    }
    aux.extend(comp_reg);
    aux.push((inc_code, inc_table));
    TwistStageOut {
        proof,
        aux,
        claims,
        prior_codes,
        addresses,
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
    twist_stage_verify_queries(tr, params, prior_codes, proof, false).map(|v| v.0)
}

/// The caller must discharge every returned address query with address_bind.
/// sparse_initial selects the full-width RAM0 ABI, not the dense zero-tail ABI.
pub fn twist_stage_verify_queries(
    tr: &mut Transcript, params: &TwistStageParams, prior_codes: &[u32],
    proof: &TwistStageProof, sparse_initial: bool,
) -> Result<(Vec<StageClaim>, Vec<crate::address_bind::AddressQuery>), String> {
    twist_stage_verify_inner(tr, params, prior_codes, proof, sparse_initial, None)
}

pub fn twist_stage_verify_at(
    tr: &mut Transcript, params: &TwistStageParams, prior_codes: &[u32],
    proof: &TwistStageProof, sparse_initial: bool, request: &TwistRequest,
) -> Result<(Vec<StageClaim>, Vec<crate::address_bind::AddressQuery>), String> {
    request_shape(request, params)?;
    if proof.prior != request.priors {
        return Err("Twist proof does not answer caller-owned prior values".into());
    }
    let (mut residual, addresses) =
        twist_stage_verify_inner(tr, params, prior_codes, proof, sparse_initial, Some(request))?;
    residual.drain(..params.p + 1);
    Ok((residual, addresses))
}

fn twist_stage_verify_inner(
    tr: &mut Transcript, params: &TwistStageParams, prior_codes: &[u32],
    proof: &TwistStageProof, sparse_initial: bool, request: Option<&TwistRequest>,
) -> Result<(Vec<StageClaim>, Vec<crate::address_bind::AddressQuery>), String> {
    let _d0 = DRAW_COUNT.with(|c| c.replace(0));
    let (a, d, n, p) = (params.a, params.d, params.n, params.p);
    if d == 0 || a == 0 || a % d != 0 || a > RAM_A || n > 24 || p > 3 {
        return Err("unsupported Twist geometry".into());
    }
    validate_shape(proof, a, d, n, p)?;
    let w = a / d;
    if proof.prior.len() != p + 1 || proof.i2.len() != p || proof.i1.len() != p + 1 {
        return Err("identity proof count".into());
    }
    if prior_codes.len() != p + 1 {
        return Err("prior code count".into());
    }
    tr.absorb_bytes(dom::TWIST, b"Magnetar/Twist/F256/v2");
    if let Some(request) = request { bind_request(tr, params, request); }
    let q = request.map(|r| r.q.clone()).unwrap_or_else(|| challenge_vec(tr, dom::TWIST, 6));
    let r_j = request.map(|r| r.row.clone()).unwrap_or_else(|| challenge_vec(tr, dom::TWIST, n));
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
    for (k, x) in proof.i1.iter().enumerate() {
        let r_k = &src_points[k][..a];
        let r_jd = &src_points[k][a..];
        // G(j') = LT̂(j'-bits, r_jd) is ALREADY multilinear in its first
        // argument, so the MLE of the materialized g_table at the sumcheck
        // point is exactly lt_mle(point, r_jd) — O(n) closed form instead
        // of an O(2^n) table build + O(2^n) fold per discharger (the old
        // form was the dominant per-T verify term of this stage; the check
        // is IDENTICAL — see tests::g_table_closed_form_equivalence).
        let gclaim = x.claim(d)?;
        if gclaim != lt_mle(&x.rho[a..], r_jd) {
            return Err("I1 G claim ≠ closed form".into());
        }
        let vsv = if k < p {
            proof.i2[k].claim(d)?
        } else {
            proof.i3.claim(d)?
        };
        let m0 = if params.regs {
            let mut e: K = K::ONE;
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
            let lw = if sparse_initial { a } else { params.log_words.min(a) };
            let mut tail: K = K::ONE;
            for i in lw..a {
                tail = mul(tail, add(1, r_k[i]));
            }
            mul(tail, iota)
        };
        let inst = i1_inst_v(a, d, n, r_k, add(vsv, m0));
        let rho =
            sc_verify_bound(tr, dom::TWIST, &inst, &x.sc).map_err(|e| format!("I1[{k}]: {e}"))?;
        if rho != x.rho {
            return Err("I1 ρ* mismatch".into());
        }
    }
    if iota_seen != proof.ram0_iota.len() {
        return Err("Î message count mismatch".into());
    }
    let mut incw_points: Vec<Vec<K>> = vec![proof.i3.rho[a..].to_vec()];
    for x in &proof.i1 {
        incw_points.push(x.rho[a..].to_vec());
    }
    let incw_vals: Vec<K> = {
        let mut v = vec![proof.i3.claim(d + 1)?];
        for x in &proof.i1 {
            v.push(x.claim(d + 1)?);
        }
        v
    };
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
            .fold(K::ZERO, |acc, (b, wt)| add(acc, mul(*wt, *b)));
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
        let packed = bits
            .iter()
            .enumerate()
            .fold(K::ZERO, |a, (i, &b)| add(a, mul(field(1u128 << i), b)));
        if packed != *v {
            return Err("fresh packed encoding mismatch".into());
        }
    }
    if proof.onehot.len() != p + 1 || proof.nonempty.len() != p + 1 || proof.bitbind.len() != p + 1
    {
        return Err("sequence count mismatch".into());
    }
    let mut addresses = Vec::with_capacity(p + 1);
    for si in 0..=p {
        if proof.onehot[si].len() != d || proof.nonempty[si].len() != d {
            return Err("∆⋆/nonempty component count".into());
        }
        for oh in &proof.onehot[si] {
            onehot_verify(tr, w, n, oh).map_err(|e| format!("∆⋆[{si}]: {e}"))?;
        }
        for ne in &proof.nonempty[si] {
            nonempty_verify(tr, w, n, ne).map_err(|e| format!("nonempty[{si}]: {e}"))?;
        }
        let bb = &proof.bitbind[si];
        let rho = challenge_vec(tr, dom::TWIST, n);
        absorb_flds(tr, dom::TWIST, &bb.bits);
        let gamma = challenge_vec(tr, dom::TWIST, a);
        if gamma != bb.gamma {
            return Err("γ mismatch".into());
        }
        if bb.bits.len() != a {
            return Err("bit count mismatch".into());
        }
        let claim: K = bb
            .bits
            .iter()
            .zip(bb.gamma.iter())
            .fold(K::ZERO, |acc, (v, g)| add(acc, mul(*v, *g)));
        let inst = bitbind_inst_v(a, d, n, &rho, claim);
        let got = sc_verify_bound(tr, dom::TWIST, &inst, &bb.sc.sc)
            .map_err(|e| format!("bitbind[{si}]: {e}"))?;
        if got != bb.sc.rho {
            return Err("bitbind ρ* mismatch".into());
        }
        let wclaim = bb.sc.claim(d)?;
        let closed: K = got
            .iter()
            .zip(gamma.iter())
            .fold(K::ZERO, |acc, (r, g)| add(acc, mul(*r, *g)));
        if wclaim != closed {
            return Err("W claim ≠ Σ γ_t ρ*_t".into());
        }
        if let Some(port) = address_port(params, si) {
            addresses.push(crate::address_bind::AddressQuery {
                port, point: rho, bits: bb.bits.clone(), gamma: gamma.clone(),
            });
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
    for x in std::iter::once(&proof.i3).chain(proof.i1.iter()) {
        for i in 0..d {
            claims.push(StageClaim {
                code: comp_base + (p * d + i) as u32,
                point: [x.rho[i * w..(i + 1) * w].to_vec(), x.rho[a..].to_vec()].concat(),
                value: x.claim(i).unwrap(),
            });
        }
    }
    for (si, ohs) in proof.onehot.iter().enumerate() {
        for (ci, oh) in ohs.iter().enumerate() {
            let code = comp_base + (si * d + ci) as u32;
            let mut pt_r = oh.r.clone();
            pt_r.extend(oh.sc.rho.iter().copied());
            claims.push(StageClaim {
                code,
                point: pt_r,
                value: oh.sc.claim(0).unwrap(),
            });
            let mut pt_rp = oh.r_prime.clone();
            pt_rp.extend(oh.sc.rho.iter().copied());
            claims.push(StageClaim {
                code,
                point: pt_rp,
                value: oh.sc.claim(1).unwrap(),
            });
        }
    }
    for (si, nes) in proof.nonempty.iter().enumerate() {
        for (ci, ne) in nes.iter().enumerate() {
            claims.push(StageClaim {
                code: comp_base + (si * d + ci) as u32,
                point: ne.rho.clone(),
                value: ne.claim(0).unwrap(),
            });
        }
    }
    for (si, bb) in proof.bitbind.iter().enumerate() {
        for i in 0..d {
            claims.push(StageClaim {
                code: comp_base + (si * d + i) as u32,
                point: [
                    bb.sc.rho[i * w..(i + 1) * w].to_vec(),
                    bb.sc.rho[a..].to_vec(),
                ]
                .concat(),
                value: bb.sc.claim(i).unwrap(),
            });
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
            .fold(K::ZERO, |acc, (b, wt)| add(acc, mul(*wt, *b)));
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
    }
    Ok((claims, addresses))
}

fn address_port(params: &TwistStageParams, sequence: usize) -> Option<crate::address_bind::Port> {
    use crate::address_bind::Port;
    if params.regs {
        Some(if sequence < params.p { Port::RegisterRead(sequence) } else { Port::RegisterWrite })
    } else if params.a == RAM_A && params.d == RAM_D {
        Some(if sequence < params.p { Port::RamRead } else { Port::RamWrite })
    } else { None } // synthetic tape-scan is not an architectural memory port
}

/// An address-bit request at a verifier-owned cycle point. Components must
/// also undergo the stage's collision/nonempty checks against the same PCS.
pub struct AddressBitsRequest {
    pub sequence: usize,
    pub point: Vec<K>,
    pub bits: Vec<K>,
}

fn bind_address_request(
    tr: &mut Transcript, params: &TwistStageParams, request: &AddressBitsRequest,
) -> Result<(), String> {
    if params.d == 0 || params.a == 0 || params.a > RAM_A || params.a % params.d != 0 || params.n > 24 || params.p > 3
        || request.sequence > params.p || request.point.len() != params.n || request.bits.len() != params.a {
        return Err("Twist caller-owned address geometry".into());
    }
    msumcheck::absorb_frame(tr, dom::TWIST, b"twist-caller-owned-address-v1",
        &[params.a as u64, params.d as u64, params.n as u64, request.sequence as u64], 0,
        &[request.point.as_slice(), request.bits.as_slice()].concat());
    Ok(())
}

fn address_request_claims(params: &TwistStageParams, request: &AddressBitsRequest, proof: &BitBindSp)
    -> Result<(Vec<StageClaim>, crate::address_bind::AddressQuery), String>
{
    let w = params.a / params.d;
    let base = aux_code_base(params.regs) + (request.sequence * params.d) as u32;
    let claims = (0..params.d).map(|i| Ok(StageClaim { code: base + i as u32,
        point: [&proof.sc.rho[i*w..(i+1)*w], &proof.sc.rho[params.a..]].concat(),
        value: proof.sc.claim(i)?, })).collect::<Result<Vec<_>, String>>()?;
    let port = address_port(params, request.sequence).ok_or("nonarchitectural address request")?;
    Ok((claims, crate::address_bind::AddressQuery { port, point: request.point.clone(),
        bits: request.bits.clone(), gamma: proof.gamma.clone() }))
}

pub fn address_bits_prove_at(
    tr: &mut Transcript, trace: &TwistTrace, params: &TwistStageParams, request: &AddressBitsRequest,
) -> Result<(BitBindSp, Vec<StageClaim>, crate::address_bind::AddressQuery), String> {
    bind_address_request(tr, params, request)?;
    if trace.a != params.a || trace.n != params.n || trace.read_addrs.len() != params.p
        || trace.write_addrs.len() != 1 << params.n || trace.read_addrs.iter().any(|r| r.len() != 1 << params.n) {
        return Err("Twist caller-owned address trace geometry".into());
    }
    let seq = if request.sequence < params.p { &trace.read_addrs[request.sequence] } else { &trace.write_addrs };
    for bit in 0..params.a {
        let column: Vec<_> = seq.iter().map(|&address| field(((address >> bit) & 1) as u128)).collect();
        if eval_mle(&column, &request.point) != request.bits[bit] {
            return Err("Twist caller-owned address differs from selected component index".into());
        }
    }
    let gamma = challenge_vec(tr, dom::TWIST, params.a);
    let claim = request.bits.iter().zip(&gamma).fold(K::ZERO, |v, (&b, &g)| add(v, mul(b, g)));
    let sc = sparse_bitbind(tr, dom::TWIST, params.a, params.d, params.n, seq, &gamma, claim, &request.point);
    let proof = BitBindSp { sc, gamma, bits: request.bits.clone() };
    let (claims, query) = address_request_claims(params, request, &proof)?;
    Ok((proof, claims, query))
}

pub fn address_bits_verify_at(
    tr: &mut Transcript, params: &TwistStageParams, request: &AddressBitsRequest, proof: &BitBindSp,
) -> Result<(Vec<StageClaim>, crate::address_bind::AddressQuery), String> {
    bind_address_request(tr, params, request)?;
    if params.d == 0 || params.a % params.d != 0 || proof.bits != request.bits {
        return Err("Twist caller-owned address claim mismatch".into());
    }
    let gamma = challenge_vec(tr, dom::TWIST, params.a);
    if proof.gamma != gamma { return Err("Twist caller-owned address gamma".into()); }
    let claim = request.bits.iter().zip(&gamma).fold(K::ZERO, |v, (&b, &g)| add(v, mul(b, g)));
    let inst = bitbind_inst_v(params.a, params.d, params.n, &request.point, claim);
    let rho = sc_verify_bound(tr, dom::TWIST, &inst, &proof.sc.sc)?;
    if rho != proof.sc.rho { return Err("Twist caller-owned address sumcheck point".into()); }
    let closed = rho.iter().zip(&gamma).fold(K::ZERO, |s, (&r, &g)| add(s, mul(r, g)));
    if proof.sc.claim(params.d)? != closed { return Err("Twist caller-owned address public W factor".into()); }
    address_request_claims(params, request, proof)
}

fn fld256(b: &mut Vec<u8>, v: K) {
    put_field256(b, fk256(v));
}

fn flds256(b: &mut Vec<u8>, vs: &[K]) {
    for &v in vs {
        fld256(b, v);
    }
}

pub(crate) fn get_sc(mut sr: &mut SectionReader) -> Result<BoundSc, String> {
    let rd_k = |f: &F256| -> Result<K, String> { Ok(*f) };
    let nr = read_count(&mut sr)?;
    if nr > 64 {
        return Err("sumcheck round limit".into());
    }
    let mut rounds = Vec::with_capacity(nr);
    for _ in 0..nr {
        let m = read_count(&mut sr)?;
        if m == 0 || m > 9 {
            return Err("sumcheck coefficient count".into());
        }
        let fs = sr.fields256(m).map_err(|e| e.to_string())?;
        let mut msg = Vec::with_capacity(m);
        for x in &fs {
            msg.push(rd_k(x)?);
        }
        rounds.push(RoundMsg(msg));
    }
    let nc = read_count(&mut sr)?;
    let mut claims = Vec::with_capacity(nc);
    for _ in 0..nc {
        let id = read_count(&mut sr)?;
        let v = rd_k(&sr.field256().map_err(|e| e.to_string())?)?;
        if claims.last().is_some_and(|c: &TableClaim| c.id >= id) {
            return Err("noncanonical claim order".into());
        }
        claims.push(TableClaim { id, value: v });
    }
    let nrho = read_count(&mut sr)?;
    if nrho != nr {
        return Err("sumcheck point/round dimensions".into());
    }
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
    if sr.u32().map_err(|e| e.to_string())? != 2 {
        return Err("Twist F256 codec version".into());
    }
    let rd_k = |sr: &mut SectionReader, n: usize| -> Result<Vec<K>, String> {
        let fs = sr.fields256(n).map_err(|e| e.to_string())?;
        let mut out = Vec::with_capacity(n);
        for x in fs.iter() {
            out.push(*x);
        }
        Ok(out)
    };
    let q = rd_k(&mut sr, 6)?;
    let nj = read_count(&mut sr)?;
    let r_j = rd_k(&mut sr, nj)?;
    let np = read_count(&mut sr)?;
    let prior = rd_k(&mut sr, np)?;
    let n2 = read_count(&mut sr)?;
    let mut i2 = Vec::with_capacity(n2);
    for _ in 0..n2 {
        i2.push(get_sc(&mut sr)?);
    }
    let i3 = get_sc(&mut sr)?;
    let n1 = read_count(&mut sr)?;
    let mut i1 = Vec::with_capacity(n1);
    for _ in 0..n1 {
        i1.push(get_sc(&mut sr)?);
    }
    let ni = read_count(&mut sr)?;
    let ram0_iota = rd_k(&mut sr, ni)?;
    let nb = read_count(&mut sr)?;
    let mut incw_bits = Vec::with_capacity(nb);
    for _ in 0..nb {
        let m = read_count(&mut sr)?;
        incw_bits.push(rd_k(&mut sr, m)?);
    }
    let fresh_flag = sr.u32().map_err(|e| e.to_string())?;
    if fresh_flag > 1 {
        return Err("noncanonical fresh flag".into());
    }
    let (fresh, fresh_pts) = if fresh_flag == 1 {
        let fq = rd_k(&mut sr, 6)?;
        let nj2 = read_count(&mut sr)?;
        let fj = rd_k(&mut sr, nj2)?;
        let v = sr.field256().map_err(|e| e.to_string())?;
        let bits = rd_k(&mut sr, 64)?;
        (Some((v, bits)), Some((fq, fj)))
    } else {
        (None, None)
    };
    let noh = read_count(&mut sr)?;
    let mut onehot = Vec::with_capacity(noh);
    for _ in 0..noh {
        let m = read_count(&mut sr)?;
        let mut ohs = Vec::with_capacity(m);
        for _ in 0..m {
            let nr = read_count(&mut sr)?;
            let r = rd_k(&mut sr, nr)?;
            let r_prime = rd_k(&mut sr, nr)?;
            let big_c = sr.field256().map_err(|e| e.to_string())?;
            let sc = get_sc(&mut sr)?;
            ohs.push(OnehotSc {
                sc,
                r,
                r_prime,
                big_c,
            });
        }
        onehot.push(ohs);
    }
    let nn = read_count(&mut sr)?;
    let mut nonempty = Vec::with_capacity(nn);
    for _ in 0..nn {
        let m = read_count(&mut sr)?;
        let mut nes = Vec::with_capacity(m);
        for _ in 0..m {
            nes.push(get_sc(&mut sr)?);
        }
        nonempty.push(nes);
    }
    let nbb = read_count(&mut sr)?;
    let mut bitbind = Vec::with_capacity(nbb);
    for _ in 0..nbb {
        let ng = read_count(&mut sr)?;
        let gamma = rd_k(&mut sr, ng)?;
        let m = read_count(&mut sr)?;
        let bits = rd_k(&mut sr, m)?;
        let sc = get_sc(&mut sr)?;
        bitbind.push(BitBindSp { sc, gamma, bits });
    }
    if !sr.done() {
        return Err("trailing bytes in twist stage section".into());
    }
    let proof = TwistStageProof {
        prior,
        i2,
        i3,
        i1,
        ram0_iota,
        incw_bits,
        fresh,
        fresh_pts,
        onehot,
        nonempty,
        bitbind,
        q,
        r_j,
    };
    let p = proof
        .prior
        .len()
        .checked_sub(1)
        .ok_or("empty prior inventory")?;
    let a = proof
        .bitbind
        .first()
        .ok_or("missing bit binding")?
        .gamma
        .len();
    let d = proof.onehot.first().ok_or("missing one-hot proof")?.len();
    if d == 0 || a == 0 || a % d != 0 || a > RAM_A || proof.r_j.len() > 24 || p > 3 {
        return Err("unsupported Twist geometry".into());
    }
    validate_shape(&proof, a, d, proof.r_j.len(), p)?;
    Ok(proof)
}

pub fn twist_stage_to_bytes(p: &TwistStageProof) -> Vec<u8> {
    let mut b = Vec::new();
    put_u32(&mut b, 2);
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
    put_u32(&mut b, p.i1.len() as u32);
    for x in &p.i1 {
        put_sc(&mut b, x);
    }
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
    put_u32(&mut b, p.onehot.len() as u32);
    for ohs in &p.onehot {
        put_u32(&mut b, ohs.len() as u32);
        for oh in ohs {
            put_u32(&mut b, oh.r.len() as u32);
            flds256(&mut b, &oh.r);
            flds256(&mut b, &oh.r_prime);
            fld256(&mut b, oh.big_c);
            put_sc(&mut b, &oh.sc);
        }
    }
    put_u32(&mut b, p.nonempty.len() as u32);
    for nes in &p.nonempty {
        put_u32(&mut b, nes.len() as u32);
        for ne in nes {
            put_sc(&mut b, ne);
        }
    }
    put_u32(&mut b, p.bitbind.len() as u32);
    for bb in &p.bitbind {
        put_u32(&mut b, bb.gamma.len() as u32);
        flds256(&mut b, &bb.gamma);
        put_u32(&mut b, bb.bits.len() as u32);
        flds256(&mut b, &bb.bits);
        put_sc(&mut b, &bb.sc);
    }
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

fn read_count(sr: &mut SectionReader) -> Result<usize, String> {
    let n = sr.u32().map_err(|e| e.to_string())? as usize;
    if n > (sr.buf.len() - sr.pos) / 4 {
        return Err("count exceeds section bytes".into());
    }
    Ok(n)
}

fn validate_shape(
    pf: &TwistStageProof,
    a: usize,
    d: usize,
    n: usize,
    p: usize,
) -> Result<(), String> {
    let bound = |b: &BoundSc, nr: usize| b.rho.len() == nr && b.sc.rounds.len() == nr;
    if pf.q.len() != 6
        || pf.r_j.len() != n
        || pf.prior.len() != p + 1
        || pf.i2.len() != p
        || pf.i1.len() != p + 1
        || !bound(&pf.i3, a + n)
        || pf.i2.iter().chain(&pf.i1).any(|b| !bound(b, a + n))
        || pf.onehot.len() != p + 1
        || pf.nonempty.len() != p + 1
        || pf.bitbind.len() != p + 1
        || pf.incw_bits.len() != p + 2
        || pf.incw_bits.iter().any(|b| b.len() != 64)
    {
        return Err("Twist proof dimensions".into());
    }
    for s in 0..=p {
        if pf.onehot[s].len() != d
            || pf.nonempty[s].len() != d
            || pf.onehot[s]
                .iter()
                .any(|b| b.r.len() != a / d || b.r_prime.len() != a / d || !bound(&b.sc, n))
            || pf.nonempty[s].iter().any(|b| !bound(b, a / d + n))
            || pf.bitbind[s].bits.len() != a
            || pf.bitbind[s].gamma.len() != a
            || !bound(&pf.bitbind[s].sc, a + n)
        {
            return Err("Twist component dimensions".into());
        }
    }
    match (&pf.fresh, &pf.fresh_pts) {
        (None, None) => {}
        (Some((_, b)), Some((q, j))) if b.len() == 64 && q.len() == 6 && j.len() == n => {}
        _ => return Err("Twist fresh dimensions".into()),
    }
    Ok(())
}
