//! STEP D: the MosaicPCS argument binding the Virtual-Spartan segment
//! claims to ONE commitment cm_G of the packed witness.
//!
//! Geometry: the committed G is the mosaic of the witness segments over the
//! full (instances x columns) bit cube. Component i = marith segment i's
//! sub-table, bits indexed `j = col + (u << log_len_i)` (instance-major);
//! its MLE at the LSB-first point `[rcol, rinst]` is exactly the VS claim
//! value v_seg[i] (VS computes eq(rinst,·)-fold of the segment rows then
//! evaluates at rcol). The mosaic layout is a deterministic function of
//! (a_rom, log_t): component log-len = log_q + segment alloc, l via
//! [`mosaic_layout_for`]; both sides derive it identically.
//!
//! Transcript order (statement absorbed before any challenge, both sides):
//!   dom::PCS <- cm_G; dom::MOSAIC <- (i, r_i, v_i) per claim;
//!   then mosaic::prove_batch -> ringswitch -> ONE evalarg open.

use crate::wire::{put_field256, put_fields256, put_u32, SectionReader};
use mfield::tower256::F256;
use mfield::K;
use mhash::dom;
use mhash::transcript::Transcript;
use mpcs::commit::LigeritoParams;
use mpcs::evalarg::{verify as lig_verify, LigeritoProof, LigeritoProver};
use mpcs::mosaic::{
    build_g, prove_batch as mosaic_prove_batch, prove_batch_packed as mosaic_prove_batch_packed,
    verify_batch as mosaic_verify_batch, BatchOutput,
    MosaicLayout,
};
use mpcs::params::params_for_log_len;
use mpcs::ringswitch::{
    check_ringswitch, prove_ringswitch_with_eval, prove_ringswitch_with_eval_packed,
    RingSwitchProof, PACK_VARS,
};
use mpoly::PolyId;

/// The deterministic mosaic layout for (a_rom, log_t, log_l2?): one
/// component per REAL marith segment subcube (log_len = log_q + subcube
/// log_len; registry v2: pinned segments are one alloc-wide subcube,
/// unpinned segments decompose exactly), plus the tape aux components when
/// `log_l2` is given. l = the smallest l >= log_q + log_cols at which the
/// greedy suffix assignment fits.
/// Returns (layout, component codes (SegId codes then AUX codes >= 100), l).
pub fn mosaic_layout_for(
    a_rom: u32,
    log_t: u32,
    extra: &[(u32, usize)], // (component code, log_len) after segments
) -> Result<(MosaicLayout, Vec<u32>, usize), String> {
    let layout = marith::layout::Layout::new(a_rom, 30, log_t);
    let base_l = log_t as usize + layout.log_total_cols() as usize;
    let scs = layout.seg_subcubes();
    let mut comp_lens: Vec<usize> = scs
        .iter()
        .map(|sc| log_t as usize + sc.log_len as usize)
        .collect();
    let mut codes: Vec<u32> = scs.iter().map(|sc| sc.id.unwrap().code()).collect();
    for (code, len) in extra {
        comp_lens.push(*len);
        codes.push(*code);
    }
    let mut l = base_l;
    // Fresh-ELF battery: the AUX_OHF component is lt + a_rom wide, which can
    // EXCEED base_l (log_t + log_total_cols) for a_rom past the manifest
    // workloads (a_rom=15, log_t=6: OHF 21 > base 19) — start the search at
    // the largest component so the first feasible l is found (the layout
    // stays a deterministic function of (a_rom, log_t, extra)).
    if let Some(&mx) = comp_lens.iter().max() {
        l = l.max(mx);
    }
    let l0 = l;
    loop {
        if let Ok(ml) = MosaicLayout::with_log_len(&comp_lens, l) {
            return Ok((ml, codes, l));
        }
        if l >= l0 + 2 || l >= 62 {
            return Err(format!(
                "mosaic layout does not close for a_rom={a_rom} log_t={log_t} at l={l}"
            ));
        }
        l += 1;
    }
}

/// Segment-component table log-lens (log_t + subcube log_len), registry
/// order — the verifier-side counterpart of g_components' lengths.
fn seg_comp_lens(a_rom: u32, log_t: u32) -> Vec<usize> {
    let layout = marith::layout::Layout::new(a_rom, 30, log_t);
    layout
        .seg_subcubes()
        .iter()
        .map(|sc| log_t as usize + sc.log_len as usize)
        .collect()
}

/// A mosaic `extra` table's bytes. [w3-ohf] Usually a materialized byte
/// table; the one-hot fetch factor arrives as its SPARSE support (t
/// entries — see memstages::build_ohf_support) so the dense t·2^{a_rom}
/// table is never allocated: the G block is filled by scatter (values
/// identical to a copy of build_ohf's output — pinned by c3 tests).
pub enum ExtraTab {
    Bytes(Vec<u8>),
    /// [scale-memory DIET#9] bit-packed 0/1 table (same logical table as
    /// `Bytes`, one bit per entry — the aux comps were 8 GiB as bytes at
    /// fib e21).
    Packed(msumcheck::BitTab),
    /// 1 at each support index, 0 elsewhere; `log_len` = log2 of the
    /// implied table length (the component's committed geometry).
    Ohf { sup: Vec<u64>, log_len: usize },
}

impl ExtraTab {
    /// log2 of the implied table length (the extra-lens entry).
    pub fn log_len(&self) -> usize {
        match self {
            ExtraTab::Bytes(b) => b.len().trailing_zeros() as usize,
            ExtraTab::Packed(t) => t.bits.trailing_zeros() as usize,
            ExtraTab::Ohf { log_len, .. } => *log_len,
        }
    }
}

/// Pack the per-segment witness bit tables from the marith trace, plus the
/// tape aux bit tables when given. One component per segment subcube
/// (registry v2): subcube columns `[start, start+2^k)`; intra-segment
/// padding bits (pinned segments only) are zero in the trace rows.
/// The `extra` tables are MOVED into the components (no clone).
/// [scale-memory] Fused g_components + build_g: places the per-subcube
/// witness bits and the (moved-in) extra tables DIRECTLY into the ONE
/// packed G allocation (Vec<K>, 128 bits per element — the byte-per-bit
/// form was 8x this, 2 GiB at T=2^18 / 8 GiB at T=2^20). The packing is
/// exactly `pack_bits` of the old byte table (LSB-first within each word),
/// so the committed table and every downstream byte are unchanged; the
/// packed table doubles as the Ligerito prover's `t` (no separate p_g).
pub fn build_g_direct(
    w_bits: &mspartan::WitnessBits,
    a_rom: u32,
    log_t: u32,
    mut extra: Vec<(u32, ExtraTab)>,
    ml: &mpcs::mosaic::MosaicLayout,
) -> Result<(Vec<K>, Vec<u32>), String> {
    let layout = marith::layout::Layout::new(a_rom, 30, log_t);
    let q = 1usize << log_t;
    if w_bits.rows() != q {
        return Err(format!(
            "trace has {} rows, expected q = 2^{log_t}",
            w_bits.rows()
        ));
    }
    let l = ml.l();
    assert!(l >= 7, "packed G needs at least one K word");
    let scs = layout.seg_subcubes();
    if ml.n_components() != scs.len() + extra.len() {
        return Err(format!(
            "mosaic has {} components for {} subcubes + {} extras",
            ml.n_components(),
            scs.len(),
            extra.len()
        ));
    }
    let mut g = vec![K::ZERO; 1usize << (l - 7)];
    // Disjoint bit positions (each index belongs to one component; OR is
    // idempotent regardless) — set-only writes, LSB-first within the word.
    let mut set = |g: &mut [K], i: usize| {
        g[i >> 7].0 |= 1u128 << (i & 127);
    };
    let mut codes: Vec<u32> = Vec::with_capacity(scs.len() + extra.len());
    for (ci, sc) in scs.iter().enumerate() {
        let log_len = sc.log_len as usize;
        let base = sc.start as usize;
        if w_bits.w_vars() < base + (1usize << log_len) {
            return Err("trace row narrower than segment subcube".into());
        }
        debug_assert_eq!(ml.log_len(ci), log_t as usize + log_len);
        let start = ml.block_start(ci);
        for u in 0..q {
            for i in 0..(1usize << log_len) {
                if w_bits.bit(u, base + i) == 1 {
                    set(&mut g, start + (u << log_len) + i);
                }
            }
        }
        codes.push(sc.id.unwrap().code());
    }
    for (ci, (code, b)) in extra.drain(..).enumerate() {
        let start = ml.block_start(scs.len() + ci);
        debug_assert_eq!(ml.log_len(scs.len() + ci), b.log_len());
        match b {
            ExtraTab::Bytes(b) => {
                if !b.len().is_power_of_two() || b.len() < 2 {
                    return Err(format!("extra table {code} len {} not pow2", b.len()));
                }
                for (i, &byte) in b.iter().enumerate() {
                    if byte & 1 == 1 {
                        set(&mut g, start + i);
                    }
                }
            }
            ExtraTab::Packed(t) => {
                if !t.bits.is_power_of_two() || t.bits < 2 {
                    return Err(format!("extra table {code} bits {} not pow2", t.bits));
                }
                for i in 0..t.bits {
                    if t.bit(i) {
                        set(&mut g, start + i);
                    }
                }
            }
            ExtraTab::Ohf { sup, log_len } => {
                let n = 1usize << log_len;
                // block is zeroed already; scatter the t ones (packed: set-only
                // writes, LSB-first within the word — same bits as the dense form)
                for i in &sup {
                    if *i as usize >= n {
                        return Err(format!(
                            "extra table {code} support {i} out of range (len 2^{log_len})"
                        ));
                    }
                    set(&mut g, start + *i as usize);
                }
            }
        }
        codes.push(code);
    }
    Ok((g, codes))
}

/// [DIET-A scale-2-22-green] Staged G assembly: the SAME packed table
/// `build_g_direct` produces, materialized in ASCENDING BLOCK ORDER so the
/// resident prefix grows monotonically and every source dies as soon as its
/// blocks are placed (each extra is one block; the packed witness is only
/// BORROWED — the caller drops it when this returns, after its last subcube
/// block is placed). `build_g_direct`'s shape (zero-fill the full G while
/// the witness AND every extra table are still live) is W + extras + G =
/// ~4 + ~4.25 + 8 GiB at T=2^22 — over the 16 GiB Beelink cgroup before
/// the commit leg even starts; the staged peak is G + the largest unplaced
/// source (~12.5 GiB at 2^22). Bit placement is the same set-only
/// LSB-first write, so the table bytes and codes are identical (pinned by
/// staged_g_matches_build_g_direct).
pub fn staged_g_build(
    a_rom: u32,
    log_t: u32,
    lens: Vec<(u32, usize)>,
    w_bits: &mspartan::WitnessBits,
    extra: Vec<(u32, ExtraTab)>,
) -> Result<(Vec<K>, Vec<u32>), String> {
    let (ml, codes, l) = mosaic_layout_for(a_rom, log_t, &lens)?;
    let q = 1usize << log_t;
    if w_bits.rows() != q {
        return Err(format!(
            "trace has {} rows, expected q = 2^{log_t}",
            w_bits.rows()
        ));
    }
    let layout = marith::layout::Layout::new(a_rom, 30, log_t);
    let scs = layout.seg_subcubes();
    if ml.n_components() != scs.len() + extra.len() {
        return Err(format!(
            "mosaic has {} components for {} subcubes + {} extras",
            ml.n_components(),
            scs.len(),
            extra.len()
        ));
    }
    assert!(l >= 7, "packed G needs at least one K word");
    // Blocks sorted by start bit: the table Vec grows by resize ONLY (the
    // touched prefix is the resident set), gaps stay zero.
    let mut blocks: Vec<(usize, usize, usize)> = (0..ml.n_components())
        .map(|i| (ml.block_start(i), ml.log_len(i), i))
        .collect();
    blocks.sort_unstable();
    let total_words = 1usize << (l - 7);
    let mut g: Vec<K> = Vec::with_capacity(total_words);
    let mut slots: Vec<Option<ExtraTab>> = extra.into_iter().map(|(_, t)| Some(t)).collect();
    // set-only bit write, LSB-first within the word (same as build_g_direct)
    let mut set = |g: &mut [K], i: usize| {
        g[i >> 7].0 |= 1u128 << (i & 127);
    };
    for (start, log_len, comp) in blocks {
        let end_word = (start + (1usize << log_len)).div_ceil(128);
        if g.len() < end_word {
            g.resize(end_word, K::ZERO);
        }
        if comp < scs.len() {
            let sc = &scs[comp];
            let seg_log = sc.log_len as usize;
            let base = sc.start as usize;
            if w_bits.w_vars() < base + (1usize << seg_log) {
                return Err("trace row narrower than segment subcube".into());
            }
            debug_assert_eq!(log_len, log_t as usize + seg_log);
            for u in 0..q {
                for i in 0..(1usize << seg_log) {
                    if w_bits.bit(u, base + i) == 1 {
                        set(&mut g, start + (u << seg_log) + i);
                    }
                }
            }
        } else {
            let tab = slots[comp - scs.len()]
                .take()
                .expect("each extra block placed exactly once");
            match tab {
                ExtraTab::Bytes(b) => {
                    for (i, &byte) in b.iter().enumerate() {
                        if byte & 1 == 1 {
                            set(&mut g, start + i);
                        }
                    }
                }
                ExtraTab::Packed(t) => {
                    for i in 0..t.bits {
                        if t.bit(i) {
                            set(&mut g, start + i);
                        }
                    }
                }
                ExtraTab::Ohf {
                    sup,
                    log_len: ohf_log,
                } => {
                    let n = 1usize << ohf_log;
                    for i in &sup {
                        if *i as usize >= n {
                            return Err(format!(
                                "extra table support {i} out of range (len 2^{ohf_log})"
                            ));
                        }
                        set(&mut g, start + *i as usize);
                    }
                }
            }
        }
    }
    if g.len() < total_words {
        g.resize(total_words, K::ZERO);
    }
    debug_assert_eq!(g.len(), total_words);
    Ok((g, codes))
}

pub fn g_components(
    w_bits: &[Vec<u8>],
    a_rom: u32,
    log_t: u32,
    mut extra: Vec<(u32, ExtraTab)>,
) -> Result<(Vec<Vec<u8>>, Vec<u32>), String> {
    let layout = marith::layout::Layout::new(a_rom, 30, log_t);
    let q = 1usize << log_t;
    if w_bits.len() != q {
        return Err(format!(
            "trace has {} rows, expected q = 2^{log_t}",
            w_bits.len()
        ));
    }
    let scs = layout.seg_subcubes();
    let mut comps = Vec::with_capacity(scs.len() + extra.len());
    for sc in &scs {
        let log_len = sc.log_len as usize;
        let base = sc.start as usize;
        let mut bits = vec![0u8; q << log_len];
        for (u, row) in w_bits.iter().enumerate() {
            if row.len() < base + (1usize << log_len) {
                return Err("trace row narrower than segment subcube".into());
            }
            bits[u << log_len..(u + 1) << log_len]
                .copy_from_slice(&row[base..base + (1usize << log_len)]);
        }
        comps.push(bits);
    }
    let mut codes: Vec<u32> = scs.iter().map(|sc| sc.id.unwrap().code()).collect();
    for (code, b) in extra.drain(..) {
        let tab = match b {
            ExtraTab::Bytes(b) => {
                if !b.len().is_power_of_two() || b.len() < 2 {
                    return Err(format!("extra table {code} len {} not pow2", b.len()));
                }
                b
            }
            ExtraTab::Packed(t) => t.to_bytes(),
            ExtraTab::Ohf { sup, log_len } => {
                let mut bytes = vec![0u8; 1usize << log_len];
                for i in &sup {
                    if *i as usize >= bytes.len() {
                        return Err(format!(
                            "extra table {code} support {i} out of range (len 2^{log_len})"
                        ));
                    }
                    bytes[*i as usize] = 1;
                }
                bytes
            }
        };
        comps.push(tab);
        codes.push(code);
    }
    Ok((comps, codes))
}

/// Canonical claim order (deterministic across prover/verifier): sort by
/// component, then point/value bytes.
fn canonicalize(claims: &mut Vec<(usize, Vec<F256>, F256)>) {
    claims.sort_by(|a, b| {
        let ka = (a.0, a.1.iter().map(|k| k.canonical_bytes()).collect::<Vec<_>>(), a.2.canonical_bytes());
        let kb = (b.0, b.1.iter().map(|k| k.canonical_bytes()).collect::<Vec<_>>(), b.2.canonical_bytes());
        ka.cmp(&kb)
    });
}

/// 128 bits per K element, LSB-first (matches mpcs::ringswitch::pack_bits).
fn pack_bits(bits: &[u8]) -> Vec<K> {
    assert_eq!(bits.len() % 128, 0);
    bits.chunks_exact(128)
        .map(|c| {
            let mut v = 0u128;
            for (j, &b) in c.iter().enumerate() {
                if b & 1 == 1 {
                    v |= 1u128 << j;
                }
            }
            K(v)
        })
        .collect()
}

fn unpack_bits(packed: &[K], n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        out.push(((packed[i / 128].0 >> (i % 128)) & 1) as u8);
    }
    out
}

/// Convert the VS VirtualClaims (point = [rinst, rcol_local], emitted in
/// SegmentLayout order) into mosaic component claims (i, r_i = [rcol,
/// rinst], v_i) LSB-first. VS emits one claim per non-padding subcube in
/// layout order, which is exactly the component order (both derive from
/// `Layout::seg_subcubes`), so claim j maps to component j, cross-checked
/// by (segment code, point length) with a monotone cursor.
pub fn vs_claims_to_components(
    codes: &[u32],
    comp_lens: &[usize],
    log_t: u32,
    claims: &[mpoly::VirtualClaim],
) -> Result<Vec<(usize, Vec<F256>, F256)>, String> {
    if claims.len() > codes.len() {
        return Err(format!(
            "{} VS claims for {} components",
            claims.len(),
            codes.len()
        ));
    }
    let s = log_t as usize;
    let mut out = Vec::with_capacity(claims.len());
    let mut next = 0usize;
    for c in claims {
        let code = match c.poly {
            PolyId::Segment(c) => c,
            other => return Err(format!("not a segment claim: {other:?}")),
        };
        let k = c.point.len() - s; // local column vars
        let i = codes[next..]
            .iter()
            .zip(comp_lens[next..].iter())
            .position(|(&cc, &cl)| cc == code && cl == s + k)
            .map(|p| next + p)
            .ok_or_else(|| format!("no component for segment code {code} with log_len {k}"))?;
        let rinst = &c.point[..s];
        let rcol = &c.point[s..];
        let mut r = Vec::with_capacity(c.point.len());
        r.extend_from_slice(rcol);
        r.extend_from_slice(rinst);
        out.push((i, r, c.value));
        next = i + 1;
    }
    Ok(out)
}

/// Map one stage claim (code, point over the component's own cube) to its
/// component by (code, point length). Stage consumers claim whole PINNED
/// segments (unique code, single subcube) or aux vectors (codes >= 100).
fn stage_claim_to_component(
    codes: &[u32],
    comp_lens: &[usize],
    code: u32,
    pt_len: usize,
) -> Result<usize, String> {
    codes
        .iter()
        .zip(comp_lens.iter())
        .position(|(&cc, &cl)| cc == code && cl == pt_len)
        .ok_or_else(|| format!("stage claim on unknown component {code} (pt len {pt_len})"))
}

pub struct PcsProof {
    pub cm_g: [u8; 32],
    pub batch: BatchOutput,
    pub rs: RingSwitchProof,
    pub lig: LigeritoProof,
}

/// Prover side. `ts` must be the SAME transcript object the VS stage used
/// (stage order binding); the statement (cm_G + claims) is absorbed here.
/// The `extra` mosaic tables are MOVED in (callers keep only their lengths).
/// [scale-memory] the witness is MOVED in (by value) and DROPPED right after
/// `build_g_direct` — its packed bits are 2^(log_t + log_w_vars)/8 bytes
/// (1 GiB at T=2^20, w_vars=2^13) that the commit/open leg no longer holds.
/// The bits are placed from the packed words exactly as before, so every
/// downstream byte is unchanged.
pub fn prove_pcs(
    w_bits: mspartan::WitnessBits,
    a_rom: u32,
    log_t: u32,
    extra: Vec<(u32, ExtraTab)>,
    vs_claims: &[mpoly::VirtualClaim],
    stage_claims: &[(u32, Vec<F256>, F256)],
    ts: &mut Transcript,
) -> Result<PcsProof, String> {
    let lens: Vec<(u32, usize)> = extra
        .iter()
        .map(|(c, b)| (*c, b.log_len()))
        .collect();
    let (ml, codes2, l) = mosaic_layout_for(a_rom, log_t, &lens)?;
    // [scale-memory] g IS the packed committed table (128 bits/K — the old
    // byte-per-bit table was 8x this): the commit input, the batch's and
    // ringswitch's read source, and the Ligerito prover's `t` — one
    // allocation end to end instead of byte-table + p_g + chop copies.
    let (g, codes) = build_g_direct(&w_bits, a_rom, log_t, extra, &ml)?;
    // [scale-memory] the packed witness is dead once G is built: free it
    // before the commit leg (1 GiB at T=2^20) instead of holding it through
    // commit + batch + ringswitch + open like the old borrow did.
    drop(w_bits);
    prove_pcs_with_g(ml, codes, l, codes2, g, log_t, vs_claims, stage_claims, ts)
}

/// [DIET-A scale-2-22-green] staged-G entry: the caller pre-assembled the
/// packed table with [`staged_g_build`] (sources placed and freed in
/// ascending block order — the W + extras + full-G co-liveness that
/// `build_g_direct` implies is ~16.5 GiB at T=2^22, over the 16 GiB
/// Beelink cgroup). Same core, same transcript, byte-identical proofs
/// (pinned by staged_g_matches_build_g_direct and the byteid battery).
pub fn prove_pcs_staged(
    g: Vec<K>,
    codes: Vec<u32>,
    lens: Vec<(u32, usize)>,
    a_rom: u32,
    log_t: u32,
    vs_claims: &[mpoly::VirtualClaim],
    stage_claims: &[(u32, Vec<F256>, F256)],
    ts: &mut Transcript,
) -> Result<PcsProof, String> {
    let (ml, codes2, l) = mosaic_layout_for(a_rom, log_t, &lens)?;
    if codes != codes2 || g.len() != 1usize << (l - 7) {
        return Err(format!(
            "staged G ({} words, {} codes) disagrees with the mosaic layout ({} words)",
            g.len(),
            codes.len(),
            1usize << (l - 7)
        ));
    }
    prove_pcs_with_g(ml, codes, l, codes2, g, log_t, vs_claims, stage_claims, ts)
}

/// Shared core of [`prove_pcs`] and [`prove_pcs_staged`]: everything from
/// the claim mapping down to the Ligerito open, over a FINISHED packed G.
fn prove_pcs_with_g(
    ml: MosaicLayout,
    codes: Vec<u32>,
    l: usize,
    codes2: Vec<u32>,
    g: Vec<K>,
    log_t: u32,
    vs_claims: &[mpoly::VirtualClaim],
    stage_claims: &[(u32, Vec<F256>, F256)],
    ts: &mut Transcript,
) -> Result<PcsProof, String> {
    debug_assert_eq!(codes, codes2);
    let comp_lens: Vec<usize> = (0..ml.n_components()).map(|i| ml.log_len(i)).collect();
    if std::env::var("MAGNETAR_MOSAIC_DEBUG").is_ok() {
        // [scale-memory] debug-only byte views (unpacked from the packed G);
        // duplicate (code, rlen) pairs make code-based claim mapping ambiguous
        let dbg_bytes = mpcs::ringswitch::unpack_bits(&g);
        let comps: Vec<Vec<u8>> = (0..ml.n_components())
            .map(|i| dbg_bytes[ml.block_start(i)..ml.block_start(i) + (1usize << ml.log_len(i))].to_vec())
            .collect();
        for a in 0..codes.len() {
            for b2 in (a + 1)..codes.len() {
                if codes[a] == codes[b2]
                    && comps[a].len() == comps[b2].len()
                {
                    eprintln!("GDBG DUP code {} len 2^{} at comps {a},{b2}", codes[a], comps[a].len().trailing_zeros());
                }
            }
        }
        if codes != codes2 {
            eprintln!("GDBG CODE ORDER MISMATCH: {:?} vs {:?}", codes, codes2);
        }
        for j in 0..comps.len().min(ml.n_components()) {
            let actual = comps[j].len().trailing_zeros() as usize;
            let declared = ml.log_len(j);
            if actual != declared {
                eprintln!("GDBG comp {j} code {} actual_log {actual} declared_log {declared}", codes.get(j).unwrap_or(&9999));
            }
        }
    }
    debug_assert_eq!(codes, codes2);
    let mut claims: Vec<(usize, Vec<F256>, F256)> =
        vs_claims_to_components(&codes, &comp_lens, log_t, vs_claims)?;
    if std::env::var("MAGNETAR_MOSAIC_DEBUG").is_ok() {
        // [scale-memory] debug-only byte views (unpacked from the packed G)
        let dbg_bytes = mpcs::ringswitch::unpack_bits(&g);
        let comps: Vec<Vec<u8>> = (0..ml.n_components())
            .map(|i| dbg_bytes[ml.block_start(i)..ml.block_start(i) + (1usize << ml.log_len(i))].to_vec())
            .collect();
        // DUP-DIAG: for VS + stage claims whose (code, log_len) group has
        // multiplicity > 1 (equal-length duplicate splits), report which
        // components' tables actually MATCH the claimed value at the cited
        // point — current mapping vs truth. Values are honest prover
        // values; a mismatch localizes the equal-length claim-mapping seam.
        let mut dup_diag = |tag: &str, i: usize, pt: &[F256], v: &F256| {
            let group: Vec<usize> = codes
                .iter()
                .zip(comp_lens.iter())
                .enumerate()
                .filter(|(_, (&cc, &cl))| cc == codes[i] && cl == pt.len())
                .map(|(gi, _)| gi)
                .collect();
            if group.len() > 1 {
                let mut hits = Vec::new();
                for &gi in &group {
                    let tab: Vec<K> = comps[gi].iter().map(|&b| K((b & 1) as u128)).collect();
                    if mpoly::mle_eval256(&tab, pt) == *v {
                        hits.push(gi);
                    }
                }
                if hits.len() != 1 || hits[0] != i {
                    eprintln!(
                        "DUP-DIAG {tag} comp {i} len 2^{} group {:?} value-matches->{hits:?}",
                        pt.len(),
                        group
                    );
                }
            }
        };
        for (i, pt, v) in claims.iter() {
            dup_diag("vs", *i, pt, v);
        }
        for &(code, ref pt, v) in stage_claims {
            let group: Vec<usize> = codes
                .iter()
                .zip(comp_lens.iter())
                .enumerate()
                .filter(|(_, (&cc, &cl))| cc == code && cl == pt.len())
                .map(|(gi, _)| gi)
                .collect();
            // [wide-fuzz] check EVERY stage claim against its component
            // table (the honest-prover value must equal the table's MLE at
            // the claimed point; a mismatch is exactly what breaks the
            // batch's round-0 sum check).
            if let Some(&gi) = group.first() {
                let tab: Vec<K> =
                    comps[gi].iter().map(|&b| K((b & 1) as u128)).collect();
                let got = mpoly::mle_eval256(&tab, pt);
                if got != v {
                    eprintln!(
                        "STAGECLAIMVAL code {code} comp {gi} len 2^{} claimed={} table={}",
                        pt.len(),
                        v.canonical_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>(),
                        got.canonical_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>()
                    );
                }
            }
            if group.len() > 1 {
                let mapped = group[0];
                let mut hits = Vec::new();
                for &gi in &group {
                    let tab: Vec<K> = comps[gi].iter().map(|&b| K((b & 1) as u128)).collect();
                    if mpoly::mle_eval256(&tab, pt) == v {
                        hits.push(gi);
                    }
                }
                if hits.len() != 1 || hits[0] != mapped {
                    eprintln!(
                        "DUP-DIAG stage code {code} len 2^{} group {:?} first-match->{mapped} value-matches->{hits:?}",
                        pt.len(),
                        group
                    );
                }
            }
        }
    }
    for &(code, ref pt, v) in stage_claims {
        let i = stage_claim_to_component(&codes, &comp_lens, code, pt.len())?;
        claims.push((i, pt.clone(), v));
    }
    canonicalize(&mut claims);
    if std::env::var("MAGNETAR_MOSAIC_DEBUG").is_ok() {
        for (i, pt, v) in claims.iter() {
            eprintln!("PIDX {i} {} {:02x}", pt.len(), v.canonical_bytes()[0]);
        }
    }
    #[cfg(test)]
    {
        // [scale-memory] test-only byte views (unpacked from the packed G)
        let dbg_bytes = mpcs::ringswitch::unpack_bits(&g);
        let comps: Vec<Vec<u8>> = (0..ml.n_components())
            .map(|i| dbg_bytes[ml.block_start(i)..ml.block_start(i) + (1usize << ml.log_len(i))].to_vec())
            .collect();
        for (i, pt, v) in vs_claims_to_components(&codes, &comp_lens, log_t, vs_claims)? {
            let tab: Vec<K> = comps[i].iter().map(|&b| K((b & 1) as u128)).collect();
            let got = mpoly::mle_eval256(&tab, &pt);
            assert_eq!(got, v, "FALSE VS claim on comp {i}");
        }
        for (i, pt, v) in &claims {
            let tab: Vec<K> = comps[*i].iter().map(|&b| K((b & 1) as u128)).collect();
            let got = mpoly::mle_eval256(&tab, pt);
            if got != *v {
                // SCAN-DIAG: which reading of the point matches the claim?
                let rev = |p: &[F256]| p.iter().rev().copied().collect::<Vec<F256>>();
                let mut cands: Vec<(String, Vec<F256>)> = vec![
                    ("as-given".into(), pt.clone()),
                    ("reversed".into(), rev(pt)),
                ];
                for split in [6usize, pt.len() - 6] {
                    let a: Vec<F256> = pt[..split].to_vec();
                    let b: Vec<F256> = pt[split..].to_vec();
                    cands.push((format!("swap@{split}"), [b.clone(), a.clone()].concat()));
                    cands.push((format!("revhalves@{split}"), [rev(&a), rev(&b)].concat()));
                    cands.push((format!("swaprev@{split}"), [rev(&b), rev(&a)].concat()));
                }
                let mut hits = String::new();
                for (name, cp) in &cands {
                    let g = mpoly::mle_eval256(&tab, cp);
                    if g == *v {
                        hits.push_str(&format!(" {name}=MATCH"));
                    }
                }
                eprintln!(
                    "SCAN-DIAG comp {i} code {} pt_len {} claim {:?} got {:?} |{}",
                    codes[*i],
                    pt.len(),
                    v.canonical_bytes(),
                    got.canonical_bytes(),
                    hits
                );
            }
            assert_eq!(
                got, *v,
                "FALSE claim: comp {i} (code {}) pt_len {} pt {:?} comp16 {:?}",
                codes[*i],
                pt.len(),
                pt.iter().map(|k| k.canonical_bytes()).collect::<Vec<_>>(),
                &comps[*i][..16.min(comps[*i].len())]
            );
        }
    }
    // [scale-memory] G was built directly (build_g_direct) — no per-component
    // copies to fold or free.
    crate::c3::tmark("pcs:build_g");
    crate::c3::rmark("pcs:build_g");
    if std::env::var("MAGNETAR_MOSAIC_DEBUG").is_ok() {
        let mut hist = std::collections::BTreeMap::new();
        for i in 0..ml.n_components() {
            *hist.entry(ml.log_len(i)).or_insert(0usize) += 1;
        }
        let sum: u128 = (0..ml.n_components()).map(|i| 1u128 << ml.log_len(i)).sum();
        eprintln!(
            "GDBG geom l={} comps={} sum_2^li={} claims={} g_bits={}MiB h={}GiB hist={:?}",
            l,
            ml.n_components(),
            sum,
            claims.len(),
            (1usize << l) / (1 << 20),
            ((1usize << l) * 32) / (1 << 30),
            hist
        );
    }
    // [scale-memory] p_g == g (the packed build IS pack_bits of the byte
    // table); no repack copy, no byte table.
    crate::c3::tmark("pcs:pack");
    crate::c3::rmark("pcs:pack");
    if l < PACK_VARS + 1 {
        return Err(format!("packed table too small for ring switch (l={l})"));
    }
    let params = params_for_log_len((l - PACK_VARS) as u32);
    let (cm_g, matrix) = mpcs::commit::commit(&g, &params);
    crate::c3::tmark("pcs:commit");
    crate::c3::rmark("pcs:commit");
    // Statement absorb (F256 framing: 32-byte lo||hi per field, D6).
    ts.absorb_bytes(dom::PCS, &cm_g);
    for (i, r_i, v_i) in &claims {
        ts.absorb_u32(dom::MOSAIC, *i as u32);
        for &r in r_i.iter() {
            ts.absorb_field256(dom::MOSAIC, r);
        }
        ts.absorb_field256(dom::MOSAIC, *v_i);
    }
    let batch = mosaic_prove_batch_packed(ts, &ml, &g, &claims);
    crate::c3::tmark("pcs:batch");
    crate::c3::rmark("pcs:batch");
    let (rs, r_eval, v_eval) =
        prove_ringswitch_with_eval_packed(ts, &g, &batch.r_G, batch.v_G);
    crate::c3::tmark("pcs:ringswitch");
    crate::c3::rmark("pcs:ringswitch");
    // the packed G moves into the Ligerito prover as its table `t`
    let mut prover = LigeritoProver::with_matrix(params, g, matrix);
    let lig = prover.open(ts, &r_eval, v_eval);
    Ok(PcsProof {
        cm_g,
        batch,
        rs,
        lig,
    })
}

/// Section 6.1 gate (operator ruling 2026-10-20): the verifier DERIVES the
/// provable per-level security of the RS proximity query test from the
/// parameters it is about to verify with — `(queries, log_inv_rate)` of the
/// LigeritoParams reconstructed from the public geometry — and rejects any
/// configuration whose derived bound
/// `provable_bits = S*log2(2/(1+2^-log_inv_rate))` falls below the declared
/// 120 bits. No typed constant is trusted; magnetar.json's
/// `parameters.queries`/`parameters.rate` must match the engine constants
/// (pinned by `magnetar_json_parameters_match_engine`).
fn check_derived_security(params: &LigeritoParams) -> Result<(), String> {
    let bits = mpcs::params::provable_bits(params.queries, params.log_inv_rate);
    if bits < 120.0 {
        return Err(format!(
            "derived section-6.1 bound {bits:.2} bits < 120 at S = {}, rate 2^-{}",
            params.queries, params.log_inv_rate
        ));
    }
    Ok(())
}

/// Row-15 proof-union gate (envelope extension s9, 2026-10-21; docs/
/// SOUNDNESS.md "ENVELOPE EXTENSION TO n <= 36"): the section-6.1 query
/// errors of EVERY partially opened level of the whole proof compose by the
/// union bound, `N_LVL * ((1+rho)/2)^S <= 2^-120`. The verifier DERIVES
/// N_LVL per proof — G params from the statement geometry, ROM/RAM0 params
/// from the vk fields — counts each opening's partial levels itself
/// (`mpcs::params::partial_levels`: a level is partial iff
/// `queries < 2^{mu+log_inv_rate}` rows; fully revealed levels contribute
/// nothing) and rejects when the derived union exceeds the 2^-120 budget.
/// No typed level count is trusted (MAX_PARTIAL_LEVELS is the prover-side
/// budget constant, not a verifier input): any future schedule family that
/// grows a proof past the budget is rejected HERE, per proof.
pub fn check_derived_proof_union(params: &[&LigeritoParams]) -> Result<(), String> {
    let Some(first) = params.first() else {
        return Ok(()); // no openings -> no query-bearing levels
    };
    let mut levels = 0usize;
    for p in params {
        // every opening shares the engine's (queries, rate); a mismatch is a
        // wiring bug, refuse it rather than blend incomparable bounds
        if p.queries != first.queries || p.log_inv_rate != first.log_inv_rate {
            return Err(format!(
                "openings disagree on (S, rate): ({}, 2^-{}) vs ({}, 2^-{})",
                p.queries, p.log_inv_rate, first.queries, first.log_inv_rate
            ));
        }
        levels += mpcs::params::partial_levels(p);
    }
    let units = mpcs::params::rs_proximity_units(levels, first.queries, first.log_inv_rate);
    if units > 256.0 {
        return Err(format!(
            "derived row-15 union over {levels} partial levels = {units:.1} units of 2^-128 > 256 (2^-120) at S = {}, rate 2^-{}",
            first.queries, first.log_inv_rate
        ));
    }
    Ok(())
}

/// Jailed verifier side: rebuild the layout, absorb the statement, replay
/// and check EVERY round message down to the Ligerito argument.
pub fn verify_pcs(
    a_rom: u32,
    log_t: u32,
    extra: &[(u32, usize)],
    vs_claims: &[mpoly::VirtualClaim],
    stage_claims: &[(u32, Vec<F256>, F256)],
    proof: &PcsProof,
    ts: &mut Transcript,
) -> Result<(), String> {
    let (ml, codes, l) = mosaic_layout_for(a_rom, log_t, extra)?;
    mpcs::prof::mark("vpcs:layout");
    let mut comp_lens = seg_comp_lens(a_rom, log_t);
    comp_lens.extend(extra.iter().map(|(_, len)| *len));
    debug_assert_eq!(codes.len(), comp_lens.len());
    let mut claims: Vec<(usize, Vec<F256>, F256)> =
        vs_claims_to_components(&codes, &comp_lens, log_t, vs_claims)?;
    for &(code, ref pt, v) in stage_claims {
        let i = stage_claim_to_component(&codes, &comp_lens, code, pt.len())?;
        claims.push((i, pt.clone(), v));
    }
    canonicalize(&mut claims);
    mpcs::prof::mark("vpcs:claims_prep");
    if std::env::var("MAGNETAR_MOSAIC_DEBUG").is_ok() {
        for (i, pt, v) in claims.iter() {
            eprintln!("VIDX {i} {} {:02x}", pt.len(), v.canonical_bytes()[0]);
        }
    }
    #[cfg(test)]
    {
        let lens: Vec<(usize, usize, [u8; 32])> = claims
            .iter()
            .map(|(i, p, v)| (*i, p.len(), v.canonical_bytes()))
            .collect();
        eprintln!("VCLAIMS {lens:?}");
    }
    if claims.len() < ml.n_components() {
        return Err(format!(
            "{} claims for {} components",
            claims.len(),
            ml.n_components()
        ));
    }
    let params = params_for_log_len((l - PACK_VARS) as u32);
    check_derived_security(&params)?;
    mpcs::prof::mark("vpcs:params");
    ts.absorb_bytes(dom::PCS, &proof.cm_g);
    for (i, r_i, v_i) in &claims {
        ts.absorb_u32(dom::MOSAIC, *i as u32);
        for &r in r_i.iter() {
            ts.absorb_field256(dom::MOSAIC, r);
        }
        ts.absorb_field256(dom::MOSAIC, *v_i);
    }
    mpcs::prof::mark("vpcs:claim_absorbs");
    let r_g_derived = mosaic_verify_batch(ts, &ml, &claims, &proof.batch.round_msgs, proof.batch.v_G)
        .map_err(|e| format!("mosaic batch: {e}"))?;
    mpcs::prof::mark("vpcs:mosaic_batch");
    if r_g_derived != proof.batch.r_G {
        return Err("mosaic: echoed r_G != redrawn round challenges".into());
    }
    let (r_eval, v_eval) =
        check_ringswitch(ts, &proof.batch.r_G, proof.batch.v_G, &proof.rs)
            .map_err(|e| format!("ring switch: {e}"))?;
    mpcs::prof::mark("vpcs:ringswitch");
    if !lig_verify(&params, &proof.cm_g, &r_eval, v_eval, &proof.lig, ts) {
        return Err("Ligerito eval argument rejected".into());
    }
    mpcs::prof::mark("vpcs:ligerito");
    Ok(())
}

// ---- SECTION_MOSAIC codec ----

pub fn pcs_proof_to_bytes(p: &PcsProof, log_t: u32, a_rom: u32, extra: &[(u32, usize)]) -> Vec<u8> {
    let (_, _, l) = mosaic_layout_for(a_rom, log_t, extra).expect("layout known at encode time");
    let params = params_for_log_len((l - PACK_VARS) as u32);
    let mut b = Vec::new();
    b.extend_from_slice(&p.cm_g);
    put_fields256(&mut b, &p.batch.r_G);
    put_field256(&mut b, p.batch.v_G);
    put_u32(&mut b, p.batch.round_msgs.len() as u32);
    for m in &p.batch.round_msgs {
        put_fields256(&mut b, m);
    }  // each is [F256; 3]
    let rs = p.rs.to_bytes();
    put_u32(&mut b, rs.len() as u32);
    b.extend_from_slice(&rs);
    let lig = p.lig.to_bytes(&params);
    put_u32(&mut b, lig.len() as u32);
    b.extend_from_slice(&lig);
    b
}

pub fn pcs_proof_from_bytes(
    bytes: &[u8],
    log_t: u32,
    a_rom: u32,
    extra: &[(u32, usize)],
) -> Result<PcsProof, String> {
    let (_, _, l) = mosaic_layout_for(a_rom, log_t, extra)?;
    let params = params_for_log_len((l - PACK_VARS) as u32);
    let mut sr = SectionReader::new(bytes);
    let mut take = |sr: &mut SectionReader, n: usize| -> Result<Vec<u8>, String> {
        sr.take(n).map(<[u8]>::to_vec).map_err(|e| e.to_string())
    };
    let cm_g: [u8; 32] = take(&mut sr, 32)?.try_into().unwrap();
    let ml = mosaic_layout_for(a_rom, log_t, extra)?.0;
    let nr = ml.l();
    let r_g = sr.fields256(nr).map_err(|e| e.to_string())?;
    let v_g = sr.field256().map_err(|e| e.to_string())?;
    let n = sr.u32().map_err(|e| e.to_string())? as usize;
    let mut round_msgs: Vec<[F256; 3]> = Vec::with_capacity(n);
    for _ in 0..n {
        let m: [F256; 3] = sr
            .fields256(3)
            .map_err(|e| e.to_string())?
            .try_into()
            .unwrap();
        round_msgs.push(m);
    }
    let rs_len = sr.u32().map_err(|e| e.to_string())? as usize;
    let rs_b = take(&mut sr, rs_len)?;
    let rs = RingSwitchProof::from_bytes(&rs_b).ok_or("ring switch decode")?;
    let lig_len = sr.u32().map_err(|e| e.to_string())? as usize;
    let lig_b = take(&mut sr, lig_len)?;
    let lig = LigeritoProof::from_bytes(&lig_b, &params).ok_or("ligerito decode")?;
    if !sr.done() {
        return Err("trailing bytes in Mosaic section".into());
    }
    Ok(PcsProof {
        cm_g,
        batch: BatchOutput {
            r_G: r_g,
            v_G: v_g,
            round_msgs,
        },
        rs,
        lig,
    })
}

/// Rebuild the packed table bits from a witness (debug oracle: used by tests
/// and the ledger value replayer).
pub fn packed_witness(w_bits: &[Vec<u8>], a_rom: u32, log_t: u32) -> Result<Vec<K>, String> {
    let (comps, _) = g_components(w_bits, a_rom, log_t, Vec::new())?;
    let (ml, _, l) = mosaic_layout_for(a_rom, log_t, &[])?;
    let g_bits = build_g(&ml, &comps.iter().map(|c| c.as_slice()).collect::<Vec<_>>());
    debug_assert_eq!(g_bits.len(), 1usize << l);
    Ok(pack_bits(&g_bits))
}

#[allow(dead_code)]
fn _unpack_marker(p: &[K]) -> Vec<u8> {
    unpack_bits(p, p.len() * 128)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol3::{build_vs, prove_vs, verify_vs};

    fn load_fib() -> mvm::elf::Program {
        let bytes = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../guests/committed/fibonacci.elf"),
        )
        .expect("committed fibonacci.elf");
        mvm::elf::load(&bytes).expect("load")
    }

    #[test]
    fn component_geometry_matches_vs_claims() {
        // For every segment: MLE(component bits, [rcol, rinst]) == v_seg.
        let prog = load_fib();
        let input = [0u8; 32];
        let sys = build_vs(&prog, &input, 1 << 13).expect("build_vs");
        let mut ts = Transcript::new("magnetar-m3");
        let (proof, _) = prove_vs(&sys, &input, &mut ts).expect("prove_vs");
        let claims = {
            let mut ts_v = Transcript::new("magnetar-m3");
            verify_vs(sys.a_rom, sys.log_t, &input, &proof, &mut ts_v).expect("verify_vs")
        };
        let (comps, codes) =
        g_components(&sys_w_bits(&sys), sys.a_rom, sys.log_t, Vec::new()).unwrap();
        let comp_lens: Vec<usize> =
            comps.iter().map(|c| c.len().trailing_zeros() as usize).collect();
        for (claim, (i, r, v)) in claims
            .iter()
            .zip(vs_claims_to_components(&codes, &comp_lens, sys.log_t, &claims).unwrap())
        {
            let bits_k: Vec<K> = comps[i].iter().map(|&b| K((b & 1) as u128)).collect();
            assert_eq!(
                mpoly::mle_eval256(&bits_k, &r),
                v,
                "component {i} (seg {:?}) MLE != VS claim",
                marith::layout::SegId::from_code(codes[i])
            );
            drop(claim);
        }
        drop(proof);
    }

    fn sys_w_bits(sys: &crate::protocol3::VsSystem) -> Vec<Vec<u8>> {
        // The K-valued rows back to bits (only used to exercise g_components
        // on the same data the trace produced).
        sys.w_rows
            .iter()
            .map(|r| r.iter().map(|k| (k.0 & 1) as u8).collect())
            .collect()
    }

    /// [DIET-A pin] the staged G assembly is byte-identical to
    /// `build_g_direct`: same packed table, same codes, for extras of every
    /// kind (Bytes, Packed, Ohf) at a layout whose extra blocks interleave
    /// the subcube blocks.
    #[test]
    fn staged_g_matches_build_g_direct() {
        let prog = load_fib();
        let input = [0u8; 32];
        let sys = build_vs(&prog, &input, 1 << 13).expect("build_vs");
        // deterministic pseudo-random extras of each kind
        let mut s = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        let mut bytes_tab = vec![0u8; 1 << 8];
        for b in bytes_tab.iter_mut() {
            *b = (next() & 1) as u8;
        }
        let mut packed_tab = msumcheck::BitTab::zeroed(1 << 9);
        for i in 0..packed_tab.bits {
            if next() & 1 == 1 {
                packed_tab.set_bit(i);
            }
        }
        let ohf_log = sys.log_t as usize + sys.a_rom as usize;
        let sup: Vec<u64> = (0..33u64)
            .map(|i| i.wrapping_mul(2654435761) % (1u64 << ohf_log))
            .collect();
        let mk_extra = || {
            vec![
                (101u32, ExtraTab::Bytes(bytes_tab.clone())),
                (102u32, ExtraTab::Packed(packed_tab.clone())),
                (103u32, ExtraTab::Ohf { sup: sup.clone(), log_len: ohf_log }),
            ]
        };
        let lens: Vec<(u32, usize)> = mk_extra()
            .iter()
            .map(|(c, b)| (*c, b.log_len()))
            .collect();
        let (ml, _, _) = mosaic_layout_for(sys.a_rom, sys.log_t, &lens).unwrap();
        let (g_ref, codes_ref) =
            build_g_direct(&sys.w_rows, sys.a_rom, sys.log_t, mk_extra(), &ml).unwrap();
        let (g_st, codes_st) =
            staged_g_build(sys.a_rom, sys.log_t, lens, &sys.w_rows, mk_extra()).unwrap();
        assert_eq!(codes_st, codes_ref, "staged codes differ");
        assert_eq!(g_st.len(), g_ref.len(), "staged G length differs");
        assert_eq!(g_st, g_ref, "staged G bytes differ from build_g_direct");
    }

    #[test]
    fn fibonacci_vs_pcs_roundtrip_and_tamper() {
        let prog = load_fib();
        let input = [0u8; 32];
        let mut sys = build_vs(&prog, &input, 1 << 13).expect("build_vs");
        let w_bits = sys_w_bits(&sys);
        let mut ts_p = Transcript::new("magnetar-m3");
        let (vs_proof, _claims) = prove_vs(&sys, &input, &mut ts_p).expect("prove_vs");
        let claims = {
            let mut ts_v = Transcript::new("magnetar-m3");
            verify_vs(sys.a_rom, sys.log_t, &input, &vs_proof, &mut ts_v).expect("verify_vs")
        };
        let t0 = std::time::Instant::now();
        let pcs = prove_pcs(
            std::mem::take(&mut sys.w_rows),
            sys.a_rom,
            sys.log_t,
            Vec::new(),
            &claims,
            &[],
            &mut ts_p,
        )
        .expect("prove_pcs");
        let t_pcs = t0.elapsed();
        let section = pcs_proof_to_bytes(&pcs, sys.log_t, sys.a_rom, &[]);
        let pcs2 = pcs_proof_from_bytes(&section, sys.log_t, sys.a_rom, &[]).expect("codec");
        assert_eq!(pcs2.cm_g, pcs.cm_g);
        let t1 = std::time::Instant::now();
        // Verifier: full replay — VS first, then PCS on the same transcript.
        let mut ts_v = Transcript::new("magnetar-m3");
        let claims2 = verify_vs(sys.a_rom, sys.log_t, &input, &vs_proof, &mut ts_v).expect("vs");
        verify_pcs(sys.a_rom, sys.log_t, &[], &claims2, &[], &pcs2, &mut ts_v)
            .expect("pcs verify");
        let t_verify = t1.elapsed();
        eprintln!(
            "fibonacci VS+PCS: mosaic section={}B, pcs_prove={:?}, full_verify={:?}",
            section.len(),
            t_pcs,
            t_verify
        );
        // Tamper: wrong cm_G root must fail evalarg (root bound by transcript).
        let params = {
            let (_, _, l) = mosaic_layout_for(sys.a_rom, sys.log_t, &[]).unwrap();
            params_for_log_len((l - PACK_VARS) as u32)
        };
        let mut bad = pcs2.clone_cm(&params);
        bad.cm_g[0] ^= 1;
        let mut ts_v2 = Transcript::new("magnetar-m3");
        let claims3 = verify_vs(sys.a_rom, sys.log_t, &input, &vs_proof, &mut ts_v2).unwrap();
        assert!(
            verify_pcs(sys.a_rom, sys.log_t, &[], &claims3, &[], &bad, &mut ts_v2).is_err()
        );
        // Tamper: one mosaic round message flipped.
        let mut bad2 = pcs2.clone_cm(&params);
        if let Some(m) = bad2.batch.round_msgs.first_mut() {
            m[0] = m[0].add(F256::ONE);
        }
        let mut ts_v3 = Transcript::new("magnetar-m3");
        let claims4 = verify_vs(sys.a_rom, sys.log_t, &input, &vs_proof, &mut ts_v3).unwrap();
        assert!(
            verify_pcs(sys.a_rom, sys.log_t, &[], &claims4, &[], &bad2, &mut ts_v3).is_err()
        );
    }

    impl PcsProof {
        fn clone_cm(&self, params: &LigeritoParams) -> PcsProof {
            PcsProof {
                cm_g: self.cm_g,
                batch: BatchOutput {
                    r_G: self.batch.r_G.clone(),
                    v_G: self.batch.v_G,
                    round_msgs: self.batch.round_msgs.clone(),
                },
                rs: RingSwitchProof::from_bytes(&self.rs.to_bytes()).unwrap(),
                lig: LigeritoProof::from_bytes(&self.lig.to_bytes(params), params).unwrap(),
            }
        }
    }
}

/// Standalone opening of MLE claims on a committed BIT table (packing
/// basis: 128 bits per K element, LSB-first — same as G). Used for the
/// preprocess commitments (cm_ROM bit table): the claims batch through a
/// single-component mosaic, ring-switch, and ONE Ligerito argument against
/// the given commitment.
pub struct BitTableOpening {
    pub batch: BatchOutput,
    pub rs: RingSwitchProof,
    pub lig: LigeritoProof,
}

pub fn open_bit_table_claims(
    bits: &[u8],
    claims: &[(Vec<F256>, F256)], // (point over the BIT cube, value)
    params_log_len: u32,
    ts: &mut Transcript,
) -> Result<(BitTableOpening, [u8; 32]), String> {
    let log_len = bits.len().trailing_zeros() as usize;
    if bits.len() != 1usize << log_len {
        return Err("bit table not a power-of-two length".into());
    }
    if log_len < PACK_VARS + 1 {
        return Err("bit table too small for the ring switch".into());
    }
    let layout = MosaicLayout::with_log_len(&[log_len], log_len)
        .map_err(|e| format!("bit-table layout: {e}"))?;
    // Tiny-program geometry: the committed table is zero-padded to the mpcs
    // minimum (2^13 bits) while the stage emits claims over the LOGICAL cube
    // (e.g. ROM: a_rom + width vars, 11-12 wide at a_rom 3-4). The padding
    // is a zero-extension in the HIGH variables, so the MLE of the padded
    // table at (r, 0...0) equals the claim — pad the points, batch at the
    // table's own width. Full-width claims (every a_rom >= 5 ROM, all RAM0)
    // are unaffected: the pad is a no-op there.
    let mclaims: Vec<(usize, Vec<F256>, F256)> = claims
        .iter()
        .map(|(p, v)| {
            if p.len() > log_len {
                return Err(format!(
                    "bit-table claim point {} vars exceeds table 2^{log_len}"
                    , p.len()
                ));
            }
            let mut pt = p.clone();
            pt.resize(log_len, F256::ZERO);
            Ok((0, pt, *v))
        })
        .collect::<Result<_, String>>()?;
    let packed = mpcs::ringswitch::pack_bits(bits);
    let (cm, matrix) = mpcs::commit::commit(
        &packed,
        &params_for_log_len((log_len - PACK_VARS) as u32),
    );
    ts.absorb_bytes(dom::PCS, &cm);
    for (p, v) in claims {
        for &r in p.iter() {
            ts.absorb_field256(dom::MOSAIC, r);
        }
        ts.absorb_field256(dom::MOSAIC, *v);
    }
    let batch = mosaic_prove_batch(ts, &layout, bits, &mclaims);
    let (rs, r_eval, v_eval) =
        prove_ringswitch_with_eval(ts, bits, &batch.r_G, batch.v_G);
    let mut prover = LigeritoProver::with_matrix(
        params_for_log_len((log_len - PACK_VARS) as u32),
        packed,
        matrix,
    );
    let lig = prover.open(ts, &r_eval, v_eval);
    Ok((
        BitTableOpening { batch, rs, lig },
        cm,
    ))
}

pub fn verify_bit_table_claims(
    claims: &[(Vec<F256>, F256)],
    cm: &[u8; 32],
    opening: &BitTableOpening,
    params_log_len: u32,
    ts: &mut Transcript,
) -> Result<(), String> {
    let n = claims.len();
    if n == 0 {
        return Err("no claims".into());
    }
    // The committed table's log-len is pinned by the preprocess params
    // (params cover 2^log_len bits packed 128/K), NOT by the claims: at
    // tiny shapes the table is zero-padded past the claims' logical cube
    // and the batch runs at the TABLE width (see open_bit_table_claims).
    let log_len = params_log_len as usize + PACK_VARS;
    for (p, _) in claims {
        if p.len() > log_len {
            return Err(format!(
                "bit-table claim point {} vars exceeds table 2^{log_len}",
                p.len()
            ));
        }
    }
    let layout = MosaicLayout::with_log_len(&[log_len], log_len)
        .map_err(|e| format!("bit-table layout: {e}"))?;
    check_derived_security(&params_for_log_len(params_log_len))?;
    let mclaims: Vec<(usize, Vec<F256>, F256)> = claims
        .iter()
        .map(|(p, v)| {
            let mut pt = p.clone();
            pt.resize(log_len, F256::ZERO);
            (0, pt, *v)
        })
        .collect();
    ts.absorb_bytes(dom::PCS, cm);
    for (p, v) in claims {
        for &r in p.iter() {
            ts.absorb_field256(dom::MOSAIC, r);
        }
        ts.absorb_field256(dom::MOSAIC, *v);
    }
    let r_g_derived = mosaic_verify_batch(ts, &layout, &mclaims, &opening.batch.round_msgs, opening.batch.v_G)
        .map_err(|e| format!("bit-table batch: {e}"))?;
    if r_g_derived != opening.batch.r_G {
        return Err("bit-table: echoed r_G != redrawn round challenges".into());
    }
    let (r_eval, v_eval) =
        check_ringswitch(ts, &opening.batch.r_G, opening.batch.v_G, &opening.rs)
            .map_err(|e| format!("bit-table ring switch: {e}"))?;
    let ok = lig_verify(
        &params_for_log_len(params_log_len),
        cm,
        &r_eval,
        v_eval,
        &opening.lig,
        ts,
    );
    if ok {
        Ok(())
    } else {
        Err("bit-table Ligerito argument rejected".into())
    }
}

#[cfg(test)]
mod bit_table_tests {
    use super::*;

    #[test]
    fn bit_table_opening_roundtrip_and_tamper() {
        let mut s = 0x5EEDu64;
        let mut nx = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        let log_len = 14usize;
        let bits: Vec<u8> = (0..(1usize << log_len)).map(|_| (nx() & 1) as u8).collect();
        let claims: Vec<(Vec<F256>, F256)> = (0..3)
            .map(|_| {
                let pt: Vec<K> = (0..log_len).map(|_| K(nx() as u128)).collect();
                let tab: Vec<K> = bits.iter().map(|&b| K(b as u128)).collect();
                let v = mpoly::mle_eval(&tab, &pt);
                (
                    pt.iter().map(|&x| F256::from_k(x)).collect(),
                    F256::from_k(v),
                )
            })
            .collect();
        let mut ts = Transcript::new("btt");
        let (op, cm) = open_bit_table_claims(&bits, &claims, (log_len - PACK_VARS) as u32, &mut ts)
            .unwrap();
        let mut tv = Transcript::new("btt");
        verify_bit_table_claims(&claims, &cm, &op, (log_len - PACK_VARS) as u32, &mut tv).unwrap();
        // tampered claim value rejected
        let mut bad = claims.clone();
        bad[0].1 = bad[0].1 + F256::ONE;
        let mut tv2 = Transcript::new("btt");
        assert!(verify_bit_table_claims(&bad, &cm, &op, (log_len - PACK_VARS) as u32, &mut tv2).is_err());
        // wrong cm rejected
        let mut cm2 = cm;
        cm2[0] ^= 1;
        let mut tv3 = Transcript::new("btt");
        assert!(verify_bit_table_claims(&claims, &cm2, &op, (log_len - PACK_VARS) as u32, &mut tv3).is_err());
    }

    /// SMALL-a_rom geometry: claims over the LOGICAL cube (fewer vars) of a
    /// committed table zero-padded past it (the ROM opening at a_rom 3/4:
    /// table 2^13, claims 11/12 wide). The points zero-extend in the HIGH
    /// variables, the batch runs at the TABLE width, and over-wide claims
    /// are rejected. Regression for the prover panic at mosaic
    /// validate_claims ("claim 0 point has 11 variables, component 0 has
    /// 13").
    #[test]
    fn bit_table_opening_short_claims_zero_extend() {
        let mut s = 0xA5A5u64;
        let mut nx = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        // logical table 2^11 (a_rom=3 ROM shape), committed padded to 2^13
        let logical_log = 11usize;
        let table_log = 13usize;
        let tab_bits: Vec<u8> = (0..(1usize << logical_log)).map(|_| (nx() & 1) as u8).collect();
        let mut bits = tab_bits.clone();
        bits.resize(1usize << table_log, 0);
        // claims over the logical cube
        let claims: Vec<(Vec<F256>, F256)> = (0..3)
            .map(|_| {
                let pt: Vec<K> = (0..logical_log).map(|_| K(nx() as u128)).collect();
                let tab: Vec<K> = tab_bits.iter().map(|&b| K(b as u128)).collect();
                let v = mpoly::mle_eval(&tab, &pt);
                (
                    pt.iter().map(|&x| F256::from_k(x)).collect(),
                    F256::from_k(v),
                )
            })
            .collect();
        let mut ts = Transcript::new("btt-short");
        let (op, cm) = open_bit_table_claims(&bits, &claims, (table_log - PACK_VARS) as u32, &mut ts)
            .unwrap();
        let mut tv = Transcript::new("btt-short");
        verify_bit_table_claims(&claims, &cm, &op, (table_log - PACK_VARS) as u32, &mut tv)
            .unwrap();
        // a tampered value rejects
        let mut bad = claims.clone();
        bad[1].1 = bad[1].1 + F256::ONE;
        let mut tv2 = Transcript::new("btt-short");
        assert!(verify_bit_table_claims(&bad, &cm, &op, (table_log - PACK_VARS) as u32, &mut tv2).is_err());
        // an over-wide claim (more vars than the committed table) errors
        let mut wide = claims.clone();
        wide[0].0.push(F256::from_k(K(1)));
        let mut tv3 = Transcript::new("btt-short");
        assert!(verify_bit_table_claims(&wide, &cm, &op, (table_log - PACK_VARS) as u32, &mut tv3).is_err());
    }
}

pub fn bit_table_opening_to_bytes(p: &BitTableOpening, params_log_len: u32) -> Vec<u8> {
    let params = params_for_log_len(params_log_len);
    let mut b = Vec::new();
    put_fields256(&mut b, &p.batch.r_G);
    put_field256(&mut b, p.batch.v_G);
    put_u32(&mut b, p.batch.round_msgs.len() as u32);
    for m in &p.batch.round_msgs {
        put_fields256(&mut b, m);
    }
    let rs = p.rs.to_bytes();
    put_u32(&mut b, rs.len() as u32);
    b.extend_from_slice(&rs);
    let lig = p.lig.to_bytes(&params);
    put_u32(&mut b, lig.len() as u32);
    b.extend_from_slice(&lig);
    b
}

pub fn bit_table_opening_from_bytes(
    bytes: &[u8],
    params_log_len: u32,
    log_len: usize,
) -> Result<BitTableOpening, String> {
    let params = params_for_log_len(params_log_len);
    let mut sr = SectionReader::new(bytes);
    let r_g = sr.fields256(log_len).map_err(|e| e.to_string())?;
    let v_g = sr.field256().map_err(|e| e.to_string())?;
    let n = sr.u32().map_err(|e| e.to_string())? as usize;
    let mut round_msgs: Vec<[F256; 3]> = Vec::with_capacity(n);
    for _ in 0..n {
        round_msgs.push(
            sr.fields256(3)
                .map_err(|e| e.to_string())?
                .try_into()
                .unwrap(),
        );
    }
    let rs_len = sr.u32().map_err(|e| e.to_string())? as usize;
    let rs_b = sr.take(rs_len).map_err(|e| e.to_string())?;
    let rs = RingSwitchProof::from_bytes(rs_b).ok_or("rs decode")?;
    let lig_len = sr.u32().map_err(|e| e.to_string())? as usize;
    let lig_b = sr.take(lig_len).map_err(|e| e.to_string())?;
    let lig = LigeritoProof::from_bytes(lig_b, &params).ok_or("lig decode")?;
    if !sr.done() {
        return Err("trailing bytes in bit-table opening".into());
    }
    Ok(BitTableOpening {
        batch: BatchOutput { r_G: r_g, v_G: v_g, round_msgs },
        rs,
        lig,
    })
}

/// Wire length of a pcs proof at the head of a buffer (for splitting the
/// concatenated [pcs][rom-opening] mosaic section). Parses the prefix
/// structurally: r_G(l) + v_G + round count + rounds + rs + lig lengths.
#[cfg(test)]
fn protocol3_vs_logt(_vs: &[mpoly::VirtualClaim]) -> usize {
    // caller's log_t; reconstructed from the claim point lengths is not
    // possible here — return via a thread-local set by prove_pcs.
    VS_LOGT.with(|c| c.get())
}

#[cfg(test)]
thread_local! {
    static VS_LOGT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub fn pcs_wire_len(
    bytes: &[u8],
    n_rounds: usize,
    _rom_table_log: usize,
) -> Result<usize, String> {
    let mut sr = SectionReader::new(bytes);
    sr.take(32).map_err(|e| e.to_string())?; // cm_g
    sr.fields256(n_rounds).map_err(|e| e.to_string())?;
    sr.field256().map_err(|e| e.to_string())?;
    let n_r = sr.u32().map_err(|e| e.to_string())? as usize;
    for _ in 0..n_r {
        sr.fields256(3).map_err(|e| e.to_string())?;
    }
    let rs_len = sr.u32().map_err(|e| e.to_string())? as usize;
    sr.take(rs_len).map_err(|e| e.to_string())?;
    let lig_len = sr.u32().map_err(|e| e.to_string())? as usize;
    sr.take(lig_len).map_err(|e| e.to_string())?;
    Ok(sr.pos)
}

#[cfg(test)]
mod params_declaration_tests {
    /// The manifest's declared parameters must equal the engine constants,
    /// and the declared (queries, rate) must reach 120 provable bits by the
    /// section 6.1 bound — the same computation the re-pinned check does
    /// from magnetar.json.
    #[test]
    fn magnetar_json_parameters_match_engine() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../magnetar.json");
        let txt = std::fs::read_to_string(&path).expect("magnetar.json readable");
        // minimal extraction of the two numbers we pin
        let q: usize = {
            let i = txt.find("\"queries\":").expect("parameters.queries") + 11;
            let rest = &txt[i..];
            let j = rest.find(',').unwrap_or(rest.len());
            rest[..j].trim().parse().expect("queries is an integer")
        };
        let rate: f64 = {
            let i = txt.find("\"rate\":").expect("parameters.rate") + 8;
            let rest = &txt[i..];
            let j = rest.find(|c: char| c == '\n' || c == '}').unwrap_or(rest.len());
            rest[..j].trim().trim_end_matches(',').parse().expect("rate is a number")
        };
        assert_eq!(
            q,
            mpcs::params::QUERIES,
            "magnetar.json parameters.queries must equal the engine QUERIES"
        );
        let declared_inv_rate = 1.0 / rate;
        assert!(
            (declared_inv_rate - (1u64 << mpcs::params::LOG_INV_RATE) as f64).abs() < 1e-9,
            "magnetar.json parameters.rate {rate} must equal the engine rate 2^-{}",
            mpcs::params::LOG_INV_RATE
        );
        let bits = mpcs::params::provable_bits(q, mpcs::params::LOG_INV_RATE);
        assert!(
            bits >= 120.0,
            "declared parameters give only {bits:.2} provable bits (< 120)"
        );
        // and the union over the 10-partial-level envelope clears 2^-120
        let units = mpcs::params::rs_proximity_units(
            mpcs::params::MAX_PARTIAL_LEVELS,
            q,
            mpcs::params::LOG_INV_RATE,
        );
        assert!(units <= 256.0, "row-15 union {units:.1} units of 2^-128 exceeds the budget");
    }

    /// Derived-bits verdicts for the real envelope shapes through the
    /// verifier's union gate (envelope extension s9 2026-10-21): the gate
    /// derives the partial-level count from the openings' params and
    /// accepts/rejects per the row-15 budget — no typed count involved.
    #[test]
    fn derived_union_verdicts_at_envelope_shapes() {
        use super::check_derived_proof_union;
        use mpcs::params::params_for_log_len as pfl;
        // fibonacci-scale 2^20 (vk: a_rom = 6, log_words_ram = 7):
        // G n = 27 (R = 2 -> 3 partial), ROM n = 7 (1 partial),
        // RAM0 n = 6 (fully revealed -> 0): L = 4, accepts.
        let fib20 = [pfl(27), pfl(7), pfl(6)];
        check_derived_proof_union(&fib20.iter().collect::<Vec<_>>())
            .expect("fib 2^20 shape clears the derived union");
        // stream-copy-class 2^20 (tape-heavy: G n = 34, R = 3 -> 4 partial;
        // a_rom = 15 -> ROM n = 16, 1 partial; RAM0 revealed): L = 5.
        let sc20 = [pfl(34), pfl(16), pfl(6)];
        check_derived_proof_union(&sc20.iter().collect::<Vec<_>>())
            .expect("tape-heavy 2^20 shape clears the derived union");
        // stream-copy-class 2^22: G n = 36.
        let sc22 = [pfl(36), pfl(16), pfl(6)];
        check_derived_proof_union(&sc22.iter().collect::<Vec<_>>())
            .expect("tape-heavy 2^22 shape clears the derived union");
        // the DERIVED worst corner: G n = 36 (4) + ROM n = 31 (3) +
        // RAM0 n = 33 (3) = 10 partial levels -> 200.9 units, accepts.
        let corner = [pfl(36), pfl(31), pfl(33)];
        check_derived_proof_union(&corner.iter().collect::<Vec<_>>())
            .expect("the 10-level corner clears 2^-120 (200.9 units)");
        // hostile: a hypothetical 14-level proof must be REJECTED by the
        // derived bound (14 * 20.09 = 281.2 units > 256), even though each
        // opening individually passes the per-level 120-bit bar.
        let hostile = [pfl(36), pfl(31), pfl(33), pfl(34)];
        assert!(
            check_derived_proof_union(&hostile.iter().collect::<Vec<_>>()).is_err(),
            "14 partial levels must fail the derived row-15 union"
        );
    }
}
