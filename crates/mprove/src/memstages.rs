//! STEP C (native): the OUTPUT TAPE argument, implemented directly on
//! msumcheck + mhash (FS-BOUND) inside mprove. mmem's reductions are the
//! design reference; its `dep::ChallengeSource` cannot bind round messages
//! to challenges (Q1), so the stage is re-implemented on the real engine.
//!
//! Cube convention: msumcheck binds variable 0 first; table index is
//! idx = Σ var_i·2^i, so a table's own variables are its LOW cube bits.
//! Replication over higher variables multiplies a table's MLE by 1 at any
//! point (Σ eq over a full subcube), so a replicated factor's final claim
//! lives at the corresponding PREFIX of the challenge point.
//!
//! Checks (dom::TWIST; every sumcheck claim = 0 unless noted):
//!   S1  (u)            OFF(u) + LF(u) + OFFS(u) = 0
//!   S1a (u,i:32)       F_OFF  = Σ 2^i·OFF_bits     (binds the encoding)
//!   S1b (u,i:32)       F_OFFS = Σ 2^i·OFFS_bits
//!   S1c (u,i:4)        F_LF   = Σ 2^i·LF_bits
//!   S2n (q,j,u,l)      eq(τ_q,q)·(Σ_{u,j,l} LH·[j<l]·Π_k EQM_k + want) = 0
//!                      [bit-sliced EQM routing, 2026-10-22: exactly-once
//!                      coverage as VALUES against the public want table;
//!                      q-first cube order + prover-side router driver]
//!   S3n (q,b,j,u,l)    eq·LH·[j<l]·(Q8(q,b)·Π_k EQM_k + PB8(u,8j+b)) = 0
//!                      [the routed-byte claim: Q8 evaluated at the routed
//!                      index via the eq collapse Σ_q eq(τ,q)·eq(q,x) =
//!                      eq(τ,x); q-first cube order + router driver]
//!   S4b (u,j,qt,k)     Σ_k0<lq δ·(EQM_k0 + 1 + qt) + [k<lq]·(OFF_k + j_k
//!                      + CJ_k) = 0 [pins EQM_k = 1 ⊕ qt ⊕ qb_k, qb_k =
//!                      bit k of OFF(u)+j — the router's own consistency]
//!   S4c (u,j,i,i')     CJ is the carry chain of OFF(u) + j
//!   S6' (u,l,i)        LH one-hot, tied to LF5
//!   S7  (u,i:6)        OFFW/OFFSW 64-bit wrapper ties
//!   D1 random point: Q8 MLE = public output MLE
//!   D2 OFF row 0 = 0; D3 OFFS last row = encoding of |output|; D4 PB8 =
//!   W tape bytes (paired claims, equal values).
//!
//! Soundness (docs/SOUNDNESS.md "TAPE BIT-SLICED EQM ROUTING", 2026-10-22):
//! S4b+S4c pin qb_k(u,j) = bit k of OFF(u)+j UNCONDITIONALLY; S6'/S1t make
//! E(u,j) = Σ_l LH·[j<l] the true [j < len(u)]; S3n places the output byte
//! at qb(u,j) equal to the tape byte on the emission support (eq(τ_q,x)≠0
//! whp); the scan twist stage + S1 + D2/D3 chain-tile the emission ranges
//! [OFF(u), OFF(u)+len(u)) over [0, |output|) exactly once, and S2n states
//! the exactly-once count directly against the public want table. The old
//! one-hot WPJ cube (G block 2^(log_t+3+lq) bits) is GONE: the routing
//! lives in lq EQM_k(u,j,qt) components of log_len log_t+4 each.

use crate::wire::{put_field, put_fields256, put_u32, SectionReader};
use mfield::tower256::F256;
use mfield::K;
use mhash::dom;
use mhash::transcript::Transcript;
use mpoly::{eq_table, mle_eval, mle_eval256, PolyId};

/// Embed a K challenge point into F256 (claim-point lifting at stage
/// boundaries; D6: points/values are F256).
pub(crate) fn embed_point(pt: &[K]) -> Vec<F256> {
    pt.iter().map(|&x| F256::from_k(x)).collect()
}

pub const AUX_OFF: u32 = 101;
pub const AUX_OFFS: u32 = 102;
pub const AUX_LF: u32 = 103;
/// [removed 2026-10-22, bit-sliced EQM routing] AUX_WPJ = 104 — the one-hot
/// (u, j, q) routing cube. Its G block (2^(log_t+3+lq) bits) OOM-killed
/// output-heavy shapes; the routing now lives in the AUX_EQM components.
pub const AUX_PB8: u32 = 105;
pub const AUX_Q8: u32 = 106;
/// [removed 2026-10-22] AUX_CNT = 107 — the coverage counter bits. S2n
/// states the exactly-once coverage against the PUBLIC want table instead.
pub const AUX_LH: u32 = 108; // (u, l:4) one-hot of tape_len(u)
pub const AUX_OHF: u32 = 109; // (u, m:a_rom) one-hot of pc(u)
/// (u, i:5) — 32-bit zero-extended tape len(u); committed so the value
/// identities (S1v) and the row carry chain (S1c) pin it to the trace.
pub const AUX_LF5: u32 = 110;
/// (u, i:5) — carry-into-bit-i of the integer addition OFF(u) + len(u).
pub const AUX_CL: u32 = 111;
/// (u, j:3, i:5) — carry-into-bit-i of the integer addition OFF(u) + j.
pub const AUX_CJ: u32 = 112;
/// 64-bit zero-extended OFF/OFFS wrappers ((u, i:6)) — the tape-scan
/// twist stage's prior claims are 64-bit value columns with (6+n)
/// geometry; the wrappers carry the same values as the 32-bit tables
/// (tied by S7) at the matching width.
pub const AUX_OFFW: u32 = 113;
pub const AUX_OFFSW: u32 = 114;
/// EQM_k (code AUX_EQM + k, k < lq): (u, j:3, qt:1) table with values
/// eq(qt, qb_k(u,j)) = 1 ⊕ qt ⊕ bit_k(OFF(u)+j) — the bit-sliced routing
/// match tables of the 2026-10-22 redesign (docs/SOUNDNESS.md). log_len =
/// log_t + 4 each; total G growth lq·2^(log_t+4) bits (linear).
pub const AUX_EQM: u32 = 120;

/// Aux components (code, log_len) for (log_t, log_l2); mirrored by the
/// verifier; included in the G mosaic layout after the W segments.
pub fn tape_component_lens(log_t: u32, log_l2: u32) -> Vec<(u32, usize)> {
    let t = log_t as usize;
    let q = log_l2 as usize;
    let mut v = vec![
        (AUX_OFF, t + 5),
        (AUX_OFFS, t + 5),
        (AUX_LF5, t + 5),
        (AUX_CL, t + 5),
        (AUX_PB8, t + 6),
        (AUX_Q8, q + 3),
        (AUX_LH, t + 4),
        (AUX_CJ, t + 8),
        (AUX_OFFW, t + 6),
        (AUX_OFFSW, t + 6),
    ];
    for k in 0..q {
        v.push((AUX_EQM + k as u32, t + 4));
    }
    v
}

pub fn kb(b: u8) -> K {
    K((b & 1) as u128)
}

pub fn as_k(bits: &[u8]) -> Vec<K> {
    bits.iter().map(|&b| kb(b)).collect()
}

/// [scale-memory DIET#7] MLE of a 0/1 byte-bit table at `point` WITHOUT
/// materializing the K-valued table: `mle_eval(&as_k(t), pt)` held TWO full
/// copies (as_k's Vec<K> + fold_table's to_vec — 16 B/entry each) — at fib
/// 2^21's D4 that is ~4 GiB of transient per eval on a ~11 GiB resident
/// base, the observed OOM crossing (VmHWM 12.4 GiB after tp:S7, kill in D4).
///
/// Streams the table as 2^(n-k) blocks over the low k vars: per block the
/// inner dot sums eq_low[l] ONLY over set bits (one field add per set bit),
/// then multiplies by eq_high[h]. Exact field arithmetic — the value equals
/// mle_eval over as_k(table) for every point (pinned by
/// mle_eval_bits_matches_mle_eval_as_k). Scratch: (2^k + 2^(n-k)) K entries.
pub fn mle_eval_bits(table: &msumcheck::BitTab, point: &[K]) -> K {
    let n = point.len();
    debug_assert_eq!(table.bits, 1usize << n);
    if n == 0 {
        return if table.bit(0) { K::ONE } else { K::ZERO };
    }
    // Halve the cube so both eq tables stay tiny (<= 2^ceil(n/2) entries).
    let k = n / 2;
    let hi = n - k;
    let eq_low = mpoly::eq_table(&point[..k]);
    let eq_high = mpoly::eq_table(&point[k..]);
    let mut acc = K::ZERO;
    for (h, &eh) in eq_high.iter().enumerate() {
        if eh == K::ZERO {
            continue;
        }
        let base = h << k;
        let mut block = K::ZERO;
        for l in 0..(1usize << k) {
            if table.bit(base | l) {
                block = block + eq_low[l];
            }
        }
        acc = acc + eh * block;
    }
    acc
}

/// Worker count for table fills (this run's speed program): available
/// parallelism unless MAGNETAR_THREADS overrides. Fills write every output
/// slot as a pure function of the input tables, chunked at FIXED
/// boundaries, so results are bit-identical for any thread count.
fn fill_threads() -> usize {
    crate::fill_threads()
}

/// Replicate a table whose own vars are the LOW prefix of a bigger cube
/// (concatenated copies: out[high << low_vars | low] = tab[low]).
pub fn replicate(tab: &[K], low_vars: usize, total_vars: usize) -> Vec<K> {
    assert!(low_vars <= total_vars);
    if low_vars == total_vars {
        return tab.to_vec();
    }
    let copies = 1usize << (total_vars - low_vars);
    let mut out = vec![K::ZERO; tab.len() * copies];
    let n = fill_threads().min(copies);
    let clen = copies.div_ceil(n).max(1);
    let blocks: Vec<&mut [K]> = out.chunks_mut(clen * tab.len()).collect();
    std::thread::scope(|s| {
        let mut hs = Vec::new();
        for blk in blocks {
            hs.push(s.spawn(move || {
                for c2 in blk.chunks_mut(tab.len()) {
                    c2.copy_from_slice(tab);
                }
            }));
        }
        for h in hs {
            let _ = h.join();
        }
    });
    out
}

/// General embedding: `src` has `layout.len()` Boolean variables (in order,
/// src index bit k = variable k); variable k of src sits at cube variable
/// `positions[k]` of the target cube. Builds the full 2^total_vars table.
/// Parallel fill at fixed boundaries (pure function of idx per slot).
pub fn expand_to(src: &[K], positions: &[usize], total_vars: usize) -> Vec<K> {
    assert_eq!(src.len(), 1 << positions.len());
    let total = 1usize << total_vars;
    let mut out = vec![K::ZERO; total];
    let n = fill_threads().min(total);
    let clen = total.div_ceil(n).max(1);
    let blocks: Vec<&mut [K]> = out.chunks_mut(clen).collect();
    std::thread::scope(|s| {
        let mut hs = Vec::new();
        for (bi, blk) in blocks.into_iter().enumerate() {
            hs.push(s.spawn(move || {
                let base = bi * clen;
                for (k2, slot) in blk.iter_mut().enumerate() {
                    let idx = base + k2;
                    let mut s2 = 0usize;
                    for (k, &pos) in positions.iter().enumerate() {
                        s2 |= ((idx >> pos) & 1) << k;
                    }
                    *slot = src[s2];
                }
            }));
        }
        for h in hs {
            let _ = h.join();
        }
    });
    out
}

/// eq(τ, ·) over the LAST `n` variables of a `total`-var cube.
fn eq_high(total: usize, n: usize, point: &[K]) -> Vec<K> {
    assert!(n <= total && point.len() == n);
    let inner = eq_table(point);
    if n == total {
        return inner;
    }
    let positions: Vec<usize> = (total - n..total).collect();
    expand_to(&inner, &positions, total)
}

/// Full-cube all-ones table.
pub fn ones(cube: usize) -> Vec<K> {
    vec![K::ONE; 1 << cube]
}

// ---------------- the tape witness ----------------

pub struct TapeTables {
    pub log_t: u32,
    pub log_l2: u32,
    pub f_off: Vec<K>,
    pub f_offs: Vec<K>,
    pub f_lf: Vec<K>,
    /// Carry residuals R(a,b) = sum_i 2^i c_i of the integer additions below
    /// (characteristic 2: K(a) + K(b) + K(a+b) = K(R) — see `carry_residual`).
    /// f_rl[u] = R(f_off[u], f_lf[u]); f_rj[u + (j<<log_t)] = R(f_off[u], j).
    pub f_rl: Vec<K>,
    pub f_rj: Vec<K>,
    /// bit tables, same order as [`tape_component_lens`] (OFF, OFFS, LF5,
    /// CL, PB8, Q8, LH, CJ, OFFW, OFFSW, EQM_0..EQM_{lq-1}). Shared (Arc):
    /// every sumcheck that commits a component borrows the SAME table —
    /// the compact engine folds each table once per stage.
    /// [scale-memory DIET#9] bit-packed one bit/entry (byte-per-bit was
    /// ~1.5 GiB here at fib e21, 3 GiB at e22).
    pub bits: Vec<std::sync::Arc<msumcheck::BitTab>>,
    /// public output length.
    pub out_len: usize,
    /// public output bytes.
    pub output: Vec<u8>,
}

/// Carry residual of the integer addition a + b: R = sum_i 2^i c_i where
/// c_i is the carry INTO bit i (c_0 = 0, c_{i+1} = maj(a_i, b_i, c_i)).
/// The sum bits satisfy (a+b)_i = a_i XOR b_i XOR c_i, so as field
/// embeddings in characteristic 2:
///   K(a) + K(b) + K(a+b) = K(a^b^(a+b)) = K(R).
/// This is the exact correction term for field-valued sumchecks that state
/// integer-successor identities (S1: OFFS = OFF + LF; S4: q = OFF + j) —
/// without it the identities fail on any witness whose addition carries
/// (the pre-2026-10-18 S1/S4 failed e2e on stream-copy/varint/lz4).
pub fn carry_residual(a: u64, b: u64) -> K {
    let mut c = 0u64;
    let mut r = 0u128;
    for i in 0..64usize {
        r |= ((c & 1) as u128) << i;
        let ai = (a >> i) & 1;
        let bi = (b >> i) & 1;
        // maj(ai, bi, c&1)
        c = (ai & bi) | (ai & c) | (bi & c);
    }
    K(r)
}

pub fn build_tape_tables(
    w_bits: &mspartan::WitnessBits,
    tape_base: usize,
    output: &[u8],
    log_t: u32,
) -> Result<TapeTables, String> {
    let t = 1usize << log_t;
    if w_bits.rows() != t {
        return Err(format!("trace rows {} != T {t}", w_bits.rows()));
    }
    // [scale-memory] packed-bit read with the old `.get(col).unwrap_or(0)`
    // pad semantics (out-of-range columns read 0).
    let wb = |u: usize, col: usize| -> u8 { w_bits.bit_padded(u, col) & 1 };
    let len = |u: usize| -> u64 {
        (0..4)
            .map(|i| (wb(u, tape_base + 64 + i) as u64) << i)
            .sum()
    };
    for u in 0..t {
        if len(u) > 8 {
            return Err(format!("tape_len(u={u}) = {} > 8", len(u)));
        }
    }
    let out_len = output.len();
    let l2 = out_len.max(1).next_power_of_two();
    if t * 8 < out_len {
        return Err("output exceeds total tape capacity".into());
    }
    let log_l2 = l2.trailing_zeros();
    let mut f_off = vec![K::ZERO; t];
    let mut f_offs = vec![K::ZERO; t];
    let mut f_lf = Vec::with_capacity(t);
    let mut acc = 0u64;
    for u in 0..t {
        f_off[u] = K(acc as u128);
        f_lf.push(K(len(u) as u128));
        acc += len(u);
        f_offs[u] = K(acc as u128);
    }
    if acc as usize != out_len {
        return Err(format!(
            "trace tape emits {acc} bytes, public output is {out_len}"
        ));
    }
    // Carry residuals for the field-valued integer-successor identities.
    let f_rl: Vec<K> = (0..t)
        .map(|u| carry_residual(f_off[u].0 as u64, f_lf[u].0 as u64))
        .collect();
    let mut f_rj = vec![K::ZERO; t * 8];
    for u in 0..t {
        for j in 0..8usize {
            f_rj[u + (j << log_t as usize)] = carry_residual(f_off[u].0 as u64, j as u64);
        }
    }
    // Carry-BIT tables (committed): cl[u][i] = carry into bit i of
    // OFF(u) + len(u); cj[u][j][i] = carry into bit i of OFF(u) + j.
    let maj3 = |a: u64, b: u64, c: u64| (a & b) | (a & c) | (b & c);
    let mut cl = msumcheck::BitTab::zeroed(t * 32);
    for u in 0..t {
        let a = f_off[u].0 as u64;
        let b = f_lf[u].0 as u64;
        let mut c = 0u64;
        for i in 0..32usize {
            if c & 1 == 1 {
                cl.set_bit(u + (i << log_t as usize));
            }
            c = maj3((a >> i) & 1, (b >> i) & 1, c);
        }
    }
    let mut cj = msumcheck::BitTab::zeroed(t * 8 * 32);
    for u in 0..t {
        for j in 0..8usize {
            let a = f_off[u].0 as u64;
            let jj = j as u64;
            let mut c = 0u64;
            for i in 0..32usize {
                if c & 1 == 1 {
                    cj.set_bit(u + (j << log_t as usize) + (i << (log_t as usize + 3)));
                }
                c = maj3((a >> i) & 1, (jj >> i) & 1, c);
            }
        }
    }
    let _ = &f_rl;
    let _ = &f_rj;
    // [bit-sliced EQM routing, 2026-10-22] The one-hot (u, j, q) WPJ table
    // is GONE with its 2^(log_t+3+lq)-bit G block. The routing lives in
    // lq eq-match components EQM_k(u, j, qt:1) = 1 ⊕ qt ⊕ qb_k(u,j),
    // qb_k = bit k of OFF(u)+j (own layout idx = u | j<<lt | qt<<(lt+3));
    // S4b pins them to OFF/j/CJ, S2n/S3n use them as the eq(q, qb(u,j))
    // match factors (docs/SOUNDNESS.md "TAPE BIT-SLICED EQM ROUTING").
    let mut eqm: Vec<std::sync::Arc<msumcheck::BitTab>> = Vec::with_capacity(log_l2 as usize);
    for k in 0..log_l2 as usize {
        let mut t8 = msumcheck::BitTab::zeroed(t * 8 * 2);
        for u in 0..t {
            for j in 0..8usize {
                let qb = ((f_off[u].0 as u64 + j as u64) >> k) & 1;
                let base = u + (j << log_t as usize);
                if qb == 0 {
                    t8.set_bit(base); // qt = 0
                }
                if qb == 1 {
                    t8.set_bit(base + (1usize << (log_t as usize + 3))); // qt = 1
                }
            }
        }
        eqm.push(std::sync::Arc::new(t8));
    }
    let cbits = (log_t as usize + 4).next_power_of_two();
    // Component layout: idx = low + (i << low_vars) (low var is the LSB).
    let enc_bits = |vals: &[u64], per: usize, low_vars: u32| -> msumcheck::BitTab {
        let mut b = msumcheck::BitTab::zeroed(vals.len() * per);
        for (u, &v) in vals.iter().enumerate() {
            for i in 0..per {
                if (v >> i) & 1 == 1 {
                    b.set_bit(u + (i << low_vars));
                }
            }
        }
        b
    };
    let mut q8 = msumcheck::BitTab::zeroed(l2 * 8);
    for (q, ob) in output.iter().enumerate() {
        for b in 0..8 {
            if (ob >> b) & 1 == 1 {
                q8.set_bit(q + (b << log_l2));
            }
        }
    }
    let mut pb8 = msumcheck::BitTab::zeroed(t * 64);
    for u in 0..t {
        for col in 0..64 {
            if wb(u, tape_base + col) == 1 {
                pb8.set_bit(u + (col << log_t));
            }
        }
    }
    let mut lh = msumcheck::BitTab::zeroed(t * 16);
    for u in 0..t {
        for l in 0..16usize {
            if len(u) as usize == l {
                lh.set_bit(u + (l << log_t));
            }
        }
    }
    let mut bits = vec![
        std::sync::Arc::new(enc_bits(
            &f_off.iter().map(|k| k.0 as u64).collect::<Vec<_>>(),
            32,
            log_t,
        )),
        std::sync::Arc::new(enc_bits(
            &f_offs.iter().map(|k| k.0 as u64).collect::<Vec<_>>(),
            32,
            log_t,
        )),
        std::sync::Arc::new(enc_bits(
            &f_lf.iter().map(|k| k.0 as u64).collect::<Vec<_>>(),
            32,
            log_t,
        )),
        std::sync::Arc::new(cl),
        std::sync::Arc::new(pb8),
        std::sync::Arc::new(q8),
        std::sync::Arc::new(lh),
        std::sync::Arc::new(cj),
        std::sync::Arc::new(enc_bits(
            &f_off.iter().map(|k| k.0 as u64).collect::<Vec<_>>(),
            64,
            log_t,
        )),
        std::sync::Arc::new(enc_bits(
            &f_offs.iter().map(|k| k.0 as u64).collect::<Vec<_>>(),
            64,
            log_t,
        )),
    ];
    bits.extend(eqm);
    Ok(TapeTables {
        log_t,
        log_l2,
        output: output.to_vec(),
        bits,
        out_len,
        f_off,
        f_offs,
        f_lf,
        f_rl,
        f_rj,
    })
}

// ---------------- sumcheck layer ----------------

#[derive(Clone)]
pub enum FacKind {
    /// Committed bit table (component code); the claim point maps cube
    /// variable positions[k] of the factor's k-th own variable.
    Base(u32, Vec<usize>),
    /// Prover-known table, bound elsewhere (encoding identities). Carries
    /// its cube positions so the verifier derives the per-round degree
    /// schedule (RS-0) from public structure.
    Derived(Vec<usize>),
    /// Verifier-computable; both sides build identical tables. Positions
    /// come from the matching PubTab in product order (EqAt positions /
    /// DeltaZero-BitsLinear-LessThan from..to / Small vars / Ones empty).
    Public,
    /// A factor over the committed ROM bit table; claims go to the dedicated
    /// cm_ROM opening (not the G mosaic). Positions are the ROM cube
    /// prefix 0..rom_cube_vars.
    Rom,
}

#[derive(Clone)]
pub struct Factor {
    pub kind: FacKind,
    pub cf: msumcheck::CFactor,
}

/// Prefix positions 0..n (factor's own vars are the cube's low vars).
pub fn pref(n: usize) -> Vec<usize> {
    (0..n).collect()
}

pub fn fac(kind: FacKind, cf: impl Into<msumcheck::CFactor>) -> Factor {
    Factor {
        kind,
        cf: cf.into(),
    }
}

/// Small-table factor at explicit cube positions.
pub fn fac_t(kind: FacKind, src: Vec<K>, pos: Vec<usize>) -> Factor {
    Factor {
        kind,
        cf: msumcheck::CFactor::tab(src, pos),
    }
}

/// eq(pt, ·) at explicit ascending cube positions.
pub fn fac_eq(kind: FacKind, pt: Vec<K>, pos: Vec<usize>) -> Factor {
    Factor {
        kind,
        cf: msumcheck::CFactor::eq(pt, pos),
    }
}

/// [`fac_eq`] with a constant multiplier (RS-3 batch arm weights): the
/// scalar rides the eq factor (empty positions — no degree change, no
/// extra factor reference) and multiplies every value the factor
/// contributes.
pub fn fac_eq_scaled(kind: FacKind, pt: Vec<K>, pos: Vec<usize>, scalar: F256) -> Factor {
    Factor {
        kind,
        cf: msumcheck::CFactor::Eq { pt, pos, scalar },
    }
}

/// Committed factor with the component's OWN vars at `pos` of the sumcheck
/// cube: the FacKind carries `pos` (component-length, for the claim point),
/// the engine table is the component expanded over the full cube.
pub fn bexp(
    code: u32,
    bits: &std::sync::Arc<msumcheck::BitTab>,
    pos: &[usize],
    _cube: usize,
) -> Factor {
    Factor {
        kind: FacKind::Base(code, pos.to_vec()),
        cf: msumcheck::CFactor::tab8p(bits.clone(), pos.to_vec()),
    }
}

/// Naive full-cube materialization of a compact factor onto the K lattice
/// (diagnostic diff harness only): out[e] = value of the factor at cube
/// point e, with bit k of the source index = cube variable pos[k].
fn materialize_k(cf: &msumcheck::CFactor, num_vars: usize) -> Vec<mfield::K> {
    use msumcheck::CFactor;
    let gather = |pos: &[usize], e: usize| -> usize {
        let mut idx = 0usize;
        for (k, &p) in pos.iter().enumerate() {
            idx |= ((e >> p) & 1) << k;
        }
        idx
    };
    let mut out = Vec::with_capacity(1usize << num_vars);
    for e in 0..(1usize << num_vars) {
        let v: mfield::K = match cf {
            CFactor::Tab { src, pos } => mfield::K(src[gather(pos, e)].lo.0 as u128),
            CFactor::Tab8 { src, pos } => mfield::K(src[gather(pos, e)] as u128),
            CFactor::Tab8p { src, pos } => mfield::K(src.bit(gather(pos, e)) as u128),
            CFactor::Sparse8 { sup, pos } => {
                let idx = gather(pos, e) as u64;
                match sup.binary_search_by_key(&idx, |(i, _)| *i) {
                    Ok(k) => mfield::K(sup[k].1.lo.0 as u128),
                    Err(_) => mfield::K::ZERO,
                }
            }
            CFactor::Eq { pt, pos, scalar } => {
                let mut v = mfield::K(scalar.lo.0 as u128);
                for (k, &p) in pos.iter().enumerate() {
                    let bit = (e >> p) & 1;
                    v = v * if bit == 1 {
                        pt[k]
                    } else {
                        mfield::K(1u128).add(pt[k])
                    };
                }
                v
            }
            CFactor::Bits {
                pos,
                weights,
                offset,
            } => {
                let mut v = mfield::K(offset.lo.0 as u128);
                for (k, &p) in pos.iter().enumerate() {
                    if (e >> p) & 1 == 1 {
                        v = v + weights[k];
                    }
                }
                v
            }
            CFactor::Const { v } => mfield::K(v.lo.0 as u128),
        };
        out.push(v);
    }
    out
}

pub struct ScSpec {
    pub num_vars: usize,
    pub claim: K,
    pub domv: u32,
    pub products: Vec<Vec<Factor>>,
    /// Public tables in flattened order (both sides build these).
    pub public_tabs: Vec<Vec<K>>,
    /// PROVER-ONLY sparse driver hints, parallel to `products` (empty =
    /// none): each Some is a factor whose support contains the product's
    /// nonzero set, so the compact engine enumerates hint-support x free
    /// vars instead of the dense cube. Rounds/finals are identical to the
    /// dense walk (omitted points are zero); the verifier never sees
    /// them ([bit-sliced EQM routing driver, 2026-10-22]).
    pub drivers: Vec<Option<msumcheck::CFactor>>,
}

#[derive(Clone)]
pub struct ScProof {
    pub rounds: Vec<Vec<F256>>,
    pub finals: Vec<F256>,
}

pub struct TsBridge<'a>(pub &'a mut Transcript);
impl msumcheck::ChallengeSource for TsBridge<'_> {
    fn challenge_field(&mut self, domv: u32) -> K {
        self.0.challenge_field(domv)
    }

    fn challenge_field256(&mut self, domv: u32) -> F256 {
        self.0.challenge_field256(domv)
    }
}

pub fn sc_prove(
    spec: &ScSpec,
    tape_map: Option<(u32, usize, usize, usize)>,
    ts: &mut Transcript,
) -> (ScProof, Vec<(u32, Vec<F256>, F256)>) {
    let products: Vec<Vec<msumcheck::CFactor>> = spec
        .products
        .iter()
        .map(|p| p.iter().map(|f| f.cf.clone()).collect())
        .collect();
    let mut rec = RecordingBridge {
        ts,
        chal: Vec::with_capacity(spec.num_vars),
        dom: spec.domv,
    };
    let (rounds, finals) = msumcheck::prove_compact_hinted(
        products,
        &spec.drivers,
        spec.num_vars,
        &mut rec,
        spec.domv,
        msumcheck::engine_threads(),
    )
    .unwrap_or_else(|e| panic!("sumcheck prove ({} vars): {e:?}", spec.num_vars));
    if std::env::var("MAGNETAR_SC_HASH").is_ok() {
        let mut acc: u128 = 0;
        for r in &rounds {
            for c in r {
                acc ^= c.lo.0.rotate_left(7) ^ c.hi.0.rotate_right(11);
            }
        }
        for f in &finals {
            for c in f {
                acc ^= c.lo.0 ^ c.hi.0;
            }
        }
        eprintln!(
            "[sc-hash] vars={} rounds={} fin={:032x}",
            spec.num_vars,
            rounds.len(),
            acc
        );
    }
    let flat: Vec<F256> = finals.iter().flatten().copied().collect();
    let rho = rec.chal.clone();
    // Diagnostic diff harness (env-gated, off by default): replay the
    // recorded challenges through a MATERIALIZED SumcheckBuilder over the
    // same factors and diff every round polynomial. Localizes compact-
    // engine shape bugs without touching outputs.
    if std::env::var("MAGNETAR_DIFF_REF").is_ok() {
        let mat: Vec<Vec<Vec<mfield::K>>> = spec
            .products
            .iter()
            .map(|p| {
                p.iter()
                    .map(|f| materialize_k(&f.cf, spec.num_vars))
                    .collect()
            })
            .collect();
        let mut b = msumcheck::SumcheckBuilder::try_new(mat)
            .unwrap()
            .with_threads(1);
        let mut mismatched = false;
        for r in 0..spec.num_vars {
            let want = b.round_polynomial();
            // [RS-0] the engine emits the tight per-round polynomial
            // (d_r+1 coefficients; higher coefficients are exactly zero);
            // compare value-wise with zero padding against the uniform
            // reference oracle.
            let n = want.len().max(rounds[r].len());
            let mut got_p = rounds[r].clone();
            let mut want_p = want.clone();
            got_p.resize(n, F256::ZERO);
            want_p.resize(n, F256::ZERO);
            if want_p != got_p {
                mismatched = true;
                eprintln!(
                    "DIFF_REF MISMATCH num_vars={} round={} got={:?} want={:?}",
                    spec.num_vars, r, rounds[r], want
                );
                // Per-product localization: single-product engine run with
                // replayed challenges vs single-product materialized run.
                for (pi, prod) in spec.products.iter().enumerate() {
                    let cfs: Vec<Vec<msumcheck::CFactor>> =
                        vec![prod.iter().map(|f| f.cf.clone()).collect()];
                    let mut rp = ReplayBridge {
                        chal: rho.clone(),
                        next: 0,
                        dom: spec.domv,
                    };
                    let (er, _) =
                        msumcheck::prove_compact(cfs, spec.num_vars, &mut rp, spec.domv, 1)
                            .unwrap();
                    let mut b2 = msumcheck::SumcheckBuilder::try_new(vec![prod
                        .iter()
                        .map(|f| materialize_k(&f.cf, spec.num_vars))
                        .collect::<Vec<_>>()])
                    .unwrap()
                    .with_threads(1);
                    let mut bad = None;
                    for rr in 0..spec.num_vars {
                        let w = b2.round_polynomial();
                        let nn = w.len().max(er[rr].len());
                        let mut w_p = w.clone();
                        let mut er_p = er[rr].clone();
                        w_p.resize(nn, F256::ZERO);
                        er_p.resize(nn, F256::ZERO);
                        if w_p != er_p {
                            bad = Some(rr);
                            eprintln!(
                                "DIFF_REF product={} round={} eng={:?} ref={:?}",
                                pi, rr, er[rr], w
                            );
                            break;
                        }
                        b2.bind(rho[rr]);
                    }
                    if bad.is_none() {
                        eprintln!("DIFF_REF product={} CLEAN", pi);
                    }
                }
                break;
            }
            b.bind(rho[r]);
        }
        // Factor dump (MAGNETAR_DUMP_FACTORS=path): serialize the spec's
        // CFactors + recorded challenges for standalone replay.
        if mismatched {
            if let Ok(path) = std::env::var("MAGNETAR_DUMP_FACTORS") {
                use std::io::Write;
                let mut f = std::io::BufWriter::new(std::fs::File::create(&path).unwrap());
                let put_u64 = |f: &mut dyn std::io::Write, v: u64| {
                    f.write_all(&v.to_le_bytes()).unwrap();
                };
                let put_f256 = |f: &mut dyn std::io::Write, v: F256| {
                    f.write_all(&v.lo.0.to_le_bytes()).unwrap();
                    f.write_all(&v.hi.0.to_le_bytes()).unwrap();
                };
                put_u64(&mut f, spec.num_vars as u64);
                put_u64(&mut f, rho.len() as u64);
                for c in &rho {
                    put_f256(&mut f, *c);
                }
                put_u64(&mut f, spec.products.len() as u64);
                for prod in &spec.products {
                    put_u64(&mut f, prod.len() as u64);
                    for fac in prod {
                        match &fac.cf {
                            msumcheck::CFactor::Eq { pt, pos, scalar } => {
                                f.write_all(&[0u8]).unwrap();
                                put_u64(&mut f, pt.len() as u64);
                                for k in pt {
                                    f.write_all(&k.0.to_le_bytes()).unwrap();
                                }
                                put_u64(&mut f, pos.len() as u64);
                                for p in pos {
                                    put_u64(&mut f, *p as u64);
                                }
                                put_f256(&mut f, *scalar);
                            }
                            msumcheck::CFactor::Tab { src, pos } => {
                                f.write_all(&[1u8]).unwrap();
                                put_u64(&mut f, src.len() as u64);
                                for v in src.iter() {
                                    put_f256(&mut f, *v);
                                }
                                put_u64(&mut f, pos.len() as u64);
                                for p in pos.iter() {
                                    put_u64(&mut f, *p as u64);
                                }
                            }
                            msumcheck::CFactor::Tab8 { src, pos } => {
                                f.write_all(&[2u8]).unwrap();
                                put_u64(&mut f, src.len() as u64);
                                f.write_all(src).unwrap();
                                put_u64(&mut f, pos.len() as u64);
                                for p in pos.iter() {
                                    put_u64(&mut f, *p as u64);
                                }
                            }
                            msumcheck::CFactor::Tab8p { src, pos } => {
                                f.write_all(&[6u8]).unwrap();
                                put_u64(&mut f, src.bits as u64);
                                f.write_all(&src.to_bytes()).unwrap();
                                put_u64(&mut f, pos.len() as u64);
                                for p in pos.iter() {
                                    put_u64(&mut f, *p as u64);
                                }
                            }
                            msumcheck::CFactor::Bits {
                                pos,
                                weights,
                                offset,
                            } => {
                                f.write_all(&[3u8]).unwrap();
                                put_u64(&mut f, pos.len() as u64);
                                for p in pos.iter() {
                                    put_u64(&mut f, *p as u64);
                                }
                                for k in weights {
                                    f.write_all(&k.0.to_le_bytes()).unwrap();
                                }
                                put_f256(&mut f, *offset);
                            }
                            msumcheck::CFactor::Sparse8 { sup, pos } => {
                                f.write_all(&[5u8]).unwrap();
                                put_u64(&mut f, sup.len() as u64);
                                for (i, w) in sup.iter() {
                                    put_u64(&mut f, *i);
                                    put_f256(&mut f, *w);
                                }
                                put_u64(&mut f, pos.len() as u64);
                                for p in pos.iter() {
                                    put_u64(&mut f, *p as u64);
                                }
                            }
                            msumcheck::CFactor::Const { v } => {
                                f.write_all(&[4u8]).unwrap();
                                put_f256(&mut f, *v);
                            }
                        }
                    }
                }
                drop(f);
                eprintln!("DUMP_FACTORS wrote {} ({} vars)", path, spec.num_vars);
            }
        }
    }
    let mut claims = Vec::new();
    let mut fi = 0usize;
    for prod in &spec.products {
        for f in prod {
            match &f.kind {
                FacKind::Base(code, pos) => {
                    let pt: Vec<F256> = pos.iter().map(|&p| rho[p]).collect();
                    claims.push((*code, pt, flat[fi]));
                }
                FacKind::Rom => {
                    claims.push((999, rho.clone(), flat[fi]));
                }
                _ => {}
            }
            fi += 1;
        }
    }
    (
        ScProof {
            rounds,
            finals: flat,
        },
        claims,
    )
}

/// Bridge that records the challenges it draws (prover-side claim points).
/// The engine draws F256 (D6); the recording stores the full F256 draw (the
/// legacy K view would lose the hi half and corrupt the claim points).
pub struct RecordingBridge<'a> {
    pub ts: &'a mut Transcript,
    pub chal: Vec<F256>,
    pub dom: u32,
}
impl msumcheck::ChallengeSource for RecordingBridge<'_> {
    fn challenge_field(&mut self, domv: u32) -> K {
        self.ts.challenge_field(domv)
    }

    fn challenge_field256(&mut self, domv: u32) -> F256 {
        let v = self.ts.challenge_field256(domv);
        if domv == self.dom {
            self.chal.push(v);
        }
        v
    }
}

/// Diagnostic bridge: replays a recorded challenge sequence (diff harness
/// only — lets a fresh single-product prove_compact run follow the exact
/// challenge path of the original full-spec run).
struct ReplayBridge {
    chal: Vec<F256>,
    next: usize,
    dom: u32,
}
impl msumcheck::ChallengeSource for ReplayBridge {
    fn challenge_field(&mut self, _domv: u32) -> K {
        K::ONE
    }

    fn challenge_field256(&mut self, domv: u32) -> F256 {
        if domv == self.dom {
            let v = self.chal[self.next.min(self.chal.len() - 1)];
            self.next += 1;
            v
        } else {
            F256::ONE
        }
    }
}

/// A verifier-side PUBLIC table, represented lazily. The tape/shout stage
/// verifiers only ever read each public table's MLE at the final sumcheck
/// challenge rho; materializing the 2^num_vars table for that single
/// evaluation made verify O(T). Every public table in these stages is one
/// of a handful of closed shapes whose MLE at a point is computable in
/// O(num_vars) or O(2^small) with the small factor independent of T.
/// `eval` is exactly `mle_eval256` of the materialized table (pinned by
/// `pubtab_shapes_match_materialized`).
#[derive(Clone, Debug)]
pub enum PubTab {
    /// eq(τ, ·) where variable k of τ sits at cube variable `positions[k]`;
    /// constant along the other cube variables.
    EqAt {
        point: Vec<K>,
        positions: Vec<usize>,
        /// Constant multiplier (RS-3 batch arm weights; ONE everywhere
        /// else). Never serialized; positions do not change, so the
        /// RS-0 degree schedule is unaffected.
        scalar: F256,
    },
    /// Indicator that the bits in [from, to) are ALL zero.
    DeltaZero { from: usize, to: usize },
    /// The all-ones table.
    Ones,
    /// Integer value of the bits in [from, to) as a field element
    /// (multilinear: sum_k 2^k · rho[from + k]).
    BitsLinear { from: usize, to: usize },
    /// MLE of a small K-valued table over explicit cube variables
    /// (table bit k of the local index <-> cube variable vars[k]).
    /// |vars| <= PUBTAB_SMALL_MAX keeps this independent of T.
    Small { vars: Vec<usize>, table: Vec<K> },
    /// Indicator that the integer value of the bits in [from, to) is
    /// strictly below `bound` (bit k of the local index <-> cube variable
    /// from+k, the [BitsLinear] convention). The lazy form of the tape
    /// stage's `want` table: [q < out_len] over lq vars. lq is unbounded
    /// (out_len up to 1 MiB per the guest ABI), so the O(2^lq) Small form
    /// is not admissible there — this closed form is O((to-from)^2).
    /// [2026-10-22] the hidden ruler's output-heavy draw (size class 2^14)
    /// died on exactly that: `PubTab::Small is O(2^vars)` at lq > 12.
    LessThan {
        from: usize,
        to: usize,
        bound: usize,
    },
}

pub const PUBTAB_SMALL_MAX: usize = 12;

impl PubTab {
    pub fn eval(&self, rho: &[F256]) -> F256 {
        match self {
            PubTab::EqAt {
                point,
                positions,
                scalar,
            } => {
                let mut acc = *scalar;
                for (k, &pos) in positions.iter().enumerate() {
                    let a = F256::from_k(point[k]);
                    let b = rho[pos];
                    acc = acc.mul(a.mul(b).add(F256::ONE.add(a).mul(F256::ONE.add(b))));
                }
                acc
            }
            PubTab::DeltaZero { from, to } => {
                let mut acc = F256::ONE;
                for j in *from..*to {
                    acc = acc.mul(F256::ONE.add(rho[j]));
                }
                acc
            }
            PubTab::Ones => F256::ONE,
            PubTab::BitsLinear { from, to } => {
                let mut acc = F256::ZERO;
                for (k, j) in (*from..*to).enumerate() {
                    acc = acc.add(F256::from_k(K(1u128 << k)).mul(rho[j]));
                }
                acc
            }
            PubTab::Small { vars, table } => {
                assert!(vars.len() <= PUBTAB_SMALL_MAX, "PubTab::Small is O(2^vars)");
                assert_eq!(table.len(), 1usize << vars.len());
                // Tensor fold at the point rho[vars]: 2^k F256 muls instead
                // of the per-entry Lagrange product (2^k * k muls). Bitwise
                // identical by the MLE definition (pinned by
                // pubtab_shapes_match_materialized).
                let mut pts: Vec<F256> = vars.iter().map(|&p| rho[p]).collect();
                let mut t: Vec<F256> = table.iter().map(|&v| F256::from_k(v)).collect();
                mpoly::mle_bind_all256(&mut t, &pts);
                let _ = &mut pts;
                t[0]
            }
            // [x < B] over n = to-from bits: for B < 2^n,
            //   [x < B] = sum_{j : b_j = 1} (1 + r_j) * prod_{k > j} sel(b_k, r_k)
            // with sel(1, r) = r, sel(0, r) = 1 + r (characteristic 2:
            // subtraction is addition — the DeltaZero arm uses the same
            // 1+rho form). B = 2^n is the all-ones table. O(n^2) muls.
            PubTab::LessThan { from, to, bound } => {
                let n = *to - *from;
                if *bound == 0 {
                    return F256::ZERO;
                }
                if *bound >= (1usize << n) {
                    return F256::ONE;
                }
                // sel[k] for k in 0..n: the equality selector with bit k of
                // bound at the point rho[from+k].
                let sel: Vec<F256> = (0..n)
                    .map(|k| {
                        let r = rho[*from + k];
                        if (*bound >> k) & 1 == 1 {
                            r
                        } else {
                            F256::ONE.add(r)
                        }
                    })
                    .collect();
                let mut acc = F256::ZERO;
                for j in 0..n {
                    if (*bound >> j) & 1 == 1 {
                        let mut term = F256::ONE.add(rho[*from + j]);
                        for k in j + 1..n {
                            term = term.mul(sel[k]);
                        }
                        acc = acc.add(term);
                    }
                }
                acc
            }
        }
    }
}

/// Cube positions of a public factor's PubTab (RS-0 schedule source):
/// every PubTab variant knows its own cube-variable span.
fn pubtab_positions(t: &PubTab) -> Vec<usize> {
    match t {
        PubTab::EqAt { positions, .. } => positions.clone(),
        PubTab::DeltaZero { from, to } => (*from..*to).collect(),
        PubTab::Ones => Vec::new(),
        PubTab::BitsLinear { from, to } => (*from..*to).collect(),
        PubTab::Small { vars, .. } => vars.clone(),
        PubTab::LessThan { from, to, .. } => (*from..*to).collect(),
    }
}

/// Per-round degree schedule from public structure (RS-0): d_r = max over
/// products of #{factors whose pos covers cube variable r}. Positions:
/// Base/Derived carry them in the kind, Public via the product-ordered
/// PubTabs, Rom as the 0..rom_cube_vars prefix. Must equal the engine's
/// emission schedule (pinned by every prove-verify roundtrip: a mismatch
/// fails the verifier's exact per-round length check loudly).
fn sc_round_degs(
    spec_kinds: &[Vec<FacKind>],
    num_vars: usize,
    rom_cube_vars: usize,
    public_tabs: &[PubTab],
) -> Vec<usize> {
    let mut rdegs = vec![0usize; num_vars];
    let mut pi = 0usize;
    for prod in spec_kinds {
        let mut prod_deg = vec![0usize; num_vars];
        for k in prod {
            let pos: Vec<usize> = match k {
                FacKind::Base(_, p) => p.clone(),
                FacKind::Derived(p) => p.clone(),
                FacKind::Rom => (0..rom_cube_vars).collect(),
                FacKind::Public => {
                    let p = pubtab_positions(&public_tabs[pi]);
                    pi += 1;
                    p
                }
            };
            for &v in &pos {
                prod_deg[v] += 1;
            }
        }
        for (v, &pd) in prod_deg.iter().enumerate() {
            if pd > rdegs[v] {
                rdegs[v] = pd;
            }
        }
    }
    // degenerate rounds (no factor covers var r): the prover encodes the
    // constant univariate as [c, 0] (degree 1, zero head) — clamp to match.
    for d in rdegs.iter_mut() {
        *d = (*d).max(1);
    }
    rdegs
}

/// Verify: replay rounds (FS), rebuild the closing value from claimed
/// factor finals, check public finals against the lazy verifier tables at
/// rho, and emit Base claims as (component, rho-prefix point, value).
/// Round r must carry exactly d_r+1 coefficients with d_r the public
/// per-round degree schedule (RS-0; the prover emits the same tight
/// polynomials — coefficients above d_r are zero).
pub fn sc_verify(
    spec_kinds: &[Vec<FacKind>],
    num_vars: usize,
    rom_cube_vars: usize,
    claim: F256,
    domv: u32,
    public_tabs: &[PubTab],
    proof: &ScProof,
    ts: &mut Transcript,
    tape_map: Option<(u32, usize, usize, usize)>, // (seg code, lt, lq, alloc)
) -> Result<(Vec<F256>, Vec<(u32, Vec<F256>, F256)>), String> {
    let total_factors: usize = spec_kinds.iter().map(|p| p.len()).sum();
    if proof.finals.len() != total_factors {
        return Err(format!(
            "finals {} != factors {total_factors}",
            proof.finals.len()
        ));
    }
    let mut rebuilt = F256::ZERO;
    let mut fi = 0usize;
    let mut base_occ: Vec<(u32, Vec<usize>, usize)> = Vec::new(); // (code, pos, flat idx)
    for prod in spec_kinds {
        let mut acc = F256::ONE;
        for k in prod {
            let v = proof.finals[fi];
            if let FacKind::Base(code, pos) = k {
                base_occ.push((*code, pos.clone(), fi));
            }
            if matches!(k, FacKind::Rom) {
                base_occ.push((999, (0..rom_cube_vars).collect(), fi));
            }
            acc = acc * v;
            fi += 1;
        }
        rebuilt = rebuilt + acc;
    }
    let rdegs = sc_round_degs(spec_kinds, num_vars, rom_cube_vars, public_tabs);
    let rho = msumcheck::verify_sched(
        claim,
        &proof.rounds,
        &rdegs,
        rebuilt,
        &mut TsBridge(ts),
        domv,
    )
    .map_err(|e| format!("sumcheck: {e:?}"))?;
    // Public finals: fold the verifier table at rho.
    let mut pi = 0usize;
    let mut fj = 0usize;
    for prod in spec_kinds {
        for k in prod {
            let v = proof.finals[fj];
            fj += 1;
            if matches!(k, FacKind::Public) {
                let tab = &public_tabs[pi];
                pi += 1;
                if tab.eval(&rho) != v {
                    return Err(format!(
                        "public factor final mismatch (public #{pi}, rho {})",
                        rho.len()
                    ));
                }
            }
        }
    }
    let mut claims: Vec<(u32, Vec<F256>, F256)> = base_occ
        .into_iter()
        .map(|(code, pos, idx)| {
            let pt: Vec<F256> = pos.iter().map(|&p| rho[p]).collect();
            (code, pt, proof.finals[idx])
        })
        .collect();
    Ok((rho, claims))
}

// ---------------- the tape stage ----------------

/// Wire proof: sumchecks S1, S1a, S1b, S1c, S2a, S2b, S2c, S3, S4, S5 in
/// this fixed order, plus the D4 prover values.
pub struct TapeStageProof {
    pub scs: Vec<ScProof>,
    /// D4 paired-claim value (PB8 == tape bytes at the transcript point).
    pub d4: K,
}

/// Draw a fresh point of n challenges.
pub fn fresh_point(n: usize, ts: &mut Transcript) -> Vec<K> {
    (0..n).map(|_| ts.challenge_field(dom::TWIST)).collect()
}

/// Field-value table over the (u) cube replicated into `cube`.
pub fn rep_u(tab: &[K], lt: usize, cube: usize) -> Vec<K> {
    replicate(tab, lt, cube)
}

/// pow2 public table for an encoding cube (u: lt, i: per): value 2^i.
pub fn pow2_u_i(cube: usize, lt: usize, per: usize) -> Vec<K> {
    let mut v = Vec::with_capacity(1 << cube);
    for idx in 0..(1usize << cube) {
        let i = idx >> lt;
        v.push(K(1u128 << (i.min(per - 1) + (i / per) * 0)));
    }
    v
}

/// Field(j) over the (u, j, q) cube (value = j index as field).
fn jf_ujq(cube: usize, lt: usize) -> Vec<K> {
    let mut v = Vec::with_capacity(1 << cube);
    for idx in 0..(1usize << cube) {
        let j = (idx >> lt) & 7;
        v.push(K(j as u128));
    }
    v
}

/// Field(q) over the (u, j, q) cube (value = q index as field).
fn qf_ujq(cube: usize, lt: usize) -> Vec<K> {
    let mut v = Vec::with_capacity(1 << cube);
    for idx in 0..(1usize << cube) {
        let q = idx >> (lt + 3);
        v.push(K(q as u128));
    }
    v
}

/// 2^i over the i:5 subcube (32 entries).
fn pow2_i_tab() -> Vec<K> {
    (0..32usize).map(|i| K(1u128 << i)).collect()
}

/// pow2 expanded over a (.., i:5) cube with the i vars at [lt..lt+5).
fn pow2_u_pub(cube: usize, lt: usize) -> Vec<K> {
    expand_to(&pow2_i_tab(), &(lt..cube).collect::<Vec<_>>(), cube)
}

/// successor delta over (i:5, i':5): 1 iff i' = i+1 (i < 31).
fn succ_delta_tab() -> Vec<K> {
    let mut v = vec![K::ZERO; 1024];
    for i in 0..31usize {
        v[i | ((i + 1) << 5)] = K::ONE;
    }
    v
}

/// corner delta over (i:5, i':5): 1 iff (i, i') == (a, b).
fn corner_delta_tab(a: usize, b: usize) -> Vec<K> {
    let mut v = vec![K::ZERO; 1024];
    v[a | (b << 5)] = K::ONE;
    v
}

/// (i:5, c:alloc) selector for the trace len columns: 1 iff c == 64 + i
/// (i < 4 — the 4 len bit-columns sit at tape cols 64..68).
fn len_sel_tab(alloc: usize) -> Vec<K> {
    let mut v = vec![K::ZERO; 32 * (1usize << alloc)];
    for i in 0..4usize {
        v[i | ((64 + i) << 5)] = K::ONE;
    }
    v
}

/// (i:5, c:alloc) pin for the zero-extended half: 1 iff i >= 4 and c == 0.
fn len_zero_hi_tab(alloc: usize) -> Vec<K> {
    let mut v = vec![K::ZERO; 32 * (1usize << alloc)];
    for i in 4..32usize {
        v[i] = K::ONE;
    }
    v
}

/// c:cb delta at zero: 1 iff c == 0.
fn c0_delta_tab(cb: usize) -> Vec<K> {
    let mut v = vec![K::ZERO; 1usize << cb];
    v[0] = K::ONE;
    v
}

/// 2^i over i:6 (64 entries).
fn pow2_64_tab() -> Vec<K> {
    (0..64usize).map(|i| K(1u128 << i)).collect()
}

/// 1-var delta at zero (gates the 6th i-var): [1, 0].
fn i6_zero_tab() -> Vec<K> {
    vec![K::ONE, K::ZERO]
}

/// i:6 delta at 32 (1 iff the 6-bit index equals 32).
fn i6_32_tab() -> Vec<K> {
    let mut v = vec![K::ZERO; 64];
    v[32] = K::ONE;
    v
}

/// i:5 delta at zero: 1 iff i == 0 (32 entries).
fn i0_delta_tab() -> Vec<K> {
    let mut v = vec![K::ZERO; 32];
    v[0] = K::ONE;
    v
}

/// bit i of j over (j:3, i:5): (j >> i) & 1 for i < 3, else 0.
fn j_bit_tab() -> Vec<K> {
    let mut v = vec![K::ZERO; 256];
    for j in 0..8usize {
        for i in 0..3usize {
            v[j | (i << 3)] = K(((j >> i) & 1) as u128);
        }
    }
    v
}

/// [j < l] over the (j:3, l:4) sub-cube (128 entries; idx = j | l<<3) —
/// the emission-flag selector used by S2n/S3n.
fn lt4_tab() -> Vec<K> {
    let mut v = vec![K::ZERO; 128];
    for j in 0..8usize {
        for l in 0..16usize {
            v[j | (l << 3)] = if j < l { K::ONE } else { K::ZERO };
        }
    }
    v
}

/// LT4(j < l) over the (u, j:3, q, l:4) cube.
/// [j < l] over the (u, j, q, l) cube (DEAD: the S5 verify path builds the
/// 128-entry Small form inline; removed with the dense builder 2026-10-22).

/// [x < B] over the (q, c) cube (DEAD: the verify path builds PubTabs
/// lazily — LessThan is its closed form; removed with the dense builder
/// 2026-10-22).

pub struct TapeStage {
    pub lt: usize,
    pub lq: usize,
    pub cbits: usize,
    pub out_len: usize,
}

impl TapeStage {
    pub fn new(log_t: u32, log_l2: u32, out_len: usize) -> TapeStage {
        TapeStage {
            lt: log_t as usize,
            lq: log_l2 as usize,
            cbits: (log_t as usize + 4).next_power_of_two(),
            out_len,
        }
    }

    // cubes
    fn c_u(&self) -> usize {
        self.lt
    }
    /// Encoding cube (u, e: `bits`-bit encoding) — vars = lt + log2(bits).
    fn c_ui(&self, bits: usize) -> usize {
        self.lt + bits.trailing_zeros() as usize
    }
    fn c_ujq(&self) -> usize {
        self.lt + 3 + self.lq
    }
    fn c_ujqb(&self) -> usize {
        self.c_ujq() + 3
    }
    fn c_ujql(&self) -> usize {
        self.c_ujq() + 4
    }
    fn c_qc(&self) -> usize {
        self.lq + self.cbits.trailing_zeros() as usize
    }
}

/// Prover side. `tape_bits` = the W tape-ALLOC component bit table
/// (idx = u + col<<lt, col in 0..128: bytes 0..64, len 64..68).
pub fn prove_tape(
    tt: &TapeTables,
    tape_code: u32,
    tape_alloc_vars: usize, // 7 for the 128-wide tape alloc
    tape_bits: &std::sync::Arc<msumcheck::BitTab>,
    ts: &mut Transcript,
) -> Result<(TapeStageProof, Vec<(u32, Vec<F256>, F256)>), String> {
    let st = TapeStage::new(tt.log_t, tt.log_l2, tt.out_len);
    let mut scs = Vec::new();
    let mut claims: Vec<(u32, Vec<F256>, F256)> = Vec::new();
    let mut d4_value = K::ZERO;

    // ---- S1v: value identity OFF + LF + OFFS + R = 0 over (u, i:5) ----
    // All factors are committed bits or public: val(X) = sum_i 2^i X_i, so
    // sum_u eq_u*(valOFF + valLF + valOFFS + valCL) = 0 states, with the
    // S1c chain making CL the true carry vector, that
    // OFFS(u) = OFF(u) + len(u) AS INTEGERS (char 2: a+b = a xor b xor R).
    {
        let cube = st.lt + 5;
        let pu = fresh_point(st.lt, ts);
        let eq_u = fac_eq(FacKind::Public, pu, (0..st.lt).collect());
        let pow2 = fac_t(FacKind::Public, pow2_i_tab(), (st.lt..cube).collect());
        let spec = ScSpec {
            num_vars: cube,
            claim: K::ZERO,
            domv: dom::TWIST,
            products: vec![
                vec![
                    eq_u.clone(),
                    pow2.clone(),
                    fac(
                        FacKind::Base(AUX_OFF, pref(cube)),
                        msumcheck::CFactor::tab8p(tt.bits[0].clone(), pref(cube)),
                    ),
                ],
                vec![
                    eq_u.clone(),
                    pow2.clone(),
                    fac(
                        FacKind::Base(AUX_LF5, pref(cube)),
                        msumcheck::CFactor::tab8p(tt.bits[2].clone(), pref(cube)),
                    ),
                ],
                vec![
                    eq_u.clone(),
                    pow2.clone(),
                    fac(
                        FacKind::Base(AUX_OFFS, pref(cube)),
                        msumcheck::CFactor::tab8p(tt.bits[1].clone(), pref(cube)),
                    ),
                ],
                vec![
                    eq_u.clone(),
                    pow2,
                    fac(
                        FacKind::Base(AUX_CL, pref(cube)),
                        msumcheck::CFactor::tab8p(tt.bits[3].clone(), pref(cube)),
                    ),
                ],
            ],
            public_tabs: Vec::new(),
            drivers: Vec::new(),
        };
        let (scf, cls) = sc_prove(
            &spec,
            tape_map_opt(scs.len(), tape_code, st.lt, st.lq, tape_alloc_vars),
            ts,
        );
        scs.push(scf);
        claims.extend(cls);
        crate::c3::tmark("tp:S1");
        crate::c3::rmark("tp:S1");
    }
    // ---- S1c: CL is the carry chain of OFF + len over (u, i:5, i':5) ----
    // successor-deltas keep every factor public or committed:
    //   [i'=i+1]*(CL(u,i') + OFF_i*LF_i + OFF_i*CL_i + LF_i*CL_i)
    // + [i=0=i']*CL(u,0) + [i=31=i']*OFF_31*CL_31  == 0
    // (len bits live only in LF5's low 4; LF_i = 0 for i>=4 is forced by S1t).
    {
        let cube = st.lt + 10;
        let pt = fresh_point(cube, ts);
        let eqt = fac_eq(FacKind::Public, pt, (0..cube).collect());
        let dsucc = fac_t(
            FacKind::Public,
            succ_delta_tab(),
            (st.lt..st.lt + 5).chain(st.lt + 5..st.lt + 10).collect(),
        );
        let d00 = fac_t(
            FacKind::Public,
            corner_delta_tab(0, 0),
            (st.lt..st.lt + 5).chain(st.lt + 5..st.lt + 10).collect(),
        );
        let d31 = fac_t(
            FacKind::Public,
            corner_delta_tab(31, 31),
            (st.lt..st.lt + 5).chain(st.lt + 5..st.lt + 10).collect(),
        );
        let pos_ui: Vec<usize> = (0..st.lt).chain(st.lt..st.lt + 5).collect();
        let pos_ui2: Vec<usize> = (0..st.lt).chain(st.lt + 5..st.lt + 10).collect();
        let spec = ScSpec {
            num_vars: cube,
            claim: K::ZERO,
            domv: dom::TWIST,
            products: vec![
                vec![
                    eqt.clone(),
                    dsucc.clone(),
                    bexp(AUX_CL, &tt.bits[3], &pos_ui2, cube),
                ],
                vec![
                    eqt.clone(),
                    d00.clone(),
                    bexp(AUX_CL, &tt.bits[3], &pos_ui, cube),
                ],
                vec![
                    eqt.clone(),
                    dsucc.clone(),
                    bexp(AUX_OFF, &tt.bits[0], &pos_ui, cube),
                    bexp(AUX_LF5, &tt.bits[2], &pos_ui, cube),
                ],
                vec![
                    eqt.clone(),
                    dsucc.clone(),
                    bexp(AUX_OFF, &tt.bits[0], &pos_ui, cube),
                    bexp(AUX_CL, &tt.bits[3], &pos_ui, cube),
                ],
                vec![
                    eqt.clone(),
                    dsucc.clone(),
                    bexp(AUX_LF5, &tt.bits[2], &pos_ui, cube),
                    bexp(AUX_CL, &tt.bits[3], &pos_ui, cube),
                ],
                vec![
                    eqt,
                    d31.clone(),
                    bexp(AUX_OFF, &tt.bits[0], &pos_ui, cube),
                    bexp(AUX_CL, &tt.bits[3], &pos_ui, cube),
                ],
            ],
            public_tabs: Vec::new(),
            drivers: Vec::new(),
        };
        let (scf, cls) = sc_prove(
            &spec,
            tape_map_opt(scs.len(), tape_code, st.lt, st.lq, tape_alloc_vars),
            ts,
        );
        scs.push(scf);
        claims.extend(cls);
        crate::c3::tmark("tp:S1");
        crate::c3::rmark("tp:S1");
    }
    // ---- S1t: LF5 ties to the trace tape segment over (u, i:5, c:alloc) ----
    //   [c = 64+i]*(Tape(u,c) + LF5(u,i)) + [i>=4, c=0]*LF5(u,i) == 0
    // pins LF5's low 4 bits to the trace len columns and the rest to zero.
    {
        let cube = st.lt + 5 + tape_alloc_vars;
        let pt = fresh_point(cube, ts);
        let eqt = fac_eq(FacKind::Public, pt, (0..cube).collect());
        let ds = fac_t(
            FacKind::Public,
            len_sel_tab(tape_alloc_vars),
            (st.lt..st.lt + 5).chain(st.lt + 5..cube).collect(),
        );
        let dz4 = fac_t(
            FacKind::Public,
            len_zero_hi_tab(tape_alloc_vars),
            (st.lt..st.lt + 5).chain(st.lt + 5..cube).collect(),
        );
        // tape component layout: col low, u high (tape_bits idx = (u<<alloc)|col).
        let pos_tape: Vec<usize> = (st.lt + 5..cube).chain(0..st.lt).collect();
        let pos_ui: Vec<usize> = (0..st.lt).chain(st.lt..st.lt + 5).collect();
        let spec = ScSpec {
            num_vars: cube,
            claim: K::ZERO,
            domv: dom::TWIST,
            products: vec![
                vec![
                    eqt.clone(),
                    ds.clone(),
                    bexp(tape_code, tape_bits, &pos_tape, cube),
                ],
                vec![eqt.clone(), ds, bexp(AUX_LF5, &tt.bits[2], &pos_ui, cube)],
                vec![eqt, dz4, bexp(AUX_LF5, &tt.bits[2], &pos_ui, cube)],
            ],
            public_tabs: Vec::new(),
            drivers: Vec::new(),
        };
        let (scf, cls) = sc_prove(
            &spec,
            tape_map_opt(scs.len(), tape_code, st.lt, st.lq, tape_alloc_vars),
            ts,
        );
        scs.push(scf);
        claims.extend(cls);
        crate::c3::tmark("tp:S1");
        crate::c3::rmark("tp:S1");
    }
    // ---- sparse ROUTER support (prover-only driver, [EQM driver 2026-10-22]) ----
    // R(u,j,q) = [j < len(u)]·[q = OFF(u)+j]: the honest nonzero set of
    // the S2n P1 / S3n routed products. LH(u,l)·[j<l] is nonzero only at
    // l = len(u) with j < len(u) (emission rows), and Π_k EQM_k(u,j,q_k)
    // = eq(q, qb(u,j)) is nonzero only at q = qb(u,j) = OFF(u)+j. The
    // stages below bind q FIRST (cube order q, [b,] j, u, l), which
    // makes R PAIR-CLOSED at every round: at q-rounds the needed pairs
    // are exactly the R fibers, and once q is challenge-bound every
    // folded eq/EQM factor is nonzero at both boolean values, so LH and
    // [j<l] are the only zero sources and the R fibers still cover them
    // (superset driver: extra visited entries contribute exact zero; a
    // wrong hint shows up as a verifier-side round mismatch, never a
    // silent value change). Router own-index: q | j<<lq | u<<(lq+3).
    let mut router_idx: Vec<u64> = Vec::with_capacity(st.out_len);
    for u in 0..(1usize << st.lt) {
        let off = tt.f_off[u].0 as u64;
        let len = tt.f_lf[u].0 as u64;
        for j in 0..len {
            let q = off + j;
            debug_assert!(q < (1u64 << st.lq));
            router_idx.push(q | (j << st.lq) | ((u as u64) << (st.lq + 3)));
        }
    }
    debug_assert_eq!(
        router_idx.len(),
        st.out_len,
        "emission rows cover the output exactly once"
    );
    let mk_router = |jb: usize, ub: usize| -> msumcheck::CFactor {
        // jb/ub = first cube position of the j / u lanes in the caller's
        // stage layout (the S3n b lane shifts them).
        msumcheck::CFactor::sparse8(
            router_idx.clone(),
            (0..st.lq).chain(jb..jb + 3).chain(ub..ub + st.lt).collect(),
        )
    };
    // ---- S2n: coverage (bit-sliced) — cube (q: lq, j: 3, u: lt, l: 4):
    //   Σ_q eq(τ_q,q)·( Σ_{u,j,l} LH(u,l)·[j<l]·Π_k EQM_k(u,j,q_k)
    //                   + want(q)·δ_0(u,j,l) ) = 0
    // EQM_k is binary, so on the boolean cube Π_k EQM_k = eq(q, qb(u,j))
    // and the claim is the MLE identity (in q) of
    //   Σ_{u,j} E(u,j)·[qb(u,j) = q] = [q < out_len]  — exactly-once
    // coverage as VALUES against the PUBLIC want table. The δ_0 gate is
    // the eq-at-zero compact form (values-identical to a delta table).
    // [EQM driver] q binds FIRST — see the router block above.
    {
        let cube = st.lt + 7 + st.lq;
        let (jq, ju, jl) = (st.lq, st.lq + 3, st.lq + 3 + st.lt);
        let tq = fresh_point(st.lq, ts);
        let qpos: Vec<usize> = (0..st.lq).collect();
        let eq_q = fac_eq(FacKind::Public, tq, qpos.clone());
        // δ_0 over (j, u, l) — one contiguous lane range in this layout
        let dz_ujl = fac_eq(
            FacKind::Public,
            vec![K::ZERO; st.lt + 7],
            (jq..cube).collect(),
        );
        let lh_pos: Vec<usize> = (ju..ju + st.lt).chain(jl..cube).collect();
        let lt4 = fac_t(
            FacKind::Public,
            lt4_tab(),
            (jq..jq + 3).chain(jl..cube).collect(),
        );
        let want = fac(
            FacKind::Public,
            msumcheck::CFactor::tab8(
                &(0..(1usize << st.lq))
                    .map(|q| if q < st.out_len { 1u8 } else { 0u8 })
                    .collect::<Vec<u8>>(),
                qpos.clone(),
            ),
        );
        let mut p1: Vec<Factor> = vec![eq_q.clone(), bexp(AUX_LH, &tt.bits[6], &lh_pos, cube), lt4];
        for k in 0..st.lq {
            let pos: Vec<usize> = (ju..ju + st.lt).chain(jq..jq + 3).chain([k]).collect();
            p1.push(bexp(AUX_EQM + k as u32, &tt.bits[10 + k], &pos, cube));
        }
        let spec = ScSpec {
            num_vars: cube,
            claim: K::ZERO,
            domv: dom::TWIST,
            products: vec![p1, vec![eq_q, dz_ujl, want]],
            public_tabs: Vec::new(),
            // [EQM driver] P1: router support; P2: origin point-gate.
            drivers: vec![
                Some(mk_router(jq, ju)),
                Some(msumcheck::CFactor::sparse8(vec![0], (jq..cube).collect())),
            ],
        };
        let (scf, cls) = sc_prove(
            &spec,
            tape_map_opt(scs.len(), tape_code, st.lt, st.lq, tape_alloc_vars),
            ts,
        );
        scs.push(scf);
        claims.extend(cls);
        crate::c3::tmark("tp:S2");
        crate::c3::rmark("tp:S2");
    }
    // ---- S3n: routed byte (bit-sliced) — cube (q: lq, b: 3, j: 3, u: lt, l: 4):
    //   Σ eq(τ_uj)eq(τ_q)eq(τ_b)·LH·[j<l]·Q8(q,b)·Π_k EQM_k(u,j,q_k)
    //   + Σ eq(τ_uj)eq(τ_q)eq(τ_b)·LH·[j<l]·Π_k EQM_k(u,j,q_k)·PB8(u,8j+b) = 0
    // The eq collapse Σ_q eq(τ_q,q)·eq(q,x) = eq(τ_q,x) (boolean x) makes
    // this Σ_{u,j,b} eq·eq·E·eq(τ_q,qb(u,j))·(Q8(qb(u,j),b) + PB8(u,8j+b)):
    // the output byte at the routed index equals the tape byte on the
    // emission support (eq(τ_q,x) ≠ 0 whp) — S3's binding, byte-for-byte.
    // [EQM driver] q binds FIRST, then b; the router (q, j, u lanes; b
    // and l free) is pair-closed at every round.
    {
        let cube = st.lt + 7 + st.lq + 3;
        let (jb, jq, ju, jl) = (st.lq, st.lq + 3, st.lq + 6, st.lq + 6 + st.lt);
        let tuj = fresh_point(st.lt + 3, ts);
        let tq = fresh_point(st.lq, ts);
        let tb = fresh_point(3, ts);
        let eq_uj = fac_eq(
            FacKind::Public,
            tuj,
            (ju..ju + st.lt).chain(jq..jq + 3).collect(),
        );
        let eq_q = fac_eq(FacKind::Public, tq, (0..st.lq).collect());
        let eq_b = fac_eq(FacKind::Public, tb, (jb..jb + 3).collect());
        let lh_pos: Vec<usize> = (ju..ju + st.lt).chain(jl..cube).collect();
        let lt4 = fac_t(
            FacKind::Public,
            lt4_tab(),
            (jq..jq + 3).chain(jl..cube).collect(),
        );
        // Q8 own layout (q, b): q low.
        let q8_pos: Vec<usize> = (0..st.lq).chain(jb..jb + 3).collect();
        // PB8 own layout (u, col=8j+b): col bits 0..2 = b, 3..5 = j (the
        // carried-additions fixture pins the j/b lane order — see the
        // pre-2026-10-18 map note this replaces).
        let pb8_pos: Vec<usize> = (ju..ju + st.lt)
            .chain(jb..jb + 3)
            .chain(jq..jq + 3)
            .collect();
        let mut p1: Vec<Factor> = vec![
            eq_uj.clone(),
            eq_q.clone(),
            eq_b.clone(),
            bexp(AUX_LH, &tt.bits[6], &lh_pos, cube),
            lt4.clone(),
            bexp(AUX_Q8, &tt.bits[5], &q8_pos, cube),
        ];
        for k in 0..st.lq {
            let pos: Vec<usize> = (ju..ju + st.lt).chain(jq..jq + 3).chain([k]).collect();
            p1.push(bexp(AUX_EQM + k as u32, &tt.bits[10 + k], &pos, cube));
        }
        // [SOUNDNESS CORRECTION 2026-10-22, ledger 1e3b89f] P2 carries the
        // SAME q-router (eq(τ_q,q)·Π_k EQM_k) as P1: both q-collapses then
        // share the factor eq(τ_q,qb(u,j)) and the honest sum is
        // Σ eq(τ_uj)eq(τ_b)·E·eq(τ_q,qb)·(Q8(qb,b) + PB8(u,8j+b)) = 0.
        // The first writing gated P2 with δ_0(q) — that P2 collapses
        // WITHOUT the factor and the sum is nonzero (RoundSumMismatch).
        let mut p2: Vec<Factor> = vec![
            eq_uj,
            eq_q,
            eq_b,
            bexp(AUX_LH, &tt.bits[6], &lh_pos, cube),
            lt4,
            bexp(AUX_PB8, &tt.bits[4], &pb8_pos, cube),
        ];
        for k in 0..st.lq {
            let pos: Vec<usize> = (ju..ju + st.lt).chain(jq..jq + 3).chain([k]).collect();
            p2.push(bexp(AUX_EQM + k as u32, &tt.bits[10 + k], &pos, cube));
        }
        let router = mk_router(jq, ju);
        let spec = ScSpec {
            num_vars: cube,
            claim: K::ZERO,
            domv: dom::TWIST,
            products: vec![p1, p2],
            public_tabs: Vec::new(),
            // [EQM driver] both products: router support (b and l swept
            // free, (q,j,u) rides the support).
            drivers: vec![Some(router.clone()), Some(router)],
        };
        let (scf, cls) = sc_prove(
            &spec,
            tape_map_opt(scs.len(), tape_code, st.lt, st.lq, tape_alloc_vars),
            ts,
        );
        scs.push(scf);
        claims.extend(cls);
        crate::c3::tmark("tp:S3");
        crate::c3::rmark("tp:S3");
    }
    // ---- S4b: the router's own pin — over (u, j:3, qt:1, k:5):
    //   Σ eq(t)·( Σ_{k0<lq} δ_{k0}(k)·(EQM_{k0}(u,j,qt) + 1 + qt)
    //            + [k<lq]·(OFF_k(u) + jbit_k(j) + CJ_k(u,j)) ) = 0
    // Pins EQM_k = 1 ⊕ qt ⊕ OFF_k ⊕ j_k ⊕ CJ_k for EVERY k < lq — with
    // S4c (CJ = the carry chain of OFF(u)+j) this makes qb_k the true bit
    // decomposition of OFF(u)+j UNCONDITIONALLY (stronger than the old
    // on-support S4v). k carries the OFF/CJ slice width (5 vars, lq ≤ 32).
    {
        let cube = st.lt + 9;
        let pt = fresh_point(cube, ts);
        let eqt = fac_eq(FacKind::Public, pt, (0..cube).collect());
        let kvars: Vec<usize> = (st.lt + 4..cube).collect();
        let klt = fac_t(
            FacKind::Public,
            (0..32usize)
                .map(|k| if k < st.lq { K::ONE } else { K::ZERO })
                .collect(),
            kvars.clone(),
        );
        let off_pos: Vec<usize> = (0..st.lt).chain(kvars.iter().copied()).collect();
        let cj_pos: Vec<usize> = (0..st.lt)
            .chain(st.lt..st.lt + 3)
            .chain(kvars.iter().copied())
            .collect();
        let mut products: Vec<Vec<Factor>> = Vec::new();
        for k0 in 0..st.lq {
            let dk0 = fac_t(
                FacKind::Public,
                (0..32usize)
                    .map(|k| if k == k0 { K::ONE } else { K::ZERO })
                    .collect(),
                kvars.clone(),
            );
            let eqm_pos: Vec<usize> = (0..st.lt)
                .chain(st.lt..st.lt + 3)
                .chain([st.lt + 3])
                .collect();
            products.push(vec![
                eqt.clone(),
                dk0.clone(),
                bexp(AUX_EQM + k0 as u32, &tt.bits[10 + k0], &eqm_pos, cube),
            ]);
            products.push(vec![
                eqt.clone(),
                dk0.clone(),
                fac(FacKind::Public, msumcheck::CFactor::cst(K::ONE)),
            ]);
            products.push(vec![
                eqt.clone(),
                dk0,
                fac(FacKind::Public, msumcheck::CFactor::bits(vec![st.lt + 3])),
            ]);
        }
        products.push(vec![
            eqt.clone(),
            klt.clone(),
            bexp(AUX_OFF, &tt.bits[0], &off_pos, cube),
        ]);
        products.push(vec![
            eqt.clone(),
            klt.clone(),
            fac_t(
                FacKind::Public,
                j_bit_tab(),
                (st.lt..st.lt + 3).chain(kvars.iter().copied()).collect(),
            ),
        ]);
        products.push(vec![eqt, klt, bexp(AUX_CJ, &tt.bits[7], &cj_pos, cube)]);
        let spec = ScSpec {
            num_vars: cube,
            claim: K::ZERO,
            domv: dom::TWIST,
            products,
            public_tabs: Vec::new(),
            drivers: Vec::new(),
        };
        let (scf, cls) = sc_prove(
            &spec,
            tape_map_opt(scs.len(), tape_code, st.lt, st.lq, tape_alloc_vars),
            ts,
        );
        scs.push(scf);
        claims.extend(cls);
        crate::c3::tmark("tp:S4");
        crate::c3::rmark("tp:S4");
    }
    // ---- S4c: CJ is the carry chain of OFF(u) + j over (u, j:3, i:5, i':5) ----
    // same successor-delta pattern as S1c with the 3-bit j operand public.
    // [bit-sliced EQM routing, 2026-10-22] UNCHANGED binding (the ledger
    // row 7d44231 keeps it); only the CJ bits[] index moved (9 -> 7 with
    // WPJ/CNT gone from the component list).
    {
        let cube = st.lt + 3 + 10;
        let pt = fresh_point(cube, ts);
        let eqt = fac_eq(FacKind::Public, pt, (0..cube).collect());
        let ipos = st.lt + 3;
        let dsucc = fac_t(
            FacKind::Public,
            succ_delta_tab(),
            (ipos..ipos + 5).chain(ipos + 5..ipos + 10).collect(),
        );
        let d00 = fac_t(
            FacKind::Public,
            corner_delta_tab(0, 0),
            (ipos..ipos + 5).chain(ipos + 5..ipos + 10).collect(),
        );
        let d31 = fac_t(
            FacKind::Public,
            corner_delta_tab(31, 31),
            (ipos..ipos + 5).chain(ipos + 5..ipos + 10).collect(),
        );
        let jbit = fac_t(
            FacKind::Public,
            j_bit_tab(),
            (st.lt..st.lt + 3).chain(ipos..ipos + 5).collect(),
        );
        let pos_off: Vec<usize> = (0..st.lt).chain(ipos..ipos + 5).collect();
        let pos_cj: Vec<usize> = (0..st.lt)
            .chain(st.lt..st.lt + 3)
            .chain(ipos..ipos + 5)
            .collect();
        let pos_cj2: Vec<usize> = (0..st.lt)
            .chain(st.lt..st.lt + 3)
            .chain(ipos + 5..ipos + 10)
            .collect();
        let spec = ScSpec {
            num_vars: cube,
            claim: K::ZERO,
            domv: dom::TWIST,
            products: vec![
                vec![
                    eqt.clone(),
                    dsucc.clone(),
                    bexp(AUX_CJ, &tt.bits[7], &pos_cj2, cube),
                ],
                vec![eqt.clone(), d00, bexp(AUX_CJ, &tt.bits[7], &pos_cj, cube)],
                vec![
                    eqt.clone(),
                    dsucc.clone(),
                    bexp(AUX_OFF, &tt.bits[0], &pos_off, cube),
                    jbit.clone(),
                ],
                vec![
                    eqt.clone(),
                    dsucc.clone(),
                    bexp(AUX_OFF, &tt.bits[0], &pos_off, cube),
                    bexp(AUX_CJ, &tt.bits[7], &pos_cj, cube),
                ],
                vec![
                    eqt.clone(),
                    dsucc,
                    jbit.clone(),
                    bexp(AUX_CJ, &tt.bits[7], &pos_cj, cube),
                ],
                vec![
                    eqt,
                    d31,
                    bexp(AUX_OFF, &tt.bits[0], &pos_off, cube),
                    bexp(AUX_CJ, &tt.bits[7], &pos_cj, cube),
                ],
            ],
            public_tabs: Vec::new(),
            drivers: Vec::new(),
        };
        let (scf, cls) = sc_prove(
            &spec,
            tape_map_opt(scs.len(), tape_code, st.lt, st.lq, tape_alloc_vars),
            ts,
        );
        scs.push(scf);
        claims.extend(cls);
        crate::c3::tmark("tp:S4");
        crate::c3::rmark("tp:S4");
    }
    let _ = tape_alloc_vars;
    // ---- S6': LH boolean, one-hot, tied to LF5 over (u, l:4, i:5); eq over u ----
    // p1-p5 gated by d0(i) (an un-gated product replicated over i sums to
    // 32 copies = 0 in char 2); p6 = [eu, delta(l=0), pow2(i), LF5(u,i)]
    // ties valLH(u) = sum_l l*LH to the COMMITTED LF5 value — the old p6
    // used a free Derived f_lf final (aggregate-only).
    {
        let cube = st.lt + 9;
        let pu = fresh_point(st.lt, ts);
        let eqt = fac_eq(FacKind::Public, pu, (0..st.lt).collect());
        // delta over the l bits ONLY — the cube is (u, l:4, i:5); a
        // (idx >> lt) == 0 test would also zero the i dimension and turn
        // p6 into a single-bit read.
        let dl = fac_t(
            FacKind::Public,
            {
                let mut v = vec![K::ZERO; 16];
                v[0] = K::ONE;
                v
            },
            (st.lt..st.lt + 4).collect(),
        );
        let lv = fac(
            FacKind::Public,
            msumcheck::CFactor::bits((st.lt..st.lt + 4).collect()),
        );
        let d0i = fac_t(FacKind::Public, i0_delta_tab(), (st.lt + 4..cube).collect());
        let pow2 = fac_t(FacKind::Public, pow2_i_tab(), (st.lt + 4..cube).collect());
        let pos_lh: Vec<usize> = pref(st.lt + 4);
        let pos_lf5: Vec<usize> = (0..st.lt).chain(st.lt + 4..cube).collect();
        let spec = ScSpec {
            num_vars: cube,
            claim: K::ZERO,
            domv: dom::TWIST,
            products: vec![
                vec![
                    eqt.clone(),
                    d0i.clone(),
                    bexp(AUX_LH, &tt.bits[6], &pos_lh, cube),
                    bexp(AUX_LH, &tt.bits[6], &pos_lh, cube),
                ],
                vec![
                    eqt.clone(),
                    d0i.clone(),
                    bexp(AUX_LH, &tt.bits[6], &pos_lh, cube),
                ],
                vec![
                    eqt.clone(),
                    d0i.clone(),
                    bexp(AUX_LH, &tt.bits[6], &pos_lh, cube),
                ],
                vec![
                    eqt.clone(),
                    dl.clone(),
                    d0i.clone(),
                    fac(FacKind::Public, msumcheck::CFactor::cst(K::ONE)),
                ],
                vec![
                    eqt.clone(),
                    d0i.clone(),
                    bexp(AUX_LH, &tt.bits[6], &pos_lh, cube),
                    lv.clone(),
                ],
                vec![eqt, dl, pow2, bexp(AUX_LF5, &tt.bits[2], &pos_lf5, cube)],
            ],
            public_tabs: Vec::new(),
            drivers: Vec::new(),
        };
        let (scf, cls) = sc_prove(
            &spec,
            tape_map_opt(scs.len(), tape_code, st.lt, st.lq, tape_alloc_vars),
            ts,
        );
        scs.push(scf);
        claims.extend(cls);
        crate::c3::tmark("tp:S6");
        crate::c3::rmark("tp:S6");
    }

    // ---- S7: 64-bit wrapper ties over (u, i:6) — valOFFW = valOFF and
    // valOFFSW = valOFFS (the wrappers feed the tape-scan twist stage's
    // 64-bit priors; the 32-bit tables stay the tape stage's own). The
    // 32-bit factors sit on the cube's LOW 5 i-vars and are gated by
    // d(i6 = 0) so they fire once (an un-gated replica sums to 0); d32
    // pins the wrappers' bit 32 to zero.
    {
        let cube = st.lt + 6;
        let pu = fresh_point(st.lt, ts);
        let eqt = fac_eq(FacKind::Public, pu, (0..st.lt).collect());
        let pow6 = fac_t(FacKind::Public, pow2_64_tab(), (st.lt..cube).collect());
        let d6 = fac_t(FacKind::Public, i6_zero_tab(), (st.lt + 5..cube).collect());
        let d32 = fac_t(FacKind::Public, i6_32_tab(), (st.lt..cube).collect());
        let pos_w: Vec<usize> = pref(cube);
        let pos_32: Vec<usize> = (0..st.lt).chain(st.lt..st.lt + 5).collect();
        let spec = ScSpec {
            num_vars: cube,
            claim: K::ZERO,
            domv: dom::TWIST,
            products: vec![
                vec![
                    eqt.clone(),
                    pow6.clone(),
                    bexp(AUX_OFFW, &tt.bits[8], &pos_w, cube),
                ],
                vec![
                    eqt.clone(),
                    pow6.clone(),
                    d6.clone(),
                    bexp(AUX_OFF, &tt.bits[0], &pos_32, cube),
                ],
                vec![
                    eqt.clone(),
                    d32.clone(),
                    bexp(AUX_OFFW, &tt.bits[8], &pos_w, cube),
                ],
                vec![
                    eqt.clone(),
                    pow6.clone(),
                    bexp(AUX_OFFSW, &tt.bits[9], &pos_w, cube),
                ],
                vec![
                    eqt.clone(),
                    pow6,
                    d6,
                    bexp(AUX_OFFS, &tt.bits[1], &pos_32, cube),
                ],
                vec![eqt, d32, bexp(AUX_OFFSW, &tt.bits[9], &pos_w, cube)],
            ],
            public_tabs: Vec::new(),
            drivers: Vec::new(),
        };
        let (scf, cls) = sc_prove(
            &spec,
            tape_map_opt(scs.len(), tape_code, st.lt, st.lq, tape_alloc_vars),
            ts,
        );
        scs.push(scf);
        claims.extend(cls);
        crate::c3::tmark("tp:S7");
        crate::c3::rmark("tp:S7");
    }
    // ---- D1: Q8 = public output at a random point ----
    {
        let pt = fresh_point(st.lq + 3, ts);
        let v = mle_eval_bits(&tt.bits[5], &pt);
        assert_eq!(
            v,
            q8_public_mle(&tt.output, tt.log_l2, &pt),
            "D1: Q8 table must equal the public output"
        );
        claims.push((AUX_Q8, embed_point(&pt), F256::from_k(v)));
    }
    // ---- D2: OFF row 0 = 0 (u-vars boolean-zero, i-vars random) ----
    {
        let r5 = fresh_point(5, ts);
        let mut pt = vec![K::ZERO; st.lt];
        pt.extend_from_slice(&r5);
        claims.push((AUX_OFF, embed_point(&pt), F256::ZERO));
    }
    // ---- D3: OFFS last row = encoding of |output| ----
    {
        let r5 = fresh_point(5, ts);
        let mut v = K::ZERO;
        for i in 0..32usize {
            v = v + mpoly::eq_eval(&r5, i as u64) * K(((tt.out_len as u128 >> i) & 1));
        }
        let mut pt = vec![K::ONE; st.lt];
        pt.extend_from_slice(&r5);
        claims.push((AUX_OFFS, embed_point(&pt), F256::from_k(v)));
    }
    // ---- D4: PB8 == W tape bytes (paired claims) ----
    {
        // PB8 cube (u, col6): u low. Tape component cube (col_alloc, u): col low.
        let p = fresh_point(st.lt + 6, ts); // [u vars, col vars c0..c5]
                                            // [DIET#7] streaming bit evals — the as_k+mle_eval path held ~4 GiB
                                            // of transient per eval at 2^21 (the OOM crossing). EQM renumbering:
                                            // PB8 is tt.bits[4] post-redesign (bits[5] is D1's Q8).
        let v = mle_eval_bits(&tt.bits[4], &p);
        let mut pt_tape = Vec::with_capacity(st.lt + tape_alloc_vars);
        pt_tape.extend_from_slice(&p[st.lt..]); // col vars c0..c5 (low)
        for _ in 6..tape_alloc_vars {
            pt_tape.push(K::ZERO); // higher col bits
        }
        pt_tape.extend_from_slice(&p[..st.lt]); // u vars (high)
        let v2 = mle_eval_bits(tape_bits, &pt_tape);
        assert_eq!(v, v2, "D4: PB8 copy must equal the tape segment bytes");
        claims.push((AUX_PB8, embed_point(&p), F256::from_k(v)));
        claims.push((tape_code, embed_point(&pt_tape), F256::from_k(v)));
        d4_value = v;
    }
    Ok((TapeStageProof { scs, d4: d4_value }, claims))
}

/// The factor-kind skeletons of the nine tape sumchecks, in wire order:
/// S1v, S1c, S1t, S2n, S3n, S4b, S4c, S6', S7.
/// Public tables are built by the verifier in the same flattened order.
fn tape_sc_kinds(st: &TapeStage, tape_alloc: usize, tape_code: u32) -> Vec<Vec<Vec<FacKind>>> {
    fn e() -> FacKind {
        FacKind::Public
    }
    let ui: Vec<usize> = (0..st.lt).chain(st.lt..st.lt + 5).collect();
    let ui2: Vec<usize> = (0..st.lt).chain(st.lt + 5..st.lt + 10).collect();
    let s1t_cube = st.lt + 5 + tape_alloc;
    let ipos = st.lt + 3;
    let s4c_off: Vec<usize> = (0..st.lt).chain(ipos..ipos + 5).collect();
    let s4c_cj: Vec<usize> = (0..st.lt)
        .chain(st.lt..st.lt + 3)
        .chain(ipos..ipos + 5)
        .collect();
    let s4c_cj2: Vec<usize> = (0..st.lt)
        .chain(st.lt..st.lt + 3)
        .chain(ipos + 5..ipos + 10)
        .collect();
    // shared position vectors for S2n/S3n — [EQM driver 2026-10-22] q
    // binds FIRST: S2n cube (q: lq, j: 3, u: lt, l: 4); S3n cube
    // (q: lq, b: 3, j: 3, u: lt, l: 4). Must mirror prove_tape.
    let s2n_cube = st.lt + 7 + st.lq;
    let s3n_cube = s2n_cube + 3;
    let s2_jq = st.lq;
    let s2_ju = st.lq + 3;
    let s2_jl = st.lq + 3 + st.lt;
    let lh_ul: Vec<usize> = (s2_ju..s2_ju + st.lt).chain(s2_jl..s2n_cube).collect();
    // S3n u/l lanes shift past the b lane
    let lh_ul3: Vec<usize> = (st.lq + 6..st.lq + 6 + st.lt)
        .chain(st.lq + 6 + st.lt..s3n_cube)
        .collect();
    let lt4_jl3: Vec<usize> = (st.lq + 3..st.lq + 6)
        .chain(st.lq + 6 + st.lt..s3n_cube)
        .collect();
    let lt4_jl: Vec<usize> = (s2_jq..s2_jq + 3).chain(s2_jl..s2n_cube).collect();
    let q8_pos: Vec<usize> = (0..st.lq).chain(st.lq..st.lq + 3).collect();
    let pb8_pos: Vec<usize> = (st.lq + 6..st.lq + 6 + st.lt)
        .chain(st.lq..st.lq + 3)
        .chain(st.lq + 3..st.lq + 6)
        .collect();
    // S4b positions
    let s4b_cube = st.lt + 9;
    let kvars: Vec<usize> = (st.lt + 4..s4b_cube).collect();
    let s4b_off: Vec<usize> = (0..st.lt).chain(kvars.iter().copied()).collect();
    let s4b_cj: Vec<usize> = (0..st.lt)
        .chain(st.lt..st.lt + 3)
        .chain(kvars.iter().copied())
        .collect();
    let s4b_eqm: Vec<usize> = (0..st.lt)
        .chain(st.lt..st.lt + 3)
        .chain([st.lt + 3])
        .collect();
    let s4b_jb: Vec<usize> = (st.lt..st.lt + 3).chain(kvars.iter().copied()).collect();
    let mut s4b: Vec<Vec<FacKind>> = Vec::new();
    for k0 in 0..st.lq {
        s4b.push(vec![
            e(),
            e(),
            FacKind::Base(AUX_EQM + k0 as u32, s4b_eqm.clone()),
        ]);
        s4b.push(vec![e(), e(), e()]);
        s4b.push(vec![e(), e(), e()]);
    }
    s4b.push(vec![e(), e(), FacKind::Base(AUX_OFF, s4b_off.clone())]);
    s4b.push(vec![e(), e(), e()]);
    s4b.push(vec![e(), e(), FacKind::Base(AUX_CJ, s4b_cj.clone())]);
    let mut s2n_p1: Vec<FacKind> = vec![e(), FacKind::Base(AUX_LH, lh_ul.clone()), e()];
    let mut s3n_p1: Vec<FacKind> = vec![
        e(),
        e(),
        e(),
        FacKind::Base(AUX_LH, lh_ul3.clone()),
        e(),
        FacKind::Base(AUX_Q8, q8_pos),
    ];
    // [SOUNDNESS CORRECTION 2026-10-22, ledger 1e3b89f] P2 carries the
    // same eq(τ_q,q)·Π_k EQM_k q-router as P1 (was δ_0(q) — dishonest sum).
    let mut s3n_p2: Vec<FacKind> = vec![
        e(),
        e(),
        e(),
        FacKind::Base(AUX_LH, lh_ul3),
        e(),
        FacKind::Base(AUX_PB8, pb8_pos),
    ];
    for k in 0..st.lq {
        // S2n EQM_k pos (u, j, q_k)
        let pos2: Vec<usize> = (s2_ju..s2_ju + st.lt)
            .chain(s2_jq..s2_jq + 3)
            .chain([k])
            .collect();
        s2n_p1.push(FacKind::Base(AUX_EQM + k as u32, pos2));
        // S3n EQM_k pos (u, j, q_k) — u/j lanes shift past the b lane
        let pos3: Vec<usize> = (st.lq + 6..st.lq + 6 + st.lt)
            .chain(st.lq + 3..st.lq + 6)
            .chain([k])
            .collect();
        s3n_p1.push(FacKind::Base(AUX_EQM + k as u32, pos3.clone()));
        s3n_p2.push(FacKind::Base(AUX_EQM + k as u32, pos3));
    }
    vec![
        // S1v: value identity (u, i:5)
        vec![
            vec![e(), e(), FacKind::Base(AUX_OFF, ui.clone())],
            vec![e(), e(), FacKind::Base(AUX_LF5, ui.clone())],
            vec![e(), e(), FacKind::Base(AUX_OFFS, ui.clone())],
            vec![e(), e(), FacKind::Base(AUX_CL, ui.clone())],
        ],
        // S1c: carry chain (u, i:5, i':5)
        vec![
            vec![e(), e(), FacKind::Base(AUX_CL, ui2.clone())],
            vec![e(), e(), FacKind::Base(AUX_CL, ui.clone())],
            vec![
                e(),
                e(),
                FacKind::Base(AUX_OFF, ui.clone()),
                FacKind::Base(AUX_LF5, ui.clone()),
            ],
            vec![
                e(),
                e(),
                FacKind::Base(AUX_OFF, ui.clone()),
                FacKind::Base(AUX_CL, ui.clone()),
            ],
            vec![
                e(),
                e(),
                FacKind::Base(AUX_LF5, ui.clone()),
                FacKind::Base(AUX_CL, ui.clone()),
            ],
            vec![
                e(),
                e(),
                FacKind::Base(AUX_OFF, ui.clone()),
                FacKind::Base(AUX_CL, ui.clone()),
            ],
        ],
        // S1t: LF5 <-> trace tape segment (u, i:5, c:alloc)
        vec![
            vec![
                e(),
                e(),
                FacKind::Base(tape_code, (st.lt + 5..s1t_cube).chain(0..st.lt).collect()),
            ],
            vec![e(), e(), FacKind::Base(AUX_LF5, ui.clone())],
            vec![e(), e(), FacKind::Base(AUX_LF5, ui.clone())],
        ],
        // S2n: coverage (u, j:3, l:4, q:lq)
        vec![s2n_p1, vec![e(), e(), e()]],
        // S3n: routed byte (u, j:3, l:4, q:lq, b:3)
        vec![s3n_p1, s3n_p2],
        // S4b: EQM pin (u, j:3, qt:1, k:5)
        s4b,
        // S4c: carry chain of OFF + j (u, j:3, i:5, i':5)
        vec![
            vec![e(), e(), FacKind::Base(AUX_CJ, s4c_cj2)],
            vec![e(), e(), FacKind::Base(AUX_CJ, s4c_cj.clone())],
            vec![e(), e(), FacKind::Base(AUX_OFF, s4c_off.clone()), e()],
            vec![
                e(),
                e(),
                FacKind::Base(AUX_OFF, s4c_off.clone()),
                FacKind::Base(AUX_CJ, s4c_cj.clone()),
            ],
            vec![e(), e(), e(), FacKind::Base(AUX_CJ, s4c_cj.clone())],
            vec![
                e(),
                e(),
                FacKind::Base(AUX_OFF, s4c_off),
                FacKind::Base(AUX_CJ, s4c_cj),
            ],
        ],
        // S6' (u, l:4, i:5) — LH<->LF5 all-Base
        vec![
            vec![
                e(),
                e(),
                FacKind::Base(AUX_LH, pref(st.lt + 4)),
                FacKind::Base(AUX_LH, pref(st.lt + 4)),
            ],
            vec![e(), e(), FacKind::Base(AUX_LH, pref(st.lt + 4))],
            vec![e(), e(), FacKind::Base(AUX_LH, pref(st.lt + 4))],
            vec![e(), e(), e(), e()],
            vec![e(), e(), FacKind::Base(AUX_LH, pref(st.lt + 4)), e()],
            vec![
                e(),
                e(),
                e(),
                FacKind::Base(AUX_LF5, (0..st.lt).chain(st.lt + 4..st.lt + 9).collect()),
            ],
        ],
        // S7 (u, i:6) — 64-bit wrapper ties
        vec![
            vec![e(), e(), FacKind::Base(AUX_OFFW, pref(st.lt + 6))],
            vec![
                e(),
                e(),
                e(),
                FacKind::Base(AUX_OFF, (0..st.lt).chain(st.lt..st.lt + 5).collect()),
            ],
            vec![e(), e(), FacKind::Base(AUX_OFFW, pref(st.lt + 6))],
            vec![e(), e(), FacKind::Base(AUX_OFFSW, pref(st.lt + 6))],
            vec![
                e(),
                e(),
                e(),
                FacKind::Base(AUX_OFFS, (0..st.lt).chain(st.lt..st.lt + 5).collect()),
            ],
            vec![e(), e(), FacKind::Base(AUX_OFFSW, pref(st.lt + 6))],
        ],
    ]
}

/// Per-SC verifier shapes for the tape stage (RS-0 single source):
/// draws the transcript points for sum-check i and builds its public
/// tab list in product-factor order. Shared by verify_tape and the
/// schedule-pin test so sc_round_degs is computed from one source.
fn tape_sc_tabs(
    i: usize,
    st: &TapeStage,
    tape_alloc: usize,
    out_len: usize,
    ts: &mut Transcript,
) -> Vec<PubTab> {
    let lt = st.lt;
    let lq = st.lq;
    let s1t_cube = st.lt + 5 + tape_alloc;
    let s2n_cube = st.lt + 7 + lq;
    let s3n_cube = s2n_cube + 3;
    let s4b_cube = st.lt + 9;
    let s4c_cube = st.lt + 3 + 10;
    let pts: Vec<Vec<K>> = match i {
        0 => vec![fresh_point(lt, ts)],
        1 => vec![fresh_point(lt + 10, ts)],
        2 => vec![fresh_point(s1t_cube, ts)],
        3 => vec![fresh_point(lq, ts)],
        4 => vec![
            fresh_point(lt + 3, ts),
            fresh_point(lq, ts),
            fresh_point(3, ts),
        ],
        5 => vec![fresh_point(s4b_cube, ts)],
        6 => vec![fresh_point(s4c_cube, ts)],
        7 => vec![fresh_point(lt, ts)],
        _ => vec![fresh_point(lt, ts)],
    };
    let mut tabs: Vec<PubTab> = Vec::new();
    match i {
        0 => {
            // S1v: [eq_u, pow2_i] per product. pow2 = the 2^i VALUE
            // table — its MLE is the product form, NOT linear in the
            // bits, so it must be Small (BitsLinear is the
            // integer-value-of-bits table).
            let e = PubTab::EqAt {
                point: pts[0].clone(),
                positions: (0..lt).collect(),
                scalar: F256::ONE,
            };
            let p = PubTab::Small {
                vars: (lt..lt + 5).collect(),
                table: pow2_i_tab(),
            };
            tabs = vec![
                e.clone(),
                p.clone(),
                e.clone(),
                p.clone(),
                e.clone(),
                p.clone(),
                e,
                p,
            ];
        }
        1 => {
            // S1c: [eq, dsucc/d00/d31b] in product order.
            let eq = PubTab::EqAt {
                point: pts[0].clone(),
                positions: (0..lt + 10).collect(),
                scalar: F256::ONE,
            };
            let ic: Vec<usize> = (lt..lt + 5).chain(lt + 5..lt + 10).collect();
            let ds = PubTab::Small {
                vars: ic.clone(),
                table: succ_delta_tab(),
            };
            let d00 = PubTab::Small {
                vars: ic.clone(),
                table: corner_delta_tab(0, 0),
            };
            let d31 = PubTab::Small {
                vars: ic,
                table: corner_delta_tab(31, 31),
            };
            tabs = vec![
                eq.clone(),
                ds.clone(),
                eq.clone(),
                d00,
                eq.clone(),
                ds.clone(),
                eq.clone(),
                ds.clone(),
                eq.clone(),
                ds,
                eq,
                d31,
            ];
        }
        2 => {
            // S1t: [eq, ds] x2 + [eq, dz4].
            let eq = PubTab::EqAt {
                point: pts[0].clone(),
                positions: (0..s1t_cube).collect(),
                scalar: F256::ONE,
            };
            let ic: Vec<usize> = (lt..lt + 5).chain(lt + 5..s1t_cube).collect();
            let ds = PubTab::Small {
                vars: ic.clone(),
                table: len_sel_tab(tape_alloc),
            };
            let dz = PubTab::Small {
                vars: ic,
                table: len_zero_hi_tab(tape_alloc),
            };
            tabs = vec![eq.clone(), ds.clone(), eq.clone(), ds, eq, dz];
        }
        3 => {
            // S2n: P1 [eq_q, lt4] + P2 [eq_q, dz(u,j,l), want]. Cube
            // (q: lq, j: 3, u: lt, l: 4) — q binds FIRST.
            let e = PubTab::EqAt {
                point: pts[0].clone(),
                positions: (0..lq).collect(),
                scalar: F256::ONE,
            };
            let lt4 = PubTab::Small {
                vars: (lq..lq + 3).chain(lq + 3 + lt..lt + 7 + lq).collect(),
                table: lt4_tab(),
            };
            let want = PubTab::LessThan {
                from: 0,
                to: lq,
                bound: out_len,
            };
            tabs = vec![
                e.clone(),
                lt4,
                e,
                PubTab::DeltaZero {
                    from: lq,
                    to: lt + 7 + lq,
                },
                want,
            ];
        }
        4 => {
            // S3n: P1 [eq_uj, eq_q, eq_b, lt4] + P2 [eq_uj, eq_q, eq_b,
            // lt4] — P2's q-router is PUBLIC (eq(τ_q,q)); the Π EQM
            // factors are Base on both sides (ledger 1e3b89f). Cube
            // (q: lq, b: 3, j: 3, u: lt, l: 4).
            let euj = PubTab::EqAt {
                point: pts[0].clone(),
                positions: (lq + 6..lq + 6 + lt).chain(lq + 3..lq + 6).collect(),
                scalar: F256::ONE,
            };
            let eq_q = PubTab::EqAt {
                point: pts[1].clone(),
                positions: (0..lq).collect(),
                scalar: F256::ONE,
            };
            let eb = PubTab::EqAt {
                point: pts[2].clone(),
                positions: (lq..lq + 3).collect(),
                scalar: F256::ONE,
            };
            let lt4 = PubTab::Small {
                vars: (lq + 3..lq + 6).chain(lq + 6 + lt..s3n_cube).collect(),
                table: lt4_tab(),
            };
            tabs = vec![
                euj.clone(),
                eq_q.clone(),
                eb.clone(),
                lt4.clone(),
                euj,
                eq_q,
                eb,
                lt4,
            ];
        }
        5 => {
            // S4b: per k0 the products are [eqt, dk0, EQM_k0(Base)],
            // [eqt, dk0, 1(Ones)], [eqt, dk0, qt(BitsLinear)]; then
            // [eqt, klt, OFF_k(Base)], [eqt, klt, jbit_k(Small over
            // (j:3, k:5))], [eqt, klt, CJ_k(Base)] — the flattened
            // public order must match tape_sc_kinds exactly.
            let eq = PubTab::EqAt {
                point: pts[0].clone(),
                positions: (0..s4b_cube).collect(),
                scalar: F256::ONE,
            };
            let kv: Vec<usize> = (lt + 4..s4b_cube).collect();
            let qt = PubTab::BitsLinear {
                from: lt + 3,
                to: lt + 4,
            };
            for k0 in 0..lq {
                let dk0 = PubTab::Small {
                    vars: kv.clone(),
                    table: (0..32usize)
                        .map(|k| if k == k0 { K::ONE } else { K::ZERO })
                        .collect(),
                };
                tabs.push(eq.clone());
                tabs.push(dk0.clone());
                tabs.push(eq.clone());
                tabs.push(dk0.clone());
                tabs.push(PubTab::Ones);
                tabs.push(eq.clone());
                tabs.push(dk0);
                tabs.push(qt.clone());
            }
            let klt = PubTab::Small {
                vars: kv.clone(),
                table: (0..32usize)
                    .map(|k| if k < lq { K::ONE } else { K::ZERO })
                    .collect(),
            };
            let jb = PubTab::Small {
                vars: (lt..lt + 3).chain(kv.iter().copied()).collect(),
                table: j_bit_tab(),
            };
            tabs.push(eq.clone());
            tabs.push(klt.clone());
            tabs.push(eq.clone());
            tabs.push(klt.clone());
            tabs.push(jb);
            tabs.push(eq.clone());
            tabs.push(klt);
        }
        6 => {
            // S4c: [eq, dsucc]x4, [eq, d00], [eq, d31], [eq, jbit]x2.
            let eq = PubTab::EqAt {
                point: pts[0].clone(),
                positions: (0..s4c_cube).collect(),
                scalar: F256::ONE,
            };
            let ipos = lt + 3;
            let ic: Vec<usize> = (ipos..ipos + 5).chain(ipos + 5..ipos + 10).collect();
            let ds = PubTab::Small {
                vars: ic.clone(),
                table: succ_delta_tab(),
            };
            let d00 = PubTab::Small {
                vars: ic.clone(),
                table: corner_delta_tab(0, 0),
            };
            let d31 = PubTab::Small {
                vars: ic,
                table: corner_delta_tab(31, 31),
            };
            let jb = PubTab::Small {
                vars: (lt..lt + 3).chain(ipos..ipos + 5).collect(),
                table: j_bit_tab(),
            };
            tabs = vec![
                eq.clone(),
                ds.clone(),
                eq.clone(),
                d00,
                eq.clone(),
                ds.clone(),
                jb.clone(),
                eq.clone(),
                ds.clone(),
                eq.clone(),
                ds,
                jb,
                eq,
                d31,
            ];
        }
        7 => {
            // S6' (u, l:4, i:5): p1-p5 = [eu, d0i, ...], p6 = [eu, dl, pow2].
            let cube = lt + 9;
            let eu = PubTab::EqAt {
                point: pts[0].clone(),
                positions: (0..lt).collect(),
                scalar: F256::ONE,
            };
            let dl = PubTab::DeltaZero {
                from: lt,
                to: lt + 4,
            };
            let lv = PubTab::BitsLinear {
                from: lt,
                to: lt + 4,
            };
            let d0 = PubTab::Small {
                vars: (lt + 4..cube).collect(),
                table: i0_delta_tab(),
            };
            let p2 = PubTab::Small {
                vars: (lt + 4..cube).collect(),
                table: pow2_i_tab(),
            };
            // publics in product order: (eu,d0)x3, (eu,dl,d0,ones), (eu,d0,lv), (eu,dl,p2)
            tabs = vec![
                eu.clone(),
                d0.clone(),
                eu.clone(),
                d0.clone(),
                eu.clone(),
                d0.clone(),
                eu.clone(),
                dl.clone(),
                d0.clone(),
                PubTab::Ones,
                eu.clone(),
                d0,
                lv,
                eu,
                dl,
                p2,
            ];
        }
        _ => {
            // S7 (u, i:6): [eu, pow6] x4, [eu, pow6, d6] x2, [eu, d32] x2.
            let cube = lt + 6;
            let eu = PubTab::EqAt {
                point: pts[0].clone(),
                positions: (0..lt).collect(),
                scalar: F256::ONE,
            };
            let p6 = PubTab::Small {
                vars: (lt..cube).collect(),
                table: pow2_64_tab(),
            };
            let d6 = PubTab::Small {
                vars: (lt + 5..cube).collect(),
                table: i6_zero_tab(),
            };
            let d32 = PubTab::Small {
                vars: (lt..cube).collect(),
                table: i6_32_tab(),
            };
            tabs = vec![
                eu.clone(),
                p6.clone(),
                eu.clone(),
                p6.clone(),
                d6.clone(),
                eu.clone(),
                d32.clone(),
                eu.clone(),
                p6.clone(),
                eu.clone(),
                p6,
                d6,
                eu,
                d32,
            ];
        }
    }
    tabs
}

/// Cube size of tape sum-check i (wire order: S1v, S1c, S1t, S2n,
/// S3n, S4b, S4c, S6', S7).
fn tape_sc_num_vars(i: usize, st: &TapeStage, tape_alloc: usize) -> usize {
    let lt = st.lt;
    let lq = st.lq;
    let s1t_cube = st.lt + 5 + tape_alloc;
    let s2n_cube = st.lt + 7 + lq;
    let s3n_cube = s2n_cube + 3;
    let s4b_cube = st.lt + 9;
    let s4c_cube = st.lt + 3 + 10;
    match i {
        0 => lt + 5,
        1 => lt + 10,
        2 => s1t_cube,
        3 => s2n_cube,
        4 => s3n_cube,
        5 => s4b_cube,
        6 => s4c_cube,
        7 => lt + 9,
        _ => lt + 6,
    }
}

/// Verifier: replay the whole stage. Returns the mosaic claims.
pub fn verify_tape(
    log_t: u32,
    log_l2: u32,
    out_len: usize,
    tape_code: u32,
    tape_alloc: usize,
    output: &[u8],
    proof: &TapeStageProof,
    ts: &mut Transcript,
) -> Result<Vec<(u32, Vec<F256>, F256)>, String> {
    let st = TapeStage::new(log_t, log_l2, out_len);
    let lt = st.lt;
    let lq = st.lq;
    if proof.scs.len() != 9 {
        return Err(format!("tape stage: {} sumchecks, want 9", proof.scs.len()));
    }
    let kinds = tape_sc_kinds(&st, tape_alloc, tape_code);
    let mut claims: Vec<(u32, Vec<F256>, F256)> = Vec::new();
    for (i, sc) in proof.scs.iter().enumerate() {
        // Draw the same points the prover drew, build the public tables.
        let tabs = tape_sc_tabs(i, &st, tape_alloc, out_len, ts);
        let num_vars = tape_sc_num_vars(i, &st, tape_alloc);
        let ki = kinds[i].clone();
        // Public factors count check.
        let npub: usize = ki
            .iter()
            .map(|p| p.iter().filter(|k| matches!(k, FacKind::Public)).count())
            .sum();
        if npub != tabs.len() {
            return Err(format!(
                "tape stage sc{i}: public tabs {} != {npub}",
                tabs.len()
            ));
        }
        let tape_map = None;
        let _ = tape_alloc;
        let (_, cls) = sc_verify(
            &ki,
            num_vars,
            num_vars,
            F256::ZERO,
            dom::TWIST,
            &tabs,
            sc,
            ts,
            tape_map,
        )
        .map_err(|e| format!("tape sc{i} ({num_vars} vars): {e}"))?;
        claims.extend(cls);
    }
    // D1: Q8 == public output at a random point.
    {
        let pt = fresh_point(lq + 3, ts);
        let q8_mle = q8_public_mle(output, log_l2, &pt);
        claims.push((AUX_Q8, embed_point(&pt), F256::from_k(q8_mle)));
    }
    // D2: OFF row 0 = 0.
    {
        let r5 = fresh_point(5, ts);
        let mut full = vec![K::ZERO; lt];
        full.extend_from_slice(&r5);
        claims.push((AUX_OFF, embed_point(&full), F256::ZERO));
    }
    // D3: OFFS last row = encoding of out_len.
    {
        let r5 = fresh_point(5, ts);
        let mut val = K::ZERO;
        for i in 0..32usize {
            val = val + mpoly::eq_eval(&r5, i as u64) * K(((out_len as u128 >> i) & 1));
        }
        let mut full = vec![K::ONE; lt];
        full.extend_from_slice(&r5);
        claims.push((AUX_OFFS, embed_point(&full), F256::from_k(val)));
    }
    // D4: PB8 == W tape bytes (paired claims, value from the proof).
    {
        let p = fresh_point(lt + 6, ts);
        let mut pt_tape = Vec::with_capacity(lt + tape_alloc);
        pt_tape.extend_from_slice(&p[lt..]);
        for _ in 6..tape_alloc {
            pt_tape.push(K::ZERO);
        }
        pt_tape.extend_from_slice(&p[..lt]);
        claims.push((AUX_PB8, embed_point(&p), F256::from_k(proof.d4)));
        claims.push((tape_code, embed_point(&pt_tape), F256::from_k(proof.d4)));
    }
    Ok(claims)
}
/// MLE of the padded public output byte-bits at a (q, b)-cube point.
pub fn q8_public_mle(output: &[u8], log_l2: u32, pt: &[K]) -> K {
    let l2 = 1usize << log_l2;
    let mut bits = vec![0u8; l2 * 8];
    for (q, ob) in output.iter().enumerate() {
        for b in 0..8 {
            bits[q + (b << log_l2)] = ((ob >> b) & 1) as u8;
        }
    }
    mle_eval(&as_k(&bits), pt)
}

// ---- codec ----

pub fn sc_to_bytes(sc: &ScProof) -> Vec<u8> {
    let mut b = Vec::new();
    put_u32(&mut b, sc.rounds.len() as u32);
    for r in &sc.rounds {
        put_u32(&mut b, r.len() as u32);
        put_fields256(&mut b, r);
    }
    put_u32(&mut b, sc.finals.len() as u32);
    put_fields256(&mut b, &sc.finals);
    b
}

pub fn sc_from_bytes(bytes: &[u8]) -> Result<ScProof, String> {
    let mut sr = SectionReader::new(bytes);
    let n = sr.u32().map_err(|e| e.to_string())? as usize;
    let mut rounds = Vec::with_capacity(n);
    for _ in 0..n {
        let m = sr.u32().map_err(|e| e.to_string())? as usize;
        rounds.push(sr.fields256(m).map_err(|e| e.to_string())?);
    }
    let m = sr.u32().map_err(|e| e.to_string())? as usize;
    let finals = sr.fields256(m).map_err(|e| e.to_string())?;
    if !sr.done() {
        return Err("trailing bytes in sumcheck".into());
    }
    Ok(ScProof { rounds, finals })
}

pub fn tape_stage_to_bytes(p: &TapeStageProof) -> Vec<u8> {
    let mut b = Vec::new();
    put_field(&mut b, p.d4);
    put_u32(&mut b, p.scs.len() as u32);
    for sc in &p.scs {
        let scb = sc_to_bytes(sc);
        put_u32(&mut b, scb.len() as u32);
        b.extend_from_slice(&scb);
    }
    b
}

pub fn tape_stage_from_bytes(bytes: &[u8]) -> Result<TapeStageProof, String> {
    let mut sr = SectionReader::new(bytes);
    let d4 = sr.field().map_err(|e| e.to_string())?;
    let n = sr.u32().map_err(|e| e.to_string())? as usize;
    let mut scs = Vec::with_capacity(n);
    for _ in 0..n {
        let m = sr.u32().map_err(|e| e.to_string())? as usize;
        let sub = sr.take(m).map_err(|e| e.to_string())?;
        scs.push(sc_from_bytes(sub)?);
    }
    if !sr.done() {
        return Err("trailing bytes in tape stage".into());
    }
    Ok(TapeStageProof { scs, d4 })
}

fn tape_map_opt(
    i: usize,
    tape_code: u32,
    lt: usize,
    lq: usize,
    alloc: usize,
) -> Option<(u32, usize, usize, usize)> {
    if i == 9 {
        Some((tape_code, lt, lq, alloc))
    } else {
        None
    }
}

#[cfg(test)]
mod tape_tests {
    use super::*;

    /// [RS-0] The per-round degree schedules the SOUNDNESS ledger quotes
    /// for the tape row, pinned at the worst envelope (lt=20, lq=20,
    /// tape_alloc=7). Sum_r d_r per sum-check, units of 2^-256; the
    /// uniform-degree accounting these replace was
    /// [75, 120, 96, 1081, 1300, 87, 132, 116, 104] = 3,111. (The small
    /// SCs' exact schedules were measured by this pin's first run — the
    /// two structural rows S2n/S3n matched the hand derivation exactly.)
    #[test]
    fn tape_round_degree_schedules_pinned() {
        let st = TapeStage::new(20, 20, 1 << 20);
        assert_eq!((st.lt, st.lq), (20, 20));
        let tape_alloc = 7;
        let kinds = tape_sc_kinds(&st, tape_alloc, AUX_OFF);
        let mut ts = Transcript::new("magnetar-m3-tape-sched");
        let mut sums = Vec::new();
        for i in 0..9 {
            let tabs = tape_sc_tabs(i, &st, tape_alloc, st.out_len, &mut ts);
            let nv = tape_sc_num_vars(i, &st, tape_alloc);
            let rd = sc_round_degs(&kinds[i], nv, nv, &tabs);
            sums.push(rd.iter().sum::<usize>());
        }
        assert_eq!(
            sums,
            vec![50, 95, 76, 531, 603, 63, 104, 78, 52],
            "tape Sum d_r schedules at lt=20,lq=20 (S1v..S7 wire order)"
        );
        assert_eq!(sums.iter().sum::<usize>(), 1652);
    }

    fn fib_setup() -> (mspartan::WitnessBits, usize, Vec<u8>, u32) {
        let bytes = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../guests/committed/fibonacci.elf"),
        )
        .expect("fibonacci.elf");
        let prog = mvm::elf::load(&bytes).unwrap();
        let input = [3u8; 32];
        let sys = crate::protocol3::build_vs(&prog, &input, 1 << 13).unwrap();
        let w_bits = sys.w_rows.clone();
        let exp = mvm::virt::expand(&prog).unwrap();
        let end = mvm::micro::run_micro(&prog, &exp, input, 1 << 13).unwrap();
        let out = match end {
            mvm::micro::MicroEnd::Halted { output, .. } => output,
            _ => panic!("no halt"),
        };
        let layout = marith::layout::Layout::new(exp.a_rom, 30, sys.log_t);
        let tape_base = layout.col_base(marith::layout::SegId::Tape) as usize;
        (w_bits, tape_base, out, sys.log_t)
    }

    #[test]
    fn tape_stage_roundtrip_and_tamper() {
        let (w_bits, tape_base, out, log_t) = fib_setup();
        let tape_code = marith::layout::SegId::Tape.code();
        let tape_alloc = {
            let l = marith::layout::Layout::new(6, 30, log_t);
            l.segs
                .iter()
                .find(|s| s.id == marith::layout::SegId::Tape)
                .unwrap()
                .alloc
                .trailing_zeros() as usize
        };
        let t = 1usize << log_t;
        // Component layout: col low (idx = col + (u << alloc_vars)).
        let mut tape_tab = msumcheck::BitTab::zeroed((1usize << tape_alloc) * t);
        for i in 0..tape_tab.bits {
            if w_bits.bit_padded(i >> tape_alloc, tape_base + (i & ((1 << tape_alloc) - 1))) & 1
                == 1
            {
                tape_tab.set_bit(i);
            }
        }
        let tape_bits: std::sync::Arc<msumcheck::BitTab> = std::sync::Arc::new(tape_tab);
        let tt = build_tape_tables(&w_bits, tape_base, &out, log_t).expect("tables");
        let mut ts = Transcript::new("magnetar-m3-tape");
        let (proof, claims_p) =
            prove_tape(&tt, tape_code, tape_alloc, &tape_bits, &mut ts).expect("prove");
        let fp1 = ts.challenge_field(0x9999_0001);
        let wire = tape_stage_to_bytes(&proof);
        let proof2 = tape_stage_from_bytes(&wire).expect("codec");
        assert_eq!(tape_stage_to_bytes(&proof2), wire);
        let mut tv = Transcript::new("magnetar-m3-tape");
        let claims_v = verify_tape(
            log_t, tt.log_l2, tt.out_len, tape_code, tape_alloc, &out, &proof2, &mut tv,
        )
        .expect("verify");
        let fp2 = tv.challenge_field(0x9999_0001);
        assert_eq!(fp1, fp2, "transcript states must match after the stage");
        let norm = |c: Vec<(u32, Vec<F256>, F256)>| {
            let mut v = c;
            v.sort_by(|a, b| (a.0, format!("{:?}", a.1)).cmp(&(b.0, format!("{:?}", b.1))));
            v
        };
        let (mut a, mut b) = (norm(claims_p.clone()), norm(claims_v));
        assert_eq!(a, b, "claim sets must agree");
        eprintln!(
            "tape stage: {} sumchecks, wire {}B, {} claims",
            proof.scs.len(),
            wire.len(),
            claims_p.len()
        );
        // Tamper: flip a wire byte inside the second sumcheck's rounds.
        let mut bad = wire.clone();
        let off = 4 + 4 + 4 + 16; // inside first round poly of S1
        bad[off] ^= 1;
        // A structural decode failure is also a rejection.
        let rejected = match tape_stage_from_bytes(&bad) {
            Err(_) => true,
            Ok(bad_proof) => {
                let mut tv2 = Transcript::new("magnetar-m3-tape");
                verify_tape(
                    log_t, tt.log_l2, tt.out_len, tape_code, tape_alloc, &out, &bad_proof, &mut tv2,
                )
                .is_err()
            }
        };
        assert!(rejected, "tampered sumcheck accepted");
    }

    #[test]
    fn tape_stage_rejects_short_output() {
        let (w_bits, tape_base, out, log_t) = fib_setup();
        let mut short = out.clone();
        short.pop();
        assert!(build_tape_tables(&w_bits, tape_base, &short, log_t).is_err());
    }

    /// The characteristic-2 carry identity behind the S1/S4 residual terms:
    /// K(a) + K(b) + K(a+b) = K(carry_residual(a,b)) for ALL integers —
    /// including carrying additions, where the bare three-term sum is
    /// nonzero (the pre-5276b1b S1/S4 failed e2e on exactly those).
    #[test]
    fn carry_residual_identity_exact() {
        let cases = [
            (0u64, 0u64),
            (1, 0),
            (1, 1), // first carry
            (3, 1), // ripple
            (0x20, 0x20),
            (0xffff_ffff, 1),
            (0x7fff_ffff_ffff_ffff, 0x7fff_ffff_ffff_ffff),
            (143, 1),
        ];
        for (a, b) in cases {
            let lhs = K(a as u128) + K(b as u128) + K((a + b) as u128);
            let r = carry_residual(a, b);
            assert_eq!(lhs, r, "({a}+{b}): K-sum must equal the residual");
            assert_eq!(
                K(a as u128) + K(b as u128) + K((a + b) as u128) + r,
                K::ZERO,
                "corrected identity must vanish"
            );
            if a & b == 0 {
                assert_eq!(r, K::ZERO, "carry-free addition needs no residual");
            }
        }
    }

    /// Regression (5276b1b): a tape whose per-row additions CARRY (1-byte
    /// emissions from offset 0: acc = 0,1,2,3 -> carries at odd offsets)
    /// must prove AND verify. The bare S1 sum over these tables is nonzero
    /// (0x6 at rows 1 and 3); the residual-corrected sumchecks hold.
    #[test]
    fn tape_stage_carried_additions_roundtrip() {
        let log_t = 3u32;
        let t = 1usize << log_t;
        let tape_base = 0usize;
        let width = 128usize; // full tape alloc: 64 tape bytes + len bits at 64..68
        let mut w_bits = vec![vec![0u8; width]; t];
        let out = vec![0xdeu8, 0xad, 0xbe, 0xef];
        for (u, &b) in out.iter().enumerate() {
            // tape byte bits: PB8(u, col=8*0+b) = bit b of the emitted byte
            // (S3 checks WPJ*(Q8+PB8): the routed tape byte must equal the
            // output byte bit-for-bit).
            for bi in 0..8 {
                w_bits[u][bi] = (b >> bi) & 1;
            }
            // len(u) = 1: acc 0,1,2,3 — integer carries at rows 1 and 3.
            w_bits[u][64] = 1;
        }
        let wb_packed = mspartan::WitnessBits::from_bits(&w_bits, width);
        let tt = build_tape_tables(&wb_packed, tape_base, &out, log_t).expect("tables");
        let mut raw = K::ZERO;
        for u in 0..t {
            raw = raw + tt.f_off[u] + tt.f_lf[u] + tt.f_offs[u];
        }
        assert_ne!(raw, K::ZERO, "fixture must carry (bare S1 sum nonzero)");
        assert_eq!(
            raw,
            K(0x4),
            "rows 1 and 3 carry: 1^1^2=2, 3^1^4=6, xor-sum 4"
        );
        let mut res = K::ZERO;
        for u in 0..t {
            res = res + tt.f_rl[u];
        }
        assert_eq!(raw + res, K::ZERO, "residual-corrected S1 sum vanishes");
        let tape_code = marith::layout::SegId::Tape.code();
        let tape_alloc = 7usize;
        let mut tape_tab = msumcheck::BitTab::zeroed((1usize << tape_alloc) * t);
        for i in 0..tape_tab.bits {
            if wb_packed.bit_padded(i >> tape_alloc, tape_base + (i & ((1 << tape_alloc) - 1))) & 1
                == 1
            {
                tape_tab.set_bit(i);
            }
        }
        let tape_bits: std::sync::Arc<msumcheck::BitTab> = std::sync::Arc::new(tape_tab);
        let mut ts = Transcript::new("magnetar-m3-tape");
        let (_proof, claims_p) =
            prove_tape(&tt, tape_code, tape_alloc, &tape_bits, &mut ts).expect("prove");
        let mut tv = Transcript::new("magnetar-m3-tape");
        let claims_v = verify_tape(
            log_t, tt.log_l2, tt.out_len, tape_code, tape_alloc, &out, &_proof, &mut tv,
        )
        .expect("verify");
        assert_eq!(claims_p.len(), claims_v.len());
    }
}

#[cfg(test)]
mod embed_tests {
    use super::*;

    #[test]
    fn expanded_factor_final_is_source_mle_at_mapped_point() {
        // cube (a:2, b:3, c:2) = 7 vars; src on (a low? no: src vars mapped to
        // positions b then a then c) — verifies the claim mapping convention.
        let mut s = 0xABCDu64;
        let mut nx = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };
        let src: Vec<K> = (0..(1usize << 4))
            .map(|_| K((nx() as u128) << 64 | nx() as u128))
            .collect();
        // src own vars: 4 (s0..s3) -> cube positions: s0->var4(c0), s1->var5,
        // s2->var0(a0), s3->var1
        let positions = vec![4, 5, 0, 1];
        let total = 7;
        let tab = expand_to(&src, &positions, total);
        // one-product sumcheck with an eq factor to make it interesting
        let mut ts = Transcript::new("embed-test");
        let pt = fresh_point(total, &mut ts);
        let eqt = eq_table(&pt);
        let spec = ScSpec {
            num_vars: total,
            claim: K::ZERO,
            domv: dom::TWIST,
            products: vec![vec![
                fac(FacKind::Public, eqt.clone()),
                fac(FacKind::Base(999, positions.clone()), tab),
            ]],
            public_tabs: vec![eqt],
            drivers: Vec::new(),
        };
        let (proof, claims) = sc_prove(&spec, None, &mut ts);
        assert_eq!(claims.len(), 1);
        let (code, cpt, cv) = &claims[0];
        assert_eq!(*code, 999);
        // the mapped point: cpt[k] = rho[positions[k]]
        let want = mpoly::mle_eval256(&src, cpt);
        assert_eq!(*cv, want, "final must equal source MLE at mapped point");
        let _ = proof;
    }
}

// ================= SHOUT: fetch -> ROM binding =================

/// The ROM bit table: rows x width_bits, row-major, zero-padded to a pow2
/// >= 2^13 (packing minimum). Shared by preprocess (cm_ROM) and the prover.
/// ROM bit table in the (m low, b high) layout: idx = m + (b << a_rom),
/// padded to a power-of-two length (packing minimum 2^13).
pub fn rom_bit_table(rom: &mvm::rom::Rom) -> Vec<u8> {
    let a = rom.a_rom as usize;
    let rows = rom.rows.len().max(1usize << a);
    let w = mvm::rom::RomRow::width_bits(rom.a_rom) as usize;
    let wp = w.next_power_of_two();
    let mut bits = vec![0u8; rows * wp];
    for (m, row) in rom.rows.iter().enumerate() {
        for (b, &bit) in row.to_bits(rom.a_rom).iter().enumerate() {
            bits[m + (b << a)] = bit;
        }
    }
    let min = 1usize << 13;
    let target = bits.len().next_power_of_two().max(min);
    bits.resize(target, 0);
    bits
}

/// The witness-side fetch line per cycle: width_bits bits from the Fetch
/// segment (cols [base, base+width)). Returns (fetch_bits, pc_bits).
pub fn shout_witness_bits(
    w_bits: &mspartan::WitnessBits,
    a_rom: u32,
    log_t: u32,
    pc_base: usize,
    fetch_base: usize,
) -> (Vec<u8>, Vec<u8>) {
    let t = 1usize << log_t;
    let w = mvm::rom::RomRow::width_bits(a_rom) as usize;
    let wp = w.next_power_of_two();
    let mut fb = vec![0u8; t * wp];
    let ap = (a_rom as usize).next_power_of_two();
    let mut pb = vec![0u8; t * ap];
    for u in 0..t {
        for b in 0..w {
            fb[u + (b << log_t as usize)] = w_bits.bit_padded(u, fetch_base + b) & 1;
        }
        for m in 0..a_rom as usize {
            pb[u + (m << log_t as usize)] = w_bits.bit_padded(u, pc_base + m) & 1;
        }
    }
    (fb, pb)
}

/// One-hot fetch placement: OHF(u, m) = 1 iff pc(u) == m.
/// Dense form (t·2^a_rom bytes) — tests/harnesses only; the prover uses
/// [`build_ohf_support`] (the t nonzeros, [w3-ohf]).
pub fn build_ohf(pc_bits: &[u8], a_rom: u32, log_t: u32) -> Vec<u8> {
    let t = 1usize << log_t as usize;
    let a = a_rom as usize;
    let mut ohf = vec![0u8; t * (1usize << a)];
    for u in 0..t {
        let mut m = 0usize;
        for i in 0..a {
            m |= (pc_bits[u + (i << log_t as usize)] as usize) << i;
        }
        ohf[u + (m << log_t as usize)] = 1;
    }
    ohf
}

/// [w3-ohf] The OHF table's NONZERO support (sparse source): exactly one
/// entry per u — own index u + (pc(u) << lt) — ascending. Same function
/// values as [`build_ohf`]'s dense table at O(t log t) time and 8·t bytes,
/// with no 2^a_rom factor anywhere (the dense table is the sha-scale
/// shout breaker: 51x/doubling, 2^29 B at the 2^17 point).
pub fn build_ohf_support(pc_bits: &[u8], a_rom: u32, log_t: u32) -> Vec<u64> {
    let t = 1usize << log_t as usize;
    let a = a_rom as usize;
    let mut sup = Vec::with_capacity(t);
    for u in 0..t {
        let mut m = 0usize;
        for i in 0..a {
            m |= (pc_bits[u + (i << log_t as usize)] as usize) << i;
        }
        sup.push((u + (m << log_t as usize)) as u64);
    }
    sup.sort_unstable();
    sup
}

/// The shout stage proof: H1..H6 sumchecks + the ROM-opening claims are
/// collected as stage claims; the ROMC claims return separately for the
/// dedicated cm_ROM opening.
pub struct ShoutStageProof {
    pub scs: Vec<ScProof>,
}

impl Clone for ShoutStageProof {
    fn clone(&self) -> Self {
        ShoutStageProof {
            scs: self.scs.clone(),
        }
    }
}

pub struct ShoutStage {
    pub lt: usize,
    pub la: usize, // a_rom vars
    pub lw: usize, // width bit-vars (pow2-padded)
}

impl ShoutStage {
    pub fn new(log_t: u32, a_rom: u32, width_bits: u32) -> ShoutStage {
        ShoutStage {
            lt: log_t as usize,
            la: a_rom as usize,
            lw: (width_bits as usize).next_power_of_two().trailing_zeros() as usize,
        }
    }
    fn c_um(&self) -> usize {
        self.lt + self.la
    }
    fn c_ui(&self) -> usize {
        self.lt + self.la
    }
    fn c_ub(&self) -> usize {
        self.lt + self.lw
    }
    fn c_mb(&self) -> usize {
        self.la + self.lw
    }
}

/// Prover: `fetch_bits`/`pc_bits` from [`shout_witness_bits`], `ohf_sup`
/// = the sparse one-hot support from [`build_ohf_support`] ([w3-ohf]: the
/// dense t×2^a_rom table is never materialized — a single dense row stays
/// derivable on demand from pc_bits, and the committed mosaic block is
/// scattered from this same support), `rom_bits` = [`rom_bit_table`].
/// Returns (wire proof, mosaic claims, ROM-opening claims on rom_bits).
pub fn prove_shout(
    st: &ShoutStage,
    fetch_bits: &[u8],
    pc_bits: &[u8],
    ohf_sup: &[u64],
    rom_bits: &[u8],
    fetch_code: u32, // SegId::Fetch mosaic component code
    fetch_alloc_vars: usize,
    pc_code: u32, // SegId::Pc
    pc_alloc_vars: usize,
    ts: &mut Transcript,
) -> Result<
    (
        ShoutStageProof,
        Vec<(u32, Vec<F256>, F256)>,
        Vec<(Vec<F256>, F256)>,
    ),
    String,
> {
    let lt = st.lt;
    let la = st.la;
    let lw = st.lw;
    let mut scs = Vec::new();
    let mut claims: Vec<(u32, Vec<F256>, F256)> = Vec::new();
    let mut rom_claims: Vec<(Vec<F256>, F256)> = Vec::new();
    let t = 1usize << lt;

    // derived tables
    let gam: Vec<K> = (0..(1usize << lw))
        .map(|_| ts.challenge_field(dom::SHOUT))
        .collect();
    let pf: Vec<K> = (0..t)
        .map(|u| {
            let mut v = K::ZERO;
            for i in 0..la {
                v = v + K(1u128 << i) * K(pc_bits[u + (i << lt)] as u128);
            }
            v
        })
        .collect();
    let fy: Vec<K> = (0..t)
        .map(|u| {
            let mut v = K::ZERO;
            for b in 0..(1usize << lw) {
                let bit = fetch_bits.get(u + (b << lt)).copied().unwrap_or(0) & 1;
                v = v + gam[b] * K(bit as u128);
            }
            v
        })
        .collect();
    let ry: Vec<K> = (0..(1usize << la))
        .map(|m| {
            let mut v = K::ZERO;
            for b in 0..(1usize << lw) {
                let bit = rom_bits.get(m + (b << st.la)).copied().unwrap_or(0) & 1;
                v = v + gam[b] * K(bit as u128);
            }
            v
        })
        .collect();

    // OHF as a shared SPARSE source ([w3-ohf]): the t nonzero support
    // entries, one Arc copy shared by H1/H2/H4 — the dense t×2^{a_rom}
    // byte table is never built (the sha-scale trace breaker). The
    // engine folds it as EF::Sparse (support-first); values identical to
    // the materialized table's, pinned by sparse8_matches_tab8_onehot.
    let ohf8 = msumcheck::CFactor::sparse8s(
        std::sync::Arc::new(ohf_sup.iter().map(|&i| (i, F256::ONE)).collect()),
        pref(st.c_um()),
    );

    // H124 (u, m): ONE merged sum-check over the SAME cube (u: lt,
    // m: la) carrying the three same-cube shout identities — H1
    // (one-hot: OHF^2 + delta_0), H2 (value tie OHF*MF = PF) and H4
    // (pointwise fetch-row = ROM-row) — batched by the F256 challenges
    // alpha2/alpha4 drawn AFTER the eq points and BEFORE the rounds.
    // [RS-3] Each arm keeps EXACTLY its old summand at its own fresh eq
    // point; the alpha rides the arm's own eq factor as
    // CFactor::Eq.scalar (empty positions: no degree change, no extra
    // factor references). The old H1's two [eq, ohf] arms cancel
    // identically in characteristic 2 (X + X = 0 in every round
    // coefficient and the rebuilt final — pinned by
    // h1_char2_cancellation_pinned) and are dropped. Walk deltas vs the
    // three separate SCs: OHF folded once per round (one pool Arc) not
    // once per SC; 6 products not 8; 35 rounds not 105; OHF opening
    // claims at ONE final point (3 refs) not three (7 refs).
    {
        crate::c3::rmark("shout:H124");
        let cube = st.c_um();
        let pu1 = fresh_point_shout(lt, ts);
        let pu2 = fresh_point_shout(lt, ts);
        let pt = fresh_point_shout(cube, ts);
        let alpha2 = ts.challenge_field256(dom::SHOUT);
        let alpha4 = ts.challenge_field256(dom::SHOUT);
        let eq_u1 = fac_eq_scaled(FacKind::Public, pu1, (0..lt).collect(), F256::ONE);
        let eq_u2 = fac_eq_scaled(FacKind::Public, pu2, (0..lt).collect(), alpha2);
        let eqt = fac_eq_scaled(FacKind::Public, pt, pref(cube), alpha4);
        let dm = fac_t(
            FacKind::Public,
            delta_zero_tab(cube - lt),
            (lt..cube).collect(),
        );
        let mf = fac(
            FacKind::Public,
            msumcheck::CFactor::bits((lt..cube).collect()),
        );
        let ohf_k = fac(FacKind::Base(AUX_OHF, pref(cube)), ohf8.clone());
        let ones_cf = fac(FacKind::Public, msumcheck::CFactor::cst(K::ONE));
        let pf_rep = fac_t(
            FacKind::Derived((0..lt).collect()),
            pf.clone(),
            (0..lt).collect(),
        );
        let fy_rep = fac_t(
            FacKind::Derived((0..lt).collect()),
            fy.clone(),
            (0..lt).collect(),
        );
        let ry_rep = fac_t(
            FacKind::Derived((lt..lt + la).collect()),
            ry.clone(),
            (lt..lt + la).collect(),
        );
        let spec = ScSpec {
            num_vars: cube,
            claim: K::ZERO,
            domv: dom::SHOUT,
            products: vec![
                // arm 1 (H1, unweighted): eq(pu1;u)*(OHF^2 + dm)
                vec![eq_u1.clone(), ohf_k.clone(), ohf_k.clone()],
                vec![eq_u1.clone(), dm.clone(), ones_cf],
                // arm 2 (H2, alpha2): eq(pu2;u)*(OHF*MF + dm*PF)
                vec![eq_u2.clone(), ohf_k.clone(), mf],
                vec![eq_u2, dm, pf_rep],
                // arm 4 (H4, alpha4): eq(pt;u,m)*OHF*(Fy + Ry)
                vec![eqt.clone(), ohf_k.clone(), fy_rep],
                vec![eqt, ohf_k, ry_rep],
            ],
            public_tabs: Vec::new(),
            drivers: Vec::new(),
        };
        let (scf, cls) = sc_prove(&spec, None, ts);
        scs.push(scf);
        claims.extend(cls);
    }
    // H3 (u, i): PF encoding from the Pc segment bits (i = bit-index vars).
    {
        crate::c3::rmark("shout:H3");
        let cube = lt + pc_alloc_vars;
        let pu = fresh_point_shout(lt, ts);
        #[cfg(test)]
        eprintln!(
            "H3 prover pu {:?}",
            pu.iter().map(|k| k.0 % 97).collect::<Vec<_>>()
        );
        let eq_u = fac_eq(FacKind::Public, pu, (0..lt).collect());
        let di = fac_t(
            FacKind::Public,
            delta_zero_tab(cube - lt),
            (lt..cube).collect(),
        );
        // pow2 over the pc-index bits: same values as pow2_u_i, kept as the
        // small (2^pc_alloc_vars)-entry source table at its own positions.
        let per = 1usize << pc_alloc_vars;
        let pow2 = fac_t(
            FacKind::Public,
            (0..per).map(|i| K(1u128 << i.min(per - 1))).collect(),
            (lt..cube).collect(),
        );
        // pcbits: value = pc bit (u, i) — identity gather over the cube.
        let pcbits = fac(
            FacKind::Base(pc_code, seg_positions(lt, pc_alloc_vars)),
            shout_tab8(pc_bits, cube),
        );
        let pf_rep = fac_t(
            FacKind::Derived((0..lt).collect()),
            pf.clone(),
            (0..lt).collect(),
        );
        let spec = ScSpec {
            num_vars: cube,
            claim: K::ZERO,
            domv: dom::SHOUT,
            products: vec![vec![eq_u.clone(), di, pf_rep], vec![eq_u, pcbits, pow2]],
            public_tabs: Vec::new(),
            drivers: Vec::new(),
        };
        let (scf, cls) = sc_prove(&spec, None, ts);
        scs.push(scf);
        claims.extend(cls);
    }
    // H5 (u, b): Fy encoding from the Fetch segment bits (gamma batch).
    {
        crate::c3::rmark("shout:H5");
        let cube = st.c_ub();
        let pu = fresh_point_shout(lt, ts);
        let eq_u = fac_eq(FacKind::Public, pu, (0..lt).collect());
        let db = fac_t(
            FacKind::Public,
            delta_zero_tab(cube - lt),
            (lt..cube).collect(),
        );
        let gb = fac_t(FacKind::Public, gam.clone(), (lt..cube).collect());
        let fbits = fac(
            FacKind::Base(fetch_code, seg_positions(lt, fetch_alloc_vars)),
            shout_tab8(fetch_bits, cube),
        );
        let fy_rep = fac_t(
            FacKind::Derived((0..lt).collect()),
            fy.clone(),
            (0..lt).collect(),
        );
        let spec = ScSpec {
            num_vars: cube,
            claim: K::ZERO,
            domv: dom::SHOUT,
            products: vec![vec![eq_u.clone(), db, fy_rep], vec![eq_u, fbits, gb]],
            public_tabs: Vec::new(),
            drivers: Vec::new(),
        };
        let (scf, cls) = sc_prove(&spec, None, ts);
        scs.push(scf);
        claims.extend(cls);
    }
    // H6 (m, b): Ry encoding from the ROM bits (claims -> cm_ROM opening).
    {
        crate::c3::rmark("shout:H6");
        let cube = st.c_mb();
        let pm = fresh_point_shout(la, ts);
        let eq_m = fac_eq(FacKind::Public, pm, (0..la).collect());
        let db = fac_t(
            FacKind::Public,
            delta_zero_tab(cube - la),
            (la..cube).collect(),
        );
        let gb = fac_t(FacKind::Public, gam.clone(), (la..cube).collect());
        let rb = fac(FacKind::Rom, shout_tab8(rom_bits, cube));
        let ry_rep = fac_t(
            FacKind::Derived((0..la).collect()),
            ry.clone(),
            (0..la).collect(),
        );
        let spec = ScSpec {
            num_vars: cube,
            claim: K::ZERO,
            domv: dom::SHOUT,
            products: vec![vec![eq_m.clone(), db, ry_rep], vec![eq_m, rb, gb]],
            public_tabs: Vec::new(),
            drivers: Vec::new(),
        };
        let (scf, cls) = sc_prove_rom(&spec, &mut rom_claims, ts);
        scs.push(scf);
    }
    #[cfg(test)]
    {
        for (code, pt, v) in &claims {
            // Segment claims carry [col, u] points; the local tables are
            // u-low — reorder before evaluating.
            let (tab, alloc): (Vec<K>, usize) = if *code == AUX_OHF {
                // [w3-ohf] dense-on-demand FROM THE SUPPORT (test scale
                // only): same values the sparse source folds.
                let mut tab = vec![K::ZERO; 1usize << (lt + la)];
                for &i in ohf_sup {
                    tab[i as usize] = K::ONE;
                }
                (tab, 0)
            } else if *code == pc_code {
                (
                    pc_bits.iter().map(|&b| K(b as u128)).collect(),
                    pc_bits.len() / (1usize << (pt.len() - pc_alloc_vars)),
                )
            } else if *code == fetch_code {
                (
                    fetch_bits.iter().map(|&b| K(b as u128)).collect(),
                    fetch_bits.len() / (1usize << (pt.len() - fetch_alloc_vars)),
                )
            } else {
                continue;
            };
            let eval_pt: Vec<F256> = if alloc == 0 {
                pt.clone()
            } else {
                let a = alloc.trailing_zeros() as usize;
                let mut q = pt[a..].to_vec();
                q.extend_from_slice(&pt[..a]);
                q
            };
            let got = mle_eval256(&tab, &eval_pt);
            assert_eq!(got, *v, "shout self-check: false claim code {code}");
        }
    }
    Ok((ShoutStageProof { scs }, claims, rom_claims))
}

fn fresh_point_shout(n: usize, ts: &mut Transcript) -> Vec<K> {
    (0..n).map(|_| ts.challenge_field(dom::SHOUT)).collect()
}

/// 1 iff all `n` own bits are zero (the shout dm/di/db delta tables).
/// Kept as the SMALL table at its own cube positions — a one-entry sparse
/// support, so products carrying it enumerate support x free vars instead
/// of scanning the cube (values identical to the materialized delta).
fn delta_zero_tab(n: usize) -> Vec<K> {
    let mut v = vec![K::ZERO; 1usize << n];
    v[0] = K::ONE;
    v
}

/// Identity byte-table factor over `cube` vars for the shout bit tables
/// (ohf/pc/fetch/rom: source index == cube index). Shares the source when
/// its length is exactly 2^cube (every shout geometry today); the
/// materialized fallback is defensive and value-identical.
fn shout_tab8(src: &[u8], cube: usize) -> msumcheck::CFactor {
    if src.len() == 1usize << cube {
        msumcheck::CFactor::tab8(src, pref(cube))
    } else {
        msumcheck::CFactor::tab(
            (0..(1usize << cube)).map(|i| K(src[i] as u128)).collect(),
            pref(cube),
        )
    }
}

/// sc_prove variant whose FacKind::Rom factor claims go to `out` as
/// (point, value) pairs for the dedicated cm_ROM opening.
fn sc_prove_rom(
    spec: &ScSpec,
    out: &mut Vec<(Vec<F256>, F256)>,
    ts: &mut Transcript,
) -> (ScProof, Vec<(u32, Vec<F256>, F256)>) {
    let (proof, cls) = sc_prove(spec, None, ts);
    for (code, pt, v) in cls {
        if code == 999 {
            out.push((pt, v));
        }
    }
    (proof, Vec::new())
}

/// FacKind::Rom claims: position-aware points over the (m, b) cube.
/// Segment-component claim positions: col vars first (low), then u vars —
/// the mosaic segment layout is (col low, u high).
pub fn seg_positions_public(lt: usize, alloc_vars: usize) -> Vec<usize> {
    seg_positions(lt, alloc_vars)
}

fn seg_positions(lt: usize, alloc_vars: usize) -> Vec<usize> {
    let col: Vec<usize> = (lt..lt + alloc_vars).collect();
    let u: Vec<usize> = (0..lt).collect();
    [col, u].concat()
}

fn fetch_positions(lt: usize, alloc: usize, lw: usize) -> Vec<usize> {
    (0..lt).chain(lt..lt + lw.min(alloc)).collect()
}

/// [RS-3] Verifier-side spec of shout sum-check `i` (wire order: 0 =
/// merged H1+H2+H4, 1 = H3, 2 = H5, 3 = H6): cube width, per-product
/// FacKind lists and the product-ordered PubTabs, drawing every
/// challenge in EXACTLY the order the prover drew it (`gam` was drawn
/// first by the caller). Single source for the stage's structure —
/// verify_shout and the schedule pin
/// (shout_round_degree_schedules_pinned) both read it, so kinds and
/// tabs cannot drift apart.
fn shout_sc_spec(
    i: usize,
    st: &ShoutStage,
    pc_alloc_vars: usize,
    fetch_alloc_vars: usize,
    pc_code: u32,
    fetch_code: u32,
    gam: &[K],
    ts: &mut Transcript,
) -> (usize, Vec<Vec<FacKind>>, Vec<PubTab>) {
    let lt = st.lt;
    let la = st.la;
    let lw = st.lw;
    match i {
        // [RS-3] merged H1+H2+H4: one sum-check over (u, m), arms
        // batched by alpha2/alpha4 (drawn after the eq points, before
        // the rounds — same order as the prover), each arm's eq
        // PubTab carrying its arm's alpha as the scalar multiplier.
        0 => {
            let cube = lt + la;
            let pu1 = fresh_point_shout(lt, ts);
            let pu2 = fresh_point_shout(lt, ts);
            let pt = fresh_point_shout(cube, ts);
            let alpha2 = ts.challenge_field256(dom::SHOUT);
            let alpha4 = ts.challenge_field256(dom::SHOUT);
            let e1 = PubTab::EqAt {
                point: pu1,
                positions: (0..lt).collect(),
                scalar: F256::ONE,
            };
            let e2 = PubTab::EqAt {
                point: pu2,
                positions: (0..lt).collect(),
                scalar: alpha2,
            };
            let et = PubTab::EqAt {
                point: pt,
                positions: (0..cube).collect(),
                scalar: alpha4,
            };
            let dm = PubTab::DeltaZero { from: lt, to: cube };
            let mf = PubTab::BitsLinear { from: lt, to: cube };
            (
                cube,
                vec![
                    vec![
                        FacKind::Public,
                        FacKind::Base(AUX_OHF, pref(cube)),
                        FacKind::Base(AUX_OHF, pref(cube)),
                    ],
                    vec![FacKind::Public, FacKind::Public, FacKind::Public],
                    vec![
                        FacKind::Public,
                        FacKind::Base(AUX_OHF, pref(cube)),
                        FacKind::Public,
                    ],
                    vec![
                        FacKind::Public,
                        FacKind::Public,
                        FacKind::Derived((0..lt).collect()),
                    ],
                    vec![
                        FacKind::Public,
                        FacKind::Base(AUX_OHF, pref(cube)),
                        FacKind::Derived((0..lt).collect()),
                    ],
                    vec![
                        FacKind::Public,
                        FacKind::Base(AUX_OHF, pref(cube)),
                        FacKind::Derived((lt..lt + la).collect()),
                    ],
                ],
                vec![
                    e1.clone(),
                    e1.clone(),
                    dm.clone(),
                    PubTab::Ones,
                    e2.clone(),
                    mf,
                    e2,
                    dm,
                    et.clone(),
                    et,
                ],
            )
        }
        1 => {
            let cube = lt + pc_alloc_vars;
            let pu = fresh_point_shout(lt, ts);
            #[cfg(test)]
            eprintln!(
                "H3 verifier pu {:?}",
                pu.iter().map(|k| k.0 % 97).collect::<Vec<_>>()
            );
            let eq_u = PubTab::EqAt {
                point: pu,
                positions: (0..lt).collect(),
                scalar: F256::ONE,
            };
            let di = PubTab::DeltaZero { from: lt, to: cube };
            // pow2 over the pc-index bits: same builder, small cube (the
            // eval-side assert guards pc_alloc_vars <= PUBTAB_SMALL_MAX).
            let pow2_small = pow2_u_i(pc_alloc_vars, 0, 1usize << pc_alloc_vars);
            (
                cube,
                vec![
                    vec![
                        FacKind::Public,
                        FacKind::Public,
                        FacKind::Derived((0..lt).collect()),
                    ],
                    vec![
                        FacKind::Public,
                        FacKind::Base(pc_code, seg_positions(lt, pc_alloc_vars)),
                        FacKind::Public,
                    ],
                ],
                vec![
                    eq_u.clone(),
                    di,
                    eq_u,
                    PubTab::Small {
                        vars: (lt..cube).collect(),
                        table: pow2_small,
                    },
                ],
            )
        }
        2 => {
            let cube = lt + lw;
            let pu = fresh_point_shout(lt, ts);
            let eq_u = PubTab::EqAt {
                point: pu,
                positions: (0..lt).collect(),
                scalar: F256::ONE,
            };
            let db = PubTab::DeltaZero { from: lt, to: cube };
            let gb = PubTab::Small {
                vars: (lt..cube).collect(),
                table: gam.to_vec(),
            };
            (
                cube,
                vec![
                    vec![
                        FacKind::Public,
                        FacKind::Public,
                        FacKind::Derived((0..lt).collect()),
                    ],
                    vec![
                        FacKind::Public,
                        FacKind::Base(fetch_code, seg_positions(lt, fetch_alloc_vars)),
                        FacKind::Public,
                    ],
                ],
                vec![eq_u.clone(), db, eq_u, gb],
            )
        }
        _ => {
            let cube = la + lw;
            let pm = fresh_point_shout(la, ts);
            let eq_m = PubTab::EqAt {
                point: pm,
                positions: (0..la).collect(),
                scalar: F256::ONE,
            };
            let db = PubTab::DeltaZero { from: la, to: cube };
            let gb = PubTab::Small {
                vars: (la..cube).collect(),
                table: gam.to_vec(),
            };
            (
                cube,
                vec![
                    vec![
                        FacKind::Public,
                        FacKind::Public,
                        FacKind::Derived((0..la).collect()),
                    ],
                    vec![FacKind::Public, FacKind::Rom, FacKind::Public],
                ],
                vec![eq_m.clone(), db, eq_m, gb],
            )
        }
    }
}

/// Jailed verifier: rebuilds public factors only; checks the four
/// sumchecks (merged H124 + H3/H5/H6) and returns (mosaic claims,
/// ROM-opening claims).
pub fn verify_shout(
    st: &ShoutStage,
    pc_alloc_vars: usize,
    fetch_alloc_vars: usize,
    pc_code: u32,
    fetch_code: u32,
    rom_log_len: usize, // rom_bit_table trailing zeros (>= 13)
    proof: &ShoutStageProof,
    ts: &mut Transcript,
) -> Result<(Vec<(u32, Vec<F256>, F256)>, Vec<(Vec<F256>, F256)>), String> {
    let lw = st.lw;
    if proof.scs.len() != 4 {
        return Err(format!("shout: {} sumchecks, want 4", proof.scs.len()));
    }
    let _ = rom_log_len;
    // The gamma vector is drawn FIRST (H5/H6 depend on it).
    let gam: Vec<K> = (0..(1usize << lw))
        .map(|_| ts.challenge_field(dom::SHOUT))
        .collect();
    let mut claims: Vec<(u32, Vec<F256>, F256)> = Vec::new();
    let mut rom_claims: Vec<(Vec<F256>, F256)> = Vec::new();
    // (num_vars, kinds, tabs) per sumcheck, built with the same draws the
    // prover made.
    for i in 0..4 {
        let (num_vars, kinds, tabs) = shout_sc_spec(
            i,
            st,
            pc_alloc_vars,
            fetch_alloc_vars,
            pc_code,
            fetch_code,
            &gam,
            ts,
        );
        let (_, cls) = sc_verify(
            &kinds,
            num_vars,
            num_vars,
            F256::ZERO,
            dom::SHOUT,
            &tabs,
            &proof.scs[i],
            ts,
            None,
        )
        .map_err(|e| format!("shout sc{i}: {e}"))?;
        for (code, pt, v) in cls {
            if code == 999 {
                rom_claims.push((pt, v));
            } else {
                claims.push((code, pt, v));
            }
        }
    }
    Ok((claims, rom_claims))
}

#[cfg(test)]
mod shout_tests {
    use super::*;

    fn setup() -> (
        mspartan::WitnessBits,
        mvm::rom::Rom,
        u32,
        usize,
        usize,
        usize,
        usize,
    ) {
        let bytes = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../guests/committed/fibonacci.elf"),
        )
        .unwrap();
        let prog = mvm::elf::load(&bytes).unwrap();
        let input = [3u8; 32];
        let sys = crate::protocol3::build_vs(&prog, &input, 1 << 13).unwrap();
        let w_bits = sys.w_rows.clone();
        let exp = mvm::virt::expand(&prog).unwrap();
        let rom = mvm::rom::Rom::build(&exp);
        let layout = marith::layout::Layout::new(exp.a_rom, 30, sys.log_t);
        let pc_base = layout.col_base(marith::layout::SegId::Pc) as usize;
        let fetch_base = layout.col_base(marith::layout::SegId::Fetch) as usize;
        let pc_alloc = layout
            .segs
            .iter()
            .find(|s| s.id == marith::layout::SegId::Pc)
            .unwrap()
            .alloc
            .trailing_zeros() as usize;
        let fetch_alloc = layout
            .segs
            .iter()
            .find(|s| s.id == marith::layout::SegId::Fetch)
            .unwrap()
            .alloc
            .trailing_zeros() as usize;
        (
            w_bits,
            rom,
            sys.log_t,
            pc_base,
            fetch_base,
            pc_alloc,
            fetch_alloc,
        )
    }

    #[test]
    fn shout_stage_roundtrip_and_tamper() {
        let (w_bits, rom, log_t, pc_base, fetch_base, pc_alloc, fetch_alloc) = setup();
        let a_rom = rom.a_rom;
        let width = mvm::rom::RomRow::width_bits(a_rom) as u32;
        let st = ShoutStage::new(log_t, a_rom, width);
        let (fetch_bits, pc_bits) = shout_witness_bits(&w_bits, a_rom, log_t, pc_base, fetch_base);
        // [w3-ohf] sparse source; the dense form is kept only as the
        // cross-check that the support IS the one-hot table.
        let ohf_sup = build_ohf_support(&pc_bits, a_rom, log_t);
        {
            let dense = build_ohf(&pc_bits, a_rom, log_t);
            for (i, &b) in dense.iter().enumerate() {
                let in_sup = ohf_sup.binary_search(&(i as u64)).is_ok();
                assert_eq!(b & 1, in_sup as u8, "support != dense at {i}");
            }
            assert_eq!(ohf_sup.len(), 1usize << log_t as usize, "one entry per u");
        }
        let rom_bits = rom_bit_table(&rom);
        let fetch_code = marith::layout::SegId::Fetch.code();
        let pc_code = marith::layout::SegId::Pc.code();
        // brute witness check: fetch row == ROM row at pc(u)
        {
            let t = 1usize << log_t as usize;
            let w = mvm::rom::RomRow::width_bits(a_rom) as usize;
            for u in 0..t {
                let mut m = 0usize;
                for i in 0..a_rom as usize {
                    m |= (pc_bits[u + (i << log_t as usize)] as usize) << i;
                }
                for b in 0..w {
                    let fb = fetch_bits[u + (b << log_t as usize)];
                    let rb = rom_bits[m + ((b as usize) << a_rom as usize)];
                    if fb != rb {
                        panic!(
                            "fetch != ROM at u={u} b={b} (m={m}): fb={} rb={} rom_row_bit={}",
                            fb,
                            rb,
                            rom.rows[m].to_bits(a_rom)[b]
                        );
                    }
                }
            }
        }
        {
            let row0: Vec<u8> = rom.rows[0].to_bits(a_rom).into_iter().take(8).collect();
            let a = a_rom as usize;
            let cols: Vec<u8> = (0..8)
                .map(|b| rom_bits[0 + (b << a.trailing_zeros())])
                .collect();
            let rows: Vec<u8> = (0..8).map(|m| rom_bits[m]).collect();
            eprintln!(
                "row0={:?} col-read={:?} row-read={:?} a={}",
                row0, cols, rows, a
            );
        }
        let mut ts = Transcript::new("magnetar-m3-shout");
        let t0 = std::time::Instant::now();
        let (proof, claims_p, rom_claims_p) = prove_shout(
            &st,
            &fetch_bits,
            &pc_bits,
            &ohf_sup,
            &rom_bits,
            fetch_code,
            fetch_alloc,
            pc_code,
            pc_alloc,
            &mut ts,
        )
        .expect("prove_shout");
        let t_prove = t0.elapsed();
        assert!(!rom_claims_p.is_empty());
        let mut tv = Transcript::new("magnetar-m3-shout");
        let (claims_v, rom_claims_v) = verify_shout(
            &st,
            pc_alloc,
            fetch_alloc,
            pc_code,
            fetch_code,
            rom_bits.len().trailing_zeros() as usize,
            &proof,
            &mut tv,
        )
        .expect("verify_shout");
        let norm = |c: Vec<(u32, Vec<F256>, F256)>| {
            let mut v = c;
            v.sort_by(|a, b| (a.0, format!("{:?}", a.1)).cmp(&(b.0, format!("{:?}", b.1))));
            v
        };
        assert_eq!(
            norm(claims_p.clone()),
            norm(claims_v),
            "mosaic claims agree"
        );
        assert_eq!(rom_claims_p, rom_claims_v, "rom claims agree");
        // ROM claims verify against the committed ROM bit table.
        let mut to = Transcript::new("magnetar-m3-romopen");
        let (op, cm) = crate::pcs::open_bit_table_claims(
            &rom_bits,
            &rom_claims_p,
            (rom_bits.len().trailing_zeros() - 7) as u32,
            &mut to,
        )
        .unwrap();
        let mut tov = Transcript::new("magnetar-m3-romopen");
        crate::pcs::verify_bit_table_claims(
            &rom_claims_v,
            &cm,
            &op,
            (rom_bits.len().trailing_zeros() - 7) as u32,
            &mut tov,
        )
        .unwrap();
        eprintln!(
            "shout: 4 scs (merged H124 + H3/H5/H6), {} mosaic claims, {} rom claims, prove {:?}",
            claims_p.len(),
            rom_claims_p.len(),
            t_prove
        );
        // Tamper: flip a byte in sc0 rounds.
        let mut bad = proof.clone();
        if let Some(r) = bad.scs[0].rounds.first_mut() {
            r[0] = r[0] + F256::ONE;
        }
        let mut tv2 = Transcript::new("magnetar-m3-shout");
        assert!(
            verify_shout(
                &st,
                pc_alloc,
                fetch_alloc,
                pc_code,
                fetch_code,
                0,
                &bad,
                &mut tv2
            )
            .is_err(),
            "tampered shout accepted"
        );
    }

    /// [RS-3] The merged stage's per-round degree schedules (RS-0
    /// accounting), from the SAME single source the verifier enforces
    /// (shout_sc_spec + sc_round_degs), at a pinned envelope
    /// lt=20, a_rom=15 (lw=8 via RomRow::width_bits(15)=244 -> 256),
    /// pc_alloc_vars=4, fetch_alloc_vars=5. Expected Sum d_r per SC in
    /// wire order [merged H124 105, H3 48, H5 53, H6 46] = 252. The
    /// merged SC replaces H1 90 + H2 70 + H4 105 = 265 (the pre-merge
    /// wire's as-measured schedule; the RS-0 SOUNDNESS note's "H1 105
    /// unchanged" was a stale hand figure — H1's m-rounds sit at 2, and
    /// H5's top b-rounds sit at 1 whenever fetch_alloc_vars < lw: the
    /// Fetch segment's alloc does not cover the padded gamma lane).
    #[test]
    fn shout_round_degree_schedules_pinned() {
        let lt = 20u32;
        let a_rom = 15u32;
        let width = mvm::rom::RomRow::width_bits(a_rom) as u32;
        let st = ShoutStage::new(lt, a_rom, width);
        assert_eq!((st.lt, st.la, st.lw), (20, 15, 8));
        let pc_code = marith::layout::SegId::Pc.code();
        let fetch_code = marith::layout::SegId::Fetch.code();
        let mut ts = Transcript::new("magnetar-m3-shout-sched");
        let gam: Vec<K> = (0..(1usize << st.lw))
            .map(|_| ts.challenge_field(dom::SHOUT))
            .collect();
        let mut sums = Vec::new();
        for i in 0..4 {
            let (nv, kinds, tabs) =
                shout_sc_spec(i, &st, 4, 5, pc_code, fetch_code, &gam, &mut ts);
            let rd = sc_round_degs(&kinds, nv, nv, &tabs);
            sums.push(rd.iter().sum::<usize>());
        }
        assert_eq!(
            sums,
            vec![105, 48, 53, 46],
            "shout Sum d_r schedules at lt=20,a_rom=15,pcav=4,fav=5 (merged H124, H3, H5, H6 wire order)"
        );
        assert_eq!(sums.iter().sum::<usize>(), 252);
    }
        assert_eq!(
            sums,
            vec![105, 48, 56, 46],
            "shout Sum d_r schedules at lt=20,a_rom=15 (merged H124, H3, H5, H6 wire order)"
        );
        assert_eq!(sums.iter().sum::<usize>(), 255);
    }

    /// [RS-3] The char-2 cancellation the merged H1 arm relies on: the
    /// old H1's two identical [eq, ohf] products contribute X + X = 0
    /// to EVERY round coefficient and to the rebuilt final, so the
    /// 2-product arm (OHF^2 + dm) emits byte-identical round
    /// polynomials under the same challenge sequence, and the dropped
    /// products' final contribution is exactly zero.
    #[test]
    fn h1_char2_cancellation_pinned() {
        struct FixedChal {
            s: u64,
            n: usize,
        }
        fn splitmix(s: &mut u64) -> u64 {
            *s = s.wrapping_add(0x9E3779B97F4A7C15);
            let z = *s;
            let z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
            (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB)
        }
        impl msumcheck::ChallengeSource for FixedChal {
            fn challenge_field(&mut self, _d: u32) -> K {
                self.n += 1;
                K(((splitmix(&mut self.s) as u128) << 64) | splitmix(&mut self.s) as u128)
            }
            fn challenge_field256(&mut self, _d: u32) -> F256 {
                self.n += 1;
                F256 {
                    lo: self.challenge_field(0),
                    hi: self.challenge_field(0),
                }
            }
        }
        let n = 6usize; // small (u:4, m:2) cube
        let pt: Vec<K> = (0..4).map(|i| K(0x1234 + i as u128)).collect();
        let eq = msumcheck::CFactor::eq(pt.clone(), vec![0, 1, 2, 3]);
        // one-hot support over the full 6-var cube: one nonzero per u
        let idx: Vec<u64> = (0..16u64).map(|u| u + ((u % 3) << 4)).collect();
        let ohf = msumcheck::CFactor::sparse8(idx, (0..n).collect());
        let dm_src: Vec<K> = vec![K::ONE, K::ZERO, K::ZERO, K::ZERO];
        let dm = msumcheck::CFactor::tab(dm_src.clone(), vec![4, 5]);
        let one = msumcheck::CFactor::cst(K::ONE);
        let old: Vec<Vec<msumcheck::CFactor>> = vec![
            vec![eq.clone(), ohf.clone(), ohf.clone()],
            vec![eq.clone(), ohf.clone()],
            vec![eq.clone(), ohf.clone()],
            vec![eq.clone(), dm.clone(), one.clone()],
        ];
        let new: Vec<Vec<msumcheck::CFactor>> = vec![
            vec![eq.clone(), ohf.clone(), ohf.clone()],
            vec![eq.clone(), dm.clone(), one.clone()],
        ];
        let (r_old, f_old) =
            msumcheck::prove_compact(old, n, &mut FixedChal { s: 42, n: 0 }, dom::SHOUT, 1)
                .unwrap();
        let (r_new, f_new) =
            msumcheck::prove_compact(new, n, &mut FixedChal { s: 42, n: 0 }, dom::SHOUT, 1)
                .unwrap();
        assert_eq!(
            r_old, r_new,
            "round polynomials differ after the char-2 drop"
        );
        // finals: per-product per-factor (engine layout); the mprove layer
        // flattens in the same order. old [e,o,o, e,o, e,o, e,d,1] vs new
        // [e,o,o, e,d,1].
        let f_old: Vec<F256> = f_old.iter().flatten().copied().collect();
        let f_new: Vec<F256> = f_new.iter().flatten().copied().collect();
        assert_eq!(f_old.len(), 10);
        assert_eq!(f_new.len(), 6);
        let prod = |f: &[F256], rng: std::ops::Range<usize>| {
            rng.map(|i| f[i]).fold(F256::ONE, |a, b| a.mul(b))
        };
        let x_old = prod(&f_old, 0..3);
        let y_a = prod(&f_old, 3..5);
        let y_b = prod(&f_old, 5..7);
        let z_old = prod(&f_old, 7..10);
        assert_eq!(y_a, y_b, "the two dropped products are value-identical");
        assert_eq!(y_a.add(y_b), F256::ZERO, "X + X != 0 (field not char 2?)");
        let rebuilt_old = x_old.add(y_a).add(y_b).add(z_old);
        let rebuilt_new = prod(&f_new, 0..3).add(prod(&f_new, 3..6));
        assert_eq!(
            rebuilt_old, rebuilt_new,
            "rebuilt final changed after the char-2 drop"
        );
    }
}

pub fn shout_stage_to_bytes(p: &ShoutStageProof) -> Vec<u8> {
    let mut b = Vec::new();
    put_u32(&mut b, p.scs.len() as u32);
    for sc in &p.scs {
        let scb = sc_to_bytes(sc);
        put_u32(&mut b, scb.len() as u32);
        b.extend_from_slice(&scb);
    }
    b
}

pub fn shout_stage_from_bytes(bytes: &[u8]) -> Result<ShoutStageProof, String> {
    let mut sr = SectionReader::new(bytes);
    let n = sr.u32().map_err(|e| e.to_string())? as usize;
    let mut scs = Vec::with_capacity(n);
    for _ in 0..n {
        let m = sr.u32().map_err(|e| e.to_string())? as usize;
        let sub = sr.take(m).map_err(|e| e.to_string())?;
        scs.push(sc_from_bytes(sub)?);
    }
    if !sr.done() {
        return Err("trailing bytes in shout stage".into());
    }
    Ok(ShoutStageProof { scs })
}

#[cfg(test)]
mod pubtab_tests {
    use super::*;

    fn splitmix(s: &mut u64) -> u64 {
        *s = s.wrapping_add(0x9E3779B97F4A7C15);
        let z = *s;
        let z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB)
    }

    fn rand_k(s: &mut u64) -> K {
        K(((splitmix(s) as u128) << 64) | splitmix(s) as u128)
    }

    fn rand_f256(s: &mut u64) -> F256 {
        F256 {
            lo: rand_k(s),
            hi: rand_k(s),
        }
    }

    fn materialize(tab: &PubTab, cube: usize) -> Vec<K> {
        match tab {
            PubTab::EqAt {
                point,
                positions,
                scalar,
            } => {
                assert_eq!(
                    *scalar,
                    F256::ONE,
                    "test materialize: scalar arm covered by pubtab_shapes_match_materialized"
                );
                expand_to(&eq_table(point), positions, cube)
            }
            PubTab::DeltaZero { from, to } => (0..(1usize << cube))
                .map(|idx| {
                    let bits = idx & (((1usize << (to - from)) - 1) << from);
                    if bits == 0 {
                        K::ONE
                    } else {
                        K::ZERO
                    }
                })
                .collect(),
            PubTab::Ones => vec![K::ONE; 1 << cube],
            PubTab::BitsLinear { from, to } => (0..(1usize << cube))
                .map(|idx| K(((idx >> from) & ((1usize << (to - from)) - 1)) as u128))
                .collect(),
            PubTab::LessThan { from, to, bound } => (0..(1usize << cube))
                .map(|idx| {
                    let v = (idx >> from) & ((1usize << (to - from)) - 1);
                    K(if v < *bound { 1 } else { 0 })
                })
                .collect(),
            PubTab::Small { vars, table } => {
                let mut out = vec![K::ZERO; 1 << cube];
                for (idx, o) in out.iter_mut().enumerate() {
                    let mut s = 0usize;
                    for (k, &pos) in vars.iter().enumerate() {
                        s |= ((idx >> pos) & 1) << k;
                    }
                    *o = table[s];
                }
                out
            }
        }
    }

    /// Every PubTab shape's lazy eval must equal mle_eval256 of the
    /// materialized table at random points — this pins the verifier's
    /// closed forms against the O(T) tables they replace.
    /// [bit-sliced EQM routing, 2026-10-22] kept verbatim (LessThan is the
    /// S2n want carrier; DeltaZero/BitsLinear/Small are the S2n/S3n/S4b
    /// forms) — the prior seat deleted it with the WPJ removal by mistake.
    #[test]
    fn pubtab_shapes_match_materialized() {
        let mut s = 0xC0FFEEu64;
        for cube in [4usize, 7, 9, 11] {
            let rho: Vec<F256> = (0..cube).map(|_| rand_f256(&mut s)).collect();
            let pt: Vec<K> = (0..3).map(|_| rand_k(&mut s)).collect();
            let gam: Vec<K> = (0..8).map(|_| rand_k(&mut s)).collect();
            let mut tabs = vec![
                PubTab::EqAt {
                    point: pt.clone(),
                    positions: vec![0, cube - 2, cube - 1],
                    scalar: F256::ONE,
                },
                PubTab::DeltaZero { from: 2, to: cube },
                PubTab::Ones,
                PubTab::BitsLinear { from: 3, to: cube },
                PubTab::Small {
                    vars: vec![1, 2, cube - 1],
                    table: gam.clone(),
                },
                PubTab::DeltaZero { from: 0, to: 0 },
            ];
            // [output-length crash fix] LessThan across the bound edge
            // cases: 0, 1, odd, all-ones, 2^n (the all-ones table), 2^n-1,
            // with both from = 0 and a nonzero offset.
            let n = cube - 2;
            for bound in [0usize, 1, 3, 5, (1 << n) - 1, 1 << n, (1 << n) - 2] {
                tabs.push(PubTab::LessThan {
                    from: 2,
                    to: cube,
                    bound,
                });
            }
            tabs.push(PubTab::LessThan {
                from: 0,
                to: cube.min(9),
                bound: 7,
            });
            for tab in &tabs {
                let mat = materialize(tab, cube);
                assert_eq!(
                    tab.eval(&rho),
                    mle_eval256(&mat, &rho),
                    "shape {:?} at cube {cube}",
                    std::mem::discriminant(tab)
                );
            }
            // [RS-3] EqAt's scalar multiplier: eval(scalar*eq) must equal
            // scalar * eval(eq) — the batch arm weights ride it.
            let sc = rand_f256(&mut s);
            let base = PubTab::EqAt {
                point: pt.clone(),
                positions: vec![0, cube - 2, cube - 1],
                scalar: F256::ONE,
            };
            let scaled = PubTab::EqAt {
                point: pt,
                positions: vec![0, cube - 2, cube - 1],
                scalar: sc,
            };
            assert_eq!(scaled.eval(&rho), base.eval(&rho).mul(sc));
        }
    }

    /// [bit-sliced EQM routing regression, 2026-10-22] The committed
    /// router tables EQM_k(u, j, qt) must equal 1 ⊕ qt ⊕ bit_k(OFF(u)+j)
    /// — the eq-match form of the removed one-hot WPJ cube — at a tape
    /// geometry (log_t=10, out_len=5000, lq=13) that spans the old
    /// PubTab::Small crash class. Also pins the component geometry: lq
    /// tables of log_len log_t+4 (the old WPJ slot was log_t+3+lq).
    #[test]
    fn eqm_tables_match_bit_definition() {
        let log_t = 10u32;
        let t = 1usize << log_t;
        let tape_base = 0usize;
        let width = 128usize;
        let mut w_bits = vec![vec![0u8; width]; t];
        let out_len = 5000usize;
        let mut out = vec![0u8; out_len];
        let mut s = 0x5EEDu64;
        for (u, ob) in out.iter_mut().enumerate() {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            *ob = (s & 0xff) as u8;
            let row = u / 8;
            for bi in 0..8 {
                w_bits[row][8 * (u % 8) + bi] = (*ob >> bi) & 1;
            }
        }
        for row in 0..625usize {
            let rem = out_len.saturating_sub(row * 8).min(8);
            for b in 0..4 {
                w_bits[row][64 + b] = ((rem >> b) & 1) as u8;
            }
        }
        let wb_packed = mspartan::WitnessBits::from_bits(&w_bits, width);
        let tt = build_tape_tables(&wb_packed, tape_base, &out, log_t).expect("tables");
        assert_eq!(tt.log_l2, 13, "5000-byte output: l2 = 8192");
        let lens = tape_component_lens(log_t, tt.log_l2);
        assert_eq!(lens.len(), tt.bits.len(), "component list matches bits[]");
        let eqm_lens: Vec<(u32, usize)> = (0..tt.log_l2 as u32)
            .map(|k| (AUX_EQM + k, log_t as usize + 4))
            .collect();
        assert_eq!(
            &lens[lens.len() - eqm_lens.len()..],
            &eqm_lens,
            "lq EQM components of log_len log_t+4"
        );
        for k in 0..tt.log_l2 as usize {
            let tab = &tt.bits[10 + k];
            assert_eq!(tab.len(), t * 8 * 2);
            for u in 0..t {
                for j in 0..8usize {
                    let qb = ((tt.f_off[u].0 as u64 + j as u64) >> k) & 1;
                    let base = u + (j << log_t as usize);
                    assert_eq!(tab.bit(base) as u64, 1 ^ qb, "EQM_{k}({u},{j},qt=0) = 1^qb");
                    assert_eq!(
                        tab.bit(base + (1usize << (log_t as usize + 3))) as u64,
                        qb,
                        "EQM_{k}({u},{j},qt=1) = qb"
                    );
                }
            }
        }
    }

    /// [output-length crash regression, 2026-10-22] A tape whose output
    /// drives lq PAST PUBTAB_SMALL_MAX (out_len = 5000 > 2^12) must prove
    /// AND verify. The pre-fix verify_tape panicked at sc4's want table.
    #[test]
    fn tape_stage_long_output_roundtrip() {
        let log_t = 10u32;
        let t = 1usize << log_t;
        let tape_base = 0usize;
        let width = 128usize;
        let mut w_bits = vec![vec![0u8; width]; t];
        let out_len = 5000usize;
        let mut out = vec![0xabu8; out_len];
        for row in 0..625usize {
            let rem = out_len.saturating_sub(row * 8).min(8);
            for b in 0..4 {
                w_bits[row][64 + b] = ((rem >> b) & 1) as u8;
            }
            for k in 0..rem {
                for bi in 0..8 {
                    w_bits[row][8 * k + bi] = (out[row * 8 + k] >> bi) & 1;
                }
            }
        }
        let wb_packed = mspartan::WitnessBits::from_bits(&w_bits, width);
        let tt = build_tape_tables(&wb_packed, tape_base, &out, log_t).expect("tables");
        assert_eq!(tt.log_l2, 13);
        let tape_code = marith::layout::SegId::Tape.code();
        let tape_alloc = 7usize;
        let mut tape_tab = msumcheck::BitTab::zeroed((1usize << tape_alloc) * t);
        for i in 0..tape_tab.bits {
            if wb_packed.bit_padded(i >> tape_alloc, tape_base + (i & ((1 << tape_alloc) - 1))) & 1
                == 1
            {
                tape_tab.set_bit(i);
            }
        }
        let tape_bits: std::sync::Arc<msumcheck::BitTab> = std::sync::Arc::new(tape_tab);
        let mut ts = Transcript::new("magnetar-m3-tape");
        let (_proof, claims_p) =
            prove_tape(&tt, tape_code, tape_alloc, &tape_bits, &mut ts).expect("prove");
        let mut tv = Transcript::new("magnetar-m3-tape");
        let claims_v = verify_tape(
            log_t, tt.log_l2, tt.out_len, tape_code, tape_alloc, &out, &_proof, &mut tv,
        )
        .expect("verify (pre-fix: PubTab::Small assert at lq=13)");
        assert_eq!(claims_p.len(), claims_v.len());
    }
}

#[cfg(test)]
mod diet7_eval_bits {
    use super::*;

    fn splitmix(s: &mut u64) -> u64 {
        *s = s.wrapping_add(0x9E3779B97F4A7C15);
        let z = *s;
        let z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB)
    }

    fn rand_k(s: &mut u64) -> K {
        K(((splitmix(s) as u128) << 64) | splitmix(s) as u128)
    }

    /// [DIET#7 pin] the streaming bit eval equals mle_eval over the
    /// K-materialized table for random 0/1 tables and points, across widths
    /// (odd/even n, n=0, the e21 D4 shapes 27/22 vars).
    #[test]
    fn mle_eval_bits_matches_mle_eval_as_k() {
        let mut s = 0xD17E_u64;
        for n in [0usize, 1, 2, 5, 8, 13, 14, 22, 27] {
            let table: Vec<u8> = (0..(1usize << n))
                .map(|_| (splitmix(&mut s) & 1) as u8)
                .collect();
            for _ in 0..4 {
                let pt: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
                let expect = mle_eval(&as_k(&table), &pt);
                let got = mle_eval_bits(&msumcheck::BitTab::from_bytes(&table), &pt);
                assert_eq!(got, expect, "n={n}");
            }
        }
    }
}
