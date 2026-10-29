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

/// [removed 2026-10-22, bit-sliced EQM routing] AUX_WPJ = 104 — the one-hot
/// (u, j, q) routing cube. Its G block (2^(log_t+3+lq) bits) OOM-killed
/// output-heavy shapes; the routing now lives in the AUX_EQM components.
/// [removed 2026-10-22] AUX_CNT = 107 — the coverage counter bits. S2n
/// [removed 2026-10-28, repr stage 3 OHF fetch re-slice] AUX_OHF = 109 —
/// the UNSLICED (u, m:a_rom) one-hot of pc(u), 2^a_rom bits/row-equiv
/// (4,096 at a_rom=12 — the OHF-locked breadth fork). Replaced by the
/// d_f component tables below (codes 160+i): OHF_i(u, m_i) =
/// 1[m_i = chunk i of pc(u)], d_f·2^ceil(a_rom/d_f) bits/row-equiv; the
/// virtual full one-hot is the EXACT product of the component mles
/// (pinned by ohf_reslice_product_identity_pinned), so H2/H4 keep their
/// summands verbatim with the product inlined.
pub const AUX_OHFC: u32 = 160;
/// The fetch chunking threshold: the OHF-locked fork exists exactly at
/// a_rom >= 10 (content = base + 2^a_rom bits/row-equiv; at a_rom <= 9
/// the 2^a_rom <= 512 one-hot fits the 4,096-cube's slack — l can NEVER
/// be OHF-locked there, and slicing only costs the 3-comp walk). Below
/// the fork the re-slice DEGENERATES to today's unsliced shape (d_f = 1,
/// the single comp = the full one-hot): the H124 structure, the degree
/// schedule, the transcript and the proof bytes are IDENTICAL to the
/// unsliced tree at those shapes.
pub const OHF_SLICE_MIN_A: u32 = 10;
pub const OHF_D: usize = 3;

/// The fetch chunking (offset, width) over the a_rom pc bits: d_f chunks
/// as equal as possible (a_rom=13 -> [5,4,4]), bigger chunks first. Pure
/// function of a_rom — the prover, the verifier and the geom twin all
/// call this same rule, so no vk field carries it.
pub fn ohf_chunks(a_rom: u32) -> Vec<(usize, usize)> {
    let a = a_rom as usize;
    let d = if a >= OHF_SLICE_MIN_A as usize {
        OHF_D
    } else {
        1
    };
    let base = a / d;
    let rem = a % d;
    (0..d)
        .map(|i| (i * base + i.min(rem), base + usize::from(i < rem)))
        .collect()
}
/// (u, i:5) — 32-bit zero-extended tape len(u); committed so the value
/// identities (S1v) and the row carry chain (S1c) pin it to the trace.
/// (u, i:5) — carry-into-bit-i of the integer addition OFF(u) + len(u).
/// (u, j:3, i:5) — carry-into-bit-i of the integer addition OFF(u) + j.
/// 64-bit zero-extended OFF/OFFS wrappers ((u, i:6)) — the tape-scan
/// twist stage's prior claims are 64-bit value columns with (6+n)
/// geometry; the wrappers carry the same values as the 32-bit tables
/// (tied by S7) at the matching width.
/// EQM_k (code AUX_EQM + k, k < lq): (u, j:3, qt:1) table with values
/// eq(qt, qb_k(u,j)) = 1 ⊕ qt ⊕ bit_k(OFF(u)+j) — the bit-sliced routing
/// match tables of the 2026-10-22 redesign (docs/SOUNDNESS.md). log_len =
/// log_t + 4 each; total G growth lq·2^(log_t+4) bits (linear).

/// Aux components (code, log_len) for (log_t, log_l2); mirrored by the
/// verifier; included in the G mosaic layout after the W segments.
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

#[derive(Clone)]
pub struct Factor {
    pub kind: FacKind,
    pub cf: msumcheck::CFactor,
}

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

/// pow2 public table for an encoding cube (u: lt, i: per): value 2^i.
pub fn pow2_u_i(cube: usize, lt: usize, per: usize) -> Vec<K> {
    let mut v = Vec::with_capacity(1 << cube);
    for idx in 0..(1usize << cube) {
        let i = idx >> lt;
        v.push(K(1u128 << (i.min(per - 1) + (i / per) * 0)));
    }
    v
}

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
            CFactor::Comp1H { pc, lt, off, pos } => {
                // [repr stage-3 followups] pc-direct: identical to the
                // Sparse8 view of the derived support.
                let own = gather(pos, e);
                let t = 1usize << lt;
                let u = own & (t - 1);
                let m = own >> lt;
                let w = pos.len() - lt;
                let mut hit = true;
                for j in 0..w {
                    if ((pc[u + ((off + j) << lt)] & 1) as usize) != ((m >> j) & 1) {
                        hit = false;
                        break;
                    }
                }
                mfield::K(hit as u128)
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
                            msumcheck::CFactor::Comp1H { pc, lt, off, pos } => {
                                // dump as the DERIVED support (tag 5): the
                                // replay reads values, and the derived
                                // support is value-identical to Comp1H.
                                f.write_all(&[5u8]).unwrap();
                                let t = 1usize << lt;
                                let w = pos.len() - lt;
                                let mut sup: Vec<(u64, F256)> = (0..t)
                                    .map(|u| {
                                        let mut m = 0usize;
                                        for j in 0..w {
                                            m |= ((pc[u + ((off + j) << lt)] & 1) as usize) << j;
                                        }
                                        ((u + (m << lt)) as u64, F256::ONE)
                                    })
                                    .collect();
                                sup.sort_unstable_by_key(|(i, _)| *i);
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
pub fn fresh_point(n: usize, ts: &mut Transcript) -> Vec<K> {
    (0..n).map(|_| ts.challenge_field(dom::TWIST)).collect()
}

/// Field-value table over the (u) cube replicated into `cube`.
pub fn rep_u(tab: &[K], lt: usize, cube: usize) -> Vec<K> {
    replicate(tab, lt, cube)
}

/// pow2 public table for an encoding cube (u: lt, i: per): value 2^i.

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

/// [repr stage 3 / OHF fetch re-slice] The d_f COMPONENT supports: per
/// chunk i, one entry per u at own index u + (chunk_i(pc(u)) << lt) over
/// the (u: lt, m_i: w_i) table — log_len = lt + w_i. Same sparse-source
/// economics as [`build_ohf_support`] (t nonzeros, no 2^w_i factor).
/// The identity the re-slice rides (pinned by
/// ohf_reslice_product_identity_pinned): the comp product agrees with
/// the full one-hot at EVERY (u, m) vertex — every cube-vertex SUM (all
/// the H124 sum-checks consume) is unchanged — and per fixed u row the
/// comp mles' product EQUALS the full row delta in the m vars; the
/// product is degree d_f in the u vars, which is the u-round degree
/// d_f+2 of the reshaped schedule.
pub fn build_ohf_comp_supports(pc_bits: &[u8], a_rom: u32, log_t: u32) -> Vec<Vec<u64>> {
    let t = 1usize << log_t as usize;
    ohf_chunks(a_rom)
        .iter()
        .map(|&(off, w)| {
            let mut sup = Vec::with_capacity(t);
            for u in 0..t {
                let mut m = 0usize;
                for i in 0..w {
                    m |= (pc_bits[u + ((off + i) << log_t as usize)] as usize) << i;
                }
                sup.push((u + (m << log_t as usize)) as u64);
            }
            sup.sort_unstable();
            sup
        })
        .collect()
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

/// Prover: `fetch_bits`/`pc_bits` from [`shout_witness_bits`],
/// `ohf_sups` = the d_f per-component sparse supports from
/// [`build_ohf_comp_supports`] ([w3-ohf]: the dense tables are never
/// materialized — a single dense row stays derivable on demand from
/// pc_bits, and the committed mosaic blocks are scattered from these same
/// supports), `rom_bits` = [`rom_bit_table`].
/// Returns (wire proof, mosaic claims, ROM-opening claims on rom_bits).
pub fn prove_shout(
    st: &ShoutStage,
    fetch_bits: &[u8],
    pc_bits: &std::sync::Arc<Vec<u8>>,
    ohf_sups: &[Vec<u64>],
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

    // OHF as d_f shared SPARSE sources ([w3-ohf] + [repr stage 3]): per
    // comp i the t nonzero support entries over the (u, m_i) sub-cube,
    // one Arc per comp shared by its H1_i/H2/H4 occurrences — the dense
    // tables are never built. [repr stage-3 followups] the factors are
    // now PC-DIRECT (CFactor::Comp1H): the engine derives the identical
    // support for folding but evaluates the UNBOUND table from pc_bits
    // (O(w_i) per entry) and probes a per-round scatter index once folded
    // — no folded-support binary searches in the H124 walk. The engine
    // folds factors over position SUBSETS (no-op when the round var is
    // not in the factor's pos), the comp product agrees with the full
    // one-hot at every (u, m) vertex (pinned by
    // ohf_reslice_product_identity_pinned), so H2/H4 keep EXACTLY their
    // old vertex sums with the virtual OHF inlined as the comp product
    // (degree d_f in u — the u-round degree 5).
    let chunks = ohf_chunks(st.la as u32);
    let ohf8: Vec<msumcheck::CFactor> = chunks
        .iter()
        .enumerate()
        .map(|(i, &(off, w))| {
            let pos: Vec<usize> = (0..lt).chain(lt + off..lt + off + w).collect();
            msumcheck::CFactor::comp1h(std::sync::Arc::clone(pc_bits), lt, off, pos)
        })
        .collect();

    // H124 (u, m): ONE merged sum-check over the SAME cube (u: lt,
    // m: la) carrying the shout identities — H1 (one-hot: per-comp
    // OHF_i^2 + delta_0^i, [repr stage 3]: the UNSLICED H1 splits per
    // component, checking each chunk's exactly-one DIRECTLY), H2 (value
    // tie OHF*MF = PF with OHF the comp product) and H4 (pointwise
    // fetch-row = ROM-row, comp product) — batched by the F256
    // challenges alpha2/alpha4 drawn AFTER the eq points and BEFORE the
    // rounds. [RS-3] Each arm keeps EXACTLY its old summand at its own
    // fresh eq point; the alpha rides the arm's own eq factor as
    // CFactor::Eq.scalar (empty positions: no degree change, no extra
    // factor references). The old H1's two [eq, ohf] arms cancel
    // identically in characteristic 2 (X + X = 0 in every round
    // coefficient and the rebuilt final — pinned by
    // h1_char2_cancellation_pinned) and are dropped. Walk deltas vs the
    // three separate SCs: per-comp tables folded once per round (one
    // pool Arc each) not once per SC; u-round degree 3 -> 5 (d_f+2).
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
        let ohf_k: Vec<_> = chunks
            .iter()
            .enumerate()
            .map(|(i, &(off, w))| {
                let pos: Vec<usize> = (0..lt).chain(lt + off..lt + off + w).collect();
                fac(FacKind::Base(AUX_OHFC + i as u32, pos), ohf8[i].clone())
            })
            .collect();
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
        let mut products: Vec<Vec<Factor>> = Vec::new();
        // H1 per comp i: eq_u1*(OHF_i^2 + dm_i) — exactly-one per chunk
        // (STRONGER than the unsliced product-level H1: a comp with two
        // hot digits is caught by its own arm).
        for (i, &(off, w)) in chunks.iter().enumerate() {
            let dm_i = fac_t(
                FacKind::Public,
                delta_zero_tab(w),
                (lt + off..lt + off + w).collect(),
            );
            products.push(vec![eq_u1.clone(), ohf_k[i].clone(), ohf_k[i].clone()]);
            products.push(vec![eq_u1.clone(), dm_i, ones_cf.clone()]);
        }
        // eq * (comp product) * tail — the virtual-OHF product form.
        let mut eq_prod = |eq: Factor, tail: Vec<Factor>, ohf_k: &Vec<Factor>| -> Vec<Factor> {
            let mut v = vec![eq];
            v.extend(ohf_k.iter().cloned());
            v.extend(tail);
            v
        };
        // arm 2 (H2, alpha2): eq(pu2;u)*(OHF*MF + dm*PF) with OHF the
        // comp product.
        products.push(eq_prod(eq_u2.clone(), vec![mf], &ohf_k));
        products.push(vec![eq_u2, dm.clone(), pf_rep]);
        // arm 4 (H4, alpha4): eq(pt;u,m)*OHF*(Fy + Ry) — fetch row =
        // ROM row at the hot concat position.
        products.push(eq_prod(eqt.clone(), vec![fy_rep], &ohf_k));
        products.push(eq_prod(eqt, vec![ry_rep], &ohf_k));
        // [repr stage-3 followups] the comp arms (H2 arm 1, H4 arms 1-2)
        // keep their MEMBER comp driver (exact containment through every
        // fold state: the product is zero wherever the member comp is,
        // boolean OR folded — a NON-member full-ohf hint would NOT be
        // sound mid-phase: the folded full weight XOR-cancels on merged
        // pc preimages while the individual comps survive, so the hint
        // support drops live points; the landed fix is the pc-direct
        // Comp1H evaluation + the scatter index (O(1) probes replace the
        // per-visit binary searches) and the engine's exact char-2
        // zero-skip, which deletes the H1 arms' zero-buying free sweeps
        // (their summands are independent of the other chunks' vars —
        // each free setting doubles every term). No driver hints.
        let spec = ScSpec {
            num_vars: cube,
            claim: K::ZERO,
            domv: dom::SHOUT,
            products,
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
            let (tab, alloc): (Vec<K>, usize) =
                if *code >= AUX_OHFC && (*code as usize) < AUX_OHFC as usize + chunks.len() {
                    // [repr stage 3] per-comp dense-on-demand FROM THE COMP
                    // SUPPORT (test scale only): same values the sparse
                    // source folds. Comp i's table is (u: lt, m_i: w_i),
                    // u-low — the claim point is already in that order.
                    let ci = *code as usize - AUX_OHFC as usize;
                    let w = chunks[ci].1;
                    let mut tab = vec![K::ZERO; 1usize << (lt + w)];
                    for &i in &ohf_sups[ci] {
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
            // [repr stage 3] the OHF comps: per chunk i, Base(AUX_OHFC+i)
            // over the chunk's positions (u vars + the chunk's m vars) —
            // H1 SPLITS per comp (each chunk's exactly-one checked
            // DIRECTLY), H2/H4 inline the comp product. Position-derived
            // degrees: u-rounds d_f+2 = 5, m-rounds 3 (unchanged; the
            // shout_round_degree_schedules_pinned pin is the authority).
            let chunks = ohf_chunks(st.la as u32);
            let comp_pos = |&(off, w): &(usize, usize)| -> Vec<usize> {
                (0..lt).chain(lt + off..lt + off + w).collect()
            };
            let mut kinds: Vec<Vec<FacKind>> = Vec::new();
            let mut tabs: Vec<PubTab> = Vec::new();
            for (i, &(off, w)) in chunks.iter().enumerate() {
                let pos = comp_pos(&(off, w));
                // H1_i arm 1: eq_u1 * OHF_i^2
                kinds.push(vec![
                    FacKind::Public,
                    FacKind::Base(AUX_OHFC + i as u32, pos.clone()),
                    FacKind::Base(AUX_OHFC + i as u32, pos),
                ]);
                tabs.push(e1.clone());
                // H1_i arm 2: eq_u1 * (dm_i + ones)
                kinds.push(vec![FacKind::Public, FacKind::Public, FacKind::Public]);
                tabs.push(e1.clone());
                tabs.push(PubTab::DeltaZero {
                    from: lt + off,
                    to: lt + off + w,
                });
                tabs.push(PubTab::Ones);
            }
            // H2 arm 1: eq_u2 * OHF-product * mf
            let mut k = vec![FacKind::Public];
            for (i, ck) in chunks.iter().enumerate() {
                k.push(FacKind::Base(AUX_OHFC + i as u32, comp_pos(ck)));
            }
            k.push(FacKind::Public);
            kinds.push(k);
            tabs.push(e2.clone());
            tabs.push(mf);
            // H2 arm 2: eq_u2 * dm * pf
            kinds.push(vec![
                FacKind::Public,
                FacKind::Public,
                FacKind::Derived((0..lt).collect()),
            ]);
            tabs.push(e2);
            tabs.push(dm);
            // H4 arm 1: eqt * OHF-product * fy
            let mut k = vec![FacKind::Public];
            for (i, ck) in chunks.iter().enumerate() {
                k.push(FacKind::Base(AUX_OHFC + i as u32, comp_pos(ck)));
            }
            k.push(FacKind::Derived((0..lt).collect()));
            kinds.push(k);
            tabs.push(et.clone());
            // H4 arm 2: eqt * OHF-product * ry
            let mut k = vec![FacKind::Public];
            for (i, ck) in chunks.iter().enumerate() {
                k.push(FacKind::Base(AUX_OHFC + i as u32, comp_pos(ck)));
            }
            k.push(FacKind::Derived((lt..lt + la).collect()));
            kinds.push(k);
            tabs.push(et);
            (cube, kinds, tabs)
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
        // [repr stage 3] the comp supports ARE the one-hot, per chunk:
        // chunk i's support hits exactly the rows where the dense table's
        // chunk-i digits are hot (the product identity, pointwise form).
        let ohf_sups = build_ohf_comp_supports(&pc_bits, a_rom, log_t);
        {
            let t = 1usize << log_t as usize;
            let a = a_rom as usize;
            for (ci, sup) in ohf_sups.iter().enumerate() {
                assert_eq!(sup.len(), t, "one entry per u per comp");
                let (off, w) = ohf_chunks(a_rom)[ci];
                for u in 0..t {
                    let mut m = 0usize;
                    for i in 0..a {
                        m |= (pc_bits[u + (i << log_t as usize)] as usize) << i;
                    }
                    let chunk_m = (m >> off) & ((1usize << w) - 1);
                    let want = u + (chunk_m << log_t as usize);
                    assert!(
                        sup.binary_search(&(want as u64)).is_ok(),
                        "comp {ci} missing u={u}"
                    );
                }
                // chunk widths tile the a_rom bits exactly
                let _ = w;
            }
            let covered: usize = ohf_chunks(a_rom).iter().map(|&(o, w)| o + w).max().unwrap();
            assert_eq!(covered, a, "chunks tile the pc bits");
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
        let pc_arc = std::sync::Arc::new(pc_bits);
        let (proof, claims_p, rom_claims_p) = prove_shout(
            &st,
            &fetch_bits,
            &pc_arc,
            &ohf_sups,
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

    /// [RS-3 + repr stage 3] The merged stage's per-round degree schedules
    /// (RS-0 accounting), from the SAME single source the verifier enforces
    /// (shout_sc_spec + sc_round_degs), at a pinned envelope
    /// lt=20, a_rom=15 (lw=8 via RomRow::width_bits(15)=244 -> 256),
    /// pc_alloc_vars=4, fetch_alloc_vars=5. Expected Sum d_r per SC in
    /// wire order [merged H124 145, H3 48, H5 53, H6 46] = 292.
    /// [repr stage 3] H124 105 -> 145: the OHF comp re-slice raises the
    /// u-round degree 3 -> d_f+2 = 5 (eq + the 3-comp product + the fy
    /// arm), m-rounds stay 3 — the shout family's disclosed +2·lt units
    /// of 2^-256 (F256-absorbed; docs/SOUNDNESS.md dated note).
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
            let (nv, kinds, tabs) = shout_sc_spec(i, &st, 4, 5, pc_code, fetch_code, &gam, &mut ts);
            let rd = sc_round_degs(&kinds, nv, nv, &tabs);
            sums.push(rd.iter().sum::<usize>());
        }
        assert_eq!(
            sums,
            vec![145, 48, 53, 46],
            "shout Sum d_r schedules at lt=20,a_rom=15,pcav=4,fav=5 (merged H124, H3, H5, H6 wire order)"
        );
        assert_eq!(sums.iter().sum::<usize>(), 292);
        // [repr stage 3 threshold] BELOW the fork (a_rom < 10) the shape
        // degenerates: ONE comp = the unsliced one-hot, the H124 schedule
        // is the UNSLICED 3*(lt+la) = 78 — the degenerate shape is
        // transcript-identical to the rc20 tree.
        let st6 = ShoutStage::new(lt, 6, mvm::rom::RomRow::width_bits(6) as u32);
        assert_eq!((st6.lt, st6.la, st6.lw), (20, 6, 8));
        assert_eq!(ohf_chunks(6), vec![(0, 6)], "a_rom<10 degenerates to d_f=1");
        let mut ts6 = Transcript::new("magnetar-m3-shout-sched");
        let gam6: Vec<K> = (0..(1usize << st6.lw))
            .map(|_| ts6.challenge_field(dom::SHOUT))
            .collect();
        let (nv6, kinds6, tabs6) = shout_sc_spec(0, &st6, 4, 5, pc_code, fetch_code, &gam6, &mut ts6);
        let rd6 = sc_round_degs(&kinds6, nv6, nv6, &tabs6);
        assert_eq!(rd6.iter().sum::<usize>(), 3 * (st6.lt + st6.la));
    }

    /// [repr stage 3 OHF fetch re-slice] the identity the design rides,
    /// in its exact form: the comp product agrees with the full UNSLICED
    /// one-hot at EVERY (u, m) vertex (so every cube-vertex SUM — all the
    /// H124 sum-checks consume — is unchanged), and, per fixed u row,
    /// the comp mles' product EQUALS the full row delta as polynomials
    /// in the m vars (each factor linear in its own disjoint chunk vars).
    /// The product is degree d_f in the u vars (NOT multilinear there) —
    /// exactly the u-round degree d_f+2 the schedule pin asserts. Random
    /// pc bits, random m points, several a_rom chunkings incl. [5,4,4].
    #[test]
    fn ohf_reslice_product_identity_pinned() {
        fn splitmix(s: &mut u64) -> u64 {
            *s = s.wrapping_add(0x9E3779B97F4A7C15);
            let z = *s;
            let z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
            (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB)
        }
        let mut seed = 0xC0FFEEu64;
        let mut rnd = || splitmix(&mut seed);
        for &(lt, a_rom) in &[(3u32, 4u32), (3, 5), (4, 6), (2, 13), (3, 12)] {
            let t = 1usize << lt;
            let a = a_rom as usize;
            let mut pc_bits = vec![0u8; t * a];
            for b in pc_bits.iter_mut() {
                *b = (rnd() & 1) as u8;
            }
            let chunks = ohf_chunks(a_rom);
            let dense = build_ohf(&pc_bits, a_rom, lt);
            let supts = build_ohf_comp_supports(&pc_bits, a_rom, lt);
            // (a) VERTEX agreement over the whole (u, m) cube: the value
            // the sum-checks sum is unchanged bit-for-bit.
            for u in 0..t {
                let pc: usize = (0..a)
                    .map(|i| (pc_bits[u + (i << lt as usize)] as usize) << i)
                    .sum();
                for m in 0..(1usize << a) {
                    let d = dense[u + (m << lt as usize)] & 1;
                    let mut prod = 1u8;
                    for (ci, &(off, w)) in chunks.iter().enumerate() {
                        let cm = (m >> off) & ((1usize << w) - 1);
                        let want = u + (cm << lt as usize);
                        let hit = supts[ci].binary_search(&(want as u64)).is_ok();
                        prod &= hit as u8;
                    }
                    assert_eq!(
                        prod, d,
                        "vertex disagreement at u={u} m={m} (lt={lt} a={a_rom})"
                    );
                }
            }
            // (b) per-u-ROW m-identity as polynomials: for a random m
            // point, the product of the comp rows' mles equals the full
            // row delta's mle (eq(pc(u), r_m) = Π eq(chunk_i, r_chunk_i)).
            let r_m: Vec<F256> = (0..a)
                .map(|_| {
                    let lo = rnd();
                    let hi = rnd();
                    F256 {
                        lo: K(lo as u128),
                        hi: K(hi as u128),
                    }
                })
                .collect();
            for u in 0..t {
                let pc: usize = (0..a)
                    .map(|i| (pc_bits[u + (i << lt as usize)] as usize) << i)
                    .sum();
                // full row: 1 at pc(u) over the m cube (LSB-first)
                let mut row = vec![K::ZERO; 1usize << a];
                row[pc] = K::ONE;
                let full = mle_eval256(&row, &r_m);
                let mut acc = F256::ONE;
                for (ci, &(off, w)) in chunks.iter().enumerate() {
                    let cm = (pc >> off) & ((1usize << w) - 1);
                    let mut crow = vec![K::ZERO; 1usize << w];
                    crow[cm] = K::ONE;
                    let rp: Vec<F256> = r_m[off..off + w].to_vec();
                    acc = acc.mul(mle_eval256(&crow, &rp));
                }
                assert_eq!(
                    acc, full,
                    "row m-identity broke at u={u} (lt={lt} a={a_rom})"
                );
            }
        }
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
