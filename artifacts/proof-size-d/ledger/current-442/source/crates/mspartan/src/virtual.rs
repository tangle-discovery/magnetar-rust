//! Virtual Spartan (paper §5.3, Construction 2): jointly reduces two SIMD R1CS
//! relations (bin over F2 coefficients, fld over K) sharing one bit-valued
//! witness W to per-segment virtual evaluation claims.

use crate::r1cs::MATS;
use crate::simd::SimdR1cs;
use crate::zbits::{fold_segment_w, materialize_z_rows, WitnessBits};
use crate::{dom, ChallengeSource, ScBridge, SegmentLayout, SpartanError, VirtualClaim};
use mfield::tower256::F256;
use mfield::K;
use mpoly::{embed_table, eq_points256, eq_table256, fold_table256};
use msumcheck::{R1csEqCheck, SumcheckBuilder, SumcheckVerifier};

/// The two relations. Bin = F2-coefficient relation over witness bits;
/// fld = K-coefficient relation (packing rows).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Rel {
    Bin = 0,
    Fld = 1,
}

/// Two SIMD R1CS relations with the same q, m and column layout, sharing the
/// bit-valued witness W (and the public inputs x: both use z_u = (w_u,1,x_u)).
#[derive(Clone, Debug)]
pub struct DualRelations {
    pub bin: SimdR1cs,
    pub fld: SimdR1cs,
}

impl DualRelations {
    pub fn new(bin: SimdR1cs, fld: SimdR1cs) -> Result<Self, SpartanError> {
        if bin.log_q != fld.log_q
            || bin.base.log_m != fld.base.log_m
            || bin.base.w_vars != fld.base.w_vars
            || bin.base.x_vars != fld.base.x_vars
        {
            return Err(SpartanError::BadShape);
        }
        Ok(Self { bin, fld })
    }

    pub fn rel(&self, t: Rel) -> &SimdR1cs {
        match t {
            Rel::Bin => &self.bin,
            Rel::Fld => &self.fld,
        }
    }

    pub fn log_q(&self) -> usize {
        self.bin.log_q
    }

    pub fn log_m(&self) -> usize {
        self.bin.base.log_m
    }

    /// Both relations hold for the shared witnesses.
    pub fn sat(&self, w_rows: &[Vec<K>], x_rows: &[Vec<K>]) -> bool {
        self.bin.sat(w_rows, x_rows) && self.fld.sat(w_rows, x_rows)
    }
}

#[derive(Clone, Debug)]
pub struct VirtualProof {
    /// Outer round polys per relation (4 coeffs each): [Rel::Bin][Rel::Fld].
    pub outer: [Vec<Vec<F256>>; 2],
    /// Six terminal values v[t][M], M ordered A, B, C.
    pub v: [[F256; 3]; 2],
    /// Inner round polys (3 coeffs each), log_m rounds.
    pub inner: Vec<Vec<F256>>,
    /// vW = W_MLE(rinst, rcol).
    pub v_w: F256,
    /// Per-segment values v_i (zero for padding segments), layout order.
    pub v_seg: Vec<F256>,
}

/// Construction 2 prover. Challenge-draw order (mirrored by the verifier):
/// tau_bin (s+log_m), tau_fld (s+log_m); per outer round: one VS_RINST
/// challenge for instance rounds, VS_RROW_BIN then VS_RROW_FLD for row
/// rounds; six VS_ALPHA; log_m VS_INNER.
/// Outer-engine selector: the dense fused engine (default) or the
/// sparse-outer engine (MAGNETAR_SPARSE_OUTER=1). Both produce
/// bit-identical round polynomials and terminals.
enum Eng<'a> {
    Dense(R1csEqCheck),
    Sparse(crate::sparse_outer::SparseOuter<'a>),
}

impl<'a> Eng<'a> {
    fn round_polynomial(&mut self) -> Vec<F256> {
        match self {
            Eng::Dense(e) => e.round_polynomial(),
            Eng::Sparse(e) => e.round_polynomial(),
        }
    }
    /// [attack-sumcheck W2] lockstep round for the two outer engines: when
    /// both are sparse, ONE fused pass computes both round polynomials
    /// (shared per-pair z materialization + single-pass u0/u1 level-0
    /// walks — bit-identical values, pinned by sparse_outer_fused_matches_
    /// separate); otherwise falls back to the separate rounds.
    fn round_polynomial_pair(&mut self, other: &mut Eng<'a>) -> (Vec<F256>, Vec<F256>) {
        if let (Eng::Sparse(a), Eng::Sparse(b)) = (&mut *self, &mut *other) {
            a.round_polynomial_pair(b)
        } else {
            (self.round_polynomial(), other.round_polynomial())
        }
    }
    fn bind(&mut self, c: F256) {
        match self {
            Eng::Dense(e) => e.bind(c),
            Eng::Sparse(e) => e.bind(c),
        }
    }
    fn finish(&self) -> [F256; 3] {
        match self {
            Eng::Dense(e) => e.clone().finish(),
            Eng::Sparse(e) => e.finish(),
        }
    }
}

// Distinct existing BIN/FLD domains label the two messages even in instance
// rounds where there is only one VS_RINST draw. Both frames precede that draw.
fn absorb_outer_pair<S: ChallengeSource>(
    ts: &mut S,
    s: usize,
    log_m: usize,
    round: usize,
    bin: &[F256],
    fld: &[F256],
) {
    for (dom, coeffs) in [(dom::VS_RROW_BIN, bin), (dom::VS_RROW_FLD, fld)] {
        msumcheck::absorb_frame(
            &mut ScBridge { inner: ts },
            dom,
            b"virtual-spartan-outer-round-v1",
            &[s as u64, log_m as u64, 3],
            round as u64,
            coeffs,
        );
    }
}

fn absorb_outer_terminal<S: ChallengeSource>(
    ts: &mut S,
    s: usize,
    log_m: usize,
    v: &[[F256; 3]; 2],
) {
    let values: Vec<F256> = v.iter().flatten().copied().collect();
    msumcheck::absorb_frame(
        &mut ScBridge { inner: ts },
        dom::VS_ALPHA,
        b"virtual-spartan-outer-terminal-v1",
        &[s as u64, log_m as u64],
        (s + log_m) as u64,
        &values,
    );
}

fn absorb_inner_terminal<S: ChallengeSource>(
    ts: &mut S,
    s: usize,
    log_m: usize,
    layout: &SegmentLayout,
    v_w: F256,
    v_seg: &[F256],
) {
    let mut shape = vec![s as u64, log_m as u64, layout.segments.len() as u64];
    for seg in &layout.segments {
        let (tag, index) = match seg.id {
            crate::PolyId::Segment(i) => (0, i),
            crate::PolyId::Aux(i) => (1, i),
            crate::PolyId::MosaicG(i) => (2, i),
            crate::PolyId::Rom(i) => (3, i),
            crate::PolyId::Ram0 => (4, 0),
            crate::PolyId::Packed(i) => (5, i),
        };
        shape.extend_from_slice(&[
            tag,
            index as u64,
            seg.log_len as u64,
            seg.suffix,
            seg.padding as u64,
        ]);
    }
    let mut values = vec![v_w];
    values.extend_from_slice(v_seg);
    msumcheck::absorb_frame(
        &mut ScBridge { inner: ts },
        dom::VS_INNER,
        b"virtual-spartan-inner-terminal-v1",
        &shape,
        log_m as u64,
        &values,
    );
}

pub fn virtual_spartan_prove<S: ChallengeSource>(
    dual: &DualRelations,
    layout: &SegmentLayout,
    ts: &mut S,
    w: &WitnessBits,
    x: &[K],
) -> Result<VirtualProof, SpartanError> {
    let s = dual.log_q();
    let log_m = dual.log_m();
    let n = s + log_m;
    let m = 1usize << log_m;
    if layout.log_cols() != log_m - 1 {
        return Err(SpartanError::BadLayout);
    }
    // Prover memory envelope: the z view streams the bit-packed witness
    // (q * w_vars BITS, not q * m K entries) with bounded per-round chunk
    // scratch, so the old log_q <= 16 materialization cap is gone; 24
    // matches SimdR1cs::new's bound (2^22 * 2^13 bits = 2 GiB packed at the
    // 2^22 ladder rung — the streaming view holds it with bounded scratch).
    if s > 24 {
        return Err(SpartanError::BadShape);
    }
    if w.rows() != (1usize << s) || w.w_vars() != dual.bin.base.w_vars {
        return Err(SpartanError::BadShape);
    }
    if x.len() != dual.bin.base.x_vars {
        return Err(SpartanError::BadShape);
    }
    // Shared z suffix (1, x): uniform across the q instances (the protocol
    // contract the verifier already relies on), so it is held ONCE and is
    // a fixed point of every instance fold (char 2: pair(v, v) = v).
    let suffix = dual.bin.base.one_x_table(x);
    crate::vs_tmark("vs:z_tables");

    // Step 1: two outer sum-checks in lockstep.
    let tau_bin: Vec<F256> = (0..n)
        .map(|_| ts.challenge_field256(dom::VS_TAU_BIN))
        .collect();
    let tau_fld: Vec<F256> = (0..n)
        .map(|_| ts.challenge_field256(dom::VS_TAU_FLD))
        .collect();
    let mut engines: Vec<Eng> = Vec::new();
    let threads = crate::engine_threads();
    // Sparse-outer engine DEFAULT (streams the lazy z view — no per-instance
    // tables, ~6x less peak memory than the dense block tables; bit-identical
    // output, pinned by sparse_outer_matches_dense / sparse_outer_lazy_matches_flat
    // and byte-identical proofs e2e). MAGNETAR_SPARSE_OUTER=0 opts back to
    // the dense engine (materializes the q*m z rows — reference path only).
    let sparse_outer = std::env::var("MAGNETAR_SPARSE_OUTER").ok().as_deref() != Some("0");
    for t in [Rel::Bin, Rel::Fld] {
        let rel = dual.rel(t);
        let tau = if t == Rel::Bin {
            tau_bin.clone()
        } else {
            tau_fld.clone()
        };
        if sparse_outer {
            let eng = crate::sparse_outer::SparseOuter::new_lazy(
                w,
                suffix.clone(),
                &rel.base,
                dual.log_q(),
                tau,
            )
            .with_threads(threads);
            engines.push(Eng::Sparse(eng));
        } else {
            let z = materialize_z_rows(w, &suffix, &rel.base);
            let [az, bz, cz] = rel.block_tables(&z);
            drop(z);
            // Fused R1CS outer engine: the eq factor is held virtually (its
            // bind collapses to a scalar) and each round is one chunked
            // streaming pass — bit-identical round polynomials to the
            // generic products [[Az,Bz,eq],[Cz,eq]] (msumcheck
            // r1cs_eq_check_matches_generic).
            let eng = R1csEqCheck::new_k(az, bz, cz, tau).with_threads(threads);
            engines.push(Eng::Dense(eng));
        }
    }
    let mut outer: [Vec<Vec<F256>>; 2] = [Vec::with_capacity(n), Vec::with_capacity(n)];
    let mut rinst: Vec<F256> = Vec::with_capacity(s);
    let mut rrow: [Vec<F256>; 2] = [Vec::with_capacity(log_m), Vec::with_capacity(log_m)];
    for i in 0..n {
        // [attack-sumcheck W2] fused lockstep round: both engines' instance
        // phases share the z materialization; row rounds and mixed/dense
        // shapes fall back inside round_polynomial_pair.
        let (p0, p1) = {
            let (e0, e1) = engines.split_at_mut(1);
            e0[0].round_polynomial_pair(&mut e1[0])
        };
        outer[0].push(p0.clone());
        outer[1].push(p1.clone());
        // Bind BOTH relations before ANY shared or separate round draw.
        absorb_outer_pair(ts, s, log_m, i, &p0, &p1);
        if i < s {
            // Instance-coordinate rounds share ONE challenge.
            let r = ts.challenge_field256(dom::VS_RINST);
            engines[0].bind(r);
            engines[1].bind(r);
            rinst.push(r);
        } else {
            // Row-coordinate rounds use separate challenges.
            let rb = ts.challenge_field256(dom::VS_RROW_BIN);
            let rf = ts.challenge_field256(dom::VS_RROW_FLD);
            engines[0].bind(rb);
            engines[1].bind(rf);
            rrow[0].push(rb);
            rrow[1].push(rf);
        }
    }
    // Step 2: six terminal values.
    crate::vs_tmark("vs:outer");
    let f0 = engines[0].finish();
    let f1 = engines[1].finish();
    let v = [[f0[0], f0[1], f0[2]], [f1[0], f1[1], f1[2]]];
    absorb_outer_terminal(ts, s, log_m, &v);
    // Step 3: verifier-sampled alpha coefficients; v* = sum alpha * v.
    let mut alpha = [[F256::ZERO; 3]; 2];
    for t in 0..2 {
        for mi in 0..3 {
            alpha[t][mi] = ts.challenge_field256(dom::VS_ALPHA);
        }
    }
    let mut vstar = F256::ZERO;
    for t in 0..2 {
        for mi in 0..3 {
            vstar = vstar + alpha[t][mi] * v[t][mi];
        }
    }
    // Step 4: ONE inner sum-check over the base columns against the shared
    // folded z: h(y) = (sum_{t,M} alpha_{t,M} M_t(rrow_t, y)) * z_fold(rinst, y).
    // z_fold comes from the engine's instance->row boundary cache (the
    // eq(rinst)-fold of ALL instances over the bits; values identical to
    // fold_instances_bits over materialized z rows — the suffix is a fold
    // fixed point).
    let z_fold = match &mut engines[0] {
        Eng::Sparse(e) => e.take_folded_z(),
        Eng::Dense(_) => None,
    }
    .unwrap_or_else(|| {
        // dense path: fold the materialized z (fallback only; block tables
        // already held it) — recompute from the view for shape parity.
        let mut v = crate::zbits::ZLazy::new(w, suffix, s);
        for &r in rinst.iter() {
            v.bind(r);
        }
        v.folded_z()
    });
    if let Eng::Sparse(e) = &mut engines[1] {
        let _ = e.take_folded_z(); // symmetric engine state (same value)
    }
    let mut m_batch = vec![F256::ZERO; m];
    {
        // the six folded matrices, then the alpha combination parallel over
        // columns (disjoint writes; pure function of the tables per i)
        let tables: Vec<Vec<F256>> = [Rel::Bin, Rel::Fld]
            .iter()
            .flat_map(|t| {
                let rel = dual.rel(*t);
                let rr = &rrow[*t as usize];
                MATS.iter()
                    .map(move |&which| rel.base.eval_row_fold(which, rr))
                    .collect::<Vec<_>>()
            })
            .collect();
        let alphas: [F256; 6] = {
            let mut a = [F256::ZERO; 6];
            for t in 0..2 {
                for mi in 0..3 {
                    a[t * 3 + mi] = alpha[t][mi];
                }
            }
            a
        };
        let threads = crate::engine_threads().min(m.max(1));
        let clen = m.div_ceil(threads).max(1);
        let blocks: Vec<&mut [F256]> = m_batch.chunks_mut(clen).collect();
        let tables = &tables;
        std::thread::scope(|s| {
            let mut handles = Vec::new();
            for (bi, blk) in blocks.into_iter().enumerate() {
                let alphas = &alphas;
                handles.push(s.spawn(move || {
                    let base = bi * clen;
                    for (k2, slot) in blk.iter_mut().enumerate() {
                        let i = base + k2;
                        let mut acc = F256::ZERO;
                        for (f, &a) in tables.iter().zip(alphas.iter()) {
                            acc = acc + a * f[i];
                        }
                        *slot = acc;
                    }
                }));
            }
            for h in handles {
                let _ = h.join();
            }
        });
    }
    // w part of z_fold (the eq(rinst)-fold of the witness bits) — take it
    // before z_fold moves into the inner engine (it is the vW claim input).
    let w_fold: Vec<F256> = (0..dual.bin.base.w_vars).map(|j| z_fold[2 * j]).collect();
    let mut eng = SumcheckBuilder::new256(vec![vec![m_batch, z_fold]]).with_threads(threads);
    crate::vs_tmark("vs:minner_prep");
    debug_assert_eq!(eng.total(), vstar);
    let mut inner = Vec::with_capacity(log_m);
    let mut ry: Vec<F256> = Vec::with_capacity(log_m);
    for round in 0..log_m {
        inner.push(eng.round_polynomial());
        msumcheck::absorb_round(
            &mut ScBridge { inner: ts },
            dom::VS_INNER,
            log_m,
            round,
            2,
            inner.last().unwrap(),
        );
        let r = ts.challenge_field256(dom::VS_INNER);
        eng.bind(r);
        ry.push(r);
    }
    let rcol = &ry[1..];
    // vW = W_MLE(rinst, rcol) from the pre-extracted w part of z_fold.
    let v_w = fold_table256(&w_fold, rcol);
    crate::vs_tmark("vs:vw");
    // Step 6: per-segment values v_i = W_i_MLE(rinst, r_i), streamed from
    // the bit-packed witness (each segment's columns are one contiguous
    // bit window per instance; masked-XOR eq folds — deterministic).
    let q = 1usize << s;
    let mut v_seg = vec![F256::ZERO; layout.segments.len()];
    {
        // segments are independent — parallel over segments (disjoint
        // outputs; each v_seg[i] is a pure function of the witness bits)
        let segs: Vec<(usize, &crate::Segment)> = layout
            .segments
            .iter()
            .enumerate()
            .filter(|(_, seg)| !seg.padding)
            .collect();
        let eqw = eq_table256(&rinst);
        debug_assert_eq!(eqw.len(), q);
        let threads = crate::engine_threads().min(segs.len().max(1));
        let clen = segs.len().div_ceil(threads).max(1);
        let v_out = std::sync::Mutex::new(&mut v_seg);
        std::thread::scope(|sc| {
            let mut handles = Vec::new();
            for chunk in segs.chunks(clen) {
                let v_out = &v_out;
                let eqw = &eqw;
                handles.push(sc.spawn(move || {
                    for (i, seg) in chunk {
                        let col0 = layout.column(*i, 0);
                        let seg_fold = fold_segment_w(w, eqw, seg.log_len, col0);
                        let v = fold_table256(&seg_fold, &rcol[..seg.log_len]);
                        v_out.lock().unwrap()[*i] = v;
                    }
                }));
            }
            for h in handles {
                let _ = h.join();
            }
        });
    }
    crate::vs_tmark("vs:segs");
    absorb_inner_terminal(ts, s, log_m, layout, v_w, &v_seg);
    Ok(VirtualProof {
        outer,
        v,
        inner,
        v_w,
        v_seg,
    })
}

/// Construction 2 verifier; outputs one VirtualClaim per non-padding segment.
pub fn virtual_spartan_verify<S: ChallengeSource>(
    dual: &DualRelations,
    layout: &SegmentLayout,
    ts: &mut S,
    x: &[K],
    proof: &VirtualProof,
) -> Result<Vec<VirtualClaim>, SpartanError> {
    let s = dual.log_q();
    let log_m = dual.log_m();
    let n = s + log_m;
    let q = 1usize << s;
    // The public input is uniform across the q SIMD instances, so the
    // verifier holds ONE x row — never a per-instance table (the old
    // x_rows = vec![x; q] shape was O(T·m) memory: 549 GiB at T=2^20).
    if x.len() != dual.bin.base.w_vars - 1 {
        return Err(SpartanError::BadShape);
    }
    let _ = q;
    if layout.log_cols() != log_m - 1 {
        return Err(SpartanError::BadLayout);
    }
    if proof.outer[0].len() != n
        || proof.outer[1].len() != n
        || proof.inner.len() != log_m
        || proof.v_seg.len() != layout.segments.len()
    {
        return Err(SpartanError::BadShape);
    }
    let tau_bin: Vec<F256> = (0..n)
        .map(|_| ts.challenge_field256(dom::VS_TAU_BIN))
        .collect();
    let tau_fld: Vec<F256> = (0..n)
        .map(|_| ts.challenge_field256(dom::VS_TAU_FLD))
        .collect();
    // Lockstep outer rounds.
    let mut sv = [
        SumcheckVerifier::new(F256::ZERO, n),
        SumcheckVerifier::new(F256::ZERO, n),
    ];
    let mut rinst: Vec<F256> = Vec::with_capacity(s);
    let mut rrow: [Vec<F256>; 2] = [Vec::with_capacity(log_m), Vec::with_capacity(log_m)];
    for i in 0..n {
        sv[0].verify_sum(&proof.outer[0][i], 3)?;
        sv[1].verify_sum(&proof.outer[1][i], 3)?;
        absorb_outer_pair(ts, s, log_m, i, &proof.outer[0][i], &proof.outer[1][i]);
        if i < s {
            let r = ts.challenge_field256(dom::VS_RINST);
            sv[0].fold(&proof.outer[0][i], r);
            sv[1].fold(&proof.outer[1][i], r);
            rinst.push(r);
        } else {
            let rb = ts.challenge_field256(dom::VS_RROW_BIN);
            let rf = ts.challenge_field256(dom::VS_RROW_FLD);
            sv[0].fold(&proof.outer[0][i], rb);
            sv[1].fold(&proof.outer[1][i], rf);
            rrow[0].push(rb);
            rrow[1].push(rf);
        }
    }
    // Step 2 terminal identities: e_t = eq(tau_t, rinst||rrow_t)*(vA*vB - vC).
    for (t, tau) in [(0usize, &tau_bin), (1usize, &tau_fld)] {
        let mut rx = rinst.clone();
        rx.extend_from_slice(&rrow[t]);
        let e = sv[t].running_claim();
        let eq_tr = eq_points256(tau, &rx);
        if e != eq_tr * (proof.v[t][0] * proof.v[t][1] - proof.v[t][2]) {
            return Err(SpartanError::OuterTerminalMismatch);
        }
    }
    absorb_outer_terminal(ts, s, log_m, &proof.v);
    // Step 3: alpha coefficients and v*.
    let mut alpha = [[F256::ZERO; 3]; 2];
    for t in 0..2 {
        for mi in 0..3 {
            alpha[t][mi] = ts.challenge_field256(dom::VS_ALPHA);
        }
    }
    let mut vstar = F256::ZERO;
    for t in 0..2 {
        for mi in 0..3 {
            vstar = vstar + alpha[t][mi] * proof.v[t][mi];
        }
    }
    // Step 4: inner sum-check.
    let mut sv2 = SumcheckVerifier::new(vstar, log_m);
    for p in &proof.inner {
        sv2.round_with(&mut ScBridge { inner: ts }, dom::VS_INNER, p, 2)?;
    }
    let ry = sv2.challenges.clone();
    let e2 = sv2.running_claim();
    let rcol = &ry[1..];
    // Shared eq tables: the six matrix MLEs fold at TWO row points (bin,
    // fld) and ONE column point — build the 2^log tables once instead of
    // per matrix (the per-matrix rebuilds were the dominant VS verify term).
    let er: [Vec<F256>; 2] = [mpoly::eq_table256(&rrow[0]), mpoly::eq_table256(&rrow[1])];
    let ec = mpoly::eq_table256(&ry);
    let mut matf = F256::ZERO;
    for t in [Rel::Bin, Rel::Fld] {
        let rel = dual.rel(t);
        let rt = t as usize;
        for (mi, which) in MATS.iter().enumerate() {
            matf = matf + alpha[rt][mi] * rel.base.mat(*which).eval256_with(&er[rt], &ec);
        }
    }
    // eq(1)-style reconstruction of z_fold(ry). x is uniform across the q
    // instances, so one_x_table is ONE table and the instance fold is the
    // identity on it (each fold step of identical halves is a fixed point).
    let one_x = embed_table(&dual.bin.base.one_x_table(x));
    let vx = fold_table256(&one_x, &ry[1..]);
    let vz = (F256::ONE - ry[0]) * proof.v_w + ry[0] * vx;
    if e2 != matf * vz {
        return Err(SpartanError::InnerTerminalMismatch);
    }
    // Step 7: vW = sum_i eq(q_i, b_i) * v_i.
    let log_cols = layout.log_cols();
    let mut acc = F256::ZERO;
    for (i, seg) in layout.segments.iter().enumerate() {
        if seg.padding && !proof.v_seg[i].is_zero() {
            return Err(SpartanError::SegmentMismatch);
        }
        let q_bits: Vec<F256> = (0..(log_cols - seg.log_len))
            .map(|j| F256::from_k(K::from_bool((seg.suffix >> j) & 1 == 1)))
            .collect();
        let qi = &rcol[seg.log_len..];
        acc = acc + eq_points256(qi, &q_bits) * proof.v_seg[i];
    }
    if acc != proof.v_w {
        return Err(SpartanError::SegmentMismatch);
    }
    // Step 8: output claims for non-padding segments.
    let mut claims = Vec::new();
    for (i, seg) in layout.segments.iter().enumerate() {
        if seg.padding {
            continue;
        }
        let mut point = Vec::with_capacity(s + seg.log_len);
        point.extend_from_slice(&rinst);
        point.extend_from_slice(&rcol[..seg.log_len]);
        claims.push(VirtualClaim {
            poly: seg.id,
            point,
            value: proof.v_seg[i],
        });
    }
    absorb_inner_terminal(ts, s, log_m, layout, proof.v_w, &proof.v_seg);
    Ok(claims)
}

// Re-export the shared SIMD proof shape for consumers that compose the
// reductions.
pub use crate::simd::SimdProof;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::r1cs::{R1cs, SparseMat};
    use crate::XorShift;
    use crate::{PolyId, Segment};
    use mfield::tower256::F256;
    use mfield::K as F;
    use mpoly::mle_eval256;

    fn rand_k(rng: &mut XorShift) -> F {
        F((rng.next_u64() as u128) | ((rng.next_u64() as u128) << 64))
    }

    /// beta_i = 2^i basis elements for packing.
    fn beta(i: u32) -> F {
        F(1u128 << i)
    }

    /// Toy dual system with w_vars = 512 (m = 1024, log_m = 10), q instances:
    /// - bin: booleanity rows for every w bit (z_{2c}^2 = z_{2c}) over the
    ///   first half of the rows, plus one XOR row (w0 + w1 = w2), rest zero;
    /// - fld: pack32 product row (w[0..32] * w[32..64] = w[64..128] packed) and
    ///   pack64 equality row (w[128..192] == w[192..256] packed), rest zero.
    pub(super) fn dual_system(
        log_q: usize,
        seed: u64,
    ) -> (DualRelations, Vec<Vec<F>>, Vec<Vec<F>>, SegmentLayout) {
        let w_vars = 512usize;
        let m = 2 * w_vars;
        let q = 1usize << log_q;
        // bin matrices
        let mut ba = Vec::new();
        let mut bb = Vec::new();
        let mut bc = Vec::new();
        for c in 0..w_vars {
            ba.push((c as u32, (2 * c) as u32, F::ONE));
            bb.push((c as u32, (2 * c) as u32, F::ONE));
            bc.push((c as u32, (2 * c) as u32, F::ONE));
        }
        ba.push((w_vars as u32, 0, F::ONE));
        ba.push((w_vars as u32, 2, F::ONE));
        bb.push((w_vars as u32, 1, F::ONE));
        bc.push((w_vars as u32, 4, F::ONE));
        let bin_mat = R1cs::new(
            SparseMat::from_entries(m, m, ba),
            SparseMat::from_entries(m, m, bb),
            SparseMat::from_entries(m, m, bc),
            w_vars,
            w_vars - 1,
        )
        .unwrap();
        // fld matrices: product row 0, equality row 1.
        let mut fa = Vec::new();
        let mut fb = Vec::new();
        let mut fc = Vec::new();
        for i in 0..32u32 {
            fa.push((0, (2 * i) as u32, beta(i)));
            fb.push((0, (2 * (32 + i)) as u32, beta(i)));
        }
        for j in 0..64u32 {
            fc.push((0, (2 * (64 + j)) as u32, beta(j)));
        }
        for i in 0..64u32 {
            fa.push((1, (2 * (128 + i)) as u32, beta(i)));
            fc.push((1, (2 * (192 + i)) as u32, beta(i)));
        }
        fb.push((1, 1, F::ONE)); // constant column
        let fld_mat = R1cs::new(
            SparseMat::from_entries(m, m, fa),
            SparseMat::from_entries(m, m, fb),
            SparseMat::from_entries(m, m, fc),
            w_vars,
            w_vars - 1,
        )
        .unwrap();
        let dual = DualRelations::new(
            SimdR1cs::new(bin_mat, log_q).unwrap(),
            SimdR1cs::new(fld_mat, log_q).unwrap(),
        )
        .unwrap();
        // witnesses
        let mut rng = XorShift::new(seed);
        // Public input is UNIFORM across instances (protocol contract: the
        // verifier holds one x); draw it once.
        let x: Vec<F> = (0..w_vars - 1)
            .map(|_| F::from_bool(rng.next_u64() & 1 == 1))
            .collect();
        let mut w_rows = Vec::new();
        let mut x_rows = Vec::new();
        for _u in 0..q {
            let mut bits = vec![false; w_vars];
            for b in bits.iter_mut() {
                *b = rng.next_u64() & 1 == 1;
            }
            bits[2] = bits[0] ^ bits[1]; // xor row
            let a = pack_bits_le(&bits[0..32]);
            let b = pack_bits_le(&bits[32..64]);
            let prod = a * b; // support < 62, fits 64 slots
            let pb = prod.to_bits();
            for j in 0..64 {
                bits[64 + j] = pb[j] == 1;
            }
            for j in 0..64 {
                bits[192 + j] = bits[128 + j]; // equality row
            }
            for j in 256..w_vars {
                bits[j] = false; // padding columns
            }
            w_rows.push(bits.iter().map(|&b| F::from_bool(b)).collect());
            x_rows.push(x.clone());
        }
        // layout: 0..127, 128..255, padding 256..511
        let layout = SegmentLayout::new(vec![
            Segment {
                id: PolyId::Segment(0),
                log_len: 7,
                suffix: 0,
                padding: false,
            },
            Segment {
                id: PolyId::Segment(1),
                log_len: 7,
                suffix: 1,
                padding: false,
            },
            Segment {
                id: PolyId::Segment(2),
                log_len: 8,
                suffix: 1,
                padding: true,
            },
        ])
        .unwrap();
        (dual, w_rows, x_rows, layout)
    }

    fn pack_bits_le(bits: &[bool]) -> F {
        let mut v = 0u128;
        for (i, &b) in bits.iter().enumerate() {
            if b {
                v |= 1u128 << i;
            }
        }
        F(v)
    }

    #[test]
    fn dual_relations_sat_and_roundtrip() {
        let (dual, w_rows, x_rows, layout) = dual_system(2, 1234);
        assert!(dual.sat(&w_rows, &x_rows));
        // Record the F256 challenge stream to recover rinst / ry for direct checks.
        struct Rec<S> {
            inner: S,
            log: Vec<F256>,
        }
        impl<S: ChallengeSource> ChallengeSource for Rec<S> {
            fn absorb_bytes(&mut self, dom: u32, bytes: &[u8]) {
                self.inner.absorb_bytes(dom, bytes)
            }

            fn challenge_field(&mut self, dom: u32) -> F {
                self.inner.challenge_field(dom)
            }

            fn challenge_field256(&mut self, dom: u32) -> F256 {
                let k = self.inner.challenge_field256(dom);
                self.log.push(k);
                k
            }
        }
        let mut rec = Rec {
            inner: XorShift::new(42),
            log: Vec::new(),
        };
        let w_bits = crate::WitnessBits::from_k_rows(&w_rows, dual.bin.base.w_vars);
        let pf = virtual_spartan_prove(&dual, &layout, &mut rec, &w_bits, &x_rows[0]).unwrap();
        let mut ts2 = XorShift::new(42);
        let claims = virtual_spartan_verify(&dual, &layout, &mut ts2, &x_rows[0], &pf).unwrap();
        assert_eq!(claims.len(), 2);
        // Challenge stream: 2n tau, then per outer round 1 (instance) or 2
        // (row) challenges, then 6 alphas, then log_m inner challenges.
        let (s, log_m) = (dual.log_q(), dual.log_m());
        let n = s + log_m;
        let mut idx = 2 * n;
        let mut rinst: Vec<F256> = Vec::new();
        let mut rrows: [Vec<F256>; 2] = [Vec::new(), Vec::new()];
        for i in 0..n {
            if i < s {
                rinst.push(rec.log[idx]);
                idx += 1;
            } else {
                rrows[0].push(rec.log[idx]);
                rrows[1].push(rec.log[idx + 1]);
                idx += 2;
            }
        }
        idx += 6; // alphas
        let ry = &rec.log[idx..idx + log_m];
        let rcol = &ry[1..];
        // Direct MLE checks against flat joint tables.
        let (q, w_vars) = (1usize << s, dual.bin.base.w_vars);
        let mut flat_w = vec![F::ZERO; q * w_vars];
        for u in 0..q {
            for c in 0..w_vars {
                flat_w[u | (c << s)] = w_rows[u][c];
            }
        }
        let mut point_w = rinst.clone();
        point_w.extend_from_slice(rcol);
        assert_eq!(pf.v_w, mle_eval256(&flat_w, &point_w));
        for (i, claim) in claims.iter().enumerate() {
            let seg = &layout.segments[i];
            let log_len = seg.log_len;
            let mut flat = vec![F::ZERO; q << log_len];
            for u in 0..q {
                for l in 0..(1usize << log_len) {
                    flat[u | (l << s)] = w_rows[u][layout.column(i, l)];
                }
            }
            assert_eq!(claim.point.len(), s + log_len);
            assert_eq!(
                claim.value,
                mle_eval256(&flat, &claim.point),
                "segment {i} claim mismatch"
            );
            assert_eq!(&claim.point[..s], &rinst[..]);
            assert_eq!(&claim.point[s..], &rcol[..log_len]);
        }
    }

    #[test]
    fn virtual_tamper() {
        let (dual, w_rows, x_rows, layout) = dual_system(2, 77);
        let mut ts = XorShift::new(5);
        let w_bits = crate::WitnessBits::from_k_rows(&w_rows, dual.bin.base.w_vars);
        let pf = virtual_spartan_prove(&dual, &layout, &mut ts, &w_bits, &x_rows[0]).unwrap();
        let d = F256 {
            lo: F(0xabcd_ef01_2345_6789_fedc_ba98_7654_3210),
            hi: F(0x0123_4567_89ab_cdef_fedc_ba98_7654_3210),
        };

        let check = |mut p: VirtualProof, tweak: &dyn Fn(&mut VirtualProof)| {
            tweak(&mut p);
            let mut ts = XorShift::new(5);
            virtual_spartan_verify(&dual, &layout, &mut ts, &x_rows[0], &p).is_err()
        };
        // Outer messages of both relations.
        for t in 0..2 {
            for i in 0..pf.outer[t].len() {
                for j in 0..pf.outer[t][i].len() {
                    assert!(
                        check(pf.clone(), &|p: &mut VirtualProof| {
                            p.outer[t][i][j] = p.outer[t][i][j] + d
                        }),
                        "outer[{t}][{i}][{j}] tamper accepted"
                    );
                }
            }
        }
        // Six terminal values.
        for t in 0..2 {
            for mi in 0..3 {
                assert!(check(pf.clone(), &|p: &mut VirtualProof| p.v[t][mi] =
                    p.v[t][mi] + d));
            }
        }
        // Inner rounds.
        for i in 0..pf.inner.len() {
            for j in 0..pf.inner[i].len() {
                assert!(
                    check(pf.clone(), &|p: &mut VirtualProof| p.inner[i][j] =
                        p.inner[i][j] + d),
                    "inner[{i}][{j}] tamper accepted"
                );
            }
        }
        // Witness claim and segment values.
        assert!(check(pf.clone(), &|p: &mut VirtualProof| p.v_w = p.v_w + d));
        for i in 0..pf.v_seg.len() {
            assert!(check(pf.clone(), &|p: &mut VirtualProof| p.v_seg[i] =
                p.v_seg[i] + d));
        }
        // Nonzero value for a padding segment must be rejected.
        assert!(check(pf.clone(), &|p: &mut VirtualProof| p.v_seg[2] =
            p.v_seg[2] + F256::ONE));
    }

    #[test]
    fn virtual_rejects_unsat() {
        // Break the fld product in one instance.
        let (dual, mut w_rows, x_rows, layout) = dual_system(1, 99);
        w_rows[1][70] = w_rows[1][70] + F::ONE;
        assert!(!dual.sat(&w_rows, &x_rows));
        let mut ts = XorShift::new(13);
        let w_bits = crate::WitnessBits::from_k_rows(&w_rows, dual.bin.base.w_vars);
        let pf = virtual_spartan_prove(&dual, &layout, &mut ts, &w_bits, &x_rows[0]).unwrap();
        let mut ts = XorShift::new(13);
        assert!(virtual_spartan_verify(&dual, &layout, &mut ts, &x_rows[0], &pf).is_err());
    }

    #[test]
    fn layout_log_cols_check() {
        let (dual, w_rows, x_rows, _layout) = dual_system(1, 3);
        // A layout with the wrong column-space size must be rejected.
        let bad = SegmentLayout::new(vec![
            Segment {
                id: PolyId::Segment(0),
                log_len: 6,
                suffix: 0,
                padding: false,
            },
            Segment {
                id: PolyId::Segment(1),
                log_len: 6,
                suffix: 1,
                padding: false,
            },
        ])
        .unwrap();
        assert_eq!(bad.log_cols(), 7); // != log_m - 1 = 9
        let mut ts = XorShift::new(1);
        let w_bits = crate::WitnessBits::from_k_rows(&w_rows, dual.bin.base.w_vars);
        assert_eq!(
            virtual_spartan_prove(&dual, &bad, &mut ts, &w_bits, &x_rows[0]).unwrap_err(),
            SpartanError::BadLayout
        );
        let _ = rand_k(&mut XorShift::new(0));
    }
}

#[cfg(test)]
mod prop_tests {
    use super::*;
    use crate::XorShift;
    use crate::{PolyId, Segment};
    use mfield::tower256::F256;
    use mfield::K as F;
    use mpoly::mle_eval256;

    /// Property: random single-value tampering anywhere in a Virtual Spartan
    /// proof (outer round of either relation, terminal, inner round, vW, any
    /// segment value) always rejects, across dual-relation instances with
    /// per-instance witnesses.
    #[test]
    fn random_virtual_tampering_always_rejects() {
        for it in 0..6u64 {
            let (dual, w_rows, x_rows, layout) = super::tests::dual_system(2, 500 + it);
            assert!(dual.sat(&w_rows, &x_rows));
            let seed = 91 + it;
            let mut ts = XorShift::new(seed);
            let w_bits = crate::WitnessBits::from_k_rows(&w_rows, dual.bin.base.w_vars);
            let pf = virtual_spartan_prove(&dual, &layout, &mut ts, &w_bits, &x_rows[0]).unwrap();
            let mut rng = XorShift::new(7000 + it);
            let delta = F256 {
                lo: F((rng.next_u64() as u128) | ((rng.next_u64() as u128) << 64)) + F::ONE,
                hi: F((rng.next_u64() as u128) | ((rng.next_u64() as u128) << 64)),
            };
            let mut bad = pf.clone();
            let n_outer = bad.outer[0].len();
            match rng.next_u64() % 6 {
                0 => {
                    let t = (rng.next_u64() & 1) as usize;
                    let i = (rng.next_u64() as usize) % n_outer;
                    let j = (rng.next_u64() as usize) % bad.outer[t][i].len();
                    bad.outer[t][i][j] = bad.outer[t][i][j] + delta;
                }
                1 => {
                    let t = (rng.next_u64() & 1) as usize;
                    let mi = (rng.next_u64() as usize) % 3;
                    bad.v[t][mi] = bad.v[t][mi] + delta;
                }
                2 => {
                    let i = (rng.next_u64() as usize) % bad.inner.len();
                    let j = (rng.next_u64() as usize) % bad.inner[i].len();
                    bad.inner[i][j] = bad.inner[i][j] + delta;
                }
                3 => bad.v_w = bad.v_w + delta,
                4 => {
                    let i = (rng.next_u64() as usize) % bad.v_seg.len();
                    bad.v_seg[i] = bad.v_seg[i] + delta;
                }
                _ => {
                    // Sum-preserving outer tamper on the bin relation.
                    bad.outer[0][0][0] = bad.outer[0][0][0] + delta;
                    bad.outer[0][0][1] = bad.outer[0][0][1] + delta;
                }
            }
            let mut ts = XorShift::new(seed);
            assert!(
                virtual_spartan_verify(&dual, &layout, &mut ts, &x_rows[0], &bad).is_err(),
                "virtual tamper accepted (iter {it})"
            );
        }
    }

    /// The eq-split identity holds for random rcol on random layouts: for a
    /// bit-witness W, W_MLE(rinst, rcol) == sum_i eq(q_i, b_i) * Wi_MLE(rinst, r_i).
    #[test]
    fn segment_identity_random_points() {
        use mpoly::eq_points256;
        let mut rng = XorShift::new(31337);
        let (s, log_cols, q, w_vars) = (2usize, 8usize, 4usize, 256usize);
        let mut w_rows: Vec<Vec<F>> = Vec::new();
        for _ in 0..q {
            w_rows.push(
                (0..w_vars)
                    .map(|_| F::from_bool(rng.next_u64() & 1 == 1))
                    .collect(),
            );
        }
        // 128 + 64 + 32 + 32 = 256 columns.
        let layout = SegmentLayout::new(vec![
            Segment {
                id: PolyId::Segment(0),
                log_len: 7,
                suffix: 0,
                padding: false,
            },
            Segment {
                id: PolyId::Segment(1),
                log_len: 6,
                suffix: 2,
                padding: false,
            },
            Segment {
                id: PolyId::Segment(2),
                log_len: 5,
                suffix: 6,
                padding: false,
            },
            Segment {
                id: PolyId::Segment(3),
                log_len: 5,
                suffix: 7,
                padding: false,
            },
        ])
        .unwrap();
        assert_eq!(layout.log_cols(), log_cols);
        for _ in 0..8 {
            let f256 = |rng: &mut XorShift| F256 {
                lo: F((rng.next_u64() as u128) | ((rng.next_u64() as u128) << 64)),
                hi: F((rng.next_u64() as u128) | ((rng.next_u64() as u128) << 64)),
            };
            let rinst: Vec<F256> = (0..s).map(|_| f256(&mut rng)).collect();
            let rcol: Vec<F256> = (0..log_cols).map(|_| f256(&mut rng)).collect();
            // Full W table, flat index u | (c << s).
            let mut flat = vec![F::ZERO; q << log_cols];
            for u in 0..q {
                for c in 0..(1usize << log_cols) {
                    flat[u | (c << s)] = w_rows[u][c];
                }
            }
            let mut point = rinst.clone();
            point.extend_from_slice(&rcol);
            let v_full = mle_eval256(&flat, &point);
            let mut acc = F256::ZERO;
            for (i, seg) in layout.segments.iter().enumerate() {
                let mut seg_flat = vec![F::ZERO; q << seg.log_len];
                for u in 0..q {
                    for l in 0..(1usize << seg.log_len) {
                        seg_flat[u | (l << s)] = w_rows[u][layout.column(i, l)];
                    }
                }
                let mut seg_point = rinst.clone();
                seg_point.extend_from_slice(&rcol[..seg.log_len]);
                let v_seg = mle_eval256(&seg_flat, &seg_point);
                let q_bits: Vec<F256> = (0..(log_cols - seg.log_len))
                    .map(|j| F256::from_k(F::from_bool((seg.suffix >> j) & 1 == 1)))
                    .collect();
                acc = acc + eq_points256(&rcol[seg.log_len..], &q_bits) * v_seg;
            }
            assert_eq!(v_full, acc, "segment split identity failed");
        }
    }
}
