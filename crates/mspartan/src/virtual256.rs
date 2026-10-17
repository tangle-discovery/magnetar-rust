//! Virtual Spartan over the F256 challenge field (D6 twin of `virtual.rs`).
//!
//! Same Construction 2 protocol (paper §5.3), byte-for-byte in structure:
//! lockstep outers sharing one rinst stream, six terminals, alpha batch, ONE
//! inner sum-check, aligned-subcube Step-7 check. Everything the K path draws
//! via `challenge_field` is drawn here via `challenge_field256` (the FULL
//! digest of the same MAGNETAR-CHAL construction), all sum-check arithmetic
//! runs over F256, and witness tables stay K-valued and embed canonically.
//!
//! Transcript plumbing notes:
//! - dom tags are the single-registry `mhash::dom::VS_*` constants (ruling 4:
//!   `crate::dom` IS the `mhash::dom` re-export, so the K path and this twin
//!   cite identical values).
//! - R3-M3 message absorption is kept on both sides: every prover message
//!   (outer polys, terminals, inner polys, vW, vseg) is absorbed under its
//!   VS_* tag before any challenge that depends on it. Slices of F256 are
//!   absorbed as one `MAGNETAR-ABS` frame of the concatenated canonical
//!   (lo||hi) bytes — the exact multi-element analogue of the K path's
//!   `absorb_fields`.
//!
//! Engine note (D6 gap): `msumcheck::f256::SumcheckBuilder256` accepts only
//! K-valued factor tables (it embeds at construction), but the D6 protocol's
//! outer eq factor (over F256 tau) and the inner m_batch/z_fold factors are
//! genuinely F256-valued tables. `ScProdBuilder256` below is the mechanical
//! native-F256 twin of that builder (same accumulate/Vandermonde/bind
//! algorithm); the verify side uses the real `SumcheckVerifier256` throughout.
//! Question logged for the msumcheck owner to expose a `try_new256` so this
//! local twin can be deleted.

use crate::r1cs::MATS;
use crate::virtual_spartan::{DualRelations, Rel};
use crate::{dom, SegmentLayout, SpartanError};
use mfield::tower256::F256;
use mfield::K;
use mhash::Transcript;
use msumcheck::f256::{ChallengeSource256, SumcheckError256, SumcheckVerifier256, TsSource};
use mpoly::{eq_table256, mle_bind256};

/// F256-valued Virtual Spartan proof (twin of `VirtualProof`).
#[derive(Clone, Debug)]
pub struct VirtualProof256 {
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

/// F256-valued per-segment evaluation claim (twin of `VirtualClaim`).
#[derive(Clone, Debug)]
pub struct VirtualClaim256 {
    pub poly: crate::PolyId,
    pub point: Vec<F256>,
    pub value: F256,
}

impl From<SumcheckError256> for SpartanError {
    fn from(e: SumcheckError256) -> Self {
        match e {
            SumcheckError256::DegreeTooHigh => SpartanError::DegreeTooHigh,
            SumcheckError256::RoundSumMismatch => SpartanError::RoundSumMismatch,
            SumcheckError256::FinalMismatch | SumcheckError256::BadShape => {
                SpartanError::RoundSumMismatch
            }
        }
    }
}

/// Absorb a slice of F256 as ONE frame: data = concat of the 32-byte
/// canonical serializations (lo||hi per element), same MAGNETAR-ABS framing
/// as `Transcript::absorb_fields` for K slices.
fn absorb_fields256(ts: &mut Transcript, dom_tag: u32, vals: &[F256]) {
    let mut data = Vec::with_capacity(32 * vals.len());
    for v in vals {
        data.extend_from_slice(&v.canonical_bytes());
    }
    ts.absorb_bytes(dom_tag, &data);
}

/// eq(a, b) over F256 points: MLE of `eq_table256(a)` at `b`.
fn eq_points256(a: &[F256], b: &[F256]) -> F256 {
    let mut t = eq_table256(a);
    for &bj in b {
        mle_bind256(&mut t, bj);
    }
    t[0]
}

/// eq(rinst, ·)-fold of q equal-length K rows into an F256 vector:
/// out[j] = Σ_u eq(rinst,u) · rows[u][j] (F256 twin of `fold_instances`).
fn fold_instances256(rows: &[Vec<K>], rinst: &[F256]) -> Vec<F256> {
    let q = rows.len();
    assert_eq!(q, 1usize << rinst.len());
    let eqt = eq_table256(rinst);
    let len = rows[0].len();
    let mut out = vec![F256::ZERO; len];
    for (u, row) in rows.iter().enumerate() {
        let wgt = eqt[u];
        for (o, &k) in out.iter_mut().zip(row.iter()) {
            *o = *o + wgt * F256::from_k(k);
        }
    }
    out
}

/// MLE of an F256-valued table at an F256 point (successive binds).
fn mle_eval_f256(mut table: Vec<F256>, point: &[F256]) -> F256 {
    for &r in point {
        mle_bind256(&mut table, r);
    }
    table[0]
}

/// Challenge source that replays ONE pre-drawn challenge, once. Needed for
/// the lockstep instance rounds: both outer verifiers must fold at the SAME
/// rinst draw, but `SumcheckVerifier256::round_with` samples its challenge
/// through the source — so the shared draw is taken from the real transcript
/// first and replayed into each verifier.
struct SharedDraw(Option<F256>);
impl ChallengeSource256 for SharedDraw {
    fn challenge_field256(&mut self, _dom_tag: u32) -> F256 {
        self.0.take().expect("SharedDraw sampled twice")
    }
}

/// Native-F256 products-of-factors sum-check prover: mechanical twin of
/// `msumcheck::f256::SumcheckBuilder256` (same accumulate + Vandermonde
/// interpolation, same bind, same finish), taking F256-valued factor tables
/// directly. Exists only because the msumcheck twin's constructors are
/// K-table-only (see the module doc); delete when `try_new256` lands there.
struct ScProdBuilder256 {
    products: Vec<Vec<Vec<F256>>>,
}

impl ScProdBuilder256 {
    fn new(products: Vec<Vec<Vec<F256>>>) -> Self {
        let len = products[0][0].len();
        debug_assert!(len > 0 && len.is_power_of_two());
        for p in &products {
            debug_assert!(!p.is_empty());
            for t in p {
                debug_assert_eq!(t.len(), len);
            }
        }
        Self { products }
    }

    fn max_degree(&self) -> usize {
        self.products.iter().map(Vec::len).max().unwrap_or(0)
    }

    /// Claimed sum c over F256.
    fn total(&self) -> F256 {
        let len = self.products[0][0].len();
        let mut acc = F256::ZERO;
        for i in 0..len {
            let mut term = F256::ZERO;
            for p in &self.products {
                let mut prod = F256::ONE;
                for t in p {
                    prod = prod * t[i];
                }
                term = term + prod;
            }
            acc = acc + term;
        }
        acc
    }

    /// Round polynomial coefficients c_0..c_deg over F256.
    fn round_polynomial(&mut self) -> Vec<F256> {
        let deg = self.max_degree();
        let tt: Vec<F256> = (0..=deg)
            .map(|t| F256::from_k(K::from_u64(t as u64)))
            .collect();
        let half = self.products[0][0].len() / 2;
        if half == 0 {
            return vec![self.total()];
        }
        let mut evals = vec![F256::ZERO; deg + 1];
        for i in 0..half {
            for (t_idx, &t) in tt.iter().enumerate() {
                let mut sum = F256::ZERO;
                for p in &self.products {
                    let mut prod = F256::ONE;
                    for tab in p {
                        let a = tab[2 * i];
                        let b = tab[2 * i + 1];
                        prod = prod * (a + t * (a + b));
                    }
                    sum = sum + prod;
                }
                evals[t_idx] = evals[t_idx] + sum;
            }
        }
        vandermonde_solve256(&evals)
    }

    /// Bind variable 0 of every factor at F256 challenge r.
    fn bind(&mut self, r: F256) {
        for prod in &mut self.products {
            for t in prod.iter_mut() {
                let half = t.len() / 2;
                for i in 0..half {
                    let a = t[2 * i];
                    let b = t[2 * i + 1];
                    t[i] = a + r * (a + b);
                }
                t.truncate(half);
            }
        }
    }

    /// Per product, each factor's final folded value at the full point.
    fn finish(self) -> Vec<Vec<F256>> {
        self.products
            .into_iter()
            .map(|prod| prod.into_iter().map(|t| t[0]).collect())
            .collect()
    }
}

/// Solve the (deg+1)x(deg+1) Vandermonde system at nodes 0..=deg over F256
/// (twin of the msumcheck::f256 helper).
fn vandermonde_solve256(evals: &[F256]) -> Vec<F256> {
    let n = evals.len();
    let mut a = vec![vec![F256::ZERO; n]; n];
    for (r, row) in a.iter_mut().enumerate() {
        let mut p = F256::ONE;
        for c in row.iter_mut() {
            *c = p;
            p = p * F256::from_k(K::from_u64(r as u64));
        }
    }
    let mut rhs = evals.to_vec();
    for col in 0..n {
        let mut piv = None;
        for r in col..n {
            if !a[r][col].is_zero() {
                piv = Some(r);
                break;
            }
        }
        let piv = piv.expect("Vandermonde singular");
        a.swap(col, piv);
        rhs.swap(col, piv);
        let inv = a[col][col].inv();
        for c in 0..n {
            a[col][c] = a[col][c] * inv;
        }
        rhs[col] = rhs[col] * inv;
        for r in 0..n {
            if r != col && !a[r][col].is_zero() {
                let f = a[r][col];
                for c in 0..n {
                    a[r][c] = a[r][c] + f * a[col][c];
                }
                rhs[r] = rhs[r] + f * rhs[col];
            }
        }
    }
    rhs
}

/// Construction 2 prover over F256. Challenge-draw order (mirrored by the
/// verifier): tau_bin (s+log_m), tau_fld (s+log_m); per outer round one
/// VS_RINST challenge for instance rounds, VS_RROW_BIN then VS_RROW_FLD for
/// row rounds; six VS_ALPHA; log_m VS_INNER.
pub fn virtual_spartan_prove_256(
    dual: &DualRelations,
    layout: &SegmentLayout,
    ts: &mut Transcript,
    w_rows: &[Vec<K>],
    x_rows: &[Vec<K>],
) -> Result<VirtualProof256, SpartanError> {
    let s = dual.log_q();
    let log_m = dual.log_m();
    let n = s + log_m;
    let m = 1usize << log_m;
    if layout.log_cols() != log_m - 1 {
        return Err(SpartanError::BadLayout);
    }
    // Shared z_u = (w_u, 1, x_u): identical for both relations.
    let z = dual.bin.z_tables(w_rows, x_rows)?;

    // Step 1: two outer sum-checks in lockstep.
    let tau_bin: Vec<F256> = (0..n)
        .map(|_| ts.challenge_field256(dom::VS_TAU_BIN))
        .collect();
    let tau_fld: Vec<F256> = (0..n)
        .map(|_| ts.challenge_field256(dom::VS_TAU_FLD))
        .collect();
    let mut engines = Vec::new();
    for t in [Rel::Bin, Rel::Fld] {
        let rel = dual.rel(t);
        let [az, bz, cz] = rel.block_tables(&z);
        let emb = |t: Vec<K>| -> Vec<F256> { t.iter().map(|&k| F256::from_k(k)).collect() };
        let eqt = eq_table256(if t == Rel::Bin { &tau_bin } else { &tau_fld });
        let eng = ScProdBuilder256::new(vec![
            vec![emb(az), emb(bz), eqt.clone()],
            vec![emb(cz), eqt],
        ]);
        engines.push(eng);
    }
    let mut outer: [Vec<Vec<F256>>; 2] = [Vec::with_capacity(n), Vec::with_capacity(n)];
    let mut rinst: Vec<F256> = Vec::with_capacity(s);
    let mut rrow: [Vec<F256>; 2] = [Vec::with_capacity(log_m), Vec::with_capacity(log_m)];
    for i in 0..n {
        let p0 = engines[0].round_polynomial();
        let p1 = engines[1].round_polynomial();
        // R3-M3: absorb the prover's round messages before any challenge
        // that depends on them.
        absorb_fields256(ts, dom::VS_OUTER_POLY, &p0);
        absorb_fields256(ts, dom::VS_OUTER_POLY, &p1);
        outer[0].push(p0);
        outer[1].push(p1);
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
    let mut engines = engines.into_iter();
    let eng0 = engines.next().unwrap();
    let eng1 = engines.next().unwrap();
    let fin0 = eng0.finish();
    let fin1 = eng1.finish();
    debug_assert_eq!(fin0[0][2], fin0[1][1]);
    debug_assert_eq!(fin1[0][2], fin1[1][1]);
    let v = [
        [fin0[0][0], fin0[0][1], fin0[1][0]],
        [fin1[0][0], fin1[0][1], fin1[1][0]],
    ];
    // Step 3: verifier-sampled alpha coefficients; v* = sum alpha * v.
    // R3-M3: the six terminals are a prover message — absorb before alpha.
    absorb_fields256(ts, dom::VS_TERMINALS, &v[0]);
    absorb_fields256(ts, dom::VS_TERMINALS, &v[1]);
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
    let z_fold = fold_instances256(&z, &rinst);
    let mut m_batch = vec![F256::ZERO; m];
    for t in [Rel::Bin, Rel::Fld] {
        let rel = dual.rel(t);
        let rt = t as usize;
        for (mi, which) in MATS.iter().enumerate() {
            let f = rel.base.mat(*which).eval_row_fold256(&rrow[rt]);
            for i in 0..m {
                m_batch[i] = m_batch[i] + alpha[rt][mi] * f[i];
            }
        }
    }
    let mut eng = ScProdBuilder256::new(vec![vec![m_batch, z_fold]]);
    debug_assert_eq!(eng.total(), vstar);
    let mut inner = Vec::with_capacity(log_m);
    let mut ry: Vec<F256> = Vec::with_capacity(log_m);
    for _ in 0..log_m {
        let p = eng.round_polynomial();
        absorb_fields256(ts, dom::VS_INNER_POLY, &p);
        inner.push(p);
        let r = ts.challenge_field256(dom::VS_INNER);
        eng.bind(r);
        ry.push(r);
    }
    let rcol = &ry[1..];
    // vW = W_MLE(rinst, rcol).
    let w_fold = fold_instances256(w_rows, &rinst);
    let v_w = mle_eval_f256(w_fold, rcol);
    absorb_fields256(ts, dom::VS_VW, &[v_w]);
    // Step 6: per-segment values v_i = W_i_MLE(rinst, r_i).
    let q = 1usize << s;
    let mut v_seg = Vec::with_capacity(layout.segments.len());
    for seg in &layout.segments {
        if seg.padding {
            v_seg.push(F256::ZERO);
            continue;
        }
        let mut local_rows: Vec<Vec<K>> = Vec::with_capacity(q);
        for u in 0..q {
            let row: Vec<K> = (0..(1usize << seg.log_len))
                .map(|l| w_rows[u][l | ((seg.suffix as usize) << seg.log_len)])
                .collect();
            local_rows.push(row);
        }
        let seg_fold = fold_instances256(&local_rows, &rinst);
        v_seg.push(mle_eval_f256(seg_fold, &rcol[..seg.log_len]));
    }
    absorb_fields256(ts, dom::VS_VSEG, &v_seg);
    Ok(VirtualProof256 {
        outer,
        v,
        inner,
        v_w,
        v_seg,
    })
}

/// Construction 2 verifier over F256; outputs one VirtualClaim256 per
/// non-padding segment. Identity-for-identity port of `virtual_spartan_verify`.
pub fn virtual_spartan_verify_256(
    dual: &DualRelations,
    layout: &SegmentLayout,
    ts: &mut Transcript,
    x_rows: &[Vec<K>],
    proof: &VirtualProof256,
) -> Result<Vec<VirtualClaim256>, SpartanError> {
    let s = dual.log_q();
    let log_m = dual.log_m();
    let n = s + log_m;
    let q = 1usize << s;
    if x_rows.len() != q {
        return Err(SpartanError::BadShape);
    }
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
        SumcheckVerifier256::new(F256::ZERO, n),
        SumcheckVerifier256::new(F256::ZERO, n),
    ];
    let mut rinst: Vec<F256> = Vec::with_capacity(s);
    let mut rrow: [Vec<F256>; 2] = [Vec::with_capacity(log_m), Vec::with_capacity(log_m)];
    for i in 0..n {
        // R3-M3: absorb the messages exactly as the prover did (before any
        // challenge that depends on them).
        absorb_fields256(ts, dom::VS_OUTER_POLY, &proof.outer[0][i]);
        absorb_fields256(ts, dom::VS_OUTER_POLY, &proof.outer[1][i]);
        if i < s {
            // One shared VS_RINST draw, replayed into both verifiers.
            let r = ts.challenge_field256(dom::VS_RINST);
            sv[0].round_with(&mut SharedDraw(Some(r)), 0, &proof.outer[0][i], 3)?;
            sv[1].round_with(&mut SharedDraw(Some(r)), 0, &proof.outer[1][i], 3)?;
            rinst.push(r);
        } else {
            let rb = sv[0].round_with(&mut TsSource(&mut *ts), dom::VS_RROW_BIN, &proof.outer[0][i], 3)?;
            let rf = sv[1].round_with(&mut TsSource(&mut *ts), dom::VS_RROW_FLD, &proof.outer[1][i], 3)?;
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
    // Step 3: alpha coefficients and v*.
    absorb_fields256(ts, dom::VS_TERMINALS, &proof.v[0]);
    absorb_fields256(ts, dom::VS_TERMINALS, &proof.v[1]);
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
    // Step 4: inner sum-check. R3-M3: absorb each message before the draw.
    let mut sv2 = SumcheckVerifier256::new(vstar, log_m);
    for p in &proof.inner {
        absorb_fields256(ts, dom::VS_INNER_POLY, p);
        sv2.round_with(&mut TsSource(&mut *ts), dom::VS_INNER, p, 2)?;
    }
    let ry = sv2.challenges.clone();
    let e2 = sv2.running_claim();
    let rcol = &ry[1..];
    let mut matf = F256::ZERO;
    for t in [Rel::Bin, Rel::Fld] {
        let rel = dual.rel(t);
        let rt = t as usize;
        for (mi, which) in MATS.iter().enumerate() {
            matf = matf + alpha[rt][mi] * rel.base.mat(*which).eval256(&rrow[rt], &ry);
        }
    }
    // eq(1)-style reconstruction of z_fold(ry).
    let one_x_rows: Vec<Vec<K>> = (0..q)
        .map(|u| dual.bin.base.one_x_table(&x_rows[u]))
        .collect();
    let one_x_fold = fold_instances256(&one_x_rows, &rinst);
    let vx = mle_eval_f256(one_x_fold, &ry[1..]);
    let vz = (F256::ONE - ry[0]) * proof.v_w + ry[0] * vx;
    if e2 != matf * vz {
        return Err(SpartanError::InnerTerminalMismatch);
    }
    // R3-M3: v_w and v_seg are prover messages; absorb both (same order as
    // the prover) so downstream stages see a bound transcript.
    absorb_fields256(ts, dom::VS_VW, &[proof.v_w]);
    absorb_fields256(ts, dom::VS_VSEG, &proof.v_seg);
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
        claims.push(VirtualClaim256 {
            poly: seg.id,
            point,
            value: proof.v_seg[i],
        });
    }
    Ok(claims)
}

// Re-export the shared SIMD proof shape for consumers that compose the
// reductions (mirrors virtual.rs).
pub use crate::simd::SimdProof;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::r1cs::{R1cs, SparseMat};
    use crate::simd::SimdR1cs;
    use crate::XorShift;
    use crate::{PolyId, Segment};
    use mfield::K as F;
    use mpoly::mle_eval256;

    /// Toy dual system identical to `virtual.rs`'s `dual_system`.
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
        let beta = |i: u32| F(1u128 << i);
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
        let mut w_rows = Vec::new();
        let mut x_rows = Vec::new();
        for _u in 0..q {
            let mut bits = vec![false; w_vars];
            for b in bits.iter_mut() {
                *b = rng.next_u64() & 1 == 1;
            }
            bits[2] = bits[0] ^ bits[1]; // xor row
            let pack = |sl: &[bool]| -> F {
                let mut v = 0u128;
                for (i, &b) in sl.iter().enumerate() {
                    if b {
                        v |= 1u128 << i;
                    }
                }
                F(v)
            };
            let a = pack(&bits[0..32]);
            let b = pack(&bits[32..64]);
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
            x_rows.push(
                (0..w_vars - 1)
                    .map(|_| F::from_bool(rng.next_u64() & 1 == 1))
                    .collect(),
            );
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

    /// Replay the prover's transcript sequence on a fresh transcript to
    /// recover (rinst, rrow, ry); the R3-M3 absorbs make challenges depend
    /// on the absorbed proof values, which are replayed from `proof`.
    fn replay_challenges(
        dual: &DualRelations,
        proof: &VirtualProof256,
        domain: &str,
    ) -> (Vec<F256>, [Vec<F256>; 2], Vec<F256>) {
        let s = dual.log_q();
        let log_m = dual.log_m();
        let n = s + log_m;
        let mut ts = Transcript::new(domain);
        for _ in 0..n {
            ts.challenge_field256(dom::VS_TAU_BIN);
        }
        for _ in 0..n {
            ts.challenge_field256(dom::VS_TAU_FLD);
        }
        let mut rinst = Vec::new();
        let mut rrow: [Vec<F256>; 2] = [Vec::new(), Vec::new()];
        for i in 0..n {
            absorb_fields256(&mut ts, dom::VS_OUTER_POLY, &proof.outer[0][i]);
            absorb_fields256(&mut ts, dom::VS_OUTER_POLY, &proof.outer[1][i]);
            if i < s {
                rinst.push(ts.challenge_field256(dom::VS_RINST));
            } else {
                rrow[0].push(ts.challenge_field256(dom::VS_RROW_BIN));
                rrow[1].push(ts.challenge_field256(dom::VS_RROW_FLD));
            }
        }
        absorb_fields256(&mut ts, dom::VS_TERMINALS, &proof.v[0]);
        absorb_fields256(&mut ts, dom::VS_TERMINALS, &proof.v[1]);
        for _ in 0..6 {
            ts.challenge_field256(dom::VS_ALPHA);
        }
        let mut ry = Vec::new();
        for p in &proof.inner {
            absorb_fields256(&mut ts, dom::VS_INNER_POLY, p);
            ry.push(ts.challenge_field256(dom::VS_INNER));
        }
        (rinst, rrow, ry)
    }

    const TS_DOMAIN: &str = "mspartan/v256-test";

    #[test]
    fn dual_relations_sat_and_roundtrip_256() {
        let (dual, w_rows, x_rows, layout) = dual_system(2, 1234);
        assert!(dual.sat(&w_rows, &x_rows));
        let mut ts = Transcript::new(TS_DOMAIN);
        let pf = virtual_spartan_prove_256(&dual, &layout, &mut ts, &w_rows, &x_rows).unwrap();
        let mut ts2 = Transcript::new(TS_DOMAIN);
        let claims = virtual_spartan_verify_256(&dual, &layout, &mut ts2, &x_rows, &pf).unwrap();
        assert_eq!(claims.len(), 2);
        // Recover the challenge stream for direct checks.
        let (rinst, _rrow, ry) = replay_challenges(&dual, &pf, TS_DOMAIN);
        let rcol = &ry[1..];
        // Direct MLE checks against flat joint tables (K table, F256 point).
        let (s, log_m) = (dual.log_q(), dual.log_m());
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
        let _ = log_m;
    }

    #[test]
    fn virtual_tamper_256() {
        let (dual, w_rows, x_rows, layout) = dual_system(2, 77);
        let mut ts = Transcript::new(TS_DOMAIN);
        let pf = virtual_spartan_prove_256(&dual, &layout, &mut ts, &w_rows, &x_rows).unwrap();
        // A delta with a nonzero hi component (outside the K subfield).
        let d = F256 {
            lo: F(0xabcd_ef01_2345_6789_fedc_ba98_7654_3210),
            hi: F(1),
        };

        let check = |mut p: VirtualProof256, tweak: &dyn Fn(&mut VirtualProof256)| {
            tweak(&mut p);
            let mut ts = Transcript::new(TS_DOMAIN);
            virtual_spartan_verify_256(&dual, &layout, &mut ts, &x_rows, &p).is_err()
        };
        // Outer messages of both relations.
        for t in 0..2 {
            for i in 0..pf.outer[t].len() {
                for j in 0..pf.outer[t][i].len() {
                    assert!(
                        check(pf.clone(), &|p: &mut VirtualProof256| {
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
                assert!(check(pf.clone(), &|p: &mut VirtualProof256| p.v[t][mi] =
                    p.v[t][mi] + d));
            }
        }
        // Inner rounds.
        for i in 0..pf.inner.len() {
            for j in 0..pf.inner[i].len() {
                assert!(
                    check(pf.clone(), &|p: &mut VirtualProof256| p.inner[i][j] =
                        p.inner[i][j] + d),
                    "inner[{i}][{j}] tamper accepted"
                );
            }
        }
        // Witness claim and segment values.
        assert!(check(pf.clone(), &|p: &mut VirtualProof256| p.v_w = p.v_w + d));
        for i in 0..pf.v_seg.len() {
            assert!(check(pf.clone(), &|p: &mut VirtualProof256| p.v_seg[i] =
                p.v_seg[i] + d));
        }
        // Nonzero value for a padding segment must be rejected.
        assert!(check(pf.clone(), &|p: &mut VirtualProof256| p.v_seg[2] =
            p.v_seg[2] + F256::ONE));
    }

    #[test]
    fn virtual_rejects_unsat_256() {
        // Break the fld product in one instance.
        let (dual, mut w_rows, x_rows, layout) = dual_system(1, 99);
        w_rows[1][70] = w_rows[1][70] + F::ONE;
        assert!(!dual.sat(&w_rows, &x_rows));
        let mut ts = Transcript::new(TS_DOMAIN);
        let pf = virtual_spartan_prove_256(&dual, &layout, &mut ts, &w_rows, &x_rows).unwrap();
        let mut ts = Transcript::new(TS_DOMAIN);
        assert!(virtual_spartan_verify_256(&dual, &layout, &mut ts, &x_rows, &pf).is_err());
    }

    #[test]
    fn layout_log_cols_check_256() {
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
        let mut ts = Transcript::new(TS_DOMAIN);
        assert_eq!(
            virtual_spartan_prove_256(&dual, &bad, &mut ts, &w_rows, &x_rows).unwrap_err(),
            SpartanError::BadLayout
        );
    }

    #[test]
    fn transcript_bound_after_verify_256() {
        // After a full prove+verify pair, prover and verifier transcripts sit
        // on the SAME state (every message absorbed identically on both
        // sides): downstream challenges drawn from either agree.
        let (dual, w_rows, x_rows, layout) = dual_system(1, 5);
        let mut tp = Transcript::new(TS_DOMAIN);
        let pf = virtual_spartan_prove_256(&dual, &layout, &mut tp, &w_rows, &x_rows).unwrap();
        let mut tv = Transcript::new(TS_DOMAIN);
        let _ = virtual_spartan_verify_256(&dual, &layout, &mut tv, &x_rows, &pf).unwrap();
        let cp = tp.challenge_field256(dom::VS_ALPHA);
        let cv = tv.challenge_field256(dom::VS_ALPHA);
        assert_eq!(cp, cv);
    }

    #[test]
    fn roundtrip_q8_256() {
        // Larger instance fold (q = 8, rinst has 3 coords).
        let (dual, w_rows, x_rows, layout) = dual_system(3, 4242);
        assert!(dual.sat(&w_rows, &x_rows));
        let mut ts = Transcript::new(TS_DOMAIN);
        let pf = virtual_spartan_prove_256(&dual, &layout, &mut ts, &w_rows, &x_rows).unwrap();
        let mut ts = Transcript::new(TS_DOMAIN);
        let claims = virtual_spartan_verify_256(&dual, &layout, &mut ts, &x_rows, &pf).unwrap();
        assert_eq!(claims.len(), 2);
        // Direct segment-claim check against the flat joint tables.
        let (q, w_vars) = (8usize, dual.bin.base.w_vars);
        assert_eq!(q * w_vars, w_rows.len() * w_rows[0].len());
        for (i, claim) in claims.iter().enumerate() {
            let seg = &layout.segments[i];
            let mut flat = vec![F::ZERO; q << seg.log_len];
            for u in 0..q {
                for l in 0..(1usize << seg.log_len) {
                    flat[u | (l << 3)] = w_rows[u][layout.column(i, l)];
                }
            }
            assert_eq!(claim.point.len(), 3 + seg.log_len);
            assert_eq!(claim.value, mle_eval256(&flat, &claim.point));
        }
    }

    #[test]
    fn rejects_bad_shapes_and_desync_256() {
        let (dual, w_rows, x_rows, layout) = dual_system(1, 11);
        let mut ts = Transcript::new(TS_DOMAIN);
        let pf = virtual_spartan_prove_256(&dual, &layout, &mut ts, &w_rows, &x_rows).unwrap();
        // x_rows of the wrong length.
        let mut ts = Transcript::new(TS_DOMAIN);
        let short_x: Vec<Vec<K>> = x_rows[..x_rows.len() - 1].to_vec();
        assert_eq!(
            virtual_spartan_verify_256(&dual, &layout, &mut ts, &short_x, &pf).unwrap_err(),
            SpartanError::BadShape
        );
        // Truncated outer / inner / v_seg all reject with BadShape.
        let mut ts = Transcript::new(TS_DOMAIN);
        let mut bad = pf.clone();
        bad.outer[1].pop();
        assert_eq!(
            virtual_spartan_verify_256(&dual, &layout, &mut ts, &x_rows, &bad).unwrap_err(),
            SpartanError::BadShape
        );
        let mut ts = Transcript::new(TS_DOMAIN);
        let mut bad = pf.clone();
        bad.inner.pop();
        assert_eq!(
            virtual_spartan_verify_256(&dual, &layout, &mut ts, &x_rows, &bad).unwrap_err(),
            SpartanError::BadShape
        );
        let mut ts = Transcript::new(TS_DOMAIN);
        let mut bad = pf.clone();
        bad.v_seg.pop();
        assert_eq!(
            virtual_spartan_verify_256(&dual, &layout, &mut ts, &x_rows, &bad).unwrap_err(),
            SpartanError::BadShape
        );
        // Transcript desync: a different genesis transcript rejects.
        let mut ts = Transcript::new("mspartan/other-genesis");
        assert!(virtual_spartan_verify_256(&dual, &layout, &mut ts, &x_rows, &pf).is_err());
        // A too-long outer round poly rejects with DegreeTooHigh.
        let mut ts = Transcript::new(TS_DOMAIN);
        let mut bad = pf.clone();
        bad.outer[0][0].push(F256::ONE);
        assert_eq!(
            virtual_spartan_verify_256(&dual, &layout, &mut ts, &x_rows, &bad).unwrap_err(),
            SpartanError::DegreeTooHigh
        );
    }

    /// ScProdBuilder256 is algorithm-identical to the real
    /// msumcheck::f256::SumcheckBuilder256 on K-valued factor tables: with
    /// the same tables (embedded) and the same arbitrary F256 bind
    /// challenges, every round polynomial and every finished factor must
    /// coincide. This is the de-dup safety net for the local twin.
    #[test]
    fn scproc_builder_matches_msumcheck_engine() {
        use msumcheck::f256::SumcheckBuilder256;

        let mut rng = XorShift::new(0xDEAD_BEEF);
        fn rand_k(rng: &mut XorShift) -> F {
            F((rng.next_u64() as u128) | ((rng.next_u64() as u128) << 64))
        }
        fn rand_f256(rng: &mut XorShift) -> F256 {
            F256 {
                lo: F((rng.next_u64() as u128) | ((rng.next_u64() as u128) << 64)),
                hi: F((rng.next_u64() as u128) | ((rng.next_u64() as u128) << 64)),
            }
        }
        for (vars, prods) in [
            (
                4usize,
                vec![
                    vec![
                        (0..16).map(|_| rand_k(&mut rng)).collect::<Vec<F>>(),
                        (0..16).map(|_| rand_k(&mut rng)).collect::<Vec<F>>(),
                        (0..16).map(|_| rand_k(&mut rng)).collect::<Vec<F>>(),
                    ],
                    vec![
                        (0..16).map(|_| rand_k(&mut rng)).collect::<Vec<F>>(),
                        (0..16).map(|_| rand_k(&mut rng)).collect::<Vec<F>>(),
                    ],
                ],
            ),
            (
                3usize,
                vec![vec![
                    (0..8).map(|_| rand_k(&mut rng)).collect::<Vec<F>>(),
                    (0..8).map(|_| rand_k(&mut rng)).collect::<Vec<F>>(),
                ]],
            ),
        ] {
            let mut real = SumcheckBuilder256::new(prods.clone());
            let mut twin = ScProdBuilder256::new(
                prods
                    .iter()
                    .map(|p| {
                        p.iter()
                            .map(|t| t.iter().map(|&k| F256::from_k(k)).collect())
                            .collect()
                    })
                    .collect(),
            );
            assert_eq!(real.total(), twin.total());
            for _ in 0..vars {
                let pr = real.round_polynomial();
                let pt = twin.round_polynomial();
                assert_eq!(pr, pt);
                let r = rand_f256(&mut rng);
                real.bind(r);
                twin.bind(r);
            }
            let fr = real.finish();
            let ft = twin.finish();
            assert_eq!(fr, ft);
        }
    }
}

#[cfg(test)]
mod prop_tests {
    use super::*;
    use crate::XorShift;
    use crate::{PolyId, Segment};
    use mfield::K as F;
    use mpoly::mle_eval256;

    /// Property: random single-value tampering anywhere in an F256 Virtual
    /// Spartan proof always rejects (mirror of the K property test).
    #[test]
    fn random_virtual_tampering_always_rejects_256() {
        for it in 0..6u64 {
            let (dual, w_rows, x_rows, layout) = super::tests::dual_system(2, 500 + it);
            assert!(dual.sat(&w_rows, &x_rows));
            let mut rng0 = XorShift::new(7000 + it);
            let _ = rng0.next_u64();
            let domain = format!("mspartan/v256-prop-{it}");
            let mut ts = mhash::Transcript::new(&domain);
            let pf =
                virtual_spartan_prove_256(&dual, &layout, &mut ts, &w_rows, &x_rows).unwrap();
            let mut rng = XorShift::new(7000 + it);
            let delta = F256 {
                lo: F((rng.next_u64() as u128) | ((rng.next_u64() as u128) << 64)),
                hi: F(1),
            } + F256::ONE;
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
            let mut ts = mhash::Transcript::new(&domain);
            assert!(
                virtual_spartan_verify_256(&dual, &layout, &mut ts, &x_rows, &bad).is_err(),
                "virtual tamper accepted (iter {it})"
            );
        }
    }

    /// The eq-split identity holds for random F256 rcol on random layouts:
    /// W_MLE(rinst, rcol) == sum_i eq(q_i, b_i) * Wi_MLE(rinst, r_i).
    #[test]
    fn segment_identity_random_points_256() {
        let mut rng = XorShift::new(31337);
        let rand_f256 = |rng: &mut XorShift| -> F256 {
            F256 {
                lo: F((rng.next_u64() as u128) | ((rng.next_u64() as u128) << 64)),
                hi: F((rng.next_u64() as u128) | ((rng.next_u64() as u128) << 64)),
            }
        };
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
            let rinst: Vec<F256> = (0..s).map(|_| rand_f256(&mut rng)).collect();
            let rcol: Vec<F256> = (0..log_cols).map(|_| rand_f256(&mut rng)).collect();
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
