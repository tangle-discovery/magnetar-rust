//! mpcs::evalarg — the Ligerito evaluation argument (design §4, F256
//! composition per §9/D6).
//!
//! Statement: cm = Commit(T) for a table T of 2^N K-elements (MLE,
//! LSB-first; the committed table stays F128-valued), claim MLE(T)(r) = v
//! with the evaluation point r in F256^N and value v in F256. The caller
//! absorbs the statement before entering (dom PCS_CM for the root if not
//! already absorbed).
//!
//! F256 composition: all challenges (queries excluded), round messages, eq /
//! Lagrange weights and the verifier g-table live in F256 (K values embed
//! canonically via `F256::from_k`). Level 0 folds T at r[0..nu0) — the fold
//! coordinates are F256, so the folded table V1 is F256-VALUED. Folded tables
//! at levels >= 1 are committed by COMPONENT SPLIT: each F256 entry
//! lo + tau*hi commits as the F128 pair (lo, hi), i.e. the level's matrix
//! doubles its column count (dims (mu_i, nu_i + 1) over the split table),
//! each column RS-encoded as usual over K; opened row bytes double at levels
//! >= 1. The top commitment E_0, the RS codes, rate, query count and Merkle
//! shapes are unchanged (codeword entries stay F128-valued; only the check
//! weights moved to F256 — docs/SOUNDNESS.md "D6 pcs confirmation").
//!
//! Transcript order (binding): level 0 folds T at r[0..nu0) (NOT Fiat–Shamir),
//! commits cm_1 and absorbs its root (PCS_CM), draws queries Q_0 (PCS_QUERY,
//! distinct, sorted), opens rows of E_0 (PCS_ROWS), then alpha (PCS_ALPHA) and
//! lambda (PCS_LAMBDA); the sum-check claim is C1 = lambda*v + enforced0 with
//! g1 = lambda*eq(r_hi, .) + sum_t alpha^t L_{x_t}(.). Levels i = 1..R run nu_i
//! rounds (PCS_ROUND polys as values at X = 0,1,2, challenges PCS_ROUND); then,
//! for i < R, commit cm_{i+1} and absorb its root BEFORE drawing Q_i on E_i;
//! open rows (PCS_ROWS); alpha_i (PCS_ALPHA), beta_i (PCS_LAMBDA); glue
//! g += beta_i * sum_t alpha_i^t * L-row and claim += beta_i * enforced_i with
//! enforced_i = sum_t alpha_i^t <row_t paired-folded at rs_i>. The remaining
//! mu_R rounds run to the end; terminal check w * g == last round value at the
//! last challenge, with the verifier's own g-table. The bottom folded vector
//! is disclosed and absorbed before the last query set; the verifier folds
//! it independently to obtain the terminal oracle value.

pub mod total;

use crate::proximity::recovery::oracle::{OracleScope, VerifiedOracleLog};

use mfield::tower256::F256;
use mfield::K;
use mhash::{dom, Transcript};
use mpoly::{eq_points256, eq_table256, mle_bind256, mle_eval256};

use crate::commit::{encode_matrix_basis, verify_row, EncodedMatrix, LigeritoParams};
use crate::ringswitch::absorb_f256s;
use crate::rs::{lagrange_row, tensor_row, PcsBasis};
use crate::tower;

/// The column count of level i's committed matrix: level 0 commits the F128
/// table (2^{nu_0} columns); levels >= 1 commit the component-split of an
/// F256-valued folded table (2^{nu_i + 1} columns).
fn matrix_cols(params: &LigeritoParams, level: usize) -> usize {
    let nu = params.dims[level].1 as usize;
    if level == 0 {
        1 << nu
    } else {
        1 << (nu + 1)
    }
}

/// Queries drawn for level i: `queries` distinct indices in [0, 2^{e+mu_i}),
/// clamped to the row count when it is smaller.
fn query_count(params: &LigeritoParams, level: usize) -> usize {
    let mu = params.dims[level].0 as usize;
    params.queries.min((1usize << params.log_inv_rate) << mu)
}

/// Codeword length (Merkle leaves) of level i: 2^{mu_i + log_inv_rate}.
fn codeword_rows(params: &LigeritoParams, level: usize) -> usize {
    let mu = params.dims[level].0 as usize;
    (1usize << params.log_inv_rate) << mu
}

fn sample_queries(tr: &mut Transcript, n: usize, s: usize) -> Vec<usize> {
    assert!(s <= n, "cannot draw {s} distinct queries from {n} rows");
    let mut set = std::collections::BTreeSet::new();
    while set.len() < s {
        // Keep the established stream for all formerly working domains.
        // n=2^32 and above must not truncate to zero (advertised n35/36).
        let q = if let Ok(n32) = u32::try_from(n) {
            tr.challenge_u32(dom::PCS, n32) as usize
        } else {
            tr.challenge_u64(dom::PCS, n as u64) as usize
        };
        set.insert(q);
    }
    set.into_iter().collect()
}

/// Sum-check round polynomial as values at X = 0, 1, 2 (embedded in F256):
/// S(X) = sum_b V(b)(X) * g(b)(X) over the remaining variables b.
fn round_poly(vt: &[F256], gt: &[F256]) -> [F256; 3] {
    assert_eq!(vt.len(), gt.len());
    assert!(vt.len() >= 2);
    let mut s = [F256::ZERO, F256::ZERO, F256::ZERO];
    for (xk, slot) in [F256::ZERO, F256::ONE, F256::from_k(K(2u128))]
        .iter()
        .zip(s.iter_mut())
    {
        let mut acc = F256::ZERO;
        for i in 0..vt.len() / 2 {
            let va = vt[2 * i];
            let vb = vt[2 * i + 1];
            let ga = gt[2 * i];
            let gb = gt[2 * i + 1];
            let v = va.add(vb.add(va).mul(*xk));
            let g = ga.add(gb.add(ga).mul(*xk));
            acc = acc.add(v.mul(g));
        }
        *slot = acc;
    }
    s
}

fn round_eval(s: &[F256; 3], c: F256) -> F256 {
    // S given by values at X = 0, 1, 2 (F256 elements 0, 1, 2 = embedded K
    // values). Coefficients: c2 = (d2 + 2*d1) / 6, c1 = d1 + c2 with
    // d1 = s1+s0, d2 = s2+s0.
    let d1 = s[1].add(s[0]);
    let d2 = s[2].add(s[0]);
    let two = F256::from_k(K(2u128));
    let six = F256::from_k(K(2u128).mul(K(3u128)));
    let c2 = d2.add(d1.mul(two)).mul(six.inv());
    let c1 = d1.add(c2);
    s[0].add(c1.mul(c)).add(c2.mul(c).mul(c))
}

/// Level-0 enforced term: sum_t alpha^t * <row_t, eq(fold_point, .)> with the
/// row entries (K) embedded and the dot over F256.
fn enforced_from_rows(rows: &[Vec<K>], eqf: &[F256], alpha: F256) -> F256 {
    let mut apow = F256::ONE;
    let mut acc = F256::ZERO;
    for row in rows {
        assert_eq!(row.len(), eqf.len());
        let mut dot = F256::ZERO;
        for (a, b) in row.iter().zip(eqf.iter()) {
            dot = dot.add(F256::from_k(*a).mul(*b));
        }
        acc = acc.add(apow.mul(dot));
        apow = apow.mul(alpha);
    }
    acc
}

/// Level-i (>= 1) enforced term over the component-split rows: the row
/// carries the F128 pair (lo, hi) in consecutive entries for each fold
/// position c, so the dot is
///     sum_t alpha^t * sum_c eq(rs_i, c) * (row[2c] + tau * row[2c+1]).
fn enforced_from_rows_paired(rows: &[Vec<K>], eqf: &[F256], alpha: F256) -> F256 {
    let mut apow = F256::ONE;
    let mut acc = F256::ZERO;
    for row in rows {
        assert_eq!(row.len(), 2 * eqf.len());
        let mut dot = F256::ZERO;
        for (c, w) in eqf.iter().enumerate() {
            let pair = F256 {
                lo: row[2 * c],
                hi: row[2 * c + 1],
            };
            dot = dot.add(w.mul(pair));
        }
        acc = acc.add(apow.mul(dot));
        apow = apow.mul(alpha);
    }
    acc
}

/// g += weight * sum_t alpha^t * L_{x_t}(.), rows over the cube b in
/// {0,1}^mu (g.len() = 2^mu), L the dual row of the level's basis at x_t
/// (Lagrange: g_mu(x)/((x+p_b)W_k) via `lagrange_row`; Tensor: the rank-1
/// row prod_{i in bits(b)} g_i(x) via `tensor_row` — no inversions, the
/// build is 2^mu - 1 muls of a Frobenius-square chain). The row is
/// K-valued (the RS domain is over K) and embeds into the F256 g-table.
/// [scale-memory] rows are built in a BOUNDED group (default
/// 128 MiB of K rows) and folded into g in query order: the old path
/// materialized every row at once as F256 — S * 2^mu * 32 B, 4.8 GiB at
/// S = 149, mu = 20 — before folding. Rows are computed in parallel over
/// disjoint slots, then folded in fixed order — field addition commutes, so
/// the result is identical for any group width or thread count.
fn add_lagrange_terms(g: &mut [F256], xs: &[K], alpha: F256, weight: F256, basis: PcsBasis) {
    let mu = g.len().trailing_zeros();
    let build_row = |x: K| match basis {
        PcsBasis::Lagrange => lagrange_row(x, mu),
        PcsBasis::Tensor => tensor_row(x, mu),
    };
    // apow[t] = alpha^t, sequential (cheap).
    let mut apow = F256::ONE;
    let apows: Vec<F256> = xs
        .iter()
        .map(|_| {
            let cur = apow;
            apow = apow.mul(alpha);
            cur
        })
        .collect();
    const GROUP_BYTES: usize = 128 << 20;
    let row_bytes = g.len() * std::mem::size_of::<K>();
    let group = (GROUP_BYTES / row_bytes.max(1)).clamp(1, xs.len());
    let mut rows: Vec<Vec<K>> = vec![Vec::new(); group];
    for tbase in (0..xs.len()).step_by(group) {
        let tend = (tbase + group).min(xs.len());
        {
            let slots = &mut rows[..tend - tbase];
            let xs = xs;
            crate::commit::for_each_chunk_mut_parallel_min(slots, 2, |start, _end, slot| {
                for (i, row_slot) in (start..).zip(slot.iter_mut()) {
                    *row_slot = build_row(xs[tbase + i]);
                }
            });
        }
        for (t, row) in (tbase..tend).zip(rows[..tend - tbase].iter()) {
            let w = weight.mul(apows[t]);
            for (gb, &l) in g.iter_mut().zip(row.iter()) {
                *gb = gb.add(w.mul(F256::from_k(l)));
            }
        }
    }
}

/// Generator-row contraction at native domain indices. Tensor rows are
/// contracted by the transposed encoder with one message-sized scratch vector;
/// the Lagrange preprocessing basis retains its independent row evaluator.
/// This is an exact change of representation, with no transcript operations.
fn add_query_terms(g: &mut [F256], queries: &[usize], log_inv_rate: u32,
    alpha: F256, weight: F256, basis: PcsBasis) {
    let mu = g.len().trailing_zeros();
    if basis == PcsBasis::Tensor && mu <= 32 && mu + log_inv_rate <= 33 {
        let mut power = F256::ONE;
        let weights: Vec<_> = queries.iter().map(|_| {
            let value = weight.mul(power);
            power = power.mul(alpha);
            value
        }).collect();
        crate::rs::transpose::add_query_rows(g, log_inv_rate, queries, &weights)
            .expect("validated PCS query domain");
    } else {
        let xs: Vec<_> = queries.iter().map(|&q|
            tower::point(mu + log_inv_rate, q as u64)).collect();
        add_lagrange_terms(g, &xs, alpha, weight, basis);
    }
}

/// Prover holding the table; caches the top-level encoded matrix across opens.
pub struct LigeritoProver {
    params: LigeritoParams,
    t: Vec<K>,
    top: Option<EncodedMatrix>,
}

/// The proof: recursive roots, opened rows + paths per level (0..=R), all
/// round polynomials (mu0 of them), the disclosed bottom vector and terminal w.
/// Rows stay K-valued; round messages, the bottom vector and w are F256.
#[derive(Clone, Debug)]
pub struct LigeritoProof {
    pub roots: Vec<[u8; 32]>,
    pub rows: Vec<Vec<Vec<K>>>,
    pub paths: Vec<Vec<Vec<[u8; 32]>>>,
    pub rounds: Vec<[F256; 3]>,
    /// Bottom folded table, fixed in the transcript before the last query
    /// set. This supplies the independent oracle for the final sum-check.
    pub terminal: Vec<F256>,
    pub w: F256,
}

impl LigeritoProver {
    pub fn new(params: LigeritoParams, t: Vec<K>) -> Self {
        params.validate().expect("invalid LigeritoParams");
        let (mu0, nu0) = params.dims[0];
        assert_eq!(t.len(), 1usize << (mu0 + nu0), "table length mismatch");
        LigeritoProver {
            params,
            t,
            top: None,
        }
    }

    /// Prover seeded with an already-encoded top matrix (from `commit`):
    /// the first `open` skips the re-encode. Proof bytes are identical to
    /// `new` (the encoding is a pure function of the table).
    pub fn with_matrix(params: LigeritoParams, t: Vec<K>, matrix: EncodedMatrix) -> Self {
        let mut p = Self::new(params, t);
        p.top = Some(matrix);
        p
    }

    pub fn params(&self) -> &LigeritoParams {
        &self.params
    }

    /// The committed table (read-only accessor for tests/tools).
    pub fn table(&self) -> &[K] {
        &self.t
    }

    pub fn open(&mut self, tr: &mut Transcript, r: &[F256], v: F256) -> LigeritoProof {
        let params = self.params.clone();
        params.validate().expect("invalid LigeritoParams");
        let dims = params.dims.clone();
        let (mu0, nu0) = dims[0];
        let n = (mu0 + nu0) as usize;
        assert_eq!(r.len(), n, "point length mismatch");
        let rr = params.r_levels();

        // E_0 (the committed top matrix), cached across opens. A cached
        // matrix shed by a previous open (codewords dropped after its query
        // phase — see below) is re-encoded: the encoding is a pure function
        // of the table, so the reopened proof is byte-identical.
        let mut e0 = self.top.take().unwrap_or_else(|| {
            encode_matrix_basis(&self.t, mu0, nu0, params.log_inv_rate, params.basis)
        });
        if e0.is_shed() {
            e0 = encode_matrix_basis(&self.t, mu0, nu0, params.log_inv_rate, params.basis);
        }

        // Level-0 fold at r[0..nu0): bind the LOW nu0 variables at the F256
        // claim coordinates. The folded table is F256-valued.
        // [scale-memory] eq-fold DIRECTLY off the K table in one pass: the
        // old path first materialized the whole table as F256 (2x t bytes —
        // 2 GiB at 2^20) and then bound nu0 times. v_cur[b] =
        // sum_c eq(r_low, c) * t[b*2^nu0 + c] is the SAME MLE fold (char-2
        // tower: the order-free component sum equals the sequential bind
        // chain exactly), and v_cur never exceeds 2^mu0 F256 entries.
        // Since from_k(t[c]) has hi = 0, each product is component-wise K
        // arithmetic. The debug fold-at-r identity below pins the equality
        // against the reference evaluator on every debug run.
        crate::commit::batch_rmark(&format!("lig:m{mu0}n{nu0}:open-enter"));
        crate::prof::mark(&format!("lig:m{mu0}n{nu0}:open-enter"));
        let eqfold = eq_table256(&r[..nu0 as usize]);
        let stride = eqfold.len(); // 2^nu0
        let mut v_cur: Vec<F256> = vec![F256::ZERO; 1usize << mu0];
        {
            let t = &self.t;
            crate::commit::for_each_chunk_mut_parallel(&mut v_cur, |start, end, slot| {
                for (b, out) in (start..end).zip(slot.iter_mut()) {
                    let row = &t[b * stride..(b + 1) * stride];
                    let mut lo = K::ZERO;
                    let mut hi = K::ZERO;
                    for (c, w) in row.iter().zip(eqfold.iter()) {
                        lo = lo.add(c.mul(w.lo));
                        hi = hi.add(c.mul(w.hi));
                    }
                    *out = F256 { lo, hi };
                }
            });
        }
        debug_assert_eq!(v_cur.len(), 1usize << mu0);
        debug_assert_eq!(mle_eval256(&self.t, r), v, "fold-at-r identity");
        crate::commit::batch_rmark("lig:fold-done");
        crate::prof::mark("lig:fold-done");

        let mut roots: Vec<[u8; 32]> = Vec::new();
        let mut rows_out: Vec<Vec<Vec<K>>> = Vec::new();
        let mut paths_out: Vec<Vec<Vec<[u8; 32]>>> = Vec::new();
        let mut rounds: Vec<[F256; 3]> = Vec::new();
        let mut challenges: Vec<F256> = Vec::new(); // all PCS_ROUND challenges, in order
        let mut terminal = Vec::new();

        // cm_1 (if levels follow), root absorbed before the level-0 queries.
        // Levels >= 1 commit the component split (columns double).
        // [scale-memory] a STREAMED level-i matrix (huge shapes / forced
        // knob) re-extends its rows from the level's split table, so the
        // split stays alive next to the matrix; materialized levels free it.
        let mut mat: Option<EncodedMatrix> = None;
        let mut mat_src: Option<Vec<K>> = None;
        if rr >= 1 {
            let (mu1, nu1) = dims[1];
            let split = split_table(&v_cur);
            let m = encode_matrix_basis(&split, mu1, nu1 + 1, params.log_inv_rate, params.basis);
            if m.is_streamed() {
                mat_src = Some(split);
            }
            tr.absorb_bytes(dom::PCS, &m.root());
            roots.push(m.root());
            mat = Some(m);
            crate::prof::mark("lig:cm1-encoded");
        } else {
            terminal = v_cur.clone();
            tr.absorb_bytes(dom::PCS, b"LIGERITO-TERMINAL-V1");
            absorb_f256s(tr, dom::PCS, &terminal);
        }

        // Q_0 on E_0.
        let s0 = query_count(&params, 0);
        let q0 = sample_queries(tr, e0.rows_total(), s0);
        crate::prof::mark(&format!("lig:q0-open s={s0}"));
        let opened0 = e0.open_rows(&q0, &self.t);
        for (row, _) in &opened0 {
            tr.absorb_bytes(dom::PCS, &rows_to_bytes(row));
        }
        rows_out.push(opened0.iter().map(|(r, _)| r.clone()).collect());
        paths_out.push(opened0.iter().map(|(_, p)| p.clone()).collect());
        // [scale-memory] the top codewords (8x t bytes at rate 2^-3 — 8 GiB
        // at 2^20) and the digest tree are dead once the level-0 rows and
        // paths are extracted: shed before the sum-check rounds. The cached
        // matrix is marked shed; a re-open re-encodes (production opens once
        // and drops the prover right after).
        e0.shed();
        crate::commit::batch_rmark("lig:q0-shed");
        let alpha0 = tr.challenge_field256(dom::PCS);
        let lambda = tr.challenge_field256(dom::PCS);

        // g1 = lambda*eq(r_hi, .) + sum_t alpha0^t L_{x_t}(.); enforced0; C1.
        let mut g = eq_table256(&r[nu0 as usize..]);
        for gb in g.iter_mut() {
            *gb = lambda.mul(*gb);
        }
        add_query_terms(&mut g, &q0, params.log_inv_rate, alpha0, F256::ONE, params.basis);
        crate::commit::batch_rmark("lig:lag0-done");
        let enforced0 = enforced_from_rows(&rows_out[0], &eqfold, alpha0);
        let mut claim = lambda.mul(v).add(enforced0);
        #[cfg(debug_assertions)]
        {
            let mut tot = F256::ZERO;
            for i in 0..v_cur.len() {
                tot = tot.add(v_cur[i].mul(g[i]));
            }
            debug_assert_eq!(tot, claim, "level-0 claimed-sum identity");
        }

        // Levels 1..R.
        for i in 1..=rr {
            let (mui, nui) = dims[i];
            for _ in 0..nui {
                let rp = round_poly(&v_cur, &g);
                debug_assert_eq!(rp[0].add(rp[1]), claim, "round sum mismatch (prover)");
                absorb_f256s(tr, dom::PCS, &rp);
                rounds.push(rp);
                let c = tr.challenge_field256(dom::PCS);
                challenges.push(c);
                claim = round_eval(&rp, c);
                mle_bind256(&mut v_cur, c);
                mle_bind256(&mut g, c);
            }
            debug_assert_eq!(v_cur.len(), 1usize << mui);

            // cm_{i+1} first (root absorbed), then queries on E_i.
            let mut next_mat: Option<EncodedMatrix> = None;
            let mut next_src: Option<Vec<K>> = None;
            if i < rr {
                let (mun, nun) = dims[i + 1];
                let split = split_table(&v_cur);
                let m =
                    encode_matrix_basis(&split, mun, nun + 1, params.log_inv_rate, params.basis);
                if m.is_streamed() {
                    next_src = Some(split);
                }
                tr.absorb_bytes(dom::PCS, &m.root());
                roots.push(m.root());
                next_mat = Some(m);
            } else {
                terminal = v_cur.clone();
                tr.absorb_bytes(dom::PCS, b"LIGERITO-TERMINAL-V1");
                absorb_f256s(tr, dom::PCS, &terminal);
            }

            let em = mat.as_ref().expect("E_i committed at a previous level");
            let si = query_count(&params, i);
            let qi = sample_queries(tr, em.rows_total(), si);
            // [scale-memory] streamed level-i rows re-extend from the level's
            // OWN split table (retained in mat_src); materialized levels
            // never consult a table.
            let level_table: &[K] = mat_src.as_deref().unwrap_or(&self.t);
            let opened = em.open_rows(&qi, level_table);
            for (row, _) in &opened {
                tr.absorb_bytes(dom::PCS, &rows_to_bytes(row));
            }
            let rows: Vec<Vec<K>> = opened.iter().map(|(r, _)| r.clone()).collect();
            rows_out.push(rows.clone());
            paths_out.push(opened.iter().map(|(_, p)| p.clone()).collect());

            let alpha = tr.challenge_field256(dom::PCS);
            let beta = tr.challenge_field256(dom::PCS);
            let rsi = eq_table256(&challenges[challenges.len() - nui as usize..]);
            let enforced = enforced_from_rows_paired(&rows, &rsi, alpha);
            add_query_terms(&mut g, &qi, params.log_inv_rate, alpha, beta, params.basis);
            claim = claim.add(beta.mul(enforced));
            #[cfg(debug_assertions)]
            {
                let mut tot = F256::ZERO;
                for b in 0..v_cur.len() {
                    tot = tot.add(v_cur[b].mul(g[b]));
                }
                debug_assert_eq!(tot, claim, "glue identity at level {i}");
            }

            if i < rr {
                mat = next_mat;
                mat_src = next_src;
            } else {
                mat = None;
                mat_src = None;
            }
        }

        // Final rounds.
        while v_cur.len() > 1 {
            let rp = round_poly(&v_cur, &g);
            debug_assert_eq!(rp[0].add(rp[1]), claim, "final round sum mismatch (prover)");
            absorb_f256s(tr, dom::PCS, &rp);
            rounds.push(rp);
            let c = tr.challenge_field256(dom::PCS);
            claim = round_eval(&rp, c);
            mle_bind256(&mut v_cur, c);
            mle_bind256(&mut g, c);
        }
        let w = v_cur[0];
        debug_assert_eq!(w.mul(g[0]), claim, "terminal identity (prover)");
        crate::commit::batch_rmark("lig:open-exit");

        self.top = Some(e0);
        LigeritoProof {
            roots,
            rows: rows_out,
            paths: paths_out,
            rounds,
            terminal,
            w,
        }
    }
}

/// Component split of an F256-valued folded vector into the committed F128
/// pair table (interleaved at the lowest bit: W[2j] = lo(V[j]),
/// W[2j+1] = hi(V[j)]). `pair_split` layout: the pair selector is the NEW
/// lowest variable, so chopping W as (mu, nu + 1) puts each pair's two
/// entries in adjacent columns of the same row — matching the paired
/// enforced-term fold in the verifier.
pub fn split_table(v: &[F256]) -> Vec<K> {
    let mut out = Vec::with_capacity(2 * v.len());
    for c in v {
        out.push(c.lo);
        out.push(c.hi);
    }
    out
}

/// Verifier: recomputes every challenge in the prover's order, checks Merkle
/// paths per level, the sum-check state machine, and the terminal identity.
pub fn verify(
    params: &LigeritoParams,
    cm: &[u8; 32],
    r: &[F256],
    v: F256,
    proof: &LigeritoProof,
    tr: &mut Transcript,
) -> bool {
    verify_core(params, cm, r, v, proof, tr, None, OracleScope::Standalone)
}

/// Audit the native authenticated openings from this SAME verification core.
/// Returns no log for a rejected proof. A finite log is not a full row oracle
/// unless its coverage is complete; it does not establish prefix knowledge.
pub fn verify_and_record(
    params: &LigeritoParams,
    cm: &[u8; 32],
    r: &[F256],
    v: F256,
    proof: &LigeritoProof,
    tr: &mut Transcript,
) -> Option<VerifiedOracleLog> {
    let mut log = VerifiedOracleLog::new();
    verify_core(params, cm, r, v, proof, tr, Some(&mut log), OracleScope::Standalone).then_some(log)
}

pub(crate) fn verify_core(
    params: &LigeritoParams,
    cm: &[u8; 32],
    r: &[F256],
    v: F256,
    proof: &LigeritoProof,
    tr: &mut Transcript,
    mut log: Option<&mut VerifiedOracleLog>,
    scope: OracleScope,
) -> bool {
    if params.validate().is_err() {
        return false;
    }
    let dims = &params.dims;
    let (mu0, nu0) = dims[0];
    let n = (mu0 + nu0) as usize;
    if r.len() != n {
        return false;
    }
    let rr = params.r_levels();
    let terminal_mu = dims[rr].0 as usize;
    if proof.roots.len() != rr
        || proof.rows.len() != rr + 1
        || proof.paths.len() != rr + 1
        || proof.rounds.len() != mu0 as usize
        || proof.terminal.len() != 1usize << terminal_mu
    {
        return false;
    }

    // Level 0.
    if rr >= 1 {
        tr.absorb_bytes(dom::PCS, &proof.roots[0]);
    } else {
        tr.absorb_bytes(dom::PCS, b"LIGERITO-TERMINAL-V1");
        absorb_f256s(tr, dom::PCS, &proof.terminal);
    }
    let s0 = query_count(params, 0);
    let q0 = match sample_queries_capped(tr, codeword_rows(params, 0), s0) {
        Some(q) => q,
        None => return false,
    };
    crate::prof::mark(&format!("lig0:queries s={s0}"));
    if proof.rows[0].len() != s0 || proof.paths[0].len() != s0 {
        return false;
    }
    for (t, &q) in q0.iter().enumerate() {
        let rb = rows_to_bytes(&proof.rows[0][t]);
        if rb.len() != matrix_cols(params, 0) * 16 {
            return false;
        }
        tr.absorb_bytes(dom::PCS, &rb);
        if !verify_row(cm, q, &rb, &proof.paths[0][t]) {
            return false;
        }
    }
    if let Some(log) = log.as_deref_mut() {
        if !log.record(scope.clone(), params, 0, *cm, &r[..nu0 as usize],
            &q0, &proof.rows[0], &proof.paths[0]) { return false; }
    }
    crate::prof::mark("lig0:absorb+merkle");
    let alpha0 = tr.challenge_field256(dom::PCS);
    let lambda = tr.challenge_field256(dom::PCS);

    // The verifier's g-table is held IMPLICITLY: the eq part folds in
    // closed form (eq_points256 at the challenge point) and each level's
    // Lagrange addition is a sum of at most `queries` rational rows
    // g(k,x)*w^{-1}/(x+p_b) combined into ONE numerator/denominator pair of
    // degree <= S and evaluated on the level's subspace by the additive
    // FFT (see `lag_level_sum`). The materialized reference (O(S*2^mu)
    // tables) is `g_terminal_materialized`, pinned equal by
    // `g_closed_form_matches_materialized`.
    let mut lag_levels: Vec<LagLevel> = Vec::with_capacity(rr + 1);
    let xs0: Vec<K> = q0
        .iter()
        .map(|&q| tower::point(mu0 + params.log_inv_rate, q as u64))
        .collect();
    lag_levels.push(LagLevel {
        k: mu0 as usize,
        m: 0,
        alpha: alpha0,
        weight: F256::ONE,
        xs: xs0,
        qs: q0.iter().map(|&q| q as u64).collect(),
        basis: params.basis,
    });
    let eqfold = eq_table256(&r[..nu0 as usize]);
    let enforced0 = enforced_from_rows(&proof.rows[0], &eqfold, alpha0);
    let mut claim = lambda.mul(v).add(enforced0);
    crate::prof::mark("lig0:enforced+eqfold");

    let mut round_idx = 0usize;
    let mut challenges: Vec<F256> = Vec::new();
    for i in 1..=rr {
        let (mui, nui) = dims[i];
        for _ in 0..nui {
            let rp = proof.rounds[round_idx];
            round_idx += 1;
            if rp[0].add(rp[1]) != claim {
                return false;
            }
            absorb_f256s(tr, dom::PCS, &rp);
            let c = tr.challenge_field256(dom::PCS);
            challenges.push(c);
            claim = round_eval(&rp, c);
        }

        if i < rr {
            tr.absorb_bytes(dom::PCS, &proof.roots[i]);
        } else {
            tr.absorb_bytes(dom::PCS, b"LIGERITO-TERMINAL-V1");
            absorb_f256s(tr, dom::PCS, &proof.terminal);
        }
        let em_rows = codeword_rows(params, i);
        let si = query_count(params, i);
        let qi = match sample_queries_capped(tr, em_rows, si) {
            Some(q) => q,
            None => return false,
        };
        if proof.rows[i].len() != si
            || proof.paths[i].len() != si
            || proof.rows[i]
                .iter()
                .any(|row| row.len() != matrix_cols(params, i))
        {
            return false;
        }
        // E_i's root: level 1 opened against cm_1 = proof.roots[0]; level i
        // against proof.roots[i-1].
        let root = &proof.roots[i - 1];
        crate::prof::mark(&format!("lig{i}:rounds+queries s={si}"));
        for (t, &q) in qi.iter().enumerate() {
            let rb = rows_to_bytes(&proof.rows[i][t]);
            tr.absorb_bytes(dom::PCS, &rb);
            if !verify_row(root, q, &rb, &proof.paths[i][t]) {
                return false;
            }
        }
        if let Some(log) = log.as_deref_mut() {
            if !log.record(scope.clone(), params, i, *root,
                &challenges[challenges.len() - nui as usize..], &qi, &proof.rows[i], &proof.paths[i]) {
                return false;
            }
        }
        crate::prof::mark(&format!("lig{i}:absorb+merkle"));
        let alpha = tr.challenge_field256(dom::PCS);
        let beta = tr.challenge_field256(dom::PCS);
        let rsi = eq_table256(&challenges[challenges.len() - nui as usize..]);
        let enforced = enforced_from_rows_paired(&proof.rows[i], &rsi, alpha);
        crate::prof::mark(&format!("lig{i}:enforced+eqfold"));
        let xs: Vec<K> = qi
            .iter()
            .map(|&q| tower::point(mui + params.log_inv_rate, q as u64))
            .collect();
        // This level's Lagrange rows attach to the table AFTER this level's
        // nu_i binds: k = mu_i remaining variables, m = binds consumed.
        lag_levels.push(LagLevel {
            k: mui as usize,
            m: challenges.len(),
            alpha,
            weight: beta,
            xs,
            qs: qi.iter().map(|&q| q as u64).collect(),
            basis: params.basis,
        });
        claim = claim.add(beta.mul(enforced));
    }

    // Final rounds.
    while round_idx < proof.rounds.len() {
        let rp = proof.rounds[round_idx];
        round_idx += 1;
        if rp[0].add(rp[1]) != claim {
            return false;
        }
        absorb_f256s(tr, dom::PCS, &rp);
        let c = tr.challenge_field256(dom::PCS);
        challenges.push(c);
        claim = round_eval(&rp, c);
    }
    // Terminal: w * g == last round value at the last challenge, with the
    // verifier's g evaluated in closed form (no materialized 2^mu0 table).
    crate::prof::mark("lig:finalrounds");
    let mut g_final = lambda.mul(eq_points256(&r[nu0 as usize..], &challenges));
    for lvl in &lag_levels {
        g_final = g_final.add(lag_level_sum(lvl, &challenges[lvl.m..]));
        crate::prof::mark(&format!("lig:lag_sum k={}", lvl.k));
    }
    let mut terminal = proof.terminal.clone();
    let terminal_value = fold_slice(&mut terminal, &challenges[mu0 as usize - terminal_mu..]);
    proof.w == terminal_value && terminal_value.mul(g_final) == claim
}

/// Montgomery batch inversion: inv[i] = vals[i]^{-1} for every i, one field
/// inversion total. Big tables run chunk-parallel over disjoint slices:
/// inv[b] = (chunks before b's chunk) * local_prefix(b) * local_suffix(b+1..)
/// * total^{-1} * (chunks after) — the sequential pass's
/// prefix_global(b) * suffix_global(b+1..) * total^{-1} regrouped, the same
/// field elements for any thread/chunk count (products are associative,
/// inverses unique).
pub(crate) fn batch_invert(vals: &[K]) -> Vec<K> {
    let n = vals.len();
    let mut out = vec![K::ZERO; n];
    let threads = if n >= (1 << 15) {
        crate::commit::worker_count_pub(n)
    } else {
        1
    };
    if threads <= 1 {
        let mut prods = vec![K::ONE; n];
        let mut run = K::ONE;
        for (p, &v) in prods.iter_mut().zip(vals.iter()) {
            *p = run;
            run = run.mul(v);
        }
        let mut runinv = run.inv();
        for b in (0..n).rev() {
            out[b] = prods[b].mul(runinv);
            runinv = runinv.mul(vals[b]);
        }
        return out;
    }
    let chunk = n.div_ceil(threads);
    let nchunks = n.div_ceil(chunk);
    let mut totals = vec![K::ONE; nchunks];
    {
        let totals = &mut totals[..];
        std::thread::scope(|sc| {
            for (t_slot, v) in totals.iter_mut().zip(vals.chunks(chunk)) {
                sc.spawn(move || {
                    let mut acc = K::ONE;
                    for &x in v {
                        acc = acc.mul(x);
                    }
                    *t_slot = acc;
                });
            }
        });
    }
    let mut grand = totals[0];
    for &t in totals.iter().skip(1) {
        grand = grand.mul(t);
    }
    let mut runinv = grand.inv();
    let mut chunk_inv = vec![K::ONE; nchunks];
    for c in (0..nchunks).rev() {
        chunk_inv[c] = runinv;
        runinv = runinv.mul(totals[c]);
    }
    let mut chunk_pre = vec![K::ONE; nchunks];
    let mut pre = K::ONE;
    for c in 0..nchunks {
        chunk_pre[c] = pre;
        pre = pre.mul(totals[c]);
    }
    std::thread::scope(|sc| {
        for (c, (v, o)) in vals.chunks(chunk).zip(out.chunks_mut(chunk)).enumerate() {
            let ci = chunk_inv[c];
            let cp = chunk_pre[c];
            sc.spawn(move || {
                let mut prods = vec![K::ONE; v.len()];
                let mut run = K::ONE;
                for (p, &x) in prods.iter_mut().zip(v.iter()) {
                    *p = run;
                    run = run.mul(x);
                }
                let mut rinv = ci;
                for b in (0..v.len()).rev() {
                    o[b] = cp.mul(prods[b]).mul(rinv);
                    rinv = rinv.mul(v[b]);
                }
            });
        }
    });
    out
}

/// In-place MLE fold of `t` at `point` (variable 0 first), the slice form
/// of `mpoly::mle_bind_all256`: identical entries and order, halving each
/// round, returning the surviving head. Used per contiguous block (see
/// `lag_level_sum`); block folds compose into the full-table fold.
fn fold_slice(t: &mut [F256], point: &[F256]) -> F256 {
    let mut len = t.len();
    for &r in point {
        let half = len / 2;
        for i in 0..half {
            let a = t[2 * i];
            let b = t[2 * i + 1];
            t[i] = a.add(r.mul(a.add(b)));
        }
        len = half;
    }
    t[0]
}

/// [verify-time] Fused rational eq-fold of `lag_level_sum`'s big levels
/// (k >= 15): sum over b in V_k of eq(bits(b), c) * N(p_b)/G(p_b), with
/// N = (n_lo, n_hi) the F256-split numerator and G the pole product, all
/// of degree <= s. Splits V_k = (high) x V_local (local = min(8, k)); per
/// coset gamma the polynomials are Taylor-shifted by gamma, evaluated on
/// V_local by the additive FFT, batch-inverted, and dotted against the
/// SAME eq_lo table, then weighted by eq_hi[gamma]. Every term
/// eq(b,c)*Psi(p_b) is bit-identical to the materialize-and-fold path
/// (field arithmetic is exact; addition commutes), so the returned F256 is
/// too — pinned by `lag_fused_matches_materialized` — while the peak
/// memory drops from ~4*2^k K-tables to O(clen) per thread.
fn lag_rational_eq_fold(g_poly: &[K], n_lo: &[K], n_hi: &[K], k: usize, c: &[F256]) -> F256 {
    debug_assert_eq!(c.len(), k);
    let s1 = g_poly.len();
    let clen = s1.next_power_of_two().max(2);
    debug_assert!(n_lo.len() == s1 - 1 && n_hi.len() == s1 - 1);
    let local = 8.min(k);
    let hi = k - local;
    let pad = |p: &[K]| -> Vec<K> {
        let mut v = vec![K::ZERO; clen];
        v[..p.len().min(clen)].copy_from_slice(&p[..p.len().min(clen)]);
        v
    };
    // Flat triple [N_lo | N_hi | G] — the interleaved kernel's layout; G
    // lands in o2/vg so the post-step inverts it in place.
    let mut base = vec![K::ZERO; 3 * clen];
    base[..clen].copy_from_slice(&pad(n_lo));
    base[clen..2 * clen].copy_from_slice(&pad(n_hi));
    base[2 * clen..3 * clen].copy_from_slice(&pad(g_poly));
    let eq_lo: Vec<F256> = eq_table256(&c[..local]);
    let eq_hi: Vec<F256> = eq_table256(&c[local..]);
    let cosets = 1usize << hi;
    // [verify-time] Coset offsets precomputed once (shared read-only):
    // gamma_i = XOR of tau(local + j) over set bits j of i.
    let gammas: Vec<K> = (0..cosets)
        .map(|i| {
            let mut g = K::ZERO;
            for j in 0..hi {
                if (i >> j) & 1 == 1 {
                    g = g + tower::tau((local + j) as u32);
                }
            }
            g
        })
        .collect();
    let threads = crate::commit::worker_count_pub(cosets).min(cosets).max(1);
    // [verify-scale] DYNAMIC coset cursor instead of static equal chunks:
    // under host contention the fleet starves later threads (measured
    // per-thread eval gradient 32->79 ms for equal 683-coset chunks) and
    // the wall is gated by the most-starved thread; work-stealing by
    // atomic index makes the wall track the AVERAGE thread (~2x on the
    // measured gradient). The result is unchanged: each coset's
    // contribution is folded by XOR-accumulation, which is order-free in
    // char 2, and the per-thread partials still sum in fixed thread order.
    let cursor = std::sync::atomic::AtomicUsize::new(0);
    let mut totals = vec![F256::ZERO; threads];
    std::thread::scope(|sc| {
        for (w, tot) in totals.iter_mut().enumerate() {
            if w > 0 && w >= cosets {
                // more workers than cosets: the extra threads exit at once
                continue;
            }
            let eq_lo = &eq_lo[..];
            let eq_hi = &eq_hi[..];
            let base = &base[..];
            let gammas = &gammas[..];
            let cursor = &cursor;
            sc.spawn(move || {
                // per-thread buffers: the triple work buffer, its shift
                // staging, three leaf outputs, invert scratch — sized to
                // stay L2-resident (the fused kernel's whole point: no
                // 2^k-sized tables, tight working set).
                let olen = 1usize << local;
                let d = clen.trailing_zeros() as usize;
                let escr = (2 * (local - d) + 6) * 3 * clen;
                let mut vl = vec![K::ZERO; olen];
                let mut vh = vec![K::ZERO; olen];
                let mut vg = vec![K::ZERO; olen];
                let mut scr = vec![K::ZERO; escr];
                let mut ginv = vec![K::ZERO; olen];
                let mut iprods = vec![K::ZERO; olen];
                let timing = std::env::var("MAGNETAR_TIMING").is_ok();
                let mut acc = F256::ZERO;
                let mut t_eval = 0u64;
                let mut t_post = 0u64;
                let mut ncos = 0u64;
                loop {
                    let gamma_idx = cursor.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if gamma_idx >= cosets {
                        break;
                    }
                    let t1 = std::time::Instant::now();
                    crate::rs::eval3_into(
                        base,
                        local as u32,
                        gammas[gamma_idx],
                        &mut vl,
                        &mut vh,
                        &mut vg,
                        &mut scr,
                    );
                    let t2 = std::time::Instant::now();
                    ginv.copy_from_slice(&vg);
                    invert_slice(&mut ginv, &mut iprods);
                    // [verify-scale] Four independent dot accumulators:
                    // the single-chain form serializes on F256-mul latency
                    // (~10.5 ns chained vs ~4.9 ns independent per K-mul
                    // on the fleet silicon); char-2 addition commutes, so
                    // the partial sums fold to the SAME total (pinned by
                    // the lag_fused exactness tests).
                    let mut d0 = F256::ZERO;
                    let mut d1 = F256::ZERO;
                    let mut d2 = F256::ZERO;
                    let mut d3 = F256::ZERO;
                    let mut v = 0usize;
                    while v + 4 <= olen {
                        let t0f = F256 {
                            lo: vl[v].mul(ginv[v]),
                            hi: vh[v].mul(ginv[v]),
                        };
                        let t1f = F256 {
                            lo: vl[v + 1].mul(ginv[v + 1]),
                            hi: vh[v + 1].mul(ginv[v + 1]),
                        };
                        let t2f = F256 {
                            lo: vl[v + 2].mul(ginv[v + 2]),
                            hi: vh[v + 2].mul(ginv[v + 2]),
                        };
                        let t3f = F256 {
                            lo: vl[v + 3].mul(ginv[v + 3]),
                            hi: vh[v + 3].mul(ginv[v + 3]),
                        };
                        d0 = d0.add(eq_lo[v].mul(t0f));
                        d1 = d1.add(eq_lo[v + 1].mul(t1f));
                        d2 = d2.add(eq_lo[v + 2].mul(t2f));
                        d3 = d3.add(eq_lo[v + 3].mul(t3f));
                        v += 4;
                    }
                    let mut dot = d0.add(d1).add(d2).add(d3);
                    while v < olen {
                        let t = F256 {
                            lo: vl[v].mul(ginv[v]),
                            hi: vh[v].mul(ginv[v]),
                        };
                        dot = dot.add(eq_lo[v].mul(t));
                        v += 1;
                    }
                    acc = acc.add(eq_hi[gamma_idx].mul(dot));
                    let t3 = std::time::Instant::now();
                    t_eval += (t2 - t1).as_nanos() as u64;
                    t_post += (t3 - t2).as_nanos() as u64;
                    ncos += 1;
                }
                if timing && ncos > 0 {
                    eprintln!(
                        "[lag-fused] cosets {ncos} eval {} ms post {} ms",
                        t_eval / 1_000_000,
                        t_post / 1_000_000,
                    );
                }
                *tot = acc;
            });
        }
    });
    let mut out = F256::ZERO;
    for t in &totals {
        out = out.add(*t);
    }
    out
}

/// In-place batch inversion of a slice (Montgomery trick, one field
/// inversion): chunked-serial form of `batch_invert` for cache-resident
/// per-coset buffers. [verify-scale] The classic two-pass Montgomery
/// structure chains 2n DEPENDENT multiplications (prefix products), which
/// on the fleet silicon runs at the ~10.5 ns dependent-mul latency
/// (~5 us of pure serial latency at olen=256); splitting the slice into
/// CHUNKS independent Montgomery groups (chunk-total products chained
/// separately, 3-4 extra dependent muls) hides (CHUNKS-1)/CHUNKS of that
/// latency behind independent chains. Inverses are unique, so the output
/// is bit-identical for any chunk count. `scratch` is at least as long as
/// `vals`.
pub(crate) fn invert_slice(vals: &mut [K], scratch: &mut [K]) {
    const CHUNKS: usize = 4;
    let n = vals.len();
    let prods = &mut scratch[..n];
    // Forward pass: per-chunk prefix products into `prods`, chunk totals
    // chained in `totals` (the only dependent chain across chunks).
    let mut totals = [K::ONE; CHUNKS];
    let mut chunk = n / CHUNKS; // last chunk absorbs the remainder
    if chunk == 0 {
        chunk = n;
    }
    let mut start = 0usize;
    for c in 0..CHUNKS {
        let end = if c + 1 == CHUNKS {
            n
        } else {
            ((c + 1) * chunk).min(n)
        };
        if start >= end {
            break;
        }
        let mut run = K::ONE;
        for i in start..end {
            prods[i] = run;
            run = run.mul(vals[i]);
        }
        totals[c] = run;
        start = end;
    }
    // Chunk offsets: the Montgomery walk of chunk c (local prefixes L_i,
    // start value R) produces L_i * R * prod_{k>i in chunk} v_k = v_i^{-1}
    // iff R = (prod_{k in chunk} v_k)^{-1} = T_c^{-1} — the LOCAL total's
    // inverse alone. Computed from ONE global inversion as
    // chunk_inv[c] = grand^{-1} * pre[c] * suf[c] with pre/suf the
    // strict prefix/suffix products of the chunk totals (grand^{-1}·pre·suf
    // = (T_c·pre·suf)^{-1}·pre·suf = T_c^{-1}, since grand = T_c·pre·suf).
    let mut pre = [K::ONE; CHUNKS];
    let mut suf = [K::ONE; CHUNKS];
    for c in 1..CHUNKS {
        pre[c] = pre[c - 1].mul(totals[c - 1]);
    }
    for c in (0..CHUNKS - 1).rev() {
        suf[c] = suf[c + 1].mul(totals[c + 1]);
    }
    let mut grand = K::ONE;
    for c in 0..CHUNKS {
        grand = grand.mul(totals[c]);
    }
    let grand_inv = grand.inv();
    let mut chunk_inv = [K::ONE; CHUNKS];
    for c in 0..CHUNKS {
        chunk_inv[c] = grand_inv.mul(pre[c]).mul(suf[c]);
    }
    // Backward pass: per-chunk Montgomery walk (independent per chunk).
    let mut start = 0usize;
    for c in 0..CHUNKS {
        let end = if c + 1 == CHUNKS {
            n
        } else {
            ((c + 1) * chunk).min(n)
        };
        if start >= end {
            break;
        }
        let mut rinv = chunk_inv[c];
        for i in (start..end).rev() {
            let old = vals[i];
            vals[i] = prods[i].mul(rinv);
            rinv = rinv.mul(old);
        }
        start = end;
    }
}

/// One level's pending Lagrange addition (see `verify`).
struct LagLevel {
    /// log-len of the g-table at insertion (rows live on V_k).
    k: usize,
    /// Number of binds consumed before insertion; the added rows see the
    /// challenges `[m..mu0)` in bind order.
    m: usize,
    alpha: F256,
    /// beta_i at levels >= 1, ONE at level 0.
    weight: F256,
    /// Query points and their indices (delta detection).
    xs: Vec<K>,
    qs: Vec<u64>,
    /// Message basis of the level's commitment (route A): picks the dual
    /// row family the level's rows come from.
    basis: PcsBasis,
}

/// [route A] The level's contribution to the terminal g on the TENSOR
/// basis: sum_t weight*alpha^t * MLE(L_{x_t})(c) with the rank-1 dual row
/// L_x(b) = prod_{i in bits(b)} g_i(x). The eq-weighted MLE of a rank-1
/// family factors per variable,
///     sum_b eq(b,c) prod_{i in bits(b)} u_i = prod_i [(1+c_i) + c_i u_i],
/// so the whole level is S products of k two-term factors — O(S*k)
/// field ops, replacing the Theta(2^k) rational fold of the Lagrange
/// basis (whose rows are provably NOT rank-1:
/// `lag_obstruction_our_rows_are_not_rank1`). The u_i = g_i(x) chain is
/// one Frobenius square + one mul per level (u_0 = x,
/// u_{i+1} = u_i^2 + sks_i*u_i). Queries inside V_k need NO special
/// case: unlike the Lagrange row (a delta with a pole in the rational
/// form), the tensor row at x in V_k is an ordinary rank-1 family
/// (g_i(x) = 0 zeroes some factors), and the SAME product formula
/// computes its MLE — the rank-1 identity holds for every x.
/// Pinned against the materialized reference by
/// `g_closed_form_matches_materialized` (tensor trials).
fn lag_level_sum_tensor(lvl: &LagLevel, c: &[F256]) -> F256 {
    debug_assert_eq!(c.len(), lvl.k);
    let k = lvl.k;
    let sks = crate::rs::sks_consts();
    let one = F256::ONE;
    let mut apow = lvl.weight;
    let mut acc = F256::ZERO;
    for &x in &lvl.xs {
        // u-chain: u_i = g_i(x) for i = 0..k-1 (factor i consumes u_i
        // BEFORE the step to g_{i+1}).
        let mut u = x;
        let mut term = one;
        for i in 0..k {
            let t = F256::from_k(u);
            term = term.mul(one.add(c[i]).add(t.mul(c[i])));
            u = u.square().add(sks[i].mul(u));
        }
        acc = acc.add(apow.mul(term));
        apow = apow.mul(lvl.alpha);
    }
    acc
}

/// The level's contribution to the terminal g: sum_t weight*alpha^t *
/// MLE(L_{x_t})(c), where L_x is the level's Lagrange row over V_k and c
/// the challenges bound after insertion (bind order = cube variable order).
///
/// Dispatch on the level's basis: Tensor takes the factored product form
/// (`lag_level_sum_tensor`); Lagrange keeps the rational-fold machinery
/// below (the preprocess bit-table commitments).
fn lag_level_sum(lvl: &LagLevel, c: &[F256]) -> F256 {
    match lvl.basis {
        PcsBasis::Tensor => lag_level_sum_tensor(lvl, c),
        PcsBasis::Lagrange => lag_level_sum_lagrange(lvl, c),
    }
}

/// Non-delta rows (x outside V_k) are combined into the single rational
/// Psi(y) = sum_t a_t/(x_t + y) with a_t = weight_t * g_k(x_t) * w_k^{-1},
/// written as N(y)/G(y) of degree <= S, evaluated on V_k by the additive
/// FFT (O(2^k * k) K-ops) and summed against the eq table at c. Delta rows
/// (x = p_b0 in V_k, i.e. q < 2^k) contribute eq(bits(b0), c) directly.
fn lag_level_sum_lagrange(lvl: &LagLevel, c: &[F256]) -> F256 {
    debug_assert_eq!(c.len(), lvl.k);
    let mut acc = F256::ZERO;
    let mut poles: Vec<K> = Vec::with_capacity(lvl.xs.len());
    let mut a_lo: Vec<K> = Vec::with_capacity(lvl.xs.len());
    let mut a_hi: Vec<K> = Vec::with_capacity(lvl.xs.len());
    let winv = tower::w_const(lvl.k as u32).inv();
    let mut apow = lvl.weight;
    for (&x, &q) in lvl.xs.iter().zip(lvl.qs.iter()) {
        if (q >> lvl.k) == 0 {
            // delta row e_{b0}: its MLE at c is eq(bits(b0), c).
            let bits: Vec<F256> = (0..lvl.k)
                .map(|i| {
                    if (q >> i) & 1 == 1 {
                        F256::ONE
                    } else {
                        F256::ZERO
                    }
                })
                .collect();
            acc = acc.add(apow.mul(eq_points256(&bits, c)));
        } else {
            let cx = tower::g_eval(lvl.k as u32, x).mul(winv);
            poles.push(x);
            a_lo.push(apow.lo.mul(cx));
            a_hi.push(apow.hi.mul(cx));
        }
        apow = apow.mul(lvl.alpha);
    }
    if poles.is_empty() {
        return acc;
    }
    // G(y) = prod_t (y + x_t), coefficient form (ascending powers).
    let s = poles.len();
    let mut g_poly = vec![K::ZERO; s + 1];
    g_poly[0] = K::ONE;
    for (j, &x) in poles.iter().enumerate() {
        // g *= (y + x): shift up by one, add x * g.
        for i in (1..=j + 1).rev() {
            g_poly[i] = g_poly[i - 1].add(x.mul(g_poly[i]));
        }
        g_poly[0] = x.mul(g_poly[0]);
    }
    // N(y) = sum_t a_t * G(y)/(y + x_t) via synthetic division per pole.
    let build_numer = |a: &[K]| -> Vec<K> {
        let mut n = vec![K::ZERO; s];
        for (t, &x) in poles.iter().enumerate() {
            // Q = G / (y + x): Q_{s-1} = G_s; Q_{j-1} = G_j + x*Q_j.
            let mut q = vec![K::ZERO; s];
            q[s - 1] = g_poly[s];
            for j in (1..s).rev() {
                q[j - 1] = g_poly[j].add(x.mul(q[j]));
            }
            for (nj, &qj) in n.iter_mut().zip(q.iter()) {
                *nj = nj.add(a[t].mul(qj));
            }
        }
        n
    };
    let n_lo = build_numer(&a_lo);
    let n_hi = build_numer(&a_hi);
    crate::prof::mark(&format!("lag{}:polys s={s}", lvl.k));
    // [verify-time] Big levels take the fused-coset kernel: identical field
    // result (each term eq(b,c)*Psi(p_b) is the same field element; sums
    // and products are exact in K), computed coset-by-coset in
    // cache-resident buffers instead of materializing three 2^k K-tables
    // plus a 2^k F256 psi table and folding them (the memory-bandwidth
    // whale at mu_0 = 19..21).
    if lvl.k >= 15 {
        let out = lag_rational_eq_fold(&g_poly, &n_lo, &n_hi, lvl.k, c);
        crate::prof::mark(&format!("lag{}:fused", lvl.k));
        return acc.add(out);
    }
    // Evaluate N_lo, N_hi, G on V_k: additive FFT when the coefficient
    // vector fits the domain, per-point Horner otherwise (tiny k edge).
    // The three evaluations are independent pure functions — run them on
    // their own threads (identical results for any thread count).
    let pts = crate::rs::pts_cached(lvl.k as u32);
    let clen = (s + 1).next_power_of_two().max(2);
    let (nlo_vals, nhi_vals, g_vals): (Vec<K>, Vec<K>, Vec<K>);
    if clen <= (1usize << lvl.k) {
        let pad = |p: &[K]| -> Vec<K> {
            let mut v = vec![K::ZERO; clen];
            v[..p.len()].copy_from_slice(p);
            v
        };
        let gp = pad(&g_poly);
        let lp = pad(&n_lo);
        let hp = pad(&n_hi);
        let dom = lvl.k as u32;
        // Big domains parallelize INSIDE each FFT (coset leaves over
        // disjoint output slices) — run the three sequentially so the
        // pools do not stack; small domains keep the 3-way spawn (the
        // inner eval stays single-threaded either way). Identical values
        // for any thread count.
        if crate::rs::eval_subspace_threads(clen, dom) > 1 {
            g_vals = crate::rs::eval_subspace(&gp, dom);
            nlo_vals = crate::rs::eval_subspace(&lp, dom);
            nhi_vals = crate::rs::eval_subspace(&hp, dom);
        } else {
            let (a, b, c) = std::thread::scope(|sc| {
                let hg = sc.spawn(|| crate::rs::eval_subspace(&gp, dom));
                let hl = sc.spawn(|| crate::rs::eval_subspace(&lp, dom));
                let hh = sc.spawn(|| crate::rs::eval_subspace(&hp, dom));
                (
                    hg.join().expect("fft G"),
                    hl.join().expect("fft Nlo"),
                    hh.join().expect("fft Nhi"),
                )
            });
            (nlo_vals, nhi_vals, g_vals) = (b, c, a);
        }
    } else {
        let horner = |p: &[K], x: K| -> K {
            let mut acc = K::ZERO;
            for &c in p.iter().rev() {
                acc = acc.mul(x).add(c);
            }
            acc
        };
        g_vals = pts.iter().map(|&p| horner(&g_poly, p)).collect();
        nlo_vals = pts.iter().map(|&p| horner(&n_lo, p)).collect();
        nhi_vals = pts.iter().map(|&p| horner(&n_hi, p)).collect();
    }
    // Batch-invert the G values (Montgomery trick), chunk-parallel over
    // disjoint slices for big tables (see `batch_invert`).
    crate::prof::mark(&format!("lag{}:ffts clen={clen}", lvl.k));
    let n = g_vals.len();
    let ginv = batch_invert(&g_vals);
    // Sum eq(b, c) * Psi(p_b) over the level's cube: build Psi as one F256
    // table (lo | hi) and FOLD it at c (2^k F256 muls total) — cheaper than
    // an explicit eq table plus per-entry products, and identical by the
    // MLE definition. Build + wide fold rounds are chunk-parallel over
    // disjoint entries (XOR/add commute — identical for any thread count).
    let mut psi: Vec<F256> = vec![F256::ZERO; n];
    {
        let len = psi.len();
        let threads = if len >= (1 << 15) {
            crate::commit::worker_count_pub(len)
        } else {
            1
        };
        if threads <= 1 {
            for b in 0..len {
                psi[b] = F256 {
                    lo: nlo_vals[b].mul(ginv[b]),
                    hi: nhi_vals[b].mul(ginv[b]),
                };
            }
        } else {
            let chunk = len.div_ceil(threads);
            let psi_chunks: Vec<&mut [F256]> = psi.chunks_mut(chunk).collect();
            std::thread::scope(|sc| {
                for (psi_c, (nlo_c, (nhi_c, gi_c))) in psi_chunks.into_iter().zip(
                    nlo_vals
                        .chunks(chunk)
                        .zip(nhi_vals.chunks(chunk).zip(ginv.chunks(chunk))),
                ) {
                    sc.spawn(move || {
                        for b in 0..psi_c.len() {
                            psi_c[b] = F256 {
                                lo: nlo_c[b].mul(gi_c[b]),
                                hi: nhi_c[b].mul(gi_c[b]),
                            };
                        }
                    });
                }
            });
        }
    }
    // Fold at the challenges: mle_bind256 pairs CONSECUTIVE entries
    // (variable 0 first). The fold COMPOSES over contiguous blocks: a block
    // of 2^m consecutive entries shares its high m index bits, so folding
    // the block at c[..m] (its low variables) and then folding the 2^m
    // block heads at c[m..] yields exactly the sequential full-table fold —
    // block folds are independent, so big tables fold chunk-parallel with
    // no barriers (identical values for any block count).
    crate::prof::mark(&format!("lag{}:invert+psi", lvl.k));
    let blocks = if n >= (1 << 15) {
        crate::commit::worker_count_pub(n)
            .next_power_of_two()
            .min(n / 2)
            .max(1)
    } else {
        1
    };
    if blocks > 1 && n % blocks == 0 {
        let m = blocks.trailing_zeros() as usize; // HIGH vars folded over heads
        let low = c.len() - m; // LOW vars folded within each block
        let block_len = n / blocks;
        let mut heads = vec![F256::ZERO; blocks];
        std::thread::scope(|sc| {
            for (h, blk) in heads.iter_mut().zip(psi.chunks_mut(block_len)) {
                let cc = &c[..low];
                sc.spawn(move || {
                    *h = fold_slice(blk, cc);
                });
            }
        });
        mpoly::mle_bind_all256(&mut heads, &c[low..]);
        crate::prof::mark(&format!("lag{}:fold", lvl.k));
        return acc.add(heads[0]);
    }
    mpoly::mle_bind_all256(&mut psi, c);
    crate::prof::mark(&format!("lag{}:fold", lvl.k));
    acc.add(psi[0])
}

fn rows_to_bytes(row: &[K]) -> Vec<u8> {
    let mut out = Vec::with_capacity(row.len() * 16);
    for x in row {
        out.extend_from_slice(&x.canonical_bytes());
    }
    out
}

fn sample_queries_capped(tr: &mut Transcript, n: usize, s: usize) -> Option<Vec<usize>> {
    if s > n {
        return None;
    }
    Some(sample_queries(tr, n, s))
}

#[cfg(test)]
mod query_index_envelope {
    use super::*;

    #[test]
    fn wide_queries_are_distinct_sorted_full_width_and_replayable() {
        for bits in [32, 33, 36] {
            let n = 1usize << bits;
            let mut prover = Transcript::new("query-index-envelope");
            let mut verifier = Transcript::new("query-index-envelope");
            let q = sample_queries(&mut prover, n, 149);
            assert_eq!(q, sample_queries_capped(&mut verifier, n, 149).unwrap());
            assert_eq!(q.len(), 149);
            assert!(q.windows(2).all(|w| w[0] < w[1]));
            assert!(q.iter().all(|&i| i < n));
            assert!(q.iter().any(|&i| i >= n / 2));
            if bits > 32 { assert!(q.iter().any(|&i| i > u32::MAX as usize)); }
            assert_eq!(prover.challenge_field256(dom::PCS), verifier.challenge_field256(dom::PCS));
        }
        assert!(sample_queries_capped(&mut Transcript::new("bad"), 3, 4).is_none());
    }

    #[test]
    fn existing_small_query_stream_and_following_challenges_are_unchanged() {
        for n in [1usize, 128, 512, 1 << 28, u32::MAX as usize] {
            let s = 149.min(n);
            let mut old = Transcript::new("small-query-compatibility");
            let mut current = Transcript::new("small-query-compatibility");
            let mut want = std::collections::BTreeSet::new();
            while want.len() < s { want.insert(old.challenge_u32(dom::PCS, n as u32) as usize); }
            assert_eq!(sample_queries(&mut current, n, s), want.into_iter().collect::<Vec<_>>());
            assert_eq!(old.challenge_field256(dom::PCS), current.challenge_field256(dom::PCS));
        }
    }

    #[test]
    fn malformed_proof_at_every_advertised_shape_returns_false_without_abort() {
        // Only O(log n) storage: the verifier must reject before any large
        // table allocation. Previously the n35/36 index draw aborted here.
        for n in 6..=crate::params::MAX_LOG_LEN {
            let params = crate::params::params_for_log_len(n);
            let rr = params.r_levels();
            let malformed = LigeritoProof {
                roots: vec![[0; 32]; rr],
                rows: vec![Vec::new(); rr + 1],
                paths: vec![Vec::new(); rr + 1],
                rounds: vec![[F256::ZERO; 3]; params.dims[0].0 as usize],
                terminal: Vec::new(),
                w: F256::ZERO,
            };
            assert!(!verify(&params, &[0; 32], &vec![F256::ZERO; n as usize],
                F256::ZERO, &malformed, &mut Transcript::new("malformed-wide-envelope")), "n={n}");
        }
    }
}

impl LigeritoProof {
    /// Canonical byte serialization: roots | rows | paths | rounds | terminal | w.
    /// Rows are K (16B); rounds are 3 F256 (32B each) per round; w is F256.
    pub fn to_bytes(&self, params: &LigeritoParams) -> Vec<u8> {
        let mut out = Vec::new();
        for root in &self.roots {
            out.extend_from_slice(root);
        }
        for level_rows in &self.rows {
            for row in level_rows {
                for x in row {
                    out.extend_from_slice(&x.canonical_bytes());
                }
            }
        }
        for level_paths in &self.paths {
            for paths in level_paths {
                for p in paths {
                    out.extend_from_slice(p);
                }
            }
        }
        for rp in &self.rounds {
            for x in rp {
                out.extend_from_slice(&x.canonical_bytes());
            }
        }
        for x in &self.terminal {
            out.extend_from_slice(&x.canonical_bytes());
        }
        out.extend_from_slice(&self.w.canonical_bytes());
        let _ = params;
        out
    }

    /// Inverse of `to_bytes` (sizes derived from params; level-0 rows have
    /// 2^{nu_0} K-entries, level-i (>= 1) rows have 2^{nu_i + 1}); structural
    /// checks happen in `verify`.
    pub fn from_bytes(bytes: &[u8], params: &LigeritoParams) -> Option<Self> {
        let dims = &params.dims;
        let (mu0, _nu0) = dims[0];
        let rr = params.r_levels();
        let mut off = 0usize;
        let take = |n: usize, off: &mut usize| -> Option<&[u8]> {
            if *off + n > bytes.len() {
                return None;
            }
            let s = &bytes[*off..*off + n];
            *off += n;
            Some(s)
        };
        let mut roots = Vec::with_capacity(rr);
        for _ in 0..rr {
            let b = take(32, &mut off)?;
            let mut r = [0u8; 32];
            r.copy_from_slice(b);
            roots.push(r);
        }
        let mut rows = Vec::with_capacity(rr + 1);
        for i in 0..dims.len() {
            let s = query_count(params, i);
            let cols = matrix_cols(params, i);
            let mut level = Vec::with_capacity(s);
            for _ in 0..s {
                let mut row = Vec::with_capacity(cols);
                for _ in 0..cols {
                    let b = take(16, &mut off)?;
                    row.push(K::from_canonical_bytes(b.try_into().ok()?));
                }
                level.push(row);
            }
            rows.push(level);
        }
        let mut paths = Vec::with_capacity(rr + 1);
        for (i, &(mu, _nu)) in dims.iter().enumerate() {
            let s = query_count(params, i);
            let depth = (mu + params.log_inv_rate) as usize;
            let mut level = Vec::with_capacity(s);
            for _ in 0..s {
                let mut qs = Vec::with_capacity(depth);
                for _ in 0..depth {
                    let b = take(32, &mut off)?;
                    let mut p = [0u8; 32];
                    p.copy_from_slice(b);
                    qs.push(p);
                }
                level.push(qs);
            }
            paths.push(level);
        }
        let mut rounds = Vec::new();
        for _ in 0..mu0 {
            let mut rp = [F256::ZERO; 3];
            for x in rp.iter_mut() {
                let b = take(32, &mut off)?;
                *x = F256::from_canonical_bytes(b.try_into().ok()?);
            }
            rounds.push(rp);
        }
        let terminal_count = 1usize.checked_shl(dims[rr].0)?;
        let terminal_bytes = take(terminal_count.checked_mul(32)?, &mut off)?;
        let terminal = terminal_bytes.chunks_exact(32)
            .map(|b| F256::from_canonical_bytes(b.try_into().unwrap())).collect();
        let wb = take(32, &mut off)?;
        let w = F256::from_canonical_bytes(wb.try_into().ok()?);
        if off != bytes.len() {
            return None;
        }
        Some(LigeritoProof {
            roots,
            rows,
            paths,
            rounds,
            terminal,
            w,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commit::{commit, set_encode_threads};

    /// The chunk-parallel Montgomery inversion must produce exact inverses
    /// on both code paths: a small table (sequential branch) and a 2^15+
    /// table (chunked branch), spot-checked against per-element inversion.
    #[test]
    fn batch_invert_exact_on_both_branches() {
        let mut seed = 0xAB15_0157_9E11_777Eu64;
        for &n in [1usize, 2, 7, 100, 1 << 14, (1 << 15) + 3].iter() {
            let vals: Vec<K> = (0..n).map(|_| rand_k(&mut seed)).collect();
            let invs = batch_invert(&vals);
            for i in (0..n).step_by(1 + n / 64) {
                assert_eq!(invs[i].mul(vals[i]), K::ONE, "n={n} i={i}");
            }
        }
        // zeros are not invertible; every input here is a random nonzero
        // draw with probability 1-2^-128 — a zero would fail the spot check.
    }

    fn splitmix(s: &mut u64) -> u64 {
        *s = s.wrapping_add(0x9E3779B97F4A7C15);
        let z = *s;
        let z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB)
    }

    pub(crate) fn rand_k(s: &mut u64) -> K {
        K(((splitmix(s) as u128) << 64) | splitmix(s) as u128)
    }

    pub(crate) fn rand_f256(s: &mut u64) -> F256 {
        F256 {
            lo: rand_k(s),
            hi: rand_k(s),
        }
    }

    fn dims_for(n: u32) -> Vec<(u32, u32)> {
        // (mu0,nu0)=(N-6,6), then (N-10,4), (N-14,4) as N allows.
        let mut dims = vec![(n - 6, 6u32)];
        if n >= 10 {
            dims.push((n - 10, 4));
        }
        if n >= 14 {
            dims.push((n - 14, 4));
        }
        dims
    }

    fn stmt_transcript(cm: &[u8; 32], r: &[F256], v: F256) -> Transcript {
        let mut tr = Transcript::new("mpcs-ligerito-test");
        tr.absorb_bytes(dom::PCS, cm);
        let mut rb = Vec::new();
        for x in r {
            rb.extend_from_slice(&x.canonical_bytes());
        }
        tr.absorb_bytes(dom::PCS, &rb);
        tr.absorb_field256(dom::PCS, v);
        tr
    }

    fn run_instance(seed: u64, dims: Vec<(u32, u32)>, queries: usize) -> bool {
        let params = LigeritoParams::new(dims, queries);
        let n = (params.dims[0].0 + params.dims[0].1) as usize;
        let mut s = seed;
        let t: Vec<K> = (0..(1usize << n)).map(|_| rand_k(&mut s)).collect();
        let r: Vec<F256> = (0..n).map(|_| rand_f256(&mut s)).collect();
        let v = mle_eval256(&t, &r);
        let (cm, _m) = commit(&t, &params);
        let mut prover = LigeritoProver::new(params.clone(), t);
        let mut tr = stmt_transcript(&cm, &r, v);
        let proof = prover.open(&mut tr, &r, v);
        let mut vtr = stmt_transcript(&cm, &r, v);
        verify(&params, &cm, &r, v, &proof, &mut vtr)
    }

    #[test]
    fn roundtrip_all_sizes() {
        for n in [8u32, 10, 12, 14, 16] {
            let dims = dims_for(n);
            assert!(
                run_instance(0x1000 + n as u64, dims, 24),
                "roundtrip failed at N={n}"
            );
        }
    }

    /// [scale-memory] the STREAMING top encode (virtual matrix, forced via
    /// the test hook) must not change ONE proof byte through the full open,
    /// for any encode thread count.
    #[test]
    fn streaming_open_proof_bytes_identical() {
        let _g = crate::commit::ENCODE_THREADS_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for dims in [
            vec![(6, 6)],
            vec![(8, 6), (4, 4)],
            vec![(9, 6), (5, 4), (1, 4)],
        ] {
            let params = LigeritoParams::new(dims.clone(), 24);
            let n = (params.dims[0].0 + params.dims[0].1) as usize;
            let mut s = 0x5EEDu64;
            let t: Vec<K> = (0..(1usize << n)).map(|_| rand_k(&mut s)).collect();
            let r: Vec<F256> = (0..n).map(|_| rand_f256(&mut s)).collect();
            let v = mle_eval256(&t, &r);
            let (cm, _) = commit(&t, &params);
            let mut mat_ref: Option<Vec<u8>> = None;
            let mut stream_ref: Option<Vec<u8>> = None;
            // Stream ONLY the top matrix (deeper levels' source is their
            // split table, not `self.t`): threshold at half the top codeword.
            let (mu0, nu0) = params.dims[0];
            let top_only_stream = (1usize << nu0) * (8usize << mu0) * 16 / 2;
            for &(threads, streamed) in &[(1usize, false), (1, true), (5, true), (3, false)] {
                set_encode_threads(threads);
                crate::commit::set_stream_cols_max_bytes(if streamed {
                    top_only_stream
                } else {
                    usize::MAX
                });
                let mut p = LigeritoProver::new(params.clone(), t.clone());
                let mut tr = stmt_transcript(&cm, &r, v);
                let b = p.open(&mut tr, &r, v).to_bytes(&params);
                if streamed {
                    let mut vtr = stmt_transcript(&cm, &r, v);
                    let proof = LigeritoProof::from_bytes(&b, &params).unwrap();
                    assert!(
                        verify(&params, &cm, &r, v, &proof, &mut vtr),
                        "streamed proof must verify at dims {dims:?}"
                    );
                    match &mut stream_ref {
                        None => stream_ref = Some(b),
                        Some(prev) => assert_eq!(
                            *prev, b,
                            "streamed bytes differ across thread counts at dims {dims:?}"
                        ),
                    }
                } else {
                    match &mut mat_ref {
                        None => mat_ref = Some(b),
                        Some(prev) => {
                            assert_eq!(*prev, b, "materialized bytes unstable at dims {dims:?}")
                        }
                    }
                }
            }
            assert_eq!(
                mat_ref.take().expect("materialized reference"),
                stream_ref.take().expect("streamed reference"),
                "streamed proof != materialized proof at dims {dims:?}"
            );
        }
        set_encode_threads(0);
        crate::commit::set_stream_cols_max_bytes(0);
    }

    /// Reference g-terminal: the OLD materialized verifier path (eq table +
    /// add_lagrange_terms + per-round binds), kept as the equivalence
    /// reference for the closed-form evaluation in `verify` — on BOTH
    /// bases (route A: the tensor trials pin the factored product form
    /// `lag_level_sum_tensor` against the materialized rank-1 row fold).
    #[test]
    fn g_closed_form_matches_materialized() {
        for trial in 0..60u64 {
            let mut s = 0xE0A5_0000u64 ^ trial.wrapping_mul(7919);
            // schedule shapes incl. multi-level and mu_R = 0 edges
            let dims: Vec<(u32, u32)> = match trial % 4 {
                0 => vec![(6, 6)],
                1 => vec![(8, 6), (4, 4)],
                2 => vec![(9, 6), (5, 4), (1, 4)],
                _ => vec![(5, 6), (0, 5)],
            };
            let basis = if (trial / 4) % 2 == 0 {
                PcsBasis::Lagrange
            } else {
                PcsBasis::Tensor
            };
            let mu0 = dims[0].0 as usize;
            let lambda = rand_f256(&mut s);
            let r_hi: Vec<F256> = (0..mu0).map(|_| rand_f256(&mut s)).collect();
            // challenges: one per bind, mu0 total
            let challenges: Vec<F256> = (0..mu0).map(|_| rand_f256(&mut s)).collect();
            // build the LagLevel list exactly as `verify` does
            let mut levels: Vec<LagLevel> = Vec::new();
            let mut m = 0usize;
            for (i, &(mui, _nui)) in dims.iter().enumerate() {
                let (alpha, weight) = if i == 0 {
                    (rand_f256(&mut s), F256::ONE)
                } else {
                    (rand_f256(&mut s), rand_f256(&mut s))
                };
                // queries: mix of in-subspace (delta) and outside points
                let nq = 3 + (splitmix(&mut s) as usize % 4);
                let qs: Vec<u64> = (0..nq)
                    .map(|_| {
                        let hi = splitmix(&mut s) & 1 == 1;
                        let k = mui as u64;
                        if hi {
                            // outside V_mui (guaranteed by construction below)
                            (1u64 << k) + (splitmix(&mut s) % (1u64 << k.min(30)))
                        } else {
                            splitmix(&mut s) % (1u64 << k.min(30))
                        }
                    })
                    .collect();
                let xs: Vec<K> = qs.iter().map(|&q| tower::point(mui + 2, q)).collect();
                levels.push(LagLevel {
                    k: mui as usize,
                    m,
                    alpha,
                    weight,
                    xs,
                    qs,
                    basis,
                });
                if i + 1 < dims.len() {
                    m += dims[i + 1].1 as usize;
                }
            }
            assert_eq!(m + dims.last().unwrap().0 as usize, mu0);
            // materialized reference
            let mut g = eq_table256(&r_hi);
            for gb in g.iter_mut() {
                *gb = lambda.mul(*gb);
            }
            let mut binds = 0usize;
            for (i, lvl) in levels.iter().enumerate() {
                if i >= 1 {
                    for _ in 0..dims[i].1 {
                        mle_bind256(&mut g, challenges[binds]);
                        binds += 1;
                    }
                }
                add_lagrange_terms(&mut g, &lvl.xs, lvl.alpha, lvl.weight, basis);
            }
            while binds < challenges.len() {
                mle_bind256(&mut g, challenges[binds]);
                binds += 1;
            }
            assert_eq!(g.len(), 1);
            // closed form
            let mut gcf = lambda.mul(eq_points256(&r_hi, &challenges));
            for lvl in &levels {
                gcf = gcf.add(lag_level_sum(lvl, &challenges[lvl.m..]));
            }
            assert_eq!(
                g[0], gcf,
                "terminal g mismatch at trial {trial} (dims {dims:?})"
            );
        }
    }

    /// [verify-scale] The chunked (4-chain) `invert_slice` is exact for
    /// every length — inverses are unique, so this pins the chunk
    /// boundary arithmetic (incl. lengths below/around/above CHUNKS and
    /// the remainder-carrying last chunk).
    #[test]
    fn invert_slice_chunked_exact() {
        let mut s = 0x1A2B_3C4D_5E6F_7081u64;
        for &n in [
            0usize, 1, 2, 3, 4, 5, 7, 8, 63, 64, 65, 254, 255, 256, 257, 1000,
        ]
        .iter()
        {
            let vals: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
            let mut got = vals.clone();
            let mut scratch = vec![K::ZERO; n.max(1)];
            invert_slice(&mut got, &mut scratch);
            for i in 0..n {
                assert_eq!(got[i].mul(vals[i]), K::ONE, "n={n} i={i}");
            }
            // and equals the plain per-element inverse
            for i in 0..n {
                assert_eq!(got[i], vals[i].inv(), "n={n} i={i} vs inv()");
            }
        }
    }

    /// [lagfold-math] The FLAT-VERIFIER identity (why the paper's
    /// Ligerito verifier is O(S*(R+1)*polylog)): for a TENSORABLE row
    /// family — R_x(b) = prod_{i: b_i=1} u_i(x), rank-1 in the cube bits,
    /// which is exactly the paper's subspace-monomial encoder basis
    /// (Ligerito.jl utils.jl `expand_basis`: basis[j] =
    /// prod_{i in bits(j)} s_i(x)) — the eq-weighted domain sum factors
    /// into per-variable two-term dots:
    ///     sum_{b in {0,1}^k} eq(b,c) R_x(b) = prod_i [(1+c_i) + u_i(x)c_i],
    /// O(k) products per pole instead of O(2^k). Pinned against the naive
    /// sum on random instances.
    #[test]
    fn lag_tensor_identity_holds_for_rank1_rows() {
        let mut s = 0x7E11_0D5E_1001u64;
        for k in [3usize, 5, 8] {
            for _ in 0..3 {
                // random rank-1 row family: u_i(x) fixed per variable
                let u: Vec<K> = (0..k).map(|_| rand_k(&mut s)).collect();
                let c: Vec<F256> = (0..k).map(|_| rand_f256(&mut s)).collect();
                // naive: sum_b eq(b,c) * prod_{i in bits(b)} u_i
                let eq = eq_table256(&c);
                let mut naive = F256::ZERO;
                for b in 0..(1usize << k) {
                    let mut r = K::ONE;
                    for i in 0..k {
                        if (b >> i) & 1 == 1 {
                            r = r.mul(u[i]);
                        }
                    }
                    naive = naive.add(eq[b].mul(F256::from_k(r)));
                }
                // product form: prod_i [(1+c_i) + u_i c_i]
                let one = F256::ONE;
                let mut prod = one;
                for i in 0..k {
                    let t = F256::from_k(u[i]);
                    prod = prod.mul(one.add(c[i]).add(t.mul(c[i])));
                }
                assert_eq!(naive, prod, "tensor identity k={k}");
            }
        }
    }

    /// [lagfold-math] THE OBSTRUCTION (why OUR verifier cannot be flat
    /// byte-identically): the committed code's dual rows are the
    /// subspace-Lagrange family L_x(b) = g_k(x)/((x+p_b) W_k) (rs.rs
    /// `lagrange_row`; the values `lag_level_sum` folds). A family on the
    /// cube is a product of per-coordinate factors (rank-1) iff every 2x2
    /// minor R(00)R(11) + R(10)R(01) vanishes. For ours the minor on any
    /// coordinate pair (i,j) is EXACTLY
    ///     g_k(x)^2/W_k^2 * tau_i*tau_j / prod_{d in <tau_i,tau_j>} (x+d)
    /// — tau_0*tau_1 = 1*tau_1 != 0 and x is outside the domain, so the
    /// defect is a provably NONZERO constant multiple for EVERY pole x:
    /// no rank-1 form exists, hence no O(polylog) per-pole MLE, and the
    /// per-level verifier cost for THIS code is Theta(2^k) field
    /// operations (the fused-coset kernel implements exactly that). The
    /// paper's flat verifier pays O(k) only because its encoder commits
    /// the TENSOR basis — different codewords for the same message, so
    /// not byte-identical to ours (byteid would fail).
    #[test]
    fn lag_obstruction_our_rows_are_not_rank1() {
        let mut s = 0x0B57_8C71_0Du64;
        let t0 = tower::tau(0);
        let t1 = tower::tau(1);
        for _ in 0..8 {
            // random pole outside D_2 = V_2 (+ cosets at rate 1/4... take
            // x outside V_4 entirely to be safe for the k=2 family)
            let x = loop {
                let c = rand_k(&mut s);
                if tower::index_of(4, c).is_none() {
                    break c;
                }
            };
            let cx = tower::g_eval(2, x).mul(tower::w_const(2).inv());
            let row = crate::rs::lagrange_row(x, 2);
            // the k=2 family values (cross-check the direct formula)
            let r00 = cx.mul(x.inv());
            assert_eq!(row[0], r00, "direct formula vs lagrange_row");
            let r10 = cx.mul((x + t0).inv());
            let r01 = cx.mul((x + t1).inv());
            let r11 = cx.mul((x + t0 + t1).inv());
            assert_eq!(row[1], r10);
            assert_eq!(row[2], r01);
            assert_eq!(row[3], r11);
            // the 2x2 minor: exact defect identity (never flakes)
            let minor = r00.mul(r11).add(r10.mul(r01));
            let denom = x.mul(x.add(t0)).mul(x.add(t1)).mul(x.add(t0).add(t1));
            let want = cx.mul(cx).mul(t0.mul(t1)).mul(denom.inv());
            assert_eq!(minor, want, "minor defect identity");
            // and it is nonzero: our rows are NOT rank-1, structurally
            assert!(!minor.is_zero(), "rank-1 defect must be nonzero");
        }
    }

    /// [verify-time] The fused-coset rational eq-fold (k >= 15 branch of
    /// `lag_level_sum`) equals the materialize-and-fold reference at
    /// production sizes (mu_0 = 15..17), for any thread count, with delta
    /// and non-delta query mixes — the exact F256 value, so acceptance
    /// decisions are byte-identical.
    #[test]
    fn lag_fused_matches_naive() {
        // One level, k = 15, poles outside V_k: fused vs the DIRECT sum
        // sum_b eq(bits(b),c) * sum_t a_t/(p_b + x_t) evaluated naively at
        // every point (Horner + one inverse each) — isolates the kernel.
        let mut s = 0xBAD5_0001u64;
        let k = 15usize;
        let nq = 6usize;
        let mut poles: Vec<K> = Vec::new();
        while poles.len() < nq {
            let x = rand_k(&mut s);
            if tower::index_of(k as u32, x).is_none() {
                poles.push(x);
            }
        }
        let weight = rand_f256(&mut s);
        let alpha = rand_f256(&mut s);
        let c: Vec<F256> = (0..k).map(|_| rand_f256(&mut s)).collect();
        // apow_t = weight * alpha^t
        let apow: Vec<F256> = (0..nq)
            .map(|t| {
                let mut a = weight;
                for _ in 0..t {
                    a = a.mul(alpha);
                }
                a
            })
            .collect();
        // g_poly = prod (y + x_t); n = sum a_t * g/(y+x_t), F256-split
        let mut g_poly = vec![K::ONE];
        for &x in &poles {
            let mut ng = vec![K::ZERO; g_poly.len() + 1];
            for i in (0..g_poly.len()).rev() {
                ng[i + 1] = ng[i + 1] + g_poly[i];
                ng[i] = ng[i] + x.mul(g_poly[i]);
            }
            g_poly = ng;
        }
        let build_numer = |a: &[K]| -> Vec<K> {
            let sl = poles.len();
            let mut n = vec![K::ZERO; sl];
            for (t, &x) in poles.iter().enumerate() {
                let mut q = vec![K::ZERO; sl];
                q[sl - 1] = g_poly[sl];
                for j in (1..sl).rev() {
                    q[j - 1] = g_poly[j] + x.mul(q[j]);
                }
                for (nj, &qj) in n.iter_mut().zip(q.iter()) {
                    *nj = *nj + a[t].mul(qj);
                }
            }
            n
        };
        let n_lo = build_numer(&apow.iter().map(|&a| a.lo).collect::<Vec<_>>());
        let n_hi = build_numer(&apow.iter().map(|&a| a.hi).collect::<Vec<_>>());
        // naive: per point b, psi = sum_t a_t/(p_b + x_t)
        let eq = eq_table256(&c);
        let mut naive = F256::ZERO;
        for b in 0..(1usize << k) {
            let p = tower::point(k as u32, b as u64);
            let mut psi = F256::ZERO;
            for t in 0..nq {
                let d = (p + poles[t]).inv();
                psi = psi.add(apow[t].mul(F256::from_k(d)));
            }
            naive = naive.add(eq[b].mul(psi));
        }
        let fused = lag_rational_eq_fold(&g_poly, &n_lo, &n_hi, k, &c);
        assert_eq!(fused, naive, "fused kernel != naive direct sum at k=15");
    }

    #[test]
    fn lag_fused_matches_materialized() {
        let _g = crate::commit::ENCODE_THREADS_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for &(threads, mu0) in &[(1usize, 15usize), (2, 16), (5, 16), (16, 17)] {
            set_encode_threads(threads);
            let mut s = 0xF00D_0000u64 ^ (mu0 as u64).wrapping_mul(104729) ^ (threads as u64) * 7;
            // two levels: (mu0,6),(mu0-3,3) — challenges total nu_1 + mu_1
            // = mu0; k=mu0 top level exercises the fused branch, the second
            // level (k = mu0-3) exercises small-k coexistence.
            let dims = vec![(mu0 as u32, 6u32), (mu0 as u32 - 3, 3)];
            let lambda = rand_f256(&mut s);
            let r_hi: Vec<F256> = (0..mu0).map(|_| rand_f256(&mut s)).collect();
            let challenges: Vec<F256> = (0..mu0).map(|_| rand_f256(&mut s)).collect();
            let mut levels: Vec<LagLevel> = Vec::new();
            let mut m = 0usize;
            for (i, &(mui, _nui)) in dims.iter().enumerate() {
                let (alpha, weight) = if i == 0 {
                    (rand_f256(&mut s), F256::ONE)
                } else {
                    (rand_f256(&mut s), rand_f256(&mut s))
                };
                let nq = 5 + (splitmix(&mut s) as usize % 4);
                let qs: Vec<u64> = (0..nq)
                    .map(|_| {
                        let hi = splitmix(&mut s) & 1 == 1;
                        let k = mui as u64;
                        if hi {
                            (1u64 << k) + (splitmix(&mut s) % (1u64 << k.min(30)))
                        } else {
                            splitmix(&mut s) % (1u64 << k.min(30))
                        }
                    })
                    .collect();
                let xs: Vec<K> = qs.iter().map(|&q| tower::point(mui + 2, q)).collect();
                levels.push(LagLevel {
                    k: mui as usize,
                    m,
                    alpha,
                    weight,
                    xs,
                    qs,
                    basis: PcsBasis::Lagrange,
                });
                if i + 1 < dims.len() {
                    m += dims[i + 1].1 as usize;
                }
            }
            assert_eq!(m + dims.last().unwrap().0 as usize, mu0);
            // materialized reference (the pre-fused verifier path)
            let mut g = eq_table256(&r_hi);
            for gb in g.iter_mut() {
                *gb = lambda.mul(*gb);
            }
            let mut binds = 0usize;
            for (i, lvl) in levels.iter().enumerate() {
                if i >= 1 {
                    for _ in 0..dims[i].1 {
                        mle_bind256(&mut g, challenges[binds]);
                        binds += 1;
                    }
                }
                add_lagrange_terms(&mut g, &lvl.xs, lvl.alpha, lvl.weight, PcsBasis::Lagrange);
            }
            while binds < challenges.len() {
                mle_bind256(&mut g, challenges[binds]);
                binds += 1;
            }
            assert_eq!(g.len(), 1);
            let mut gcf = lambda.mul(eq_points256(&r_hi, &challenges));
            for lvl in &levels {
                gcf = gcf.add(lag_level_sum(lvl, &challenges[lvl.m..]));
            }
            assert_eq!(
                g[0], gcf,
                "fused terminal g mismatch at mu0={mu0} threads={threads}"
            );
        }
        set_encode_threads(0);
    }

    #[test]
    fn roundtrip_single_level_and_edge_dims() {
        assert!(run_instance(7, vec![(3, 5)], 8));
        assert!(run_instance(8, vec![(2, 6)], 24)); // clamped to 16 queries
        assert!(run_instance(9, vec![(4, 6), (0, 4)], 24));
        assert!(run_instance(10, vec![(2, 3), (0, 2)], 5));
        assert!(run_instance(11, vec![(5, 3), (3, 2), (1, 2)], 12));
    }

    #[test]
    fn honest_accepted_100_instances() {
        for n in [8u32, 10] {
            for i in 0..100u64 {
                assert!(
                    run_instance(i * 0x9E37 + n as u64, dims_for(n), 24),
                    "instance {i} failed at N={n}"
                );
            }
        }
        // extra confidence at larger sizes (tail-optimized FFT makes this cheap)
        for n in [12u32, 14] {
            for i in 0..25u64 {
                assert!(
                    run_instance(i * 0x51ED + n as u64, dims_for(n), 24),
                    "instance {i} failed at N={n}"
                );
            }
        }
    }

    /// The F256 points exercise the K image too: claims whose coordinates and
    /// value are canonical K elements (hi = 0) verify identically.
    #[test]
    fn roundtrip_k_image_points() {
        let params = LigeritoParams::new(dims_for(8), 24);
        let n = 8usize;
        let mut s = 0x33u64;
        let t: Vec<K> = (0..(1usize << n)).map(|_| rand_k(&mut s)).collect();
        let r: Vec<F256> = (0..n).map(|_| F256::from_k(rand_k(&mut s))).collect();
        let v = mle_eval256(&t, &r);
        assert!(v.to_k().is_some(), "K-table at K point has K value");
        let (cm, _) = commit(&t, &params);
        let mut prover = LigeritoProver::new(params.clone(), t);
        let mut tr = stmt_transcript(&cm, &r, v);
        let proof = prover.open(&mut tr, &r, v);
        let mut vtr = stmt_transcript(&cm, &r, v);
        assert!(verify(&params, &cm, &r, v, &proof, &mut vtr));
    }

    #[test]
    fn identity_level0_row_fold_and_sum() {
        // sum_b V1(b) L_x(b) == <row_x, eq256(r_low, .)> over F256 for fully
        // random fold coordinates, and == rs_extend(K fold) when the fold
        // coordinates are in the K image — on BOTH encoder bases (the
        // dual row and the encoder prediction follow the basis).
        use crate::rs::{rs_extend_rate_basis, PcsBasis};
        let dual_row = |x: K, mu: u32, basis: PcsBasis| match basis {
            PcsBasis::Lagrange => lagrange_row(x, mu),
            PcsBasis::Tensor => crate::rs::tensor_row(x, mu),
        };
        for basis in [PcsBasis::Lagrange, PcsBasis::Tensor] {
            let mut s = 0xABCDu64;
            let (mu0, nu0) = (4u32, 3u32);
            let n = (mu0 + nu0) as usize;
            let t: Vec<K> = (0..(1usize << n)).map(|_| rand_k(&mut s)).collect();
            // fully F256 fold coordinates: exercise the generic path
            let r: Vec<F256> = (0..n).map(|_| rand_f256(&mut s)).collect();
            let mut v1: Vec<F256> = t.iter().map(|&x| F256::from_k(x)).collect();
            for j in 0..nu0 {
                mle_bind256(&mut v1, r[j as usize]);
            }
            let (_, m) = commit(
                &t,
                &LigeritoParams::new(vec![(mu0, nu0)], 4).with_basis(basis),
            );
            let eqf = eq_table256(&r[..nu0 as usize]);
            for q in [0usize, 1, 7, 20, 63] {
                let row = m.row(q);
                let dot = enforced_from_rows(&[row], &eqf, F256::ONE);
                let x = tower::point(mu0 + 2, q as u64);
                let lrow = dual_row(x, mu0, basis);
                let mut acc = F256::ZERO;
                for b in 0..(1usize << mu0) {
                    acc = acc.add(v1[b].mul(F256::from_k(lrow[b])));
                }
                assert_eq!(dot, acc, "row fold identity (F256) at q={q}");
            }
            // K-image fold coordinates: the F256 identity collapses to the
            // K-valued rs_extend of the folded vector (basis-selected)
            let r: Vec<F256> = (0..n).map(|_| F256::from_k(rand_k(&mut s))).collect();
            let mut v1: Vec<F256> = t.iter().map(|&x| F256::from_k(x)).collect();
            let mut v1_k = t.clone();
            for j in 0..nu0 {
                mle_bind256(&mut v1, r[j as usize]);
                mpoly::mle_bind(&mut v1_k, r[j as usize].to_k().unwrap());
            }
            let eqf = eq_table256(&r[..nu0 as usize]);
            let ext = rs_extend_rate_basis(&v1_k, 2, basis);
            for q in [0usize, 1, 7, 20, 63] {
                let row = m.row(q);
                let dot = enforced_from_rows(&[row], &eqf, F256::ONE);
                assert_eq!(
                    dot,
                    F256::from_k(ext[q]),
                    "row fold identity (K image) at q={q}"
                );
            }
        }
    }

    /// Levels >= 1 identity: the paired fold of a committed split row equals
    /// the F256-interpolation of the folded vector at the query point, and its
    /// lo/hi components are the K rs_extend of the component vectors — on
    /// both bases.
    #[test]
    fn identity_paired_row_fold_levels_ge_1() {
        use crate::rs::{rs_extend_rate_basis, PcsBasis};
        let dual_row = |x: K, mu: u32, basis: PcsBasis| match basis {
            PcsBasis::Lagrange => lagrange_row(x, mu),
            PcsBasis::Tensor => crate::rs::tensor_row(x, mu),
        };
        for basis in [PcsBasis::Lagrange, PcsBasis::Tensor] {
            let mut s2 = 0x600Du64;
            let mu = 4u32; // folded vector length 2^mu
            let nu = 3u32; // fold width: split table 2^{mu+nu} F256 = 2^{mu+nu+1} K
                           // commit the split of the UNfolded table and check the row identity
            let full: Vec<F256> = (0..(1usize << (mu + nu)))
                .map(|_| rand_f256(&mut s2))
                .collect();
            let m = encode_matrix_basis(&split_table(&full), mu, nu + 1, 2, basis);
            let mut vfold = full.clone();
            let rs: Vec<F256> = (0..nu).map(|_| rand_f256(&mut s2)).collect();
            for &c in &rs {
                mle_bind256(&mut vfold, c);
            }
            assert_eq!(vfold.len(), 1usize << mu);
            let eqf = eq_table256(&rs);
            for q in [0usize, 3, 33, 63] {
                let row = m.row(q);
                let dot = enforced_from_rows_paired(&[row], &eqf, F256::ONE);
                let x = tower::point(mu + 2, q as u64);
                let lrow = dual_row(x, mu, basis);
                let mut acc = F256::ZERO;
                for b in 0..(1usize << mu) {
                    acc = acc.add(vfold[b].mul(F256::from_k(lrow[b])));
                }
                assert_eq!(dot, acc, "paired row fold identity at q={q}");
                // component view: lo of the dot == rs_extend(lo(vfold))[q]
                let lo_comp: Vec<K> = vfold.iter().map(|&c| c.lo).collect();
                let hi_comp: Vec<K> = vfold.iter().map(|&c| c.hi).collect();
                assert_eq!(
                    dot.lo,
                    rs_extend_rate_basis(&lo_comp, 2, basis)[q],
                    "lo component at q={q}"
                );
                assert_eq!(
                    dot.hi,
                    rs_extend_rate_basis(&hi_comp, 2, basis)[q],
                    "hi component at q={q}"
                );
            }
        }
    }

    #[test]
    fn wrong_v_and_wrong_r_rejected() {
        let params = LigeritoParams::new(dims_for(8), 24);
        let n = 8usize;
        let mut s = 0x51u64;
        let t: Vec<K> = (0..(1usize << n)).map(|_| rand_k(&mut s)).collect();
        let r: Vec<F256> = (0..n).map(|_| rand_f256(&mut s)).collect();
        let v = mle_eval256(&t, &r);
        let (cm, _) = commit(&t, &params);
        let mut prover = LigeritoProver::new(params.clone(), t);
        let mut tr = stmt_transcript(&cm, &r, v);
        let proof = prover.open(&mut tr, &r, v);

        let mut vtr = stmt_transcript(&cm, &r, v.add(F256::ONE));
        assert!(!verify(
            &params,
            &cm,
            &r,
            v.add(F256::ONE),
            &proof,
            &mut vtr
        ));

        let mut r2 = r.clone();
        r2[3] = r2[3].add(F256::ONE);
        let mut vtr2 = stmt_transcript(&cm, &r2, v);
        assert!(!verify(&params, &cm, &r2, v, &proof, &mut vtr2));
    }

    #[test]
    fn determinism_across_runs_and_threads() {
        let _g = crate::commit::ENCODE_THREADS_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let params = LigeritoParams::new(dims_for(10), 24);
        let n = 10usize;
        let mut s = 0x77u64;
        let t: Vec<K> = (0..(1usize << n)).map(|_| rand_k(&mut s)).collect();
        let r: Vec<F256> = (0..n).map(|_| rand_f256(&mut s)).collect();
        let v = mle_eval256(&t, &r);
        let (cm, _) = commit(&t, &params);

        set_encode_threads(1);
        let mut p1 = LigeritoProver::new(params.clone(), t.clone());
        let mut tr1 = stmt_transcript(&cm, &r, v);
        let b1 = p1.open(&mut tr1, &r, v).to_bytes(&params);

        // every thread count in 2..=16 must produce byte-identical proofs
        for nthreads in 2..=16usize {
            set_encode_threads(nthreads);
            let mut pn = LigeritoProver::new(params.clone(), t.clone());
            let mut trn = stmt_transcript(&cm, &r, v);
            let bn = pn.open(&mut trn, &r, v).to_bytes(&params);
            assert_eq!(b1, bn, "thread count {nthreads} must not change the proof");
        }

        set_encode_threads(0);
        let mut p2 = LigeritoProver::new(params.clone(), t);
        let mut tr2 = stmt_transcript(&cm, &r, v);
        let b2 = p2.open(&mut tr2, &r, v).to_bytes(&params);

        assert_eq!(b1, b2, "same input must give byte-identical proof");
        // and the proof verifies
        let mut vtr = stmt_transcript(&cm, &r, v);
        assert!(verify(
            &params,
            &cm,
            &r,
            v,
            &p1_last(&b1, &params),
            &mut vtr
        ));
    }

    fn p1_last(bytes: &[u8], params: &LigeritoParams) -> LigeritoProof {
        LigeritoProof::from_bytes(bytes, params).unwrap()
    }

    #[test]
    fn flip_any_byte_rejected() {
        let params = LigeritoParams::new(dims_for(8), 24);
        let n = 8usize;
        let mut s = 0x1234u64;
        let t: Vec<K> = (0..(1usize << n)).map(|_| rand_k(&mut s)).collect();
        let r: Vec<F256> = (0..n).map(|_| rand_f256(&mut s)).collect();
        let v = mle_eval256(&t, &r);
        let (cm, _) = commit(&t, &params);
        let mut prover = LigeritoProver::new(params.clone(), t);
        let mut tr = stmt_transcript(&cm, &r, v);
        let proof = prover.open(&mut tr, &r, v);
        let bytes = proof.to_bytes(&params);
        assert_eq!(
            LigeritoProof::from_bytes(&bytes, &params)
                .expect("roundtrip serialization")
                .to_bytes(&params),
            bytes
        );
        for i in 0..bytes.len() {
            let mut bad = bytes.clone();
            bad[i] ^= 0x01;
            let p = LigeritoProof::from_bytes(&bad, &params).unwrap();
            let mut vtr = stmt_transcript(&cm, &r, v);
            assert!(
                !verify(&params, &cm, &r, v, &p, &mut vtr),
                "flipped byte {i} accepted"
            );
        }
    }
}

#[cfg(test)]
mod more_tests {
    use super::*;
    use crate::commit::commit;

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

    fn stmt(cm: &[u8; 32], r: &[F256], v: F256) -> Transcript {
        let mut tr = Transcript::new("mpcs-ligerito-test");
        tr.absorb_bytes(dom::PCS, cm);
        let mut rb = Vec::new();
        for x in r {
            rb.extend_from_slice(&x.canonical_bytes());
        }
        tr.absorb_bytes(dom::PCS, &rb);
        tr.absorb_field256(dom::PCS, v);
        tr
    }

    #[test]
    fn prover_reuse_two_statements() {
        // Two opens on one prover (top matrix cached); both verify; each is
        // deterministic for its statement.
        let params = LigeritoParams::new(vec![(4, 6), (0, 4)], 24);
        let n = 10usize;
        let mut s = 0xE11u64;
        let t: Vec<K> = (0..(1usize << n)).map(|_| rand_k(&mut s)).collect();
        let (cm, _) = commit(&t, &params);
        let mut prover = LigeritoProver::new(params.clone(), t);

        let mut rs: Vec<Vec<F256>> = Vec::new();
        for _ in 0..2 {
            rs.push((0..n).map(|_| rand_f256(&mut s)).collect());
        }
        let t_snapshot = prover.table().to_vec();
        let vs: Vec<F256> = rs.iter().map(|r| mle_eval256(&t_snapshot, r)).collect();

        let mut proofs = Vec::new();
        for k in 0..2 {
            let mut tr = stmt(&cm, &rs[k], vs[k]);
            let proof = prover.open(&mut tr, &rs[k], vs[k]);
            let bytes = proof.to_bytes(&params);
            // determinism per statement: reopen with a fresh transcript
            let mut tr2 = stmt(&cm, &rs[k], vs[k]);
            let proof2 = prover.open(&mut tr2, &rs[k], vs[k]);
            assert_eq!(
                bytes,
                proof2.to_bytes(&params),
                "statement {k} not deterministic"
            );
            let mut vtr = stmt(&cm, &rs[k], vs[k]);
            assert!(
                verify(&params, &cm, &rs[k], vs[k], &proof, &mut vtr),
                "statement {k}"
            );
            proofs.push(bytes);
        }
        assert_ne!(proofs[0], proofs[1]);
    }

    #[test]
    fn verify_rejects_cross_statement_proof() {
        // Proof for statement A must not verify for statement B even when the
        // verifier transcript is seeded for B.
        let params = LigeritoParams::new(vec![(3, 5)], 8);
        let n = 8usize;
        let mut s = 0xD00Du64;
        let t: Vec<K> = (0..(1usize << n)).map(|_| rand_k(&mut s)).collect();
        let r: Vec<F256> = (0..n).map(|_| rand_f256(&mut s)).collect();
        let v = mle_eval256(&t, &r);
        let (cm, _) = commit(&t, &params);
        let mut prover = LigeritoProver::new(params.clone(), t);
        let mut tr = stmt(&cm, &r, v);
        let proof = prover.open(&mut tr, &r, v);
        // different point, honest value
        let r2: Vec<F256> = (0..n).map(|_| rand_f256(&mut s)).collect();
        let v2 = mle_eval256(prover.table(), &r2);
        let mut vtr = stmt(&cm, &r2, v2);
        assert!(!verify(&params, &cm, &r2, v2, &proof, &mut vtr));
    }
}

#[cfg(test)]
mod w3_schedule_tests {
    use super::*;
    use crate::commit::{commit, LigeritoParams as MyParams};
    use crate::params;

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

    /// W3's soundness-modeled schedule must drive the full protocol unchanged.
    #[test]
    fn w3_params_schedule_roundtrip() {
        for (n, seed) in [(8u32, 1u64), (10, 2), (12, 3), (14, 4), (16, 5)] {
            let p = params::params_for_log_len(n);
            let my = MyParams {
                dims: p.dims.clone(),
                queries: p.queries,
                log_inv_rate: p.log_inv_rate,
                basis: p.basis,
            };
            let nvars = n as usize;
            let mut s = seed.wrapping_mul(0x1DEA_0000_0000_0001);
            let t: Vec<K> = (0..(1usize << nvars)).map(|_| rand_k(&mut s)).collect();
            let r: Vec<F256> = (0..nvars).map(|_| rand_f256(&mut s)).collect();
            let v = mle_eval256(&t, &r);
            let (cm, _) = commit(&t, &my);
            let mut prover = LigeritoProver::new(my.clone(), t);
            let mut tr = Transcript::new("mpcs-ligerito-w3sched");
            tr.absorb_bytes(dom::PCS, &cm);
            for &x in &r {
                tr.absorb_field256(dom::PCS, x);
            }
            tr.absorb_field256(dom::PCS, v);
            let proof = prover.open(&mut tr, &r, v);
            let mut vtr = Transcript::new("mpcs-ligerito-w3sched");
            vtr.absorb_bytes(dom::PCS, &cm);
            for &x in &r {
                vtr.absorb_field256(dom::PCS, x);
            }
            vtr.absorb_field256(dom::PCS, v);
            assert!(
                verify(&my, &cm, &r, v, &proof, &mut vtr),
                "W3 schedule roundtrip failed at n={n} dims={:?}",
                p.dims
            );
        }
    }
}

#[cfg(test)]
mod mosaic_end_to_end {
    use super::*;
    use crate::commit::{commit, LigeritoParams as MyParams};
    use crate::mosaic::{build_g, lift_claim, prove_batch, verify_batch, MosaicLayout};
    use crate::ringswitch::{check_ringswitch, pack_bits, prove_ringswitch, F256_PACK_VARS};

    fn mle_eval_bits(table: &[u8], point: &[F256]) -> F256 {
        let ktab: Vec<K> = table.iter().map(|&b| K((b & 1) as u128)).collect();
        mle_eval256(&ktab, point)
    }

    fn splitmix(s: &mut u64) -> u64 {
        *s = s.wrapping_add(0x9E3779B97F4A7C15);
        let z = *s;
        let z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB)
    }

    fn rand_bits(s: &mut u64, n: usize) -> Vec<u8> {
        (0..n).map(|_| (splitmix(s) & 1) as u8).collect()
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

    /// §7 end-to-end: mosaic batch (W3) collapses component claims to a single
    /// (r_G, v_G) claim on the packed table P_G, which is then opened with ONE
    /// Ligerito evaluation argument against cm_G over the same transcript.
    #[test]
    fn measured_proof_bytes_match_model() {
        use crate::params::params_for_log_len;
        for n in [12u32, 14, 16] {
            let params = params_for_log_len(n);
            let mut s = 0xC0FFEEu64;
            let t: Vec<K> = (0..(1usize << n)).map(|_| rand_k(&mut s)).collect();
            let r: Vec<F256> = (0..n as usize).map(|_| rand_f256(&mut s)).collect();
            let v = mle_eval256(&t, &r);
            let mut tr = Transcript::new("size-check");
            tr.absorb_bytes(dom::PCS, &[0u8; 32]);
            let mut prover = LigeritoProver::new(params.clone(), t);
            let proof = prover.open(&mut tr, &r, v);
            let bytes = proof.to_bytes(&params).len();
            let modeled = crate::params::modeled_bytes_per_opening(&params) as usize;
            println!("n={n}: measured {bytes} modeled {modeled}");
            assert_eq!(bytes, modeled, "n={n} size model mismatch");
        }
    }

    #[test]
    fn mosaic_batch_then_single_ligerito_open() {
        let mut s = 0x5EEDu64;
        let comp_lens = [8usize, 7, 5];
        let layout = MosaicLayout::new(&comp_lens).expect("layout");
        let comps: Vec<Vec<u8>> = comp_lens
            .iter()
            .map(|&n| rand_bits(&mut s, 1 << n))
            .collect();
        let g_bits = build_g(
            &layout,
            &comps.iter().map(|c| c.as_slice()).collect::<Vec<_>>(),
        );
        let packed = pack_bits(&g_bits); // P_G (committed F128 packing)
        let l_prime = packed.len().trailing_zeros();

        // claims on each component
        let mut claims: Vec<(usize, Vec<F256>, F256)> = Vec::new();
        for (i, &n) in comp_lens.iter().enumerate() {
            let r_i: Vec<F256> = (0..n).map(|_| rand_f256(&mut s)).collect();
            let v_i = mle_eval_bits(&comps[i], &r_i);
            // free lift identity: Ghat(r_i || s_i) == phat_i(r_i)
            let lifted = lift_claim(&layout, i, &r_i);
            let ghat = mle_eval_bits(&g_bits, &lifted);
            assert_eq!(ghat, v_i, "free lift identity for component {i}");
            claims.push((i, r_i, v_i));
        }

        // commit P_G (single-level schedule sized from the packed table)
        assert!(l_prime >= 2, "packed table too small for rate 1/4");
        let params = MyParams::new(vec![(l_prime - 2, 2)], 8);
        let (cm, _) = commit(&packed, &params);

        let mut tr = Transcript::new("mpcs-mosaic-e2e");
        tr.absorb_bytes(dom::PCS, &cm);
        // absorb the statement claims
        for (i, r_i, v_i) in &claims {
            tr.absorb_u32(dom::MOSAIC, *i as u32);
            absorb_f256s(&mut tr, dom::MOSAIC, r_i);
            tr.absorb_field256(dom::MOSAIC, *v_i);
        }
        let batch = prove_batch(&mut tr, &layout, &g_bits, &claims);
        // Verifier replays on its own identically-seeded transcript.
        let mut vt = Transcript::new("mpcs-mosaic-e2e");
        vt.absorb_bytes(dom::PCS, &cm);
        for (i, r_i, v_i) in &claims {
            vt.absorb_u32(dom::MOSAIC, *i as u32);
            absorb_f256s(&mut vt, dom::MOSAIC, r_i);
            vt.absorb_field256(dom::MOSAIC, *v_i);
        }
        verify_batch(&mut vt, &layout, &claims, &batch.round_msgs, batch.v_G)
            .expect("mosaic batch verifies");

        // ring switch reduces to the single P_G claim; ONE Ligerito open
        let (rs, r_eval, v_eval) =
            crate::ringswitch::prove_ringswitch_with_eval(&mut tr, &g_bits, &batch.r_G, batch.v_G);
        assert_eq!(r_eval.len(), layout.l() - F256_PACK_VARS + 1);
        assert_eq!(v_eval, mle_eval256(&packed, &r_eval));
        let mut prover = LigeritoProver::new(params.clone(), packed);
        let proof = prover.open(&mut tr, &r_eval, v_eval);

        let (r_eval_v, v_eval_v) =
            check_ringswitch(&mut vt, &batch.r_G, batch.v_G, &rs).expect("ringswitch verify");
        assert_eq!(r_eval_v, r_eval);
        assert_eq!(v_eval_v, v_eval);
        assert!(verify(&params, &cm, &r_eval, v_eval, &proof, &mut vt));

        // wrong terminal claim rejected
        let mut tr2 = Transcript::new("mpcs-mosaic-e2e");
        tr2.absorb_bytes(dom::PCS, &cm);
        for (i, r_i, v_i) in &claims {
            tr2.absorb_u32(dom::MOSAIC, *i as u32);
            absorb_f256s(&mut tr2, dom::MOSAIC, r_i);
            tr2.absorb_field256(dom::MOSAIC, *v_i);
        }
        let batch2 = prove_batch(&mut tr2, &layout, &g_bits, &claims);
        let mut vt2 = Transcript::new("mpcs-mosaic-e2e");
        vt2.absorb_bytes(dom::PCS, &cm);
        for (i, r_i, v_i) in &claims {
            vt2.absorb_u32(dom::MOSAIC, *i as u32);
            absorb_f256s(&mut vt2, dom::MOSAIC, r_i);
            vt2.absorb_field256(dom::MOSAIC, *v_i);
        }
        verify_batch(&mut vt2, &layout, &claims, &batch2.round_msgs, batch2.v_G)
            .expect("replay verifies");
        let (r_eval2, _v_eval2) =
            check_ringswitch(&mut vt2, &batch2.r_G, batch2.v_G, &rs).expect("rs");
        assert!(!verify(
            &params,
            &cm,
            &r_eval2,
            v_eval.add(F256::ONE),
            &proof,
            &mut vt2
        ));
    }
}

#[cfg(test)]
mod size_and_ser_tests {
    use super::*;
    use crate::commit::{commit, LigeritoParams as MyParams};
    use crate::params as w3;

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

    #[allow(clippy::type_complexity)]
    fn make_proof(
        seed: u64,
        dims: Vec<(u32, u32)>,
        queries: usize,
    ) -> (MyParams, [u8; 32], Vec<F256>, F256, LigeritoProof) {
        let params = MyParams::new(dims, queries);
        let n = (params.dims[0].0 + params.dims[0].1) as usize;
        let mut s = seed;
        let t: Vec<K> = (0..(1usize << n)).map(|_| rand_k(&mut s)).collect();
        let r: Vec<F256> = (0..n).map(|_| rand_f256(&mut s)).collect();
        let v = mle_eval256(&t, &r);
        let (cm, _) = commit(&t, &params);
        let mut prover = LigeritoProver::new(params.clone(), t);
        let mut tr = Transcript::new("mpcs-size-test");
        tr.absorb_bytes(dom::PCS, &cm);
        let proof = prover.open(&mut tr, &r, v);
        (params, cm, r, v, proof)
    }

    /// Serialized proof length must equal the §4/§9 size model:
    /// level 0 rows S*2^{nu_0}*16; level i >= 1 rows S*2^{nu_i+1}*16 (pair
    /// split); paths S*(mu_i+2)*32 per level; rounds 3*32*mu0; R*32 roots; 32
    /// for the F256 w.
    #[test]
    fn proof_size_matches_design_model() {
        let dims = vec![(6u32, 4u32), (2, 4)]; // N=10, R=1, every level has rows >= S
        let queries = 16usize;
        let (params, _cm, _r, _v, proof) = make_proof(0xA1, dims.clone(), queries);
        let bytes = proof.to_bytes(&params);
        let mut model = 0usize;
        for (i, &(mu, nu)) in dims.iter().enumerate() {
            let s = queries.min(4usize << mu);
            let cols = if i == 0 {
                1usize << nu
            } else {
                1usize << (nu + 1)
            };
            model += s * cols * 16; // rows
            model += s * (mu as usize + 2) * 32; // merkle paths
        }
        model += 3 * 32 * dims[0].0 as usize; // round messages (F256)
        model += (dims.len() - 1) * 32; // roots
        model += 32; // w (F256)
        model += 32usize << dims.last().unwrap().0; // disclosed terminal oracle
        assert_eq!(bytes.len(), model, "proof size vs §4 model");
        // and W3's modeled_bytes_per_opening agrees (it clamps S per level too)
        let w3p = w3::LigeritoParams {
            dims: dims.clone(),
            queries,
            log_inv_rate: 2,
            basis: PcsBasis::Tensor,
        };
        assert_eq!(bytes.len() as u64, w3::modeled_bytes_per_opening(&w3p));
    }

    #[test]
    fn truncated_and_extended_serializations_rejected() {
        let (params, cm, r, v, proof) = make_proof(0xB2, vec![(3, 5)], 8);
        let bytes = proof.to_bytes(&params);
        assert!(LigeritoProof::from_bytes(&bytes[..bytes.len() - 1], &params).is_none());
        assert!(LigeritoProof::from_bytes(&bytes[..bytes.len() - 32], &params).is_none());
        let mut long = bytes.clone();
        long.extend_from_slice(&[0u8; 4]);
        assert!(LigeritoProof::from_bytes(&long, &params).is_none());
        // empty
        assert!(LigeritoProof::from_bytes(&[], &params).is_none());
        // and the honest one still verifies
        let p = LigeritoProof::from_bytes(&bytes, &params).unwrap();
        let mut tr = Transcript::new("mpcs-size-test");
        tr.absorb_bytes(dom::PCS, &cm);
        assert!(verify(&params, &cm, &r, v, &p, &mut tr));
    }
}

#[cfg(test)]
mod deep_schedule_tests {
    use super::*;
    use crate::commit::commit;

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

    /// The envelope's deepest shape (R = 3, four levels, three pair-split
    /// commitments) drives the full protocol: honest round-trip accepts,
    /// wrong value rejects. Mirrors the R = 3 region of the params table
    /// (n >= 30) at a memory-light size by pinning the dims directly.
    #[test]
    fn roundtrip_r3_deep_schedule() {
        let dims = vec![(10u32, 6u32), (7, 3), (4, 3), (1, 3)]; // n = 16, R = 3
        let params = LigeritoParams::new(dims.clone(), 24);
        assert_eq!(params.r_levels(), 3);
        let n = 16usize;
        let mut s = 0xE0E0u64;
        let t: Vec<K> = (0..(1usize << n)).map(|_| rand_k(&mut s)).collect();
        let r: Vec<F256> = (0..n).map(|_| rand_f256(&mut s)).collect();
        let v = mle_eval256(&t, &r);
        let (cm, _) = commit(&t, &params);
        let mut prover = LigeritoProver::new(params.clone(), t);
        let mut tr = Transcript::new("mpcs-r3-deep");
        tr.absorb_bytes(dom::PCS, &cm);
        let proof = prover.open(&mut tr, &r, v);
        let mut vtr = Transcript::new("mpcs-r3-deep");
        vtr.absorb_bytes(dom::PCS, &cm);
        assert!(
            verify(&params, &cm, &r, v, &proof, &mut vtr),
            "R = 3 deep schedule roundtrip"
        );
        // wrong value rejected
        let mut vtr2 = Transcript::new("mpcs-r3-deep");
        vtr2.absorb_bytes(dom::PCS, &cm);
        assert!(!verify(
            &params,
            &cm,
            &r,
            v.add(F256::ONE),
            &proof,
            &mut vtr2
        ));
        // and every serialization byte tamper rejects
        let bytes = proof.to_bytes(&params);
        for i in 0..bytes.len() {
            let mut bad = bytes.clone();
            bad[i] ^= 0x10;
            let p = LigeritoProof::from_bytes(&bad, &params).unwrap();
            let mut vtr3 = Transcript::new("mpcs-r3-deep");
            vtr3.absorb_bytes(dom::PCS, &cm);
            assert!(
                !verify(&params, &cm, &r, v, &p, &mut vtr3),
                "R=3: flipped byte {i} accepted"
            );
        }
    }

    /// params_for_log_len pins the R <= 3 window across the whole envelope.
    #[test]
    fn params_schedule_respects_window() {
        use crate::params::{params_for_log_len, MAX_LOG_LEN};
        for n in 6..=MAX_LOG_LEN {
            let p = params_for_log_len(n);
            assert!(p.dims.len() <= 4, "n = {n} chose R = {}", p.dims.len() - 1);
        }
        let p33 = params_for_log_len(33);
        assert_eq!(
            p33.dims.len() - 1,
            2,
            "n = 33 sits at R = 2 (R=3 removed by referee R3)"
        );
    }
}

#[cfg(test)]
mod multilevel_tamper {
    use super::*;
    use crate::commit::{commit, LigeritoParams as MyParams};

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

    /// Full byte-flip sweep on a recursive (R=1) schedule: roots, both levels'
    /// rows/paths (including the doubled pair-split rows at level 1), round
    /// polys and w are all covered by the serialization.
    #[test]
    fn flip_any_byte_rejected_multilevel() {
        let dims = vec![(4u32, 6u32), (0, 4)]; // N=10, R=1, clamp at level 1
        let params = MyParams::new(dims, 24);
        let n = 10usize;
        let mut s = 0xC0FFEEu64;
        let t: Vec<K> = (0..(1usize << n)).map(|_| rand_k(&mut s)).collect();
        let r: Vec<F256> = (0..n).map(|_| rand_f256(&mut s)).collect();
        let v = mle_eval256(&t, &r);
        let (cm, _) = commit(&t, &params);
        let mut prover = LigeritoProver::new(params.clone(), t);
        let mut tr = Transcript::new("mpcs-ml-tamper");
        tr.absorb_bytes(dom::PCS, &cm);
        let proof = prover.open(&mut tr, &r, v);
        let bytes = proof.to_bytes(&params);
        for i in 0..bytes.len() {
            let mut bad = bytes.clone();
            bad[i] ^= 0x80;
            let p = LigeritoProof::from_bytes(&bad, &params).unwrap();
            let mut vtr = Transcript::new("mpcs-ml-tamper");
            vtr.absorb_bytes(dom::PCS, &cm);
            assert!(
                !verify(&params, &cm, &r, v, &p, &mut vtr),
                "multilevel: flipped byte {i} accepted"
            );
        }
    }
}

#[cfg(test)]
mod gtable_scaling {
    use super::*;
    use mfield::tower256::F256;
    use mfield::K;

    /// Evidence bench: the verifier g-table work (eq build + per-query
    /// Lagrange row additions + folds) at increasing mu0. This is the ONE
    /// verify-side term linear in the committed-table size (2^mu0 grows
    /// with log_t): documents the polylog gap for the pcs lead.
    #[test]
    fn gtable_scaling_evidence() {
        let mut seed = 0x1234_5678_9abc_def0u64;
        let mut nx = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        // mu <= 16: the tower tables cap below 18 (rs.rs index bound).
        for mu in [8u32, 11, 14, 16] {
            let r: Vec<F256> = (0..mu)
                .map(|_| F256 {
                    lo: K(nx() as u128),
                    hi: K(nx() as u128),
                })
                .collect();
            let t0 = std::time::Instant::now();
            let mut g = eq_table256(&r);
            let t_eq = t0.elapsed();
            let s = 64usize;
            let xs: Vec<K> = (0..s).map(|_| K(nx() as u128)).collect();
            let t1 = std::time::Instant::now();
            add_lagrange_terms(&mut g, &xs, F256::ONE, F256::ONE, PcsBasis::Tensor);
            let t_lag = t1.elapsed();
            let t2 = std::time::Instant::now();
            for _ in 0..mu {
                mle_bind256(&mut g, F256::ONE);
            }
            let t_bind = t2.elapsed();
            eprintln!(
                "GTABLE mu={mu} entries={} eq={:?} lagrange64={:?} folds={:?} total={:?}",
                1usize << mu,
                t_eq,
                t_lag,
                t_bind,
                t_eq + t_lag + t_bind
            );
        }
    }
}
