//! mpcs::evalarg — the Ligerito evaluation argument (design §4).
//!
//! Statement: cm = Commit(T) for a table T of 2^N K-elements (MLE, LSB-first),
//! claim MLE(T)(r) = v. The caller absorbs the statement before entering
//! (dom PCS_CM for the root if not already absorbed).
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
//! enforced_i = sum_t alpha_i^t <row_t, eq(rs_i, .)>. The remaining mu_R rounds
//! run to the end; terminal check w * g == last round value at the last
//! challenge, with the verifier's own g-table.

use mfield::K;
use mhash::{dom, Transcript};
use mpoly::{eq_table, mle_bind, mle_eval};

use crate::commit::{encode_matrix, verify_row, EncodedMatrix, LigeritoParams};
use crate::rs::lagrange_row;
use crate::tower;

/// Queries drawn for level i: `queries` distinct indices in [0, 4*2^{mu_i}),
/// clamped to the row count when it is smaller.
fn query_count(params: &LigeritoParams, level: usize) -> usize {
    let mu = params.dims[level].0 as usize;
    params.queries.min(4usize << mu)
}

fn sample_queries(tr: &mut Transcript, n: usize, s: usize) -> Vec<usize> {
    assert!(s <= n, "cannot draw {s} distinct queries from {n} rows");
    let mut set = std::collections::BTreeSet::new();
    while set.len() < s {
        set.insert(tr.challenge_u32(dom::PCS, n as u32) as usize);
    }
    set.into_iter().collect()
}

/// Sum-check round polynomial as values at X = 0, 1, 2:
/// S(X) = sum_b V(b)(X) * g(b)(X) over the remaining variables b.
fn round_poly(vt: &[K], gt: &[K]) -> [K; 3] {
    assert_eq!(vt.len(), gt.len());
    assert!(vt.len() >= 2);
    let mut s = [K::ZERO; 3];
    for xk in [K::ZERO, K::ONE, K(2u128)] {
        let mut acc = K::ZERO;
        for i in 0..vt.len() / 2 {
            let va = vt[2 * i];
            let vb = vt[2 * i + 1];
            let ga = gt[2 * i];
            let gb = gt[2 * i + 1];
            let v = va + (vb + va).mul(xk);
            let g = ga + (gb + ga).mul(xk);
            acc = acc + v.mul(g);
        }
        s[xk.0 as usize] = acc;
    }
    s
}

fn round_eval(s: &[K; 3], c: K) -> K {
    // S given by values at X = 0, 1, 2 (field elements K(0), K(1), K(2) = x).
    // Coefficients: c2 = (d2 + 2*d1) / 6, c1 = d1 + c2 with d1 = s1+s0, d2 = s2+s0.
    let d1 = s[1] + s[0];
    let d2 = s[2] + s[0];
    let two = K(2u128);
    let six = K(2u128).mul(K(3u128));
    let c2 = (d2 + d1.mul(two)).mul(six.inv());
    let c1 = d1 + c2;
    s[0] + c1.mul(c) + c2.mul(c.mul(c))
}

/// enforced_i = sum_t alpha^t * <row_t, eq(fold_point, .)> from opened rows.
fn enforced_from_rows(rows: &[Vec<K>], eqf: &[K], alpha: K) -> K {
    let mut apow = K::ONE;
    let mut acc = K::ZERO;
    for row in rows {
        assert_eq!(row.len(), eqf.len());
        let mut dot = K::ZERO;
        for (a, b) in row.iter().zip(eqf.iter()) {
            dot = dot + a.mul(*b);
        }
        acc = acc + apow.mul(dot);
        apow = apow.mul(alpha);
    }
    acc
}

/// g += weight * sum_t alpha^t * L_{x_t}(.), rows over D_{mu} (g.len() = 2^mu).
/// Rows are computed in parallel over the queries into per-query partials,
/// then folded in fixed order — field addition is XOR, so the result is
/// identical for any thread count.
fn add_lagrange_terms(g: &mut [K], xs: &[K], alpha: K, weight: K) {
    let mu = g.len().trailing_zeros();
    // apow[t] = alpha^t, sequential (cheap).
    let mut apow = K::ONE;
    let apows: Vec<K> = xs
        .iter()
        .map(|_| {
            let cur = apow;
            apow = apow.mul(alpha);
            cur
        })
        .collect();
    let mut parts: Vec<Vec<K>> = vec![Vec::new(); xs.len()];
    {
        let parts_slice = &mut parts[..];
        let apows = &apows[..];
        crate::commit::for_each_chunk_mut_parallel_min(parts_slice, 2, |start, end, slot| {
            for (t, part) in (start..end).zip(slot.iter_mut()) {
                let row = lagrange_row(xs[t], mu);
                let w = weight.mul(apows[t]);
                *part = row.iter().map(|&l| w.mul(l)).collect();
            }
        });
    }
    for part in &parts {
        for (gb, lb) in g.iter_mut().zip(part.iter()) {
            *gb = *gb + *lb;
        }
    }
}

/// Prover holding the table; caches the top-level encoded matrix across opens.
pub struct LigeritoProver {
    params: LigeritoParams,
    t: Vec<K>,
    top: Option<EncodedMatrix>,
}

/// The proof: recursive roots, opened rows + paths per level (0..=R), all
/// round polynomials (mu0 of them), and the terminal w.
#[derive(Clone, Debug)]
pub struct LigeritoProof {
    pub roots: Vec<[u8; 32]>,
    pub rows: Vec<Vec<Vec<K>>>,
    pub paths: Vec<Vec<Vec<[u8; 32]>>>,
    pub rounds: Vec<[K; 3]>,
    pub w: K,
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

    pub fn open(&mut self, tr: &mut Transcript, r: &[K], v: K) -> LigeritoProof {
        let params = self.params.clone();
        params.validate().expect("invalid LigeritoParams");
        let dims = params.dims.clone();
        let (mu0, nu0) = dims[0];
        let n = (mu0 + nu0) as usize;
        assert_eq!(r.len(), n, "point length mismatch");
        let rr = params.r_levels();

        // E_0 (the committed top matrix), cached across opens.
        let e0 = self
            .top
            .take()
            .unwrap_or_else(|| encode_matrix(&self.t, mu0, nu0));

        // Level-0 fold at r[0..nu0): bind the LOW nu0 variables in order.
        let mut v_cur = self.t.clone();
        for j in 0..nu0 as usize {
            mle_bind(&mut v_cur, r[j]);
        }
        debug_assert_eq!(v_cur.len(), 1usize << mu0);
        debug_assert_eq!(mle_eval(&v_cur, &r[nu0 as usize..]), v, "fold-at-r identity");

        let mut roots: Vec<[u8; 32]> = Vec::new();
        let mut rows_out: Vec<Vec<Vec<K>>> = Vec::new();
        let mut paths_out: Vec<Vec<Vec<[u8; 32]>>> = Vec::new();
        let mut rounds: Vec<[K; 3]> = Vec::new();
        let mut challenges: Vec<K> = Vec::new(); // all PCS_ROUND challenges, in order

        // cm_1 (if levels follow), root absorbed before the level-0 queries.
        let mut mat: Option<EncodedMatrix> = None;
        if rr >= 1 {
            let (mu1, nu1) = dims[1];
            let m = encode_matrix(&v_cur, mu1, nu1);
            tr.absorb_bytes(dom::PCS, &m.root());
            roots.push(m.root());
            mat = Some(m);
        }

        // Q_0 on E_0.
        let s0 = query_count(&params, 0);
        let q0 = sample_queries(tr, e0.rows_total(), s0);
        let opened0 = e0.open_rows(&q0);
        for (rb, _) in &opened0 {
            tr.absorb_bytes(dom::PCS, rb);
        }
        rows_out.push(q0.iter().map(|&q| e0.row(q)).collect());
        paths_out.push(opened0.iter().map(|(_, p)| p.clone()).collect());
        let alpha0 = tr.challenge_field(dom::PCS);
        let lambda = tr.challenge_field(dom::PCS);

        // g1 = lambda*eq(r_hi, .) + sum_t alpha0^t L_{x_t}(.); enforced0; C1.
        let mut g = eq_table(&r[nu0 as usize..]);
        for gb in g.iter_mut() {
            *gb = lambda.mul(*gb);
        }
        let xs0: Vec<K> = q0
            .iter()
            .map(|&q| tower::point(mu0 + 2, q as u64))
            .collect();
        add_lagrange_terms(&mut g, &xs0, alpha0, K::ONE);
        let eqfold = eq_table(&r[..nu0 as usize]);
        let enforced0 = enforced_from_rows(&rows_out[0], &eqfold, alpha0);
        let mut claim = lambda.mul(v) + enforced0;
        #[cfg(debug_assertions)]
        {
            let mut tot = K::ZERO;
            for i in 0..v_cur.len() {
                tot = tot + v_cur[i].mul(g[i]);
            }
            debug_assert_eq!(tot, claim, "level-0 claimed-sum identity");
        }

        // Levels 1..R.
        for i in 1..=rr {
            let (mui, nui) = dims[i];
            for _ in 0..nui {
                let rp = round_poly(&v_cur, &g);
                debug_assert_eq!(rp[0] + rp[1], claim, "round sum mismatch (prover)");
                tr.absorb_fields(dom::PCS, &rp);
                rounds.push(rp);
                let c = tr.challenge_field(dom::PCS);
                challenges.push(c);
                claim = round_eval(&rp, c);
                mle_bind(&mut v_cur, c);
                mle_bind(&mut g, c);
            }
            debug_assert_eq!(v_cur.len(), 1usize << mui);

            // cm_{i+1} first (root absorbed), then queries on E_i.
            let mut next_mat: Option<EncodedMatrix> = None;
            if i < rr {
                let (mun, nun) = dims[i + 1];
                let m = encode_matrix(&v_cur, mun, nun);
                tr.absorb_bytes(dom::PCS, &m.root());
                roots.push(m.root());
                next_mat = Some(m);
            }

            let em = mat.as_ref().expect("E_i committed at a previous level");
            let si = query_count(&params, i);
            let qi = sample_queries(tr, em.rows_total(), si);
            let opened = em.open_rows(&qi);
            for (rb, _) in &opened {
                tr.absorb_bytes(dom::PCS, rb);
            }
            let rows: Vec<Vec<K>> = qi.iter().map(|&q| em.row(q)).collect();
            rows_out.push(rows.clone());
            paths_out.push(opened.iter().map(|(_, p)| p.clone()).collect());

            let alpha = tr.challenge_field(dom::PCS);
            let beta = tr.challenge_field(dom::PCS);
            let rsi = eq_table(&challenges[challenges.len() - nui as usize..]);
            let enforced = enforced_from_rows(&rows, &rsi, alpha);
            let xs: Vec<K> = qi
                .iter()
                .map(|&q| tower::point(mui + 2, q as u64))
                .collect();
            add_lagrange_terms(&mut g, &xs, alpha, beta);
            claim = claim + beta.mul(enforced);
            #[cfg(debug_assertions)]
            {
                let mut tot = K::ZERO;
                for b in 0..v_cur.len() {
                    tot = tot + v_cur[b].mul(g[b]);
                }
                debug_assert_eq!(tot, claim, "glue identity at level {i}");
            }

            if i < rr {
                mat = next_mat;
            }
        }

        // Final rounds.
        while v_cur.len() > 1 {
            let rp = round_poly(&v_cur, &g);
            debug_assert_eq!(rp[0] + rp[1], claim, "final round sum mismatch (prover)");
            tr.absorb_fields(dom::PCS, &rp);
            rounds.push(rp);
            let c = tr.challenge_field(dom::PCS);
            claim = round_eval(&rp, c);
            mle_bind(&mut v_cur, c);
            mle_bind(&mut g, c);
        }
        let w = v_cur[0];
        debug_assert_eq!(w.mul(g[0]), claim, "terminal identity (prover)");

        self.top = Some(e0);
        LigeritoProof {
            roots,
            rows: rows_out,
            paths: paths_out,
            rounds,
            w,
        }
    }
}

/// Verifier: recomputes every challenge in the prover's order, checks Merkle
/// paths per level, the sum-check state machine, and the terminal identity.
pub fn verify(
    params: &LigeritoParams,
    cm: &[u8; 32],
    r: &[K],
    v: K,
    proof: &LigeritoProof,
    tr: &mut Transcript,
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
    if proof.roots.len() != rr
        || proof.rows.len() != rr + 1
        || proof.paths.len() != rr + 1
        || proof.rounds.len() != mu0 as usize
    {
        return false;
    }

    // Level 0.
    if rr >= 1 {
        tr.absorb_bytes(dom::PCS, &proof.roots[0]);
    }
    let s0 = query_count(params, 0);
    let q0 = match sample_queries_capped(tr, 4usize << mu0, s0) {
        Some(q) => q,
        None => return false,
    };
    if proof.rows[0].len() != s0 || proof.paths[0].len() != s0 {
        return false;
    }
    for (t, &q) in q0.iter().enumerate() {
        let rb = rows_to_bytes(&proof.rows[0][t]);
        if rb.len() != (1usize << dims[0].1) * 16 {
            return false;
        }
        tr.absorb_bytes(dom::PCS, &rb);
        if !verify_row(cm, q, &rb, &proof.paths[0][t]) {
            return false;
        }
    }
    let alpha0 = tr.challenge_field(dom::PCS);
    let lambda = tr.challenge_field(dom::PCS);

    // Verifier g-table (built eagerly, same values as the prover's).
    let mut g = eq_table(&r[nu0 as usize..]);
    for gb in g.iter_mut() {
        *gb = lambda.mul(*gb);
    }
    let xs0: Vec<K> = q0
        .iter()
        .map(|&q| tower::point(mu0 + 2, q as u64))
        .collect();
    add_lagrange_terms(&mut g, &xs0, alpha0, K::ONE);
    let eqfold = eq_table(&r[..nu0 as usize]);
    let enforced0 = enforced_from_rows(&proof.rows[0], &eqfold, alpha0);
    let mut claim = lambda.mul(v) + enforced0;

    let mut round_idx = 0usize;
    let mut challenges: Vec<K> = Vec::new();
    for i in 1..=rr {
        let (mui, nui) = dims[i];
        for _ in 0..nui {
            let rp = proof.rounds[round_idx];
            round_idx += 1;
            if rp[0] + rp[1] != claim {
                return false;
            }
            tr.absorb_fields(dom::PCS, &rp);
            let c = tr.challenge_field(dom::PCS);
            challenges.push(c);
            claim = round_eval(&rp, c);
            mle_bind(&mut g, c);
        }

        if i < rr {
            tr.absorb_bytes(dom::PCS, &proof.roots[i]);
        }
        let em_rows = 4usize << mui;
        let si = query_count(params, i);
        let qi = match sample_queries_capped(tr, em_rows, si) {
            Some(q) => q,
            None => return false,
        };
        if proof.rows[i].len() != si
            || proof.paths[i].len() != si
            || proof.rows[i].iter().any(|row| row.len() != 1usize << nui)
        {
            return false;
        }
        // E_i's root: level 1 opened against cm_1 = proof.roots[0]; level i
        // against proof.roots[i-1].
        let root = &proof.roots[i - 1];
        for (t, &q) in qi.iter().enumerate() {
            let rb = rows_to_bytes(&proof.rows[i][t]);
            tr.absorb_bytes(dom::PCS, &rb);
            if !verify_row(root, q, &rb, &proof.paths[i][t]) {
                return false;
            }
        }
        let alpha = tr.challenge_field(dom::PCS);
        let beta = tr.challenge_field(dom::PCS);
        let rsi = eq_table(&challenges[challenges.len() - nui as usize..]);
        let enforced = enforced_from_rows(&proof.rows[i], &rsi, alpha);
        let xs: Vec<K> = qi
            .iter()
            .map(|&q| tower::point(mui + 2, q as u64))
            .collect();
        add_lagrange_terms(&mut g, &xs, alpha, beta);
        claim = claim + beta.mul(enforced);
    }

    // Final rounds.
    while round_idx < proof.rounds.len() {
        let rp = proof.rounds[round_idx];
        round_idx += 1;
        if rp[0] + rp[1] != claim {
            return false;
        }
        tr.absorb_fields(dom::PCS, &rp);
        let c = tr.challenge_field(dom::PCS);
        claim = round_eval(&rp, c);
        mle_bind(&mut g, c);
    }
    // Terminal: w * g == last round value at the last challenge.
    proof.w.mul(g[0]) == claim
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

impl LigeritoProof {
    /// Canonical byte serialization: roots | rows | paths | rounds | w.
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
        out.extend_from_slice(&self.w.canonical_bytes());
        let _ = params;
        out
    }

    /// Inverse of `to_bytes` (sizes derived from params); structural checks
    /// happen in `verify`.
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
        for (i, &(_mu, nu)) in dims.iter().enumerate() {
            let s = query_count(params, i);
            let mut level = Vec::with_capacity(s);
            for _ in 0..s {
                let mut row = Vec::with_capacity(1usize << nu);
                for _ in 0..(1usize << nu) {
                    let b = take(16, &mut off)?;
                    row.push(K::from_canonical_bytes(b.try_into().ok()?));
                }
                level.push(row);
            }
            rows.push(level);
        }
        let _ = mu0;
        let mut paths = Vec::with_capacity(rr + 1);
        for (i, &(mu, _nu)) in dims.iter().enumerate() {
            let s = query_count(params, i);
            let depth = (mu + 2) as usize;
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
            let mut rp = [K::ZERO; 3];
            for x in rp.iter_mut() {
                let b = take(16, &mut off)?;
                *x = K::from_canonical_bytes(b.try_into().ok()?);
            }
            rounds.push(rp);
        }
        let wb = take(16, &mut off)?;
        let w = K::from_canonical_bytes(wb.try_into().ok()?);
        if off != bytes.len() {
            return None;
        }
        Some(LigeritoProof {
            roots,
            rows,
            paths,
            rounds,
            w,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commit::{commit, set_encode_threads};

    fn splitmix(s: &mut u64) -> u64 {
        *s = s.wrapping_add(0x9E3779B97F4A7C15);
        let z = *s;
        let z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB)
    }

    pub(crate) fn rand_k(s: &mut u64) -> K {
        K(((splitmix(s) as u128) << 64) | splitmix(s) as u128)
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

    fn stmt_transcript(cm: &[u8; 32], r: &[K], v: K) -> Transcript {
        let mut tr = Transcript::new("mpcs-ligerito-test");
        tr.absorb_bytes(dom::PCS, cm);
        let mut rb = Vec::new();
        for x in r {
            rb.extend_from_slice(&x.canonical_bytes());
        }
        tr.absorb_bytes(dom::PCS, &rb);
        tr.absorb_field(dom::PCS, v);
        tr
    }

    fn run_instance(seed: u64, dims: Vec<(u32, u32)>, queries: usize) -> bool {
        let params = LigeritoParams::new(dims, queries);
        let n = (params.dims[0].0 + params.dims[0].1) as usize;
        let mut s = seed;
        let t: Vec<K> = (0..(1usize << n)).map(|_| rand_k(&mut s)).collect();
        let r: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
        let v = mle_eval(&t, &r);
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

    #[test]
    fn roundtrip_single_level_and_edge_dims() {
        // R = 0 (single level) and mu_R = 0 schedules.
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

    #[test]
    fn identity_level0_row_fold_and_sum() {
        // sum_b V1(b) L_x(b) == rs_extend(V1)[x] == <row_x, eq(r_low, .)>
        use crate::rs::rs_extend;
        let mut s = 0xABCDu64;
        let (mu0, nu0) = (4u32, 3u32);
        let n = (mu0 + nu0) as usize;
        let t: Vec<K> = (0..(1usize << n)).map(|_| rand_k(&mut s)).collect();
        let r: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
        let mut v1 = t.clone();
        for j in 0..nu0 {
            mle_bind(&mut v1, r[j as usize]);
        }
        let ext = rs_extend(&v1);
        let (_, m) = commit(&t, &LigeritoParams::new(vec![(mu0, nu0)], 4));
        let eqf = eq_table(&r[..nu0 as usize]);
        for q in [0usize, 1, 7, 20, 63] {
            let row = m.row(q);
            let mut dot = K::ZERO;
            for (a, b) in row.iter().zip(eqf.iter()) {
                dot = dot + a.mul(*b);
            }
            let x = tower::point(mu0 + 2, q as u64);
            let lrow = lagrange_row(x, mu0);
            let mut acc = K::ZERO;
            for b in 0..(1usize << mu0) {
                acc = acc + v1[b].mul(lrow[b]);
            }
            assert_eq!(dot, ext[q], "row fold identity at q={q}");
            assert_eq!(acc, ext[q], "lagrange sum identity at q={q}");
        }
    }

    #[test]
    fn wrong_v_and_wrong_r_rejected() {
        let params = LigeritoParams::new(dims_for(8), 24);
        let n = 8usize;
        let mut s = 0x51u64;
        let t: Vec<K> = (0..(1usize << n)).map(|_| rand_k(&mut s)).collect();
        let r: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
        let v = mle_eval(&t, &r);
        let (cm, _) = commit(&t, &params);
        let mut prover = LigeritoProver::new(params.clone(), t);
        let mut tr = stmt_transcript(&cm, &r, v);
        let proof = prover.open(&mut tr, &r, v);

        let mut vtr = stmt_transcript(&cm, &r, v + K::ONE);
        assert!(!verify(&params, &cm, &r, v + K::ONE, &proof, &mut vtr));

        let mut r2 = r.clone();
        r2[3] = r2[3] + K::ONE;
        let mut vtr2 = stmt_transcript(&cm, &r2, v);
        assert!(!verify(&params, &cm, &r2, v, &proof, &mut vtr2));
    }

    #[test]
    fn determinism_across_runs_and_threads() {
        let params = LigeritoParams::new(dims_for(10), 24);
        let n = 10usize;
        let mut s = 0x77u64;
        let t: Vec<K> = (0..(1usize << n)).map(|_| rand_k(&mut s)).collect();
        let r: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
        let v = mle_eval(&t, &r);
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
        assert!(verify(&params, &cm, &r, v, &p1_last(&b1, &params), &mut vtr));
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
        let r: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
        let v = mle_eval(&t, &r);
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

    fn stmt(cm: &[u8; 32], r: &[K], v: K) -> Transcript {
        let mut tr = Transcript::new("mpcs-ligerito-test");
        tr.absorb_bytes(dom::PCS, cm);
        let mut rb = Vec::new();
        for x in r {
            rb.extend_from_slice(&x.canonical_bytes());
        }
        tr.absorb_bytes(dom::PCS, &rb);
        tr.absorb_field(dom::PCS, v);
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

        let mut rs: Vec<Vec<K>> = Vec::new();
        for _ in 0..2 {
            rs.push((0..n).map(|_| rand_k(&mut s)).collect());
        }
        let t_snapshot = prover.table().to_vec();
        let vs: Vec<K> = rs.iter().map(|r| mle_eval(&t_snapshot, r)).collect();

        let mut proofs = Vec::new();
        for k in 0..2 {
            let mut tr = stmt(&cm, &rs[k], vs[k]);
            let proof = prover.open(&mut tr, &rs[k], vs[k]);
            let bytes = proof.to_bytes(&params);
            // determinism per statement: reopen with a fresh transcript
            let mut tr2 = stmt(&cm, &rs[k], vs[k]);
            let proof2 = prover.open(&mut tr2, &rs[k], vs[k]);
            assert_eq!(bytes, proof2.to_bytes(&params), "statement {k} not deterministic");
            let mut vtr = stmt(&cm, &rs[k], vs[k]);
            assert!(verify(&params, &cm, &rs[k], vs[k], &proof, &mut vtr), "statement {k}");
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
        let r: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
        let v = mle_eval(&t, &r);
        let (cm, _) = commit(&t, &params);
        let mut prover = LigeritoProver::new(params.clone(), t);
        let mut tr = stmt(&cm, &r, v);
        let proof = prover.open(&mut tr, &r, v);
        // different point, honest value
        let r2: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
        let v2 = mle_eval(prover.table(), &r2);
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

    /// W3's soundness-modeled schedule must drive the full protocol unchanged.
    #[test]
    fn w3_params_schedule_roundtrip() {
        for (n, seed) in [(8u32, 1u64), (10, 2), (12, 3), (14, 4), (16, 5)] {
            let p = params::params_for_log_len(n);
            let my = MyParams {
                dims: p.dims.clone(),
                queries: p.queries,
                log_inv_rate: p.log_inv_rate,
            };
            let nvars = n as usize;
            let mut s = seed.wrapping_mul(0x1DEA_0000_0000_0001);
            let t: Vec<K> = (0..(1usize << nvars)).map(|_| rand_k(&mut s)).collect();
            let r: Vec<K> = (0..nvars).map(|_| rand_k(&mut s)).collect();
            let v = mle_eval(&t, &r);
            let (cm, _) = commit(&t, &my);
            let mut prover = LigeritoProver::new(my.clone(), t);
            let mut tr = Transcript::new("mpcs-ligerito-w3sched");
            tr.absorb_bytes(dom::PCS, &cm);
            tr.absorb_fields(dom::PCS, &r);
            tr.absorb_field(dom::PCS, v);
            let proof = prover.open(&mut tr, &r, v);
            let mut vtr = Transcript::new("mpcs-ligerito-w3sched");
            vtr.absorb_bytes(dom::PCS, &cm);
            vtr.absorb_fields(dom::PCS, &r);
            vtr.absorb_field(dom::PCS, v);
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
    use crate::ringswitch::lift_bits;

    fn mle_eval_bits(table: &[u8], point: &[K]) -> K {
        let ktab: Vec<K> = table.iter().map(|&b| K::from_bool(b == 1)).collect();
        mle_eval(&ktab, point)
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
            let r: Vec<K> = (0..n as usize).map(|_| rand_k(&mut s)).collect();
            let v = mle_eval(&t, &r);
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
        let comp_lens = [7usize, 6, 5];
        let layout = MosaicLayout::new(&comp_lens).expect("layout");
        let comps: Vec<Vec<u8>> = comp_lens.iter().map(|&n| rand_bits(&mut s, 1 << n)).collect();
        let g_bits = build_g(&layout, &comps.iter().map(|c| c.as_slice()).collect::<Vec<_>>());
        let packed = lift_bits(&g_bits); // P_G
        let l_prime = packed.len().trailing_zeros();

        // claims on each component
        let mut claims: Vec<(usize, Vec<K>, K)> = Vec::new();
        for (i, &n) in comp_lens.iter().enumerate() {
            let r_i: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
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
            tr.absorb_fields(dom::MOSAIC, r_i);
            tr.absorb_field(dom::MOSAIC, *v_i);
        }
        let batch = prove_batch(&mut tr, &layout, &g_bits, &claims);
        // Verifier replays on its own identically-seeded transcript.
        let mut vt = Transcript::new("mpcs-mosaic-e2e");
        vt.absorb_bytes(dom::PCS, &cm);
        for (i, r_i, v_i) in &claims {
            vt.absorb_u32(dom::MOSAIC, *i as u32);
            vt.absorb_fields(dom::MOSAIC, r_i);
            vt.absorb_field(dom::MOSAIC, *v_i);
        }
        verify_batch(
            &mut vt,
            &layout,
            &claims,
            &batch.round_msgs,
            batch.v_G,
        )
        .expect("mosaic batch verifies");

        // ONE Ligerito open for the packed table claim
        let mut prover = LigeritoProver::new(params.clone(), packed);
        let proof = prover.open(&mut tr, &batch.r_G, batch.v_G);
        assert!(verify(
            &params,
            &cm,
            &batch.r_G,
            batch.v_G,
            &proof,
            &mut vt
        ));

        // wrong terminal claim rejected
        let mut tr2 = Transcript::new("mpcs-mosaic-e2e");
        tr2.absorb_bytes(dom::PCS, &cm);
        for (i, r_i, v_i) in &claims {
            tr2.absorb_u32(dom::MOSAIC, *i as u32);
            tr2.absorb_fields(dom::MOSAIC, r_i);
            tr2.absorb_field(dom::MOSAIC, *v_i);
        }
        let batch2 = prove_batch(&mut tr2, &layout, &g_bits, &claims);
        let mut vt2 = Transcript::new("mpcs-mosaic-e2e");
        vt2.absorb_bytes(dom::PCS, &cm);
        for (i, r_i, v_i) in &claims {
            vt2.absorb_u32(dom::MOSAIC, *i as u32);
            vt2.absorb_fields(dom::MOSAIC, r_i);
            vt2.absorb_field(dom::MOSAIC, *v_i);
        }
        verify_batch(&mut vt2, &layout, &claims, &batch2.round_msgs, batch2.v_G)
            .expect("replay verifies");
        assert!(!verify(
            &params,
            &cm,
            &batch2.r_G,
            batch2.v_G + K::ONE,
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

    #[allow(clippy::type_complexity)]
    fn make_proof(seed: u64, dims: Vec<(u32, u32)>, queries: usize) -> (MyParams, [u8; 32], Vec<K>, K, LigeritoProof) {
        let params = MyParams::new(dims, queries);
        let n = (params.dims[0].0 + params.dims[0].1) as usize;
        let mut s = seed;
        let t: Vec<K> = (0..(1usize << n)).map(|_| rand_k(&mut s)).collect();
        let r: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
        let v = mle_eval(&t, &r);
        let (cm, _) = commit(&t, &params);
        let mut prover = LigeritoProver::new(params.clone(), t);
        let mut tr = Transcript::new("mpcs-size-test");
        tr.absorb_bytes(dom::PCS, &cm);
        let proof = prover.open(&mut tr, &r, v);
        (params, cm, r, v, proof)
    }

    /// Serialized proof length must equal the §4 size model:
    /// sum_i S_i*2^{nu_i}*16 + S_i*(mu_i+2)*32 per level + 3*16*mu0 + R*32 + 16.
    #[test]
    fn proof_size_matches_design_model() {
        let dims = vec![(6u32, 4u32), (2, 4)]; // N=10, R=1, every level has rows >= S
        let queries = 16usize;
        let (params, _cm, _r, _v, proof) = make_proof(0xA1, dims.clone(), queries);
        let bytes = proof.to_bytes(&params);
        let mut model = 0usize;
        for (i, &(mu, nu)) in dims.iter().enumerate() {
            let s = queries.min(4usize << mu);
            model += s * (1usize << nu) * 16; // rows
            model += s * (mu as usize + 2) * 32; // merkle paths
        }
        model += 3 * 16 * dims[0].0 as usize; // round messages
        model += (dims.len() - 1) * 32; // roots
        model += 16; // w
        assert_eq!(bytes.len(), model, "proof size vs §4 model");
        // and W3's modeled_bytes_per_opening agrees (it clamps S per level too)
        let w3p = w3::LigeritoParams {
            dims: dims.clone(),
            queries,
            log_inv_rate: 2,
        };
        assert_eq!(bytes.len() as u64, w3::modeled_bytes_per_opening(&w3p));
    }

    #[test]
    fn truncated_and_extended_serializations_rejected() {
        let (params, cm, r, v, proof) = make_proof(0xB2, vec![(3, 5)], 8);
        let bytes = proof.to_bytes(&params);
        assert!(LigeritoProof::from_bytes(&bytes[..bytes.len() - 1], &params).is_none());
        assert!(LigeritoProof::from_bytes(&bytes[..bytes.len() - 16], &params).is_none());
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

    /// Full byte-flip sweep on a recursive (R=1) schedule: roots, both levels'
    /// rows/paths, round polys and w are all covered by the serialization.
    #[test]
    fn flip_any_byte_rejected_multilevel() {
        let dims = vec![(4u32, 6u32), (0, 4)]; // N=10, R=1, clamp at level 1
        let params = MyParams::new(dims, 24);
        let n = 10usize;
        let mut s = 0xC0FFEEu64;
        let t: Vec<K> = (0..(1usize << n)).map(|_| rand_k(&mut s)).collect();
        let r: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
        let v = mle_eval(&t, &r);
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
