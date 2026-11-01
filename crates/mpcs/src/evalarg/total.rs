//! Joint authenticated-fold evaluation argument for several committed tables.
//!
//! This is an explicit multi-oracle extension of the canonical evaluation
//! argument. It authenticates each top oracle, then uses ONE joint sum-check
//! and ONE shared terminal Ligerito proof. It does not invoke independent
//! evaluation arguments for the input roots. See totalpcs-a/design.md for the
//! identities, transcript order and outstanding extraction/security review.

use super::*;
use crate::mosaic::MosaicLayout;
use crate::params::{params_for_log_len, MAX_LOG_LEN};

const VERSION: &[u8; 8] = b"MTPCSv01";
const MAX_TABLES: usize = 64;

/// Verifier-owned ordered statement. Labels distinguish witness/program tables;
/// the verifier must supply the complete list, including every residual claim.
#[derive(Clone, Debug)]
pub struct Statement {
    pub label: u32,
    pub params: LigeritoParams,
    pub root: [u8; 32],
    pub point: Vec<F256>,
    pub value: F256,
}

/// Owned table and canonical encoded matrix, prepared before evaluation draws.
/// `open` checks that the supplied matrix has the expected root and geometry.
pub struct ProverInput {
    pub statement: Statement,
    pub table: Vec<K>,
    pub matrix: EncodedMatrix,
}

#[derive(Clone, Debug)]
pub struct TopOpening {
    pub rows: Vec<Vec<K>>,
    pub paths: Vec<Vec<[u8; 32]>>,
}

/// There are no independent input-root evaluation proofs in this structure.
/// `folded_root` is an internal recursive commitment, made before row queries.
#[derive(Clone, Debug)]
pub struct TotalProof {
    pub folded_root: [u8; 32],
    pub top: Vec<TopOpening>,
    pub rounds: Vec<[F256; 3]>,
    pub terminal_value: F256,
    pub terminal: LigeritoProof,
}

/// Exact wire bytes derived from the verifier's oracle list, including fully
/// revealed small oracles (whose query count is clamped to their row count).
/// This is codec accounting, not an extraction or soundness certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ByteBreakdown {
    pub framing: usize,
    pub source_rows: usize,
    pub source_paths: usize,
    pub joint_rounds: usize,
    pub joint_value: usize,
    pub terminal: usize,
    pub total: usize,
}

pub fn byte_breakdown(statements: &[Statement]) -> Result<ByteBreakdown, String> {
    let (ml, terminal) = geometry(statements)?;
    let count = || -> Option<ByteBreakdown> {
        let mut rows = 0usize;
        let mut paths = 0usize;
        for s in statements {
            let q = query_count(&s.params, 0);
            rows = rows.checked_add(q.checked_mul(matrix_cols(&s.params, 0))?.checked_mul(16)?)?;
            let depth = (s.params.dims[0].0 + s.params.log_inv_rate) as usize;
            paths = paths.checked_add(q.checked_mul(depth)?.checked_mul(32)?)?;
        }
        // Reuse the canonical codec model, including its disclosed bottom
        // oracle. This joint layer must not maintain an older terminal format.
        let last = usize::try_from(crate::params::modeled_bytes_per_opening(&terminal)).ok()?;
        let joint_rounds = ml.l().checked_mul(96)?;
        let total = 40usize.checked_add(rows)?.checked_add(paths)?
            .checked_add(joint_rounds)?.checked_add(32)?.checked_add(last)?;
        Some(ByteBreakdown { framing: 40, source_rows: rows, source_paths: paths,
            joint_rounds, joint_value: 32, terminal: last, total })
    };
    count().ok_or_else(|| "total PCS: wire length overflow".into())
}

fn geometry(statements: &[Statement]) -> Result<(MosaicLayout, LigeritoParams), String> {
    if statements.is_empty() || statements.len() > MAX_TABLES {
        return Err("total PCS: table count outside 1..=64".into());
    }
    let mut lens = Vec::new();
    for (i, s) in statements.iter().enumerate() {
        if s.params.dims.is_empty()
            || s.params.dims.len() > MAX_LOG_LEN as usize
            || s.params
                .dims
                .iter()
                .any(|&(m, n)| m > MAX_LOG_LEN || n > MAX_LOG_LEN)
        {
            return Err("total PCS: unsupported schedule".into());
        }
        s.params.validate()?;
        let (mu, nu) = s.params.dims[0];
        // Bound shifts, allocations and canonical terminal schedule lookup.
        if mu > MAX_LOG_LEN
            || nu > MAX_LOG_LEN
            || mu + nu > MAX_LOG_LEN
            || s.point.len() != (mu + nu) as usize
            || s.params
                .dims
                .iter()
                .any(|&(m, n)| m > MAX_LOG_LEN || n > MAX_LOG_LEN)
        {
            return Err("total PCS: unsupported table/point geometry".into());
        }
        if i > 0 && statements[i - 1].label >= s.label {
            return Err("total PCS: labels must be strictly increasing".into());
        }
        lens.push(mu as usize);
    }
    let mut l = lens.iter().copied().max().unwrap().max(5);
    let ml = loop {
        if l + 1 > MAX_LOG_LEN as usize {
            return Err("total PCS: joint table outside canonical PCS envelope".into());
        }
        if let Ok(layout) = MosaicLayout::with_log_len(&lens, l) {
            break layout;
        }
        l += 1;
    };
    let params = params_for_log_len((ml.l() + 1) as u32);
    Ok((ml, params))
}

/// Canonical parameters of the ONE shared terminal oracle. Exposed for the
/// outer verifier's conditional query-error accounting; this is not a complete
/// soundness certificate.
pub fn terminal_params(statements: &[Statement]) -> Result<LigeritoParams, String> {
    Ok(geometry(statements)?.1)
}

/// Local public-coin field charges, in units of 1/|F256|. This excludes
/// proximity/folding, original batching/ring switching, terminal Ligerito,
/// Merkle extraction and the noninteractive compiler. Fixed recovered oracles
/// and the shared terminal's genuine evaluation are required premises.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConditionalFieldBudget {
    pub source_power_isolation: u128,
    pub source_claim_isolation: u128,
    pub independent_source_mixing: u128,
    pub joint_sumcheck: u128,
    pub top_rows: Vec<crate::proximity::RowGeometry>,
}

pub fn conditional_field_budget(statements: &[Statement]) -> Result<ConditionalFieldBudget, String> {
    let (ml, _) = geometry(statements)?;
    let top_rows: Vec<_> = statements.iter()
        .map(|s| crate::proximity::RowGeometry::for_level(&s.params, 0))
        .collect::<Result<_, _>>()?;
    Ok(ConditionalFieldBudget {
        source_power_isolation: top_rows.iter().map(|g| (g.queries - 1) as u128).sum(),
        source_claim_isolation: statements.len() as u128,
        independent_source_mixing: 1,
        joint_sumcheck: 2 * ml.l() as u128,
        top_rows,
    })
}

fn absorb_statements(tr: &mut Transcript, statements: &[Statement]) {
    tr.absorb_bytes(dom::PCS, VERSION);
    tr.absorb_u32(dom::PCS, statements.len() as u32);
    for s in statements {
        tr.absorb_u32(dom::PCS, s.label);
        tr.absorb_bytes(dom::PCS, &s.root);
        tr.absorb_u32(dom::PCS, s.params.dims.len() as u32);
        for &(mu, nu) in &s.params.dims {
            tr.absorb_u32(dom::PCS, mu);
            tr.absorb_u32(dom::PCS, nu);
        }
        tr.absorb_bytes(dom::PCS, &(s.params.queries as u64).to_le_bytes());
        tr.absorb_u32(dom::PCS, s.params.log_inv_rate);
        tr.absorb_u32(
            dom::PCS,
            match s.params.basis {
                PcsBasis::Tensor => 0,
                PcsBasis::Lagrange => 1,
            },
        );
        tr.absorb_u32(dom::PCS, s.point.len() as u32);
        absorb_f256s(tr, dom::PCS, &s.point);
        tr.absorb_field256(dom::PCS, s.value);
    }
}

fn fold_input(s: &Statement, t: &[K]) -> Vec<F256> {
    let (mu, nu) = s.params.dims[0];
    let weights = eq_table256(&s.point[..nu as usize]);
    let mut folded = vec![F256::ZERO; 1usize << mu];
    crate::commit::for_each_chunk_mut_parallel(&mut folded, |start, end, out| {
        for (b, v) in (start..end).zip(out) {
            for (c, w) in t[b * weights.len()..(b + 1) * weights.len()]
                .iter()
                .zip(&weights)
            {
                *v = v.add(F256::from_k(*c).mul(*w));
            }
        }
    });
    folded
}

/// Public row-polynomial terms and claimed scalar for a single top oracle.
/// This creates no sum-check/proof. All such terms feed the same joint identity.
fn terms(
    s: &Statement,
    queries: &[usize],
    top: &TopOpening,
    tr: &mut Transcript,
) -> (LagLevel, F256, F256, F256) {
    let alpha = tr.challenge_field256(dom::PCS);
    let lambda = tr.challenge_field256(dom::PCS);
    let gamma = tr.challenge_field256(dom::PCS);
    let (mu, nu) = s.params.dims[0];
    let eqfold = eq_table256(&s.point[..nu as usize]);
    let enforced = enforced_from_rows(&top.rows, &eqfold, alpha);
    let level = LagLevel {
        k: mu as usize,
        m: 0,
        alpha,
        weight: F256::ONE,
        xs: queries
            .iter()
            .map(|&q| tower::point(mu + s.params.log_inv_rate, q as u64))
            .collect(),
        qs: queries.iter().map(|&q| q as u64).collect(),
        basis: s.params.basis,
    };
    (level, lambda, gamma, lambda.mul(s.value).add(enforced))
}

fn shape_ok(statements: &[Statement], ml: &MosaicLayout, proof: &TotalProof) -> bool {
    if proof.top.len() != statements.len() || proof.rounds.len() != ml.l() {
        return false;
    }
    statements.iter().zip(&proof.top).all(|(s, t)| {
        let count = query_count(&s.params, 0);
        let depth = (s.params.dims[0].0 + s.params.log_inv_rate) as usize;
        t.rows.len() == count
            && t.paths.len() == count
            && t.rows.iter().all(|r| r.len() == matrix_cols(&s.params, 0))
            && t.paths.iter().all(|p| p.len() == depth)
    })
}

/// One joint proof, consuming all prepared tables. No challenge is drawn until
/// the complete statement and the joint folded commitment have been absorbed.
/// Callers must also bind all original roots in their early protocol prefix.
pub fn open(mut inputs: Vec<ProverInput>, tr: &mut Transcript) -> Result<TotalProof, String> {
    let statements: Vec<_> = inputs.iter().map(|i| i.statement.clone()).collect();
    let (ml, params) = geometry(&statements)?;
    for input in &inputs {
        let s = &input.statement;
        let (mu, nu) = s.params.dims[0];
        if input.table.len() != 1usize << (mu + nu)
            || input.matrix.root() != s.root
            || input.matrix.rows_total() != codeword_rows(&s.params, 0)
            || input.matrix.row_width() != matrix_cols(&s.params, 0)
            || input.matrix.is_shed()
        {
            return Err("total PCS: stale table/matrix/root or shape".into());
        }
    }
    absorb_statements(tr, &statements);
    let mut htable = vec![F256::ZERO; 1usize << ml.l()];
    for (i, input) in inputs.iter().enumerate() {
        let values = fold_input(&input.statement, &input.table);
        let start = ml.block_start(i);
        htable[start..start + values.len()].copy_from_slice(&values);
    }
    let split = split_table(&htable);
    let (folded_root, matrix) = crate::commit::commit(&split, &params);
    tr.absorb_bytes(dom::PCS, &folded_root);
    let mut top = Vec::new();
    let mut queries = Vec::new();
    // All rows of all original roots are fixed before any mixing coefficient.
    for input in &mut inputs {
        let s = &input.statement;
        let qs = sample_queries(tr, codeword_rows(&s.params, 0), query_count(&s.params, 0));
        let opened = input.matrix.open_rows(&qs, &input.table);
        for (row, path) in &opened {
            tr.absorb_bytes(dom::PCS, &rows_to_bytes(row));
            for node in path {
                tr.absorb_bytes(dom::PCS, node);
            }
        }
        top.push(TopOpening {
            rows: opened.iter().map(|(r, _)| r.clone()).collect(),
            paths: opened.into_iter().map(|(_, p)| p).collect(),
        });
        input.matrix.shed();
        queries.push(qs);
    }
    drop(inputs);
    let mut gtable = vec![F256::ZERO; htable.len()];
    let mut claim = F256::ZERO;
    for (i, s) in statements.iter().enumerate() {
        let (level, lambda, gamma, ci) = terms(s, &queries[i], &top[i], tr);
        let nu = s.params.dims[0].1 as usize;
        let mut gi = eq_table256(&s.point[nu..]);
        for x in &mut gi {
            *x = lambda.mul(*x);
        }
        add_query_terms(&mut gi, &queries[i], s.params.log_inv_rate,
            level.alpha, F256::ONE, level.basis);
        let start = ml.block_start(i);
        for (j, x) in gi.iter().enumerate() {
            gtable[start + j] = gamma.mul(*x);
        }
        claim = claim.add(gamma.mul(ci));
    }
    let mut rounds = Vec::new();
    let mut r = Vec::new();
    while htable.len() > 1 {
        let rp = round_poly(&htable, &gtable);
        if rp[0].add(rp[1]) != claim {
            return Err("total PCS: inconsistent joint identity".into());
        }
        absorb_f256s(tr, dom::PCS, &rp);
        let c = tr.challenge_field256(dom::PCS);
        claim = round_eval(&rp, c);
        mle_bind256(&mut htable, c);
        mle_bind256(&mut gtable, c);
        rounds.push(rp);
        r.push(c);
    }
    let terminal_value = htable[0];
    if terminal_value.mul(gtable[0]) != claim {
        return Err("total PCS: inconsistent terminal".into());
    }
    tr.absorb_field256(dom::PCS, terminal_value);
    let (r_eval, v_eval) = crate::ringswitch::pair_fold_claim(&r, terminal_value);
    // The only call to a terminal evaluation prover in the entire construction.
    let terminal = LigeritoProver::with_matrix(params, split, matrix).open(tr, &r_eval, v_eval);
    Ok(TotalProof {
        folded_root,
        top,
        rounds,
        terminal_value,
        terminal,
    })
}

/// Verifier needs only roots, public geometry and residual evaluation claims.
/// It evaluates the joint coefficient polynomial without materializing H/h or
/// accessing a program, witness, ROM or RAM0 table.
pub fn verify(statements: &[Statement], proof: &TotalProof, tr: &mut Transcript) -> bool {
    verify_core(statements, proof, tr, None)
}

/// Same verifier/terminal, with an accepted-execution authenticated-row log.
/// Source identities come from the verifier's ordered statement list.
pub fn verify_and_record(statements: &[Statement], proof: &TotalProof, tr: &mut Transcript)
    -> Option<VerifiedOracleLog>
{
    let mut log = VerifiedOracleLog::new();
    verify_core(statements, proof, tr, Some(&mut log)).then_some(log)
}

fn verify_core(statements: &[Statement], proof: &TotalProof, tr: &mut Transcript,
    mut log: Option<&mut VerifiedOracleLog>) -> bool
{
    let Ok((ml, params)) = geometry(statements) else {
        return false;
    };
    if !shape_ok(statements, &ml, proof) {
        return false;
    }
    absorb_statements(tr, statements);
    tr.absorb_bytes(dom::PCS, &proof.folded_root);
    let mut queries = Vec::new();
    for (s, t) in statements.iter().zip(&proof.top) {
        let qs = sample_queries(tr, codeword_rows(&s.params, 0), query_count(&s.params, 0));
        for ((row, path), &q) in t.rows.iter().zip(&t.paths).zip(&qs) {
            let rb = rows_to_bytes(row);
            tr.absorb_bytes(dom::PCS, &rb);
            for node in path {
                tr.absorb_bytes(dom::PCS, node);
            }
            if !verify_row(&s.root, q, &rb, path) {
                return false;
            }
        }
        if let Some(log) = log.as_deref_mut() {
            let nu = s.params.dims[0].1 as usize;
            if !log.record(OracleScope::JointSource(s.label), &s.params, 0, s.root,
                &s.point[..nu], &qs, &t.rows, &t.paths) { return false; }
        }
        queries.push(qs);
    }
    let mut levels = Vec::new();
    let mut claim = F256::ZERO;
    for (i, s) in statements.iter().enumerate() {
        let (level, lambda, gamma, ci) = terms(s, &queries[i], &proof.top[i], tr);
        claim = claim.add(gamma.mul(ci));
        levels.push((level, lambda, gamma));
    }
    let mut r = Vec::new();
    for rp in &proof.rounds {
        if rp[0].add(rp[1]) != claim {
            return false;
        }
        absorb_f256s(tr, dom::PCS, rp);
        let c = tr.challenge_field256(dom::PCS);
        r.push(c);
        claim = round_eval(rp, c);
    }
    let mut g_final = F256::ZERO;
    for (i, (level, lambda, gamma)) in levels.iter().enumerate() {
        let s = &statements[i];
        let mu = s.params.dims[0].0 as usize;
        let nu = s.params.dims[0].1 as usize;
        let mut suffix_weight = F256::ONE;
        for (j, &x) in r[mu..].iter().enumerate() {
            suffix_weight = suffix_weight.mul(if (ml.suffix(i) >> j) & 1 == 0 {
                F256::ONE.add(x)
            } else {
                x
            });
        }
        let gi = lambda
            .mul(eq_points256(&s.point[nu..], &r[..mu]))
            .add(lag_level_sum(level, &r[..mu]));
        g_final = g_final.add(suffix_weight.mul(*gamma).mul(gi));
    }
    if proof.terminal_value.mul(g_final) != claim {
        return false;
    }
    tr.absorb_field256(dom::PCS, proof.terminal_value);
    let (r_eval, v_eval) = crate::ringswitch::pair_fold_claim(&r, proof.terminal_value);
    super::verify_core(
        &params,
        &proof.folded_root,
        &r_eval,
        v_eval,
        &proof.terminal,
        tr,
        log,
        OracleScope::JointTerminal,
    )
}

impl TotalProof {
    /// Fixed-shape encoding: no proof-controlled allocation counts. Geometry
    /// and the exact input oracle list come from the verifier's statement.
    pub fn to_bytes(&self, statements: &[Statement]) -> Option<Vec<u8>> {
        let (ml, params) = geometry(statements).ok()?;
        if !shape_ok(statements, &ml, self) {
            return None;
        }
        let mut out = VERSION.to_vec();
        out.extend_from_slice(&self.folded_root);
        for t in &self.top {
            for (row, path) in t.rows.iter().zip(&t.paths) {
                out.extend_from_slice(&rows_to_bytes(row));
                for node in path {
                    out.extend_from_slice(node);
                }
            }
        }
        for round in &self.rounds {
            for x in round {
                out.extend_from_slice(&x.canonical_bytes());
            }
        }
        out.extend_from_slice(&self.terminal_value.canonical_bytes());
        out.extend_from_slice(&self.terminal.to_bytes(&params));
        if out.len() != byte_breakdown(statements).ok()?.total {
            return None;
        }
        Some(out)
    }

    pub fn from_bytes(bytes: &[u8], statements: &[Statement]) -> Option<Self> {
        // Reject a truncated/extended message before allocating any row vectors.
        if bytes.len() != byte_breakdown(statements).ok()?.total {
            return None;
        }
        let (ml, params) = geometry(statements).ok()?;
        let mut c = Cursor {
            data: bytes,
            offset: 0,
        };
        if c.take(8)? != VERSION {
            return None;
        }
        let folded_root = c.take(32)?.try_into().ok()?;
        let mut top = Vec::new();
        for s in statements {
            let count = query_count(&s.params, 0);
            let width = matrix_cols(&s.params, 0);
            let depth = (s.params.dims[0].0 + s.params.log_inv_rate) as usize;
            // Check available bytes before allocating from public geometry.
            let needed = count.checked_mul(width.checked_mul(16)?.checked_add(depth * 32)?)?;
            if c.data.len().checked_sub(c.offset)? < needed {
                return None;
            }
            let mut rows = Vec::new();
            let mut paths = Vec::new();
            for _ in 0..count {
                let mut row = Vec::new();
                let mut path = Vec::new();
                for _ in 0..width {
                    row.push(K(u128::from_le_bytes(c.take(16)?.try_into().ok()?)));
                }
                for _ in 0..depth {
                    path.push(c.take(32)?.try_into().ok()?);
                }
                rows.push(row);
                paths.push(path);
            }
            top.push(TopOpening { rows, paths });
        }
        let mut rounds = Vec::new();
        for _ in 0..ml.l() {
            rounds.push([c.field()?, c.field()?, c.field()?]);
        }
        let terminal_value = c.field()?;
        let terminal = LigeritoProof::from_bytes(c.take(c.data.len() - c.offset)?, &params)?;
        Some(Self {
            folded_root,
            top,
            rounds,
            terminal_value,
            terminal,
        })
    }
}

struct Cursor<'a> {
    data: &'a [u8],
    offset: usize,
}
impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.offset.checked_add(n)?;
        let b = self.data.get(self.offset..end)?;
        self.offset = end;
        Some(b)
    }
    fn field(&mut self) -> Option<F256> {
        let lo = K(u128::from_le_bytes(self.take(16)?.try_into().ok()?));
        let hi = K(u128::from_le_bytes(self.take(16)?.try_into().ok()?));
        Some(F256 { lo, hi })
    }
}

#[cfg(test)]
mod tests;
