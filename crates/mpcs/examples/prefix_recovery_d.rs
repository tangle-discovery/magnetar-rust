//! Executable *conditional* full-oracle witness relation for the production
//! joint argument and canonical Ligerito terminal. Run with --release/offline.
//! This instrument receives entire immutable classical row oracles. It does
//! not extract them from Merkle openings or from a quantum prover. Dense
//! recovery and dense prefix identities are intentionally outside hot paths.
#[path = "../../../artifacts/noninteractive-b/extractor.rs"]
mod decoder;
#[path = "prefix_recovery_d/erasure.rs"]
mod erasure;
#[path = "prefix_recovery_d/merkle_prefix.rs"]
mod merkle_prefix;

use mfield::{tower256::F256, K};
use mhash::{dom, merkle_leaf, merkle_node, sha256, Transcript};
use mpcs::{
    commit::{commit, encode_matrix_basis, verify_row, LigeritoParams},
    evalarg::{
        self, split_table,
        total::{self, ProverInput, Statement, TotalProof},
        LigeritoProof,
    },
    mosaic::MosaicLayout,
    ringswitch::pair_fold_claim,
    rs::{lagrange_row, tensor_row, PcsBasis},
    tower,
};
use mpoly::{eq_table256, mle_eval256};
use std::time::Instant;

type R<T> = Result<T, String>;
fn ensure(b: bool, msg: &str) -> R<()> {
    if b {
        Ok(())
    } else {
        Err(msg.into())
    }
}
fn bytes(row: &[K]) -> Vec<u8> {
    row.iter().flat_map(|v| v.canonical_bytes()).collect()
}
fn blob(tr: &mut Transcript, values: &[F256]) {
    tr.absorb_bytes(
        dom::PCS,
        &values
            .iter()
            .flat_map(|v| v.canonical_bytes())
            .collect::<Vec<_>>(),
    );
}
fn size(p: &LigeritoParams, i: usize) -> (usize, usize, usize) {
    let (mu, nu) = p.dims[i];
    (
        1usize << (mu + p.log_inv_rate),
        1usize << (nu + u32::from(i > 0)),
        1usize << mu,
    )
}
#[derive(Clone)]
struct Oracle {
    rows: Vec<Vec<K>>,
}
impl Oracle {
    fn encoded(t: &[K], p: &LigeritoParams, level: usize) -> Self {
        let (mu, nu) = p.dims[level];
        let m = encode_matrix_basis(t, mu, nu + u32::from(level > 0), p.log_inv_rate, p.basis);
        Self {
            rows: (0..m.rows_total()).map(|i| m.row(i)).collect(),
        }
    }
    fn root(&self) -> [u8; 32] {
        // The arbitrary-width row framing is reconstructed directly; do not
        // call merkle_root, whose public input type hashes 32-byte values.
        let mut d: Vec<_> = self
            .rows
            .iter()
            .enumerate()
            .map(|(i, r)| merkle_leaf(i as u64, &bytes(r)))
            .collect();
        assert!(d.len().is_power_of_two());
        while d.len() > 1 {
            d = d
                .chunks_exact(2)
                .map(|x| merkle_node(&x[0], &x[1]))
                .collect();
        }
        d[0]
    }
}
#[derive(Default, Debug)]
struct Stats {
    oracles: usize,
    prefixes: usize,
    queries: usize,
    sumchecks: usize,
    glue: usize,
    disclosed: usize,
}
// In replay mode all bytes are supplied before *any* challenge is replayed.
// Build mode prepares the honest scenario's full-oracle input, separately
// from native proof production. Neither mode is a Merkle extractor.
struct Access {
    saved: Vec<Oracle>,
    replay: bool,
    next: usize,
    stats: Stats,
}
impl Access {
    fn build() -> Self {
        Self {
            saved: vec![],
            replay: false,
            next: 0,
            stats: Stats::default(),
        }
    }
    fn replay(saved: Vec<Oracle>) -> Self {
        Self {
            saved,
            replay: true,
            next: 0,
            stats: Stats::default(),
        }
    }
    fn take(
        &mut self,
        root: &[u8; 32],
        p: &LigeritoParams,
        level: usize,
        hint: Option<&[K]>,
    ) -> R<(Oracle, Vec<K>)> {
        let o = if self.replay {
            self.saved
                .get(self.next)
                .ok_or("missing full oracle at commitment prefix")?
                .clone()
        } else {
            let o = Oracle::encoded(hint.ok_or("builder needs honest table")?, p, level);
            self.saved.push(o.clone());
            o
        };
        self.next += 1;
        let (n, width, k) = size(p, level);
        ensure(
            o.rows.len() == n && o.rows.iter().all(|r| r.len() == width),
            "full-oracle geometry",
        )?;
        ensure(
            o.root() == *root,
            "oracle selected after prefix or wrong commitment",
        )?;
        let t = decoder::extract_table(
            &o.rows,
            p.dims[level].0,
            p.log_inv_rate,
            p.basis,
            (n - k) / 2,
        )
        .ok_or("no recovered joint-row witness within unique radius")?;
        self.stats.oracles += 1;
        self.stats.prefixes += 1;
        Ok((o, t))
    }
}
#[derive(Clone, Copy, PartialEq)]
enum Fault {
    None,
    MissingJointPrefix,
    MissingDisclosurePrefix,
    HalfField,
}
fn field(tr: &mut Transcript, fault: Fault) -> F256 {
    if fault == Fault::HalfField {
        F256::from_k(tr.challenge_field(dom::PCS))
    } else {
        tr.challenge_field256(dom::PCS)
    }
}
fn queries(tr: &mut Transcript, n: usize, s: usize) -> Vec<usize> {
    // In the ideal-coin model the sorted set is a uniform s-subset. Retry
    // counts are not bounded here or converted into an adversary query cap.
    let mut out = Vec::new();
    while out.len() < s {
        let q = if let Ok(n) = u32::try_from(n) {
            tr.challenge_u32(dom::PCS, n) as usize
        } else {
            tr.challenge_u64(dom::PCS, n as u64) as usize
        };
        if !out.contains(&q) {
            out.push(q);
        }
    }
    out.sort_unstable();
    out
}
fn bind(t: &mut Vec<F256>, r: F256) {
    let out: Vec<_> = t
        .chunks_exact(2)
        .map(|a| a[0] + r * (a[0] + a[1]))
        .collect();
    *t = out;
}
fn fold(t: &[F256], r: &[F256]) -> Vec<F256> {
    let mut t = t.to_vec();
    for &x in r {
        bind(&mut t, x);
    }
    t
}
fn dot(a: &[F256], b: &[F256]) -> F256 {
    assert_eq!(a.len(), b.len());
    a.iter().zip(b).fold(F256::ZERO, |s, (&x, &y)| s + x * y)
}
fn eval_poly(rp: &[F256; 3], r: F256) -> F256 {
    // Independent interpolation, rather than the source's coefficient formula.
    let xs = [F256::ZERO, F256::ONE, F256::from_k(K(2))];
    (0..3).fold(F256::ZERO, |s, i| {
        let w = (0..3)
            .filter(|&j| j != i)
            .fold(F256::ONE, |w, j| w * (r + xs[j]) * (xs[i] + xs[j]).inv());
        s + rp[i] * w
    })
}
fn dense_round(v: &[F256], g: &[F256], x: F256) -> F256 {
    v.chunks_exact(2)
        .zip(g.chunks_exact(2))
        .fold(F256::ZERO, |s, (v, g)| {
            s + (v[0] + x * (v[0] + v[1])) * (g[0] + x * (g[0] + g[1]))
        })
}
fn round(
    v: &mut Vec<F256>,
    g: &mut Vec<F256>,
    claim: &mut F256,
    rp: &[F256; 3],
    tr: &mut Transcript,
    a: &mut Access,
    fault: Fault,
) -> R<F256> {
    ensure(
        v.len() == g.len() && v.len() > 1,
        "sumcheck witness geometry",
    )?;
    ensure(*claim == dot(v, g), "false recoverable prefix relation")?;
    for (j, x) in [F256::ZERO, F256::ONE, F256::from_k(K(2))]
        .into_iter()
        .enumerate()
    {
        ensure(
            rp[j] == dense_round(v, g, x),
            "degree-two polynomial differs from recovered witness",
        )?;
    }
    ensure(rp[0] + rp[1] == *claim, "sumcheck running sum")?;
    blob(tr, rp);
    let r = field(tr, fault);
    *claim = eval_poly(rp, r);
    bind(v, r);
    bind(g, r);
    ensure(*claim == dot(v, g), "sumcheck successor recovery relation")?;
    a.stats.sumchecks += 1;
    a.stats.prefixes += 1;
    Ok(r)
}
fn row_basis(p: &LigeritoParams, level: usize, q: usize) -> Vec<F256> {
    let mu = p.dims[level].0;
    let x = tower::point(mu + p.log_inv_rate, q as u64);
    (match p.basis {
        PcsBasis::Lagrange => lagrange_row(x, mu),
        PcsBasis::Tensor => tensor_row(x, mu),
    })
    .into_iter()
    .map(F256::from_k)
    .collect()
}
fn row_fold(row: &[K], weights: &[F256], paired: bool) -> R<F256> {
    ensure(
        row.len() == weights.len() * if paired { 2 } else { 1 },
        "row fold shape",
    )?;
    let v: Vec<_> = if paired {
        row.chunks_exact(2)
            .map(|c| F256 { lo: c[0], hi: c[1] })
            .collect()
    } else {
        row.iter().copied().map(F256::from_k).collect()
    };
    Ok(dot(&v, weights))
}
fn open_rows(
    o: &Oracle,
    root: &[u8; 32],
    rows: &[Vec<K>],
    paths: &[Vec<[u8; 32]>],
    p: &LigeritoParams,
    level: usize,
    tr: &mut Transcript,
    aux_absorbed: bool,
    a: &mut Access,
) -> R<Vec<usize>> {
    let (n, _, _) = size(p, level);
    let count = p.queries.min(n);
    let qs = queries(tr, n, count);
    ensure(
        qs.windows(2).all(|w| w[0] < w[1]),
        "queries not distinct and sorted",
    )?;
    ensure(
        rows.len() == count && paths.len() == count,
        "opened rows/paths geometry",
    )?;
    for ((r, path), &q) in rows.iter().zip(paths).zip(&qs) {
        ensure(
            *r == o.rows[q],
            "opening differs from fixed full row oracle",
        )?;
        ensure(
            path.len() == (p.dims[level].0 + p.log_inv_rate) as usize,
            "auxiliary path depth",
        )?;
        let rb = bytes(r);
        ensure(
            verify_row(root, q, &rb, path),
            "invalid auxiliary Merkle opening",
        )?;
        tr.absorb_bytes(dom::PCS, &rb);
        if aux_absorbed {
            for node in path {
                tr.absorb_bytes(dom::PCS, node);
            }
        }
    }
    a.stats.queries += count;
    a.stats.prefixes += 1;
    Ok(qs)
}
fn add_rows(
    g: &mut [F256],
    p: &LigeritoParams,
    level: usize,
    qs: &[usize],
    alpha: F256,
    weight: F256,
) {
    let mut ap = F256::ONE;
    for &q in qs {
        let b = row_basis(p, level, q);
        for (x, y) in g.iter_mut().zip(b) {
            *x = *x + weight * ap * y;
        }
        ap = ap * alpha;
    }
}
fn enforced(rows: &[Vec<K>], weights: &[F256], paired: bool, alpha: F256) -> R<F256> {
    let mut out = F256::ZERO;
    let mut ap = F256::ONE;
    for row in rows {
        out = out + ap * row_fold(row, weights, paired)?;
        ap = ap * alpha;
    }
    Ok(out)
}
fn joined(split: &[K]) -> R<Vec<F256>> {
    ensure(split.len() % 2 == 0, "component split length")?;
    Ok(split
        .chunks_exact(2)
        .map(|x| F256 { lo: x[0], hi: x[1] })
        .collect())
}
fn disclose(proof: &LigeritoProof, tr: &mut Transcript, a: &mut Access, fault: Fault) {
    if fault != Fault::MissingDisclosurePrefix {
        tr.absorb_bytes(dom::PCS, b"LIGERITO-TERMINAL-V1");
        blob(tr, &proof.terminal);
    }
    a.stats.disclosed += 1;
    a.stats.prefixes += 1;
}
fn canonical(
    p: &LigeritoParams,
    root: &[u8; 32],
    point: &[F256],
    value: F256,
    proof: &LigeritoProof,
    oracle: Oracle,
    table: Vec<K>,
    tr: &mut Transcript,
    a: &mut Access,
    fault: Fault,
) -> R<()> {
    p.validate()?;
    let rr = p.r_levels();
    let (mu0, nu0) = p.dims[0];
    ensure(
        point.len() == (mu0 + nu0) as usize
            && proof.rounds.len() == mu0 as usize
            && proof.roots.len() == rr
            && proof.rows.len() == rr + 1
            && proof.paths.len() == rr + 1
            && proof.terminal.len() == 1usize << p.dims[rr].0,
        "canonical geometry",
    )?;
    let v0: Vec<_> = table.iter().copied().map(F256::from_k).collect();
    ensure(
        fold(&v0, point) == [value],
        "initial recovered canonical claim",
    )?;
    let expected = fold(&v0, &point[..nu0 as usize]);
    let (mut current, mut next) = if rr > 0 {
        tr.absorb_bytes(dom::PCS, &proof.roots[0]);
        let (o, t) = a.take(&proof.roots[0], p, 1, Some(&split_table(&expected)))?;
        (joined(&t)?, Some(o))
    } else {
        disclose(proof, tr, a, fault);
        (proof.terminal.clone(), None)
    };
    ensure(current == expected, "initial successor not recovered fold")?;
    let qs = open_rows(
        &oracle,
        root,
        &proof.rows[0],
        &proof.paths[0],
        p,
        0,
        tr,
        false,
        a,
    )?;
    let alpha = field(tr, fault);
    let lambda = field(tr, fault);
    let mut g = eq_table256(&point[nu0 as usize..]);
    for x in &mut g {
        *x = *x * lambda;
    }
    add_rows(&mut g, p, 0, &qs, alpha, F256::ONE);
    let mut claim = lambda * value
        + enforced(
            &proof.rows[0],
            &eq_table256(&point[..nu0 as usize]),
            false,
            alpha,
        )?;
    ensure(
        claim == dot(&current, &g),
        "initial canonical glue relation",
    )?;
    a.stats.glue += 1;
    a.stats.prefixes += 1;
    let mut ridx = 0;
    for i in 1..=rr {
        let (_, nu) = p.dims[i];
        let mut rs = Vec::new();
        for _ in 0..nu {
            rs.push(round(
                &mut current,
                &mut g,
                &mut claim,
                &proof.rounds[ridx],
                tr,
                a,
                fault,
            )?);
            ridx += 1;
        }
        let prior = next.take().ok_or("missing recursive full oracle")?;
        let expected = current.clone();
        let successor = if i < rr {
            tr.absorb_bytes(dom::PCS, &proof.roots[i]);
            let (o, t) = a.take(&proof.roots[i], p, i + 1, Some(&split_table(&expected)))?;
            next = Some(o);
            joined(&t)?
        } else {
            disclose(proof, tr, a, fault);
            proof.terminal.clone()
        };
        ensure(
            successor == expected,
            "recursive successor not recovered partial fold",
        )?;
        current = successor;
        let root_i = &proof.roots[i - 1];
        let qs = open_rows(
            &prior,
            root_i,
            &proof.rows[i],
            &proof.paths[i],
            p,
            i,
            tr,
            false,
            a,
        )?;
        let alpha = field(tr, fault);
        let beta = field(tr, fault);
        let e = enforced(&proof.rows[i], &eq_table256(&rs), true, alpha)?;
        add_rows(&mut g, p, i, &qs, alpha, beta);
        claim = claim + beta * e;
        ensure(
            claim == dot(&current, &g),
            "recursive glue recovery relation",
        )?;
        a.stats.glue += 1;
        a.stats.prefixes += 1;
    }
    while ridx < proof.rounds.len() {
        round(
            &mut current,
            &mut g,
            &mut claim,
            &proof.rounds[ridx],
            tr,
            a,
            fault,
        )?;
        ridx += 1;
    }
    ensure(
        current.len() == 1 && current[0] == proof.w && current[0] * g[0] == claim,
        "disclosed terminal consumer",
    )?;
    a.stats.prefixes += 1;
    Ok(())
}
fn layout(ss: &[Statement]) -> R<MosaicLayout> {
    let lens: Vec<_> = ss.iter().map(|s| s.params.dims[0].0 as usize).collect();
    let mut l = (*lens.iter().max().ok_or("empty consumer list")?).max(5);
    loop {
        if let Ok(m) = MosaicLayout::with_log_len(&lens, l) {
            return Ok(m);
        }
        l += 1;
        ensure(l <= 36, "layout range")?;
    }
}
fn statements(tr: &mut Transcript, ss: &[Statement]) {
    tr.absorb_bytes(dom::PCS, b"MTPCSv01");
    tr.absorb_u32(dom::PCS, ss.len() as u32);
    for s in ss {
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
            if s.params.basis == PcsBasis::Tensor {
                0
            } else {
                1
            },
        );
        tr.absorb_u32(dom::PCS, s.point.len() as u32);
        blob(tr, &s.point);
        tr.absorb_field256(dom::PCS, s.value);
    }
}
fn audit(
    ss: &[Statement],
    proof: &TotalProof,
    tr: &mut Transcript,
    a: &mut Access,
    hints: Option<&[Vec<K>]>,
    fault: Fault,
) -> R<()> {
    ensure(
        ss.len() == proof.top.len() && ss.windows(2).all(|s| s[0].label < s[1].label),
        "incomplete ordered consumer list",
    )?;
    let ml = layout(ss)?;
    let tp = total::terminal_params(ss)?;
    let mut originals = Vec::new();
    let mut h_hint = vec![F256::ZERO; 1usize << ml.l()];
    for (i, s) in ss.iter().enumerate() {
        let (o, t) = a.take(&s.root, &s.params, 0, hints.map(|h| h[i].as_slice()))?;
        ensure(
            mle_eval256(&t, &s.point) == s.value,
            "original consumer has no recovered witness",
        )?;
        let v: Vec<_> = t.iter().copied().map(F256::from_k).collect();
        let f = fold(&v, &s.point[..s.params.dims[0].1 as usize]);
        let st = ml.block_start(i);
        h_hint[st..st + f.len()].copy_from_slice(&f);
        originals.push((o, t));
    }
    statements(tr, ss);
    if fault != Fault::MissingJointPrefix {
        tr.absorb_bytes(dom::PCS, &proof.folded_root);
    }
    // H is recovered from a full oracle bound to its actual commitment, before
    // source queries, alpha/lambda/gamma and all joint sumcheck challenges.
    let (ho, ht) = a.take(&proof.folded_root, &tp, 0, Some(&split_table(&h_hint)))?;
    let mut h = joined(&ht)?;
    ensure(
        h == h_hint,
        "H does not contain every recovered source fold",
    )?;
    let mut qs = Vec::new();
    for ((s, t), (o, _)) in ss.iter().zip(&proof.top).zip(&originals) {
        qs.push(open_rows(
            o, &s.root, &t.rows, &t.paths, &s.params, 0, tr, true, a,
        )?);
    }
    let mut g = vec![F256::ZERO; h.len()];
    let mut claim = F256::ZERO;
    for (i, s) in ss.iter().enumerate() {
        let alpha = field(tr, fault);
        let lambda = field(tr, fault);
        let gamma = field(tr, fault);
        let nu = s.params.dims[0].1 as usize;
        let ci = lambda * s.value
            + enforced(
                &proof.top[i].rows,
                &eq_table256(&s.point[..nu]),
                false,
                alpha,
            )?;
        let mut gi = eq_table256(&s.point[nu..]);
        for x in &mut gi {
            *x = *x * lambda;
        }
        add_rows(&mut gi, &s.params, 0, &qs[i], alpha, F256::ONE);
        let st = ml.block_start(i);
        ensure(
            dot(&h[st..st + gi.len()], &gi) == ci,
            "per-consumer H residual",
        )?;
        for (j, x) in gi.into_iter().enumerate() {
            g[st + j] = gamma * x;
        }
        claim = claim + gamma * ci;
        a.stats.prefixes += 1;
    }
    ensure(claim == dot(&h, &g), "joint residual")?;
    ensure(proof.rounds.len() == ml.l(), "joint sumcheck shape")?;
    let mut r = Vec::new();
    for rp in &proof.rounds {
        r.push(round(&mut h, &mut g, &mut claim, rp, tr, a, fault)?);
    }
    ensure(
        h == [proof.terminal_value] && h[0] * g[0] == claim,
        "joint terminal recovered H consumer",
    )?;
    tr.absorb_field256(dom::PCS, proof.terminal_value);
    let (point, value) = pair_fold_claim(&r, proof.terminal_value);
    // Verify the deterministic field-pair bridge against full recovered H.
    ensure(
        mle_eval256(&ht, &point) == value,
        "fixed pair coordinate is not a uniform draw",
    )?;
    canonical(
        &tp,
        &proof.folded_root,
        &point,
        value,
        &proof.terminal,
        ho,
        ht,
        tr,
        a,
        fault,
    )?;
    ensure(a.next == a.saved.len(), "unused or substituted full oracle")?;
    Ok(())
}
fn transcript() -> Transcript {
    let mut t = Transcript::new("prefix-recovery-d-native");
    t.absorb_bytes(dom::PCS, b"verifier-owned-outer-statement");
    t
}
fn make_case(basis: PcsBasis, variant: usize) -> (Vec<Statement>, Vec<Vec<K>>, TotalProof) {
    let mut ss = Vec::new();
    let mut tables = Vec::new();
    let mut inputs = Vec::new();
    // Mixed sizes, both bases and partial/full sorted row query groups. The
    // diagnostic S=5 case is never advertised as production 120-bit security.
    for (i, (mu, nu)) in [(2, 2), (1, 3), (3, 1)].into_iter().enumerate() {
        let p = LigeritoParams {
            dims: vec![(mu, nu)],
            queries: if variant == 0 { 5 } else { 149 },
            log_inv_rate: 3,
            basis,
        };
        let t: Vec<_> = (0..1usize << (mu + nu))
            .map(|j| K((17 + 1009 * j + 31 * i) as u128))
            .collect();
        let (root, matrix) = commit(&t, &p);
        let mut fresh = Transcript::new("prefix-recovery-d-fresh-folds");
        fresh.absorb_bytes(dom::PCS, &root);
        let tail: Vec<_> = (0..mu + nu - 1)
            .map(|_| fresh.challenge_field256(dom::PCS))
            .collect();
        let (point, _) = pair_fold_claim(&tail, F256::ONE);
        let s = Statement {
            label: 10 + i as u32,
            params: p,
            root,
            value: mle_eval256(&t, &point),
            point,
        };
        ss.push(s.clone());
        tables.push(t.clone());
        inputs.push(ProverInput {
            statement: s,
            table: t,
            matrix,
        });
    }
    let proof = total::open(inputs, &mut transcript()).expect("native honest total prover");
    (ss, tables, proof)
}
fn reject(ss: &[Statement], p: &TotalProof, bundle: Vec<Oracle>, fault: Fault) -> String {
    let mut a = Access::replay(bundle);
    let mut tr = transcript();
    let r = audit(ss, p, &mut tr, &mut a, None, fault).and_then(|_| {
        let mut native = transcript();
        ensure(
            total::verify(ss, p, &mut native),
            "native verifier rejects auxiliary data",
        )?;
        ensure(
            tr.challenge_field256(dom::PCS) == native.challenge_field256(dom::PCS),
            "replay omitted a required native transcript prefix",
        )
    });
    r.expect_err("degraded relation accepted")
}
fn near_and_field_controls() -> usize {
    let p = LigeritoParams {
        dims: vec![(2, 1)],
        queries: 5,
        log_inv_rate: 2,
        basis: PcsBasis::Tensor,
    };
    let t: Vec<_> = (0..8).map(|i| K(11 + i)).collect();
    let mut o = Oracle::encoded(&t, &p, 0);
    // A single union of six corrupt rows is at the unique radius; both columns
    // are decoded and the full raw commitment is checked before any query.
    for (i, row) in o.rows.iter_mut().take(6).enumerate() {
        for (c, x) in row.iter_mut().enumerate() {
            *x = *x + K((i + c + 1) as u128);
        }
    }
    let root = o.root();
    let mut a = Access::replay(vec![o.clone()]);
    assert_eq!(a.take(&root, &p, 0, None).unwrap().1, t);
    let mut late = o.clone();
    late.rows[15][0] = late.rows[15][0] + K::ONE;
    assert!(Access::replay(vec![late]).take(&root, &p, 0, None).is_err());
    // Distinct columnwise errors have union seven, greater than radius six.
    let mut separate = Oracle::encoded(&t, &p, 0);
    for row in &mut separate.rows[..4] {
        row[0] = row[0] + K::ONE;
    }
    for row in &mut separate.rows[4..7] {
        row[1] = row[1] + K::ONE;
    }
    let root = separate.root();
    assert!(Access::replay(vec![separate])
        .take(&root, &p, 0, None)
        .is_err());
    // Concrete algebraic countercontrol for using |E| with a K-only support:
    // z^(2^128)+z vanishes on all K, while it is one at the extension generator.
    let trace_poly = |z: F256| {
        let mut q = z;
        for _ in 0..128 {
            q = q * q;
        }
        q + z
    };
    for k in [K::ZERO, K::ONE, K(37), K(u128::MAX)] {
        assert_eq!(trace_poly(F256::from_k(k)), F256::ZERO);
    }
    assert_eq!(
        trace_poly(F256 {
            lo: K::ZERO,
            hi: K::ONE
        }),
        F256::ONE
    );
    3
}
fn recursive_controls() -> (usize, usize, usize) {
    let mut cases = 0;
    let mut recovered = 0;
    let mut prefixes = 0;
    for basis in [PcsBasis::Lagrange, PcsBasis::Tensor] {
        for dims in [
            vec![(3, 2)],
            vec![(4, 1), (1, 3)],
            vec![(5, 1), (2, 3), (0, 2)],
        ] {
            let p = LigeritoParams {
                dims,
                queries: 5,
                log_inv_rate: 2,
                basis,
            };
            let n = p.dims[0].0 + p.dims[0].1;
            let t: Vec<_> = (0..1usize << n)
                .map(|i| K((23 + 311 * i) as u128))
                .collect();
            let (root, _) = commit(&t, &p);
            let mut coins = Transcript::new("canonical-prefix-d-fresh-point");
            coins.absorb_bytes(dom::PCS, &root);
            let tail: Vec<_> = (0..n - 1)
                .map(|_| coins.challenge_field256(dom::PCS))
                .collect();
            let (point, _) = pair_fold_claim(&tail, F256::ONE);
            let value = mle_eval256(&t, &point);
            let prefix = || {
                let mut tr = transcript();
                tr.absorb_bytes(dom::PCS, &root);
                blob(&mut tr, &point);
                tr.absorb_field256(dom::PCS, value);
                tr
            };
            let proof = evalarg::LigeritoProver::new(p.clone(), t.clone()).open(
                &mut prefix(),
                &point,
                value,
            );
            let mut native = prefix();
            assert!(evalarg::verify(
                &p,
                &root,
                &point,
                value,
                &proof,
                &mut native
            ));
            let checkpoint = native.challenge_field256(dom::PCS);
            let mut build = Access::build();
            let (o, msg) = build.take(&root, &p, 0, Some(&t)).unwrap();
            canonical(
                &p,
                &root,
                &point,
                value,
                &proof,
                o,
                msg,
                &mut prefix(),
                &mut build,
                Fault::None,
            )
            .unwrap();
            let mut a = Access::replay(build.saved.clone());
            let (o, msg) = a.take(&root, &p, 0, None).unwrap();
            let mut tr = prefix();
            canonical(
                &p,
                &root,
                &point,
                value,
                &proof,
                o,
                msg,
                &mut tr,
                &mut a,
                Fault::None,
            )
            .unwrap();
            assert_eq!(tr.challenge_field256(dom::PCS), checkpoint);
            assert_eq!(a.next, a.saved.len());
            for fault in [Fault::MissingDisclosurePrefix, Fault::HalfField] {
                let mut b = Access::replay(build.saved.clone());
                let (o, msg) = b.take(&root, &p, 0, None).unwrap();
                let mut altered = prefix();
                let e = canonical(
                    &p,
                    &root,
                    &point,
                    value,
                    &proof,
                    o,
                    msg,
                    &mut altered,
                    &mut b,
                    fault,
                )
                .and_then(|_| {
                    ensure(
                        altered.challenge_field256(dom::PCS) == checkpoint,
                        "missing native canonical prefix",
                    )
                });
                assert!(e.is_err(), "degraded canonical replay accepted");
            }
            println!("CANONICAL basis={basis:?} levels={} oracles={} prefixes={} glue={} negative_rejected=2",p.dims.len(),a.stats.oracles,a.stats.prefixes,a.stats.glue);
            recovered += a.stats.oracles;
            prefixes += a.stats.prefixes;
            cases += 1;
        }
    }
    (cases, recovered, prefixes)
}
fn hex(x: [u8; 32]) -> String {
    x.iter().map(|b| format!("{b:02x}")).collect()
}
fn source_hashes() {
    println!(
        "SOURCE evalarg={} total={} transcript={} decoder={} instrument={} params={} erasure={} merkle={} merkle_source={}",
        hex(sha256(include_bytes!("../src/evalarg.rs"))),
        hex(sha256(include_bytes!("../src/evalarg/total.rs"))),
        hex(sha256(include_bytes!("../../mhash/src/transcript.rs"))),
        hex(sha256(include_bytes!(
            "../../../artifacts/noninteractive-b/extractor.rs"
        ))),
        hex(sha256(include_bytes!("prefix_recovery_d.rs"))),
        hex(sha256(include_bytes!("../src/params.rs"))),
        hex(sha256(include_bytes!("prefix_recovery_d/erasure.rs"))),
        hex(sha256(include_bytes!("prefix_recovery_d/merkle_prefix.rs"))),
        hex(sha256(include_bytes!("../../mhash/src/merkle.rs")))
    );
}
fn schedule_ledger() {
    for n in 6..=mpcs::params::MAX_LOG_LEN {
        let p = mpcs::params::params_for_log_len(n);
        p.validate().expect("native production geometry");
        let dims = p
            .dims
            .iter()
            .map(|(m, v)| format!("{m}:{v}"))
            .collect::<Vec<_>>()
            .join(",");
        println!(
            "SCHEDULE n={n} queries={} rate_log={} dims={dims}",
            p.queries, p.log_inv_rate
        );
        // Three actual joint consumers, all at this input geometry, give a
        // conservative geometry axis; the outer C3 owns its concrete list.
        let ss: Vec<_> = (0..3)
            .map(|i| Statement {
                label: i,
                params: p.clone(),
                root: [0; 32],
                point: vec![F256::ZERO; n as usize],
                value: F256::ZERO,
            })
            .collect();
        let term = total::terminal_params(&ss).expect("native joint geometry");
        let tn = term.dims[0].0 + term.dims[0].1;
        println!(
            "JOINT n={n} consumers={} terminal_n={tn} joint_rounds={}",
            ss.len(),
            tn - 1
        );
    }
    source_hashes();
}
fn main() {
    if std::env::args().nth(1).as_deref() == Some("--schedule-ledger") {
        schedule_ledger();
        return;
    }
    let now = Instant::now();
    let mut total_stats = Stats::default();
    let mut cases = 0;
    let mut rejects = 0;
    for basis in [PcsBasis::Lagrange, PcsBasis::Tensor] {
        for variant in 0..2 {
            let (ss, tables, p) = make_case(basis, variant);
            let mut native = transcript();
            assert!(total::verify(&ss, &p, &mut native));
            let checkpoint = native.challenge_field256(dom::PCS);
            let mut build = Access::build();
            audit(
                &ss,
                &p,
                &mut transcript(),
                &mut build,
                Some(&tables),
                Fault::None,
            )
            .unwrap();
            let bundle = build.saved;
            let mut a = Access::replay(bundle.clone());
            let mut tr = transcript();
            audit(&ss, &p, &mut tr, &mut a, None, Fault::None).unwrap();
            assert_eq!(tr.challenge_field256(dom::PCS), checkpoint);
            for fault in [
                Fault::MissingJointPrefix,
                Fault::MissingDisclosurePrefix,
                Fault::HalfField,
            ] {
                let why = reject(&ss, &p, bundle.clone(), fault);
                println!("NEGATIVE case={cases} reason={why}");
                rejects += 1;
            }
            let mut missing = bundle.clone();
            missing.remove(2);
            println!(
                "NEGATIVE case={cases} reason={}",
                reject(&ss, &p, missing, Fault::None)
            );
            rejects += 1;
            println!(
                "NEGATIVE case={cases} reason={}",
                reject(&ss[..2], &p, bundle.clone(), Fault::None)
            );
            rejects += 1;
            let mut changed = p.clone();
            changed.terminal.paths[0][0][0][0] ^= 1;
            assert!(!total::verify(&ss, &changed, &mut transcript()));
            println!(
                "NEGATIVE case={cases} reason={}",
                reject(&ss, &changed, bundle, Fault::None)
            );
            rejects += 1;
            println!("RELATION case={cases} basis={basis:?} query_mode={variant} oracles={} prefixes={} queries={} sumchecks={} glue={} disclosed={}",a.stats.oracles,a.stats.prefixes,a.stats.queries,a.stats.sumchecks,a.stats.glue,a.stats.disclosed);
            total_stats.oracles += a.stats.oracles;
            total_stats.prefixes += a.stats.prefixes;
            total_stats.queries += a.stats.queries;
            total_stats.sumchecks += a.stats.sumchecks;
            total_stats.glue += a.stats.glue;
            total_stats.disclosed += a.stats.disclosed;
            cases += 1;
        }
    }
    let controls = near_and_field_controls();
    let (partial_recovered, partial_rejected) = erasure::controls();
    let (db_views, db_rejected) = merkle_prefix::controls();
    let (canonical_cases, canonical_oracles, canonical_prefixes) = recursive_controls();
    source_hashes();
    println!("PREFIX_RECOVERY cases={cases} canonical_cases={canonical_cases} negative_rejected={} partial_recovered={partial_recovered} partial_negative_rejected={partial_rejected} db_extracted_views={db_views} db_decoded_tables=2 db_negative_rejected={db_rejected} algebra_controls={controls} recovered_oracles={} checked_prefixes={} full_certificate=false established_bits=0 elapsed_ms={}",rejects+2*canonical_cases,total_stats.oracles+canonical_oracles,total_stats.prefixes+canonical_prefixes,now.elapsed().as_millis());
}
