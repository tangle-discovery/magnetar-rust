//! Native full-oracle recovery and joint-statement controls. No forged proofs.
#[path = "../../../artifacts/noninteractive-d/joint-extractor.rs"]
mod recovery;

use mfield::{tower256::F256, K};
use mhash::{dom, Transcript};
use mpcs::{
    commit::{commit, encode_matrix_basis, LigeritoParams},
    evalarg::{
        split_table,
        total::{self, ProverInput, Statement},
    },
    mosaic::MosaicLayout,
    ringswitch::pair_fold_claim,
    rs::PcsBasis,
};
use mpoly::{eq_table256, mle_eval256};

fn encoded(t: &[K], p: &LigeritoParams) -> Vec<Vec<K>> {
    let m = encode_matrix_basis(t, p.dims[0].0, p.dims[0].1, p.log_inv_rate, p.basis);
    let rows: Vec<_> = (0..m.rows_total()).map(|q| m.row(q)).collect();
    assert_eq!(recovery::root_of_rows(&rows), Some(m.root()));
    rows
}

fn data() -> (Vec<ProverInput>, Vec<Vec<K>>, Vec<F256>, MosaicLayout) {
    let mut inputs = Vec::new();
    let mut tables = Vec::new();
    for (i, &(mu, nu, basis)) in [
        (2, 2, PcsBasis::Tensor),
        (3, 3, PcsBasis::Lagrange),
        (2, 2, PcsBasis::Tensor),
    ]
    .iter()
    .enumerate()
    {
        let p = LigeritoParams {
            dims: vec![(mu, nu)],
            queries: 5,
            log_inv_rate: 2,
            basis,
        };
        let t: Vec<_> = (0..1usize << (mu + nu))
            .map(|j| K(17 + 1009 * j as u128 + i as u128))
            .collect();
        let tail: Vec<_> = (0..mu + nu - 1)
            .map(|j| F256 {
                lo: K(23 + j as u128),
                hi: K(79 + 3 * j as u128),
            })
            .collect();
        let (point, _) = pair_fold_claim(&tail, F256::ONE);
        let (root, matrix) = commit(&t, &p);
        let statement = Statement {
            label: i as u32,
            params: p,
            root,
            value: mle_eval256(&t, &point),
            point,
        };
        tables.push(t.clone());
        inputs.push(ProverInput {
            statement,
            table: t,
            matrix,
        });
    }
    let hp = total::terminal_params(
        &inputs
            .iter()
            .map(|a| a.statement.clone())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let log_h = (hp.dims[0].0 + hp.dims[0].1 - 1) as usize;
    let layout = MosaicLayout::with_log_len(&[2, 3, 2], log_h).unwrap();
    let mut h = vec![F256::ZERO; 1 << log_h];
    for (i, input) in inputs.iter().enumerate() {
        let p = &input.statement;
        let nu = p.params.dims[0].1 as usize;
        let weights = eq_table256(&p.point[..nu]);
        for (b, chunk) in input.table.chunks_exact(1 << nu).enumerate() {
            h[layout.block_start(i) + b] = chunk
                .iter()
                .zip(&weights)
                .fold(F256::ZERO, |a, (&x, &w)| a + F256::from_k(x) * w);
        }
    }
    (inputs, tables, h, layout)
}

#[test]
fn recovery_checks_roots_shared_rows_claims_and_ignores_unused_subcubes() {
    let (inputs, tables, h, layout) = data();
    let ss: Vec<_> = inputs.iter().map(|a| a.statement.clone()).collect();
    let hp = total::terminal_params(&ss).unwrap();
    let raw: Vec<_> = inputs
        .iter()
        .map(|a| encoded(&a.table, &a.statement.params))
        .collect();
    let hrows = encoded(&split_table(&h), &hp);
    let hroot = recovery::root_of_rows(&hrows).unwrap();
    let got = recovery::recover_joint(&ss, &raw, &hroot, &hrows).unwrap();
    assert_eq!(got.originals, tables);
    assert_eq!(got.shared, h);
    // Boundary row errors change the committed roots. Recovery checks those
    // actual roots and still recovers the unique native messages.
    let mut changed = raw.clone();
    let mut altered_ss = ss.clone();
    for (i, rows) in changed.iter_mut().enumerate() {
        let k = 1usize << ss[i].params.dims[0].0;
        let radius = (rows.len() - k) / 2;
        for (j, row) in rows.iter_mut().take(radius).enumerate() {
            let c = j % row.len();
            row[c] = row[c] + K::ONE;
        }
        altered_ss[i].root = recovery::root_of_rows(rows).unwrap();
    }
    let mut changed_h = hrows.clone();
    let k = 1usize << hp.dims[0].0;
    let radius = (changed_h.len() - k) / 2;
    for row in changed_h.iter_mut().take(radius) {
        row[0] = row[0] + K::ONE;
    }
    let changed_hroot = recovery::root_of_rows(&changed_h).unwrap();
    assert_eq!(
        recovery::recover_joint(&altered_ss, &changed, &changed_hroot, &changed_h)
            .unwrap()
            .originals,
        tables
    );
    assert!(
        recovery::recover_joint(&ss, &changed, &hroot, &hrows).is_none(),
        "stale source root"
    );
    let mut bad_claim = ss.clone();
    bad_claim[1].value = bad_claim[1].value + F256::ONE;
    assert!(recovery::recover_joint(&bad_claim, &raw, &hroot, &hrows).is_none());
    let mut bad_h = h.clone();
    bad_h[layout.block_start(1)] = bad_h[layout.block_start(1)] + F256::ONE;
    let br = encoded(&split_table(&bad_h), &hp);
    assert!(
        recovery::recover_joint(&ss, &raw, &recovery::root_of_rows(&br).unwrap(), &br).is_none()
    );
    let used = |b: usize| {
        (0..ss.len()).any(|i| {
            (layout.block_start(i)..layout.block_start(i) + (1 << ss[i].params.dims[0].0))
                .contains(&b)
        })
    };
    let gap = (0..h.len()).find(|&b| !used(b)).unwrap();
    let mut padded = h.clone();
    padded[gap] = F256 { lo: K(3), hi: K(7) };
    let pr = encoded(&split_table(&padded), &hp);
    assert!(
        recovery::recover_joint(&ss, &raw, &recovery::root_of_rows(&pr).unwrap(), &pr).is_some()
    );
    println!("JOINT_RECOVERY originals=3 boundary_rows=checked stale_root=reject wrong_claim=reject wrong_subcube=reject unused_subcube=accept");
}

#[test]
fn source_bound_h_root_and_balanced_malformed_terminal_are_detected() {
    let (inputs, _, h, _) = data();
    let ss: Vec<_> = inputs.iter().map(|a| a.statement.clone()).collect();
    let hp = total::terminal_params(&ss).unwrap();
    let (root, _) = commit(&split_table(&h), &hp);
    let tr = || {
        let mut t = Transcript::new("independent-joint-contract-d");
        t.absorb_bytes(dom::PROOF_INIT, b"native review");
        t
    };
    let proof = total::open(inputs, &mut tr()).unwrap();
    assert_eq!(
        proof.folded_root, root,
        "independent low-fold and suffix construction"
    );
    assert!(total::verify(&ss, &proof, &mut tr()));
    // Balanced length mutation: canonical parsing cannot be inferred from
    // byte length alone. This is a defensive typed-codec control only.
    let mut malformed = proof.clone();
    malformed.terminal.roots.push([0; 32]);
    malformed.terminal.terminal.pop();
    assert!(!total::verify(&ss, &malformed, &mut tr()));
    assert!(
        malformed.to_bytes(&ss).is_none(),
        "reject compensating root/terminal length changes"
    );
    let mut malformed = proof.clone();
    // Equal-byte transfer between path vectors also must not serialize.
    let node = malformed.terminal.paths[0][0].pop().unwrap();
    malformed.terminal.paths[0][1].push(node);
    assert!(malformed.to_bytes(&ss).is_none());
    let wire = proof.to_bytes(&ss).unwrap();
    assert_eq!(
        total::TotalProof::from_bytes(&wire, &ss)
            .unwrap()
            .to_bytes(&ss)
            .unwrap(),
        wire
    );
    println!(
        "JOINT_CODEC balanced_malformed_encoder=reject path_transfer=reject honest_roundtrip=pass"
    );
}

#[test]
fn canonical_joint_shape_inventory() {
    // An over-approximation of every canonical C3 witness/ROM/RAM0 geometry.
    // Uses the compiled schedule and joint-layout functions, not a copied
    // schedule table. No commitment or large table allocation is needed.
    let shapes: Vec<_> = (6..=mpcs::params::MAX_LOG_LEN)
        .map(mpcs::params::params_for_log_len)
        .collect();
    let mut triples = 0usize;
    let mut max_levels = 0usize;
    let mut max_field = 0u128;
    let mut arg_levels = [0usize; 3];
    let mut arg_field = [0usize; 3];
    for (a, pa) in shapes.iter().enumerate() {
        for (b, pb) in shapes.iter().enumerate() {
            for (c, pc) in shapes.iter().enumerate() {
                let ss: Vec<_> = [pa, pb, pc]
                    .iter()
                    .enumerate()
                    .map(|(i, p)| Statement {
                        label: i as u32,
                        params: (**p).clone(),
                        root: [0; 32],
                        point: vec![F256::ZERO; (p.dims[0].0 + p.dims[0].1) as usize],
                        value: F256::ZERO,
                    })
                    .collect();
                let hp = total::terminal_params(&ss).unwrap();
                let l_h = hp.dims[0].0 + hp.dims[0].1 - 1;
                let mut partial = mpcs::params::partial_levels(&hp);
                let mut field = 1 + 2 * l_h as u128 + 2 * hp.dims[0].0 as u128;
                for s in &ss {
                    let (mu, nu) = s.params.dims[0];
                    let n = 1u128 << (mu + s.params.log_inv_rate);
                    let q = (s.params.queries as u128).min(n);
                    if q < n {
                        partial += 1;
                    }
                    field += (nu.saturating_sub(1) as u128) * n + q;
                }
                for (i, &(mu, nu)) in hp.dims.iter().enumerate() {
                    let n = 1u128 << (mu + hp.log_inv_rate);
                    let q = (hp.queries as u128).min(n);
                    let theta = if i == 0 { nu.saturating_sub(1) } else { nu };
                    field += (theta as u128) * n + q;
                }
                let ns = [a + 6, b + 6, c + 6];
                if partial > max_levels {
                    max_levels = partial;
                    arg_levels = ns;
                }
                if field > max_field {
                    max_field = field;
                    arg_field = ns;
                }
                triples += 1;
            }
        }
    }
    assert_eq!(triples, 31usize.pow(3));
    assert!(max_levels <= 7);
    println!("JOINT_SHAPE_INVENTORY {{\"triples\":{triples},\"min_n\":6,\"max_n\":36,\"queries\":{},\"log_inv_rate\":{},\"max_partial_levels\":{max_levels},\"arg_levels\":{:?},\"max_field_numerator\":{max_field},\"arg_field\":{:?},\"scope\":\"conditional classical full-oracle PCS only\"}}",mpcs::params::QUERIES,mpcs::params::LOG_INV_RATE,arg_levels,arg_field);
}
