use super::*;
use crate::{commit::encode_matrix_basis, evalarg, evalarg::LigeritoProver};
use mhash::merkle::{merkle_leaf, merkle_node};
use mhash::{dom, Transcript};

fn table(len: usize) -> Vec<K> {
    (0..len)
        .map(|i| K(71 + (i as u128 + 13) * 0x1000000000000000000000013))
        .collect()
}
fn params(dims: Vec<(u32, u32)>, basis: PcsBasis) -> LigeritoParams {
    LigeritoParams {
        dims,
        queries: 149,
        log_inv_rate: 2,
        basis,
    }
}

// An arbitrary (possibly non-codeword) full row oracle with native leaf framing.
fn paths(rows: &[Vec<K>]) -> ([u8; 32], Vec<Vec<[u8; 32]>>) {
    let mut levels = vec![rows
        .iter()
        .enumerate()
        .map(|(q, r)| {
            let bytes: Vec<_> = r.iter().flat_map(|x| x.canonical_bytes()).collect();
            merkle_leaf(q as u64, &bytes)
        })
        .collect::<Vec<_>>()];
    while levels.last().unwrap().len() > 1 {
        levels.push(
            levels
                .last()
                .unwrap()
                .chunks_exact(2)
                .map(|p| merkle_node(&p[0], &p[1]))
                .collect(),
        );
    }
    let root = levels.last().unwrap()[0];
    let paths = (0..rows.len())
        .map(|q| {
            levels[..levels.len() - 1]
                .iter()
                .enumerate()
                .map(|(depth, l)| l[(q >> depth) ^ 1])
                .collect()
        })
        .collect();
    (root, paths)
}

#[test]
fn authenticated_coverage_is_complete_root_specific_and_row_correlated() {
    let mut cases = 0;
    for basis in [PcsBasis::Lagrange, PcsBasis::Tensor] {
        for (mu, nu) in [(0, 2), (3, 1)] {
            let p = params(vec![(mu, nu)], basis);
            let shape = OracleShape::for_level(&p, 0).unwrap();
            let t = table(1 << (mu + nu));
            let matrix = encode_matrix_basis(&t, mu, nu, 2, basis);
            let opened = matrix.open_rows(&(0..shape.domain_rows()).collect::<Vec<_>>(), &t);
            let mut coverage = RowCoverage::new(matrix.root(), shape.clone());
            for _ in 0..3 {
                coverage.observe(0, &opened[0].0, &opened[0].1).unwrap();
            }
            assert_eq!(coverage.observed_rows(), 1);
            assert_eq!(coverage.missing_rows(), shape.domain_rows() - 1);
            assert_eq!(
                coverage.observe(shape.domain_rows(), &opened[0].0, &opened[0].1),
                Err(CoverageError::RowShape)
            );
            assert_eq!(
                coverage.observe(1, &opened[1].0[..opened[1].0.len() - 1], &opened[1].1),
                Err(CoverageError::RowShape)
            );
            assert_eq!(
                coverage.observe(1, &opened[1].0, &opened[1].1[..opened[1].1.len() - 1]),
                Err(CoverageError::RowShape)
            );
            let mut changed = opened[0].0.clone();
            changed[0] = changed[0].add(K::ONE);
            assert_eq!(
                coverage.observe(0, &changed, &opened[0].1),
                Err(CoverageError::Conflict)
            );
            let mut changed = opened[1].0.clone();
            changed[0] = changed[0].add(K::ONE);
            assert_eq!(
                coverage.observe(1, &changed, &opened[1].1),
                Err(CoverageError::Authentication)
            );
            assert!(
                matches!(coverage.finish(),Err(CoverageError::Incomplete { observed:1,required }) if required==shape.domain_rows())
            );
            let mut coverage = RowCoverage::new(matrix.root(), shape.clone());
            for (q, (row, path)) in opened.iter().enumerate().rev() {
                coverage.observe(q, row, path).unwrap();
            }
            let full = coverage.finish().unwrap();
            assert_eq!(full.root(), matrix.root());
            assert_eq!(full.recover(shape.unique_radius()).unwrap().table(), t);
            assert!(matches!(
                full.recover(shape.unique_radius() + 1),
                Err(CoverageError::OutsideUniqueRadius)
            ));

            let mut rows: Vec<_> = opened.iter().map(|(r, _)| r.clone()).collect();
            for (q, row) in rows.iter_mut().take(shape.unique_radius()).enumerate() {
                let col = q % row.len();
                row[col] = row[col].add(K::ONE);
            }
            let (original_root, row_paths) = paths(&rows);
            assert_ne!(original_root, matrix.root());
            let mut coverage = RowCoverage::new(original_root, shape.clone());
            assert_eq!(
                coverage.observe(0, &opened[0].0, &opened[0].1),
                Err(CoverageError::Authentication)
            );
            for (q, (row, path)) in rows.iter().zip(&row_paths).enumerate() {
                coverage.observe(q, row, path).unwrap();
            }
            let full = coverage.finish().unwrap();
            let recovered = full.recover(shape.unique_radius()).unwrap();
            assert_eq!(recovered.oracle_root(), original_root);
            assert_eq!(recovered.recovered_root(), matrix.root());
            assert_eq!(recovered.table(), t);
            assert_eq!(
                recovered.bad_rows(),
                (0..shape.unique_radius()).collect::<Vec<_>>()
            );
            cases += 1;
        }
    }
    println!("AUTHENTICATED_FULL_ORACLE_RECOVERY_CASES={cases}");
}

#[test]
fn partial_large_domains_do_not_allocate_or_claim_full_coverage() {
    let p = params(vec![(32, 1)], PcsBasis::Tensor);
    let shape = OracleShape::for_level(&p, 0).unwrap();
    let coverage = RowCoverage::new([0; 32], shape.clone());
    assert_eq!(coverage.observed_rows(), 0);
    assert_eq!(coverage.missing_rows(), 1usize << 34);
    assert!(matches!(
        coverage.finish(),
        Err(CoverageError::Incomplete { observed: 0, .. })
    ));
    assert!(OracleShape::for_level(&p, 1).is_err());
    let bad = params(vec![(u32::MAX, u32::MAX)], PcsBasis::Tensor);
    assert!(OracleShape::for_level(&bad, 0).is_err());
    println!(
        "SPARSE_ORACLE_INCOMPLETE_DOMAIN_ROWS={}",
        shape.domain_rows()
    );
}

#[test]
fn authenticated_far_oracle_can_fold_to_codeword_at_a_supplied_point() {
    let p = LigeritoParams {
        dims: vec![(0, 1)],
        queries: 149,
        log_inv_rate: 3,
        basis: PcsBasis::Tensor,
    };
    let shape = OracleShape::for_level(&p, 0).unwrap();
    // Every RS column is constant (k=1). Column one has four zeroes and
    // four ones, so its distance from ANY constant is at least four > t=3.
    let rows: Vec<_> = (0..8).map(|q| vec![K::ZERO, K((q >= 4) as u128)]).collect();
    let (root, paths) = paths(&rows);
    let mut coverage = RowCoverage::new(root, shape.clone());
    for (q, (row, path)) in rows.iter().zip(&paths).enumerate() {
        coverage.observe(q, row, path).unwrap();
    }
    let full = coverage.finish().unwrap();
    assert_eq!(full.shape().unique_radius(), 3);
    assert!(matches!(
        full.recover(3),
        Err(CoverageError::OutsideUniqueRadius)
    ));
    // A supplied point r=0 selects the first column, an exact zero codeword.
    // Full authentication and a near fold DO NOT certify near interleaving.
    let weights = mpoly::eq_table256(&[F256::ZERO]);
    for row in full.rows() {
        let folded = row
            .iter()
            .zip(&weights)
            .fold(F256::ZERO, |a, (&x, &w)| a.add(F256::from_k(x).mul(w)));
        assert_eq!(folded, F256::ZERO);
    }
    println!("AUTHENTICATION_AND_SUPPLIED_FOLD_DO_NOT_ESTABLISH_PROXIMITY t=3 distance=4");
}

#[test]
fn canonical_verifier_records_sampled_indices_without_changing_transcript() {
    let mut cases = 0;
    let mut bridges = 0;
    for basis in [PcsBasis::Lagrange, PcsBasis::Tensor] {
        for dims in [vec![(2, 2)], vec![(4, 2), (2, 2)], vec![(6, 2)]] {
            let p = params(dims, basis);
            let (mu, nu) = p.dims[0];
            let t = table(1 << (mu + nu));
            let point: Vec<_> = (0..mu + nu)
                .map(|i| F256 {
                    lo: K(19 + i as u128),
                    hi: K(37 + 3 * i as u128),
                })
                .collect();
            let value = mpoly::mle_eval256(&t, &point);
            let (root, matrix) = crate::commit::commit(&t, &p);
            let prefix = || {
                let mut tr = Transcript::new("native-oracle-coverage");
                tr.absorb_bytes(dom::PCS, &root);
                tr
            };
            let mut tp = prefix();
            let proof = LigeritoProver::with_matrix(p.clone(), t.clone(), matrix)
                .open(&mut tp, &point, value);
            let mut plain = prefix();
            let mut recorded = prefix();
            assert!(evalarg::verify(
                &p, &root, &point, value, &proof, &mut plain
            ));
            let log = evalarg::verify_and_record(&p, &root, &point, value, &proof, &mut recorded)
                .unwrap();
            assert_eq!(
                plain.challenge_field256(dom::PCS),
                recorded.challenge_field256(dom::PCS)
            );
            assert_eq!(log.observations().len(), p.dims.len());
            let top = &log.observations()[0];
            assert_eq!(top.scope(), &OracleScope::Standalone);
            assert_eq!(top.fold_origin(), FoldOrigin::SuppliedEvaluationPoint);
            assert_eq!(top.fold_point(), &point[..nu as usize]);
            assert_eq!(top.root(), root);
            let coverage = top.coverage().unwrap();
            assert_eq!(coverage.observed_rows(), 149.min(top.shape().domain_rows()));
            let full = if top.shape().domain_rows() > 149 {
                assert!(matches!(
                    coverage.finish(),
                    Err(CoverageError::Incomplete { observed: 149, .. })
                ));
                // A full native witness supplies additional authenticated rows;
                // the finite accepted proof alone cannot do so.
                let matrix = encode_matrix_basis(&t, mu, nu, 2, basis);
                let qs: Vec<_> = (0..top.shape().domain_rows()).collect();
                let mut coverage = top.coverage().unwrap();
                for (&q, (row, path)) in qs.iter().zip(matrix.open_rows(&qs, &t)) {
                    coverage.observe(q, &row, &path).unwrap();
                }
                coverage.finish().unwrap()
            } else {
                coverage.finish().unwrap()
            };
            assert_eq!(full.recover(0).unwrap().table(), t);
            let near = top.recover_near_fold(&full, 0).unwrap();
            let expected: Vec<_> = t
                .chunks_exact(1 << nu)
                .map(|row| mpoly::mle_eval256(row, &point[..nu as usize]))
                .collect();
            assert_eq!(near.recovered_message(), expected);
            assert!(!near.check_successor(&expected).unwrap().wrong_message);
            let mut wrong = expected.clone();
            wrong[0].hi = wrong[0].hi.add(K::ONE);
            assert!(near.check_successor(&wrong).unwrap().wrong_message);
            bridges += 1;
            if p.dims.len() > 1 {
                let recursive = &log.observations()[1];
                assert_eq!(recursive.fold_origin(), FoldOrigin::VerifiedSumcheckRounds);
                assert_eq!(recursive.shape().row_width(), 1 << (p.dims[1].1 + 1));
                let folded: Vec<_> = t
                    .chunks_exact(1 << nu)
                    .map(|row| mpoly::mle_eval256(row, &point[..nu as usize]))
                    .collect();
                let full = recursive.coverage().unwrap().finish().unwrap();
                assert_eq!(
                    full.recover(0).unwrap().table(),
                    evalarg::split_table(&folded)
                );
                assert!(matches!(
                    top.recover_near_fold(&full, 0),
                    Err(CoverageError::Geometry)
                ));
                let near = recursive.recover_near_fold(&full, 0).unwrap();
                let expected: Vec<_> = folded
                    .chunks_exact(1 << p.dims[1].1)
                    .map(|row| mpoly::fold_table256(row, recursive.fold_point()))
                    .collect();
                assert_eq!(
                    recursive.native_fold_weights().len(),
                    recursive.shape().row_width()
                );
                assert_eq!(near.recovered_message(), expected);
                assert!(!near.check_successor(&expected).unwrap().wrong_message);
                let mut wrong = expected.clone();
                wrong[0].hi = wrong[0].hi.add(K::ONE);
                assert!(near.check_successor(&wrong).unwrap().wrong_message);
                bridges += 1;
            }
            let mut changed = proof.clone();
            changed.w = changed.w.add(F256::ONE);
            assert!(!evalarg::verify(
                &p,
                &root,
                &point,
                value,
                &changed,
                &mut prefix()
            ));
            assert!(
                evalarg::verify_and_record(&p, &root, &point, value, &changed, &mut prefix())
                    .is_none()
            );
            let mut changed = proof.clone();
            changed.terminal[0] = changed.terminal[0].add(F256::ONE);
            assert!(
                evalarg::verify_and_record(&p, &root, &point, value, &changed, &mut prefix())
                    .is_none()
            );
            let mut changed = proof.clone();
            changed.rows[0][0][0] = changed.rows[0][0][0].add(K::ONE);
            assert!(
                evalarg::verify_and_record(&p, &root, &point, value, &changed, &mut prefix())
                    .is_none()
            );
            assert!(evalarg::verify_and_record(
                &p,
                &root,
                &point,
                value.add(F256::ONE),
                &proof,
                &mut prefix()
            )
            .is_none());
            cases += 1;
        }
    }
    println!("CANONICAL_VERIFIER_ORACLE_LOG_CASES={cases} NATIVE_VERIFIED_FOLD_BRIDGES={bridges}");
}
