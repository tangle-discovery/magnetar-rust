use super::*;

fn rng(s: &mut u64) -> u64 {
    *s ^= *s << 13;
    *s ^= *s >> 7;
    *s ^= *s << 17;
    *s
}
fn inputs() -> Vec<ProverInput> {
    let mut seed = 0x716861726564u64;
    [6u32, 8, 7]
        .iter()
        .enumerate()
        .map(|(i, &n)| {
            let table: Vec<K> = (0..1usize << n)
                .map(|_| K(rng(&mut seed) as u128 | ((rng(&mut seed) as u128) << 64)))
                .collect();
            let point: Vec<F256> = (0..n)
                .map(|_| F256 {
                    lo: K(rng(&mut seed) as u128),
                    hi: K(rng(&mut seed) as u128),
                })
                .collect();
            let params = if i == 0 {
                params_for_log_len(n)
            } else {
                params_for_log_len(n).lagrange()
            };
            let (root, matrix) = crate::commit::commit(&table, &params);
            let statement = Statement {
                label: i as u32,
                params,
                root,
                value: mle_eval256(&table, &point),
                point,
            };
            ProverInput {
                statement,
                table,
                matrix,
            }
        })
        .collect()
}
fn transcript() -> Transcript {
    let mut t = Transcript::new("totalpcs-real-oracle-test");
    t.absorb_bytes(dom::PROOF_INIT, b"fixed program/input/output test prefix");
    t
}

#[test]
fn mixed_bases_sizes_joint_roundtrip_and_rejections() {
    let inp = inputs();
    let statements: Vec<_> = inp.iter().map(|x| x.statement.clone()).collect();
    let (ml, terminal_params) = geometry(&statements).unwrap();
    let mut tp = transcript();
    let proof = open(inp, &mut tp).unwrap();
    assert_eq!(proof.rounds.len(), ml.l());
    assert_eq!(
        proof.terminal.rounds.len(),
        terminal_params.dims[0].0 as usize
    );
    let mut tv = transcript();
    assert!(verify(&statements, &proof, &mut tv));
    assert_eq!(
        tp.challenge_field256(dom::PCS),
        tv.challenge_field256(dom::PCS)
    );
    let bytes = proof.to_bytes(&statements).unwrap();
    let ledger = byte_breakdown(&statements).unwrap();
    assert_eq!(ledger.total, bytes.len());
    assert_eq!(ledger.framing + ledger.source_rows + ledger.source_paths
        + ledger.joint_rounds + ledger.joint_value + ledger.terminal, bytes.len());
    assert_eq!(ledger.terminal, proof.terminal.to_bytes(&terminal_params).len());
    assert_eq!(ledger.terminal as u64, crate::params::modeled_bytes_per_opening(&terminal_params));
    assert_eq!(ledger.terminal_detail.oracle_elements, proof.terminal.terminal.len());
    assert_eq!(ledger.terminal_detail.oracle_values, proof.terminal.terminal.len() * 32);
    assert_eq!(ledger.terminal_detail.oracle_length, 0);
    for (source, opening) in ledger.sources.iter().zip(&proof.top) {
        assert_eq!(source.rows, opening.rows.iter().map(|r| r.len() * 16).sum());
        assert_eq!(source.paths, opening.paths.iter().map(|p| p.len() * 32).sum());
    }
    // A stale model missing precisely the disclosed F256 vector must fail the
    // fixed-length decoder, even when the remaining sections are intact.
    let mut preterminal = bytes.clone();
    let end = preterminal.len() - 32;
    preterminal.drain(end - ledger.terminal_detail.oracle_values..end);
    assert!(TotalProof::from_bytes(&preterminal, &statements).is_none());
    let decoded = TotalProof::from_bytes(&bytes, &statements).unwrap();
    assert_eq!(bytes, decoded.to_bytes(&statements).unwrap());
    assert!(verify(&statements, &decoded, &mut transcript()));
    for i in 0..statements.len() {
        let mut bad = statements.clone();
        bad[i].value = bad[i].value.add(F256::ONE);
        assert!(
            !verify(&bad, &proof, &mut transcript()),
            "wrong evaluation {i}"
        );
        let mut bad = statements.clone();
        bad[i].point[0].hi = bad[i].point[0].hi.add(K::ONE);
        assert!(!verify(&bad, &proof, &mut transcript()), "stale point {i}");
        let mut bad = statements.clone();
        bad[i].root[0] ^= 1;
        assert!(!verify(&bad, &proof, &mut transcript()), "stale root {i}");
        let mut bad = statements.clone();
        bad[i].params.basis = match bad[i].params.basis {
            PcsBasis::Tensor => PcsBasis::Lagrange,
            PcsBasis::Lagrange => PcsBasis::Tensor,
        };
        assert!(!verify(&bad, &proof, &mut transcript()), "wrong basis {i}");
        let mut bad = proof.clone();
        bad.top[i].rows[0][0] = bad.top[i].rows[0][0].add(K::ONE);
        assert!(
            !verify(&statements, &bad, &mut transcript()),
            "stale table row {i}"
        );
        let mut bad = proof.clone();
        bad.top[i].paths[0][0][0] ^= 1;
        assert!(
            !verify(&statements, &bad, &mut transcript()),
            "wrong path {i}"
        );
        let mut missing = statements.clone();
        missing.remove(i);
        assert!(
            !verify(&missing, &proof, &mut transcript()),
            "dropped table {i}"
        );
    }
    let mut bad = proof.clone();
    bad.folded_root[0] ^= 1;
    assert!(!verify(&statements, &bad, &mut transcript()));
    let mut bad = proof.clone();
    bad.rounds[0][0] = bad.rounds[0][0].add(F256::ONE);
    assert!(!verify(&statements, &bad, &mut transcript()));
    let mut bad = proof.clone();
    bad.terminal_value = bad.terminal_value.add(F256::ONE);
    assert!(!verify(&statements, &bad, &mut transcript()));
    let mut bad = proof.clone();
    bad.terminal.w = bad.terminal.w.add(F256::ONE);
    assert!(!verify(&statements, &bad, &mut transcript()));
    let mut bad = proof.clone();
    bad.terminal.terminal[0] = bad.terminal.terminal[0].add(F256::ONE);
    assert!(!verify(&statements, &bad, &mut transcript()));
    let mut bad = proof.clone();
    bad.terminal.terminal.pop();
    assert!(bad.to_bytes(&statements).is_none());
    assert!(!verify(&statements, &bad, &mut transcript()));
    let mut bad = proof.clone();
    bad.terminal.terminal.push(F256::ZERO);
    assert!(bad.to_bytes(&statements).is_none());
    let mut malformed = proof.clone();
    malformed.terminal.roots.push([0; 32]);
    assert!(malformed.to_bytes(&statements).is_none());
    let mut bad_prefix = transcript();
    bad_prefix.absorb_bytes(dom::PROOF_INIT, b"wrong output");
    assert!(!verify(&statements, &proof, &mut bad_prefix));
    for index in [0, 8, 40, bytes.len() / 4, bytes.len() / 2, bytes.len() - 1] {
        let mut bad = bytes.clone();
        bad[index] ^= 1;
        assert!(
            !TotalProof::from_bytes(&bad, &statements).is_some_and(|p| verify(
                &statements,
                &p,
                &mut transcript()
            )),
            "byte flip {index}"
        );
    }
    for len in [0, 7, 39, 40, bytes.len() / 2, bytes.len() - 1] {
        assert!(TotalProof::from_bytes(&bytes[..len], &statements).is_none());
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(TotalProof::from_bytes(&trailing, &statements).is_none());
    eprintln!("TOTALPCS joint_tables={} joint_rounds={} terminal_arguments=1 bytes={} actual_S={} actual_rate=1/8",statements.len(),proof.rounds.len(),bytes.len(),statements[0].params.queries);
}

#[test]
fn independent_fold_subcube_and_coefficient_identities() {
    let inp = inputs();
    let statements: Vec<_> = inp.iter().map(|x| x.statement.clone()).collect();
    let (ml, _) = geometry(&statements).unwrap();
    let mut h = vec![F256::ZERO; 1 << ml.l()];
    let mut g = vec![F256::ZERO; h.len()];
    let r: Vec<_> = (0..ml.l())
        .map(|i| F256 {
            lo: K(3 + i as u128),
            hi: K(37 + i as u128),
        })
        .collect();
    let mut direct_sum = F256::ZERO;
    let mut implicit_g = F256::ZERO;
    for (i, input) in inp.iter().enumerate() {
        let s = &input.statement;
        let (mu, nu) = s.params.dims[0];
        let folded = fold_input(s, &input.table);
        let start = ml.block_start(i);
        for b in 0..1 << mu {
            // Independent contiguous-slice MLE, rather than fold_input's dot.
            assert_eq!(
                folded[b],
                mle_eval256(
                    &input.table[b * (1 << nu)..(b + 1) * (1 << nu)],
                    &s.point[..nu as usize]
                )
            );
        }
        assert_eq!(mle_eval_f256(&folded, &s.point[nu as usize..]), s.value);
        h[start..start + folded.len()].copy_from_slice(&folded);
        let qs: Vec<_> = (0..5).collect();
        let opened = input.matrix.open_rows(&qs, &input.table);
        let top = TopOpening {
            rows: opened.iter().map(|(r, _)| r.clone()).collect(),
            paths: opened.iter().map(|(_, p)| p.clone()).collect(),
        };
        let (level, lambda, gamma, ci) = terms(s, &qs, &top, &mut transcript());
        let eqhi = eq_table256(&s.point[nu as usize..]);
        let mut oracle = vec![F256::ZERO; folded.len()];
        for b in 0..folded.len() {
            let mut gp = lambda.mul(eqhi[b]);
            let mut power = F256::ONE;
            for &x in &level.xs {
                let row = match level.basis {
                    PcsBasis::Tensor => tensor_row(x, mu),
                    PcsBasis::Lagrange => lagrange_row(x, mu),
                };
                gp = gp.add(power.mul(F256::from_k(row[b])));
                power = power.mul(level.alpha);
            }
            oracle[b] = gp;
            g[start + b] = gamma.mul(gp);
        }
        let dot = folded
            .iter()
            .zip(&oracle)
            .fold(F256::ZERO, |a, (v, w)| a.add(v.mul(*w)));
        assert_eq!(dot, ci, "authenticated row-fold identity");
        direct_sum = direct_sum.add(gamma.mul(ci));
        let suffix: Vec<_> = (0..ml.suffix_len(i))
            .map(|j| F256::from_k(K(((ml.suffix(i) >> j) & 1) as u128)))
            .collect();
        let mut lifted = r[..mu as usize].to_vec();
        lifted.extend_from_slice(&suffix);
        assert_eq!(
            mle_eval_f256(&h, &lifted),
            mle_eval_f256(&folded, &r[..mu as usize])
        );
        let gi = lambda
            .mul(eq_points256(&s.point[nu as usize..], &r[..mu as usize]))
            .add(lag_level_sum(&level, &r[..mu as usize]));
        assert_eq!(
            gi,
            mle_eval_f256(&oracle, &r[..mu as usize]),
            "independent dense vs implicit coefficient"
        );
        implicit_g = implicit_g.add(eq_points256(&suffix, &r[mu as usize..]).mul(gamma).mul(gi));
    }
    assert_eq!(
        direct_sum,
        h.iter()
            .zip(&g)
            .fold(F256::ZERO, |a, (v, w)| a.add(v.mul(*w)))
    );
    assert_eq!(implicit_g, mle_eval_f256(&g, &r));
    let value = mle_eval_f256(&h, &r);
    let (pt, v) = crate::ringswitch::pair_fold_claim(&r, value);
    assert_eq!(
        mle_eval256(&split_table(&h), &pt),
        v,
        "exact pair-selection bridge"
    );
}
fn mle_eval_f256(table: &[F256], point: &[F256]) -> F256 {
    let mut t = table.to_vec();
    mpoly::mle_bind_all256(&mut t, point);
    t[0]
}

#[test]
fn malformed_geometry_rejects_without_large_allocation() {
    let inp = inputs();
    let mut statements: Vec<_> = inp.iter().map(|x| x.statement.clone()).collect();
    statements[0].params.dims[0] = (u32::MAX, u32::MAX);
    assert!(geometry(&statements).is_err());
    assert!(TotalProof::from_bytes(&[0; 100], &statements).is_none());
    assert!(geometry(&[]).is_err());
    let mut statements: Vec<_> = inp.iter().map(|x| x.statement.clone()).collect();
    statements[1].label = 0;
    assert!(geometry(&statements).is_err());
}

#[test]
fn joint_terminal_uses_canonical_recursion() {
    let mut seed = 0x72656375727365u64;
    let params = LigeritoParams {
        dims: vec![(17, 1)],
        queries: 149,
        log_inv_rate: 3,
        basis: PcsBasis::Tensor,
    };
    let table: Vec<_> = (0..1 << 18).map(|_| K(rng(&mut seed) as u128)).collect();
    let point: Vec<_> = (0..18)
        .map(|_| F256 {
            lo: K(rng(&mut seed) as u128),
            hi: K(rng(&mut seed) as u128),
        })
        .collect();
    let (root, matrix) = crate::commit::commit(&table, &params);
    let statement = Statement {
        label: 0,
        params,
        root,
        value: mle_eval256(&table, &point),
        point,
    };
    let mut inp = vec![ProverInput {
        statement: statement.clone(),
        table,
        matrix,
    }];
    let second = inputs().remove(0);
    inp.push(ProverInput {
        statement: Statement {
            label: 1,
            ..second.statement
        },
        table: second.table,
        matrix: second.matrix,
    });
    let statements: Vec<_> = inp.iter().map(|x| x.statement.clone()).collect();
    let mut tp = transcript();
    let proof = open(inp, &mut tp).unwrap();
    assert!(
        !proof.terminal.roots.is_empty(),
        "exercise shared recursive terminal"
    );
    let mut tv = transcript();
    assert!(verify(&statements, &proof, &mut tv));
    assert_eq!(
        tp.challenge_field256(dom::PCS),
        tv.challenge_field256(dom::PCS)
    );
    let bytes = proof.to_bytes(&statements).unwrap();
    let b = byte_breakdown(&statements).unwrap();
    assert_eq!(b.total, bytes.len());
    assert_eq!(b.terminal_detail.oracle_values, proof.terminal.terminal.len() * 32);
    assert_eq!(b.terminal as u64, crate::params::modeled_bytes_per_opening(&terminal_params(&statements).unwrap()));
    assert!(verify(
        &statements,
        &TotalProof::from_bytes(&bytes, &statements).unwrap(),
        &mut transcript()
    ));
}

#[test]
fn accounting_follows_current_canonical_schedule_over_entire_envelope() {
    for n in 6..=MAX_LOG_LEN {
        let p = params_for_log_len(n);
        let b = terminal_byte_breakdown(&p).unwrap();
        assert_eq!(b.total as u64, crate::params::modeled_bytes_per_opening(&p));
        assert_eq!(b.oracle_elements, 1usize << p.dims.last().unwrap().0);
        assert_eq!(b.oracle_values, b.oracle_elements * 32);
        assert_eq!(b.roots + b.rows + b.paths + b.rounds + b.oracle_values
            + b.oracle_length + b.final_value, b.total);
        assert_eq!(b.oracle_length, 0, "the raw codec derives this length from params");
    }
}
