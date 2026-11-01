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
fn one_total_verifier_records_actual_source_and_terminal_oracles() {
    use crate::proximity::recovery::oracle::{CoverageError, FoldOrigin, OracleScope};
    let mut inp=inputs();
    // One genuinely partial native source: 149 queries among 512 rows.
    // Its missing rows must not be silently promoted to a full oracle.
    let p = LigeritoParams { dims: vec![(6,2)], queries:149,
        log_inv_rate:3, basis:PcsBasis::Tensor };
    let table:Vec<_>=(0..256).map(|j|K(13+j*0x1000000000000000000000031)).collect();
    let point:Vec<_>=(0..8).map(|j|F256 { lo:K(19+j),hi:K(37+3*j) }).collect();
    let (root,matrix)=crate::commit::commit(&table,&p);
    inp[0]=ProverInput { statement:Statement { label:0,params:p,root,
        value:mpoly::mle_eval256(&table,&point),point },table,matrix };
    let statements:Vec<_>=inp.iter().map(|i|i.statement.clone()).collect();
    let source_tables:Vec<_>=inp.iter().map(|i|i.table.clone()).collect();
    let (layout, terminal_params)=geometry(&statements).unwrap();
    let mut h=vec![F256::ZERO;1<<layout.l()];
    for (i,input) in inp.iter().enumerate() {
        let nu=input.statement.params.dims[0].1 as usize;
        let values:Vec<_>=input.table.chunks_exact(1<<nu)
            .map(|row|mpoly::mle_eval256(row,&input.statement.point[..nu])).collect();
        h[layout.block_start(i)..layout.block_start(i)+values.len()].copy_from_slice(&values);
    }
    let joint_table=split_table(&h);
    let proof=open(inp,&mut transcript()).unwrap();
    let mut plain=transcript();let mut recorded=transcript();
    assert!(verify(&statements,&proof,&mut plain));
    let log=verify_and_record(&statements,&proof,&mut recorded).unwrap();
    assert_eq!(plain.challenge_field256(dom::PCS),recorded.challenge_field256(dom::PCS));
    assert_eq!(log.observations().len(),statements.len()+terminal_params.dims.len());
    let mut incomplete=0;
    for (i,observation) in log.observations().iter().enumerate() {
        let (table,params)=if i<statements.len() {
            assert_eq!(observation.scope(),&OracleScope::JointSource(statements[i].label));
            assert_eq!(observation.root(),statements[i].root);
            assert_eq!(observation.level(),0);
            (&source_tables[i],&statements[i].params)
        } else {
            assert_eq!(observation.scope(),&OracleScope::JointTerminal);
            assert_eq!(observation.root(),proof.folded_root);
            assert_eq!(observation.level(),0);
            // Supplied terminal point includes the fixed pair selector. The
            // log does not label that coordinate fresh or uniform.
            assert_ne!(observation.fold_point()[0].hi,K::ZERO);
            (&joint_table,&terminal_params)
        };
        assert_eq!(observation.fold_origin(),FoldOrigin::SuppliedEvaluationPoint);
        let coverage=observation.coverage().unwrap();
        if coverage.missing_rows()!=0 {
            assert!(matches!(coverage.finish(),Err(CoverageError::Incomplete{..})));
            incomplete+=1;
        }
        let (mu,nu)=params.dims[0];
        let matrix=crate::commit::encode_matrix_basis(table,mu,nu,params.log_inv_rate,params.basis);
        assert_eq!(matrix.root(),observation.root());
        let qs:Vec<_>=(0..matrix.rows_total()).collect();
        let mut coverage=observation.coverage().unwrap();
        for (&q,(row,path)) in qs.iter().zip(matrix.open_rows(&qs,table)) {
            coverage.observe(q,&row,&path).unwrap();
        }
        let full=coverage.finish().unwrap();
        assert_eq!(full.recover(0).unwrap().table(),table);
        let near=observation.recover_near_fold(&full,0).unwrap();
        let expected:Vec<_>=table.chunks_exact(observation.shape().row_width())
            .map(|row|mpoly::mle_eval256(row,observation.fold_point())).collect();
        assert_eq!(observation.native_fold_weights().len(),observation.shape().row_width());
        assert_eq!(near.recovered_message(),expected);
        assert!(!near.check_successor(&expected).unwrap().wrong_message);
        let mut wrong=expected;wrong[0].hi=wrong[0].hi.add(K::ONE);
        assert!(near.check_successor(&wrong).unwrap().wrong_message);
    }
    assert!(incomplete > 0, "partial native source must remain visibly incomplete");
    let mut bad=proof.clone();bad.terminal_value=bad.terminal_value.add(F256::ONE);
    assert!(verify_and_record(&statements,&bad,&mut transcript()).is_none());
    let mut bad=proof.clone();bad.top[0].rows[0][0]=bad.top[0].rows[0][0].add(K::ONE);
    assert!(verify_and_record(&statements,&bad,&mut transcript()).is_none());
    let mut bad=statements.clone();bad[1].value=bad[1].value.add(F256::ONE);
    assert!(verify_and_record(&bad,&proof,&mut transcript()).is_none());
    println!("ONE_TOTAL_ACCEPTED_ORACLE_LOG sources={} terminal_arguments=1 native_oracles={} incomplete_from_proof={incomplete}",
        statements.len(),log.observations().len());
}

#[test]
fn local_conditional_budget_uses_actual_clamped_source_queries() {
    let inputs = inputs();
    let statements: Vec<_> = inputs.iter().map(|x| x.statement.clone()).collect();
    let budget = conditional_field_budget(&statements).unwrap();
    let (layout, _) = geometry(&statements).unwrap();
    let mut powers = 0;
    for (statement, row) in statements.iter().zip(&budget.top_rows) {
        let (mu, _) = statement.params.dims[0];
        let n = 1u64 << (mu + statement.params.log_inv_rate);
        assert_eq!(row.domain_rows, n);
        assert_eq!(row.queries, n.min(statement.params.queries as u64));
        assert_eq!(row.minimum_distance, n - (1u64 << mu) + 1);
        powers += (row.queries - 1) as u128;
    }
    assert_eq!(budget.source_power_isolation, powers);
    assert_eq!(budget.source_claim_isolation, 3);
    assert_eq!(budget.independent_source_mixing, 1);
    assert_eq!(budget.joint_sumcheck, 2*layout.l() as u128);
    println!("TOTALPCS_LOCAL_FIELD_BUDGET_ONLY power={} lambda={} gamma={} joint_sc={}",
        powers, budget.source_claim_isolation, budget.independent_source_mixing, budget.joint_sumcheck);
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
    assert_eq!(byte_breakdown(&statements).unwrap().total, bytes.len());
    assert!(verify(
        &statements,
        &TotalProof::from_bytes(&bytes, &statements).unwrap(),
        &mut transcript()
    ));
}
