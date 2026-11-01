use super::*;
use mpcs::{commit::commit, evalarg::total, params::params_for_log_len};

fn table(n: u32, seed: u128) -> Vec<K> {
    (0..1usize << n)
        .map(|j| K((j as u128 + seed).wrapping_mul(0x9e3779b97f4a7c15)))
        .collect()
}

fn claims(t: &[K], n: u32) -> Vec<(Vec<F256>, F256)> {
    let bits: Vec<K> = mpcs::ringswitch::unpack_bits(t)
        .into_iter()
        .map(|b| K(b as u128))
        .collect();
    let point: Vec<_> = (0..n + 7)
        .map(|j| F256 {
            lo: K(j as u128 + 19),
            hi: K(j as u128 + 37),
        })
        .collect();
    let mut short = point.clone();
    short.truncate(short.len() - 2);
    let mut padded = short.clone();
    padded.resize(point.len(), F256::ZERO);
    vec![
        (point.clone(), mpoly::mle_eval256(&bits, &point)),
        (short, mpoly::mle_eval256(&bits, &padded)),
    ]
}

fn begin(
    plan: &StaticPlan,
    wire: &[u8],
    _cm_g: [u8; 32],
    context: &[u8],
) -> (Transcript, PreparedStatics) {
    let prepared = plan.clone().prepare(wire).unwrap();
    let mut tr = Transcript::new(C3_DOMAIN);
    tr.absorb_bytes(dom::PROOF_INIT, context);
    (tr, prepared)
}

#[test]
fn mixed_static_consumers_keep_one_joint_argument_and_reject_omission_and_prefix_changes() {
    let g_log = 16;
    let g = table(g_log, 5);
    let gp = params_for_log_len(g_log);
    let (cm_g, _) = commit(&g, &gp);
    for (rom_log, ram_log) in [(7, 6), (16, 6), (7, 16), (16, 16)] {
        let tables = [table(rom_log, 23), table(ram_log, 41)];
        let roots = [
            commit(&tables[0], &params_for_log_len_lagrange(rom_log)).0,
            commit(&tables[1], &params_for_log_len_lagrange(ram_log)).0,
        ];
        let plan =
            StaticPlan::new(g_log, [(ROM, rom_log, roots[0]), (RAM0, ram_log, roots[1])]).unwrap();
        assert_eq!(plan.is_direct(ROM).unwrap(), rom_log == 7);
        assert_eq!(plan.is_direct(RAM0).unwrap(), ram_log == 6);
        let wire = plan.disclose([&tables[0], &tables[1]]).unwrap();
        let lists = [claims(&tables[0], rom_log), claims(&tables[1], ram_log)];
        let raw = [
            mpcs::ringswitch::unpack_bits(&tables[0]),
            mpcs::ringswitch::unpack_bits(&tables[1]),
        ];
        let (mut pt, prepared) = begin(&plan, &wire, cm_g, b"key/input/output/exact-request");
        let bound = prepared.bind_prefix(&mut pt, cm_g).unwrap();
        let discharged = bound
            .discharge_all(VerifierClaims::new(&lists[0], &lists[1]), &mut pt)
            .unwrap();
        let point: Vec<_> = (0..g_log)
            .map(|_| pt.challenge_field256(dom::PCS))
            .collect();
        let value = mpoly::mle_eval256(&g, &point);
        let (_, matrix) = commit(&g, &gp);
        let witness = ProverInput {
            statement: Statement {
                label: 0,
                params: gp.clone(),
                root: cm_g,
                point: point.clone(),
                value,
            },
            table: g.clone(),
            matrix,
        };
        let mut inputs: [Option<ProverInput>; 2] = [None, None];
        let mut reductions: [Option<crate::pcs::total::BitTableReduction>; 2] = [None, None];
        for i in 0..2 {
            let label = i as u32 + 1;
            if let Some(c) = discharged.partial_claims(label).unwrap() {
                let (reduction, input) = crate::pcs::total::reduce_program_table(
                    label,
                    crate::pcs::total::ProgramTable {
                        bits: &raw[i],
                        claims: c.claims,
                        params_log_len: c.params_log_len,
                        root: c.root,
                    },
                    &mut pt,
                )
                .unwrap();
                reductions[i] = Some(reduction);
                inputs[i] = Some(input);
            }
        }
        let retained = discharged.join_inputs(witness, inputs).unwrap();
        assert_eq!(
            retained.len(),
            1 + usize::from(rom_log == 16) + usize::from(ram_log == 16)
        );
        let statements: Vec<_> = retained.iter().map(|i| i.statement.clone()).collect();
        let proof = total::open(retained, &mut pt).unwrap(); // exactly ONE call
        let native = proof.to_bytes(&statements).unwrap();
        let proof = total::TotalProof::from_bytes(&native, &statements).unwrap();
        let (compact, _) = crate::pcs_merkle_codec::encode_native(&native, &statements).unwrap();
        assert_eq!(
            crate::pcs_merkle_codec::decode_native(&compact, &statements).unwrap(),
            native
        );

        let verify_candidate = |inventory: [&[(Vec<F256>, F256)]; 2],
                                context: &[u8],
                                supplied_wire: &[u8],
                                candidate: &total::TotalProof|
         -> bool {
            let Ok(prepared) = plan.clone().prepare(supplied_wire) else {
                return false;
            };
            let mut vt = Transcript::new(C3_DOMAIN);
            vt.absorb_bytes(dom::PROOF_INIT, context);
            let Ok(bound) = prepared.bind_prefix(&mut vt, cm_g) else {
                return false;
            };
            let Ok(done) =
                bound.discharge_all(VerifierClaims::new(inventory[0], inventory[1]), &mut vt)
            else {
                return false;
            };
            let p: Vec<_> = (0..g_log)
                .map(|_| vt.challenge_field256(dom::PCS))
                .collect();
            let w = Statement {
                label: 0,
                params: gp.clone(),
                root: cm_g,
                point: p,
                value,
            };
            let mut partial: [Option<Statement>; 2] = [None, None];
            for i in 0..2 {
                if let Some(c) = done.partial_claims(i as u32 + 1).unwrap() {
                    let Ok(s) = crate::pcs::total::verify_program_table(
                        i as u32 + 1,
                        c,
                        reductions[i].as_ref().unwrap(),
                        &mut vt,
                    ) else {
                        return false;
                    };
                    partial[i] = Some(s);
                }
            }
            let Ok(ss) = done.join_statements(w, partial) else {
                return false;
            };
            total::verify(&ss, candidate, &mut vt)
        };
        let verify =
            |inventory: [&[(Vec<F256>, F256)]; 2], context: &[u8], supplied_wire: &[u8]| {
                verify_candidate(inventory, context, supplied_wire, &proof)
            };
        let context = b"key/input/output/exact-request";
        assert!(verify([&lists[0], &lists[1]], context, &wire));
        // Exercise both complete ordered inventories, every claim and both
        // value/point coordinates. Honest duplicate requests remain meaningful;
        // inserting or reordering them after proof generation changes the bound
        // inventory and must reject at the single joint argument.
        for oracle in 0..2 {
            for index in 0..lists[oracle].len() {
                for mode in 0..5 {
                    let mut candidate = lists.clone();
                    match mode {
                        0 => { candidate[oracle].remove(index); }
                        1 => candidate[oracle][index].1 = candidate[oracle][index].1.add(F256::ONE),
                        2 => candidate[oracle][index].0[0] = candidate[oracle][index].0[0].add(F256::ONE),
                        3 => { let duplicate = candidate[oracle][index].clone(); candidate[oracle].insert(index, duplicate); }
                        _ => candidate[oracle].swap(index, (index + 1) % lists[oracle].len()),
                    }
                    assert!(!verify([&candidate[0], &candidate[1]], context, &wire),
                        "oracle={oracle} index={index} mode={mode}");
                }
            }
        }
        assert!(!verify([&lists[0][..1], &lists[1]], context, &wire));
        assert!(!verify([&lists[0], &lists[1][..1]], context, &wire));
        assert!(!verify([&[], &lists[1]], context, &wire));
        assert!(!verify(
            [&lists[0], &lists[1]],
            b"modified-key/input/output/request",
            &wire
        ));
        let mut changed = lists[0].clone();
        changed[0].1 = changed[0].1.add(F256::ONE);
        assert!(!verify([&changed, &lists[1]], context, &wire));
        changed = lists[0].clone();
        changed.swap(0, 1);
        assert!(!verify([&changed, &lists[1]], context, &wire));
        changed = lists[0].clone();
        changed[0].0[0] = changed[0].0[0].add(F256::ONE);
        assert!(!verify([&changed, &lists[1]], context, &wire));
        let mut wrong_mode = wire.clone();
        wrong_mode[8] ^= 1;
        assert!(!verify([&lists[0], &lists[1]], context, &wrong_mode));
        let mut trailing = wire.clone();
        trailing.push(0);
        assert!(!verify([&lists[0], &lists[1]], context, &trailing));
        assert!(!verify(
            [&lists[0], &lists[1]],
            context,
            &wire[..wire.len() - 1]
        ));
        if wire.len() > 12 {
            let mut changed = wire.clone();
            *changed.last_mut().unwrap() ^= 1;
            assert!(!verify([&lists[0], &lists[1]], context, &changed));
            changed = wire.clone();
            changed[12..16].copy_from_slice(&99u32.to_le_bytes());
            assert!(!verify([&lists[0], &lists[1]], context, &changed));
        }
        if rom_log == 7 && ram_log == 6 {
            let second = 12 + 16 + 16384;
            let mut duplicate = wire.clone();
            duplicate[second..second + 4].copy_from_slice(&ROM.to_le_bytes());
            assert!(!verify([&lists[0], &lists[1]], context, &duplicate));
            let mut reordered = wire.clone();
            reordered[12..16].copy_from_slice(&RAM0.to_le_bytes());
            reordered[second..second + 4].copy_from_slice(&ROM.to_le_bytes());
            assert!(!verify([&lists[0], &lists[1]], context, &reordered));
        }

        // Even with correct exact direct claims, explicit partial-slot coverage
        // is mandatory and cannot be inferred from a proof-supplied table list.
        let (mut tr, prepared) = begin(&plan, &wire, cm_g, context);
        let bound = prepared.bind_prefix(&mut tr, cm_g).unwrap();
        let done = bound
            .discharge_all(VerifierClaims::new(&lists[0], &lists[1]), &mut tr)
            .unwrap();
        if rom_log == 16 || ram_log == 16 {
            assert!(done
                .join_statements(statements[0].clone(), [None, None])
                .is_err());
            let mut slots = [
                statements.iter().find(|s| s.label == ROM).cloned(),
                statements.iter().find(|s| s.label == RAM0).cloned(),
            ];
            slots.iter_mut().flatten().next().unwrap().root[0] ^= 1;
            assert!(done.join_statements(statements[0].clone(), slots).is_err());
        } else {
            assert!(done
                .join_statements(statements[0].clone(), [Some(statements[0].clone()), None])
                .is_err());
        }
        let mut altered = proof.clone();
        altered.terminal.terminal[0] = altered.terminal.terminal[0].add(F256::ONE);
        // Replay the exact honest prefix and all reductions; only the bottom
        // vector differs, so failure cannot be attributed to a missing prefix.
        assert!(!verify_candidate(
            [&lists[0], &lists[1]],
            context,
            &wire,
            &altered
        ));
        let reduction_bytes: usize = reductions
            .iter()
            .flatten()
            .map(|r| {
                (r.batch.r_G.len() + 1 + 3 * r.batch.round_msgs.len()) * 32 + r.rs.to_bytes().len()
            })
            .sum();
        if let Ok(directory) = std::env::var("MAGNETAR_STATIC_SCENARIO_OUT") {
            let directory = std::path::Path::new(&directory).join(format!("{rom_log}-{ram_log}"));
            std::fs::create_dir_all(&directory).unwrap();
            let mut body = wire.clone();
            for reduction in reductions.iter().flatten() {
                for value in &reduction.batch.r_G {
                    body.extend_from_slice(&value.canonical_bytes());
                }
                body.extend_from_slice(&reduction.batch.v_G.canonical_bytes());
                for round in &reduction.batch.round_msgs {
                    for value in round {
                        body.extend_from_slice(&value.canonical_bytes());
                    }
                }
                body.extend_from_slice(&reduction.rs.to_bytes());
            }
            body.extend_from_slice(&native);
            assert_eq!(body.len(), wire.len() + reduction_bytes + native.len());
            std::fs::write(directory.join("component.bin"), &body).unwrap();
            std::fs::write(directory.join("joint.bin"), &native).unwrap();
            std::fs::write(directory.join("disclosures.bin"), &wire).unwrap();
            let bb = total::byte_breakdown(&statements).unwrap();
            let terminal_rows: usize = proof
                .terminal
                .rows
                .iter()
                .flatten()
                .map(|r| r.len() * 16)
                .sum();
            let terminal_paths: usize = proof
                .terminal
                .paths
                .iter()
                .flatten()
                .map(|p| p.len() * 32)
                .sum();
            let terminal_roots = proof.terminal.roots.len() * 32;
            let terminal_rounds = proof.terminal.rounds.len() * 96;
            let terminal_bottom = proof.terminal.terminal.len() * 32;
            assert_eq!(
                terminal_roots
                    + terminal_rows
                    + terminal_paths
                    + terminal_rounds
                    + terminal_bottom
                    + 32,
                bb.terminal
            );
            let direct = usize::from(rom_log == 7) + usize::from(ram_log == 6);
            let metadata = 12 + 16 * direct;
            let report=format!(concat!("{{\"scope\":\"native consumer components only; not C3 proof/key/public bytes\",",
                "\"rom_log\":{},\"ram_log\":{},\"disclosure_bytes\":{},\"disclosure_codewords\":{},\"disclosure_metadata\":{},",
                "\"partial_reductions\":{},\"joint_framing\":{},\"source_rows\":{},\"source_paths\":{},\"joint_rounds\":{},\"joint_value\":{},",
                "\"terminal_roots\":{},\"terminal_rows\":{},\"terminal_paths\":{},\"terminal_rounds\":{},\"terminal_bottom\":{},\"terminal_w\":32,",
                "\"joint_total\":{},\"component_total\":{},\"evaluation_arguments\":1,\"partial_levels\":{}}}\n"),
                rom_log,ram_log,wire.len(),wire.len()-metadata,metadata,reduction_bytes,bb.framing,bb.source_rows,bb.source_paths,
                bb.joint_rounds,bb.joint_value,terminal_roots,terminal_rows,terminal_paths,terminal_rounds,terminal_bottom,
                native.len(),body.len(),plan.partial_levels().unwrap());
            std::fs::write(directory.join("account.json"), report).unwrap();
        }
        println!("PREPARED_STATIC_SCENARIO_PASS rom_log={rom_log} ram_log={ram_log} disclosures={} partial_reductions={reduction_bytes} joint={} terminal={} total={} one_argument=1 partial_levels={}",
            wire.len(),native.len(),total::byte_breakdown(&statements).unwrap().terminal,
            wire.len()+reduction_bytes+native.len(),plan.partial_levels().unwrap());
    }
}

#[test]
fn native_vk_plan_and_complete_codeword_preparation_are_fixed_before_challenges() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../guests/fibonacci.elf");
    let program = mvm::elf::load(&std::fs::read(path).unwrap()).unwrap();
    let pp = crate::preprocess::preprocess(&program).unwrap();
    let plan = StaticPlan::from_vk(&pp.vk, 16, 8).unwrap();
    assert!(plan.is_direct(ROM).unwrap() && plan.is_direct(RAM0).unwrap());
    let wire = plan.disclose([&pp.rom_table, &pp.ram_table]).unwrap();
    assert_eq!(wire.len(), 24620); // ALL24576 codeword bytes plus44 metadata
    let prepared = plan.clone().prepare(&wire).unwrap();
    assert_eq!(prepared.disclosure_bytes(), wire);
    let mut wrong = pp.vk;
    wrong.cm_rom[0] ^= 1;
    assert!(StaticPlan::from_vk(&wrong, 16, 8)
        .unwrap()
        .prepare(&wire)
        .is_err());
    assert!(StaticPlan::from_vk(&wrong, 25, 8).is_err());
    assert!(StaticPlan::from_vk(&wrong, 16, (1 << 20) + 1).is_err());
    println!("PREPARED_NATIVE_STATIC_PASS all_codewords=24576 metadata=44 disclosure=24620");
}
