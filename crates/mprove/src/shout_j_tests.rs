use super::*;

fn run_case(support: &[u64], fetch: &[u8], pc: &[u8], rom: &[u8]) -> bool {
    let st = ShoutStage::new(1, 2, 2);
    let mut tp = Transcript::new("shout-j-controls");
    let (proof, cp, rp) = prove_shout(&st, fetch, pc, support, rom, 5, 1, 6, 1, &mut tp).unwrap();
    let wire = shout_stage_to_bytes(&proof);
    let proof = shout_stage_from_bytes(&wire).unwrap();
    let mut tv = Transcript::new("shout-j-controls");
    let Ok((cv, rv)) = verify_shout(&st, 1, 1, 6, 5, 3, &proof, &mut tv) else {
        return false;
    };
    assert_eq!(cp, cv);
    assert_eq!(rp, rv);
    // Independent, exact terminal discharge; the structural sumcheck alone
    // is never counted as a valid proof.
    for (code, pt, value) in cv {
        let (tab, point): (Vec<K>, Vec<F256>) = if code == AUX_OHF {
            (
                (0..8).map(|i| K(support.contains(&i) as u128)).collect(),
                pt,
            )
        } else {
            let bits = if code == 5 { fetch } else { pc };
            (
                bits.iter().map(|&b| K(b as u128)).collect(),
                vec![pt[1], pt[0]],
            )
        };
        if mle_eval256(&tab, &point) != value {
            return false;
        }
    }
    for (pt, value) in rv {
        if mle_eval256(&rom.iter().map(|&b| K(b as u128)).collect::<Vec<_>>(), &pt) != value {
            return false;
        }
    }
    true
}
#[test]
fn shout_j_exact_one_and_metadata_controls() {
    let rom = [1, 1, 1, 0, 0, 0, 0, 1];
    let pc = [1, 1, 1, 1];
    let fetch3 = [0, 0, 1, 1];
    let fetch0 = [1, 1, 0, 0];
    assert!(run_case(&[6, 7], &fetch3, &pc, &rom), "onehot honest");
    for (name, support, fetch) in [
        ("zero-hot", vec![], fetch0),
        ("even two-hot", vec![0, 1, 2, 3], fetch0),
        ("odd three-hot", vec![0, 1, 2, 3, 4, 5], fetch0),
        ("even four-hot", (0..8).collect(), fetch0),
        ("bad metadata", vec![6, 7], fetch0),
    ] {
        assert!(!run_case(&support, &fetch, &pc, &rom), "accepted {name}");
        println!("REJECT {name}");
    }
    let pc0 = [0, 0, 0, 0];
    assert!(run_case(&[0, 1], &fetch0, &pc0, &rom));
    assert!(!run_case(&[0, 1], &fetch0, &pc, &rom), "address mismatch");
    println!("SHOUT_EXACT_ONE_CONTROLS_PASS");
}
#[test]
fn shout_j_refinement_is_iff_at_most_one_exhaustive_four_rows() {
    // For every row, evaluate the independently expanded cubic collision
    // polynomial at several fixed full-tower points. Calibrate all 16 rows.
    let pts = [
        F256 { lo: K(2), hi: K(3) },
        F256 {
            lo: K(7),
            hi: K(11),
        },
        F256 {
            lo: K(17),
            hi: K(29),
        },
    ];
    for mask in 0u32..16 {
        let mut all_zero = true;
        for &x in &pts {
            for &y in &pts {
                let weights = mpoly::eq_table256(&[x, y]);
                let mut a = F256::ZERO;
                let mut diag = F256::ZERO;
                for i in 0..4 {
                    if mask >> i & 1 == 1 {
                        a = a + weights[i];
                        diag = diag + weights[i].square() * weights[i];
                    }
                }
                all_zero &= a.square() * a + diag == F256::ZERO;
            }
        }
        assert_eq!(all_zero, mask.count_ones() <= 1, "mask {mask}");
    }
}
#[test]
fn shout_j_high_limbs_and_codec_framing() {
    let st = ShoutStage::new(1, 2, 2);
    let mut ts = Transcript::new("shout-j-high-limb");
    let (r, rp, c) = collision_points(2, &mut ts);
    assert!(r.iter().chain(&rp).all(|v| v.hi != K::ZERO));
    assert_ne!(c.hi, K::ZERO);
    for mask in 0..4 {
        let w = mpoly::eq_table256(&r)[mask];
        let wp = mpoly::eq_table256(&rp)[mask];
        assert_eq!(w.square() * w, c * wp);
    }
    let mut tp = Transcript::new("shout-j-high-limb-proof");
    let (proof, claims, _) = prove_shout(
        &st,
        &[0, 0, 1, 1],
        &[1, 1, 1, 1],
        &[6, 7],
        &[1, 1, 1, 0, 0, 0, 0, 1],
        5,
        1,
        6,
        1,
        &mut tp,
    )
    .unwrap();
    assert!(claims
        .iter()
        .flat_map(|(_, p, _)| p)
        .any(|v| v.hi != K::ZERO));
    let bytes = shout_stage_to_bytes(&proof);
    assert_eq!(
        bytes,
        shout_stage_to_bytes(&shout_stage_from_bytes(&bytes).unwrap())
    );
    for cut in [0, 4, 8, bytes.len() - 1] {
        assert!(shout_stage_from_bytes(&bytes[..cut]).is_err());
    }
    let mut junk = bytes.clone();
    junk.push(0);
    assert!(shout_stage_from_bytes(&junk).is_err());
    let mut old = bytes.clone();
    old[..4].copy_from_slice(&6u32.to_le_bytes());
    assert!(shout_stage_from_bytes(&old).is_err());
    let mut projected = proof.clone();
    for sc in &mut projected.scs {
        for x in sc.rounds.iter_mut().flatten().chain(sc.finals.iter_mut()) {
            x.hi = K::ZERO;
        }
    }
    assert!(verify_shout(
        &st,
        1,
        1,
        6,
        5,
        3,
        &projected,
        &mut Transcript::new("shout-j-high-limb-proof")
    )
    .is_err());
    println!("SHOUT_HIGH_LIMB_CODEC_PASS bytes={}", bytes.len());
}
#[test]
fn shout_j_malformed_support_and_geometry() {
    let st = ShoutStage::new(1, 2, 2);
    for support in [vec![0, 0], vec![8], vec![2, 1]] {
        assert!(prove_shout(
            &st,
            &[1, 1, 0, 0],
            &[0; 4],
            &support,
            &[0; 8],
            5,
            1,
            6,
            1,
            &mut Transcript::new("bad")
        )
        .is_err());
    }
    assert!(geometry(&st, 2, 1).is_err());
    assert!(geometry(&st, 1, 2).is_err());
}

#[test]
fn shout_j_split_witness_requires_common_commitment() {
    let st = ShoutStage::new(1, 2, 2);
    let support = [0u64, 1, 2, 3, 4, 5];
    let mut tp = Transcript::new("shout-j-split");
    let (r, rp, c) = collision_points(2, &mut tp);
    let rho = shout_point(1, &mut tp);
    // Deliberately use singleton row3 only for the collision proof.
    let a = vec![mpoly::eq_table256(&r)[3]; 2];
    let ap = vec![mpoly::eq_table256(&rp)[3]; 2];
    let spec = collision_spec(&st, a, ap, rho, c);
    let (p0, _) = sc_prove(&spec.sc, None, &mut tp);
    let a0 = shout_nonzero(&mut tp);
    let alpha = shout_point(2, &mut tp);
    let gamma = shout_point(2, &mut tp);
    let rho = shout_point(1, &mut tp);
    // The coordinated multihot lookup is algebraically consistent with PC3
    // and metadata01, using three equal rows. Each SC separately passes.
    let spec = lookup_spec(
        &st,
        1,
        1,
        6,
        5,
        a0,
        &alpha,
        &gamma,
        rho,
        Some((&[1, 1, 0, 0], &[1; 4], &support, &[1, 1, 1, 0, 0, 0, 0, 1])),
    );
    let (p1, _) = sc_prove(&spec.sc, None, &mut tp);
    let proof = ShoutStageProof { scs: vec![p0, p1] };
    let (cls, _) = verify_shout(
        &st,
        1,
        1,
        6,
        5,
        3,
        &proof,
        &mut Transcript::new("shout-j-split"),
    )
    .unwrap();
    let actual: Vec<K> = (0..8).map(|i| K(support.contains(&i) as u128)).collect();
    assert!(
        cls.iter()
            .filter(|(code, _, _)| *code == AUX_OHF)
            .any(|(_, pt, v)| mle_eval256(&actual, pt) != *v),
        "split witness escaped common commitment"
    );
    println!("SPLIT_WITNESS_REJECTED_BY_COMMON_COMMITMENT");
}

#[test]
fn shout_b_binding_contract_rejects_missing_aliased_and_split_occurrences() {
    let st = ShoutStage::new(1, 2, 2);
    let (proof, claims, rom) = prove_shout(
        &st, &[0, 0, 1, 1], &[1; 4], &[6, 7],
        &[1, 1, 1, 0, 0, 0, 0, 1], 5, 1, 6, 1,
        &mut Transcript::new("shout-b-bindings"),
    ).unwrap();
    let check = |cs: &[(u32, Vec<F256>, F256)], rs: &[(Vec<F256>, F256)]| {
        check_shout_bindings(&st, 1, 1, 6, 5, cs, rs)
    };
    assert!(check(&claims, &rom).is_ok());
    for i in 0..claims.len() {
        let mut omitted = claims.clone();
        omitted.remove(i);
        assert!(check(&omitted, &rom).is_err(), "omitted occurrence {i}");
    }
    assert!(check(&claims, &[]).is_err());
    for (i, j) in [(0, 1), (0, 2), (4, 7)] {
        let mut split = claims.clone();
        split[j].2 = split[i].2 + F256::ONE;
        assert!(check(&split, &rom).is_err());
        split = claims.clone();
        split[j].1[0] = split[i].1[0] + F256::ONE;
        assert!(check(&split, &rom).is_err());
    }
    for (pc, fetch) in [(5, 5), (AUX_OHF, 5), (6, AUX_OHF), (999, 5), (6, 999)] {
        assert!(verify_shout(&st, 1, 1, pc, fetch, 3, &proof,
            &mut Transcript::new("shout-b-bindings")).is_err());
    }
    println!("SHOUT_BINDING_CONTRACT_PASS eight_witness_claims=8 rom_claims=1");
}

#[test]
fn shout_b_exact_interactive_degree_schedules() {
    // Degree derivation is the shared verifier's actual public structure,
    // independent of prover coefficients and table contents.
    for lt in 0..=4 {
        for la in 1..=4 {
            let st = ShoutStage::new(lt, la, 4);
            let collision = collision_spec(&st, vec![], vec![],
                vec![F256::ONE; lt as usize], F256::ONE);
            let kinds = |s: &ShoutSpec| s.sc.products.iter().map(|p|
                p.iter().map(|f| f.kind.clone()).collect()).collect::<Vec<_>>();
            assert_eq!(sc_round_degs(&kinds(&collision), st.lt, st.lt, &[]),
                vec![4; st.lt]);
            let pa = (la as usize).next_power_of_two().trailing_zeros() as usize;
            let lookup = lookup_spec(&st, pa, st.lw, 6, 5, F256::ONE,
                &vec![F256::ONE; st.la], &vec![F256::ONE; 1 << st.lw],
                vec![F256::ONE; st.lt], None);
            assert_eq!(sc_round_degs(&kinds(&lookup), st.lt + st.la + st.lw,
                0, &[]), vec![2; st.lt + st.la + st.lw]);
        }
    }
    println!("SHOUT_DEGREES_PASS collision=4*lt lookup=2*(lt+la+lw)");
}
