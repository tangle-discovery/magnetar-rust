use super::*;

// Independent dense model: explicitly form Pc and Fetch at Boolean cycles,
// then evaluate those virtual segments in their bit-before-cycle ordering.
fn case() -> (ShoutStage, Vec<u64>, Vec<u8>, ShoutVirtualClaims) {
    let st = ShoutStage::new(2, 3, 4);
    let addrs = [5usize, 1, 7, 0];
    let rom: Vec<_> = (0..32).map(|i| ((i * 7 + i / 5) & 1) as u8).collect();
    let mut support: Vec<_> = addrs.iter().enumerate().map(|(u, &m)| (u + (m << 2)) as u64).collect();
    support.sort_unstable();
    let mut pc = vec![K::ZERO; 16];
    let mut fetch = pc.clone();
    for (u, &m) in addrs.iter().enumerate() {
        for b in 0..4 {
            pc[b + (u << 2)] = K(if b < 3 { (m >> b & 1) as u128 } else { 0 });
            fetch[b + (u << 2)] = K(rom[m + (b << 3)] as u128);
        }
    }
    let mut ts = Transcript::new("shout-e-input-points");
    let mut make = |tab: &[K]| {
        (0..3).map(|_| {
            let point = shout_point(4, &mut ts);
            let value = mle_eval256(tab, &point);
            ShoutVirtualClaim { point, value }
        }).collect()
    };
    let claims = ShoutVirtualClaims { pc: make(&pc), fetch: make(&fetch) };
    (st, support, rom, claims)
}

fn discharged(st: &ShoutStage, sup: &[u64], rom: &[u8], claims: &ShoutVirtualClaims) -> bool {
    let (proof, cp, rp) = prove_shout_virtual(st, 2, claims, sup, rom,
        &mut Transcript::new("shout-e-consumer")).unwrap();
    let wire = shout_stage_to_bytes(&proof);
    let decoded = shout_stage_from_bytes(&wire).unwrap();
    let Ok((cv, rv)) = verify_shout_virtual(st, 2, claims, &decoded,
        &mut Transcript::new("shout-e-consumer")) else { return false; };
    assert_eq!(cp, cv);
    assert_eq!(rp, rv);
    assert!(cv.iter().all(|(code, _, _)| *code == AUX_OHF));
    let ohf: Vec<K> = (0..1usize << (st.lt + st.la))
        .map(|i| K(sup.contains(&(i as u64)) as u128)).collect();
    cv.iter().all(|(_, pt, v)| mle_eval256(&ohf, pt) == *v)
        && rv.iter().all(|(pt, v)| mle_eval256(&as_k(rom), pt) == *v)
}

#[test]
fn shout_e_virtual_prior_claims_honest_and_modified() {
    let (st, sup, rom, claims) = case();
    assert!(discharged(&st, &sup, &rom, &claims));
    for group in 0..2 {
        for index in 0..3 {
            let mut bad = claims.clone();
            let claim = if group == 0 { &mut bad.pc[index] } else { &mut bad.fetch[index] };
            claim.value = claim.value + F256 { lo: K::ZERO, hi: K::ONE };
            assert!(!discharged(&st, &sup, &rom, &bad), "accepted modified claim {group}/{index}");
        }
    }
    println!("SHOUT_VIRTUAL_SIX_PRIOR_CONSUMERS_PASS");
}

#[test]
fn shout_e_virtual_exact_one_boolean_and_lookup() {
    let (st, sup, rom, claims) = case();
    for mask in [0u32, 3, 7, 15, 255] {
        // Replace cycle0 by zero, even and odd multihot rows. Pc/Fetch
        // claims retain their honest values. The dense terminal check is
        // required: accepting only structural sumcheck is never success.
        let mut bad: Vec<_> = sup.iter().copied().filter(|i| i & 3 != 0).collect();
        bad.extend((0..8).filter(|m| mask >> m & 1 == 1).map(|m| (m << 2) as u64));
        bad.sort_unstable();
        assert!(!discharged(&st, &bad, &rom, &claims), "accepted mask {mask}");
    }
    let mut badrom = rom.clone();
    badrom[5] ^= 1;
    assert!(!discharged(&st, &sup, &badrom, &claims), "accepted changed ROM lookup");
    for badsup in [vec![0, 0], vec![32], vec![2, 1]] {
        assert!(prove_shout_virtual(&st, 2, &claims, &badsup, &rom,
            &mut Transcript::new("bad")).is_err());
    }
    badrom[5] = 2;
    assert!(prove_shout_virtual(&st, 2, &claims, &sup, &badrom,
        &mut Transcript::new("bad")).is_err());
    println!("SHOUT_VIRTUAL_EXACT_ONE_BOOLEAN_LOOKUP_PASS");
}

#[test]
fn shout_e_virtual_transcript_binds_order_points_and_high_limbs() {
    let (st, sup, rom, claims) = case();
    let (proof, _, _) = prove_shout_virtual(&st, 2, &claims, &sup, &rom,
        &mut Transcript::new("shout-e-consumer")).unwrap();
    for axis in 0..4 {
        let mut bad = claims.clone();
        match axis {
            0 => bad.fetch.swap(0, 1),
            1 => bad.pc[0].point[0].hi = K::ZERO,
            2 => bad.fetch[0].value.hi = K::ZERO,
            _ => { bad.pc.remove(0); },
        }
        assert!(verify_shout_virtual(&st, 2, &bad, &proof,
            &mut Transcript::new("shout-e-consumer")).is_err(), "accepted transcript mutation {axis}");
    }
    let mut bad = claims.clone();
    bad.pc[0].point.pop();
    assert!(verify_shout_virtual(&st, 2, &bad, &proof,
        &mut Transcript::new("shout-e-consumer")).is_err());
    println!("SHOUT_VIRTUAL_TRANSCRIPT_ORDER_PASS");
}

#[test]
fn shout_e_sparse_codec_lossless_and_canonical() {
    let (st, sup, rom, claims) = case();
    let (proof, _, _) = prove_shout_virtual(&st, 2, &claims, &sup, &rom,
        &mut Transcript::new("shout-e-consumer")).unwrap();
    let bytes = shout_stage_to_bytes(&proof);
    let decoded = shout_stage_from_bytes(&bytes).unwrap();
    for (original, restored) in proof.scs.iter().zip(&decoded.scs) {
        assert_eq!(original.rounds, restored.rounds, "round message changed");
        assert_eq!(original.finals, restored.finals, "terminal occurrence omitted");
    }
    assert_eq!(bytes, shout_stage_to_bytes(&decoded));
    // Locate references/dictionary independently of the production decoder.
    let mut sr = SectionReader::new(&bytes[4..]);
    let mut refs = vec![];
    for _ in 0..2 {
        let nr = sr.u32().unwrap() as usize;
        for _ in 0..nr {
            let nc = sr.u32().unwrap() as usize;
            sr.take(32 * nc).unwrap();
        }
        let nf = sr.u32().unwrap() as usize;
        refs.push(nf);
        sr.take(2 * nf).unwrap();
    }
    let nd = sr.u32().unwrap() as usize;
    assert!(nd < refs.iter().sum(), "control has repeated terminals");
    let dict_pos = bytes.len() - nd * 32;
    let mut dup = bytes.clone();
    dup[dict_pos + 32..dict_pos + 64].copy_from_slice(&bytes[dict_pos..dict_pos + 32]);
    assert!(shout_stage_from_bytes(&dup).is_err());
    // A permutation of dictionary entries plus all matching references is
    // semantically equivalent but noncanonical and must fail decoding.
    let mut permuted = bytes.clone();
    permuted[dict_pos..dict_pos + 32].copy_from_slice(&bytes[dict_pos + 32..dict_pos + 64]);
    permuted[dict_pos + 32..dict_pos + 64].copy_from_slice(&bytes[dict_pos..dict_pos + 32]);
    let mut cursor = 4;
    for _ in 0..2 {
        let nr = u32::from_le_bytes(bytes[cursor..cursor + 4].try_into().unwrap()) as usize;
        cursor += 4;
        for _ in 0..nr {
            let nc = u32::from_le_bytes(bytes[cursor..cursor + 4].try_into().unwrap()) as usize;
            cursor += 4 + 32 * nc;
        }
        let nf = u32::from_le_bytes(bytes[cursor..cursor + 4].try_into().unwrap()) as usize;
        cursor += 4;
        for _ in 0..nf {
            let old = u16::from_le_bytes(bytes[cursor..cursor + 2].try_into().unwrap());
            let new = if old <= 1 { 1 - old } else { old };
            permuted[cursor..cursor + 2].copy_from_slice(&new.to_le_bytes());
            cursor += 2;
        }
    }
    assert!(shout_stage_from_bytes(&permuted).is_err());
    let mut bad = bytes.clone();
    bad[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(shout_stage_from_bytes(&bad).is_err());
    for cut in 0..bytes.len() {
        assert!(shout_stage_from_bytes(&bytes[..cut]).is_err());
    }
    let mut trailing = bytes.clone(); trailing.push(0);
    assert!(shout_stage_from_bytes(&trailing).is_err());
    println!("SHOUT_SPARSE_LOSSLESS_CANONICAL_PASS bytes={} dictionary={nd}", bytes.len());
}

fn compare_materialized(spec: &ShoutSpec) {
    let (sparse, _) = sc_prove(&spec.sc, None, &mut Transcript::new("shout-e-driver-diff"));
    // Independent dense oracle also removes implicit sparse drivers from
    // the real factors; it visits every pair, including mixed-zero pairs.
    // Full-cube replication inflates apparent degrees, adding only zero
    // high coefficients. Compare coefficients with exact zero padding.
    // Replay the sparse challenges with the independent dense SumcheckBuilder.
    let mut transcript = Transcript::new("shout-e-driver-diff");
    let tables = spec.sc.products.iter().map(|p| p.iter()
        .map(|f| materialize256(&f.cf, spec.sc.num_vars)).collect()).collect();
    let mut builder = msumcheck::SumcheckBuilder::try_new256(tables).unwrap().with_threads(1);
    for (round, got) in sparse.rounds.iter().enumerate() {
        let mut want = builder.round_polynomial();
        want.resize(got.len().max(want.len()), F256::ZERO);
        let mut padded = got.clone(); padded.resize(want.len(), F256::ZERO);
        assert_eq!(padded, want, "round {round}");
        msumcheck::absorb_round(&mut TsBridge(&mut transcript), dom::SHOUT,
            sparse.rounds.len(), round, got.len() - 1, got);
        builder.bind(transcript.challenge_field256(dom::SHOUT));
    }
    assert_eq!(sparse.finals, builder.finish().into_iter().flatten().collect::<Vec<_>>());
}

#[test]
fn shout_e_exact_sparse_drivers_match_dense_all_messages() {
    let (st, sup, rom, claims) = case();
    let fetch = vec![1u8; 1 << (st.lt + st.lw)];
    let pc = fetch.clone();
    let mut ts = Transcript::new("shout-e-driver-inputs");
    let alpha0 = shout_nonzero(&mut ts);
    let alpha = shout_point(st.la, &mut ts);
    let gamma = shout_point(1 << st.lw, &mut ts);
    let rho = shout_point(st.lt, &mut ts);
    // The drivers must be exact even for invalid witnesses; they cannot
    // assume exactly one entry per cycle while helping prove that property.
    for support in [sup, vec![], (0..32).collect(), vec![0, 1, 5, 12, 17, 27]] {
        compare_materialized(&lookup_spec(&st, 2, st.lw, 6, 5, alpha0,
            &alpha, &gamma, rho.clone(), Some((&fetch, &pc, &support, &rom))));
        compare_materialized(&virtual_lookup_spec(&st, 2, &claims, alpha0,
            &alpha, &gamma[..3], rho.clone(), Some((&support, &rom))));
    }
    println!("SHOUT_EXACT_SPARSE_DRIVERS_DENSE_MESSAGES_PASS");
}

#[test]
#[ignore = "isolated 2^16 Shout lookup construction profile"]
fn shout_e_sparse_driver_profile() {
    let st = ShoutStage::new(16, 8, 128);
    let t = 1usize << st.lt;
    let rom: Vec<u8> = (0..1usize << (st.la + st.lw))
        .map(|i| (((i * 17) ^ (i >> 3) ^ (i >> 9)) & 1) as u8).collect();
    let mut fetch = vec![0u8; t << st.lw];
    let mut pc = vec![0u8; t << 3];
    let mut support = Vec::with_capacity(t);
    for u in 0..t {
        let m = ((u * 31) ^ (u >> 4)) & 255;
        support.push((u + (m << st.lt)) as u64);
        for b in 0..8 { pc[u + (b << st.lt)] = ((m >> b) & 1) as u8; }
        for b in 0..128 { fetch[u + (b << st.lt)] = rom[m + (b << st.la)]; }
    }
    support.sort_unstable();
    let mut input = Transcript::new("shout-e-profile-inputs-v1");
    let alpha0 = shout_nonzero(&mut input);
    let alpha = shout_point(st.la, &mut input);
    let gamma = shout_point(1 << st.lw, &mut input);
    let rho = shout_point(st.lt, &mut input);
    let mut prior = None;
    for hinted in [false, true] {
        let mut spec = lookup_spec(&st, 3, st.lw, 6, 5, alpha0, &alpha, &gamma,
            rho.clone(), Some((&fetch, &pc, &support, &rom)));
        if !hinted { spec.sc.drivers.clear(); }
        let start = std::time::Instant::now();
        let (proof, claims) = sc_prove(&spec.sc, None,
            &mut Transcript::new("shout-e-profile-proof-v1"));
        let elapsed = start.elapsed().as_secs_f64();
        let bytes = sc_to_bytes(&proof);
        let terminal = spec.verify(&proof, &mut Transcript::new("shout-e-profile-proof-v1")).unwrap();
        assert_eq!(terminal, claims);
        if let Some(control) = prior.as_ref() { assert_eq!(control, &bytes); }
        else { prior = Some(bytes.clone()); }
        println!("SHOUT_LOOKUP_PROFILE hinted={hinted} rows={t} address_bits=8 width=128 threads={} wall_s={elapsed:.6} logical_B={} sha256={:02x?}",
            msumcheck::engine_threads(), bytes.len(), mhash::sha256(&bytes));
    }
    println!("SHOUT_LOOKUP_PROFILE_BYTE_IDENTICAL_PASS");
}

fn folded_discharged(st: &ShoutStage, sup: &[u64], rom: &[u8], claims: &ShoutVirtualClaims) -> bool {
    let (proof, cp, rp) = prove_shout_virtual_folded(st, 2, claims, sup, rom,
        &mut Transcript::new("shout-e-folded")).unwrap();
    let bytes = shout_folded_to_bytes(&proof);
    let decoded = shout_folded_from_bytes(&bytes).unwrap();
    assert_eq!(bytes, shout_folded_to_bytes(&decoded));
    let Ok((cv, rv)) = verify_shout_virtual_folded(st, 2, claims, &decoded,
        &mut Transcript::new("shout-e-folded")) else { return false; };
    assert_eq!(cp, cv); assert_eq!(rp, rv);
    assert_eq!(rv.len(), 1, "all ROM combinations use one keyed claim");
    assert!(cv.iter().all(|(code, _, _)| *code == AUX_OHF));
    let ohf: Vec<K> = (0..1usize << (st.lt + st.la))
        .map(|i| K(sup.contains(&(i as u64)) as u128)).collect();
    cv.iter().all(|(_, pt, v)| mle_eval256(&ohf, pt) == *v)
        && rv.iter().all(|(pt, v)| mle_eval256(&as_k(rom), pt) == *v)
}

#[test]
fn shout_e_folded_consumes_all_prior_and_derived_rom_claims() {
    let (st, sup, rom, claims) = case();
    assert!(folded_discharged(&st, &sup, &rom, &claims));
    for group in 0..2 {
        for index in 0..3 {
            let mut bad = claims.clone();
            let claim = if group == 0 { &mut bad.pc[index] } else { &mut bad.fetch[index] };
            claim.value = claim.value + F256 { lo: K::ZERO, hi: K::ONE };
            assert!(!folded_discharged(&st, &sup, &rom, &bad));
        }
    }
    for mask in [0u32, 3, 7, 15, 255] {
        let mut bad: Vec<_> = sup.iter().copied().filter(|i| i & 3 != 0).collect();
        bad.extend((0..8).filter(|m| mask >> m & 1 == 1).map(|m| (m << 2) as u64));
        bad.sort_unstable();
        assert!(!folded_discharged(&st, &bad, &rom, &claims));
    }
    let mut badrom = rom.clone(); badrom[5] ^= 1;
    assert!(!folded_discharged(&st, &sup, &badrom, &claims));
    let (proof, _, _) = prove_shout_virtual_folded(&st, 2, &claims, &sup, &rom,
        &mut Transcript::new("shout-e-folded")).unwrap();
    for phase in 0..3 {
        let mut bad = proof.clone();
        let sc = match phase { 0 => &mut bad.core.scs[0], 1 => &mut bad.core.scs[1], _ => &mut bad.rom_consumer };
        sc.finals[0] = sc.finals[0] + F256::ONE;
        assert!(verify_shout_virtual_folded(&st, 2, &claims, &bad,
            &mut Transcript::new("shout-e-folded")).is_err());
    }
    let mut reordered = claims.clone(); reordered.fetch.swap(0, 1);
    assert!(verify_shout_virtual_folded(&st, 2, &reordered, &proof,
        &mut Transcript::new("shout-e-folded")).is_err());
    let (prior, _, _) = prove_shout_virtual(&st, 2, &claims, &sup, &rom,
        &mut Transcript::new("shout-e-consumer")).unwrap();
    println!("SHOUT_FOLDED_SIX_CONSUMERS_PASS before_stage_B={} after_stage_B={} lookup_vars={} rom_consumer_vars={}",
        shout_stage_to_bytes(&prior).len(), shout_folded_to_bytes(&proof).len(),
        proof.core.scs[1].rounds.len(), proof.rom_consumer.rounds.len());
}

#[test]
fn shout_e_folded_core_matches_independent_dense_messages_and_codec_bounds() {
    let (st, sup, rom, claims) = case();
    let mut ts = Transcript::new("shout-e-folded-inputs");
    let alpha0 = shout_nonzero(&mut ts);
    let beta = shout_point(3, &mut ts);
    let rho = shout_point(st.lt, &mut ts);
    for support in [sup.clone(), vec![], (0..32).collect(), vec![0, 1, 5, 12, 17, 27]] {
        let (spec, _) = folded_lookup_spec(&st, 2, &claims, alpha0, &beta, &beta,
            rho.clone(), Some((&support, &rom)));
        compare_materialized(&spec);
    }
    let (proof, _, _) = prove_shout_virtual_folded(&st, 2, &claims, &sup, &rom,
        &mut Transcript::new("shout-e-folded")).unwrap();
    let bytes = shout_folded_to_bytes(&proof);
    for cut in 0..bytes.len() { assert!(shout_folded_from_bytes(&bytes[..cut]).is_err()); }
    let mut trailing = bytes.clone(); trailing.push(0);
    assert!(shout_folded_from_bytes(&trailing).is_err());
    let core_len = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
    let mut oversized = bytes.clone();
    oversized[12 + core_len..16 + core_len].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(shout_folded_from_bytes(&oversized).is_err());
    println!("SHOUT_FOLDED_DENSE_MESSAGES_CODEC_PASS");
}

#[test]
#[ignore = "isolated 2^16 complete virtual-consumer construction comparison"]
fn shout_e_folded_consumer_profile() {
    let st = ShoutStage::new(16, 8, 128);
    let t = 1usize << st.lt;
    let rom: Vec<u8> = (0..1usize << (st.la + st.lw))
        .map(|i| (((i * 17) ^ (i >> 3) ^ (i >> 9)) & 1) as u8).collect();
    let addrs: Vec<_> = (0..t).map(|u| ((u * 31) ^ (u >> 4)) & 255).collect();
    let mut support: Vec<_> = addrs.iter().enumerate().map(|(u, &m)| (u + (m << st.lt)) as u64).collect();
    support.sort_unstable();
    let mut ts = Transcript::new("shout-e-folded-profile-inputs-v1");
    let pc_point = shout_point(3 + st.lt, &mut ts);
    let fetch_point = shout_point(st.lw + st.lt, &mut ts);
    // Independent direct evaluation of the Boolean virtual tables, before
    // timing either prover. Never obtain prior claims from a proof's finals.
    let pc_bits = mpoly::eq_table256(&pc_point[..3]);
    let pc_cycles = mpoly::eq_table256(&pc_point[3..]);
    let pc_value = addrs.iter().zip(pc_cycles).fold(F256::ZERO, |sum, (&m, w)| {
        let value = pc_bits.iter().enumerate().fold(F256::ZERO, |v, (b, &x)| if m >> b & 1 == 1 { v + x } else { v });
        sum + w * value
    });
    let fetch_bits = mpoly::eq_table256(&fetch_point[..st.lw]);
    let fetch_cycles = mpoly::eq_table256(&fetch_point[st.lw..]);
    let row_values: Vec<_> = (0..256).map(|m| fetch_bits.iter().enumerate()
        .fold(F256::ZERO, |v, (b, &w)| if rom[m + (b << 8)] == 1 { v + w } else { v })).collect();
    let fetch_value = addrs.iter().zip(fetch_cycles).fold(F256::ZERO, |v, (&m, w)| v + w * row_values[m]);
    let claims = ShoutVirtualClaims {
        pc: vec![ShoutVirtualClaim { point: pc_point, value: pc_value }],
        fetch: vec![ShoutVirtualClaim { point: fetch_point, value: fetch_value }],
    };
    let mut prior = [None, None];
    // Balanced order: the after arm does not get both cache-warm runs.
    for (run, folded) in [false, true, true, false].into_iter().enumerate() {
        let start = std::time::Instant::now();
        let (bytes, cp, rp) = if folded {
            let (proof, cp, rp) = prove_shout_virtual_folded(&st, 3, &claims, &support, &rom,
                &mut Transcript::new("shout-e-folded-profile-proof-v1")).unwrap();
            (shout_folded_to_bytes(&proof), cp, rp)
        } else {
            let (proof, cp, rp) = prove_shout_virtual(&st, 3, &claims, &support, &rom,
                &mut Transcript::new("shout-e-folded-profile-proof-v1")).unwrap();
            (shout_stage_to_bytes(&proof), cp, rp)
        };
        let elapsed = start.elapsed().as_secs_f64();
        let (cv, rv) = if folded {
            verify_shout_virtual_folded(&st, 3, &claims, &shout_folded_from_bytes(&bytes).unwrap(),
                &mut Transcript::new("shout-e-folded-profile-proof-v1")).unwrap()
        } else {
            verify_shout_virtual(&st, 3, &claims, &shout_stage_from_bytes(&bytes).unwrap(),
                &mut Transcript::new("shout-e-folded-profile-proof-v1")).unwrap()
        };
        assert_eq!(cp, cv); assert_eq!(rp, rv);
        for (_, p, v) in cv {
            let cycle = mpoly::eq_table256(&p[..st.lt]);
            let addr = mpoly::eq_table256(&p[st.lt..]);
            let want = addrs.iter().zip(cycle).fold(F256::ZERO, |sum, (&m, w)| sum + w * addr[m]);
            assert_eq!(want, v, "unbound OHF final");
        }
        for (p, v) in rv { assert_eq!(mle_eval256(&as_k(&rom), &p), v, "unbound ROM/Phi final"); }
        let index = folded as usize;
        if let Some(control) = prior[index].as_ref() { assert_eq!(control, &bytes); }
        else { prior[index] = Some(bytes.clone()); }
        println!("SHOUT_FOLDED_PROFILE run={run} folded={folded} rows={t} address_bits=8 width=128 threads={} wall_s={elapsed:.6} stage_B={} sha256={:02x?}",
            msumcheck::engine_threads(), bytes.len(), mhash::sha256(&bytes));
    }
    println!("SHOUT_FOLDED_PROFILE_ALL_TERMINALS_BOUND_PASS");
}
