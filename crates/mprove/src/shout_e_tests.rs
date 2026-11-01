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
