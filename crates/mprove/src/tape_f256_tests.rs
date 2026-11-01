//! Full-field differential and codec controls for the production tape.
use super::*;

fn point(n: usize) -> Vec<F256> {
    (0..n).map(|i| F256 { lo: K((i + 3) as u128), hi: K((i + 17) as u128) }).collect()
}

#[test]
fn tape_f256_eq_matches_dense_rounds_including_high_lut_coordinates() {
    // Thirteen positions exercise both EqLut's 12-bit low table and high cache.
    let n = 13;
    let p = point(n);
    let src: Vec<K> = (0..1usize << n).map(|i| K((i as u128).rotate_left(71))).collect();
    let eq = fac_eq256(FacKind::Public, p.clone(), pref(n));
    let data = fac_t(FacKind::Base(4242, pref(n)), src.clone(), pref(n));
    let mat = vec![vec![materialize256(&eq.cf, n), materialize256(&data.cf, n)]];
    let mut dense = msumcheck::SumcheckBuilder::new256(mat);
    let total = dense.total();
    let spec = ScSpec { num_vars: n, claim: K::ZERO, domv: dom::TWIST,
        products: vec![vec![eq, data]], public_tabs: vec![], drivers: vec![] };
    let mut ts = Transcript::new("tape-f256-differential");
    let (proof, pc) = sc_prove(&spec, None, &mut ts);
    let mut tv = Transcript::new("tape-f256-differential");
    let (rho, vc) = sc_verify(&[vec![FacKind::Public, FacKind::Base(4242, pref(n))]],
        n, n, total, dom::TWIST, &[PubTab::EqAt256 { point: p, positions: pref(n) }],
        &proof, &mut tv, None).unwrap();
    assert_eq!(pc, vc);
    assert!(rho.iter().any(|r| r.hi != K::ZERO));
    for (round, &r) in rho.iter().enumerate() {
        let mut a = dense.round_polynomial();
        let mut b = proof.rounds[round].clone();
        let len = a.len().max(b.len());
        a.resize(len, F256::ZERO); b.resize(len, F256::ZERO);
        assert_eq!(a, b, "round {round}");
        dense.bind(r);
    }
    assert_eq!(dense.finish().into_iter().flatten().collect::<Vec<_>>(), proof.finals);
    assert_eq!(vc[0].2, mle_eval256(&src, &rho));
}

#[test]
fn tape_f256_streaming_bits_and_public_output_match_dense_mle() {
    for n in [0, 1, 4, 9, 13] {
        let p = point(n);
        let src: Vec<K> = (0..1usize << n).map(|i| K(((i.wrapping_mul(13) + 7) % 5 == 0) as u128)).collect();
        let mut bits = msumcheck::BitTab::zeroed(src.len());
        for (i, &v) in src.iter().enumerate() { if v == K::ONE { bits.set_bit(i); } }
        assert_eq!(mle_eval_bits256(&bits, &p), mle_eval256(&src, &p));
    }
    for (output, lq) in [(vec![], 0), (vec![0x81], 0), (vec![0x59; 19], 5), (vec![0xa3; 8193], 14)] {
        let p = point(lq as usize + 3);
        let mut src = vec![K::ZERO; (1usize << lq) * 8];
        for (q, &v) in output.iter().enumerate() { for b in 0..8 { src[q + (b << lq)] = K(((v >> b) & 1) as u128); } }
        assert_eq!(q8_public_mle256(&output, lq, &p), mle_eval256(&src, &p));
    }
}

#[test]
fn tape_f256_codec_retains_high_limbs_and_refuses_legacy_d4_width() {
    let p = TapeStageProof { scs: vec![], d4: point(1)[0] };
    let bytes = tape_stage_to_bytes(&p);
    assert_eq!(bytes.len(), 36);
    assert_eq!(tape_stage_from_bytes(&bytes).unwrap().d4, p.d4);
    let mut modified = bytes.clone(); modified[16] ^= 1;
    let value = tape_stage_from_bytes(&modified).unwrap().d4;
    assert_ne!(value, p.d4);
    assert_eq!(value.lo, p.d4.lo);
    assert!(tape_stage_from_bytes(&bytes[..20]).is_err());
    let mut trailing = bytes.clone(); trailing.push(0);
    assert!(tape_stage_from_bytes(&trailing).is_err());
    let mut ts = Transcript::new("tape-f256-point-control");
    let mut reference = Transcript::new("tape-f256-point-control");
    let pt = fresh_point256(12, &mut ts);
    assert!(pt.iter().all(|v| v.hi != K::ZERO));
    assert_eq!(pt, (0..12).map(|_| reference.challenge_field256(dom::TWIST)).collect::<Vec<_>>());
}
