use super::*;

#[test]
fn shout_j_legacy_multihot_satisfies_all_six() {
    // Boolean support, every cycle: rows 0,1,2. XOR addresses = 3.
    // Metadata is 01 at selected rows, 10 at the falsely claimed row 3.
    let st = ShoutStage::new(1, 2, 2);
    let fetch = [1, 1, 0, 0];
    let pc = [1, 1, 1, 1];
    let rom = [1, 1, 1, 0, 0, 0, 0, 1];
    let support = [0, 1, 2, 3, 4, 5];
    let mut tp = Transcript::new("shout-j-local-falsifier");
    let (proof, cp, rp) = prove_shout(&st, &fetch, &pc, &support, &rom, 5, 1, 6, 1, &mut tp).unwrap();
    let mut tv = Transcript::new("shout-j-local-falsifier");
    let (cv, rv) = verify_shout(&st, 1, 1, 6, 5, 3, &proof, &mut tv).unwrap();
    assert_eq!(cp, cv);
    assert_eq!(rp, rv);
    // Independently discharge every returned claim against the same tables.
    for (code, pt, value) in cv {
        let (tab, point): (Vec<K>, Vec<F256>) = if code == AUX_OHF {
            ((0..8).map(|i| K(support.contains(&i) as u128)).collect(), pt)
        } else {
            let bits = if code == 5 { &fetch } else { &pc };
            (bits.iter().map(|&b| K(b as u128)).collect(), vec![pt[1], pt[0]])
        };
        assert_eq!(mle_eval256(&tab, &point), value);
    }
    for (pt, value) in rv {
        assert_eq!(mle_eval256(&rom.iter().map(|&b| K(b as u128)).collect::<Vec<_>>(), &pt), value);
    }
    assert_ne!(fetch[0], rom[3]);
    println!("LEGACY_GAP: all six sumchecks and every returned committed claim pass; multihot fetch disagrees with ROM[PC]");
}
