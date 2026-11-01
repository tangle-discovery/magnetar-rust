//! Legitimate sparse-image evaluation and authenticated-opening regressions.
use mfield::{tower256::F256, K};
use mhash::Transcript;
use mprove::ram_initial::*;

fn image() -> InitialImage {
    let program = mvm::elf::Program {
        entry: 0x1000,
        sha256: [1; 32],
        ximgs: vec![],
        xsegs: vec![],
        dsegs: vec![
            (0, vec![0x81]),
            (0x40000000, vec![2, 3]),
            (0x80000003, vec![4, 5, 6, 7, 8, 9]),
            (0xfffffff8, vec![10; 8]),
        ],
    };
    InitialImage::from_program(&program).unwrap()
}
fn value(image: &InitialImage, q: &[F256], r: &[F256]) -> F256 {
    let weights = mpoly::eq_table256(q);
    image.entries.iter().fold(F256::ZERO, |sum, &(a, v)| {
        let e = r.iter().enumerate().fold(F256::ONE, |acc, (i, &x)| {
            acc.mul(F256::ONE.add(x).add(if (a >> i) & 1 == 1 {
                F256::ONE
            } else {
                F256::ZERO
            }))
        });
        let w = (0..64)
            .filter(|i| (v >> i) & 1 == 1)
            .fold(F256::ZERO, |acc, i| acc.add(weights[i]));
        sum.add(e.mul(w))
    })
}

#[test]
fn compact_high_image_matches_committed_polynomial_and_rejects_changes() {
    let image = image();
    assert_eq!(image.entries.len(), 5);
    assert_eq!(image.log_rows, 7);
    assert_eq!(image.entries.last().unwrap().0, (1usize << 29) - 1);
    let packed = image.packed_table();
    let bits = image.bit_table();
    assert_eq!(packed.len(), 128);
    assert_eq!(mpcs::ringswitch::pack_bits(&bits), packed);
    let q: Vec<_> = (0..6).map(|i| F256::from_k(K((i + 2) as u128))).collect();
    let r: Vec<_> = (0..32).map(|i| F256::from_k(K((i + 12) as u128))).collect();
    let v = value(&image, &q, &r);
    let mut tp = Transcript::new("sparse-initial-d");
    let (proof, claims) = prove(&mut tp, &image, &q, &r, v).unwrap();
    assert_eq!(to_bytes(&proof).len(), 7912);
    let proof = from_bytes(&to_bytes(&proof), image.log_rows).unwrap();
    let mut tv = Transcript::new("sparse-initial-d");
    let got = verify(&mut tv, image.log_rows, &q, &r, v, &proof).unwrap();
    assert_eq!(got.len(), 30);
    let fields: Vec<_> = bits.iter().map(|&b| F256::from_k(K(b as u128))).collect();
    for (got, want) in got.iter().zip(&claims) {
        assert_eq!(got.point, want.point);
        assert_eq!(got.value, want.value);
        assert_eq!(mpoly::fold_table256(&fields, &got.point), got.value);
    }
    for j in 0..proof.rounds.len() {
        let mut changed = proof.clone();
        changed.rounds[j][0] = changed.rounds[j][0].add(F256::ONE);
        let mut tv = Transcript::new("sparse-initial-d");
        assert!(verify(&mut tv, image.log_rows, &q, &r, v, &changed).is_err());
    }
    let mut tv = Transcript::new("sparse-initial-d");
    assert!(verify(&mut tv, image.log_rows, &q, &r, v.add(F256::ONE), &proof).is_err());
    assert!(from_bytes(&to_bytes(&proof), 8).is_err());
    let mut extra = to_bytes(&proof);
    extra.push(0);
    assert!(from_bytes(&extra, 7).is_err());
    // Real commitment and opening: change any returned value, retain the
    // honest opening, and the authenticated-opening verifier must reject.
    let triples: Vec<_> = claims.iter().map(|c| (c.point.clone(), c.value)).collect();
    let mut tp = Transcript::new("initial-pcs-d");
    let (opening, cm) =
        mprove::pcs::open_bit_table_claims(&bits, &triples, image.log_rows as u32, &mut tp)
            .unwrap();
    let mut tv = Transcript::new("initial-pcs-d");
    mprove::pcs::verify_bit_table_claims(&triples, &cm, &opening, image.log_rows as u32, &mut tv)
        .unwrap();
    let mut bad = triples;
    bad[0].1 = bad[0].1.add(F256::ONE);
    let mut tv = Transcript::new("initial-pcs-d");
    assert!(mprove::pcs::verify_bit_table_claims(
        &bad,
        &cm,
        &opening,
        image.log_rows as u32,
        &mut tv
    )
    .is_err());
}

#[test]
fn sentinel_and_zero_tail_have_exact_initial_values() {
    let image = image();
    let q = vec![F256::ZERO; 6];
    for address in [
        0usize,
        1,
        1 << 27,
        1 << 28,
        (1 << 29) - 1,
        1 << 29,
        1 << 30,
        1 << 31,
    ] {
        let r: Vec<_> = (0..32)
            .map(|i| {
                if (address >> i) & 1 == 1 {
                    F256::ONE
                } else {
                    F256::ZERO
                }
            })
            .collect();
        let v = value(&image, &q, &r);
        if address >= 1 << 29 {
            assert_eq!(v, F256::ZERO);
        }
        let mut tp = Transcript::new("sparse-tail-d");
        let (proof, _) = prove(&mut tp, &image, &q, &r, v).unwrap();
        let mut tv = Transcript::new("sparse-tail-d");
        verify(&mut tv, image.log_rows, &q, &r, v, &proof).unwrap();
    }
}
