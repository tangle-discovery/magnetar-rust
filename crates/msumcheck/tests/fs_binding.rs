use mfield::{tower256::F256, K};
use mhash::Transcript;
use msumcheck::{absorb_frame, absorb_round, ChallengeSource, SumcheckBuilder, SumcheckVerifier};

struct Capture(Vec<(u32, Vec<u8>)>);
impl ChallengeSource for Capture {
    fn absorb_bytes(&mut self, dom: u32, bytes: &[u8]) {
        self.0.push((dom, bytes.to_vec()));
    }
    fn challenge_field(&mut self, _: u32) -> K {
        panic!("capture does not draw")
    }
    fn challenge_field256(&mut self, _: u32) -> F256 {
        panic!("capture does not draw")
    }
}
#[test]
fn canonical_frame_exact_bytes_and_separation() {
    let value = F256 {
        lo: K(7),
        hi: K(11),
    };
    let mut capture = Capture(vec![]);
    absorb_frame(&mut capture, 0x01020304, b"test", &[2, 3], 1, &[value]);
    let mut expected = b"MAGNETAR-FS-FRAME-V1".to_vec();
    expected.extend_from_slice(&[4, 3, 2, 1]);
    expected.extend_from_slice(&4u64.to_le_bytes());
    expected.extend_from_slice(b"test");
    for n in [2u64, 2, 3, 1, 1] {
        expected.extend_from_slice(&n.to_le_bytes());
    }
    expected.extend_from_slice(&7u128.to_le_bytes());
    expected.extend_from_slice(&11u128.to_le_bytes());
    assert_eq!(capture.0, vec![(0x01020304, expected)]);
    let draw = |dom, context: &[u8], shape: &[u64], round, values: &[F256]| {
        let mut ts = Transcript::new("frame-check");
        absorb_frame(&mut ts, dom, context, shape, round, values);
        ts.challenge_field256(99)
    };
    let a = draw(9, b"test", &[2, 3], 1, &[value]);
    assert_ne!(a, draw(10, b"test", &[2, 3], 1, &[value]));
    assert_ne!(a, draw(9, b"tes", &[2, 3], 1, &[value]));
    assert_ne!(a, draw(9, b"test", &[2, 3, 0], 1, &[value]));
    assert_ne!(a, draw(9, b"test", &[2, 3], 2, &[value]));
    assert_ne!(a, draw(9, b"test", &[2, 3], 1, &[value, F256::ZERO]));
    assert_ne!(a, draw(9, b"test", &[2, 3], 1, &[F256::from_k(K(7))]));
}

#[test]
fn generic_compact_fresh_transcript_and_adaptive_cubic_edit() {
    let products = vec![vec![
        vec![K(3), K(8), K(4), K(6)],
        vec![K(7), K(2), K(9), K(1)],
        vec![K(1), K(5), K(8), K(2)],
    ]];
    let total = SumcheckBuilder::new(products.clone()).total();
    let (rounds, finals) =
        msumcheck::prove(products.clone(), &mut Transcript::new("SC-repair"), 42).unwrap();
    let terminal = finals[0].iter().fold(F256::ONE, |a, &v| a * v);
    msumcheck::verify(
        total,
        &rounds,
        3,
        terminal,
        &mut Transcript::new("SC-repair"),
        42,
    )
    .unwrap();
    let compact = products[0]
        .iter()
        .map(|v| msumcheck::CFactor::Tab {
            pos: vec![0, 1],
            src: std::sync::Arc::new(v.iter().copied().map(F256::from_k).collect()),
        })
        .collect();
    let (cr, cf) =
        msumcheck::prove_compact(vec![compact], 2, &mut Transcript::new("SC-repair"), 42, 2)
            .unwrap();
    assert_eq!(rounds, cr);
    assert_eq!(finals, cf);
    msumcheck::verify_sched(
        total,
        &cr,
        &[3, 3],
        terminal,
        &mut Transcript::new("SC-repair"),
        42,
    )
    .unwrap();
    // The attacker knows the honest round challenge; changing the message must
    // change the challenge even though D vanishes at 0, 1 and that old r.
    let mut ts = Transcript::new("SC-repair");
    let mut verifier = SumcheckVerifier::new(total, 2);
    let r = verifier.round(&mut ts, 42, &rounds[0], 3).unwrap();
    let mut mutant = rounds.clone();
    for (c, d) in mutant[0]
        .iter_mut()
        .zip([F256::ZERO, r, r + F256::ONE, F256::ONE])
    {
        *c = *c + d;
    }
    let mut ts = Transcript::new("SC-repair");
    absorb_round(&mut ts, 42, 2, 0, 3, &mutant[0]);
    assert_ne!(r, ts.challenge_field256(42));
    assert!(msumcheck::verify(
        total,
        &mutant,
        3,
        terminal,
        &mut Transcript::new("SC-repair"),
        42
    )
    .is_err());
}

#[test]
fn compact_variable_degree_schedule_transcript_roundtrip() {
    use msumcheck::CFactor;
    use std::sync::Arc;
    let products = vec![vec![
        CFactor::Tab {
            pos: vec![0],
            src: Arc::new(vec![F256::from_k(K(2)), F256::from_k(K(3))]),
        },
        CFactor::Tab {
            pos: vec![1],
            src: Arc::new(vec![F256::from_k(K(7)), F256::from_k(K(9))]),
        },
        CFactor::Tab {
            pos: vec![1],
            src: Arc::new(vec![F256::from_k(K(4)), F256::from_k(K(6))]),
        },
    ]];
    let total = (K(2) + K(3)) * (K(7) * K(4) + K(9) * K(6));
    let (rounds, finals) =
        msumcheck::prove_compact(products, 2, &mut Transcript::new("SC-scheduled"), 43, 2).unwrap();
    assert_eq!(rounds.iter().map(Vec::len).collect::<Vec<_>>(), vec![2, 3]);
    let terminal = finals[0].iter().fold(F256::ONE, |a, &v| a * v);
    msumcheck::verify_sched(
        F256::from_k(total),
        &rounds,
        &[1, 2],
        terminal,
        &mut Transcript::new("SC-scheduled"),
        43,
    )
    .unwrap();
}
