//! Adversarial transcript scenarios using the real SHA-256 transcript.
use mfield::{tower256::F256, K};
use mhash::Transcript;
use msumcheck::{prove, verify, SumcheckVerifier};

const DOMAIN: u32 = 0x4653_5343;

#[test]
fn challenge_known_before_message_forgery_rejected() {
    // If r is drawn before seeing the polynomial, a prover can claim sum 1
    // for the identically-zero oracle: p(X) = r + X has Boolean sum 1 and
    // p(r) = 0. Binding p before the draw must invalidate that forgery.
    let mut oracle = Transcript::new("sumcheck-forgery");
    let r = oracle.challenge_field256(DOMAIN);
    let forged = vec![vec![r, F256::ONE]];
    let mut verifier = Transcript::new("sumcheck-forgery");
    assert!(verify(F256::ONE, &forged, 1, F256::ZERO, &mut verifier, DOMAIN).is_err());
}

#[test]
fn constant_coefficient_binds_even_when_boolean_sum_is_unchanged() {
    let mut a = Transcript::new("sumcheck-message");
    let mut b = Transcript::new("sumcheck-message");
    let ra = SumcheckVerifier::new(F256::ONE, 1)
        .round_with(&mut a, DOMAIN, &[F256::ZERO, F256::ONE], 1)
        .unwrap();
    let rb = SumcheckVerifier::new(F256::ONE, 1)
        .round_with(&mut b, DOMAIN, &[F256::ONE, F256::ONE], 1)
        .unwrap();
    assert_ne!(ra, rb, "round sum alone does not bind the constant coefficient");
}

#[test]
fn honest_dense_compact_and_verifier_transcripts_agree() {
    let table = vec![K(2), K(3), K(5), K(7)];
    let claim = F256::from_k(table.iter().copied().fold(K::ZERO, |a, b| a + b));
    let mut p = Transcript::new("sumcheck-honest");
    let (rounds, finals) = prove(vec![vec![table.clone()]], &mut p, DOMAIN).unwrap();
    let mut v = Transcript::new("sumcheck-honest");
    verify(claim, &rounds, 1, finals[0][0], &mut v, DOMAIN).unwrap();
    let next = p.challenge_field256(DOMAIN);
    assert_eq!(next, v.challenge_field256(DOMAIN));

    let mut c = Transcript::new("sumcheck-honest");
    let (cr, cf) = msumcheck::prove_compact(
        vec![vec![msumcheck::CFactor::tab(table, vec![0, 1])]],
        2, &mut c, DOMAIN, 1,
    ).unwrap();
    assert_eq!(cr, rounds);
    assert_eq!(cf, finals);
    assert_eq!(next, c.challenge_field256(DOMAIN));
}

#[test]
fn verifier_refuses_unfinished_or_extra_rounds() {
    let mut verifier = SumcheckVerifier::new(F256::ONE, 1);
    assert!(verifier.final_check(F256::ONE).is_err());
    verifier.round_with(&mut Transcript::new("one-round"), DOMAIN,
                        &[F256::ZERO, F256::ONE], 1).unwrap();
    assert!(verifier.verify_sum(&[F256::ZERO, verifier.running_claim()], 1).is_err());
}
