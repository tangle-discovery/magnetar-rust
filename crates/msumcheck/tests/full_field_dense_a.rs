//! Arithmetic oracle for the dense active-tape equality-weight path.
//! Fixed draws isolate arithmetic; native Fiat–Shamir rejection is checked
//! separately by the active tape and CLI receipts.
use mfield::{tower256::F256, K};
use msumcheck::{CFactor, ChallengeSource, SumcheckBuilder};
use std::sync::Arc;

struct Draws(u128);
impl ChallengeSource for Draws {
    fn absorb_bytes(&mut self, _: u32, _: &[u8]) {}
    fn challenge_field(&mut self, _: u32) -> K { panic!("legacy field draw") }
    fn challenge_field256(&mut self, _: u32) -> F256 {
        self.0 += 1;
        F256 { lo: K(41 + self.0), hi: K(43 + self.0) }
    }
}

#[test]
fn full_field_dense_byte_and_packed_match_reference() {
    let n = 14;
    let positions = vec![13, 0, 5];
    let point = vec![F256 { lo: K(7), hi: K(11) },
        F256 { lo: K(13), hi: K(17) }, F256 { lo: K(19), hi: K(23) }];
    let scalar = F256 { lo: K(29), hi: K(31) };
    let bits: Vec<u8> = (0..1usize << n)
        .map(|i| ((i ^ (i >> 5) ^ (i >> 13)) & 1) as u8).collect();
    // support_bytes/support_packed drop tracked support above len/4.
    // This half-dense table, with no external hint, forces the dense walk.
    assert_eq!(bits.iter().map(|&b| b as usize).sum::<usize>(), 1 << (n - 1));
    let equality: Vec<F256> = (0..1usize << n).map(|i| {
        positions.iter().enumerate().fold(scalar, |v, (k, &p)| {
            v.mul(if (i >> p) & 1 == 1 { point[k] } else { F256::ONE.add(point[k]) })
        })
    }).collect();
    let source = bits.iter().map(|&b| F256::from_k(K(b as u128))).collect();
    let mut reference = SumcheckBuilder::try_new256(vec![vec![equality, source]]).unwrap();
    let mut reference_draws = Draws(0);
    let mut expected = vec![];
    for _ in 0..n {
        expected.push(reference.round_polynomial());
        reference.bind(reference_draws.challenge_field256(9));
    }
    let finals = reference.finish();
    for source in [CFactor::tab8(&bits, (0..n).collect()),
        CFactor::tab8p(Arc::new(msumcheck::BitTab::from_bytes(&bits)), (0..n).collect())] {
        let products = vec![vec![CFactor::Eq {
            pt: point.clone(), pos: positions.clone(), scalar,
        }, source]];
        let (actual, values) = msumcheck::prove_compact(products, n, &mut Draws(0), 9, 1).unwrap();
        assert_eq!(actual.len(), expected.len());
        for (a, e) in actual.iter().zip(&expected) {
            let width = a.len().max(e.len());
            let (mut a, mut e) = (a.clone(), e.clone());
            a.resize(width, F256::ZERO);
            e.resize(width, F256::ZERO);
            assert_eq!(a, e);
        }
        assert_eq!(values, finals);
    }
}
