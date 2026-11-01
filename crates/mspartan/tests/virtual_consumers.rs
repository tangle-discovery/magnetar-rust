//! Algebraic properties and degraded controls for an exact-input consumer.
//! These are not native zkVM acceptance or an end-to-end security proof.
use mfield::{tower256::F256, K};
use mhash::{dom, Transcript};
use mpoly::{eq_table256, mle_eval256, PolyId, VirtualClaim};
use mspartan::consumer::{prefix_weight, ConsumerPlan, PrefixState, SegmentRoute};
use mspartan::{Segment, SegmentLayout};
use msumcheck::BitTab;
use std::sync::Arc;

fn point(n: usize, seed: u128) -> Vec<F256> {
    (0..n)
        .map(|i| F256 {
            lo: K(seed + i as u128 * 7919),
            hi: K(seed * 13 + i as u128 * 19 + 1),
        })
        .collect()
}
fn start() -> Transcript {
    Transcript::new("virtual-consumer-property-v1")
}

#[test]
fn comparator_matches_independent_boolean_cube() {
    for n in 0..=7 {
        for seed in 1..=4 {
            let r = point(n, seed);
            let k = point(n, seed + 71);
            let (er, ek) = (eq_table256(&r), eq_table256(&k));
            for inclusive in [false, true] {
                let mut expected = F256::ZERO;
                for j in 0..1usize << n {
                    for l in 0..1usize << n {
                        if j > l || (inclusive && j == l) {
                            expected = expected + er[j] * ek[l];
                        }
                    }
                }
                assert_eq!(prefix_weight(&r, &k, inclusive).unwrap(), expected);
            }
        }
    }
    assert!(prefix_weight(&point(1, 1), &[], false).is_err());
}

fn fixture(
    n: usize,
    w: usize,
    seed: usize,
    inclusive: bool,
) -> (PrefixState, VirtualClaim, Arc<BitTab>, Vec<K>) {
    let (rows, width) = (1usize << n, 1usize << w);
    let initial: Vec<u8> = (0..width).map(|b| ((b * 31 + seed) & 1) as u8).collect();
    let mut bits = BitTab::zeroed(rows * width);
    let mut increment_values = vec![K::ZERO; rows * width];
    let mut output = vec![K::ZERO; rows * width];
    let mut running = initial.clone();
    for j in 0..rows {
        for b in 0..width {
            // Deliberately irregular, column-first independent reference.
            let inc = (((j + 1) * (b + 3) + seed + (j ^ (b * 7))) >> ((j + b) % 5)) & 1;
            if inc == 1 {
                bits.set_bit(b | j << w);
                increment_values[b | j << w] = K::ONE;
            }
            output[j | b << n] = K((running[b] ^ if inclusive { inc as u8 } else { 0 }) as u128);
            running[b] ^= inc as u8;
        }
    }
    let input_point = point(n + w, seed as u128 + 17);
    let value = mle_eval256(&output, &input_point);
    let spec = PrefixState::new(
        PolyId::Segment(9),
        PolyId::Segment(16),
        n,
        w,
        initial,
        inclusive,
    )
    .unwrap();
    (
        spec,
        VirtualClaim {
            poly: PolyId::Segment(9),
            point: input_point,
            value,
        },
        Arc::new(bits),
        increment_values,
    )
}

#[test]
fn prefixes_reduce_to_real_increment_at_full_field_points() {
    for n in [0, 1, 3, 5] {
        for w in [0, 2, 5] {
            for inclusive in [false, true] {
                let (spec, input, bits, inc) = fixture(n, w, 93 + n + w, inclusive);
                let mut prover = start();
                let proof = spec.prove(&input, bits, &mut prover).unwrap();
                assert_eq!(proof.rounds.len(), n + w);
                assert!(proof.rounds.iter().all(|p| p.len() == 3));
                let bytes = spec.encode(&proof).unwrap();
                assert_eq!(bytes.len(), 96 * (n + w) + 32);
                let proof = spec.decode(&bytes).unwrap();
                let mut verifier = start();
                let receipt = spec.verify(&input, &proof, &mut verifier).unwrap();
                let claim = receipt.output();
                let reordered: Vec<_> = claim.point[n..]
                    .iter()
                    .chain(&claim.point[..n])
                    .copied()
                    .collect();
                assert_eq!(claim.poly, PolyId::Segment(16));
                assert_eq!(claim.value, mle_eval256(&inc, &reordered));
                assert_eq!(
                    prover.challenge_field256(dom::PCS),
                    verifier.challenge_field256(dom::PCS)
                );
            }
        }
    }
}

#[test]
fn degraded_proof_input_spec_and_increment_controls_reject() {
    let (spec, input, bits, _) = fixture(3, 3, 11, false);
    let proof = spec.prove(&input, bits.clone(), &mut start()).unwrap();
    for i in 0..proof.rounds.len() {
        for j in 0..3 {
            let mut bad = proof.clone();
            bad.rounds[i][j] = bad.rounds[i][j]
                + F256 {
                    lo: K::ZERO,
                    hi: K::ONE,
                };
            assert!(
                spec.verify(&input, &bad, &mut start()).is_err(),
                "round {i} coefficient {j}"
            );
        }
    }
    let mut bad = proof.clone();
    bad.increment_value = bad.increment_value + F256::ONE;
    assert!(spec.verify(&input, &bad, &mut start()).is_err());
    let mut bad = proof.clone();
    bad.rounds[0].push(F256::ZERO);
    assert!(spec.verify(&input, &bad, &mut start()).is_err());
    let mut bad = proof.clone();
    bad.rounds.pop();
    assert!(spec.verify(&input, &bad, &mut start()).is_err());
    for change in 0..4 {
        let mut bad = input.clone();
        match change {
            0 => bad.poly = PolyId::Aux(9),
            1 => {
                bad.point.pop();
            }
            2 => {
                bad.point[0] = bad.point[0]
                    + F256 {
                        lo: K::ZERO,
                        hi: K::ONE,
                    }
            }
            _ => bad.value = bad.value + F256::ONE,
        }
        assert!(spec.verify(&bad, &proof, &mut start()).is_err());
    }
    for inclusive in [false, true] {
        let wrong = PrefixState::new(
            PolyId::Segment(9),
            PolyId::Aux(16),
            3,
            3,
            vec![0; 8],
            inclusive,
        )
        .unwrap();
        assert!(wrong.verify(&input, &proof, &mut start()).is_err());
    }
    let bytes = spec.encode(&proof).unwrap();
    assert!(spec.decode(&bytes[..bytes.len() - 1]).is_err());
    let mut long = bytes;
    long.push(0);
    assert!(spec.decode(&long).is_err());
    // False state claim with a fresh proof over changed Inc: honest consumer
    // refuses at the sumcheck, not merely because old FS bytes were replayed.
    let mut changed = BitTab::zeroed(bits.bits);
    changed.set_bit(0);
    let changed = spec.prove(&input, Arc::new(changed), &mut start()).unwrap();
    assert!(spec.verify(&input, &changed, &mut start()).is_err());
}

#[test]
fn complete_plan_rejects_missing_duplicate_swapped_or_relabelled_receipts() {
    let (spec, input, bits, _) = fixture(3, 3, 13, false);
    let layout = SegmentLayout::new(vec![
        Segment {
            id: input.poly,
            log_len: 3,
            suffix: 0,
            padding: false,
        },
        Segment {
            id: PolyId::Segment(16),
            log_len: 3,
            suffix: 1,
            padding: false,
        },
    ])
    .unwrap();
    let direct = VirtualClaim {
        poly: PolyId::Segment(16),
        point: point(6, 13),
        value: F256::ONE,
    };
    let plan = ConsumerPlan::new(
        &layout,
        3,
        vec![
            SegmentRoute::PrefixState(spec.clone()),
            SegmentRoute::Direct,
        ],
    )
    .unwrap();
    let proof = spec.prove(&input, bits.clone(), &mut start()).unwrap();
    let receipt = spec.verify(&input, &proof, &mut start()).unwrap();
    let inputs = [input.clone(), direct.clone()];
    let result = plan.resolve(&inputs, &[(0, receipt.clone())]).unwrap();
    assert_eq!(result.direct.len(), 1);
    assert_eq!(result.consumer_outputs.len(), 1);
    assert!(plan.resolve(&inputs, &[]).is_err());
    assert!(plan.resolve(&inputs, &[(1, receipt.clone())]).is_err());
    assert!(plan
        .resolve(&inputs, &[(0, receipt.clone()), (0, receipt.clone())])
        .is_err());
    assert!(plan
        .resolve(&inputs, &[(0, receipt.clone()), (7, receipt.clone())])
        .is_err());
    assert!(plan.resolve(&inputs[..1], &[(0, receipt.clone())]).is_err());
    let mut swapped = inputs.clone();
    swapped.swap(0, 1);
    assert!(plan.resolve(&swapped, &[(0, receipt.clone())]).is_err());
    let mut changed = inputs.clone();
    changed[0].value = changed[0].value + F256::ONE;
    assert!(plan.resolve(&changed, &[(0, receipt.clone())]).is_err());
    // A valid reduction under another increment identity cannot satisfy this
    // verifier-owned registry, even when all supplied table values coincide.
    let initial: Vec<u8> = (0..8).map(|b| ((b * 31 + 13) & 1) as u8).collect();
    let alternative =
        PrefixState::new(PolyId::Segment(9), PolyId::Aux(16), 3, 3, initial, false).unwrap();
    let alternate_proof = alternative.prove(&input, bits, &mut start()).unwrap();
    let alternate_receipt = alternative
        .verify(&input, &alternate_proof, &mut start())
        .unwrap();
    assert!(plan.resolve(&inputs, &[(0, alternate_receipt)]).is_err());
    let pending = ConsumerPlan::new(
        &layout,
        3,
        vec![
            SegmentRoute::Pending("Twist/consumer not implemented".into()),
            SegmentRoute::Direct,
        ],
    )
    .unwrap();
    assert!(pending.resolve(&inputs, &[(0, receipt)]).is_err());
    assert!(ConsumerPlan::new(&layout, 3, vec![SegmentRoute::Direct]).is_err());
}

#[test]
fn repeated_segment_codes_use_subcube_slots() {
    let (spec, input, bits, _) = fixture(2, 2, 13, false);
    let layout = SegmentLayout::new(vec![
        Segment {
            id: input.poly,
            log_len: 2,
            suffix: 0,
            padding: false,
        },
        Segment {
            id: input.poly,
            log_len: 2,
            suffix: 1,
            padding: false,
        },
    ])
    .unwrap();
    assert!(ConsumerPlan::new(
        &layout,
        2,
        vec![
            SegmentRoute::PrefixState(spec.clone()),
            SegmentRoute::Pending("second subcube".into()),
        ],
    )
    .is_err());
    // Direct repeated-code subcubes retain their distinct ordered slots.
    let plan =
        ConsumerPlan::new(&layout, 2, vec![SegmentRoute::Direct, SegmentRoute::Direct]).unwrap();
    assert_eq!(
        plan.resolve(&[input.clone(), input], &[])
            .unwrap()
            .direct
            .len(),
        2
    );
    let _ = bits;
    let malformed = SegmentLayout {
        segments: vec![Segment {
            id: PolyId::Segment(0),
            log_len: usize::MAX,
            suffix: 0,
            padding: false,
        }],
    };
    assert!(ConsumerPlan::new(&malformed, 2, vec![SegmentRoute::Direct]).is_err());
}
