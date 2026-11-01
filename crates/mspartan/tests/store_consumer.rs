//! Scenario/property checks against independent byte-overwrite semantics.
use mfield::{tower256::F256, K};
use mhash::{dom, Transcript};
use mpoly::{mle_eval256, PolyId, VirtualClaim};
use mspartan::consumer::{ConsumerPlan, SegmentRoute};
use mspartan::store_consumer::{ColumnTarget, StoreInputs, StoreRouter};
use mspartan::{Segment, SegmentLayout};
use msumcheck::BitTab;
use std::sync::Arc;

fn point(n: usize) -> Vec<F256> {
    (0..n)
        .map(|i| F256 {
            lo: K(31 + 119 * i as u128),
            hi: K(91 + 313 * i as u128),
        })
        .collect()
}
fn start() -> Transcript {
    Transcript::new("store-consumer-scenario-v1")
}
fn column(poly: u32, k: usize, suffix: u64, c: usize) -> ColumnTarget {
    ColumnTarget::new(PolyId::Segment(poly), k, suffix, c).unwrap()
}
fn spec(n: usize) -> StoreRouter {
    StoreRouter::new(
        PolyId::Segment(7),
        PolyId::Segment(13),
        n,
        std::array::from_fn(|b| {
            if b < 4 {
                column(14, 2, 88, b)
            } else {
                column(14, 0, 356, 0)
            }
        }),
        column(12, 5, 10, 14),
    )
    .unwrap()
}
fn bits(values: &[K]) -> Arc<BitTab> {
    let mut b = BitTab::zeroed(values.len());
    for (i, v) in values.iter().enumerate() {
        if *v == K::ONE {
            b.set_bit(i);
        }
    }
    Arc::new(b)
}
fn fixture(n: usize) -> (StoreRouter, VirtualClaim, StoreInputs, Vec<Vec<K>>) {
    let rows = 1usize << n;
    let mut source = vec![K::ZERO; rows * 128];
    let mut low = vec![vec![K::ZERO; rows]; 5];
    let mut enable = vec![K::ZERO; rows];
    let mut result = vec![K::ZERO; rows * 64];
    for j in 0..rows {
        let h = j % 4;
        let width = 1usize << h;
        let offset = (j / 4 % (8 / width)) * width;
        let active = j % 3 != 1;
        // Arbitrary old/source even on disabled cycles: Y must be zero there.
        let old = 0x8de9_a765_1234_d9efu64.rotate_left((7 * j) as u32);
        let src = 0x1357_9bdf_0246_8aceu64.rotate_right((11 * j) as u32);
        let mut out = old.to_le_bytes();
        if active {
            out[offset..offset + width].copy_from_slice(&src.to_le_bytes()[..width]);
        } else {
            out = [0; 8];
        }
        let y = u64::from_le_bytes(out);
        for b in 0..128 {
            source[b | j << 7] = K((((if b < 64 { old } else { src }) >> (b % 64)) & 1) as u128);
        }
        for b in 0..64 {
            result[j | b << n] = K(((y >> b) & 1) as u128);
        }
        for b in 0..3 {
            low[b][j] = K(((offset >> b) & 1) as u128);
        }
        for b in 0..2 {
            low[3 + b][j] = K(((h >> b) & 1) as u128);
        }
        enable[j] = K(active as u128);
    }
    let p = point(n + 6);
    let input = VirtualClaim {
        poly: PolyId::Segment(7),
        value: mle_eval256(&result, &p),
        point: p,
    };
    let data = StoreInputs {
        source: bits(&source),
        low: std::array::from_fn(|b| bits(&low[b])),
        enable: bits(&enable),
    };
    let mut direct = vec![source];
    direct.extend(low);
    direct.push(enable);
    (spec(n), input, data, direct)
}
fn check_leaves(n: usize, leaves: &[VirtualClaim], direct: &[Vec<K>]) {
    assert_eq!(leaves.len(), 7);
    let source_point = leaves[0].point[n..]
        .iter()
        .chain(&leaves[0].point[..n])
        .copied()
        .collect::<Vec<_>>();
    assert_eq!(leaves[0].value, mle_eval256(&direct[0], &source_point));
    for b in 1..7 {
        assert_eq!(
            leaves[b].value,
            mle_eval256(&direct[b], &leaves[b].point[..n])
        );
    }
}
#[test]
fn exact_store_matches_bytes_and_all_direct_leaves() {
    for n in [0, 1, 4, 6] {
        let (s, input, data, direct) = fixture(n);
        let mut p = start();
        let proof = s.prove(&input, &data, &mut p).unwrap();
        let encoded = s.encode(&proof).unwrap();
        assert_eq!(encoded.len(), s.proof_bytes());
        let decoded = s.decode(&encoded).unwrap();
        let mut v = start();
        let receipt = s.verify(&input, &decoded, &mut v).unwrap();
        check_leaves(n, receipt.outputs(), &direct);
        assert_eq!(
            p.challenge_field256(dom::PCS),
            v.challenge_field256(dom::PCS)
        );
        assert!(s.decode(&encoded[..encoded.len() - 1]).is_err());
        let mut trailing = encoded;
        trailing.push(0);
        assert!(s.decode(&trailing).is_err());
    }
}
#[test]
fn modified_input_round_terminal_and_claim_identity_reject() {
    let (s, input, data, direct) = fixture(2);
    let proof = s.prove(&input, &data, &mut start()).unwrap();
    for i in 0..7 {
        let mut bad = proof.clone();
        bad.terminal[i] = bad.terminal[i] + F256::ONE;
        assert!(s.verify(&input, &bad, &mut start()).is_err());
    }
    for i in 0..proof.rounds.len() {
        let mut bad = proof.clone();
        bad.rounds[i][1] = bad.rounds[i][1] + F256::ONE;
        assert!(s.verify(&input, &bad, &mut start()).is_err());
    }
    for i in 0..input.point.len() {
        let mut bad = input.clone();
        bad.point[i].hi = bad.point[i].hi + K::ONE;
        assert!(s.verify(&bad, &proof, &mut start()).is_err());
    }
    let mut bad = input.clone();
    bad.value.hi = bad.value.hi + K::ONE;
    assert!(s.verify(&bad, &proof, &mut start()).is_err());
    bad = input.clone();
    bad.poly = PolyId::Segment(8);
    assert!(s.verify(&bad, &proof, &mut start()).is_err());
    let mut changed = data;
    let mut x = (*changed.source).clone();
    x.words[0] ^= 1u128 << 3;
    changed.source = Arc::new(x);
    let forged = s.prove(&input, &changed, &mut start()).unwrap();
    match s.verify(&input, &forged, &mut start()) {
        Err(_) => {}
        Ok(receipt) => {
            // An accepting reduction must expose the wrong leaf.
            assert_ne!(
                receipt.outputs()[0].value,
                mle_eval256(
                    &direct[0],
                    &receipt.outputs()[0].point[2..]
                        .iter()
                        .chain(&receipt.outputs()[0].point[..2])
                        .copied()
                        .collect::<Vec<_>>()
                )
            );
        }
    }
}
#[test]
fn registry_checks_subcube_identity_and_requires_direct_dependencies() {
    let (s, input, data, _) = fixture(1);
    // Exact nonoverlapping 512-column geometry with explicit padding.
    let raw = [
        (7, 6, 0, false),
        (13, 7, 1, false),
        (12, 5, 10, false),
        (14, 2, 88, false),
        (14, 0, 356, false),
        (99, 6, 1, true),
        (99, 6, 4, true),
        (99, 0, 357, true),
        (99, 1, 179, true),
        (99, 3, 45, true),
        (99, 4, 23, true),
        (99, 7, 3, true),
    ];
    let layout = SegmentLayout::new(
        raw.iter()
            .map(|&(id, k, s, padding)| Segment {
                id: PolyId::Segment(id),
                log_len: k,
                suffix: s,
                padding,
            })
            .collect(),
    )
    .unwrap();
    let routes = vec![
        SegmentRoute::Store(s),
        SegmentRoute::Direct,
        SegmentRoute::Direct,
        SegmentRoute::Direct,
        SegmentRoute::Direct,
    ];
    let plan = ConsumerPlan::new(&layout, 1, routes.clone()).unwrap();
    let receipt = spec(1)
        .verify(
            &input,
            &spec(1).prove(&input, &data, &mut start()).unwrap(),
            &mut start(),
        )
        .unwrap();
    let mut claims = vec![input];
    for k in [7, 5, 2, 0] {
        claims.push(VirtualClaim {
            poly: match k {
                7 => PolyId::Segment(13),
                5 => PolyId::Segment(12),
                _ => PolyId::Segment(14),
            },
            point: point(1 + k),
            value: F256::ZERO,
        });
    }
    assert_eq!(
        plan.resolve(&claims, &[(0, receipt.clone())])
            .unwrap()
            .consumer_outputs
            .len(),
        7
    );
    assert!(plan.resolve(&claims, &[]).is_err());
    let mut bad = claims.clone();
    bad[0].value = bad[0].value + F256::ONE;
    assert!(plan.resolve(&bad, &[(0, receipt.clone())]).is_err());
    assert!(plan
        .resolve(&claims, &[(0, receipt.clone()), (0, receipt)])
        .is_err());
    let mut pending = routes;
    pending[3] = SegmentRoute::Pending("missing authenticated input".into());
    assert!(ConsumerPlan::new(&layout, 1, pending).is_err());
}
