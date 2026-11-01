```rust
//! Independent Boolean-cube constructions versus exact F256 reductions.
use mfield::{tower256::F256, K};
use mhash::{dom, Transcript};
use mpoly::{mle_eval256, PolyId, VirtualClaim};
use mspartan::consumer::{ConsumerPlan, SegmentRoute};
use mspartan::projection_consumer::{Projection, ProjectionInputs};
use mspartan::store_consumer::ColumnTarget;
use mspartan::{Segment, SegmentLayout};
use msumcheck::BitTab;
use std::sync::Arc;
fn cube(id: u32, w: usize, suffix: u64) -> Segment {
    Segment {
        id: PolyId::Segment(id),
        log_len: w,
        suffix,
        padding: false,
    }
}
fn pt(n: usize, seed: u128) -> Vec<F256> {
    (0..n)
        .map(|i| F256 {
            lo: K(seed + 7919 * i as u128),
            hi: K(seed * 17 + 13 * i as u128 + 1),
        })
        .collect()
}
fn ts() -> Transcript {
    Transcript::new("projection-consumer-properties-v1")
}
fn fixture(n: usize, gated: bool) -> (Projection, VirtualClaim, ProjectionInputs, Vec<K>, Vec<K>) {
    let (ow, sw) = (5, if gated { 8 } else { 6 });
    let rows = 1usize << n;
    let width = 1usize << sw;
    let output = cube(if gated { 6 } else { 0 }, ow, 0);
    let source = cube(if gated { 11 } else { 16 }, sw, 1);
    let columns: Vec<_> = if gated {
        (3..30).map(|b| (b, 129 + b)).collect()
    } else {
        (0..19).map(|b| (b, b)).collect()
    };
    let initial: Vec<u8> = (0..width).map(|b| ((b * 13 + 7) % 5 == 0) as u8).collect();
    let spec = if gated {
        Projection::gated(
            output,
            source,
            n,
            columns.clone(),
            ColumnTarget::new(PolyId::Segment(12), 5, 1, 14).unwrap(),
        )
        .unwrap()
    } else {
        Projection::prefix(output, source, n, columns.clone(), initial.clone()).unwrap()
    };
    let mut data = BitTab::zeroed(rows * width);
    let mut source_values = vec![K::ZERO; rows * width];
    let mut gate = BitTab::zeroed(rows);
    let mut gate_values = vec![K::ZERO; rows];
    let mut output_values = vec![K::ZERO; rows * 32];
    let mut state = initial;
    for j in 0..rows {
        let enabled = (j % 3) != 1;
        if enabled {
            gate.set_bit(j);
            gate_values[j] = K::ONE;
        }
        let bits: Vec<_> = (0..width)
            .map(|b| (((j * 73 + b * 31 + (j ^ b) * 17 + 11) >> ((b + j) % 7)) & 1) as u8)
            .collect();
        for b in 0..width {
            if bits[b] == 1 {
                data.set_bit(b + j * width);
                source_values[b + j * width] = K::ONE;
            }
        }
        for &(o, s) in &columns {
            output_values[j + (o << n)] = K(if gated {
                (enabled as u8 & bits[s]) as u128
            } else {
                state[s] as u128
            });
        }
        for b in 0..width {
            state[b] ^= bits[b];
        }
    }
    let point = pt(n + ow, 129 + n as u128);
    let value = mle_eval256(&output_values, &point);
    (
        spec,
        VirtualClaim {
            poly: output.id,
            point,
            value,
        },
        ProjectionInputs {
            source: Arc::new(data),
            gate: if gated { Some(Arc::new(gate)) } else { None },
        },
        source_values,
        gate_values,
    )
}
#[test]
fn projected_prefix_and_gated_columns_match_exact_cube_and_direct_leaves() {
    for n in [0, 1, 3, 5] {
        for gated in [false, true] {
            let (spec, input, data, source, gate) = fixture(n, gated);
            let mut tp = ts();
            let p = spec.prove(&input, &data, &mut tp).unwrap();
            let bytes = spec.encode(&p).unwrap();
            assert_eq!(bytes.len(), spec.proof_bytes());
            let p = spec.decode(&bytes).unwrap();
            let mut tv = ts();
            let r = spec.verify(&input, &p, &mut tv).unwrap();
            assert_eq!(r.outputs().len(), if gated { 2 } else { 1 });
            let leaf = &r.outputs()[0];
            let p: Vec<_> = leaf.point[n..]
                .iter()
                .chain(&leaf.point[..n])
                .copied()
                .collect();
            assert_eq!(leaf.value, mle_eval256(&source, &p));
            assert!(leaf.point.iter().any(|v| v.hi != K::ZERO));
            if gated {
                assert_eq!(
                    r.outputs()[1].value,
                    mle_eval256(&gate, &r.outputs()[1].point[..n])
                );
            }
            assert_eq!(
                tp.challenge_field256(dom::PCS),
                tv.challenge_field256(dom::PCS)
            );
        }
    }
}
#[test]
fn changed_exact_claim_round_terminal_and_codec_reject() {
    for gated in [false, true] {
        let (spec, input, data, _, _) = fixture(3, gated);
        let p = spec.prove(&input, &data, &mut ts()).unwrap();
        let high = F256 {
            lo: K::ZERO,
            hi: K::ONE,
        };
        for i in 0..p.rounds.len() {
            for j in 0..p.rounds[i].len() {
                let mut bad = p.clone();
                bad.rounds[i][j] = bad.rounds[i][j] + high;
                assert!(spec.verify(&input, &bad, &mut ts()).is_err());
            }
        }
        for i in 0..p.terminal.len() {
            let mut bad = p.clone();
            bad.terminal[i] = bad.terminal[i] + high;
            assert!(spec.verify(&input, &bad, &mut ts()).is_err());
        }
        let mut bad = input.clone();
        bad.value = bad.value + high;
        assert!(spec.verify(&bad, &p, &mut ts()).is_err());
        for i in 0..input.point.len() {
            let mut bad = input.clone();
            bad.point[i] = bad.point[i] + high;
            assert!(spec.verify(&bad, &p, &mut ts()).is_err());
        }
        let mut bad = input.clone();
        bad.poly = PolyId::Segment(99);
        assert!(spec.verify(&bad, &p, &mut ts()).is_err());
        let mut bytes = spec.encode(&p).unwrap();
        bytes.pop();
        assert!(spec.decode(&bytes).is_err());
        bytes.push(0);
        bytes.push(0);
        assert!(spec.decode(&bytes).is_err());
        let mut bad = p.clone();
        bad.rounds[0].push(F256::ZERO);
        assert!(spec.verify(&input, &bad, &mut ts()).is_err());
        let mut bad = p.clone();
        bad.terminal.push(F256::ZERO);
        assert!(spec.verify(&input, &bad, &mut ts()).is_err());
    }
}
fn prefix_plan() -> (Projection, SegmentLayout) {
    let output = cube(0, 5, 0);
    let source = cube(16, 6, 1);
    let mut pad = cube(99, 5, 1);
    pad.padding = true;
    (
        Projection::prefix(
            output,
            source,
            3,
            (0..19).map(|b| (b, b)).collect(),
            (0..64).map(|b| ((b * 13 + 7) % 5 == 0) as u8).collect(),
        )
        .unwrap(),
        SegmentLayout::new(vec![output, pad, source]).unwrap(),
    )
}
#[test]
fn registry_seals_whole_subcube_exact_spec_claim_and_dependency() {
    let (spec, layout) = prefix_plan();
    let (real, input, data, _, _) = fixture(3, false);
    assert_eq!(spec, real);
    let p = spec.prove(&input, &data, &mut ts()).unwrap();
    let r = spec.verify(&input, &p, &mut ts()).unwrap();
    let plan = ConsumerPlan::new(
        &layout,
        3,
        vec![SegmentRoute::Projection(spec.clone()), SegmentRoute::Direct],
    )
    .unwrap();
    let direct = VirtualClaim {
        poly: PolyId::Segment(16),
        point: pt(9, 777),
        value: F256::ZERO,
    };
    let inputs = vec![input.clone(), direct.clone()];
    assert_eq!(
        plan.resolve(&inputs, &[(0, r.clone())])
            .unwrap()
            .consumer_outputs
            .len(),
        1
    );
    assert!(plan.resolve(&inputs, &[]).is_err());
    assert!(plan.resolve(&inputs, &[(1, r.clone())]).is_err());
    assert!(plan
        .resolve(&inputs, &[(0, r.clone()), (0, r.clone())])
        .is_err());
    let mut changed = inputs.clone();
    changed[0].value = changed[0].value + F256::ONE;
    assert!(plan.resolve(&changed, &[(0, r.clone())]).is_err());
    let mut changed_spec = Projection::prefix(
        cube(0, 5, 0),
        cube(16, 6, 1),
        3,
        (0..19).map(|b| (b, b)).collect(),
        vec![0; 64],
    )
    .unwrap();
    assert_ne!(changed_spec, spec);
    let other = ConsumerPlan::new(
        &layout,
        3,
        vec![
            SegmentRoute::Projection(changed_spec.clone()),
            SegmentRoute::Direct,
        ],
    )
    .unwrap();
    assert!(other.resolve(&inputs, &[(0, r.clone())]).is_err());
    assert!(ConsumerPlan::new(
        &layout,
        3,
        vec![
            SegmentRoute::Projection(spec.clone()),
            SegmentRoute::Pending("not authenticated".into())
        ]
    )
    .is_err());
    changed_spec =
        Projection::prefix(cube(0, 5, 0), cube(16, 6, 0), 3, vec![(0, 0)], vec![0; 64]).unwrap();
    assert!(ConsumerPlan::new(
        &layout,
        3,
        vec![SegmentRoute::Projection(changed_spec), SegmentRoute::Direct]
    )
    .is_err());
    // A whole-polynomial prefix cannot be re-used for two output subcubes.
    let mut pieces = layout.segments.clone();
    pieces.remove(0);
    pieces.insert(0, cube(0, 4, 1));
    pieces.insert(0, cube(0, 4, 0));
    let decomposed = SegmentLayout::new(pieces).unwrap();
    assert!(ConsumerPlan::new(
        &decomposed,
        3,
        vec![
            SegmentRoute::Projection(spec.clone()),
            SegmentRoute::Projection(spec),
            SegmentRoute::Direct
        ]
    )
    .is_err());
}
#[test]
fn projection_definitions_refuse_bad_columns_and_shapes() {
    let output = cube(0, 5, 0);
    let source = cube(16, 6, 1);
    for cols in [vec![], vec![(32, 0)], vec![(0, 64)], vec![(0, 0), (0, 1)]] {
        assert!(Projection::prefix(output, source, 3, cols, vec![0; 64]).is_err());
    }
    assert!(Projection::prefix(output, source, 3, vec![(0, 0)], vec![0; 63]).is_err());
    assert!(Projection::prefix(output, source, 3, vec![(0, 0)], vec![2; 64]).is_err());
    assert!(Projection::prefix(output, source, 25, vec![(0, 0)], vec![0; 64]).is_err());
    assert!(Projection::gated(
        output,
        source,
        3,
        vec![(0, 0)],
        ColumnTarget::new(output.id, 5, 0, 0).unwrap()
    )
    .is_err());
}
#[test]
fn equal_width_source_splits_keep_distinct_sealed_residual_identities() {
    let (spec, input, data, _, _) = fixture(3, true);
    let mut pad64 = cube(99, 6, 1);
    pad64.padding = true;
    let mut pad128 = cube(99, 7, 1);
    pad128.padding = true;
    let mut pad256 = cube(99, 8, 3);
    pad256.padding = true;
    let layout = SegmentLayout::new(vec![
        cube(6, 5, 0),
        cube(12, 5, 1),
        pad64,
        pad128,
        cube(11, 8, 1),
        cube(11, 8, 2),
        pad256,
    ])
    .unwrap();
    let plan = ConsumerPlan::new(
        &layout,
        3,
        vec![
            SegmentRoute::Projection(spec.clone()),
            SegmentRoute::Direct,
            SegmentRoute::Direct,
            SegmentRoute::Direct,
        ],
    )
    .unwrap();
    let p = spec.prove(&input, &data, &mut ts()).unwrap();
    let receipt = spec.verify(&input, &p, &mut ts()).unwrap();
    let leaves = receipt.projection_residuals().unwrap();
    assert_eq!(leaves[0].0, cube(11, 8, 1));
    assert_eq!(leaves[1].0, cube(12, 5, 1));
    let mut inputs = vec![input];
    for id in [12, 11, 11] {
        inputs.push(VirtualClaim {
            poly: PolyId::Segment(id),
            point: pt(if id == 12 { 8 } else { 11 }, id as u128),
            value: F256::ZERO,
        });
    }
    plan.resolve(&inputs, &[(0, receipt)]).unwrap();
    let wrong = Projection::gated(
        cube(6, 5, 0),
        cube(11, 8, 0),
        3,
        (3..30).map(|b| (b, 129 + b)).collect(),
        ColumnTarget::new(PolyId::Segment(12), 5, 1, 14).unwrap(),
    )
    .unwrap();
    assert!(ConsumerPlan::new(
        &layout,
        3,
        vec![
            SegmentRoute::Projection(wrong),
            SegmentRoute::Direct,
            SegmentRoute::Direct,
            SegmentRoute::Direct
        ]
    )
    .is_err());
}
#[test]
fn register_write_values_match_full_word_direct_out_and_enable() {
    for n in [0, 2, 5] {
        let rows = 1usize << n;
        let spec = Projection::gated(
            cube(4, 6, 0),
            cube(11, 8, 10),
            n,
            (0..64).map(|b| (b, 76 + b)).collect(),
            ColumnTarget::new(PolyId::Segment(12), 5, 1, 15).unwrap(),
        )
        .unwrap();
        let mut source = BitTab::zeroed(rows * 256);
        let mut gate = BitTab::zeroed(rows);
        let mut src = vec![K::ZERO; rows * 256];
        let mut enable = vec![K::ZERO; rows];
        let mut output = vec![K::ZERO; rows * 64];
        for j in 0..rows {
            let word = 0xab012345fedc9876u64.rotate_left((j * 13 % 64) as u32) ^ (j as u64 * 991);
            let on = j % 4 != 2;
            if on {
                gate.set_bit(j);
                enable[j] = K::ONE;
            }
            for b in 0..64 {
                let bit = ((word >> b) & 1) as u128;
                if bit != 0 {
                    source.set_bit(76 + b + j * 256);
                    src[76 + b + j * 256] = K::ONE;
                }
                output[j + (b << n)] = K(if on { bit } else { 0 });
            }
        }
        let point = pt(n + 6, 3);
        let input = VirtualClaim {
            poly: PolyId::Segment(4),
            value: mle_eval256(&output, &point),
            point,
        };
        let data = ProjectionInputs {
            source: Arc::new(source),
            gate: Some(Arc::new(gate)),
        };
        let mut tp = ts();
        let p = spec.prove(&input, &data, &mut tp).unwrap();
        let mut tv = ts();
        let receipt = spec
            .verify(
                &input,
                &spec.decode(&spec.encode(&p).unwrap()).unwrap(),
                &mut tv,
            )
            .unwrap();
        let leaves = receipt.projection_residuals().unwrap();
        assert_eq!(leaves[0].0, cube(11, 8, 10));
        assert_eq!(leaves[1].0, cube(12, 5, 1));
        let p: Vec<_> = leaves[0].1.point[n..]
            .iter()
            .chain(&leaves[0].1.point[..n])
            .copied()
            .collect();
        assert_eq!(leaves[0].1.value, mle_eval256(&src, &p));
        assert_eq!(
            leaves[1].1.value,
            mle_eval256(&enable, &leaves[1].1.point[..n])
        );
        assert_eq!(
            tp.challenge_field256(dom::PCS),
            tv.challenge_field256(dom::PCS)
        );
    }
}
```
