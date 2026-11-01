//! Native full-column Tape bridge gate. Compile with the exact source rlibs.
//! No production modules, C3 sections, domains, or PCS owner files are edited.
pub use mprove::{memstages, pcs};
#[path = "../crates/mprove/src/tape_virtual_bridge.rs"]
mod tape_virtual_bridge;

use mfield::{tower256::F256, K};
use mhash::{dom, Transcript};
use mpoly::VirtualClaim;
use mprove::protocol3;
use msumcheck::BitTab;
use std::{env, fs, path::Path, sync::Arc};
use tape_virtual_bridge::{absorb_claims, TapeBridge, Term, CHILDREN};

fn same(a: &VirtualClaim, b: &VirtualClaim) -> bool {
    a.poly == b.poly && a.point == b.point && a.value == b.value
}
fn mle(tab: &BitTab, point: &[F256]) -> F256 {
    assert_eq!(tab.bits, 1usize << point.len());
    // Independent dense fold for the small native witness, not the bridge formula.
    let mut v: Vec<_> = (0..tab.bits)
        .map(|i| F256::from_k(K(tab.bit(i) as u128)))
        .collect();
    mpoly::mle_bind_all256(&mut v, point);
    v[0]
}
fn point(p: &[F256]) -> String {
    p.iter()
        .map(|x| format!("{:032x}{:032x}", x.hi.0, x.lo.0))
        .collect::<Vec<_>>()
        .join(",")
}
fn start(cm: &[u8; 32], seed: &[u8; 32], a_rom: u32, n: u32, output: &[u8]) -> Transcript {
    let mut t = Transcript::new("Tape69-native-consumer-common-G-v1");
    // The actual root is committed before VS, producer, and incoming challenges.
    t.absorb_bytes(dom::PCS, cm);
    t.absorb_bytes(dom::VSO, seed);
    t.absorb_bytes(dom::VSO, output);
    t.absorb_u32(dom::VSO, a_rom);
    t.absorb_u32(dom::VSO, n);
    t
}
fn envelope(parts: &[&[u8]]) -> Vec<u8> {
    let mut b = b"T69GATE1".to_vec();
    b.extend_from_slice(&(parts.len() as u32).to_le_bytes());
    for p in parts {
        b.extend_from_slice(&(p.len() as u64).to_le_bytes());
        b.extend_from_slice(p);
    }
    b
}

fn main() {
    let args: Vec<_> = env::args().collect();
    assert_eq!(
        args.len(),
        3,
        "usage: tape-virtual-consumer-bridge <actual-RV64I.elf> <artifact-directory>"
    );
    let out_dir = Path::new(&args[2]);
    fs::create_dir_all(out_dir).unwrap();
    let seed = core::array::from_fn(|i| i as u8);
    let program = mvm::elf::load(&fs::read(&args[1]).unwrap()).unwrap();
    let expanded = mvm::virt::expand(&program).unwrap();
    let (records, output) = protocol3::run_guest_with_end(&program, &expanded, seed, 256).unwrap();
    let retired = records.iter().find(|r| r.halted).unwrap().retired;
    let plain = mvm::interp::run(&program, seed, 256).unwrap();
    assert_eq!(plain.cycles(), retired as u64);
    assert_eq!(plain.output(), output);
    let sys = protocol3::build_vs_with_records(&program, &records, &seed).unwrap();
    let layout = marith::layout::Layout::new(sys.a_rom, 30, sys.log_t);
    let tape = layout
        .segs
        .iter()
        .find(|s| s.id == marith::layout::SegId::Tape)
        .unwrap();
    assert_eq!((tape.width, tape.alloc), (69, 128));
    let n = sys.log_t as usize;
    let mut tab = BitTab::zeroed(128 << n);
    for u in 0..1usize << n {
        for c in 0..128 {
            if sys.w_rows.bit_padded(u, tape.base as usize + c) == 1 {
                tab.set_bit(c + (u << 7));
            }
        }
    }
    let tape_tab = Arc::new(tab);
    let tt =
        memstages::build_tape_tables(&sys.w_rows, tape.base as usize, &output, sys.log_t).unwrap();
    let extra_lens = memstages::tape_component_lens(sys.log_t, tt.log_l2);
    let (ml, codes, g_log) = pcs::mosaic_layout_for(sys.a_rom, sys.log_t, &extra_lens).unwrap();
    let extras = extra_lens
        .iter()
        .zip(&tt.bits)
        .map(|((c, _), tab)| (*c, pcs::ExtraTab::Packed((**tab).clone())))
        .collect();
    let (g, built) = pcs::build_g_direct(&sys.w_rows, sys.a_rom, sys.log_t, extras, &ml).unwrap();
    assert_eq!(codes, built);
    let params = mpcs::params::params_for_log_len((g_log - 7) as u32);
    let (cm, matrix) = mpcs::commit::commit(&g, &params);
    let (baseline_cm, baseline_matrix) = mpcs::commit::commit(&g, &params);
    assert_eq!(cm, baseline_cm);
    let bridge = TapeBridge::new(sys.a_rom, sys.log_t, &extra_lens, &ml, &codes, cm).unwrap();
    // A metadata-only admission check above 2^24: no large witness or prove.
    // The bridge uses the existing PCS envelope, not an invented cycle cap.
    let wide_extra = memstages::tape_component_lens(25, tt.log_l2);
    let (wide_ml, wide_codes, _) = pcs::mosaic_layout_for(sys.a_rom, 25, &wide_extra).unwrap();
    assert!(TapeBridge::new(sys.a_rom, 25, &wide_extra, &wide_ml, &wide_codes, cm).is_ok());
    let tape_index = codes
        .iter()
        .position(|c| *c == marith::layout::SegId::Tape.code())
        .unwrap();
    let mut tp = start(&cm, &seed, sys.a_rom, sys.log_t, &output);
    let mut tv = start(&cm, &seed, sys.a_rom, sys.log_t, &output);
    let vs =
        mspartan::virtual_spartan_prove(&sys.dual, &sys.seg, &mut tp, &sys.w_rows, &sys.x).unwrap();
    let vs_claims =
        mspartan::virtual_spartan_verify(&sys.dual, &sys.seg, &mut tv, &sys.x, &vs).unwrap();
    let (producer_proof, _) = memstages::prove_tape(
        &tt,
        marith::layout::SegId::Tape.code(),
        7,
        &tape_tab,
        &mut tp,
    )
    .unwrap();
    let producer = bridge
        .verify_producer(tt.log_l2, &output, &producer_proof, &mut tv)
        .unwrap();
    assert_eq!(
        tp.challenge_field256(dom::MOSAIC),
        tv.challenge_field256(dom::MOSAIC)
    );
    let actual_vs = vs_claims
        .iter()
        .find(|c| c.poly == mpoly::PolyId::Segment(marith::layout::SegId::Tape.code()))
        .unwrap()
        .clone();
    let mut inputs = vec![actual_vs];
    // Supplement the actual VS claim with two arbitrary native F256 Tape points.
    for _ in 0..2 {
        let cp: Vec<_> = (0..n + 7)
            .map(|_| tp.challenge_field256(dom::VSO))
            .collect();
        let cv: Vec<_> = (0..n + 7)
            .map(|_| tv.challenge_field256(dom::VSO))
            .collect();
        assert_eq!(cp, cv);
        inputs.push(
            bridge
                .component_input(tape_index, &cp, mle(&tape_tab, &cp))
                .unwrap(),
        );
    }
    for input in &inputs {
        assert!(input
            .point
            .iter()
            .all(|x| x.hi != K::ZERO && *x != F256::ZERO && *x != F256::ONE));
        let p: Vec<_> = input.point[n..]
            .iter()
            .chain(&input.point[..n])
            .copied()
            .collect();
        assert_eq!(mle(&tape_tab, &p), input.value);
    }
    // Transcript has no snapshot API. Replay the genuine verifier prefix;
    // do not edit the shared hash/transcript implementation to add one.
    let prefix = || {
        let mut t = start(&cm, &seed, sys.a_rom, sys.log_t, &output);
        mspartan::virtual_spartan_verify(&sys.dual, &sys.seg, &mut t, &sys.x, &vs).unwrap();
        bridge
            .verify_producer(tt.log_l2, &output, &producer_proof, &mut t)
            .unwrap();
        t.challenge_field256(dom::MOSAIC);
        for _ in 0..2 * (n + 7) {
            t.challenge_field256(dom::VSO);
        }
        t
    };
    let lens: Vec<_> = (0..ml.n_components()).map(|i| ml.log_len(i)).collect();
    // The source's monotone occurrence mapper preserves duplicate Alu subcubes.
    let direct = pcs::vs_claims_to_components(&codes, &lens, sys.log_t, &vs_claims).unwrap();
    let companion: Vec<_> = direct
        .iter()
        .filter(|(i, _, _)| *i != tape_index)
        .cloned()
        .collect();
    let mut baseline_claims = direct.clone();
    baseline_claims.extend_from_slice(producer.claims());
    for input in &inputs[1..] {
        let p = input.point[n..]
            .iter()
            .chain(&input.point[..n])
            .copied()
            .collect();
        baseline_claims.push((tape_index, p, input.value));
    }
    let mut pending_p = Vec::new();
    let mut pending_v = Vec::new();
    let mut proof_wires = Vec::new();
    for input in &inputs {
        let eval = |r: &tape_virtual_bridge::Request| -> Result<F256, String> {
            if r.code == marith::layout::SegId::Tape.code() {
                return Ok(mle(&tape_tab, &r.point));
            }
            let i = extra_lens
                .iter()
                .position(|(code, _)| *code == r.code)
                .ok_or("unknown source component")?;
            Ok(mle(&tt.bits[i], &r.point))
        };
        let proof = bridge.prove(input, eval).unwrap();
        let wire = tape_virtual_bridge::to_bytes(&proof).unwrap();
        assert_eq!(wire.len(), 2080);
        let decoded = tape_virtual_bridge::from_bytes(&wire).unwrap();
        pending_p.push(bridge.verify(input, &decoded, &mut tp).unwrap());
        pending_v.push(bridge.verify(input, &decoded, &mut tv).unwrap());
        assert_eq!(
            pending_p.last().unwrap().leaves(),
            pending_v.last().unwrap().leaves()
        );
        assert!(same(pending_v.last().unwrap().input(), input));
        proof_wires.push(wire);
    }
    let claims = bridge
        .common_claims(&pending_v, &producer, &companion)
        .unwrap();
    assert_eq!(
        claims,
        bridge
            .common_claims(&pending_p, &producer, &companion)
            .unwrap()
    );
    let before_common = || {
        let mut t = prefix();
        for (input, wire) in inputs.iter().zip(&proof_wires) {
            bridge
                .verify(
                    input,
                    &tape_virtual_bridge::from_bytes(wire).unwrap(),
                    &mut t,
                )
                .unwrap();
        }
        t
    };
    absorb_claims(&mut tp, &claims);
    let batch = mpcs::mosaic::prove_batch_packed(&mut tp, &ml, &g, &claims);
    let (rs, r, v) =
        mpcs::ringswitch::prove_ringswitch_with_eval_packed(&mut tp, &g, &batch.r_G, batch.v_G);
    let mut lig_prover =
        mpcs::evalarg::LigeritoProver::with_matrix(params.clone(), g.clone(), matrix);
    let lig = lig_prover.open(&mut tp, &r, v);
    let accepted = bridge
        .authenticate(
            &pending_v, &producer, &companion, &batch, &rs, &lig, &mut tv,
        )
        .unwrap();
    assert_eq!(accepted.len(), inputs.len());
    for (a, b) in accepted.iter().zip(&inputs) {
        assert!(same(a.input(), b));
    }
    let after = pcs::PcsProof {
        cm_g: cm,
        batch,
        rs,
        lig,
    };
    let after_wire = pcs::pcs_proof_to_bytes(&after, sys.log_t, sys.a_rom, &extra_lens);
    let mut honest_codec_t = before_common();
    let decoded_pcs =
        pcs::pcs_proof_from_bytes(&after_wire, sys.log_t, sys.a_rom, &extra_lens).unwrap();
    bridge
        .authenticate(
            &pending_v,
            &producer,
            &companion,
            &decoded_pcs.batch,
            &decoded_pcs.rs,
            &decoded_pcs.lig,
            &mut honest_codec_t,
        )
        .unwrap();

    // Native PCS rejection controls on EVERY child, including all 59 zero terms.
    let offset = companion.len() + producer.claims().len();
    let mut missing = 0;
    let mut forged = 0;
    let mut wrong_point = 0;
    for child in 0..CHILDREN {
        for variant in 0..3 {
            let mut bad = claims.clone();
            match variant {
                0 => {
                    bad.remove(offset + child);
                }
                1 => bad[offset + child].2 = bad[offset + child].2 + F256::ONE,
                _ => bad[offset + child].1[0] = bad[offset + child].1[0] + F256::ONE,
            }
            let mut t = before_common();
            absorb_claims(&mut t, &bad);
            assert!(
                mpcs::mosaic::verify_batch(
                    &mut t,
                    &ml,
                    &bad,
                    &after.batch.round_msgs,
                    after.batch.v_G
                )
                .is_err(),
                "common PCS accepted child={child} variant={variant}"
            );
            match variant {
                0 => missing += 1,
                1 => forged += 1,
                _ => wrong_point += 1,
            }
        }
    }
    let requests = bridge.requests(&inputs[0]).unwrap();
    let original = tape_virtual_bridge::from_bytes(&proof_wires[0]).unwrap();
    let mut algebraic = 0;
    for child in 0..CHILDREN {
        let mut bad = original.clone();
        bad.values.remove(child);
        assert!(bridge
            .verify(&inputs[0], &bad, &mut Transcript::new("algebraic-negative"))
            .is_err());
        algebraic += 1;
        let mut bad = original.clone();
        bad.values[child] = bad.values[child] + F256::ONE;
        assert!(bridge
            .verify(&inputs[0], &bad, &mut Transcript::new("algebraic-negative"))
            .is_err());
        algebraic += 1;
    }
    for selector in [5, 6] {
        let mut wrong = inputs[0].clone();
        wrong.point[n + selector] = wrong.point[n + selector] + F256::ONE;
        assert!(bridge
            .verify(
                &wrong,
                &original,
                &mut Transcript::new("algebraic-negative")
            )
            .is_err());
        algebraic += 1;
    }
    let mut wrong = inputs[0].clone();
    wrong.point.rotate_left(7);
    assert!(bridge
        .verify(
            &wrong,
            &original,
            &mut Transcript::new("algebraic-negative")
        )
        .is_err());
    algebraic += 1;
    for len in [0, 31, 2079, 2081, 4160] {
        assert!(tape_virtual_bridge::from_bytes(&vec![0; len]).is_err());
        algebraic += 1;
    }
    let metadata_terms = requests
        .iter()
        .filter(|r| matches!(r.term, Term::Length(_) | Term::Valid))
        .count();
    let padding_terms = requests
        .iter()
        .filter(|r| matches!(r.term, Term::Padding(_)))
        .count();
    assert_eq!((metadata_terms, padding_terms), (5, 59));
    let mut bad_metadata = claims.clone();
    bad_metadata[offset + 1].0 = tape_index;
    let mut t = before_common();
    absorb_claims(&mut t, &bad_metadata);
    assert!(mpcs::mosaic::verify_batch(
        &mut t,
        &ml,
        &bad_metadata,
        &after.batch.round_msgs,
        after.batch.v_G
    )
    .is_err());
    let mut bad_codes = codes.clone();
    bad_codes[tape_index] = marith::layout::SegId::Alu.code();
    assert!(TapeBridge::new(sys.a_rom, sys.log_t, &extra_lens, &ml, &bad_codes, cm).is_err());
    let mut bad_root = cm;
    bad_root[0] ^= 1;
    let wrong_bridge =
        TapeBridge::new(sys.a_rom, sys.log_t, &extra_lens, &ml, &codes, bad_root).unwrap();
    assert!(wrong_bridge
        .common_claims(&pending_v, &producer, &companion)
        .is_err());
    // Preserve the algebraic identity while changing two authenticated values.
    // The checked reduction is still only pending; the common opening rejects.
    let mut compensated = original.clone();
    compensated.values[0] = compensated.values[0] + F256::ONE;
    compensated.values[1] =
        compensated.values[1] + requests[0].coefficient * requests[1].coefficient.inv();
    let mut t = prefix();
    let mut forged_pending = vec![bridge.verify(&inputs[0], &compensated, &mut t).unwrap()];
    for (input, wire) in inputs[1..].iter().zip(&proof_wires[1..]) {
        forged_pending.push(
            bridge
                .verify(
                    input,
                    &tape_virtual_bridge::from_bytes(wire).unwrap(),
                    &mut t,
                )
                .unwrap(),
        );
    }
    assert!(bridge
        .authenticate(
            &forged_pending,
            &producer,
            &companion,
            &after.batch,
            &after.rs,
            &after.lig,
            &mut t
        )
        .is_err());
    // Every serialized stored batch coordinate is checked, as well as the
    // challenges derived by the actual Mosaic verifier.
    let mut changed_pcs =
        pcs::pcs_proof_from_bytes(&after_wire, sys.log_t, sys.a_rom, &extra_lens).unwrap();
    changed_pcs.batch.r_G[0] = changed_pcs.batch.r_G[0] + F256::ONE;
    assert!(bridge
        .authenticate(
            &pending_v,
            &producer,
            &companion,
            &changed_pcs.batch,
            &changed_pcs.rs,
            &changed_pcs.lig,
            &mut before_common()
        )
        .is_err());
    let missing_source = bridge
        .require_existing_source_points(&inputs[0], &producer)
        .unwrap_err();
    let open = bridge
        .require_virtual_elimination(&pending_v, &producer)
        .unwrap_err();
    println!("SOURCE_ADAPTER_FAIL_CLOSED {missing_source}; {open}");

    // Matched, actually serialized before/after gate envelopes. These are not
    // production C3 proofs and are not a performance/size improvement claim.
    let mut base_p = prefix();
    let mut base_v = prefix();
    absorb_claims(&mut base_p, &baseline_claims);
    absorb_claims(&mut base_v, &baseline_claims);
    let base_batch = mpcs::mosaic::prove_batch_packed(&mut base_p, &ml, &g, &baseline_claims);
    let base_rg = mpcs::mosaic::verify_batch(
        &mut base_v,
        &ml,
        &baseline_claims,
        &base_batch.round_msgs,
        base_batch.v_G,
    )
    .unwrap();
    let (base_rs, base_r, base_val) = mpcs::ringswitch::prove_ringswitch_with_eval_packed(
        &mut base_p,
        &g,
        &base_rg,
        base_batch.v_G,
    );
    let (br, bv) =
        mpcs::ringswitch::check_ringswitch(&mut base_v, &base_rg, base_batch.v_G, &base_rs)
            .unwrap();
    assert_eq!((br.clone(), bv), (base_r.clone(), base_val));
    let mut base_prover =
        mpcs::evalarg::LigeritoProver::with_matrix(params.clone(), g, baseline_matrix);
    let base_lig = base_prover.open(&mut base_p, &base_r, base_val);
    assert!(mpcs::evalarg::verify(
        &params,
        &cm,
        &br,
        bv,
        &base_lig,
        &mut base_v
    ));
    let before = pcs::PcsProof {
        cm_g: cm,
        batch: base_batch,
        rs: base_rs,
        lig: base_lig,
    };
    let before_wire = pcs::pcs_proof_to_bytes(&before, sys.log_t, sys.a_rom, &extra_lens);
    let vs_wire = protocol3::vs_proof_to_bytes(&vs);
    let tape_wire = memstages::tape_stage_to_bytes(&producer_proof);
    let extra_values: Vec<_> = inputs[1..]
        .iter()
        .flat_map(|x| x.value.canonical_bytes())
        .collect();
    let bridge_wire: Vec<_> = proof_wires.iter().flatten().copied().collect();
    let before_full = envelope(&[&vs_wire, &tape_wire, &extra_values, &before_wire]);
    let after_full = envelope(&[
        &vs_wire,
        &tape_wire,
        &extra_values,
        &bridge_wire,
        &after_wire,
    ]);
    assert_eq!(
        before_full.len(),
        12 + 4 * 8 + vs_wire.len() + tape_wire.len() + extra_values.len() + before_wire.len()
    );
    assert_eq!(
        after_full.len(),
        12 + 5 * 8
            + vs_wire.len()
            + tape_wire.len()
            + extra_values.len()
            + bridge_wire.len()
            + after_wire.len()
    );
    fs::write(out_dir.join("before.gate.bin"), &before_full).unwrap();
    fs::write(out_dir.join("after.gate.bin"), &after_full).unwrap();
    fs::write(out_dir.join("bridge.values.bin"), &bridge_wire).unwrap();
    fs::write(out_dir.join("vs.bin"), &vs_wire).unwrap();
    fs::write(out_dir.join("tape.bin"), &tape_wire).unwrap();
    println!("BRIDGE_GEOMETRY retired={} rows={} log_t={} a_rom={} output_bytes={} G_log={} G_components={} source_claims={} companion_claims={} total_claims={} cm_g={}",retired,1usize<<n,sys.log_t,sys.a_rom,output.len(),g_log,ml.n_components(),producer.claims().len(),companion.len(),claims.len(),cm.iter().map(|x|format!("{x:02x}")).collect::<String>());
    println!(
        "BRIDGE_POINT vs_cycle_then_column={} native_cycle_hi_nonzero=true column_hi_nonzero=true",
        point(&inputs[0].point)
    );
    println!("BRIDGE_WIRE before={} after={} delta={} VS={} tape={} incoming_extra={} bridge={} pcs_before={} pcs_after={} frame_before={} frame_after={} matched=true gain_claim=false",before_full.len(),after_full.len(),after_full.len() as i64-before_full.len() as i64,vs_wire.len(),tape_wire.len(),extra_values.len(),bridge_wire.len(),before_wire.len(),after_wire.len(),12+4*8,12+5*8);
    println!("TAPE_BRIDGE_NATIVE_PASS honest_inputs={} honest_common_pcs=2 missing={} forged={} different_point={} metadata=5 padding=59 algebraic={} boundary=5 accepted_false_proofs=0 production_activation=OPEN virtual_elimination=OPEN established_bits=0 target=120",inputs.len(),missing,forged,wrong_point,algebraic);
}
