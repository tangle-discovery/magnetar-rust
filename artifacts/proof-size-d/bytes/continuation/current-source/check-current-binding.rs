//! Root regression against current statement/message binding, using real libraries.
use mfield::{tower256::F256 as F, K};
use mhash::{dom, Transcript};
use mprove::{c3, pcs, protocol3, wire};

fn outer(ts: &mut Transcript, s: usize, m: usize, bin: &[F], fld: &[F]) {
    for (d, p) in [(dom::VS_RROW_BIN, bin), (dom::VS_RROW_FLD, fld)] {
        msumcheck::absorb_frame(ts, d, b"virtual-spartan-outer-round-v1",
            &[s as u64, m as u64, 3], 0, p);
    }
}

fn first_challenge(vk: &wire::Vk, input: &[u8; 32], output: &[u8], p: &c3::C3Proof) -> F {
    let extra = c3::stage_extra_lens(p.log2_t, p.log_l2, vk.log_rows_rom);
    let (_, _, l) = pcs::mosaic_layout_for(vk.log_rows_rom, p.log2_t, &extra).unwrap();
    let rom_log = (vk.log_rows_rom + vk.cols_rom.next_power_of_two().trailing_zeros()).max(13);
    let len = pcs::pcs_wire_len(&p.mosaic_section, l, rom_log as usize + 6).unwrap();
    let opening = pcs::pcs_proof_from_bytes(&p.mosaic_section[..len], p.log2_t, vk.log_rows_rom, &extra).unwrap();
    let vs = protocol3::vs_proof_from_bytes(&p.vs_section).unwrap();
    let (dual, _, _) = protocol3::build_dual_relation(vk.log_rows_rom, p.log2_t).unwrap();
    let s = dual.log_q();
    let m = dual.log_m();
    assert!(s > 0, "fixture must have an instance round");
    let mut ts = Transcript::new(c3::C3_TRANSCRIPT);
    c3::bind_c3_statement(&mut ts, vk, input, output, p.log2_t, p.retired, p.requested_cycles, &opening.cm_g).unwrap();
    ts.absorb_u32(dom::VSO, vk.log_rows_rom);
    ts.absorb_u32(dom::VSO, p.log2_t);
    ts.absorb_bytes(dom::VSO, input);
    for _ in 0..s+m { ts.challenge_field256(dom::VS_TAU_BIN); }
    for _ in 0..s+m { ts.challenge_field256(dom::VS_TAU_FLD); }
    outer(&mut ts, s, m, &vs.outer[0][0], &vs.outer[1][0]);
    ts.challenge_field256(dom::VS_RINST)
}

fn unsatisfiable_relation_rejected() {
    use mspartan::{R1cs, SparseMat, SimdR1cs, DualRelations, Segment, SegmentLayout,
        PolyId, VirtualProof, virtual_spartan_verify};
    let z = SparseMat::zero(2, 2);
    let impossible = R1cs::new(z.clone(), z.clone(),
        SparseMat::from_entries(2, 2, vec![(0, 1, K::ONE)]), 1, 0).unwrap();
    assert!(!impossible.sat(&[K::ZERO], &[]));
    let trivial = R1cs::new(z.clone(), z.clone(), z, 1, 0).unwrap();
    let dual = DualRelations::new(SimdR1cs::new(impossible, 0).unwrap(),
        SimdR1cs::new(trivial, 0).unwrap()).unwrap();
    let layout = SegmentLayout::new(vec![Segment { id: PolyId::Segment(0),
        log_len: 0, suffix: 0, padding: false }]).unwrap();
    let mut ts = Transcript::new("root-current-unsat-regression");
    ts.challenge_field256(dom::VS_TAU_BIN);
    ts.challenge_field256(dom::VS_TAU_FLD);
    outer(&mut ts, 0, 1, &[F::ZERO; 4], &[F::ZERO; 4]);
    let rb = ts.challenge_field256(dom::VS_RROW_BIN);
    ts.challenge_field256(dom::VS_RROW_FLD);
    msumcheck::absorb_frame(&mut ts, dom::VS_ALPHA,
        b"virtual-spartan-outer-terminal-v1", &[0, 1], 1, &[F::ZERO; 6]);
    let alpha: Vec<_> = (0..6).map(|_| ts.challenge_field256(dom::VS_ALPHA)).collect();
    // Adapt the former forged inner polynomial to all new preceding frames.
    // The former attack predicts a challenge before choosing this message;
    // binding that message must change the challenge and reject the proof.
    let predicted = ts.challenge_field256(dom::VS_INNER);
    let target = alpha[2].mul(F::ONE.add(rb)).mul(predicted).mul(predicted);
    let k = target.mul(predicted.mul(predicted).add(predicted).inv());
    let proof = VirtualProof { outer: [vec![vec![F::ZERO; 4]], vec![vec![F::ZERO; 4]]],
        v: [[F::ZERO; 3]; 2], inner: vec![vec![F::ZERO, k, k]],
        v_w: F::ZERO, v_seg: vec![F::ZERO] };
    assert!(virtual_spartan_verify(&dual, &layout,
        &mut Transcript::new("root-current-unsat-regression"), &[], &proof).is_err());
    println!("CURRENT_UNSAT_RELATION_REJECTED=true");
}

fn main() {
    unsatisfiable_relation_rejected();
    let args: Vec<String> = std::env::args().collect();
    assert_eq!(args.len(), 5, "probe VK PUBLIC PROOF MUTATED_PROOF");
    let vk = wire::Vk::from_bytes(&std::fs::read(&args[1]).unwrap()).unwrap();
    let public = wire::PublicJson::from_json(&std::fs::read_to_string(&args[2]).unwrap()).unwrap();
    let input = mprove::audit::decode_hex64(&public.input_hex).unwrap();
    let output = mprove::audit::decode_hex(&public.output_hex).unwrap();
    let bytes = std::fs::read(&args[3]).unwrap();
    c3::verify_c3(&vk, &input, &output, &bytes).expect("fresh honest control");
    let mut proof = c3::c3_from_bytes(&bytes).unwrap();
    let r = first_challenge(&vk, &input, &output, &proof);
    let delta = [F::ZERO, r, r.add(F::ONE), F::ONE];
    for x in [F::ZERO, F::ONE, r] {
        assert!(delta.iter().rev().fold(F::ZERO, |a, &b| a.mul(x).add(b)).is_zero());
    }
    let mut vs = protocol3::vs_proof_from_bytes(&proof.vs_section).unwrap();
    assert_eq!(vs.outer[0][0].len(), delta.len());
    for (c, d) in vs.outer[0][0].iter_mut().zip(delta) { *c = c.add(d); }
    proof.vs_section = protocol3::vs_proof_to_bytes(&vs);
    let changed_r = first_challenge(&vk, &input, &output, &proof);
    assert_ne!(r, changed_r, "current message must affect its challenge");
    let changed = c3::c3_to_bytes(&proof);
    assert_eq!(changed.len(), bytes.len());
    let edits = bytes.iter().zip(&changed).filter(|(a,b)| a != b).count();
    assert!(edits > 1);
    std::fs::write(&args[4], &changed).unwrap();
    assert!(c3::verify_c3(&vk, &input, &output, &changed).is_err());
    println!("CURRENT_PREFIX_ADAPTIVE_POLYNOMIAL edits={edits} challenge_changed=true accepted=false");
    println!("CURRENT_BINDING_REGRESSION_PASS");
}
