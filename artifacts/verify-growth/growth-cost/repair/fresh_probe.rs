//! Fresh C3 algebraic mutation. Reads only VK/public/proof, no guest/witness.
//! This source-bound prefix matches c3.rs/protocol3.rs at 3f5e98c. Early-G
//! statement changes by its owner require explicit prefix reconciliation.
use mfield::tower256::F256;
use mhash::{dom, Transcript};
use mprove::{c3, protocol3, wire};
fn main() {
    let args: Vec<String> = std::env::args().collect();
    assert_eq!(args.len(), 5, "fresh_probe VK PUBLIC PROOF MUTANT");
    let vk = wire::Vk::from_bytes(&std::fs::read(&args[1]).unwrap()).unwrap();
    let public = wire::PublicJson::from_json(&std::fs::read_to_string(&args[2]).unwrap()).unwrap();
    let input = mprove::audit::decode_hex64(&public.input_hex).unwrap();
    let output = mprove::audit::decode_hex(&public.output_hex).unwrap();
    let bytes = std::fs::read(&args[3]).unwrap();
    c3::verify_c3(&vk, &input, &output, &bytes).expect("fresh honest proof must accept");
    let mut proof = c3::c3_from_bytes(&bytes).unwrap();
    let mut vs = protocol3::vs_proof_from_bytes(&proof.vs_section).unwrap();
    let (dual, _, _) = protocol3::build_dual_relation(vk.log_rows_rom, proof.log2_t).unwrap();
    let s = dual.log_q();
    let log_m = dual.log_m();
    let n = s + log_m;
    assert!(s > 0, "C3 witness has instance rounds");
    let prefix = || {
        let mut ts = Transcript::new(c3::C3_TRANSCRIPT);
        ts.absorb_u32(dom::VSO, vk.log_rows_rom);
        ts.absorb_u32(dom::VSO, proof.log2_t);
        ts.absorb_bytes(dom::VSO, &input);
        for _ in 0..n {
            ts.challenge_field256(dom::VS_TAU_BIN);
        }
        for _ in 0..n {
            ts.challenge_field256(dom::VS_TAU_FLD);
        }
        ts
    };
    let absorb = |ts: &mut Transcript, outer: &[Vec<Vec<F256>>; 2]| {
        for (d, coeffs) in [
            (dom::VS_RROW_BIN, &outer[0][0]),
            (dom::VS_RROW_FLD, &outer[1][0]),
        ] {
            msumcheck::absorb_frame(
                ts,
                d,
                b"virtual-spartan-outer-round-v1",
                &[s as u64, log_m as u64, 3],
                0,
                coeffs,
            );
        }
    };
    let before = prefix().challenge_field256(dom::VS_RINST);
    let mut honest_ts = prefix();
    absorb(&mut honest_ts, &vs.outer);
    let honest_r = honest_ts.challenge_field256(dom::VS_RINST);
    assert_ne!(
        before, honest_r,
        "round messages must change first challenge"
    );
    // Mandatory original pre-message strategy on a NEW honest-format proof.
    for (c, d) in vs.outer[0][0]
        .iter_mut()
        .zip([F256::ZERO, before, before + F256::ONE, F256::ONE])
    {
        *c = *c + d;
    }
    let mut changed_ts = prefix();
    absorb(&mut changed_ts, &vs.outer);
    assert_ne!(honest_r, changed_ts.challenge_field256(dom::VS_RINST));
    proof.vs_section = protocol3::vs_proof_to_bytes(&vs);
    let changed = c3::c3_to_bytes(&proof);
    let edits = bytes.iter().zip(&changed).filter(|(a, b)| a != b).count();
    assert_eq!(bytes.len(), changed.len());
    assert!(edits > 1);
    std::fs::write(&args[4], &changed).unwrap();
    let accepted = c3::verify_c3(&vk, &input, &output, &changed).is_ok();
    println!("FRESH_VS_PREKNOWN_CHALLENGE honest=true edits={edits} accepted={accepted}");
    assert!(!accepted, "fresh adaptive edit accepted");
    println!("FRESH_VS_ATTACK_REJECTED");
}
