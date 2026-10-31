//! Observation-only audit; uses shipped field, transcript and proof codecs.
use mfield::tower256::F256;
use mhash::{dom, Transcript};
use mprove::{c3, protocol3, wire};

fn main() {
    let a: Vec<String> = std::env::args().collect();
    assert_eq!(a.len(), 5, "probe VK PUBLIC PROOF MUTATED_PROOF");
    let vk = wire::Vk::from_bytes(&std::fs::read(&a[1]).unwrap()).unwrap();
    let public = wire::PublicJson::from_json(&std::fs::read_to_string(&a[2]).unwrap()).unwrap();
    let input = mprove::audit::decode_hex64(&public.input_hex).unwrap();
    let output = mprove::audit::decode_hex(&public.output_hex).unwrap();
    let bytes = std::fs::read(&a[3]).unwrap();
    c3::verify_c3(&vk, &input, &output, &bytes).expect("honest control");
    let mut proof = c3::c3_from_bytes(&bytes).unwrap();
    let mut vs = protocol3::vs_proof_from_bytes(&proof.vs_section).unwrap();
    // Exactly the statement and draw order in absorb_vs_statement and
    // virtual_spartan_verify. No program or witness is read by this probe.
    let (dual, _, _) = protocol3::build_dual_relation(vk.log_rows_rom, proof.log2_t).unwrap();
    let n = dual.log_q() + dual.log_m();
    let mut ts = Transcript::new(c3::C3_TRANSCRIPT);
    ts.absorb_u32(dom::VSO, vk.log_rows_rom);
    ts.absorb_u32(dom::VSO, proof.log2_t);
    ts.absorb_bytes(dom::VSO, &input);
    for _ in 0..n { ts.challenge_field256(dom::VS_TAU_BIN); }
    for _ in 0..n { ts.challenge_field256(dom::VS_TAU_FLD); }
    let r = ts.challenge_field256(dom::VS_RINST);
    // D(X)=X(X+1)(X+r): D(0)=D(1)=D(r)=0, degree3.
    // Since VS does not absorb its messages, r is known before selecting D.
    let delta = [F256::ZERO, r, r.add(F256::ONE), F256::ONE];
    for x in [F256::ZERO, F256::ONE, r] {
        let val = delta.iter().rev().fold(F256::ZERO, |s, c| s.mul(x).add(*c));
        assert!(val.is_zero());
    }
    for (c, d) in vs.outer[0][0].iter_mut().zip(delta) { *c = c.add(d); }
    proof.vs_section = protocol3::vs_proof_to_bytes(&vs);
    let changed = c3::c3_to_bytes(&proof);
    let edits = bytes.iter().zip(changed.iter()).filter(|(a,b)| a!=b).count();
    assert_eq!(bytes.len(), changed.len());
    assert!(edits > 1);
    std::fs::write(&a[4], &changed).unwrap();
    let accepted = c3::verify_c3(&vk, &input, &output, &changed).is_ok();
    println!("VS_PREKNOWN_CHALLENGE edits={edits} accepted={accepted}");
    assert!(accepted, "audit observation changed; investigate transcript binding");
    println!("AUDIT_PROBE_REPRODUCED");
}
