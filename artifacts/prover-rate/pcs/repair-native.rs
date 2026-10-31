//! Execute the new public API in the normal release library (no cfg(test)).
//! This checks the PCS/VS seam; complete C3 statement binding is separate.
use mfield::tower256::F256;
use mhash::{dom, Transcript};
use mprove::pcs::{open_prepared_pcs, pcs_proof_from_bytes, pcs_proof_to_bytes, prepare_pcs, verify_pcs_after_commit};
use mprove::protocol3::{build_vs, prove_vs, verify_vs};

fn prefix(cm: &[u8; 32], input: &[u8; 32]) -> Transcript {
    let mut ts = Transcript::new("pcs-release-public-api");
    ts.absorb_bytes(dom::PROOF_INIT, input);
    ts.absorb_bytes(dom::PCS, cm);
    ts
}

fn main() {
    let bytes = std::fs::read("guests/committed/fibonacci.elf").unwrap();
    let program = mvm::elf::load(&bytes).unwrap();
    let input = [0u8; 32];
    let sys = build_vs(&program, &input, 4096).unwrap();
    let prepared = prepare_pcs(&sys.w_rows, sys.a_rom, sys.log_t, vec![]).unwrap();
    let cm = prepared.cm_g;
    let mut ts = prefix(&cm, &input);
    let (vs, _) = prove_vs(&sys, &input, &mut ts).unwrap();
    let mut vt = prefix(&cm, &input);
    let claims = verify_vs(sys.a_rom, sys.log_t, &input, &vs, &mut vt).unwrap();
    let pcs = open_prepared_pcs(prepared, &claims, &[], &mut ts).unwrap();
    assert_eq!(cm, pcs.cm_g);
    let encoded = pcs_proof_to_bytes(&pcs, sys.log_t, sys.a_rom, &[]);
    let decoded = pcs_proof_from_bytes(&encoded, sys.log_t, sys.a_rom, &[]).unwrap();
    verify_pcs_after_commit(sys.a_rom, sys.log_t, &[], &claims, &[], &decoded, &mut vt).unwrap();
    assert_eq!(ts.challenge_field256(dom::PCS), vt.challenge_field256(dom::PCS));
    let mut changed = cm;
    changed[0] ^= 1;
    assert!(verify_vs(sys.a_rom, sys.log_t, &input, &vs, &mut prefix(&changed, &input)).is_err());
    let mut no_cm = Transcript::new("pcs-release-public-api");
    no_cm.absorb_bytes(dom::PROOF_INIT, &input);
    assert!(verify_vs(sys.a_rom, sys.log_t, &input, &vs, &mut no_cm).is_err());
    let mut vt = prefix(&cm, &input);
    let mut claims = verify_vs(sys.a_rom, sys.log_t, &input, &vs, &mut vt).unwrap();
    claims[0].value = claims[0].value + F256::ONE;
    assert!(verify_pcs_after_commit(sys.a_rom, sys.log_t, &[], &claims, &[], &decoded, &mut vt).is_err());
    let mut vt = prefix(&cm, &input);
    let claims = verify_vs(sys.a_rom, sys.log_t, &input, &vs, &mut vt).unwrap();
    vt.absorb_bytes(dom::PCS, &cm);
    assert!(verify_pcs_after_commit(sys.a_rom, sys.log_t, &[], &claims, &[], &decoded, &mut vt).is_err());
    println!("PCS_RELEASE_API_PASS real_fibonacci early_vs=1 normal_release_library=1 negatives=4 log_t={} pcs_bytes={} cm_g={}",
        sys.log_t, encoded.len(), cm.iter().map(|x|format!("{x:02x}")).collect::<String>());
}
