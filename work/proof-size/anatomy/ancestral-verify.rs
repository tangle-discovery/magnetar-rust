// Explicit API verdict for the unmodified 8c23ae4 release library.
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let vk = mprove::wire::Vk::from_bytes(&std::fs::read(&a[1]).unwrap()).unwrap();
    let mut proof = std::fs::read(&a[2]).unwrap();
    let p = mprove::wire::PublicJson::from_json(&std::fs::read_to_string(&a[3]).unwrap()).unwrap();
    assert_eq!(p.program_hex, mprove::audit::hex(&vk.program_sha256));
    let seed = mprove::audit::decode_hex64(&p.input_hex).unwrap();
    let output = mprove::audit::decode_hex(&p.output_hex).unwrap();
    match mprove::c3::verify_c3(&vk, &seed, &output, &proof) {
        Ok(()) => println!("ANCESTRAL_C3_API_ACCEPTED"),
        Err(e) => panic!("honest artifact rejected: {e}"),
    }
    let last = proof.len()-1;
    proof[last] ^= 1;
    match mprove::c3::verify_c3(&vk, &seed, &output, &proof) {
        Ok(()) => panic!("tampered artifact accepted"),
        Err(e) => println!("ANCESTRAL_C3_API_TAMPER_REJECTED: {e}"),
    }
}
