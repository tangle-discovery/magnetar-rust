//! verify-profile (core lead scratch): time each stage of verify_c3 to
//! find the per-T verify term. Not part of the product surface.
use std::time::Instant;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = args.get(1).map(|s| s.as_str()).unwrap_or("guests/fibonacci.elf");
    let budget: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(1 << 13);
    let bytes = std::fs::read(path).expect("elf");
    let input = [0u8; 32];
    let prog = mvm::elf::load(&bytes).unwrap();
    let t0 = Instant::now();
    let p = mprove::c3::prove_c3(&prog, &input, budget).expect("prove_c3");
    let wire = mprove::c3::c3_to_bytes(&p);
    let vk = mprove::preprocess::preprocess(&prog).unwrap().vk;
    eprintln!("prove_ms={}", t0.elapsed().as_millis());

    // Stage-by-stage verify timing: rebuild what verify_c3 does, timed.
    use mhash::transcript::Transcript;
    let a_rom = vk.log_rows_rom;
    let log_t = p.log2_t;
    let vs_proof = mprove::protocol3::vs_proof_from_bytes(&p.vs_section).unwrap();
    let mut ts = Transcript::new(mprove::c3::C3_TRANSCRIPT);
    let t1 = Instant::now();
    let claims = mprove::protocol3::verify_vs(a_rom, log_t, &input, &vs_proof, &mut ts).unwrap();
    let t2 = Instant::now();
    eprintln!(
        "verify_vs_ms={} (incl. build_dual_relation constraint rebuild)",
        (t2 - t1).as_millis()
    );
    let _ = claims;
    let t3 = Instant::now();
    mprove::c3::verify_c3(&vk, &input, &p.output, &wire).expect("full verify");
    let t4 = Instant::now();
    eprintln!("verify_c3_total_ms={}", (t4 - t3).as_millis());
}
