//! c3-e2e — first end-to-end Construction 3 measurement (core lead).
//! Now unblocked by the pcs F256 landing: prove_c3 + verify_c3 on real
//! guests. Reports wall times and artifact sizes. Library-level (the CLIs
//! ship audit until the flip; engine::C3_PROVE_READY stays false).

use std::time::Instant;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: c3-e2e <elf> [budget]");
        std::process::exit(2);
    }
    let bytes = std::fs::read(&args[1]).expect("elf");
    let budget: u64 = args
        .get(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(1 << 13);
    let input = [0u8; 32];
    let prog = mvm::elf::load(&bytes).expect("load");

    let t0 = Instant::now();
    let p = mprove::c3::prove_c3(&prog, &input, budget).expect("prove_c3");
    let t1 = Instant::now();
    let wire = mprove::c3::c3_to_bytes(&p);
    let vk = {
        let pp = mprove::preprocess::preprocess(&prog).expect("preprocess");
        pp.vk
    };
    let t2 = Instant::now();
    mprove::c3::verify_c3(&vk, &input, &p.output, &wire).expect("verify_c3");
    let t3 = Instant::now();

    // Tamper check: one flipped byte must reject.
    let mut bad = wire.clone();
    let mid = bad.len() / 2;
    bad[mid] ^= 1;
    let tamper_ok = mprove::c3::verify_c3(&vk, &input, &p.output, &bad).is_err();

    println!(
        "c3-e2e\t{}\tlog2_T={}\tprove_ms={}\tverify_ms={}\tproof_bytes={}\tvk_bytes={}\ttamper_rejects={}",
        args[1],
        p.log2_t,
        (t1 - t0).as_millis(),
        (t3 - t2).as_millis(),
        wire.len(),
        vk.to_bytes().len(),
        tamper_ok
    );
    eprintln!(
        "(preprocess-for-vk ms: {})",
        (t2 - t1).as_millis()
    );
}
