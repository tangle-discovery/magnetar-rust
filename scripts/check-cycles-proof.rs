//! Exact-budget proof scenarios against real native execution and verification.
use mprove::c3;
use mvm::{elf, interp};
fn main() {
    let root = std::path::PathBuf::from(std::env::args().nth(1).expect("repository"));
    let bytes = std::fs::read(root.join("guests/fibonacci.elf")).unwrap();
    let prog = elf::load(&bytes).unwrap();
    let input = [0u8; 32];
    let vk = mprove::preprocess::preprocess(&prog).unwrap().vk;
    for budget in [1, 3, 7, 64, 107, 108, 109, 4096, 4097] {
        let native = interp::run(&prog, input, budget).unwrap();
        let t = std::time::Instant::now();
        let p = c3::prove_c3(&prog, &input, budget).unwrap();
        let bytes = c3::c3_to_bytes(&p);
        assert_eq!(p.retired as u64, native.cycles());
        assert_eq!(p.output, native.output());
        assert_eq!(p.halted, matches!(native, interp::RunEnd::Halted{..}));
        c3::verify_c3_for_cycles(&vk, &input, &p.output, &bytes, budget as u32).unwrap();
        for wrong in [0, budget as u32 - 1, budget as u32 + 1] {
            assert!(c3::verify_c3_for_cycles(&vk, &input, &p.output, &bytes, wrong).is_err());
        }
        // Rewriting metadata to match another requested budget must still fail.
        let mut changed = c3::c3_from_bytes(&bytes).unwrap();
        changed.requested_cycles += 1;
        if !changed.halted { changed.retired += 1; }
        assert!(c3::verify_c3_for_cycles(&vk, &input, &p.output,
            &c3::c3_to_bytes(&changed), changed.requested_cycles).is_err());
        let mut changed = c3::c3_from_bytes(&bytes).unwrap();
        changed.halted = !changed.halted;
        assert!(c3::verify_c3(&vk, &input, &p.output, &c3::c3_to_bytes(&changed)).is_err());
        let mut changed = c3::c3_from_bytes(&bytes).unwrap();
        changed.active_rows = changed.active_rows.saturating_sub(1);
        assert!(c3::verify_c3(&vk, &input, &p.output, &c3::c3_to_bytes(&changed)).is_err());
        println!("budget={budget} retired={} active_rows={} padded={} halted={} proof_bytes={} elapsed_ms={:.2} honest=ACCEPT wrong_budget=REJECT metadata=REJECT",
            p.retired, p.active_rows, 1u64 << p.log2_t, p.halted, bytes.len(), t.elapsed().as_secs_f64()*1000.);
    }
    println!("STRICT_C3_BUDGET_PASS");
}
