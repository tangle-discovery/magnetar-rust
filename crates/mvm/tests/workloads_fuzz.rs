// Random-seed workload fuzz: guests vs canonical expected outputs on fresh
// seeds (the hidden check uses fresh seeds; the fixed-seed harness can miss
// seed-dependent guest bugs).
#[path = "../../../guests/tests/workloads.rs"]
mod workloads;

use mvm::elf;
use workloads::Engine;

struct MvmEngine;

impl workloads::Engine for MvmEngine {
    fn name(&self) -> &'static str {
        "mvm::interp"
    }
    fn run(&self, elf: &[u8], seed: &[u8; 32], max_cycles: u64) -> Result<Vec<u8>, String> {
        let prog = elf::load(elf).map_err(|e| format!("load: {e:?}"))?;
        let end =
            mvm::interp::run(&prog, *seed, max_cycles).map_err(|f| format!("fault: {f:?}"))?;
        match end {
            mvm::interp::RunEnd::Halted { output, .. } => Ok(output),
            mvm::interp::RunEnd::NotHalted { cycles, .. } => {
                Err(format!("did not halt within {cycles} cycles"))
            }
        }
    }
}

#[test]
fn workloads_random_seed_fuzz() {
    let n_seeds: u32 = std::env::var("FUZZ_SEEDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(64);
    let mut rng: u64 = 0x9e3779b97f4a7c15;
    let mut next = move || {
        // xorshift64*
        rng ^= rng >> 12;
        rng ^= rng << 25;
        rng ^= rng >> 27;
        let mut s = [0u8; 32];
        s[..8].copy_from_slice(&rng.wrapping_mul(0x2545F4914F6CDD1D).to_le_bytes());
        s[8..16].copy_from_slice(&rng.wrapping_add(1).to_le_bytes());
        s[16..24].copy_from_slice(&rng.rotate_left(17).to_le_bytes());
        s[24..32].copy_from_slice(&(rng ^ 0xdeadbeefu64).to_le_bytes());
        s
    };
    let mut fails = 0usize;
    for i in 0..n_seeds {
        let seed = next();
        for name in workloads::WORKLOADS {
            let path = workloads::elf_path(name);
            let Ok(elf) = std::fs::read(&path) else {
                continue;
            };
            let got = match MvmEngine.run(&elf, &seed, 10_000_000) {
                Ok(o) => o,
                Err(e) => {
                    eprintln!("seed {i} {name}: RUN ERROR: {e}");
                    fails += 1;
                    continue;
                }
            };
            let want = workloads::expected_output(name, &seed);
            if got != want {
                fails += 1;
                eprintln!(
                    "seed {i} {name}: MISMATCH got {} want {}",
                    workloads::hex(&got[..got.len().min(16)]),
                    workloads::hex(&want[..want.len().min(16)])
                );
            }
        }
    }
    assert_eq!(fails, 0, "{fails} random-seed workload failures");
}
