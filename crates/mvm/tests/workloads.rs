// Workload conformance for the 15 magnetar guests under mvm's own
// loader+interpreter, against the canonical independent spec in
// guests/tests/workloads.rs (shared via #[path]; written once there).
// This file is owned by vm-guests: it adds a test target only and does not
// modify mvm library code.

#[path = "../../../guests/tests/workloads.rs"]
mod workloads;

use mvm::elf;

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
fn workloads_via_mvm() {
    workloads::run_all(&MvmEngine, 10_000_000);
}

/// Per-workload cycle counts on mvm (recorded for the status page).
#[test]
fn workload_cycle_counts_mvm() {
    let seeds = workloads::test_seeds();
    let (_, seed) = &seeds[0];
    for name in workloads::WORKLOADS {
        let path = workloads::elf_path(name);
        let elf = match std::fs::read(&path) {
            Ok(b) => b,
            Err(_) => {
                eprintln!("cycles {name}: ELF missing ({}), skipped", path.display());
                continue;
            }
        };
        let prog = elf::load(&elf).expect("load");
        match mvm::interp::run(&prog, *seed, 10_000_000) {
            Ok(end) => eprintln!("cycles {name}: {}", end.cycles()),
            Err(f) => panic!("{name}: {f:?}"),
        }
    }
}
