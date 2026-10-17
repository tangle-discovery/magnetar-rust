// Workload conformance under the reference interpreter in this crate,
// against the canonical independent spec in guests/tests/workloads.rs.

#[path = "../../../tests/workloads.rs"]
mod workloads;

struct RefInterp;

impl workloads::Engine for RefInterp {
    fn name(&self) -> &'static str {
        "normalize::interp"
    }
    fn run(&self, elf: &[u8], seed: &[u8; 32], max_cycles: u64) -> Result<Vec<u8>, String> {
        match normalize::interp::run(elf, seed, max_cycles) {
            Ok(o) if o.halted => Ok(o.output),
            Ok(_) => Err("did not halt within budget".into()),
            Err(e) => Err(e.to_string()),
        }
    }
}

#[test]
fn workloads_via_reference_interpreter() {
    workloads::run_all(&RefInterp, 10_000_000);
}

/// Per-workload cycle counts on the reference interpreter (recorded for the
/// status page; generous budget so this measures, not gates).
#[test]
fn workload_cycle_counts() {
    let (_, seed) = workloads::test_seeds().remove(0);
    for name in workloads::WORKLOADS {
        let path = workloads::elf_path(name);
        let elf = match std::fs::read(&path) {
            Ok(b) => b,
            Err(_) => {
                eprintln!("cycles {name}: ELF missing ({}), skipped", path.display());
                continue;
            }
        };
        let out = normalize::interp::run(&elf, &seed, 10_000_000).unwrap();
        eprintln!("cycles {name}: {}", out.cycles);
    }
}
