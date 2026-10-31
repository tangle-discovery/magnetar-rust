//! Independent native/micro differential boundary scenarios; no proof mocks.
use mvm::{elf, interp, micro, virt};
fn main() {
    let args: Vec<_> = std::env::args().collect();
    let root = std::path::PathBuf::from(args.get(1).expect("repository"));
    let mut input = [0u8; 32];
    if let Some(seed) = args.get(2) {
        assert_eq!(seed.len(), 64);
        for (i, byte) in input.iter_mut().enumerate() { *byte = u8::from_str_radix(&seed[2*i..2*i+2],16).unwrap(); }
    }
    println!("input_hex={}", input.iter().map(|b| format!("{b:02x}")).collect::<String>());
    for name in ["fibonacci", "keccak-f1600", "sha256-merkle-path"] {
        let bytes = std::fs::read(root.join(format!("guests/{name}.elf"))).unwrap();
        let prog = elf::load(&bytes).unwrap();
        let exp = virt::expand(&prog).unwrap();
        let full = interp::run(&prog, input, 1 << 24).unwrap();
        assert!(matches!(full, interp::RunEnd::Halted { .. }));
        let n = full.cycles() as u32;
        for budget in [1, 3, 7, n-1, n, n+1, 4096, 4097] {
            let native = interp::run(&prog, input, budget as u64).unwrap();
            let (records, end) = micro::run_native_budget_from(&prog, &exp, input, budget, exp.entry_micro_pc).unwrap();
            let (retired, output, halted) = match end {
                micro::MicroEnd::Halted { retired, output, .. } => (retired, output, true),
                micro::MicroEnd::NotHalted { retired, output, .. } => (retired, output, false),
            };
            assert_eq!(native.cycles(), retired as u64);
            assert_eq!(native.output(), output);
            assert_eq!(matches!(native, interp::RunEnd::Halted { .. }), halted);
            assert!(records.last().unwrap().row.retire);
            assert_eq!(records.last().unwrap().next_halted, halted);
            println!("guest={name} requested={budget} retired={retired} virtual_rows={} halted={halted} output_bytes={}", records.len(), output.len());
        }
    }
    println!("STRICT_NATIVE_BUDGET_PASS");
}
