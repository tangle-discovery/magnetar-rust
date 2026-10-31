//! Benchmark-only observer linked to the exact built mvm library.
//! Reports real retired, first halted virtual record and actual C3 padding.
//! Does not change guest, engine, protocol, or cryptographic interfaces.
fn main() {
    let args: Vec<String> = std::env::args().collect();
    assert_eq!(args.len(), 4, "trace-count ELF SEED_HEX BUDGET");
    let bytes = std::fs::read(&args[1]).unwrap();
    let prog = mvm::elf::load(&bytes).unwrap();
    let exp = mvm::virt::expand(&prog).unwrap();
    assert_eq!(args[2].len(), 64);
    let mut seed = [0u8; 32];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = u8::from_str_radix(&args[2][2 * i..2 * i + 2], 16).unwrap();
    }
    let mut budget: u64 = args[3].parse().unwrap();
    loop {
        let mut records = 0u64;
        let mut first_halt = None;
        let end = mvm::micro::run_micro_with(&prog, &exp, seed, budget, &mut |r| {
            records += 1;
            if r.halted && first_halt.is_none() {
                first_halt = Some(records);
            }
        }).unwrap();
        if let mvm::micro::MicroEnd::Halted { retired, output, .. } = end {
            if let Some(v) = first_halt {
                let padded = v.next_power_of_two().max(8);
                if padded <= records {
                    let output_hex: String = output.iter().map(|b| format!("{b:02x}")).collect();
                    println!("{{\"retired\":{retired},\"virtual_first_halted_record\":{v},\"padded_virtual_cycles\":{padded},\"budget\":{budget},\"output_hex\":\"{output_hex}\"}}");
                    return;
                }
            }
        }
        assert!(budget < (1 << 24), "guest did not halt in supported envelope");
        budget = (budget * 2).min(1 << 24);
    }
}
