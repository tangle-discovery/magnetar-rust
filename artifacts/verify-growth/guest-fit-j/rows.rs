//! Count raw micro-execution separately from RV64I retirement and padding.
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let bytes = std::fs::read(&args[1]).unwrap();
    let prog = mvm::elf::load(&bytes).unwrap();
    let exp = mvm::virt::expand(&prog).unwrap();
    let input: [u8;32] = std::fs::read(&args[2]).unwrap().try_into().unwrap();
    let budget = args[3].parse().unwrap();
    let mut n = 0usize;
    let mut last_halted = false;
    let end = mvm::micro::run_micro_with_retired_budget_from(&prog, &exp, input,
        1 << 24, budget, exp.entry_micro_pc, &mut |r| {n += 1;last_halted = r.halted;}).unwrap();
    match end {
        mvm::micro::MicroEnd::Halted { retired, output, .. } => {
            let rows = n + usize::from(!last_halted);
            println!("{{\"retired\":{retired},\"virtual_rows\":{n},\"halt_marker_rows\":{},\"padded_rows\":{},\"output_hex\":\"{}\"}}",
                usize::from(!last_halted), rows.next_power_of_two().max(8),
                output.iter().map(|b| format!("{b:02x}")).collect::<String>());
        }
        other => panic!("guest did not halt: {other:?}"),
    }
}
