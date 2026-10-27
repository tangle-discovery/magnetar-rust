// Read-only diagnostic, linked to the exact release mvm library.
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let elf = std::fs::read(&args[1]).unwrap();
    let seed_bytes = std::fs::read(&args[2]).unwrap();
    let seed: [u8; 32] = seed_bytes.try_into().unwrap();
    let budget: u64 = args[3].parse().unwrap();
    let prog = mvm::elf::load(&elf).unwrap();
    let exp = mvm::virt::expand(&prog).unwrap();
    let mut records = 0u64;
    let mut first_halted = None;
    let end = mvm::micro::run_micro_with(&prog, &exp, seed, budget, &mut |r| {
        if r.halted && first_halted.is_none() { first_halted = Some(records); }
        records += 1;
    }).unwrap();
    match end {
        mvm::micro::MicroEnd::Halted { retired, output, .. } => {
            let index = first_halted.expect("budget must include first halted record");
            println!("{{\"retired\":{retired},\"virtual_transition_cycles\":{index},\"virtual_rows_through_first_halt\":{},\"padded_T\":{},\"sampled_records\":{records},\"output_bytes\":{}}}", index+1, (index+1).next_power_of_two().max(8), output.len());
        }
        _ => panic!("did not halt within diagnostic budget"),
    }
}
