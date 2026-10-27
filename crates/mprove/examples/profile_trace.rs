//! Independent trace census, without running a prover or changing its binary.
//! Usage: profile_trace program.elf seed.bin requested_virtual_budget
fn main() {
    let args: Vec<String> = std::env::args().collect();
    assert_eq!(args.len(), 4);
    let elf = std::fs::read(&args[1]).unwrap();
    let prog = mvm::elf::load(&elf).unwrap();
    let input: [u8; 32] = std::fs::read(&args[2]).unwrap().try_into().expect("32-byte seed");
    let requested: u64 = args[3].parse().unwrap();
    let exp = mvm::virt::expand(&prog).unwrap();
    let (records, output) = mprove::protocol3::run_guest_with_end(&prog, &exp, input, requested).unwrap();
    let h = records.iter().position(|r| r.halted).expect("halt");
    println!("{{\"retired\":{},\"virtual_before_padding\":{},\"first_halted_row_inclusive\":{},\"padded\":{},\"requested_cycles\":{},\"output\":\"{}\"}}",
        records[h].retired, h, h+1, records.len(), requested, mprove::audit::hex(&output));
}
