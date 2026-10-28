//! Allocation-bounded trace identity instrument, linked to each frozen build.
//! Does not construct constraints or modify the proving/verifying implementation.
fn main() {
    let a: Vec<String> = std::env::args().collect();
    assert_eq!(a.len(), 4, "trace ELF SEED_HEX REQUESTED_CYCLES");
    let prog = mvm::elf::load(&std::fs::read(&a[1]).unwrap()).unwrap();
    let exp = mvm::virt::expand(&prog).unwrap();
    let seed = mprove::audit::decode_hex64(&a[2]).unwrap();
    let budget = a[3].parse::<u64>().unwrap();
    let (records, output) = mprove::protocol3::run_guest_with_end(&prog, &exp, seed, budget).unwrap();
    let first_halt = records.iter().position(|r| r.halted).unwrap();
    let retired = records[first_halt].retired;
    let padded = records.len();
    assert!(padded.is_power_of_two());
    println!("{{\"requested_cycles\":{budget},\"retired\":{retired},\"virtual_through_first_halted_record\":{},\"padded_trace\":{padded},\"log2_t\":{},\"a_rom\":{},\"output_hex\":\"{}\"}}", first_halt+1, padded.trailing_zeros(), exp.a_rom, mprove::audit::hex(&output));
}
