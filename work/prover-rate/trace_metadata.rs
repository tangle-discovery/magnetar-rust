//! Read-only trace binding helper; compiled against the exact release libraries.
fn main() {
    let argv: Vec<String> = std::env::args().collect();
    assert_eq!(argv.len(), 4, "trace_metadata ELF seed.bin requested_cycles");
    let elf_bytes = std::fs::read(&argv[1]).unwrap();
    let seed_bytes = std::fs::read(&argv[2]).unwrap();
    let seed: [u8; 32] = seed_bytes.try_into().unwrap();
    let budget: u64 = argv[3].parse().unwrap();
    let program = mvm::elf::load(&elf_bytes).unwrap();
    let expanded = mvm::virt::expand(&program).unwrap();
    let (records, output) = mprove::protocol3::run_guest_with_end(
        &program, &expanded, seed, budget,
    ).unwrap();
    let first = records.iter().position(|row| row.halted).unwrap();
    let retired = records[first].retired;
    let output_hex: String = output.iter().map(|b| format!("{b:02x}")).collect();
    println!("{{\"requested_cycles\":{budget},\"retired_rv64i\":{retired},\"first_halted_record_index\":{first},\"rows_through_first_halted_record\":{},\"padded_virtual_rows\":{},\"log2_padded\":{},\"output_hex\":\"{output_hex}\"}}",
        first + 1, records.len(), records.len().trailing_zeros());
}
