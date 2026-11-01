//! Diagnostic only: observes the exact production micro-execution and padding.
fn main() {
    let a: Vec<_> = std::env::args().collect();
    assert_eq!(a.len(), 4, "trace ELF INPUT CYCLES");
    let program = mvm::elf::load(&std::fs::read(&a[1]).unwrap()).unwrap();
    let expansion = mvm::virt::expand(&program).unwrap();
    let seed: [u8; 32] = std::fs::read(&a[2]).unwrap().try_into().unwrap();
    let requested: u64 = a[3].parse().unwrap();
    let (rows, output) = mprove::protocol3::run_guest_with_end(
        &program, &expansion, seed, requested).unwrap();
    let first_halt = rows.iter().position(|r| r.halted).unwrap();
    let halted = rows.iter().filter(|r| r.halted).count();
    let retired = rows[first_halt].retired;
    let hex: String = output.iter().map(|b| format!("{b:02x}")).collect();
    println!("{{\"requested_cycles\":{requested},\"T\":{},\"log_t\":{},\"retired\":{retired},\"active_rows\":{first_halt},\"halted_rows\":{halted},\"active_fraction\":{},\"output_hex\":\"{hex}\",\"a_rom\":{}}}",
        rows.len(), rows.len().trailing_zeros(), first_halt as f64 / rows.len() as f64, expansion.a_rom);
    assert_eq!(first_halt + halted, rows.len());
    assert!(u64::from(retired) <= requested);
    assert_eq!(rows.len(), requested as usize, "wrong committed trace bucket");
    assert!(first_halt > rows.len() / 2, "short halted substitute");
}
