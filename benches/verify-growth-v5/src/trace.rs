//! Trace occupancy diagnostic through existing public execution APIs.
fn main() {
    let a: Vec<String> = std::env::args().collect();
    assert_eq!(a.len(), 4);
    let elf = std::fs::read(&a[1]).unwrap();
    let input: [u8; 32] = std::fs::read(&a[2]).unwrap().try_into().unwrap();
    let budget: u64 = a[3].parse().unwrap();
    let p = mvm::elf::load(&elf).unwrap();
    let exp = mvm::virt::expand(&p).unwrap();
    let (rows, output) = mprove::protocol3::run_guest_with_end(&p, &exp, input, budget).unwrap();
    let active = rows.iter().take_while(|r| !r.halted).count();
    let halted = rows.iter().filter(|r| r.halted).count();
    let retired = rows.last().unwrap().retired;
    assert!(rows[active..]
        .iter()
        .all(|r| r.halted && r.retired == retired));
    println!("{{\"requested_cycles\":{budget},\"T\":{},\"retired\":{retired},\"active_micro_rows\":{active},\"halted_rows\":{halted},\"occupancy\":{},\"a_rom\":{},\"output\":\"{}\"}}",
        rows.len(), active as f64 / rows.len() as f64, exp.a_rom,
        output.iter().map(|b| format!("{b:02x}")).collect::<String>());
}
