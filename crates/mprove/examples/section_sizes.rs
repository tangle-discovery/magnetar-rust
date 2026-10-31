//! section-sizes (core-3): decompose the c3 proof bytes per section at the
//! battery shapes. Scratch measurement, not product surface.
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = args
        .get(1)
        .map(|s| s.as_str())
        .unwrap_or("guests/fibonacci.elf");
    let budget: u64 = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(1 << 13);
    let bytes = std::fs::read(path).expect("elf");
    let input = [0u8; 32];
    let prog = mvm::elf::load(&bytes).unwrap();
    let p = mprove::c3::prove_c3(&prog, &input, budget).expect("prove");
    let wire = mprove::c3::c3_to_bytes(&p);
    let total = wire.len();
    let sections = [
        ("vs", p.vs_section.len()),
        ("registers", p.regs_section.len()),
        ("ram", p.ram_section.len()),
        ("tape", p.tape_section.len()),
        ("scan", p.scan_section.len()),
        ("state", p.state_section.len()),
        ("shift", p.shift_section.len()),
        ("store", p.store_section.len()),
        ("shout", p.shout_section.len()),
        ("mosaic", p.mosaic_section.len()),
    ];
    let payload_bytes: usize = sections.iter().map(|(_, size)| size).sum();
    assert_eq!(total, 16 + 4 * sections.len() + payload_bytes);
    println!(
        "sections\t{}\tlog2_T={}\ttotal={}\theader=16\tsection_frames={}",
        path, p.log2_t, total, 4 * sections.len()
    );
    for (name, size) in sections {
        println!("section\t{name}\tbytes={size}");
    }
}
