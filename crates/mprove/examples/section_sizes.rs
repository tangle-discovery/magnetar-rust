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
    let vs = p.vs_section.len();
    let tape = p.tape_section.len();
    let shout = p.shout_section.len();
    let mos = p.mosaic_section.len();
    let head = total - vs - tape - shout - mos;
    println!(
        "sections\t{}\tlog2_T={}\ttotal={}\theader={}\tvs={}\ttape={}\tshout={}\tmosaic={}",
        path, p.log2_t, total, head, vs, tape, shout, mos
    );
}
