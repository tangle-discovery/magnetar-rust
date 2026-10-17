fn main() {
    let b = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../guests/pointer-chase.elf")).unwrap();
    let prog = mvm::elf::load(&b).unwrap();
    let t = mprove::preprocess::ram0_table(&prog);
    println!("pointer-chase ram0_table length = {} (non-pow2: {})", t.len(), t.len() & (t.len()-1) != 0);
    match mprove::preprocess::preprocess(&prog) {
        Ok(_) => println!("preprocess OK — finding NOT reproduced"),
        Err(e) => println!("Err: {e}"),
    }
}
