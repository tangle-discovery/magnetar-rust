//! Actual micro-trace occupancy; diagnostic request is not strict4096.
fn main() -> Result<(), String> {
    let a: Vec<_> = std::env::args().collect();
    if a.len() != 4 { return Err("usage: trace ELF SEED CYCLES".into()); }
    let elf = std::fs::read(&a[1]).map_err(|e| e.to_string())?;
    let seed: [u8;32] = std::fs::read(&a[2]).map_err(|e|e.to_string())?.try_into().map_err(|_| "seed size")?;
    let p = mvm::elf::load(&elf).map_err(|e|e.to_string())?;
    let exp = mvm::virt::expand(&p).map_err(|e|e.to_string())?;
    let (rows,out) = mprove::protocol3::run_guest_with_end(&p,&exp,seed,a[3].parse().map_err(|_|"budget")?)?;
    let first = rows.iter().position(|r| r.halted).ok_or("no halt")?;
    println!("{{\"retired\":{},\"micro_rows\":{},\"active_micro_rows\":{},\"halted_rows\":{},\"halted_fraction\":{},\"a_rom\":{},\"output\":\"{}\"}}",
        rows[first].retired,rows.len(),first,rows.iter().filter(|r|r.halted).count(),
        rows.iter().filter(|r|r.halted).count() as f64/rows.len() as f64,exp.a_rom,
        out.iter().map(|b|format!("{b:02x}")).collect::<String>());
    Ok(())
}
