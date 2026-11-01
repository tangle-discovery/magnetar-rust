//! Read-only execution occupancy using the exact historical source API.
fn main() -> Result<(),String> {
    let a:Vec<String>=std::env::args().collect();
    let elf=std::fs::read(&a[1]).map_err(|e|e.to_string())?;
    let input:[u8;32]=std::fs::read(&a[2]).map_err(|e|e.to_string())?.try_into().map_err(|_|"seed32")?;
    let p=mvm::elf::load(&elf).map_err(|e|format!("{e:?}"))?;
    let x=mvm::virt::expand(&p).map_err(|e|format!("{e:?}"))?;
    let (r,out)=mprove::protocol3::run_guest_with_end(&p,&x,input,1048576)?;
    let h=r.iter().position(|r|r.halted).ok_or("no halt")?;
    let hex:String=out.iter().map(|b|format!("{b:02x}")).collect();
    println!("{{\"replayed_source\":\"8c23ae4c71cc275f7bd0620b6081d53868bf5dd5\",\"retired_rv64i\":{},\"padded_micro_rows\":{},\"first_halted_index\":{h},\"halted_rows\":{},\"output\":\"{hex}\"}}",r[h].retired,r.len(),r.iter().filter(|r|r.halted).count());
    Ok(())
}
