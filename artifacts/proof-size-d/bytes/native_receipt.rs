//! Read-only protocol geometry and execution occupancy diagnostic.
fn main() -> Result<(), String> {
    let a: Vec<String> = std::env::args().collect();
    if a.get(1).map(String::as_str) == Some("params") {
        for n in 6..=36 {
            let p = mpcs::params::params_for_log_len(n);
            let dims = p.dims.iter().map(|(m,v)|format!("[{m},{v}]")).collect::<Vec<_>>().join(",");
            println!("{{\"n\":{n},\"queries\":{},\"log_inv_rate\":{},\"dims\":[{dims}]}}",p.queries,p.log_inv_rate);
        }
        return Ok(());
    }
    if a.len() != 4 { return Err("usage: native_receipt ELF SEED32 REQUESTED_CYCLES | params".into()); }
    let elf = std::fs::read(&a[1]).map_err(|e|e.to_string())?;
    let seed: [u8;32] = std::fs::read(&a[2]).map_err(|e|e.to_string())?.try_into().map_err(|_|"seed must be 32 bytes")?;
    let cycles: u64 = a[3].parse().map_err(|_|"cycles must be integer")?;
    let p = mvm::elf::load(&elf).map_err(|e|format!("{e:?}"))?;
    let x = mvm::virt::expand(&p).map_err(|e|format!("{e:?}"))?;
    let (r,out) = mprove::protocol3::run_guest_with_end(&p,&x,seed,cycles)?;
    let h = r.iter().position(|r|r.halted).ok_or("guest did not halt")?;
    let retired = r[h].retired;
    let hex: String = out.iter().map(|b|format!("{b:02x}")).collect();
    let lt = r.len().trailing_zeros();
    let extra = mprove::c3::stage_extra_lens(lt,out.len().max(1).next_power_of_two().trailing_zeros(),x.a_rom);
    let (layout,_,_) = mprove::pcs::mosaic_layout_for(x.a_rom,lt,&extra)?;
    println!("{{\"requested_cycles\":{cycles},\"retired_rv64i\":{retired},\"padded_micro_rows\":{},\"first_halted_index\":{h},\"halted_rows\":{},\"a_rom\":{},\"mosaic_log_bits\":{},\"output\":\"{hex}\"}}",r.len(),r.iter().filter(|r|r.halted).count(),x.a_rom,layout.l());
    Ok(())
}
