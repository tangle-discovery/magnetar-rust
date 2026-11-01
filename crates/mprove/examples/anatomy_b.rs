//! Read-only trace and commitment geometry using the canonical implementation.
//! This example neither produces nor alters a proof.
fn main() {
    if let Err(error) = run() {
        eprintln!("anatomy geometry: {error}");
        std::process::exit(1);
    }
}
fn run() -> Result<(), String> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() != 4 { return Err("usage: anatomy_geometry ELF INPUT CYCLES".into()); }
    let bytes = std::fs::read(&args[1]).map_err(|e| e.to_string())?;
    let input = std::fs::read(&args[2]).map_err(|e| e.to_string())?;
    let seed: [u8;32] = input.try_into().map_err(|_| "input must be32bytes")?;
    let budget: u64 = args[3].parse().map_err(|e| format!("{e}"))?;
    let prog = mvm::elf::load(&bytes).map_err(|e| format!("{e:?}"))?;
    let exp = mvm::virt::expand(&prog).map_err(|e| format!("{e:?}"))?;
    let (records, output) = mprove::protocol3::run_guest_with_end(&prog, &exp, seed, budget)?;
    let first_halt = records.iter().position(|r| r.halted).ok_or("no halt")?;
    let retired = records[first_halt].retired;
    let log_t = records.len().trailing_zeros();
    println!("TRACE padded_rows={} active_micro_rows={} halted_rows={} retired_rv64i={} log_t={} a_rom={} output_hex={}",
        records.len(), first_halt, records.iter().filter(|r|r.halted).count(), retired,
        log_t, exp.a_rom, output.iter().map(|b|format!("{b:02x}")).collect::<String>());
    if records.len() != budget as usize || first_halt <= records.len()/2 {
        return Err("trace fails the true target bucket: active rows must exceed half".into());
    }
    drop(records);
    let layout = marith::layout::Layout::new(exp.a_rom, 30, log_t);
    let subs = layout.seg_subcubes();
    println!("SEGMENTS committed_subcubes={} uncommitted_virtual_subcubes=0 witness_columns={}",
        subs.len(), layout.total_cols());
    for sub in &subs {
        println!("SEGMENT code={} start={} log_columns={} committed=true", sub.id.unwrap().code(), sub.start, sub.log_len);
    }
    let extras = mprove::c3::stage_extra_lens(log_t,
        output.len().max(1).next_power_of_two().trailing_zeros(), exp.a_rom);
    let (ml, codes, l) = mprove::pcs::mosaic_layout_for(exp.a_rom, log_t, &extras)?;
    let component_bits: u128 = (0..ml.n_components()).map(|i|1u128 << ml.log_len(i)).sum();
    println!("MOSAIC log_bits={} total_bits={} packed_F128={} components={} component_bits={} direct_subcubes={} auxiliaries={} params={:?}",
        l, 1u128<<l, 1u128<<(l-mpcs::ringswitch::PACK_VARS), ml.n_components(),
        component_bits, subs.len(), extras.len(),
        mpcs::params::params_for_log_len((l-mpcs::ringswitch::PACK_VARS) as u32));
    for (i, code) in codes.iter().enumerate() {
        println!("COMPONENT index={} code={} log_bits={} suffix_len={} suffix={}",
            i, code, ml.log_len(i), ml.suffix_len(i), ml.suffix(i));
    }
    println!("GEOMETRY_TRUE_BUCKET_OK");
    Ok(())
}
