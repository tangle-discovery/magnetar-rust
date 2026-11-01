//! Source-bound execution receipt, not a proof or soundness claim.
use std::process::ExitCode;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("trace receipt: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), String> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() != 4 {
        return Err("usage: trace_receipt_j ELF INPUT CYCLES".into());
    }
    let bytes = std::fs::read(&args[1]).map_err(|e| e.to_string())?;
    let input = std::fs::read(&args[2]).map_err(|e| e.to_string())?;
    let budget: u64 = args[3].parse().map_err(|e| format!("{e}"))?;
    if input.len() != 32 {
        return Err("expected 32 input bytes".into());
    }
    let seed: [u8; 32] = input.try_into().unwrap();
    let prog = mvm::elf::load(&bytes).map_err(|e| format!("{e:?}"))?;
    let exp = mvm::virt::expand(&prog).map_err(|e| format!("{e:?}"))?;
    let (records, output) = mprove::protocol3::run_guest_with_end(&prog, &exp, seed, budget)?;
    let first_halt = records.iter().position(|r| r.halted).ok_or("no halt")?;
    let retired = records[first_halt].retired;
    let output_hex: String = output.iter().map(|b| format!("{b:02x}")).collect();
    println!("{{\"records\":{},\"log_t\":{},\"active_micro_rows\":{},\"first_halt_index\":{},\"halted_rows\":{},\"retired_rv64i\":{},\"active_fraction\":{},\"a_rom\":{},\"step_record_bytes\":{},\"output\":\"{}\"}}",
        records.len(), records.len().trailing_zeros(), first_halt, first_halt,
        records.iter().filter(|r| r.halted).count(), retired,
        first_halt as f64 / records.len() as f64, exp.a_rom,
        std::mem::size_of::<mvm::micro::StepRecord>(), output_hex);
    let log_t = records.len().trailing_zeros();
    let (dual, _, w_vars) = mprove::protocol3::build_dual_relation(exp.a_rom, log_t)?;
    for (name, rel) in [("binary", &dual.bin), ("field", &dual.fld)] {
        println!("REL {name} log_q={} log_m={} w_vars={} x_vars={} nnz_a={} nnz_b={} nnz_c={}",
            rel.log_q, rel.base.log_m, rel.base.w_vars, rel.base.x_vars,
            rel.base.a.entries.len(), rel.base.b.entries.len(), rel.base.c.entries.len());
    }
    println!("WITNESS rows={} columns={} bits={}", records.len(), w_vars,
        records.len() as u128 * w_vars as u128);
    let extras = mprove::c3::stage_extra_lens(log_t,
        output.len().max(1).next_power_of_two().trailing_zeros(), exp.a_rom);
    let (ml, codes, l) = mprove::pcs::mosaic_layout_for(exp.a_rom, log_t, &extras)?;
    let total_component_bits: u128 = (0..ml.n_components()).map(|i| 1u128 << ml.log_len(i)).sum();
    println!("MOSAIC log_bits={} bits={} packed_f128={} components={} component_bits={} params={:?}",
        l, 1u128 << l, 1u128 << (l - mpcs::ringswitch::PACK_VARS), ml.n_components(),
        total_component_bits, mpcs::params::params_for_log_len((l - mpcs::ringswitch::PACK_VARS) as u32));
    for (i, code) in codes.iter().enumerate() {
        println!("COMPONENT index={i} code={code} log_bits={}", ml.log_len(i));
    }
    if records.len() != budget as usize || first_halt <= records.len() / 2 {
        return Err("trace is not a full-length active target bucket".into());
    }
    Ok(())
}
