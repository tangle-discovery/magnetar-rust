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
    if records.len() != budget as usize || first_halt <= records.len() / 2 {
        return Err("trace is not a full-length active target bucket".into());
    }
    Ok(())
}
