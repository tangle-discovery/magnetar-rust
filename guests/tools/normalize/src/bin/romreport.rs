// romreport: expansion facts for a guest ELF — the numbers that size the
// prover (a_rom, expansion rows, X/data segment shapes, retired at halt).
// Usage: romreport <guest.elf> [seed-hex-64]

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: romreport <guest.elf> [seed-hex-64]");
        return ExitCode::from(2);
    }
    let bytes = std::fs::read(&args[1]).unwrap_or_else(|e| {
        eprintln!("romreport: cannot read {}: {e}", args[1]);
        std::process::exit(2);
    });
    let prog = match mvm::elf::load(&bytes) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("romreport: {}: {e}", args[1]);
            return ExitCode::from(1);
        }
    };
    let mut seed = [0u8; 32];
    if args.len() >= 3 {
        let h = args[2].strip_prefix("0x").unwrap_or(&args[2]);
        if h.len() != 64 {
            eprintln!("romreport: seed must be 64 hex chars");
            return ExitCode::from(2);
        }
        for (k, chunk) in h.as_bytes().chunks(2).enumerate() {
            let hi = (chunk[0] as char).to_digit(16).unwrap_or(0);
            let lo = (chunk[1] as char).to_digit(16).unwrap_or(0);
            seed[k] = ((hi << 4) | lo) as u8;
        }
    }
    let exp = match mvm::virt::expand(&prog) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("romreport: expand {}: {e}", args[1]);
            return ExitCode::from(1);
        }
    };
    let retired = match mvm::interp::run(&prog, seed, 20_000_000) {
        Ok(mvm::interp::RunEnd::Halted { cycles, .. }) => cycles as u64,
        _ => u64::MAX,
    };
    println!(
        "elf={}\ta_rom={}\trows={}\thalt_pc={}\tretired={}\txsegs={}\tdsegs={}",
        args[1],
        exp.a_rom,
        exp.row_count,
        exp.halt_micro_pc(),
        retired,
        prog.xsegs.len(),
        prog.dsegs.len(),
    );
    ExitCode::SUCCESS
}
