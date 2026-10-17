// normalize: rewrite a rustc/lld riscv64imac ELF into a clean uncompressed
// RV64I ELF per the guest execution ABI. Usage: normalize IN.elf OUT.elf

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!("usage: normalize <in.elf> <out.elf>");
        return ExitCode::from(2);
    }
    let input = match std::fs::read(&args[1]) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("normalize: cannot read {}: {e}", args[1]);
            return ExitCode::from(2);
        }
    };
    match normalize::rewrite::normalize(&input) {
        Ok(out) => {
            if let Err(e) = std::fs::write(&args[2], &out) {
                eprintln!("normalize: cannot write {}: {e}", args[2]);
                return ExitCode::from(2);
            }
            let _ = normalize::elf::parse(&out).map_err(|e| {
                eprintln!("normalize: BUG: output failed to re-parse: {e}");
                std::process::exit(1);
            });
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("normalize: {}: {e}", args[1]);
            ExitCode::from(1)
        }
    }
}
