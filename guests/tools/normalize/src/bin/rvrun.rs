// rvrun: run a normalized guest ELF under the reference interpreter.
// Usage: rvrun <guest.elf> [seed-hex-64] [--cycles N]
// Prints the public output as lowercase hex and the cycle count to stderr.

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        eprintln!("usage: rvrun <guest.elf> [seed-hex-64] [--cycles N]");
        return ExitCode::from(2);
    }
    let elf = std::fs::read(&args[1]).unwrap_or_else(|e| {
        eprintln!("rvrun: cannot read {}: {e}", args[1]);
        std::process::exit(2);
    });
    let mut seed = [0u8; 32];
    let mut max_cycles: u64 = 20_000_000;
    let mut i = 2;
    while i < args.len() {
        match args[i].as_str() {
            "--cycles" => {
                i += 1;
                max_cycles = args.get(i).and_then(|s| s.parse().ok()).filter(|&n| n > 0).unwrap_or_else(|| {
                    eprintln!("rvrun: bad --cycles value");
                    std::process::exit(2);
                });
            }
            s => {
                let h = s.strip_prefix("0x").unwrap_or(s);
                if h.len() != 64 {
                    eprintln!("rvrun: seed must be 64 hex chars");
                    return ExitCode::from(2);
                }
                for (k, chunk) in h.as_bytes().chunks(2).enumerate() {
                    let hi = (chunk[0] as char).to_digit(16);
                    let lo = (chunk[1] as char).to_digit(16);
                    seed[k] = ((hi.unwrap_or(0) << 4) | lo.unwrap_or(0)) as u8;
                }
            }
        }
        i += 1;
    }
    match normalize::interp::run(&elf, &seed, max_cycles) {
        Ok(out) => {
            let hex: String = out.output.iter().map(|b| format!("{b:02x}")).collect();
            println!("{hex}");
            eprintln!("requested: {max_cycles}; cycles: {}; halted: {}", out.cycles, out.halted);
            ExitCode::SUCCESS
        }
        Err(f) => {
            eprintln!("rvrun: {f}");
            ExitCode::from(1)
        }
    }
}
