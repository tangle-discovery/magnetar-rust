//! magnetar-preprocess — parse+validate the program, emit vk.bin.
//! Flag surface is binding (ARCHITECTURE.md §1):
//!   magnetar-preprocess --program P.elf --vk vk.bin

use std::process::ExitCode;

fn main() -> ExitCode {
    let mut program: Option<String> = None;
    let mut vk: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--program" => program = args.next(),
            "--vk" => vk = args.next(),
            other => {
                eprintln!("magnetar-preprocess: unknown flag {other}");
                eprintln!("usage: magnetar-preprocess --program P.elf --vk vk.bin");
                return ExitCode::from(2);
            }
        }
    }
    let (program, vk) = match (program, vk) {
        (Some(p), Some(v)) if !p.is_empty() && !v.is_empty() => (p, v),
        _ => {
            eprintln!("usage: magnetar-preprocess --program P.elf --vk vk.bin");
            return ExitCode::from(2);
        }
    };
    match run(&program, &vk) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("magnetar-preprocess: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(program: &str, vk_path: &str) -> Result<(), String> {
    let bytes = std::fs::read(program).map_err(|e| format!("read {program}: {e}"))?;
    if bytes.len() < 64 {
        return Err("not an ELF file".into());
    }
    // Full ELF64 validation + ROM/RAM0 commitments arrive with mvm/mpcs (M3).
    let _ = bytes;
    std::fs::write(vk_path, mprove::wire::Vk {
        security_bits: 120,
        flags: 0,
        program_sha256: [0; 32],
        cm_rom: [0; 32],
        log_rows_rom: 0,
        cols_rom: 0,
        cm_ram0: [0; 32],
        log_words_ram: 0,
        entry_micro_pc: 0,
        machine_config_hash: [0; 32],
    }.to_bytes())
    .map_err(|e| format!("write {vk_path}: {e}"))?;
    Err("preprocess not implemented before M3 (mvm/mpcs pending)".into())
}
