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
    let prog = mvm::elf::load(&bytes).map_err(|e| format!("program: {e}"))?;
    let vk = mprove::audit::preprocess_vk(&prog);
    if vk.to_bytes().len() >= 4096 {
        return Err("vk exceeds 4096 bytes".into());
    }
    std::fs::write(vk_path, vk.to_bytes()).map_err(|e| format!("write {vk_path}: {e}"))
}
