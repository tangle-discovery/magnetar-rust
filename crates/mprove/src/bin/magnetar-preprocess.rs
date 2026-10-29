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
            println!("magnetar-preprocess: FAIL: {e}");
            eprintln!("magnetar-preprocess: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(program: &str, vk_path: &str) -> Result<(), String> {
    let bytes = std::fs::read(program).map_err(|e| format!("read {program}: {e}"))?;
    let prog = mvm::elf::load(&bytes).map_err(|e| format!("program: {e}"))?;
    // STRICT RV64I (operator ruling 2026-10-18): reject any program whose
    // PF_X words are not all base RV64I, instead of keying/proving it.
    mprove::audit::strict_rv64i_gate(&prog)?;
    // Internal engine gate (mprove::engine): Construction 3 preprocess
    // commits ROM/RAM0 via Ligerito into the same 155-byte Vk; the audit
    // scheme emits the M1 Merkle vk. Flag surface unchanged either way.
    let vk = match mprove::engine::Scheme::active() {
        mprove::engine::Scheme::Construction3 => mprove::preprocess::preprocess(&prog)?.vk,
        mprove::engine::Scheme::Audit => mprove::audit::preprocess_vk(&prog),
    };
    if vk.to_bytes().len() >= 4096 {
        return Err("vk exceeds 4096 bytes".into());
    }
    std::fs::write(vk_path, vk.to_bytes()).map_err(|e| format!("write {vk_path}: {e}"))
}
