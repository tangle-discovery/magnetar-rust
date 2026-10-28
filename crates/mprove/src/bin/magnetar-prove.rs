//! magnetar-prove — produce proof.bin + public.json for (program, input, cycles).
//! Flag surface is binding (ARCHITECTURE.md §1):
//!   magnetar-prove --program P.elf --input seed.bin --cycles N --proof out.bin --public out.json
//! `--cycles N` is a FLOOR: if the guest has not halted by N cycles the
//! prover doubles the budget (up to 2^24) and proves at the halting power
//! of two; the proof header carries the actual length.

use std::process::ExitCode;

fn main() -> ExitCode {
    // [stdout visibility] A panic or error message that only reaches stderr
    // is DIAGNOSTIC WASTE for any harness that shows stdout (the rc17/rc18
    // check verdicts read "crashed, nonzero 1, no message" while the prover
    // HAD printed the exact fault to stderr). Mirror every failure line to
    // stdout so the next crash names itself in the check's own capture.
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let msg = format!("magnetar-prove: PANIC: {info}");
        println!("{msg}");
        eprintln!("{msg}");
        default_hook(info);
    }));
    // [scale-memory DIET#5] glibc's DYNAMIC mmap threshold ratchets toward
    // 32 MiB as the stage transients are freed, so every later <=32 MiB
    // allocation comes off the arena and freed churn stays resident for the
    // whole prove: RSS tracks the historical CONCURRENT peak of ALL stages
    // (~11 GiB dead-vs-live at fib e20), not live data. Pinning the
    // threshold makes >= threshold allocations mmap-backed: drop == munmap,
    // RSS ~= live. MAGNETAR_MMAP_KIB overrides (0 disables; default 1 MiB —
    // below it the sum-check's churny round tables stay on-arena). Pure
    // allocator policy: no value, byte, or ordering change.
    let mmap_kib = std::env::var("MAGNETAR_MMAP_KIB")
        .ok()
        .and_then(|s| s.parse::<i32>().ok())
        .unwrap_or(1024);
    if mmap_kib > 0 {
        unsafe {
            libc::mallopt(libc::M_MMAP_THRESHOLD, mmap_kib);
        }
    }
    let mut program: Option<String> = None;
    let mut input: Option<String> = None;
    let mut cycles: Option<u32> = None;
    let mut proof: Option<String> = None;
    let mut public: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--program" => program = args.next(),
            "--input" => input = args.next(),
            "--cycles" => match args.next().and_then(|s| s.parse::<u32>().ok()) {
                Some(n) => cycles = Some(n),
                None => {
                    eprintln!("magnetar-prove: --cycles needs an integer");
                    return ExitCode::from(2);
                }
            },
            "--proof" => proof = args.next(),
            "--public" => public = args.next(),
            other => {
                eprintln!("magnetar-prove: unknown flag {other}");
                eprintln!(
                    "usage: magnetar-prove --program P.elf --input seed.bin --cycles N \
                     --proof out.bin --public out.json"
                );
                return ExitCode::from(2);
            }
        }
    }
    let (program, input, cycles, proof, public) = match (program, input, cycles, proof, public) {
        (Some(a), Some(b), Some(c), Some(d), Some(e))
            if !a.is_empty() && !b.is_empty() && !d.is_empty() && !e.is_empty() =>
        {
            (a, b, c, d, e)
        }
        _ => {
            eprintln!(
                "usage: magnetar-prove --program P.elf --input seed.bin --cycles N \
                     --proof out.bin --public out.json"
            );
            return ExitCode::from(2);
        }
    };
    match run(&program, &input, cycles, &proof, &public) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            println!("magnetar-prove: FAIL: {e}");
            eprintln!("magnetar-prove: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(program: &str, input: &str, cycles: u32, proof: &str, public: &str) -> Result<(), String> {
    let prog = std::fs::read(program).map_err(|e| format!("read {program}: {e}"))?;
    let inp = std::fs::read(input).map_err(|e| format!("read {input}: {e}"))?;
    if inp.len() > 32 {
        return Err("input longer than 32 bytes".into());
    }
    if cycles == 0 {
        return Err("--cycles must be a positive integer".into());
    }
    let seed = mprove::audit::pad_input(&inp);
    match mprove::engine::Scheme::active() {
        mprove::engine::Scheme::Audit => {
            let out = mprove::audit::prove(&prog, &seed, cycles)?;
            // The prover re-verifies its own proof before emitting it: never ship an
            // artifact the jailed verifier would reject.
            mprove::audit::verify(&out.vk.to_bytes(), cycles, &out.proof, &out.public)
                .map_err(|e| format!("internal: self-check failed: {e}"))?;
            std::fs::write(proof, &out.proof).map_err(|e| format!("write {proof}: {e}"))?;
            std::fs::write(public, out.public.to_json() + "\n")
                .map_err(|e| format!("write {public}: {e}"))
        }
        mprove::engine::Scheme::Construction3 => {
            let elf = mvm::elf::load(&prog).map_err(|e| format!("load {program}: {e}"))?;
            let vk = mprove::preprocess::preprocess(&elf)?.vk;
            let p = mprove::c3::prove_c3(&elf, &seed, cycles as u64)?;
            let bytes = mprove::c3::c3_to_bytes(&p);
            // Same rule as the audit path: never ship an artifact the jailed
            // verifier would reject.
            mprove::c3::verify_c3(&vk, &seed, &p.output, &bytes)
                .map_err(|e| format!("internal: self-check failed: {e}"))?;
            let pj = mprove::wire::PublicJson {
                program_hex: mprove::audit::hex(&vk.program_sha256),
                input_hex: mprove::audit::hex(&seed),
                output_hex: mprove::audit::hex(&p.output),
            };
            std::fs::write(proof, &bytes).map_err(|e| format!("write {proof}: {e}"))?;
            std::fs::write(public, pj.to_json() + "\n").map_err(|e| format!("write {public}: {e}"))
        }
    }
}
