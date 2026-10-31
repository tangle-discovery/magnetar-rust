//! magnetar-prove — produce proof.bin + public.json for (program, input, cycles).
//! Flag surface is binding (ARCHITECTURE.md §1):
//!   magnetar-prove --program P.elf --input seed.bin --cycles N --proof out.bin --public out.json
//! `--cycles N` is an upper bound on retired ISA instructions, including
//! the halting ECALL. Virtual execution and halted padding may exceed N.

use std::process::ExitCode;

fn main() -> ExitCode {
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
    let elf = mvm::elf::load(&prog).map_err(|e| format!("load {program}: {e}"))?;
    // Use the shared architectural VM, not a second CLI interpreter. This
    // bounded preflight refuses a nonhalting/oversized execution before
    // preprocessing or proof construction, without allocating a trace.
    let (retired, expected_output) = match mvm::interp::run(&elf, seed, cycles as u64)
        .map_err(|e| format!("guest fault: {e}"))?
    {
        mvm::interp::RunEnd::Halted { cycles, output } => (cycles as u32, output),
        mvm::interp::RunEnd::NotHalted { .. } => {
            return Err(format!(
                "guest did not halt within --cycles {cycles} retired instructions"
            ));
        }
    };
    match mprove::engine::Scheme::active() {
        mprove::engine::Scheme::Audit => {
            // The legacy library takes a power-of-two trace floor. Keep
            // that internal shape separate from the public ISA ceiling.
            let trace_budget = retired
                .checked_next_power_of_two()
                .ok_or("retired count exceeds the supported trace length")?;
            let out = mprove::audit::prove(&prog, &seed, trace_budget)?;
            // The prover re-verifies its own proof before emitting it: never ship an
            // artifact the jailed verifier would reject.
            mprove::audit::verify(&out.vk.to_bytes(), trace_budget, &out.proof, &out.public)
                .map_err(|e| format!("internal: self-check failed: {e}"))?;
            let (_, _, proved_retired) = mprove::wire::ProofReader::new(&out.proof)
                .map_err(|e| format!("internal: proof header: {e}"))?;
            if proved_retired > cycles
                || proved_retired != retired
                || out.public.output_hex != mprove::audit::hex(&expected_output)
            {
                return Err("internal: proof disagrees with bounded ISA preflight".into());
            }
            std::fs::write(proof, &out.proof).map_err(|e| format!("write {proof}: {e}"))?;
            std::fs::write(public, out.public.to_json() + "\n")
                .map_err(|e| format!("write {public}: {e}"))
        }
        mprove::engine::Scheme::Construction3 => {
            let vk = mprove::preprocess::preprocess(&elf)?.vk;
            // The core adapts its virtual/padded trace independently of N.
            // Starting at the actual retired count also avoids allocating
            // a large padding budget when the caller supplies a loose N.
            let p = mprove::c3::prove_c3(&elf, &seed, retired as u64)?;
            if p.retired > cycles || p.retired != retired || p.output != expected_output {
                return Err("internal: proof disagrees with bounded ISA preflight".into());
            }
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
