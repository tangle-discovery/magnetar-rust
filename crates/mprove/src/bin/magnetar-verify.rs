//! magnetar-verify — jailed verifier: sees only vk, proof, public json, cycles.
//! Flag surface is binding (ARCHITECTURE.md §1):
//!   magnetar-verify --vk vk.bin --cycles N --proof proof.bin --public public.json
//! The verifier NEVER reads the program.

use std::process::ExitCode;

fn main() -> ExitCode {
    let mut vk: Option<String> = None;
    let mut cycles: Option<u32> = None;
    let mut proof: Option<String> = None;
    let mut public: Option<String> = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--vk" => vk = args.next(),
            "--cycles" => match args.next().and_then(|s| s.parse::<u32>().ok()) {
                Some(n) => cycles = Some(n),
                None => {
                    eprintln!("magnetar-verify: --cycles needs an integer");
                    return ExitCode::from(2);
                }
            },
            "--proof" => proof = args.next(),
            "--public" => public = args.next(),
            other => {
                eprintln!("magnetar-verify: unknown flag {other}");
                eprintln!(
                    "usage: magnetar-verify --vk vk.bin --cycles N --proof proof.bin \
                     --public public.json"
                );
                return ExitCode::from(2);
            }
        }
    }
    let (vk, cycles, proof, public) = match (vk, cycles, proof, public) {
        (Some(a), Some(b), Some(c), Some(d)) if !a.is_empty() && !c.is_empty() && !d.is_empty() => {
            (a, b, c, d)
        }
        _ => {
            eprintln!(
                "usage: magnetar-verify --vk vk.bin --cycles N --proof proof.bin \
                 --public public.json"
            );
            return ExitCode::from(2);
        }
    };
    match run(&vk, cycles, &proof, &public) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("magnetar-verify: REJECT — {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(vk_path: &str, cycles: u32, proof_path: &str, public_path: &str) -> Result<(), String> {
    let vk_bytes = std::fs::read(vk_path).map_err(|e| format!("read {vk_path}: {e}"))?;
    let vk = mprove::wire::Vk::from_bytes(&vk_bytes).map_err(|e| e.to_string())?;
    let proof_bytes = std::fs::read(proof_path).map_err(|e| format!("read {proof_path}: {e}"))?;
    let public_str =
        std::fs::read_to_string(public_path).map_err(|e| format!("read {public_path}: {e}"))?;
    let public = mprove::wire::PublicJson::from_json(&public_str).map_err(|e| e.to_string())?;
    let (_reader, log2_t, retired) =
        mprove::wire::ProofReader::new(&proof_bytes).map_err(|e| e.to_string())?;
    // Invoke only after cryptographic verification authenticates the header.
    // N bounds retired ISA instructions, not virtual cycles or padding T.
    let check_bound = || {
        if retired > cycles {
            Err(format!(
                "authenticated retired count {retired} exceeds --cycles {cycles}"
            ))
        } else {
            Ok(())
        }
    };
    match mprove::engine::Scheme::for_vk(&vk) {
        mprove::engine::Scheme::Audit => {
            // The legacy library's floor parameter is internal. Verify at
            // the proof's own shape, then apply the authenticated ISA bound.
            if log2_t > 31 {
                return Err(format!(
                    "proof trace length 2^{log2_t} out of supported range"
                ));
            }
            mprove::audit::verify(&vk.to_bytes(), 1u32 << log2_t, &proof_bytes, &public)?;
            check_bound()
        }
        mprove::engine::Scheme::Construction3 => {
            // C3 authenticates retired through its state argument. A valid
            // proof establishes every upper bound N >= retired, even N > T.
            if public.program_hex != mprove::audit::hex(&vk.program_sha256) {
                return Err("public program identity does not match the verifying key".into());
            }
            let input = mprove::audit::decode_hex64(&public.input_hex)
                .ok_or("public input must be exactly 64 lowercase hex chars")?;
            let output = mprove::audit::decode_hex(&public.output_hex)
                .ok_or("public output must be lowercase hex")?;
            // [verify-scale] WARM repeat mode, env-gated (the flag surface
            // is binding, ARCHITECTURE.md §1 — no new flag): run the SAME
            // verify N times in one process, per-run wall ms on stderr.
            // Run 1 pays process/page-cache warmup; runs >= 2 are the
            // base-excluded COMPUTE the growth clause measures. Default
            // (unset / 1): single run, byte-identical behavior.
            let reps = std::env::var("MAGNETAR_VERIFY_REPEAT")
                .ok()
                .and_then(|v| v.parse::<usize>().ok())
                .filter(|&n| n >= 1)
                .unwrap_or(1);
            let mut last_err = None;
            for i in 1..=reps {
                let t0 = std::time::Instant::now();
                let res = mprove::c3::verify_c3(&vk, &input, &output, &proof_bytes)
                    .and_then(|()| check_bound());
                let ms = t0.elapsed().as_secs_f64() * 1e3;
                match res {
                    Ok(()) => eprintln!("[verify-warm] run {i}/{reps} {ms:.2} ms ACCEPT"),
                    Err(ref e) => {
                        eprintln!("[verify-warm] run {i}/{reps} {ms:.2} ms REJECT");
                        last_err = Some(e.clone());
                    }
                }
                if i == 1 && reps > 1 {
                    // reset the profiling clock so run 2+ marks are
                    // attributable to that run alone
                    mpcs::prof::reset();
                }
            }
            if let Some(e) = last_err {
                return Err(e);
            }
            return Ok(());
        }
    }
}
