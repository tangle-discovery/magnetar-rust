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
    let public_str = std::fs::read_to_string(public_path)
        .map_err(|e| format!("read {public_path}: {e}"))?;
    let public = mprove::wire::PublicJson::from_json(&public_str).map_err(|e| e.to_string())?;
    let (_reader, log2_t, _retired) =
        mprove::wire::ProofReader::new(&proof_bytes).map_err(|e| e.to_string())?;
    if cycles == 0 || !cycles.is_power_of_two() {
        return Err("cycles must be a positive power of two".into());
    }
    match mprove::engine::Scheme::for_vk(&vk) {
        mprove::engine::Scheme::Audit => {
            // `--cycles` is a FLOOR for audit proofs (the trace is padded to
            // exactly the budget; ARCHITECTURE.md §1).
            if log2_t > 31 || (1u64 << log2_t) < cycles as u64 {
                return Err(format!(
                    "proof is for 2^{log2_t} cycles, flag (floor) says {cycles}"
                ));
            }
            mprove::audit::verify(&vk.to_bytes(), cycles, &proof_bytes, &public)
        }
        mprove::engine::Scheme::Construction3 => {
            // C3: the proof's T is TRACE-driven (next_pow2(retired), stated
            // in the header and bound by the argument itself; retired is
            // bound exactly by TwistState) — the flag was the prover's run
            // budget and imposes no verifier-side floor.
            if public.program_hex != mprove::audit::hex(&vk.program_sha256) {
                return Err("public program identity does not match the verifying key".into());
            }
            let input = mprove::audit::decode_hex64(&public.input_hex)
                .ok_or("public input must be exactly 64 lowercase hex chars")?;
            let output = mprove::audit::decode_hex(&public.output_hex)
                .ok_or("public output must be lowercase hex")?;
            mprove::c3::verify_c3(&vk, &input, &output, &proof_bytes)
        }
    }
}
