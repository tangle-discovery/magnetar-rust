//! Fully decoded, borrowed benchmark-private verifier; no production seam edits.
#[allow(dead_code, unused_imports, unused_variables, non_snake_case)]
mod decoded_adapter;
use std::{hint::black_box, process::ExitCode, time::Instant};

fn quoted(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""), '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"), '\r' => out.push_str("\\r"), '\t' => out.push_str("\\t"),
            c if c < ' ' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"'); out
}

fn cpu_ns() -> u64 {
    let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    assert_eq!(unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut t) }, 0);
    (t.tv_sec as u64) * 1_000_000_000 + t.tv_nsec as u64
}

fn timed<T>(stage: &str, run: usize, f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    let c0 = cpu_ns(); let t0 = Instant::now();
    let result = f(); let wall_ns = t0.elapsed().as_nanos(); let cpu_ns = cpu_ns() - c0;
    let error = result.as_ref().err().map(|e| quoted(e)).unwrap_or("null".into());
    println!("{{\"type\":\"sample\",\"stage\":{},\"run\":{run},\"role\":{},\"wall_ns\":{wall_ns},\"cpu_ns\":{cpu_ns},\"ok\":{},\"error\":{error}}}",
        quoted(stage), quoted(if run == 0 { "warmup" } else { "trial" }), result.is_ok());
    result
}

fn run() -> Result<bool, String> {
    let mut args = std::env::args().skip(1);
    let (mut vk_path, mut proof_path, mut public_path, mut cycles) = (None, None, None, None);
    while let Some(arg) = args.next() {
        let value = args.next().ok_or_else(|| format!("missing value for {arg}"))?;
        match arg.as_str() {
            "--vk" => vk_path = Some(value), "--proof" => proof_path = Some(value),
            "--public" => public_path = Some(value),
            "--cycles" => cycles = Some(value.parse::<u64>().map_err(|e| e.to_string())?),
            _ => return Err(format!("unknown flag {arg}")),
        }
    }
    let cycles = cycles.ok_or("missing --cycles")?;
    let vk_bytes = std::fs::read(vk_path.ok_or("missing --vk")?).map_err(|e| e.to_string())?;
    let proof_bytes = std::fs::read(proof_path.ok_or("missing --proof")?).map_err(|e| e.to_string())?;
    let public_str = std::fs::read_to_string(public_path.ok_or("missing --public")?).map_err(|e| e.to_string())?;
    println!("{{\"type\":\"scope\",\"schema\":3,\"warmups\":1,\"trials\":3,\"input_io\":\"outside_stage_timing\",\"cpu_clock\":\"CLOCK_PROCESS_CPUTIME_ID\",\"decoded_core_available\":true,\"decoded_core_kind\":\"benchmark_private_source_roundtrip_adapter\",\"source_sha256\":{},\"original_verifier_sha256\":{},\"vk_bytes\":{},\"proof_bytes\":{},\"public_bytes\":{}}}",
        quoted(decoded_adapter::SOURCE_SHA256), quoted(decoded_adapter::ORIGINAL_VERIFIER_SHA256), vk_bytes.len(), proof_bytes.len(), public_str.len());
    let (mut vk, mut public) = (None, None);
    for i in 0..4 {
        let value = timed("vk_parse", i, || mprove::wire::Vk::from_bytes(black_box(&vk_bytes)).map_err(|e| e.to_string()));
        if i == 3 { vk = value.ok(); }
        let value = timed("public_json_parse", i, || mprove::wire::PublicJson::from_json(black_box(&public_str)).map_err(|e| e.to_string()));
        if i == 3 { public = value.ok(); }
    }
    let vk = vk.ok_or("VK parsing failed")?;
    let public = public.ok_or("public parsing failed")?;
    let input = mprove::audit::decode_hex64(&public.input_hex).ok_or("invalid public input hex")?;
    let output = mprove::audit::decode_hex(&public.output_hex).ok_or("invalid public output hex")?;
    let mut decoded = None;
    let mut parse_ok = true;
    for i in 0..4 {
        let value = timed("proof_parse_decoded", i, || decoded_adapter::decode(black_box(&vk), black_box(&output), black_box(&proof_bytes)));
        parse_ok &= value.is_ok();
        if i == 3 { decoded = value.ok(); }
    }
    let program_matches = public.program_hex == mprove::audit::hex(&vk.program_sha256);
    let mut encoded_accepted = true;
    for i in 0..4 {
        let res = timed("verify_encoded_api", i, || {
            if !program_matches { return Err("public program identity does not match the verifying key".into()); }
            mprove::c3::verify_c3_for_cycles(black_box(&vk), black_box(&input), black_box(&output), black_box(&proof_bytes), cycles)
        });
        encoded_accepted &= res.is_ok();
    }
    let mut decoded_accepted = false;
    let mut decoded_calls = 0;
    if let Some(decoded) = decoded.as_ref() {
        decoded_accepted = true;
        for i in 0..4 {
            let res = timed("verify_decoded_core", i, || {
                if !program_matches { return Err("public program identity does not match the verifying key".into()); }
                let budget = mprove::budget::CycleBudget::new(cycles)?;
                decoded_adapter::verify_decoded(black_box(&vk), black_box(&input), black_box(&output), black_box(decoded), Some(budget))
            });
            decoded_calls += 1;
            decoded_accepted &= res.is_ok();
        }
    }
    let equivalent = encoded_accepted == decoded_accepted;
    println!("{{\"type\":\"verdict\",\"accepted\":{decoded_accepted},\"encoded_accepted\":{encoded_accepted},\"equivalent\":{equivalent},\"parse_ok\":{parse_ok},\"encoded_calls\":4,\"decoded_calls\":{decoded_calls},\"rejection_stage\":{}}}",
        quoted(if decoded_calls == 0 { "parse" } else if !decoded_accepted { "core" } else { "none" }));
    if !equivalent { return Err("encoded/decoded verifier disagreement".into()); }
    Ok(decoded_accepted)
}

fn main() -> ExitCode {
    let result = run();
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) } == 0 {
        let usage = unsafe { usage.assume_init() };
        println!("{{\"type\":\"rss\",\"rss_kib\":{},\"scope\":\"whole_decoded_helper_lifetime_including_input_io_all_parsing_encoded_warmup_trials_and_decoded_warmup_trials\"}}", usage.ru_maxrss);
    }
    match result { Ok(true) => ExitCode::SUCCESS, Ok(false) => ExitCode::FAILURE,
        Err(e) => { eprintln!("verify-growth-decoded: {e}"); ExitCode::from(2) } }
}
