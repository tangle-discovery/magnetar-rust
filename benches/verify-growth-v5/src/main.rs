//! Source-matched timing through public APIs only. File I/O precedes all timers.
//! CPU is CLOCK_PROCESS_CPUTIME_ID; RSS is process-lifetime getrusage high water.
//! C3's public verification API still decodes internally. Never subtract timings
//! or describe `verify_api_including_proof_decode` as a decoded-core measurement.
use std::{hint::black_box, process::ExitCode, time::Instant};

fn cpu_ns() -> u64 {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut t) },
        0
    );
    (t.tv_sec as u64) * 1_000_000_000 + t.tv_nsec as u64
}

fn quoted(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn timed<T>(stage: &str, run: usize, f: impl FnOnce() -> Result<T, String>) -> Result<T, String> {
    let c0 = cpu_ns();
    let t0 = Instant::now();
    let result = f();
    let wall_ns = t0.elapsed().as_nanos();
    let cpu_ns = cpu_ns() - c0;
    let error = result
        .as_ref()
        .err()
        .map(|s| quoted(s))
        .unwrap_or("null".into());
    println!("{{\"type\":\"sample\",\"stage\":{},\"run\":{},\"role\":{},\"wall_ns\":{},\"cpu_ns\":{},\"ok\":{},\"error\":{}}}",
        quoted(stage), run, quoted(if run == 0 { "warmup" } else { "trial" }), wall_ns, cpu_ns, result.is_ok(), error);
    result
}

fn run() -> Result<bool, String> {
    let mut args = std::env::args().skip(1);
    let (mut vk_path, mut proof_path, mut public_path, mut cycles) = (None, None, None, None);
    while let Some(arg) = args.next() {
        let value = args
            .next()
            .ok_or_else(|| format!("missing value for {arg}"))?;
        match arg.as_str() {
            "--vk" => vk_path = Some(value),
            "--proof" => proof_path = Some(value),
            "--public" => public_path = Some(value),
            "--cycles" => cycles = Some(value.parse::<u64>().map_err(|e| e.to_string())?),
            _ => return Err(format!("unknown flag {arg}")),
        }
    }
    let cycles = cycles.ok_or("missing --cycles")?;
    // All input loading is outside the stage timing and repeats.
    let vk_bytes = std::fs::read(vk_path.ok_or("missing --vk")?).map_err(|e| e.to_string())?;
    let proof_bytes =
        std::fs::read(proof_path.ok_or("missing --proof")?).map_err(|e| e.to_string())?;
    let public_str = std::fs::read_to_string(public_path.ok_or("missing --public")?)
        .map_err(|e| e.to_string())?;
    println!("{{\"type\":\"scope\",\"schema\":1,\"warmups\":1,\"trials\":3,\"vk_bytes\":{},\"proof_bytes\":{},\"public_bytes\":{},\"input_io\":\"outside_stage_timing\",\"cpu_clock\":\"CLOCK_PROCESS_CPUTIME_ID\",\"decoded_core_available\":false,\"proof_parse_scope\":\"C3_envelope_only_nested_sections_remain_encoded\",\"verify_scope\":\"public_verify_c3_for_cycles_including_proof_and_nested_decode\"}}", vk_bytes.len(), proof_bytes.len(), public_str.len());
    let mut vk = None;
    let mut public = None;
    let mut accepted = true;
    for i in 0..4 {
        let v = timed("vk_parse", i, || {
            mprove::wire::Vk::from_bytes(black_box(&vk_bytes)).map_err(|e| e.to_string())
        });
        if i == 3 {
            vk = v.ok();
        }
        let p = timed("public_json_parse", i, || {
            mprove::wire::PublicJson::from_json(black_box(&public_str)).map_err(|e| e.to_string())
        });
        if i == 3 {
            public = p.ok();
        }
        let p = timed("proof_envelope_parse", i, || {
            mprove::c3::c3_from_bytes(black_box(&proof_bytes))
        });
        if let Ok(p) = p {
            black_box(&p);
        } // Drop decoded envelope outside timer.
    }
    let vk = vk.ok_or("VK parsing failed; verification unavailable")?;
    let public = public.ok_or("public parsing failed; verification unavailable")?;
    let input = mprove::audit::decode_hex64(&public.input_hex).ok_or("invalid public input hex")?;
    let output =
        mprove::audit::decode_hex(&public.output_hex).ok_or("invalid public output hex")?;
    for i in 0..4 {
        // Public decoders only: mirror the active source's decoding schedule.
        // No verifier implementation or protocol primitive is copied here.
        let decoded = timed("proof_full_parse", i, || {
            vk.check_c3()?;
            if output.len() > 1 << 20 {
                return Err("output exceeds execution ABI limit".into());
            }
            let p = mprove::c3::c3_from_bytes(black_box(&proof_bytes))?;
            if p.log2_t > 24 {
                return Err("trace length out of supported range".into());
            }
            let vs = mprove::protocol3::vs_proof_from_bytes(&p.vs_section)?;
            let regs = mprove::memwire256::twist_stage_from_bytes(&p.regs_section)?;
            let ram = mprove::memwire256::twist_stage_from_bytes(&p.ram_section)?;
            let tape = mprove::memstages::tape_stage_from_bytes(&p.tape_section)?;
            let scan = mprove::memwire256::twist_stage_from_bytes(&p.scan_section)?;
            let mut reader = mprove::wire::SectionReader::new(&p.state_section);
            if reader.u32().map_err(|e| e.to_string())? != 1 {
                return Err("unsupported combined state section version".into());
            }
            let state = mprove::memwire_stages256::state_stage_from_bytes(
                reader.byte_blob().map_err(|e| e.to_string())?,
            )?;
            let continuity = mprove::state_continuity::StateContinuityProof::from_bytes(
                reader.byte_blob().map_err(|e| e.to_string())?,
                p.log2_t,
            )?;
            if !reader.done() {
                return Err("trailing combined state section bytes".into());
            }
            let shift = mprove::memwire_stages256::shift_stage_from_bytes(&p.shift_section)?;
            let store = mprove::memwire_stages256::store_stage_from_bytes(&p.store_section)?;
            let shout = mprove::memstages::shout_stage_from_bytes(&p.shout_section)?;
            let log_l2 = output.len().max(1).next_power_of_two().trailing_zeros();
            let extra = mprove::c3::stage_extra_lens(p.log2_t, log_l2, vk.log_rows_rom);
            let width = mvm::rom::RomRow::width_bits(vk.log_rows_rom);
            let rom_log = ((1usize << vk.log_rows_rom) * width.next_power_of_two())
                .max(1 << 13)
                .trailing_zeros();
            let total = mprove::pcs::total::from_bytes(
                &p.mosaic_section,
                vk.log_rows_rom,
                p.log2_t,
                &extra,
                rom_log - 7,
                vk.log_words_ram - 1,
            )?;
            Ok((
                vs, regs, ram, tape, scan, state, continuity, shift, store, shout, total,
            ))
        });
        // All nested decoded allocations survive the timer and drop afterward.
        if let Ok(decoded) = decoded {
            black_box(&decoded);
        }
    }
    for i in 0..4 {
        let result = timed("verify_api_including_proof_decode", i, || {
            if public.program_hex != mprove::audit::hex(&vk.program_sha256) {
                return Err("public program identity does not match the verifying key".into());
            }
            mprove::c3::verify_c3_for_cycles(
                black_box(&vk),
                black_box(&input),
                black_box(&output),
                black_box(&proof_bytes),
                cycles,
            )
        });
        accepted &= result.is_ok();
    }
    println!("{{\"type\":\"verdict\",\"accepted\":{accepted},\"verifier_calls\":4}}");
    Ok(accepted)
}

fn main() -> ExitCode {
    let result = run();
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) } == 0 {
        let usage = unsafe { usage.assume_init() };
        println!("{{\"type\":\"rss\",\"rss_kib\":{},\"scope\":\"whole_helper_process_lifetime_including_input_io_parsers_warmup_and_all_trials\"}}", usage.ru_maxrss);
    }
    match result {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("verify-growth-v5: {e}");
            ExitCode::from(2)
        }
    }
}
