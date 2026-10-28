//! Read-only witness/Virtual Spartan census; no proof or dense z allocation.
//!
//! cargo run --release --offline --locked -p mprove --example witness_census -- --shape 12 20
//! cargo run --release --offline --locked -p mprove --example witness_census -- --execute PROGRAM SEED CYCLES
//!
//! Shape mode counts the real relation builder without executing a guest.
//! Execute mode uses the production expansion/trace builder and reports actual
//! retired, virtual and padded rows. Work formulas are source models, not PMU
//! measurements. Hash source, this executable, PROGRAM and SEED externally.
use marith::layout::{is_pinned, Layout};
use std::collections::BTreeSet;

fn census(a_rom: u32, log_t: u32) -> Result<(), String> {
    if !(1..=30).contains(&a_rom) || log_t > 24 {
        return Err("shape requires 1<=a_rom<=30 and log_t<=24".into());
    }
    let l = Layout::new(a_rom, 30, log_t);
    let (dual, segments, width) = mprove::protocol3::build_dual_relation(a_rom, log_t)?;
    let q = 1u64 << log_t;
    let w = u64::from(width);
    let rw = w.div_ceil(128);
    let exact: u64 = l.segs.iter().map(|s| u64::from(s.width)).sum();
    let owned: u64 = l.segs.iter().map(|s| {
        u64::from(if is_pinned(s.id) { s.alloc } else { s.width })
    }).sum();
    let mut segment_word_windows = 0u64;
    for (i, s) in segments.segments.iter().enumerate() {
        if !s.padding {
            let begin = segments.column(i, 0) as u64;
            let end = begin + (1u64 << s.log_len);
            segment_word_windows += end.div_ceil(128) - begin / 128;
        }
    }
    println!("CENSUS a_rom={a_rom} log_t={log_t} q={q} w_vars={w} m={} x_vars={} exact_segment_bits_per_row={exact} owned_segment_bits_per_row={owned} packed_w_bytes={} nonpadding_subcubes={}",
        dual.bin.base.m(), dual.bin.base.x_vars, q * rw * 16,
        segments.segments.iter().filter(|s| !s.padding).count());
    for rel in [mspartan::Rel::Bin, mspartan::Rel::Fld] {
        let base = &dual.rel(rel).base;
        let mut rows = BTreeSet::new();
        let mut nonbool_entries = 0usize;
        for mat in [&base.a, &base.b, &base.c] {
            for &(row, _, coefficient) in &mat.entries {
                rows.insert(row);
                if coefficient.0 > 1 { nonbool_entries += 1; }
            }
        }
        let label = if rel == mspartan::Rel::Bin { "bin" } else { "fld" };
        println!("REL {label} m={} nnz_a={} nnz_b={} nnz_c={} union_rows={} nonbool_entries={} outer_rounds={} inner_rounds={}",
            base.m(), base.a.nnz(), base.b.nnz(), base.c.nnz(), rows.len(),
            nonbool_entries, log_t as usize + base.log_m, base.log_m);
    }
    // Default fused lazy source: at each level 1..s-1, q original rows
    // are re-read once. Zero challenge weights can skip rows. Include TWO
    // boundary fold_all_w calls (one per engine) as separate source work.
    println!("MODEL fused_lazy_full_scan_rounds={} fused_lazy_word_visits_upper={} boundary_word_visits_upper={} segment_word_visits_upper={} ra_rb_bytes_per_worker={} achieved_parallelism=UNKNOWN",
        log_t.saturating_sub(1), u64::from(log_t.saturating_sub(1)) * q * rw,
        2 * q * rw, q * segment_word_windows, 2 * w * 32);
    println!("PARALLEL configured_engine_threads={} available_parallelism={:?} MAGNETAR_THREADS={:?} RAYON_NUM_THREADS={:?} achieved=UNKNOWN",
        mspartan::engine_threads(), std::thread::available_parallelism().map(|n| n.get()),
        std::env::var("MAGNETAR_THREADS").ok(), std::env::var("RAYON_NUM_THREADS").ok());
    println!("| virtual_spartan | wall_s=UNKNOWN | cpu_s=UNKNOWN | rss_kib=UNKNOWN | work=source_model; q={q}; m={}; packed_w_bytes={} | parallelism=configured {}; achieved UNKNOWN | paper=4.2 O(q*nnz+q*m), 5.1 shared W, 5.3 two outer/one inner |",
        dual.bin.base.m(), q * rw * 16, mspartan::engine_threads());
    Ok(())
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("--shape") if args.len() == 4 => {
            let a: u32 = args[2].parse().map_err(|_| "invalid a_rom")?;
            let s: u32 = args[3].parse().map_err(|_| "invalid log_t")?;
            println!("MODE public_shape; retired=UNKNOWN virtual_rows=UNKNOWN");
            census(a, s)
        }
        Some("--execute") if args.len() == 5 => {
            let budget: u64 = args[4].parse().map_err(|_| "invalid cycles")?;
            let elf = std::fs::read(&args[2]).map_err(|e| e.to_string())?;
            let seed = std::fs::read(&args[3]).map_err(|e| e.to_string())?;
            let input: [u8; 32] = seed.try_into().map_err(|_| "seed must be exactly 32 bytes")?;
            let prog = mvm::elf::load(&elf).map_err(|e| format!("elf: {e:?}"))?;
            let exp = mvm::virt::expand(&prog).map_err(|e| format!("expand: {e:?}"))?;
            let (records, output) = mprove::protocol3::run_guest_with_end(&prog, &exp, input, budget)?;
            let first_halt = records.iter().position(|r| r.halted).ok_or("no halted record")?;
            let retired = records[first_halt].retired;
            // The first halted record is the FIRST padding record; the
            // ECALL itself is an ordinary execution record just before it.
            println!("MODE execute cycles_flag={budget} retired={retired} virtual_execution_rows={first_halt} rows_through_first_halted={} padded_rows={} halt_padding_rows={} output_bytes={} record_size={} record_capacity_bytes={}",
                first_halt + 1, records.len(), records.len() - first_halt, output.len(),
                std::mem::size_of::<mvm::micro::StepRecord>(),
                records.capacity() * std::mem::size_of::<mvm::micro::StepRecord>());
            let sys = mprove::protocol3::build_vs_with_records(&prog, &records, &input)?;
            println!("WITNESS actual_rows={} actual_columns={}", sys.w_rows.rows(), sys.w_rows.w_vars());
            census(sys.a_rom, sys.log_t)
        }
        _ => Err("usage: witness_census --shape A_ROM LOG_T | --execute PROGRAM SEED CYCLES".into()),
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("witness_census: {error}");
        std::process::exit(1);
    }
}
