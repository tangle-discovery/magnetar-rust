//! Read-only work census. It builds public relation shapes, never a proof.
//! --geometry A_ROM LOG_T reports formula counts without allocating a trace.
//! PROGRAM SEED_HEX BUDGET also runs the existing micro engine to count rows.
use marith::layout::Layout;
use std::collections::BTreeSet;

fn geometry(a_rom: u32, log_t: u32) -> Result<(), String> {
    if !(3..=24).contains(&log_t) || !(1..=24).contains(&a_rom) {
        return Err("a_rom must be 1..24 and log_t must be 3..24".into());
    }
    let q = 1u64 << log_t;
    let layout = Layout::new(a_rom, 30, log_t);
    let (dual, segments, _) = mprove::protocol3::build_dual_relation(a_rom, log_t)?;
    let w = dual.bin.base.w_vars as u64;
    let m = dual.bin.base.m() as u64;
    let exact: u64 = layout.segs.iter().map(|s| s.width as u64).sum();
    let nonpadding: Vec<_> = segments.segments.iter().filter(|s| !s.padding).collect();
    let seg_words: u64 = segments.segments.iter().enumerate().filter(|(_, s)| !s.padding)
        .map(|(i, s)| {
            let start = segments.column(i, 0) as u64;
            (start + (1u64 << s.log_len)).div_ceil(128) - start / 128
        }).sum();
    println!("geometry a_rom={a_rom} log_t={log_t} q={q} m={m} w_vars={w} x_vars={} exact_segment_bits_per_row={exact} packed_w_bytes={} outer_rounds_per_relation={} inner_rounds={} nonpadding_subcubes={}",
        dual.bin.base.x_vars, q * w.div_ceil(128) * 16,
        log_t as usize + dual.bin.base.log_m, dual.bin.base.log_m, nonpadding.len());
    let mut nnz_total = 0u64;
    let mut union_total = 0u64;
    let mut nonbool_matrix_entries = 0u64;
    let mut nonbool_union = 0u64;
    for (name, rel) in [("bin", &dual.bin), ("fld", &dual.fld)] {
        let mats = [&rel.base.a, &rel.base.b, &rel.base.c];
        let counts: Vec<_> = mats.iter().map(|m| m.entries.len() as u64).collect();
        let union: BTreeSet<_> = mats.iter().flat_map(|m| m.entries.iter().map(|e| e.0)).collect();
        let nonbool = mats.iter().flat_map(|m| m.entries.iter()).filter(|e| e.2.0 > 1).count();
        union_total += union.len() as u64;
        nonbool_matrix_entries += mats.iter().filter(|m| m.entries.iter().any(|e| e.2.0 > 1))
            .map(|m| m.entries.len() as u64).sum::<u64>();
        if nonbool > 0 { nonbool_union += union.len() as u64; }
        nnz_total += counts.iter().sum::<u64>();
        println!("relation name={name} nnz_a={} nnz_b={} nnz_c={} union_rows={} nonboolean_coefficients={nonbool}", counts[0], counts[1], counts[2], union.len());
    }
    for seg in &layout.segs {
        println!("segment name={} width={} base={} alloc={}", seg.id.name(), seg.width, seg.base, seg.alloc);
    }
    // Source-derived loop counts for the DEFAULT fused lazy instance phase.
    // Generic challenges have nonzero eq weights. Skipped zero weights can
    // reduce these counts. Counts are not dynamic instrumentation or timings.
    println!("formula scope=fused_lazy_instance_phase matrix_entry_visits={} witness_word_visits={} folded_row_slots_zeroed={} f256_row_scratch_bytes_at_configured_threads={}",
        nnz_total * (3 * q / 2 - 2), q * (log_t as u64 - 1) * w.div_ceil(128),
        w * (q - 2), 2 * w * 32 * mspartan::engine_threads() as u64);
    println!("formula scope=boundary_fold_both_engines witness_word_visits={} note=each_engine_folds_all_w_independently", 2 * q * w.div_ceil(128));
    println!("formula scope=segment_claims witness_word_visits={} note=subcube_edges_can_reread_words", q * seg_words);
    println!("formula scope=fused_lazy_instance_products f256_mul_calls={} k_mul_calls={} excludes=eq_table_setup_row_phase_inner_segment_folds note=source_calls_not_retired_hardware_instructions",
        6 * union_total * (q / 2 - 1) + 8 * (q - 1),
        9 * nonbool_union * q / 2 + 4 * nonbool_matrix_entries * (q / 2 - 1));
    println!("parallelism configured_engine_threads={} available_parallelism={} achieved=UNKNOWN rayon_pool=UNKNOWN", mspartan::engine_threads(), std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1));
    println!("resources virtual_spartan_wall_s=UNKNOWN virtual_spartan_cpu_s=UNKNOWN stage_sampled_rss_kib=UNKNOWN cumulative_hwm_kib=UNKNOWN proof_completed=false");
    Ok(())
}

fn run() -> Result<(), String> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() == 3 && args[0] == "--geometry" {
        return geometry(args[1].parse().map_err(|_| "bad a_rom")?, args[2].parse().map_err(|_| "bad log_t")?);
    }
    if args.len() != 3 {
        return Err("usage: witness-census --geometry A_ROM LOG_T | PROGRAM SEED_HEX BUDGET".into());
    }
    let input = mprove::audit::decode_hex64(&args[1]).ok_or("seed must be 64 hex digits")?;
    let budget = args[2].parse().map_err(|_| "bad budget")?;
    let bytes = std::fs::read(&args[0]).map_err(|e| e.to_string())?;
    let prog = mvm::elf::load(&bytes).map_err(|e| e.to_string())?;
    let exp = mvm::virt::expand(&prog).map_err(|e| format!("{e:?}"))?;
    let (records, output) = mprove::protocol3::run_guest_with_end(&prog, &exp, input, budget)?;
    let active = records.iter().take_while(|r| !r.halted).count();
    let retired = records.iter().map(|r| r.retired).max().unwrap_or(0);
    let padded = records.len();
    if !padded.is_power_of_two() || active >= padded {
        return Err("trace has no power-of-two halted suffix".into());
    }
    println!("execution requested_budget={budget} retired={retired} virtual_active={active} first_halted_index={active} padded={padded} halted_rows={} output_bytes={}", padded - active, output.len());
    geometry(exp.a_rom, padded.trailing_zeros())
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => { eprintln!("witness-census: {e}"); std::process::ExitCode::FAILURE }
    }
}
