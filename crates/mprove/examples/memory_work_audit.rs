//! Opt-in memory work census for the exact production witness builder.
//! This executes the guest and builds MemWitness, but does not prove it.
//! `observed_*` counts actual data; `modeled_*` counts source loop geometry.
//! Capacity bytes exclude allocator metadata, HashMap storage, and RSS.
use std::collections::HashSet;
use std::mem::size_of;

use mmem::twist::TwistTrace;
use mprove::{memstages, memwire, protocol3};

fn cap<T>(v: &Vec<T>) -> usize {
    v.capacity() * size_of::<T>()
}

fn trace_cap(t: &TwistTrace) -> usize {
    cap(&t.read_addrs)
        + t.read_addrs.iter().map(cap).sum::<usize>()
        + cap(&t.write_addrs)
        + cap(&t.incs)
        + cap(&t.m0)
}

fn unique(xs: &[usize]) -> usize {
    xs.iter().copied().collect::<HashSet<_>>().len()
}

fn twist_counts(name: &str, trace: &TwistTrace, d: usize, fresh: bool, initial: usize) {
    let (a, n, p) = (trace.a, trace.n, trace.read_addrs.len());
    let t = 1usize << n;
    let w = a / d;
    let writes = unique(&trace.write_addrs);
    let seqs: Vec<&[usize]> = trace
        .read_addrs
        .iter()
        .map(Vec::as_slice)
        .chain(std::iter::once(trace.write_addrs.as_slice()))
        .collect();
    let cardinalities: Vec<usize> = seqs.iter().map(|s| unique(s)).collect();
    let pair_entries: usize = cardinalities.iter().map(|&r| r * writes).sum();
    let max_pairs = cardinalities.iter().max().unwrap() * writes;
    // sparse_kv recreates eh for all a rounds for each I2 and I3.
    // eq_range's suffix loop has (a-v-1) coordinate products at round v.
    let suffix_coordinates = pair_entries * a * a.saturating_sub(1) / 2;
    let inc_columns = 64 * (p + 2 + usize::from(fresh));
    let address_columns = a * (p + 1);
    let packed_bits = ((p + 1) * d * (1usize << w) + 64) * t;
    println!(
        "{{\"kind\":\"twist_work\",\"stage\":\"{name}\",\"a\":{a},\"d\":{d},\"w\":{w},\"p\":{p},\"n\":{n},\"T\":{t},\"observed_distinct_sequence_addresses\":{cardinalities:?},\"observed_distinct_write_addresses\":{writes},\"observed_nonzero_increments\":{},\"observed_nonzero_initial_words\":{initial},\"observed_witness_capacity_bytes\":{},\"modeled_eh_allocated_entries_all_rounds\":{},\"modeled_largest_eh_payload_bytes\":{},\"modeled_eh_suffix_coordinate_products\":{suffix_coordinates},\"modeled_initial_word_read_pairs_all_rounds\":{},\"modeled_inc_bit_column_entries\":{},\"modeled_address_bit_column_entries\":{},\"modeled_packed_component_payload_bytes\":{},\"modeled_I_identity_product_terms\":{},\"modeled_onehot_product_terms\":{},\"modeled_nonempty_product_terms\":{},\"modeled_bitbind_product_terms\":{}}}",
        trace.incs.iter().filter(|&&x| x != 0).count(),
        trace_cap(trace),
        a * pair_entries,
        max_pairs * size_of::<u128>(),
        initial * cardinalities.iter().sum::<usize>() * a,
        inc_columns * t,
        address_columns * t,
        packed_bits.div_ceil(128) * size_of::<u128>(),
        2 * p + 3,
        2 * (p + 1) * d,
        (p + 1) * d,
        p + 1,
    );
}

fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 {
        return Err("usage: memory_work_audit PROGRAM.elf SEED_HEX_64 REQUESTED_CYCLES".into());
    }
    if args[2].len() != 64 || !args[2].is_ascii() {
        return Err("seed must contain exactly 64 ASCII hexadecimal digits".into());
    }
    let mut input = [0u8; 32];
    for (i, byte) in input.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&args[2][2 * i..2 * i + 2], 16)
            .map_err(|_| "invalid seed hexadecimal")?;
    }
    let requested: u64 = args[3].parse().map_err(|_| "invalid requested cycles")?;
    if requested == 0 || requested > 1 << 24 {
        return Err("requested cycles must be in 1..=2^24".into());
    }
    let elf = std::fs::read(&args[1]).map_err(|e| e.to_string())?;
    let program = mvm::elf::load(&elf).map_err(|e| format!("ELF: {e:?}"))?;
    let expansion = mvm::virt::expand(&program).map_err(|e| format!("expansion: {e:?}"))?;
    // Match protocol3 floor/restart/truncate behavior; do not substitute
    // requested cycles for actual padded micro-trace length.
    let (records, output) =
        protocol3::run_guest_with_end(&program, &expansion, input, requested)?;
    let first_halt = records.iter().position(|r| r.halted).ok_or("no halt row")?;
    let t = records.len();
    if !t.is_power_of_two() || t < 8 {
        return Err("production trace shape is not a power of two >=8".into());
    }
    let n = t.trailing_zeros();
    let retired = records[first_halt].retired;
    let mut witness = memwire::build_mem_witness(&records, n);
    let words = mprove::preprocess::ram0_word_list(&program)?;
    let initial_nonzero = words.iter().filter(|&&x| x != 0).count();
    memwire::attach_ram0(&mut witness, &words, words.len().trailing_zeros() as usize);
    let live_witness = trace_cap(&witness.regs)
        + trace_cap(&witness.ram)
        + cap(&witness.ram_words)
        + cap(&witness.shift_routing)
        + cap(&witness.stores);
    let available = std::thread::available_parallelism().map(|x| x.get()).unwrap_or(1);
    let fill_threads = match std::env::var("MAGNETAR_THREADS") {
        Ok(v) => v.parse::<usize>().unwrap_or(1).max(1),
        Err(_) => available,
    };
    println!(
        "{{\"kind\":\"memory_input\",\"requested_cycles\":{requested},\"retired_rv64i\":{retired},\"micro_rows_before_halt\":{first_halt},\"padded_T\":{t},\"halt_and_padding_rows\":{},\"output_bytes\":{},\"observed_record_len\":{t},\"observed_record_capacity\":{},\"sizeof_StepRecord\":{},\"observed_record_capacity_bytes\":{},\"observed_memwitness_capacity_bytes\":{live_witness},\"observed_ram0_word_capacity_bytes\":{},\"observed_active_shift_rows\":{},\"observed_active_store_rows\":{},\"configured_fill_threads\":{fill_threads},\"requested_Rayon_cap\":{},\"observed_available_parallelism\":{available},\"actual_prover_workers\":\"UNKNOWN\"}}",
        t - first_halt,
        output.len(),
        records.capacity(),
        size_of::<mvm::micro::StepRecord>(),
        cap(&records),
        cap(&words),
        records.iter().filter(|r| r.row.hlo != 0).count(),
        records.iter().filter(|r| r.store_en).count(),
        fill_threads.min(16),
    );
    twist_counts("twist_regs", &witness.regs, memwire::REGS_D, false, 1);
    twist_counts("twist_ram", &witness.ram, memwire::RAM_D, true, initial_nonzero);
    let lq = output.len().max(1).next_power_of_two().trailing_zeros();
    let tape_bits: usize = memstages::tape_component_lens(n, lq)
        .iter()
        .map(|(_, log)| 1usize << log)
        .sum();
    println!(
        "{{\"kind\":\"memory_materializations\",\"modeled_store_xfold_payload_bytes\":{},\"modeled_store_xfold_row_header_bytes\":{},\"modeled_store_u_sample_class_terms\":{},\"modeled_store_j_initial_field_entries\":{},\"modeled_shift_j_initial_field_entries\":{},\"modeled_state_row_payload_bytes\":{},\"modeled_state_row_header_bytes\":{},\"modeled_tape_packed_payload_bytes\":{},\"modeled_tape_scalar_field_entries\":{},\"modeled_scan_address_component_bits\":{},\"modeled_scan_increment_bits\":{}}}",
        64 * t * size_of::<u128>(),
        t * size_of::<Vec<u128>>(),
        3 * (64 + 32 + 16 + 8 + 4 + 2 + 1) * t,
        8 * t,
        4 * t,
        33 * t,
        t * size_of::<Vec<u8>>(),
        tape_bits.div_ceil(128) * size_of::<u128>(),
        12 * t,
        4 * t,
        64 * t,
    );
    Ok(())
}
