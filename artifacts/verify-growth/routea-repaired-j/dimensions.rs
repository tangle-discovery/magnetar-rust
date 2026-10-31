//! Execute only the native micro interpreter; produce no proof or witness.
fn main() {
    let args: Vec<_> = std::env::args().collect();
    let raw = std::fs::read(&args[1]).unwrap();
    let prog = mvm::elf::load(&raw).unwrap();
    let exp = mvm::virt::expand(&prog).unwrap();
    let budget: u32 = args[2].parse().unwrap();
    let seed_hex = &args[3];
    let mut input = [0u8; 32];
    for i in 0..32 { input[i] = u8::from_str_radix(&seed_hex[2*i..2*i+2], 16).unwrap(); }
    let mut rows = 0usize;
    let mut first_halt = None;
    let end = mvm::micro::run_micro_with_retired_budget_from(&prog, &exp, input,
        1<<24, budget, exp.entry_micro_pc, &mut |r| {
            rows += 1;
            if r.halted && first_halt.is_none() { first_halt = Some(rows); }
        }).unwrap();
    match end {
        mvm::micro::MicroEnd::Halted { retired, output, .. } => {
            if first_halt.is_none() { rows += 1; }
            let padded = rows.next_power_of_two().max(8);
            let log_t = padded.trailing_zeros();
            let log_l2 = output.len().max(1).next_power_of_two().trailing_zeros();
            let extra = mprove::c3::stage_extra_lens(log_t, log_l2, exp.a_rom);
            let (layout, _, l) = mprove::pcs::mosaic_layout_for(exp.a_rom, log_t, &extra).unwrap();
            let n = l - mpcs::ringswitch::PACK_VARS;
            let p = mpcs::params::params_for_log_len(n as u32);
            println!("{{\"requested\":{budget},\"retired\":{retired},\"virtual_unpadded_rows\":{rows},\"padded_virtual_rows\":{padded},\"log_t\":{log_t},\"a_rom\":{},\"output_bytes\":{},\"mosaic_bits_log\":{l},\"mosaic_components\":{},\"packed_g_log\":{n},\"basis\":\"{:?}\",\"dims\":{:?},\"queries\":{},\"log_inv_rate\":{}}}", exp.a_rom, output.len(), layout.n_components(), p.basis, p.dims.iter().map(|&(a,b)| [a,b]).collect::<Vec<_>>(), p.queries, p.log_inv_rate);
        },
        other => panic!("guest must halt: {other:?}")
    }
}
