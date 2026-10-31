// Diagnostic only: calls exact release libraries; does not prove or modify protocol.
use std::collections::BTreeSet;
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let prog = mvm::elf::load(&std::fs::read(&args[1]).unwrap()).unwrap();
    let input: [u8; 32] = std::fs::read(&args[2]).unwrap().try_into().unwrap();
    let exp = mvm::virt::expand(&prog).unwrap();
    let (records, output) = mprove::protocol3::run_guest_with_end(&prog, &exp, input, 1 << 20).unwrap();
    let halt = records.iter().position(|r| r.halted).unwrap();
    assert!(records[..halt].iter().all(|r| !r.halted));
    assert!(records[halt..].iter().all(|r| r.halted));
    assert_eq!(records.len(), 1 << 20);
    assert!(halt > 1 << 19, "short halted execution is ineligible");
    let retired = records[halt].retired;
    let pcs: BTreeSet<_> = records[..halt].iter().map(|r| r.micro_pc).collect();
    let sys = mprove::protocol3::build_vs_with_records(&prog, &records, &input).unwrap();
    let layout = marith::layout::Layout::new(sys.a_rom, 30, sys.log_t);
    let tape = layout.segs.iter().find(|s| s.id == marith::layout::SegId::Tape).unwrap();
    let lt = sys.log_t as usize;
    let lq = output.len().max(1).next_power_of_two().trailing_zeros();
    println!("{{\"trace_rows\":{},\"first_halted_index\":{},\"nonhalt_rows\":{},\"halted_tail_rows\":{},\"retired_instructions\":{},\"distinct_micro_pcs\":{},\"a_rom\":{},\"w_vars\":{},\"padded_cols\":{},\"packed_witness_bytes\":{},\"step_record_bytes\":{},\"output_hex\":\"{}\",\"output_bytes\":{},\"log_l2\":{},\"tape_alloc_bits_per_row\":{},\"tape_components\":[", records.len(), halt, halt, records.len()-halt, retired, pcs.len(), sys.a_rom, sys.w_rows.w_vars(), layout.total_cols(), (1usize<<lt)*layout.total_cols() as usize/8, std::mem::size_of::<mvm::micro::StepRecord>(), mprove::audit::hex(&output), output.len(), lq, tape.alloc);
    for (i, (code, log_len)) in mprove::memstages::tape_component_lens(sys.log_t, lq).iter().enumerate() {
        if i > 0 { print!(","); }
        print!("{{\"code\":{},\"log_len\":{},\"bits\":{},\"packed_bytes\":{}}}", code, log_len, 1usize<<log_len, (1usize<<log_len).div_ceil(8));
    }
    print!("],\"relations\":[");
    for (i, rel) in [&sys.dual.bin.base, &sys.dual.fld.base].iter().enumerate() {
        if i > 0 { print!(","); }
        let union: BTreeSet<_> = [&rel.a, &rel.b, &rel.c].iter().flat_map(|m| m.entries.iter().map(|e| e.0)).collect();
        print!("{{\"log_m\":{},\"union_rows\":{},\"nnz\":[{},{},{}]}}", rel.log_m, union.len(), rel.a.entries.len(), rel.b.entries.len(), rel.c.entries.len());
    }
    println!("]}}");
}
