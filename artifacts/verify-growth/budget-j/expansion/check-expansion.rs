//! Independent architectural count plus observed micro expansion, no prover internals.
fn main() {
    let path = std::env::args().nth(1).expect("fixture ELF");
    let bytes = std::fs::read(path).unwrap();
    let program = mvm::elf::load(&bytes).unwrap();
    let expansion = mvm::virt::expand(&program).unwrap();
    let shift = expansion.blocks.iter().find(|b| b.pc == 0x10008).unwrap();
    assert_eq!(shift.len, 7);
    println!("REGISTER_SLL_STATIC_EXPANSION pc={} start={} rows={}", shift.pc, shift.start, shift.len);
    for n in [8, 9, 10] {
        let architectural = mvm::interp::run(&program, [0; 32], n).unwrap();
        assert_eq!(architectural.cycles(), n.min(9));
        assert_eq!(matches!(architectural, mvm::interp::RunEnd::Halted { .. }), n >= 9);
        assert_eq!(architectural.output(), 96u64.to_le_bytes());
        println!("ARCHITECTURAL requested={n} {architectural:?}");
        let mut records = Vec::new();
        let micro = mvm::micro::run_micro_with_retired_budget_from(
            &program, &expansion, [0; 32], 64, n as u32, expansion.entry_micro_pc,
            &mut |r| records.push(r.clone()),
        ).unwrap();
        let shift_rows: Vec<_> = records.iter().filter(|r| r.row.pc == 0x10008).collect();
        assert_eq!(shift_rows.len(), 7);
        assert_eq!(shift_rows.iter().filter(|r| r.row.retire).count(), 1);
        assert_eq!(matches!(micro, mvm::micro::MicroEnd::Halted { .. }), n >= 9);
        if n >= 9 {
            assert_eq!(records.len(), 16);
            assert_eq!(records.last().unwrap().retired, 9);
            assert!(records.last().unwrap().halted);
        }
        println!("MICRO requested={n} records={} SLL_rows={} SLL_retire_rows={} end={micro:?}",
            records.len(), shift_rows.len(), shift_rows.iter().filter(|r| r.row.retire).count());
        for (i, r) in records.iter().enumerate() {
            println!("ROW requested={n} row={i} pc={} micro_pc={} retires={} retired={} halted={}",
                r.row.pc, r.micro_pc, r.row.retire, r.retired, r.halted);
        }
    }
    println!("INDEPENDENT_MULTIROW_BOUNDARY_PASS");
}
