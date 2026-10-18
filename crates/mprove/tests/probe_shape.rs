//! Temporary shape probe for the memory-stage wiring (log_t, ecall rows,
//! register index usage, ram addresses). Not part of the suite.
use mvm::micro::MicroEnd;

#[test]
fn probe_shape() {
    let bytes = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../guests/committed/fibonacci.elf"),
    )
    .expect("elf");
    let prog = mvm::elf::load(&bytes).expect("load");
    let exp = mvm::virt::expand(&prog).expect("expand");
    println!("a_rom = {}", exp.a_rom);
    let input = [7u8; 32];
    let mut records = Vec::new();
    let end = mvm::micro::run_micro_with(&prog, &exp, input, 1 << 13, &mut |r| {
        records.push(r.clone())
    })
    .expect("run");
    let MicroEnd::Halted { output, retired, .. } = end else { panic!() };
    let first_halt = records.iter().position(|r| r.halted).unwrap();
    let v_real = first_halt + 1;
    println!(
        "v_real = {v_real}, log_t = {}, retired = {retired}, out = {} bytes",
        v_real.next_power_of_two().trailing_zeros(),
        output.len()
    );
    let mut cells = [0u64; 64];
    cells[2] = 0xffff_f000;
    for (j, r) in records.iter().enumerate() {
        if r.row.class == mvm::rom::class_lane::ECALL {
            println!(
                "cycle {j}: ecall kind {} rs1_idx {} rs2_idx {} rd_idx {} | cells17={:#x} cells10={:#x} cells11={:#x}",
                r.ecall_kind, r.rs1_idx, r.rs2_idx, r.rd_idx, cells[17], cells[10], cells[11]
            );
        }
        if r.rdv != 0 || r.rd_idx != 0 {
            let c = if r.rd_idx == 0 { 32 } else { r.rd_idx as usize };
            cells[c] = r.rdv;
        }
    }
    let mut ws = std::collections::BTreeSet::new();
    let mut rams = std::collections::BTreeSet::new();
    let mut shifts = 0usize;
    let mut stores = 0usize;
    let mut loads = 0usize;
    for r in &records {
        ws.insert(r.rd_idx);
        if r.store_en {
            stores += 1;
            rams.insert(r.ram_wa);
        }
        if r.row.class == mvm::rom::class_lane::LOAD {
            loads += 1;
        }
        if r.shift_out != 0 {
            shifts += 1;
        }
    }
    println!("distinct write cells: {:?}", ws);
    println!("store cycles: {stores}, distinct ram_wa: {:x?}", rams);
    println!("load cycles: {loads}, nonzero shift_out cycles: {shifts}");
}
