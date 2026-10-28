//! rowcheck — debug: build the trace for a guest ELF and print every
//! unsatisfied s1/s2 constraint row (labelled), to localize RC regressions.
//! Usage: rowcheck <elf> <cycles>

use marith::cols::Cols;
use marith::layout::Layout;
use marith::r1cs::{build_z, check_row, ZCols};
use marith::s1::build_s1;
use marith::s2::build_s2;
use marith::trace::build_trace;
use marith::visa::MachineConfig;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = &args[1];
    let cycles: u32 = args.get(2).map(|s| s.parse().unwrap()).unwrap_or(4096);
    let bytes = std::fs::read(path).expect("elf");
    let prog = mvm::elf::load(&bytes).unwrap();
    let input = [7u8; 32];
    let exp = mvm::virt::expand(&prog).unwrap();
    let mut recs = Vec::new();
    mvm::micro::run_micro_with(&prog, &exp, input, cycles as u64, &mut |r| {
        recs.push(r.clone())
    })
    .unwrap();
    let a_rom = exp.a_rom;
    let log_t = (recs.len() as u32).max(1).next_power_of_two().trailing_zeros();
    let layout = Layout::new(a_rom, 30, log_t);
    let cols = Cols::new(layout.clone());
    let zc = ZCols::new(a_rom, layout.total_cols());
    let s1 = build_s1(&cols, &MachineConfig::FULL, &zc);
    let s2 = build_s2(&cols, &MachineConfig::FULL, &zc);
    let t = build_trace(&recs, &input, layout);
    let x_bits = Layout::public_input_poly(&input);
    let mut shown = 0;
    for (j, u) in (0..t.w_bits.rows()).enumerate() {
        let z: Vec<u8> = build_z(&t.w_bits.to_row_bytes(u), &x_bits);
        for row in &s1.mats.rows {
            if check_row::<u8>(row, &z, &z).is_err() {
                let info = s1.reg.info(row.id);
                println!(
                    "FAIL s1 j={j} id={} name={:?} identity={:?}",
                    row.id,
                    info.map(|i| i.name),
                    info.map(|i| i.identity)
                );
                shown += 1;
            }
        }
        for row in &s2.mats.rows {
            if check_row::<u128>(row, &z, &z).is_err() {
                let info = s2.reg.info(row.id);
                println!(
                    "FAIL s2 j={j} id={} name={:?} identity={:?}",
                    row.id,
                    info.map(|i| i.name),
                    info.map(|i| i.identity)
                );
                shown += 1;
            }
        }
        if shown > 40 {
            println!("... (more suppressed)");
            break;
        }
    }
    // dump the width-related columns on the first emit row
    for (j, rec) in recs.iter().enumerate() {
        if rec.store_en || rec.ecall_kind == 3 {
            let wmode: Vec<u8> = (0..3)
                .map(|i| t.w_bits.bit(j, cols.width_mode(i) as usize))
                .collect();
            let fw: Vec<u8> = (0..3).map(|i| t.w_bits.bit(j, cols.fwidth(i) as usize)).collect();
            let low3: Vec<u8> = (0..3).map(|i| t.w_bits.bit(j, cols.low_addr(i) as usize)).collect();
            let sum3: Vec<u8> = (0..3).map(|i| t.w_bits.bit(j, cols.a(marith::visa::alu_bits::SUM, i) as usize)).collect();
            let emit_w = rec.row.width;
            println!(
                "EMITROW j={j} wmode={wmode:?} fwidth={fw:?} row.width={emit_w} low3={low3:?} sum3={sum3:?}"
            );
            break;
        }
    }
    println!("rowcheck: {shown} failing rows (log_t={log_t}, rows={})", t.w_bits.rows());
}
