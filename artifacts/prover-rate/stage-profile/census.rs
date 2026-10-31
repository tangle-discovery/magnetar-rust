// Independently run the exact library's expanded interpreter without
// materializing W. This is an audit executable, never a replacement prover.
use std::fs;
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let bytes = fs::read(&a[1]).unwrap();
    let inp = fs::read(&a[2]).unwrap();
    let seed: [u8; 32] = inp.try_into().expect("32-byte seed");
    let p = mvm::elf::load(&bytes).unwrap();
    let exp = mvm::virt::expand(&p).unwrap();
    let mut first_halt = None;
    let mut count = 0u64;
    let mut retired = 0;
    let end = mvm::micro::run_micro_with(&p, &exp, seed, 1 << 21, &mut |r| {
        count += 1;
        if r.halted && first_halt.is_none() { first_halt = Some(count); retired = r.retired; }
    }).unwrap();
    let output = match end { mvm::micro::MicroEnd::Halted { output, .. } => output, _ => panic!("no halt") };
    let v = first_halt.expect("halt record");
    let t = v.next_power_of_two();
    assert!(retired > 1 << 19 && retired <= 1 << 20, "retired not in 2^20 bucket");
    assert_eq!(t, 1 << 20, "expanded virtual T differs");
    let (dual, seg, wvars) = mprove::protocol3::build_dual_relation(exp.a_rom, t.trailing_zeros()).unwrap();
    println!("a_rom={} retired={} virtual_first_halt_record={} expanded_T={} padded_rows={} w_vars={} segment_layout={:?} sizeof_StepRecord={}", exp.a_rom, retired, v, t, t-v, wvars, seg, std::mem::size_of::<mvm::micro::StepRecord>());
    for (name, simd) in [("bin", &dual.bin), ("fld", &dual.fld)] {
        println!("relation={} q={} m={} w_vars={} A_nnz={} B_nnz={} C_nnz={}", name, 1usize << simd.log_q, simd.base.m(), simd.base.w_vars, simd.base.a.entries.len(), simd.base.b.entries.len(), simd.base.c.entries.len());
    }
    println!("output={}", output.iter().map(|b| format!("{b:02x}")).collect::<String>());
}
