//! Native architectural and micro-expansion count receipt; no proof shortcuts.
use std::path::Path;
fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }
fn main() {
    let dir = std::env::args().nth(1).expect("paired directory");
    let dir = Path::new(&dir);
    let seed: [u8; 32] = std::fs::read(dir.join("seed.bin")).unwrap().try_into().unwrap();
    for k in [12, 20] {
        let n = 1u64 << k;
        let bytes = std::fs::read(dir.join(format!("fib-exact-e{k}.elf"))).unwrap();
        let program = mvm::elf::load(&bytes).unwrap();
        let mut count = 0u64;
        let mut first_halt = None;
        let mut digest = mhash::Sha256::new();
        let end = mvm::interp::run_traced(&program, seed, n, &mut |s| {
            count += 1;
            assert_eq!(s.retired, count);
            if s.halted { assert!(first_halt.replace(count).is_none()); }
            digest.update(&s.pc_before.to_le_bytes());
            digest.update(&s.pc.to_le_bytes());
            digest.update(&s.retired.to_le_bytes());
            digest.update(&[s.halted as u8]);
            for x in s.regs { digest.update(&x.to_le_bytes()); }
            digest.update(&(s.out_len as u64).to_le_bytes());
            digest.update(&s.appended[..s.appended_len as usize]);
        }).unwrap();
        assert!(matches!(end, mvm::interp::RunEnd::Halted { .. }));
        assert_eq!(count, n);
        assert_eq!(first_halt, Some(n));
        let less = mvm::interp::run(&program, seed, n - 1).unwrap();
        assert!(matches!(less, mvm::interp::RunEnd::NotHalted { .. }));
        let more = mvm::interp::run(&program, seed, n + 1).unwrap();
        assert_eq!(more.cycles(), n);
        let expansion = mvm::virt::expand(&program).unwrap();
        let mut live_virtual_rows = 0u64;
        let micro = mvm::micro::run_micro_with_retired_budget_from(
            &program, &expansion, seed, 8*n, n as u32, expansion.entry_micro_pc,
            &mut |_| { live_virtual_rows += 1; }).unwrap();
        println!("EXACT_TRACE k={k} retired={count} first_halt={} requested={n} output={} snapshot_sha256={}",
            first_halt.unwrap(), hex(end.output()), hex(&digest.finalize()));
        println!("MICRO_TRACE k={k} live_virtual_rows={live_virtual_rows} padded_rows={} end={micro:?}", live_virtual_rows.next_power_of_two());
    }
    println!("TRUE_TRACE_RETIRED_PASS");
}
