// Read-only trace anatomy probe linked against the exact measured mvm rlib.
use std::{env, fs};
fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }
fn main() {
    let a: Vec<_> = env::args().collect();
    let bytes = fs::read(&a[1]).unwrap();
    let seed: [u8;32] = fs::read(&a[2]).unwrap().try_into().unwrap();
    let n: u64 = a[3].parse().unwrap();
    let p = mvm::elf::load(&bytes).unwrap();
    let exp = mvm::virt::expand(&p).unwrap();
    let native = mvm::interp::run(&p, seed, n).unwrap();
    assert!(matches!(native, mvm::interp::RunEnd::Halted { .. }));
    let mut i = 0u64;
    let mut first_pad = None;
    let mut first_halted_state = None;
    let micro = mvm::micro::run_micro_trace(&p, &exp, seed, 2*n,
        &mut |r,s| {
            if r.halted && first_pad.is_none() { first_pad = Some(i); }
            if s.halted && first_halted_state.is_none() { first_halted_state = Some(i+1); }
            i += 1;
        }).unwrap();
    let (retired, output) = match micro {
        mvm::micro::MicroEnd::Halted { retired, output, .. } => (retired, output),
        _ => panic!("not halted"),
    };
    assert_eq!(native.cycles(), retired as u64);
    assert_eq!(native.output(), output);
    let virtual_executed = first_pad.expect("missing halted record");
    let padded_t = (virtual_executed+1).next_power_of_two().max(8);
    println!("{{\"requested_cycles\":{n},\"retired\":{retired},\"virtual_executed\":{virtual_executed},\"first_halted_state_after\":{},\"first_halted_record_index\":{virtual_executed},\"padded_T\":{padded_t},\"output_length\":{},\"output\":\"{}\"}}", first_halted_state.unwrap(), output.len(),hex(&output));
}
