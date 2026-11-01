//! Diagnostic adapter over the unchanged production VM, not a proof verifier.
use mvm::{elf, micro, virt};
use std::{env, fs};
fn main() {
    let a: Vec<String> = env::args().collect();
    let image = fs::read(&a[1]).unwrap();
    let p = elf::load(&image).unwrap();
    let e = virt::expand(&p).unwrap();
    let mut seed = [0u8; 32];
    for i in 0..32 { seed[i] = u8::from_str_radix(&a[2][2*i..2*i+2],16).unwrap(); }
    let plain = mvm::interp::run(&p,seed,65536);
    let mut before = [0u64;32]; before[2] = mvm::abi::SP_INIT as u64;
    let mut cycle = 0usize;
    let mut out_count = 0usize;
    let end = micro::run_micro_trace(&p,&e,seed,65536,&mut |r,s| {
        if r.row.class == mvm::rom::class_lane::ECALL {
            println!("{{\"type\":\"execution\",\"row\":{},\"micro_pc\":{},\"a7\":{},\"a0\":{},\"a1\":{},\"after_a0\":{},\"ecall_kind\":{},\"tape_val\":{},\"tape_len\":{},\"out_before\":{},\"out_after\":{},\"halted_after\":{},\"retired\":{}}}",
              cycle,r.micro_pc,before[17],before[10],before[11],s.x[10],r.ecall_kind,r.tape_val,r.tape_len,out_count,s.output.len(),s.halted,r.retired);
        }
        before.copy_from_slice(s.x); out_count=s.output.len(); cycle+=1;
    });
    match end {
        Ok(micro::MicroEnd::Halted{cycles,retired,output}) => {
            let q=plain.unwrap(); assert!(matches!(q,mvm::interp::RunEnd::Halted{..}));
            assert_eq!(q.output(),output); assert_eq!(q.cycles(),retired as u64);
            let h:String=output.iter().map(|x|format!("{x:02x}")).collect();
            println!("{{\"type\":\"end\",\"virtual_rows\":{},\"retired\":{},\"output_hex\":\"{}\",\"plain_equal\":true,\"status\":\"halted\"}}",cycles,retired,h);
        },
        Ok(x) => panic!("guest did not halt: {x:?}"),
        Err(x) => { assert!(plain.is_err()); println!("{{\"type\":\"fault\",\"name\":\"{x:?}\"}}"); },
    }
}
