use std::env;
fn main() {
    let args:Vec<String>=env::args().collect();
    let bytes=std::fs::read(&args[1]).unwrap();
    let input: [u8;32]=std::fs::read(&args[2]).unwrap().try_into().unwrap();
    let prog=mvm::elf::load(&bytes).unwrap();
    let exp=mvm::virt::expand(&prog).unwrap();
    let (records,out)=mprove::protocol3::run_guest_with_end(&prog,&exp,input,4096).unwrap();
    let first_halted=records.iter().position(|r|r.halted).unwrap();
    println!("{{\"retired\":{},\"virtual_nonhalted_rows\":{},\"first_halted_index\":{},\"minimum_rows_including_halt\":{},\"padded_rows\":{},\"a_rom\":{},\"output_bytes\":{}}}",records.last().unwrap().retired,first_halted,first_halted,first_halted+1,records.len(),exp.a_rom,out.len());
}
