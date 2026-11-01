//! Receipt-only execution count for the exact native gate input.
fn main() {
    let args:Vec<String>=std::env::args().collect();
    let program=mvm::elf::load(&std::fs::read(&args[1]).unwrap()).unwrap();
    let input:[u8;32]=std::fs::read(&args[2]).unwrap().try_into().unwrap();
    let run=mvm::interp::run(&program,input,8192).unwrap();
    match run {mvm::interp::RunEnd::Halted{cycles,output}=>{
        println!("FIBONACCI_NATIVE_RETIRED={cycles} requested=8192 output_hex={}",output.iter().map(|b|format!("{b:02x}")).collect::<String>());
    }, _=>panic!("native gate guest did not halt")}
}
