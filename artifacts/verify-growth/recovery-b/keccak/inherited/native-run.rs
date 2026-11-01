// Native production mvm execution, retaining halt status separately from count.
use mvm::{elf, interp::{run, RunEnd}};
fn main() {
    let args:Vec<String>=std::env::args().collect();
    let program=elf::load(&std::fs::read(&args[1]).unwrap()).unwrap();
    let mut seed=[0u8;32];
    for (i,b) in seed.iter_mut().enumerate() {
        *b=u8::from_str_radix(&args[2][2*i..2*i+2],16).unwrap();
    }
    let max=args[3].parse().unwrap();
    let end=run(&program,seed,max).unwrap();
    let halted=matches!(end,RunEnd::Halted{..});
    let output:String=end.output().iter().map(|b|format!("{b:02x}")).collect();
    println!("{{\"halted\":{halted},\"retired\":{},\"output\":\"{output}\"}}",end.cycles());
}
