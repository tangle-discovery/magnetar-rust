// Native production mvm execution, retaining halt status separately from count.
use mvm::{elf, interp::{run, RunEnd}};
fn main() {
    let args:Vec<String>=std::env::args().collect();
    if args.len()!=4 || args[2].len()!=64 || !args[2].bytes().all(|b|b.is_ascii_hexdigit()) {
        eprintln!("expected ELF, exactly 32 seed bytes as 64 hex digits, and retirement ceiling");
        std::process::exit(2);
    }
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
