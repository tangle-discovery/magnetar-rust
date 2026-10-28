```rust
use std::{env,fs};
fn main() {
    let a: Vec<_> = env::args().collect();
    assert_eq!(a.len(), 4, "magnetar-exec ELF SEED_HEX CYCLE_LIMIT");
    let bytes = fs::read(&a[1]).unwrap();
    let program = mvm::elf::load(&bytes).unwrap();
    assert_eq!(a[2].len(),64);
    let mut input=[0;32];
    for i in 0..32 {input[i]=u8::from_str_radix(&a[2][2*i..2*i+2],16).unwrap();}
    let result=mvm::interp::run(&program,input,a[3].parse().unwrap()).unwrap();
    if let mvm::interp::RunEnd::Halted{cycles,output}=result {
        print!("{{\"cycles\":{cycles},\"output_hex\":\"");
        for b in output { print!("{b:02x}"); }
        println!("\"}}");
    } else { panic!("guest did not halt: {result:?}") }
}
```
