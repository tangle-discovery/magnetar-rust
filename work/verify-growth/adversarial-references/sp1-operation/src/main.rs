//! Probe the unmodified SP1 executor on the exact delivered RV64I ELF.
//! No ELF/ISA conversion or replacement ECALL semantics is claimed here.
use std::{env, fs, sync::Arc};
use sp1_core_executor::{MinimalExecutor, Program, SupervisorMode};
fn main() {
    let args: Vec<_> = env::args().collect();
    let elf = fs::read(&args[1]).expect("ELF bytes");
    let seed = fs::read(&args[2]).expect("same 32-byte seed");
    assert_eq!(seed.len(),32);
    let program = Program::from(&elf).expect("SP1 ELF loader");
    println!("SP1_PROGRAM entry={} base={} instructions={}",program.pc_start_abs,program.pc_base,program.instructions.len());
    let mut vm = MinimalExecutor::<SupervisorMode>::simple(Arc::new(program));
    vm.with_input(&seed);
    println!("SP1_INITIAL pc={} regs={:?}",vm.pc(),vm.registers());
    vm.run_till_end();
    let output: String = vm.public_values_stream().iter().map(|x|format!("{x:02x}")).collect();
    println!("SP1_DEFAULT_EXECUTION exit={} cycles={} output={}",vm.exit_code(),vm.global_clk(),output);
}
