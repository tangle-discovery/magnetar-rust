// fresh-ar3: smallest input-consuming guest, a_rom=3 bin (<= 7 ROM rows).
// One ECALL-2 read brings the input word into the witness; an ANDI gate
// consumes it on the way to a constant-zero ECALL-93 halt — full input
// dataflow in 7 instructions, hand-packed (the ecall ABI costs 3 rows per
// call, so ordinary Rust wrappers cannot fit the bin). Halts for EVERY
// input (a0 = w & 0 = 0); output empty.
// Model: guests/tools/fresh_battery.py expect (independent interpreter).
#![no_std]
#![no_main]

use core::arch::asm;

#[no_mangle]
pub extern "C" fn _start() -> ! {
    unsafe {
        asm!(
            "li a7, 2",       // ECALL 2: read 8 input bytes at a0
            "li a0, 0",
            "ecall",          // a0 = w (input word 0, LE)
            "andi a0, a0, 0", // consume w: the ALU gate reads rs1=w; a0 = 0 always
            "li a7, 93",      // ECALL 93: halt (a0 = 0 for every input)
            "ecall",
            options(nostack)
        )
    }
    loop {}
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
