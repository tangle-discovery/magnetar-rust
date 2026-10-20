// fresh-ar4: input-dependent guest in the a_rom=4 bin (8..15 ROM rows),
// hand-packed so the whole guest is 10 instructions. Reads input word 0,
// mixes a 12-bit constant with one XORI gate, emits the result as LE64,
// halts. Output = LE64(w ^ 0x5aa) — a pure function of the input.
// Model: guests/tools/fresh_battery.py expect (independent interpreter).
#![no_std]
#![no_main]

use core::arch::asm;

#[no_mangle]
pub extern "C" fn _start() -> ! {
    unsafe {
        asm!(
            "li a7, 2",          // ECALL 2: read
            "li a0, 0",
            "ecall",             // a0 = w (input word 0, LE)
            "xori a0, a0, 0x5aa",// v = w ^ 0x5aa (12-bit imm, 1 row)
            "li a7, 3",          // ECALL 3: emit low 8 bytes of a0, LE
            "li a1, 8",
            "ecall",
            "li a7, 93",         // ECALL 93: halt
            "li a0, 0",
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
