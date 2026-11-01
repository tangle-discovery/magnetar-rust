/* Direct K loads in generated RV64I use x0+256. Pin and check that layout. */
OUTPUT_ARCH(riscv)
ENTRY(_start)
PHDRS { data PT_LOAD FLAGS(6); text PT_LOAD FLAGS(5); }
SECTIONS {
 . = 0x100;
 .merkle_constants : ALIGN(8) { KEEP(*(.rodata.merkle)) } :data
 ASSERT(ADDR(.merkle_constants) == 0x100, "Merkle K address changed")
 ASSERT(SIZEOF(.merkle_constants) == 512, "Merkle K size changed")
 .merkle_carry_corrections : ALIGN(4) { KEEP(*(.rodata.merkle_diff)) } :data
 ASSERT(ADDR(.merkle_carry_corrections) == 0x300, "carry correction address changed")
 ASSERT(SIZEOF(.merkle_carry_corrections) == 8192, "carry correction size changed")
 .rodata : ALIGN(8) { *(.rodata .rodata.* .srodata .srodata.*) } :data
 .data : ALIGN(8) { *(.data .data.* .sdata .sdata.*) } :data
 .bss : ALIGN(8) { *(.bss .bss.* .sbss .sbss.*) *(COMMON) } :data
 . = 0x10000;
 .text : ALIGN(4) { KEEP(*(.text._start)) *(.text .text.*) } :text
 /DISCARD/ : { *(.eh_frame .eh_frame_hdr .note .note.* .comment .riscv.attributes) }
}
