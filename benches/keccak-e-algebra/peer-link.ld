/* Keccak-only RV64I layout: public iota constants are reachable from x0. */
OUTPUT_ARCH(riscv)
ENTRY(_start)
PHDRS {
  text PT_LOAD FLAGS(5);
  data PT_LOAD FLAGS(6);
}
SECTIONS {
  . = 0x400;
  .rodata : ALIGN(8) { KEEP(*(.rodata.keccak_pool)) *(.rodata .rodata.* .srodata .srodata.*) } :data
  .data : ALIGN(8) { *(.data .data.* .sdata .sdata.*) } :data
  .bss : ALIGN(8) {
    __bss_start = .;
    *(.bss .bss.* .sbss .sbss.*)
    *(COMMON)
    . = ALIGN(8);
    __bss_end = .;
  } :data
  ASSERT(. <= 0x800, "Keccak literal pool exceeds x0-relative load range")
  . = 0x10000;
  .text : ALIGN(4096) {
    KEEP(*(.text._start))
    *(.text .text.*)
  } :text
  /DISCARD/ : { *(.eh_frame .eh_frame_hdr .note .note.* .comment .riscv.attributes) }
}
