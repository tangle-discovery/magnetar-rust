/* magnetar guests: RV64I execution-ABI ELF layout.
 * text RX at 0x10000; data RW at 0x40000 (64 KiB headroom so that
 * C-extension expansion (16->32 bit) can grow text in place without
 * moving data; the normalizer relies on this).
 * Stack is not part of the image: sp=0xfffff000 is preset by the ABI.
 */

OUTPUT_ARCH(riscv)
ENTRY(_start)

PHDRS {
  text PT_LOAD FLAGS(5);  /* R-X */
  data PT_LOAD FLAGS(6);  /* RW- */
}

SECTIONS {
  . = 0x10000;

  .text : ALIGN(4096) {
    KEEP(*(.text._start))
    *(.text .text.*)
  } :text

  . = 0x40000;

  .rodata : ALIGN(4096) { *(.rodata .rodata.* .srodata .srodata.*) } :data
  .data   : ALIGN(8)    { *(.data .data.* .sdata .sdata.*) } :data
  .bss    : ALIGN(8)    {
    __bss_start = .;
    *(.bss .bss.* .sbss .sbss.*)
    *(COMMON)
    . = ALIGN(8);
    __bss_end = .;
  } :data

  /DISCARD/ : { *(.eh_frame .eh_frame_hdr .note .note.* .comment .riscv.attributes) }
}
