OUTPUT_ARCH(riscv)
ENTRY(_start)
PHDRS { data PT_LOAD FLAGS(6); text PT_LOAD FLAGS(5); }
SECTIONS {
 . = 0x100;
 .rodata : ALIGN(8) { *(.rodata .rodata.* .srodata .srodata.*) } :data
 .data : ALIGN(8) { *(.data .data.* .sdata .sdata.*) } :data
 .bss : ALIGN(8) { *(.bss .bss.* .sbss .sbss.*) *(COMMON) } :data
 . = 0x10000;
 .text : ALIGN(4) { KEEP(*(.text._start)) *(.text .text.*) } :text
 /DISCARD/ : { *(.eh_frame .eh_frame_hdr .note .note.* .comment .riscv.attributes) }
}
