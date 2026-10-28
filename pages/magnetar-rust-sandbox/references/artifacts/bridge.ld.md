```text
OUTPUT_ARCH(riscv)
ENTRY(_start)
SECTIONS { . = 0x70000; .text : { *(.text) } }
```
