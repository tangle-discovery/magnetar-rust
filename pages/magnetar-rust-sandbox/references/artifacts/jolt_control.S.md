```asm
.option norvc
.text
.global _start
_start:
 .rept 300
 addi zero, zero, 0
 .endr
 li t0, 0xfe20
 li t1, 42
 sd t1, 0(t0)
 li t0, 0xff28
 li t1, 1
 sd t1, 0(t0)
halt: j halt
```
