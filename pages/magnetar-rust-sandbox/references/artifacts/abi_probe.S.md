```asm
/* Positive ABI boundaries; no privileged instructions. */
.option norvc
.section .text
.global _start
_start:
    mv s0, sp
    li t0, 0x123456789abcdef
    li a2, -1
    li a7, 1
    ecall
    li a1, 8
    li a7, 3
    ecall
    mv a0, t0
    ecall
    mv a0, a2
    ecall
    mv a0, s0
    ecall
    li a7, 2
    li a0, 0
    ecall
    li a7, 3
    ecall
    li a7, 2
    li a0, 1
    ecall
    li a7, 3
    ecall
    li a7, 2
    li a0, 7
    ecall
    li a7, 3
    ecall
    li a7, 2
    li a0, 24
    ecall
    li a7, 3
    ecall
    li a7, 2
    li a0, 25
    ecall
    li a7, 3
    ecall
    li a7, 2
    li a0, 31
    ecall
    li a7, 3
    ecall
    li a7, 2
    li a0, 32
    ecall
    li a7, 3
    ecall
    li a7, 2
    li a0, 33
    ecall
    li a7, 3
    ecall
    li a7, 2
    li a0, -1
    ecall
    li a7, 3
    ecall
    li a0, 0x1122334455667788
    li a1, 1
    ecall
    li a1, 2
    ecall
    li a1, 3
    ecall
    li a1, 4
    ecall
    li a1, 5
    ecall
    li a1, 6
    ecall
    li a1, 7
    ecall
    li a1, 8
    ecall
.ifdef MAGNETAR_PROBE_LOW_RAM
    li t1, 0
    ld a0, 0(t1)
    li a1, 8
    li a7, 3
    ecall
    li t1, 0x3000
    ld a0, 0(t1)
    ecall
.endif
    li a0, 0
    li a7, 93
    ecall
```
