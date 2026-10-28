```asm
/* Guest bytes/addresses remain fixed. This M-mode ECALL bridge uses only
 * standard RV64I/Zicsr instructions, all executed and proved by Jolt. */
.option norvc
.ifndef MAGNETAR_STATE
.equ MAGNETAR_STATE, 0x80000
.endif
.section .text
.global _start
_start:
    la t0, trap
    csrw mtvec, t0
    li t0, MAGNETAR_STATE
    csrw mscratch, t0
    li ra, 0
    li sp, 0xfffff000
    li gp, 0
    li tp, 0
    li t0, 0
    li t1, 0
    li t2, 0
    li s0, 0
    li s1, 0
    li a0, 0
    li a1, 0
    li a2, 0
    li a3, 0
    li a4, 0
    li a5, 0
    li a6, 0
    li a7, 0
    li s2, 0
    li s3, 0
    li s4, 0
    li s5, 0
    li s6, 0
    li s7, 0
    li s8, 0
    li s9, 0
    li s10, 0
    li s11, 0
    li t3, 0
    li t4, 0
    li t5, 0
    li t6, 0
    jal zero, 0x10000
trap:
    csrrw t0, mscratch, t0
    sd t1, 8(t0)
    sd t2, 16(t0)
    sd t3, 24(t0)
    sd t4, 32(t0)
    sd t5, 40(t0)
    sd t6, 48(t0)
    csrr t1, mcause
    li t2, 11
    bne t1, t2, bad
    li t1, 1
    beq a7, t1, length
    li t1, 2
    beq a7, t1, read
    li t1, 3
    beq a7, t1, write
    li t1, 93
    beq a7, t1, exit
    j bad
length:
    li a0, 32
    j resume
read:
    li t1, 32
    bgeu a0, t1, read_zero
    mv t2, a0
    li t3, 0
    li t4, 0
    li t5, 0xfe00
read_loop:
    add t6, t5, t2
    lbu t6, 0(t6)
    sll t6, t6, t4
    or t3, t3, t6
    addi t2, t2, 1
    addi t4, t4, 8
    li t6, 64
    beq t4, t6, read_done
    bltu t2, t1, read_loop
read_done:
    mv a0, t3
    j resume
read_zero:
    li a0, 0
    j resume
write:
    beqz a1, bad
    li t1, 8
    bltu t1, a1, bad
    ld t2, 64(t0)
    add t3, t2, a1
    li t1, 256
    bltu t1, t3, bad
    sd t3, 64(t0)
    li t1, 0xfe20
    add t1, t1, t2
    mv t4, a0
    mv t5, a1
write_loop:
    sb t4, 0(t1)
    srli t4, t4, 8
    addi t1, t1, 1
    addi t5, t5, -1
    bnez t5, write_loop
resume:
    csrr t1, mepc
    addi t1, t1, 4
    csrw mepc, t1
    ld t1, 8(t0)
    ld t2, 16(t0)
    ld t3, 24(t0)
    ld t4, 32(t0)
    ld t5, 40(t0)
    ld t6, 48(t0)
    csrrw t0, mscratch, t0
    mret
exit:
    bnez a0, bad
    li t1, 0xff28
    li t2, 1
    sd t2, 0(t1)
halt:
    j halt
bad:
    li t1, 0xff20
    li t2, 1
    sd t2, 0(t1)
    j exit_bad
exit_bad:
    li t1, 0xff28
    sd t2, 0(t1)
    j halt
```
