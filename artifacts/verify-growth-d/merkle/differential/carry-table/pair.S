.option push
.option norvc
.option norelax
.section .text.merkle_pair_registers,"ax",@progbits
.balign 4
.global merkle_pair_registers
.type merkle_pair_registers,@function
merkle_pair_registers:
addi sp, sp, -160
sd x1, 0(sp)
sd x3, 8(sp)
sd x4, 16(sp)
sd x8, 24(sp)
sd x9, 32(sp)
sd x18, 40(sp)
sd x19, 48(sp)
sd x20, 56(sp)
sd x21, 64(sp)
sd x22, 72(sp)
sd x23, 80(sp)
sd x24, 88(sp)
sd x25, 96(sp)
sd x26, 104(sp)
sd x27, 112(sp)
sd a0, 120(sp)
addi x30, a1, 0
addi x31, a2, 0
lw x5, 0(x30)
slli x3, x5, 32
srli x4, x3, 32
or x5, x3, x4
lw x6, 4(x30)
slli x3, x6, 32
srli x4, x3, 32
or x6, x3, x4
lw x7, 8(x30)
slli x3, x7, 32
srli x4, x3, 32
or x7, x3, x4
lw x8, 12(x30)
slli x3, x8, 32
srli x4, x3, 32
or x8, x3, x4
lw x9, 16(x30)
slli x3, x9, 32
srli x4, x3, 32
or x9, x3, x4
lw x11, 20(x30)
slli x3, x11, 32
srli x4, x3, 32
or x11, x3, x4
lw x12, 24(x30)
slli x3, x12, 32
srli x4, x3, 32
or x12, x3, x4
lw x13, 28(x30)
slli x3, x13, 32
srli x4, x3, 32
or x13, x3, x4
lw x14, 0(x31)
slli x3, x14, 32
srli x4, x3, 32
or x14, x3, x4
lw x15, 4(x31)
slli x3, x15, 32
srli x4, x3, 32
or x15, x3, x4
lw x16, 8(x31)
slli x3, x16, 32
srli x4, x3, 32
or x16, x3, x4
lw x17, 12(x31)
slli x3, x17, 32
srli x4, x3, 32
or x17, x3, x4
lw x18, 16(x31)
slli x3, x18, 32
srli x4, x3, 32
or x18, x3, x4
lw x19, 20(x31)
slli x3, x19, 32
srli x4, x3, 32
or x19, x3, x4
lw x20, 24(x31)
slli x3, x20, 32
srli x4, x3, 32
or x20, x3, x4
lw x21, 28(x31)
slli x3, x21, 32
srli x4, x3, 32
or x21, x3, x4
li x22, 0x6a09e667
addiw x22, x22, 0
li x23, 0xbb67ae85
addiw x23, x23, 0
li x24, 0x3c6ef372
addiw x24, x24, 0
li x25, 0xa54ff53a
addiw x25, x25, 0
li x26, 0x510e527f
addiw x26, x26, 0
li x27, 0x9b05688c
addiw x27, x27, 0
li x28, 0x1f83d9ab
addiw x28, x28, 0
li x29, 0x5be0cd19
addiw x29, x29, 0
xor x10, x23, x24
# round 0
slli x3, x26, 26
srliw x4, x26, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x27, x28
and x3, x3, x26
xor x3, x3, x28
addw x1, x1, x3
addw x1, x1, x29
lw x3, 256(x0)
addw x1, x1, x3
addw x1, x1, x5
addw x25, x25, x1
slli x3, x22, 30
srliw x4, x22, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x22, x23
and x3, x31, x10
xor x3, x3, x23
addw x30, x30, x3
addw x29, x1, x30
# round 1
slli x3, x25, 26
srliw x4, x25, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x26, x27
and x3, x3, x25
xor x3, x3, x27
addw x1, x1, x3
addw x1, x1, x28
lw x3, 260(x0)
addw x1, x1, x3
addw x1, x1, x6
addw x24, x24, x1
slli x3, x29, 30
srliw x4, x29, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x29, x22
and x3, x10, x31
xor x3, x3, x22
addw x30, x30, x3
addw x28, x1, x30
# round 2
slli x3, x24, 26
srliw x4, x24, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x25, x26
and x3, x3, x24
xor x3, x3, x26
addw x1, x1, x3
addw x1, x1, x27
lw x3, 264(x0)
addw x1, x1, x3
addw x1, x1, x7
addw x23, x23, x1
slli x3, x28, 30
srliw x4, x28, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x28, x29
and x3, x31, x10
xor x3, x3, x29
addw x30, x30, x3
addw x27, x1, x30
# round 3
slli x3, x23, 26
srliw x4, x23, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x24, x25
and x3, x3, x23
xor x3, x3, x25
addw x1, x1, x3
addw x1, x1, x26
lw x3, 268(x0)
addw x1, x1, x3
addw x1, x1, x8
addw x22, x22, x1
slli x3, x27, 30
srliw x4, x27, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x27, x28
and x3, x10, x31
xor x3, x3, x28
addw x30, x30, x3
addw x26, x1, x30
# round 4
slli x3, x22, 26
srliw x4, x22, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x23, x24
and x3, x3, x22
xor x3, x3, x24
addw x1, x1, x3
addw x1, x1, x25
lw x3, 272(x0)
addw x1, x1, x3
addw x1, x1, x9
addw x29, x29, x1
slli x3, x26, 30
srliw x4, x26, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x26, x27
and x3, x31, x10
xor x3, x3, x27
addw x30, x30, x3
addw x25, x1, x30
# round 5
slli x3, x29, 26
srliw x4, x29, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x22, x23
and x3, x3, x29
xor x3, x3, x23
addw x1, x1, x3
addw x1, x1, x24
lw x3, 276(x0)
addw x1, x1, x3
addw x1, x1, x11
addw x28, x28, x1
slli x3, x25, 30
srliw x4, x25, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x25, x26
and x3, x10, x31
xor x3, x3, x26
addw x30, x30, x3
addw x24, x1, x30
# round 6
slli x3, x28, 26
srliw x4, x28, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x29, x22
and x3, x3, x28
xor x3, x3, x22
addw x1, x1, x3
addw x1, x1, x23
lw x3, 280(x0)
addw x1, x1, x3
addw x1, x1, x12
addw x27, x27, x1
slli x3, x24, 30
srliw x4, x24, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x24, x25
and x3, x31, x10
xor x3, x3, x25
addw x30, x30, x3
addw x23, x1, x30
# round 7
slli x3, x27, 26
srliw x4, x27, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x28, x29
and x3, x3, x27
xor x3, x3, x29
addw x1, x1, x3
addw x1, x1, x22
lw x3, 284(x0)
addw x1, x1, x3
addw x1, x1, x13
addw x26, x26, x1
slli x3, x23, 30
srliw x4, x23, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x23, x24
and x3, x10, x31
xor x3, x3, x24
addw x30, x30, x3
addw x22, x1, x30
# round 8
slli x3, x26, 26
srliw x4, x26, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x27, x28
and x3, x3, x26
xor x3, x3, x28
addw x1, x1, x3
addw x1, x1, x29
lw x3, 288(x0)
addw x1, x1, x3
addw x1, x1, x14
addw x25, x25, x1
slli x3, x22, 30
srliw x4, x22, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x22, x23
and x3, x31, x10
xor x3, x3, x23
addw x30, x30, x3
addw x29, x1, x30
# round 9
slli x3, x25, 26
srliw x4, x25, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x26, x27
and x3, x3, x25
xor x3, x3, x27
addw x1, x1, x3
addw x1, x1, x28
lw x3, 292(x0)
addw x1, x1, x3
addw x1, x1, x15
addw x24, x24, x1
slli x3, x29, 30
srliw x4, x29, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x29, x22
and x3, x10, x31
xor x3, x3, x22
addw x30, x30, x3
addw x28, x1, x30
# round 10
slli x3, x24, 26
srliw x4, x24, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x25, x26
and x3, x3, x24
xor x3, x3, x26
addw x1, x1, x3
addw x1, x1, x27
lw x3, 296(x0)
addw x1, x1, x3
addw x1, x1, x16
addw x23, x23, x1
slli x3, x28, 30
srliw x4, x28, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x28, x29
and x3, x31, x10
xor x3, x3, x29
addw x30, x30, x3
addw x27, x1, x30
# round 11
slli x3, x23, 26
srliw x4, x23, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x24, x25
and x3, x3, x23
xor x3, x3, x25
addw x1, x1, x3
addw x1, x1, x26
lw x3, 300(x0)
addw x1, x1, x3
addw x1, x1, x17
addw x22, x22, x1
slli x3, x27, 30
srliw x4, x27, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x27, x28
and x3, x10, x31
xor x3, x3, x28
addw x30, x30, x3
addw x26, x1, x30
# round 12
slli x3, x22, 26
srliw x4, x22, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x23, x24
and x3, x3, x22
xor x3, x3, x24
addw x1, x1, x3
addw x1, x1, x25
lw x3, 304(x0)
addw x1, x1, x3
addw x1, x1, x18
addw x29, x29, x1
slli x3, x26, 30
srliw x4, x26, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x26, x27
and x3, x31, x10
xor x3, x3, x27
addw x30, x30, x3
addw x25, x1, x30
# round 13
slli x3, x29, 26
srliw x4, x29, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x22, x23
and x3, x3, x29
xor x3, x3, x23
addw x1, x1, x3
addw x1, x1, x24
lw x3, 308(x0)
addw x1, x1, x3
addw x1, x1, x19
addw x28, x28, x1
slli x3, x25, 30
srliw x4, x25, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x25, x26
and x3, x10, x31
xor x3, x3, x26
addw x30, x30, x3
addw x24, x1, x30
# round 14
slli x3, x28, 26
srliw x4, x28, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x29, x22
and x3, x3, x28
xor x3, x3, x22
addw x1, x1, x3
addw x1, x1, x23
lw x3, 312(x0)
addw x1, x1, x3
addw x1, x1, x20
addw x27, x27, x1
slli x3, x24, 30
srliw x4, x24, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x24, x25
and x3, x31, x10
xor x3, x3, x25
addw x30, x30, x3
addw x23, x1, x30
# round 15
slli x3, x27, 26
srliw x4, x27, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x28, x29
and x3, x3, x27
xor x3, x3, x29
addw x1, x1, x3
addw x1, x1, x22
lw x3, 316(x0)
addw x1, x1, x3
addw x1, x1, x21
addw x26, x26, x1
slli x3, x23, 30
srliw x4, x23, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x23, x24
and x3, x10, x31
xor x3, x3, x24
addw x30, x30, x3
addw x22, x1, x30
# round 16
srli x1, x6, 7
srli x4, x6, 18
xor x1, x1, x4
srliw x4, x6, 3
xor x1, x1, x4
addw x5, x5, x1
srli x1, x20, 17
srli x4, x20, 19
xor x1, x1, x4
srliw x4, x20, 10
xor x1, x1, x4
addw x5, x5, x1
addw x5, x5, x15
slli x3, x5, 32
srli x4, x3, 32
or x5, x3, x4
slli x3, x26, 26
srliw x4, x26, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x27, x28
and x3, x3, x26
xor x3, x3, x28
addw x1, x1, x3
addw x1, x1, x29
lw x3, 320(x0)
addw x1, x1, x3
addw x1, x1, x5
addw x25, x25, x1
slli x3, x22, 30
srliw x4, x22, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x22, x23
and x3, x31, x10
xor x3, x3, x23
addw x30, x30, x3
addw x29, x1, x30
# round 17
srli x1, x7, 7
srli x4, x7, 18
xor x1, x1, x4
srliw x4, x7, 3
xor x1, x1, x4
addw x6, x6, x1
srli x1, x21, 17
srli x4, x21, 19
xor x1, x1, x4
srliw x4, x21, 10
xor x1, x1, x4
addw x6, x6, x1
addw x6, x6, x16
slli x3, x6, 32
srli x4, x3, 32
or x6, x3, x4
slli x3, x25, 26
srliw x4, x25, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x26, x27
and x3, x3, x25
xor x3, x3, x27
addw x1, x1, x3
addw x1, x1, x28
lw x3, 324(x0)
addw x1, x1, x3
addw x1, x1, x6
addw x24, x24, x1
slli x3, x29, 30
srliw x4, x29, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x29, x22
and x3, x10, x31
xor x3, x3, x22
addw x30, x30, x3
addw x28, x1, x30
# round 18
srli x1, x8, 7
srli x4, x8, 18
xor x1, x1, x4
srliw x4, x8, 3
xor x1, x1, x4
addw x7, x7, x1
srli x1, x5, 17
srli x4, x5, 19
xor x1, x1, x4
srliw x4, x5, 10
xor x1, x1, x4
addw x7, x7, x1
addw x7, x7, x17
slli x3, x7, 32
srli x4, x3, 32
or x7, x3, x4
slli x3, x24, 26
srliw x4, x24, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x25, x26
and x3, x3, x24
xor x3, x3, x26
addw x1, x1, x3
addw x1, x1, x27
lw x3, 328(x0)
addw x1, x1, x3
addw x1, x1, x7
addw x23, x23, x1
slli x3, x28, 30
srliw x4, x28, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x28, x29
and x3, x31, x10
xor x3, x3, x29
addw x30, x30, x3
addw x27, x1, x30
# round 19
srli x1, x9, 7
srli x4, x9, 18
xor x1, x1, x4
srliw x4, x9, 3
xor x1, x1, x4
addw x8, x8, x1
srli x1, x6, 17
srli x4, x6, 19
xor x1, x1, x4
srliw x4, x6, 10
xor x1, x1, x4
addw x8, x8, x1
addw x8, x8, x18
slli x3, x8, 32
srli x4, x3, 32
or x8, x3, x4
slli x3, x23, 26
srliw x4, x23, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x24, x25
and x3, x3, x23
xor x3, x3, x25
addw x1, x1, x3
addw x1, x1, x26
lw x3, 332(x0)
addw x1, x1, x3
addw x1, x1, x8
addw x22, x22, x1
slli x3, x27, 30
srliw x4, x27, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x27, x28
and x3, x10, x31
xor x3, x3, x28
addw x30, x30, x3
addw x26, x1, x30
# round 20
srli x1, x11, 7
srli x4, x11, 18
xor x1, x1, x4
srliw x4, x11, 3
xor x1, x1, x4
addw x9, x9, x1
srli x1, x7, 17
srli x4, x7, 19
xor x1, x1, x4
srliw x4, x7, 10
xor x1, x1, x4
addw x9, x9, x1
addw x9, x9, x19
slli x3, x9, 32
srli x4, x3, 32
or x9, x3, x4
slli x3, x22, 26
srliw x4, x22, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x23, x24
and x3, x3, x22
xor x3, x3, x24
addw x1, x1, x3
addw x1, x1, x25
lw x3, 336(x0)
addw x1, x1, x3
addw x1, x1, x9
addw x29, x29, x1
slli x3, x26, 30
srliw x4, x26, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x26, x27
and x3, x31, x10
xor x3, x3, x27
addw x30, x30, x3
addw x25, x1, x30
# round 21
srli x1, x12, 7
srli x4, x12, 18
xor x1, x1, x4
srliw x4, x12, 3
xor x1, x1, x4
addw x11, x11, x1
srli x1, x8, 17
srli x4, x8, 19
xor x1, x1, x4
srliw x4, x8, 10
xor x1, x1, x4
addw x11, x11, x1
addw x11, x11, x20
slli x3, x11, 32
srli x4, x3, 32
or x11, x3, x4
slli x3, x29, 26
srliw x4, x29, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x22, x23
and x3, x3, x29
xor x3, x3, x23
addw x1, x1, x3
addw x1, x1, x24
lw x3, 340(x0)
addw x1, x1, x3
addw x1, x1, x11
addw x28, x28, x1
slli x3, x25, 30
srliw x4, x25, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x25, x26
and x3, x10, x31
xor x3, x3, x26
addw x30, x30, x3
addw x24, x1, x30
# round 22
srli x1, x13, 7
srli x4, x13, 18
xor x1, x1, x4
srliw x4, x13, 3
xor x1, x1, x4
addw x12, x12, x1
srli x1, x9, 17
srli x4, x9, 19
xor x1, x1, x4
srliw x4, x9, 10
xor x1, x1, x4
addw x12, x12, x1
addw x12, x12, x21
slli x3, x12, 32
srli x4, x3, 32
or x12, x3, x4
slli x3, x28, 26
srliw x4, x28, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x29, x22
and x3, x3, x28
xor x3, x3, x22
addw x1, x1, x3
addw x1, x1, x23
lw x3, 344(x0)
addw x1, x1, x3
addw x1, x1, x12
addw x27, x27, x1
slli x3, x24, 30
srliw x4, x24, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x24, x25
and x3, x31, x10
xor x3, x3, x25
addw x30, x30, x3
addw x23, x1, x30
# round 23
srli x1, x14, 7
srli x4, x14, 18
xor x1, x1, x4
srliw x4, x14, 3
xor x1, x1, x4
addw x13, x13, x1
srli x1, x11, 17
srli x4, x11, 19
xor x1, x1, x4
srliw x4, x11, 10
xor x1, x1, x4
addw x13, x13, x1
addw x13, x13, x5
slli x3, x13, 32
srli x4, x3, 32
or x13, x3, x4
slli x3, x27, 26
srliw x4, x27, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x28, x29
and x3, x3, x27
xor x3, x3, x29
addw x1, x1, x3
addw x1, x1, x22
lw x3, 348(x0)
addw x1, x1, x3
addw x1, x1, x13
addw x26, x26, x1
slli x3, x23, 30
srliw x4, x23, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x23, x24
and x3, x10, x31
xor x3, x3, x24
addw x30, x30, x3
addw x22, x1, x30
# round 24
srli x1, x15, 7
srli x4, x15, 18
xor x1, x1, x4
srliw x4, x15, 3
xor x1, x1, x4
addw x14, x14, x1
srli x1, x12, 17
srli x4, x12, 19
xor x1, x1, x4
srliw x4, x12, 10
xor x1, x1, x4
addw x14, x14, x1
addw x14, x14, x6
slli x3, x14, 32
srli x4, x3, 32
or x14, x3, x4
slli x3, x26, 26
srliw x4, x26, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x27, x28
and x3, x3, x26
xor x3, x3, x28
addw x1, x1, x3
addw x1, x1, x29
lw x3, 352(x0)
addw x1, x1, x3
addw x1, x1, x14
addw x25, x25, x1
slli x3, x22, 30
srliw x4, x22, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x22, x23
and x3, x31, x10
xor x3, x3, x23
addw x30, x30, x3
addw x29, x1, x30
# round 25
srli x1, x16, 7
srli x4, x16, 18
xor x1, x1, x4
srliw x4, x16, 3
xor x1, x1, x4
addw x15, x15, x1
srli x1, x13, 17
srli x4, x13, 19
xor x1, x1, x4
srliw x4, x13, 10
xor x1, x1, x4
addw x15, x15, x1
addw x15, x15, x7
slli x3, x15, 32
srli x4, x3, 32
or x15, x3, x4
slli x3, x25, 26
srliw x4, x25, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x26, x27
and x3, x3, x25
xor x3, x3, x27
addw x1, x1, x3
addw x1, x1, x28
lw x3, 356(x0)
addw x1, x1, x3
addw x1, x1, x15
addw x24, x24, x1
slli x3, x29, 30
srliw x4, x29, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x29, x22
and x3, x10, x31
xor x3, x3, x22
addw x30, x30, x3
addw x28, x1, x30
# round 26
srli x1, x17, 7
srli x4, x17, 18
xor x1, x1, x4
srliw x4, x17, 3
xor x1, x1, x4
addw x16, x16, x1
srli x1, x14, 17
srli x4, x14, 19
xor x1, x1, x4
srliw x4, x14, 10
xor x1, x1, x4
addw x16, x16, x1
addw x16, x16, x8
slli x3, x16, 32
srli x4, x3, 32
or x16, x3, x4
slli x3, x24, 26
srliw x4, x24, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x25, x26
and x3, x3, x24
xor x3, x3, x26
addw x1, x1, x3
addw x1, x1, x27
lw x3, 360(x0)
addw x1, x1, x3
addw x1, x1, x16
addw x23, x23, x1
slli x3, x28, 30
srliw x4, x28, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x28, x29
and x3, x31, x10
xor x3, x3, x29
addw x30, x30, x3
addw x27, x1, x30
# round 27
srli x1, x18, 7
srli x4, x18, 18
xor x1, x1, x4
srliw x4, x18, 3
xor x1, x1, x4
addw x17, x17, x1
srli x1, x15, 17
srli x4, x15, 19
xor x1, x1, x4
srliw x4, x15, 10
xor x1, x1, x4
addw x17, x17, x1
addw x17, x17, x9
slli x3, x17, 32
srli x4, x3, 32
or x17, x3, x4
slli x3, x23, 26
srliw x4, x23, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x24, x25
and x3, x3, x23
xor x3, x3, x25
addw x1, x1, x3
addw x1, x1, x26
lw x3, 364(x0)
addw x1, x1, x3
addw x1, x1, x17
addw x22, x22, x1
slli x3, x27, 30
srliw x4, x27, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x27, x28
and x3, x10, x31
xor x3, x3, x28
addw x30, x30, x3
addw x26, x1, x30
# round 28
srli x1, x19, 7
srli x4, x19, 18
xor x1, x1, x4
srliw x4, x19, 3
xor x1, x1, x4
addw x18, x18, x1
srli x1, x16, 17
srli x4, x16, 19
xor x1, x1, x4
srliw x4, x16, 10
xor x1, x1, x4
addw x18, x18, x1
addw x18, x18, x11
slli x3, x18, 32
srli x4, x3, 32
or x18, x3, x4
slli x3, x22, 26
srliw x4, x22, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x23, x24
and x3, x3, x22
xor x3, x3, x24
addw x1, x1, x3
addw x1, x1, x25
lw x3, 368(x0)
addw x1, x1, x3
addw x1, x1, x18
addw x29, x29, x1
slli x3, x26, 30
srliw x4, x26, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x26, x27
and x3, x31, x10
xor x3, x3, x27
addw x30, x30, x3
addw x25, x1, x30
# round 29
srli x1, x20, 7
srli x4, x20, 18
xor x1, x1, x4
srliw x4, x20, 3
xor x1, x1, x4
addw x19, x19, x1
srli x1, x17, 17
srli x4, x17, 19
xor x1, x1, x4
srliw x4, x17, 10
xor x1, x1, x4
addw x19, x19, x1
addw x19, x19, x12
slli x3, x19, 32
srli x4, x3, 32
or x19, x3, x4
slli x3, x29, 26
srliw x4, x29, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x22, x23
and x3, x3, x29
xor x3, x3, x23
addw x1, x1, x3
addw x1, x1, x24
lw x3, 372(x0)
addw x1, x1, x3
addw x1, x1, x19
addw x28, x28, x1
slli x3, x25, 30
srliw x4, x25, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x25, x26
and x3, x10, x31
xor x3, x3, x26
addw x30, x30, x3
addw x24, x1, x30
# round 30
srli x1, x21, 7
srli x4, x21, 18
xor x1, x1, x4
srliw x4, x21, 3
xor x1, x1, x4
addw x20, x20, x1
srli x1, x18, 17
srli x4, x18, 19
xor x1, x1, x4
srliw x4, x18, 10
xor x1, x1, x4
addw x20, x20, x1
addw x20, x20, x13
slli x3, x20, 32
srli x4, x3, 32
or x20, x3, x4
slli x3, x28, 26
srliw x4, x28, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x29, x22
and x3, x3, x28
xor x3, x3, x22
addw x1, x1, x3
addw x1, x1, x23
lw x3, 376(x0)
addw x1, x1, x3
addw x1, x1, x20
addw x27, x27, x1
slli x3, x24, 30
srliw x4, x24, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x24, x25
and x3, x31, x10
xor x3, x3, x25
addw x30, x30, x3
addw x23, x1, x30
# round 31
srli x1, x5, 7
srli x4, x5, 18
xor x1, x1, x4
srliw x4, x5, 3
xor x1, x1, x4
addw x21, x21, x1
srli x1, x19, 17
srli x4, x19, 19
xor x1, x1, x4
srliw x4, x19, 10
xor x1, x1, x4
addw x21, x21, x1
addw x21, x21, x14
slli x3, x21, 32
srli x4, x3, 32
or x21, x3, x4
slli x3, x27, 26
srliw x4, x27, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x28, x29
and x3, x3, x27
xor x3, x3, x29
addw x1, x1, x3
addw x1, x1, x22
lw x3, 380(x0)
addw x1, x1, x3
addw x1, x1, x21
addw x26, x26, x1
slli x3, x23, 30
srliw x4, x23, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x23, x24
and x3, x10, x31
xor x3, x3, x24
addw x30, x30, x3
addw x22, x1, x30
# round 32
srli x1, x6, 7
srli x4, x6, 18
xor x1, x1, x4
srliw x4, x6, 3
xor x1, x1, x4
addw x5, x5, x1
srli x1, x20, 17
srli x4, x20, 19
xor x1, x1, x4
srliw x4, x20, 10
xor x1, x1, x4
addw x5, x5, x1
addw x5, x5, x15
slli x3, x5, 32
srli x4, x3, 32
or x5, x3, x4
slli x3, x26, 26
srliw x4, x26, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x27, x28
and x3, x3, x26
xor x3, x3, x28
addw x1, x1, x3
addw x1, x1, x29
lw x3, 384(x0)
addw x1, x1, x3
addw x1, x1, x5
addw x25, x25, x1
slli x3, x22, 30
srliw x4, x22, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x22, x23
and x3, x31, x10
xor x3, x3, x23
addw x30, x30, x3
addw x29, x1, x30
# round 33
srli x1, x7, 7
srli x4, x7, 18
xor x1, x1, x4
srliw x4, x7, 3
xor x1, x1, x4
addw x6, x6, x1
srli x1, x21, 17
srli x4, x21, 19
xor x1, x1, x4
srliw x4, x21, 10
xor x1, x1, x4
addw x6, x6, x1
addw x6, x6, x16
slli x3, x6, 32
srli x4, x3, 32
or x6, x3, x4
slli x3, x25, 26
srliw x4, x25, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x26, x27
and x3, x3, x25
xor x3, x3, x27
addw x1, x1, x3
addw x1, x1, x28
lw x3, 388(x0)
addw x1, x1, x3
addw x1, x1, x6
addw x24, x24, x1
slli x3, x29, 30
srliw x4, x29, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x29, x22
and x3, x10, x31
xor x3, x3, x22
addw x30, x30, x3
addw x28, x1, x30
# round 34
srli x1, x8, 7
srli x4, x8, 18
xor x1, x1, x4
srliw x4, x8, 3
xor x1, x1, x4
addw x7, x7, x1
srli x1, x5, 17
srli x4, x5, 19
xor x1, x1, x4
srliw x4, x5, 10
xor x1, x1, x4
addw x7, x7, x1
addw x7, x7, x17
slli x3, x7, 32
srli x4, x3, 32
or x7, x3, x4
slli x3, x24, 26
srliw x4, x24, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x25, x26
and x3, x3, x24
xor x3, x3, x26
addw x1, x1, x3
addw x1, x1, x27
lw x3, 392(x0)
addw x1, x1, x3
addw x1, x1, x7
addw x23, x23, x1
slli x3, x28, 30
srliw x4, x28, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x28, x29
and x3, x31, x10
xor x3, x3, x29
addw x30, x30, x3
addw x27, x1, x30
# round 35
srli x1, x9, 7
srli x4, x9, 18
xor x1, x1, x4
srliw x4, x9, 3
xor x1, x1, x4
addw x8, x8, x1
srli x1, x6, 17
srli x4, x6, 19
xor x1, x1, x4
srliw x4, x6, 10
xor x1, x1, x4
addw x8, x8, x1
addw x8, x8, x18
slli x3, x8, 32
srli x4, x3, 32
or x8, x3, x4
slli x3, x23, 26
srliw x4, x23, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x24, x25
and x3, x3, x23
xor x3, x3, x25
addw x1, x1, x3
addw x1, x1, x26
lw x3, 396(x0)
addw x1, x1, x3
addw x1, x1, x8
addw x22, x22, x1
slli x3, x27, 30
srliw x4, x27, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x27, x28
and x3, x10, x31
xor x3, x3, x28
addw x30, x30, x3
addw x26, x1, x30
# round 36
srli x1, x11, 7
srli x4, x11, 18
xor x1, x1, x4
srliw x4, x11, 3
xor x1, x1, x4
addw x9, x9, x1
srli x1, x7, 17
srli x4, x7, 19
xor x1, x1, x4
srliw x4, x7, 10
xor x1, x1, x4
addw x9, x9, x1
addw x9, x9, x19
slli x3, x9, 32
srli x4, x3, 32
or x9, x3, x4
slli x3, x22, 26
srliw x4, x22, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x23, x24
and x3, x3, x22
xor x3, x3, x24
addw x1, x1, x3
addw x1, x1, x25
lw x3, 400(x0)
addw x1, x1, x3
addw x1, x1, x9
addw x29, x29, x1
slli x3, x26, 30
srliw x4, x26, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x26, x27
and x3, x31, x10
xor x3, x3, x27
addw x30, x30, x3
addw x25, x1, x30
# round 37
srli x1, x12, 7
srli x4, x12, 18
xor x1, x1, x4
srliw x4, x12, 3
xor x1, x1, x4
addw x11, x11, x1
srli x1, x8, 17
srli x4, x8, 19
xor x1, x1, x4
srliw x4, x8, 10
xor x1, x1, x4
addw x11, x11, x1
addw x11, x11, x20
slli x3, x11, 32
srli x4, x3, 32
or x11, x3, x4
slli x3, x29, 26
srliw x4, x29, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x22, x23
and x3, x3, x29
xor x3, x3, x23
addw x1, x1, x3
addw x1, x1, x24
lw x3, 404(x0)
addw x1, x1, x3
addw x1, x1, x11
addw x28, x28, x1
slli x3, x25, 30
srliw x4, x25, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x25, x26
and x3, x10, x31
xor x3, x3, x26
addw x30, x30, x3
addw x24, x1, x30
# round 38
srli x1, x13, 7
srli x4, x13, 18
xor x1, x1, x4
srliw x4, x13, 3
xor x1, x1, x4
addw x12, x12, x1
srli x1, x9, 17
srli x4, x9, 19
xor x1, x1, x4
srliw x4, x9, 10
xor x1, x1, x4
addw x12, x12, x1
addw x12, x12, x21
slli x3, x12, 32
srli x4, x3, 32
or x12, x3, x4
slli x3, x28, 26
srliw x4, x28, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x29, x22
and x3, x3, x28
xor x3, x3, x22
addw x1, x1, x3
addw x1, x1, x23
lw x3, 408(x0)
addw x1, x1, x3
addw x1, x1, x12
addw x27, x27, x1
slli x3, x24, 30
srliw x4, x24, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x24, x25
and x3, x31, x10
xor x3, x3, x25
addw x30, x30, x3
addw x23, x1, x30
# round 39
srli x1, x14, 7
srli x4, x14, 18
xor x1, x1, x4
srliw x4, x14, 3
xor x1, x1, x4
addw x13, x13, x1
srli x1, x11, 17
srli x4, x11, 19
xor x1, x1, x4
srliw x4, x11, 10
xor x1, x1, x4
addw x13, x13, x1
addw x13, x13, x5
slli x3, x13, 32
srli x4, x3, 32
or x13, x3, x4
slli x3, x27, 26
srliw x4, x27, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x28, x29
and x3, x3, x27
xor x3, x3, x29
addw x1, x1, x3
addw x1, x1, x22
lw x3, 412(x0)
addw x1, x1, x3
addw x1, x1, x13
addw x26, x26, x1
slli x3, x23, 30
srliw x4, x23, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x23, x24
and x3, x10, x31
xor x3, x3, x24
addw x30, x30, x3
addw x22, x1, x30
# round 40
srli x1, x15, 7
srli x4, x15, 18
xor x1, x1, x4
srliw x4, x15, 3
xor x1, x1, x4
addw x14, x14, x1
srli x1, x12, 17
srli x4, x12, 19
xor x1, x1, x4
srliw x4, x12, 10
xor x1, x1, x4
addw x14, x14, x1
addw x14, x14, x6
slli x3, x14, 32
srli x4, x3, 32
or x14, x3, x4
slli x3, x26, 26
srliw x4, x26, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x27, x28
and x3, x3, x26
xor x3, x3, x28
addw x1, x1, x3
addw x1, x1, x29
lw x3, 416(x0)
addw x1, x1, x3
addw x1, x1, x14
addw x25, x25, x1
slli x3, x22, 30
srliw x4, x22, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x22, x23
and x3, x31, x10
xor x3, x3, x23
addw x30, x30, x3
addw x29, x1, x30
# round 41
srli x1, x16, 7
srli x4, x16, 18
xor x1, x1, x4
srliw x4, x16, 3
xor x1, x1, x4
addw x15, x15, x1
srli x1, x13, 17
srli x4, x13, 19
xor x1, x1, x4
srliw x4, x13, 10
xor x1, x1, x4
addw x15, x15, x1
addw x15, x15, x7
slli x3, x15, 32
srli x4, x3, 32
or x15, x3, x4
slli x3, x25, 26
srliw x4, x25, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x26, x27
and x3, x3, x25
xor x3, x3, x27
addw x1, x1, x3
addw x1, x1, x28
lw x3, 420(x0)
addw x1, x1, x3
addw x1, x1, x15
addw x24, x24, x1
slli x3, x29, 30
srliw x4, x29, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x29, x22
and x3, x10, x31
xor x3, x3, x22
addw x30, x30, x3
addw x28, x1, x30
# round 42
srli x1, x17, 7
srli x4, x17, 18
xor x1, x1, x4
srliw x4, x17, 3
xor x1, x1, x4
addw x16, x16, x1
srli x1, x14, 17
srli x4, x14, 19
xor x1, x1, x4
srliw x4, x14, 10
xor x1, x1, x4
addw x16, x16, x1
addw x16, x16, x8
slli x3, x16, 32
srli x4, x3, 32
or x16, x3, x4
slli x3, x24, 26
srliw x4, x24, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x25, x26
and x3, x3, x24
xor x3, x3, x26
addw x1, x1, x3
addw x1, x1, x27
lw x3, 424(x0)
addw x1, x1, x3
addw x1, x1, x16
addw x23, x23, x1
slli x3, x28, 30
srliw x4, x28, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x28, x29
and x3, x31, x10
xor x3, x3, x29
addw x30, x30, x3
addw x27, x1, x30
# round 43
srli x1, x18, 7
srli x4, x18, 18
xor x1, x1, x4
srliw x4, x18, 3
xor x1, x1, x4
addw x17, x17, x1
srli x1, x15, 17
srli x4, x15, 19
xor x1, x1, x4
srliw x4, x15, 10
xor x1, x1, x4
addw x17, x17, x1
addw x17, x17, x9
slli x3, x17, 32
srli x4, x3, 32
or x17, x3, x4
slli x3, x23, 26
srliw x4, x23, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x24, x25
and x3, x3, x23
xor x3, x3, x25
addw x1, x1, x3
addw x1, x1, x26
lw x3, 428(x0)
addw x1, x1, x3
addw x1, x1, x17
addw x22, x22, x1
slli x3, x27, 30
srliw x4, x27, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x27, x28
and x3, x10, x31
xor x3, x3, x28
addw x30, x30, x3
addw x26, x1, x30
# round 44
srli x1, x19, 7
srli x4, x19, 18
xor x1, x1, x4
srliw x4, x19, 3
xor x1, x1, x4
addw x18, x18, x1
srli x1, x16, 17
srli x4, x16, 19
xor x1, x1, x4
srliw x4, x16, 10
xor x1, x1, x4
addw x18, x18, x1
addw x18, x18, x11
slli x3, x18, 32
srli x4, x3, 32
or x18, x3, x4
slli x3, x22, 26
srliw x4, x22, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x23, x24
and x3, x3, x22
xor x3, x3, x24
addw x1, x1, x3
addw x1, x1, x25
lw x3, 432(x0)
addw x1, x1, x3
addw x1, x1, x18
addw x29, x29, x1
slli x3, x26, 30
srliw x4, x26, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x26, x27
and x3, x31, x10
xor x3, x3, x27
addw x30, x30, x3
addw x25, x1, x30
# round 45
srli x1, x20, 7
srli x4, x20, 18
xor x1, x1, x4
srliw x4, x20, 3
xor x1, x1, x4
addw x19, x19, x1
srli x1, x17, 17
srli x4, x17, 19
xor x1, x1, x4
srliw x4, x17, 10
xor x1, x1, x4
addw x19, x19, x1
addw x19, x19, x12
slli x3, x19, 32
srli x4, x3, 32
or x19, x3, x4
slli x3, x29, 26
srliw x4, x29, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x22, x23
and x3, x3, x29
xor x3, x3, x23
addw x1, x1, x3
addw x1, x1, x24
lw x3, 436(x0)
addw x1, x1, x3
addw x1, x1, x19
addw x28, x28, x1
slli x3, x25, 30
srliw x4, x25, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x25, x26
and x3, x10, x31
xor x3, x3, x26
addw x30, x30, x3
addw x24, x1, x30
# round 46
srli x1, x21, 7
srli x4, x21, 18
xor x1, x1, x4
srliw x4, x21, 3
xor x1, x1, x4
addw x20, x20, x1
srli x1, x18, 17
srli x4, x18, 19
xor x1, x1, x4
srliw x4, x18, 10
xor x1, x1, x4
addw x20, x20, x1
addw x20, x20, x13
slli x3, x20, 32
srli x4, x3, 32
or x20, x3, x4
slli x3, x28, 26
srliw x4, x28, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x29, x22
and x3, x3, x28
xor x3, x3, x22
addw x1, x1, x3
addw x1, x1, x23
lw x3, 440(x0)
addw x1, x1, x3
addw x1, x1, x20
addw x27, x27, x1
slli x3, x24, 30
srliw x4, x24, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x24, x25
and x3, x31, x10
xor x3, x3, x25
addw x30, x30, x3
addw x23, x1, x30
# round 47
srli x1, x5, 7
srli x4, x5, 18
xor x1, x1, x4
srliw x4, x5, 3
xor x1, x1, x4
addw x21, x21, x1
srli x1, x19, 17
srli x4, x19, 19
xor x1, x1, x4
srliw x4, x19, 10
xor x1, x1, x4
addw x21, x21, x1
addw x21, x21, x14
slli x3, x21, 32
srli x4, x3, 32
or x21, x3, x4
slli x3, x27, 26
srliw x4, x27, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x28, x29
and x3, x3, x27
xor x3, x3, x29
addw x1, x1, x3
addw x1, x1, x22
lw x3, 444(x0)
addw x1, x1, x3
addw x1, x1, x21
addw x26, x26, x1
slli x3, x23, 30
srliw x4, x23, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x23, x24
and x3, x10, x31
xor x3, x3, x24
addw x30, x30, x3
addw x22, x1, x30
# round 48
srli x1, x6, 7
srli x4, x6, 18
xor x1, x1, x4
srliw x4, x6, 3
xor x1, x1, x4
addw x5, x5, x1
srli x1, x20, 17
srli x4, x20, 19
xor x1, x1, x4
srliw x4, x20, 10
xor x1, x1, x4
addw x5, x5, x1
addw x5, x5, x15
slli x3, x5, 32
srli x4, x3, 32
or x5, x3, x4
slli x3, x26, 26
srliw x4, x26, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x27, x28
and x3, x3, x26
xor x3, x3, x28
addw x1, x1, x3
addw x1, x1, x29
lw x3, 448(x0)
addw x1, x1, x3
addw x1, x1, x5
addw x25, x25, x1
slli x3, x22, 30
srliw x4, x22, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x22, x23
and x3, x31, x10
xor x3, x3, x23
addw x30, x30, x3
addw x29, x1, x30
# round 49
srli x1, x7, 7
srli x4, x7, 18
xor x1, x1, x4
srliw x4, x7, 3
xor x1, x1, x4
addw x6, x6, x1
srli x1, x21, 17
srli x4, x21, 19
xor x1, x1, x4
srliw x4, x21, 10
xor x1, x1, x4
addw x6, x6, x1
addw x6, x6, x16
slli x3, x6, 32
srli x4, x3, 32
or x6, x3, x4
slli x3, x25, 26
srliw x4, x25, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x26, x27
and x3, x3, x25
xor x3, x3, x27
addw x1, x1, x3
addw x1, x1, x28
lw x3, 452(x0)
addw x1, x1, x3
addw x1, x1, x6
addw x24, x24, x1
slli x3, x29, 30
srliw x4, x29, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x29, x22
and x3, x10, x31
xor x3, x3, x22
addw x30, x30, x3
addw x28, x1, x30
# round 50
srli x1, x8, 7
srli x4, x8, 18
xor x1, x1, x4
srliw x4, x8, 3
xor x1, x1, x4
addw x7, x7, x1
srli x1, x5, 17
srli x4, x5, 19
xor x1, x1, x4
srliw x4, x5, 10
xor x1, x1, x4
addw x7, x7, x1
addw x7, x7, x17
slli x3, x7, 32
srli x4, x3, 32
or x7, x3, x4
slli x3, x24, 26
srliw x4, x24, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x25, x26
and x3, x3, x24
xor x3, x3, x26
addw x1, x1, x3
addw x1, x1, x27
lw x3, 456(x0)
addw x1, x1, x3
addw x1, x1, x7
addw x23, x23, x1
slli x3, x28, 30
srliw x4, x28, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x28, x29
and x3, x31, x10
xor x3, x3, x29
addw x30, x30, x3
addw x27, x1, x30
# round 51
srli x1, x9, 7
srli x4, x9, 18
xor x1, x1, x4
srliw x4, x9, 3
xor x1, x1, x4
addw x8, x8, x1
srli x1, x6, 17
srli x4, x6, 19
xor x1, x1, x4
srliw x4, x6, 10
xor x1, x1, x4
addw x8, x8, x1
addw x8, x8, x18
slli x3, x8, 32
srli x4, x3, 32
or x8, x3, x4
slli x3, x23, 26
srliw x4, x23, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x24, x25
and x3, x3, x23
xor x3, x3, x25
addw x1, x1, x3
addw x1, x1, x26
lw x3, 460(x0)
addw x1, x1, x3
addw x1, x1, x8
addw x22, x22, x1
slli x3, x27, 30
srliw x4, x27, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x27, x28
and x3, x10, x31
xor x3, x3, x28
addw x30, x30, x3
addw x26, x1, x30
# round 52
srli x1, x11, 7
srli x4, x11, 18
xor x1, x1, x4
srliw x4, x11, 3
xor x1, x1, x4
addw x9, x9, x1
srli x1, x7, 17
srli x4, x7, 19
xor x1, x1, x4
srliw x4, x7, 10
xor x1, x1, x4
addw x9, x9, x1
addw x9, x9, x19
slli x3, x9, 32
srli x4, x3, 32
or x9, x3, x4
slli x3, x22, 26
srliw x4, x22, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x23, x24
and x3, x3, x22
xor x3, x3, x24
addw x1, x1, x3
addw x1, x1, x25
lw x3, 464(x0)
addw x1, x1, x3
addw x1, x1, x9
addw x29, x29, x1
slli x3, x26, 30
srliw x4, x26, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x26, x27
and x3, x31, x10
xor x3, x3, x27
addw x30, x30, x3
addw x25, x1, x30
# round 53
srli x1, x12, 7
srli x4, x12, 18
xor x1, x1, x4
srliw x4, x12, 3
xor x1, x1, x4
addw x11, x11, x1
srli x1, x8, 17
srli x4, x8, 19
xor x1, x1, x4
srliw x4, x8, 10
xor x1, x1, x4
addw x11, x11, x1
addw x11, x11, x20
slli x3, x11, 32
srli x4, x3, 32
or x11, x3, x4
slli x3, x29, 26
srliw x4, x29, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x22, x23
and x3, x3, x29
xor x3, x3, x23
addw x1, x1, x3
addw x1, x1, x24
lw x3, 468(x0)
addw x1, x1, x3
addw x1, x1, x11
addw x28, x28, x1
slli x3, x25, 30
srliw x4, x25, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x25, x26
and x3, x10, x31
xor x3, x3, x26
addw x30, x30, x3
addw x24, x1, x30
# round 54
srli x1, x13, 7
srli x4, x13, 18
xor x1, x1, x4
srliw x4, x13, 3
xor x1, x1, x4
addw x12, x12, x1
srli x1, x9, 17
srli x4, x9, 19
xor x1, x1, x4
srliw x4, x9, 10
xor x1, x1, x4
addw x12, x12, x1
addw x12, x12, x21
slli x3, x12, 32
srli x4, x3, 32
or x12, x3, x4
slli x3, x28, 26
srliw x4, x28, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x29, x22
and x3, x3, x28
xor x3, x3, x22
addw x1, x1, x3
addw x1, x1, x23
lw x3, 472(x0)
addw x1, x1, x3
addw x1, x1, x12
addw x27, x27, x1
slli x3, x24, 30
srliw x4, x24, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x24, x25
and x3, x31, x10
xor x3, x3, x25
addw x30, x30, x3
addw x23, x1, x30
# round 55
srli x1, x14, 7
srli x4, x14, 18
xor x1, x1, x4
srliw x4, x14, 3
xor x1, x1, x4
addw x13, x13, x1
srli x1, x11, 17
srli x4, x11, 19
xor x1, x1, x4
srliw x4, x11, 10
xor x1, x1, x4
addw x13, x13, x1
addw x13, x13, x5
slli x3, x13, 32
srli x4, x3, 32
or x13, x3, x4
slli x3, x27, 26
srliw x4, x27, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x28, x29
and x3, x3, x27
xor x3, x3, x29
addw x1, x1, x3
addw x1, x1, x22
lw x3, 476(x0)
addw x1, x1, x3
addw x1, x1, x13
addw x26, x26, x1
slli x3, x23, 30
srliw x4, x23, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x23, x24
and x3, x10, x31
xor x3, x3, x24
addw x30, x30, x3
addw x22, x1, x30
# round 56
srli x1, x15, 7
srli x4, x15, 18
xor x1, x1, x4
srliw x4, x15, 3
xor x1, x1, x4
addw x14, x14, x1
srli x1, x12, 17
srli x4, x12, 19
xor x1, x1, x4
srliw x4, x12, 10
xor x1, x1, x4
addw x14, x14, x1
addw x14, x14, x6
slli x3, x14, 32
srli x4, x3, 32
or x14, x3, x4
slli x3, x26, 26
srliw x4, x26, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x27, x28
and x3, x3, x26
xor x3, x3, x28
addw x1, x1, x3
addw x1, x1, x29
lw x3, 480(x0)
addw x1, x1, x3
addw x1, x1, x14
addw x25, x25, x1
slli x3, x22, 30
srliw x4, x22, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x22, x23
and x3, x31, x10
xor x3, x3, x23
addw x30, x30, x3
addw x29, x1, x30
# round 57
srli x1, x16, 7
srli x4, x16, 18
xor x1, x1, x4
srliw x4, x16, 3
xor x1, x1, x4
addw x15, x15, x1
srli x1, x13, 17
srli x4, x13, 19
xor x1, x1, x4
srliw x4, x13, 10
xor x1, x1, x4
addw x15, x15, x1
addw x15, x15, x7
slli x3, x15, 32
srli x4, x3, 32
or x15, x3, x4
slli x3, x25, 26
srliw x4, x25, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x26, x27
and x3, x3, x25
xor x3, x3, x27
addw x1, x1, x3
addw x1, x1, x28
lw x3, 484(x0)
addw x1, x1, x3
addw x1, x1, x15
addw x24, x24, x1
slli x3, x29, 30
srliw x4, x29, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x29, x22
and x3, x10, x31
xor x3, x3, x22
addw x30, x30, x3
addw x28, x1, x30
# round 58
srli x1, x17, 7
srli x4, x17, 18
xor x1, x1, x4
srliw x4, x17, 3
xor x1, x1, x4
addw x16, x16, x1
srli x1, x14, 17
srli x4, x14, 19
xor x1, x1, x4
srliw x4, x14, 10
xor x1, x1, x4
addw x16, x16, x1
addw x16, x16, x8
slli x3, x16, 32
srli x4, x3, 32
or x16, x3, x4
slli x3, x24, 26
srliw x4, x24, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x25, x26
and x3, x3, x24
xor x3, x3, x26
addw x1, x1, x3
addw x1, x1, x27
lw x3, 488(x0)
addw x1, x1, x3
addw x1, x1, x16
addw x23, x23, x1
slli x3, x28, 30
srliw x4, x28, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x28, x29
and x3, x31, x10
xor x3, x3, x29
addw x30, x30, x3
addw x27, x1, x30
# round 59
srli x1, x18, 7
srli x4, x18, 18
xor x1, x1, x4
srliw x4, x18, 3
xor x1, x1, x4
addw x17, x17, x1
srli x1, x15, 17
srli x4, x15, 19
xor x1, x1, x4
srliw x4, x15, 10
xor x1, x1, x4
addw x17, x17, x1
addw x17, x17, x9
slli x3, x17, 32
srli x4, x3, 32
or x17, x3, x4
slli x3, x23, 26
srliw x4, x23, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x24, x25
and x3, x3, x23
xor x3, x3, x25
addw x1, x1, x3
addw x1, x1, x26
lw x3, 492(x0)
addw x1, x1, x3
addw x1, x1, x17
addw x22, x22, x1
slli x3, x27, 30
srliw x4, x27, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x27, x28
and x3, x10, x31
xor x3, x3, x28
addw x30, x30, x3
addw x26, x1, x30
# round 60
srli x1, x19, 7
srli x4, x19, 18
xor x1, x1, x4
srliw x4, x19, 3
xor x1, x1, x4
addw x18, x18, x1
srli x1, x16, 17
srli x4, x16, 19
xor x1, x1, x4
srliw x4, x16, 10
xor x1, x1, x4
addw x18, x18, x1
addw x18, x18, x11
slli x3, x18, 32
srli x4, x3, 32
or x18, x3, x4
slli x3, x22, 26
srliw x4, x22, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x23, x24
and x3, x3, x22
xor x3, x3, x24
addw x1, x1, x3
addw x1, x1, x25
lw x3, 496(x0)
addw x1, x1, x3
addw x1, x1, x18
addw x29, x29, x1
slli x3, x26, 30
srliw x4, x26, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x26, x27
and x3, x31, x10
xor x3, x3, x27
addw x30, x30, x3
addw x25, x1, x30
# round 61
srli x1, x20, 7
srli x4, x20, 18
xor x1, x1, x4
srliw x4, x20, 3
xor x1, x1, x4
addw x19, x19, x1
srli x1, x17, 17
srli x4, x17, 19
xor x1, x1, x4
srliw x4, x17, 10
xor x1, x1, x4
addw x19, x19, x1
addw x19, x19, x12
slli x3, x19, 32
srli x4, x3, 32
or x19, x3, x4
slli x3, x29, 26
srliw x4, x29, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x22, x23
and x3, x3, x29
xor x3, x3, x23
addw x1, x1, x3
addw x1, x1, x24
lw x3, 500(x0)
addw x1, x1, x3
addw x1, x1, x19
addw x28, x28, x1
slli x3, x25, 30
srliw x4, x25, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x25, x26
and x3, x10, x31
xor x3, x3, x26
addw x30, x30, x3
addw x24, x1, x30
# round 62
srli x1, x21, 7
srli x4, x21, 18
xor x1, x1, x4
srliw x4, x21, 3
xor x1, x1, x4
addw x20, x20, x1
srli x1, x18, 17
srli x4, x18, 19
xor x1, x1, x4
srliw x4, x18, 10
xor x1, x1, x4
addw x20, x20, x1
addw x20, x20, x13
slli x3, x20, 32
srli x4, x3, 32
or x20, x3, x4
slli x3, x28, 26
srliw x4, x28, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x29, x22
and x3, x3, x28
xor x3, x3, x22
addw x1, x1, x3
addw x1, x1, x23
lw x3, 504(x0)
addw x1, x1, x3
addw x1, x1, x20
addw x27, x27, x1
slli x3, x24, 30
srliw x4, x24, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x24, x25
and x3, x31, x10
xor x3, x3, x25
addw x30, x30, x3
addw x23, x1, x30
# round 63
srli x1, x5, 7
srli x4, x5, 18
xor x1, x1, x4
srliw x4, x5, 3
xor x1, x1, x4
addw x21, x21, x1
srli x1, x19, 17
srli x4, x19, 19
xor x1, x1, x4
srliw x4, x19, 10
xor x1, x1, x4
addw x21, x21, x1
addw x21, x21, x14
slli x3, x21, 32
srli x4, x3, 32
or x21, x3, x4
slli x3, x27, 26
srliw x4, x27, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x28, x29
and x3, x3, x27
xor x3, x3, x29
addw x1, x1, x3
addw x1, x1, x22
lw x3, 508(x0)
addw x1, x1, x3
addw x1, x1, x21
addw x26, x26, x1
slli x3, x23, 30
srliw x4, x23, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x23, x24
and x3, x10, x31
xor x3, x3, x24
addw x30, x30, x3
addw x22, x1, x30
li x1, 0x6a09e667
addw x22, x22, x1
addi x5, x22, 0
li x1, 0xbb67ae85
addw x23, x23, x1
addi x6, x23, 0
li x1, 0x3c6ef372
addw x24, x24, x1
addi x7, x24, 0
li x1, 0xa54ff53a
addw x25, x25, x1
addi x8, x25, 0
li x1, 0x510e527f
addw x26, x26, x1
addi x9, x26, 0
li x1, 0x9b05688c
addw x27, x27, x1
addi x11, x27, 0
li x1, 0x1f83d9ab
addw x28, x28, x1
addi x12, x28, 0
li x1, 0x5be0cd19
addw x29, x29, x1
addi x13, x29, 0
addi x14, x0, 512
addi x15, x0, 768
xor x10, x23, x24
.Lmerkle_padding_loop:
slli x3, x26, 26
srliw x4, x26, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x27, x28
and x3, x3, x26
xor x3, x3, x28
addw x1, x1, x3
addw x1, x1, x29
lw x3, 0(x14)
addw x1, x1, x3
addw x25, x25, x1
slli x3, x22, 30
srliw x4, x22, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x22, x23
and x3, x31, x10
xor x3, x3, x23
addw x30, x30, x3
addw x29, x1, x30
slli x3, x25, 26
srliw x4, x25, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x26, x27
and x3, x3, x25
xor x3, x3, x27
addw x1, x1, x3
addw x1, x1, x28
lw x3, 4(x14)
addw x1, x1, x3
addw x24, x24, x1
slli x3, x29, 30
srliw x4, x29, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x29, x22
and x3, x10, x31
xor x3, x3, x22
addw x30, x30, x3
addw x28, x1, x30
slli x3, x24, 26
srliw x4, x24, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x25, x26
and x3, x3, x24
xor x3, x3, x26
addw x1, x1, x3
addw x1, x1, x27
lw x3, 8(x14)
addw x1, x1, x3
addw x23, x23, x1
slli x3, x28, 30
srliw x4, x28, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x28, x29
and x3, x31, x10
xor x3, x3, x29
addw x30, x30, x3
addw x27, x1, x30
slli x3, x23, 26
srliw x4, x23, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x24, x25
and x3, x3, x23
xor x3, x3, x25
addw x1, x1, x3
addw x1, x1, x26
lw x3, 12(x14)
addw x1, x1, x3
addw x22, x22, x1
slli x3, x27, 30
srliw x4, x27, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x27, x28
and x3, x10, x31
xor x3, x3, x28
addw x30, x30, x3
addw x26, x1, x30
slli x3, x22, 26
srliw x4, x22, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x23, x24
and x3, x3, x22
xor x3, x3, x24
addw x1, x1, x3
addw x1, x1, x25
lw x3, 16(x14)
addw x1, x1, x3
addw x29, x29, x1
slli x3, x26, 30
srliw x4, x26, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x26, x27
and x3, x31, x10
xor x3, x3, x27
addw x30, x30, x3
addw x25, x1, x30
slli x3, x29, 26
srliw x4, x29, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x22, x23
and x3, x3, x29
xor x3, x3, x23
addw x1, x1, x3
addw x1, x1, x24
lw x3, 20(x14)
addw x1, x1, x3
addw x28, x28, x1
slli x3, x25, 30
srliw x4, x25, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x25, x26
and x3, x10, x31
xor x3, x3, x26
addw x30, x30, x3
addw x24, x1, x30
slli x3, x28, 26
srliw x4, x28, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x29, x22
and x3, x3, x28
xor x3, x3, x22
addw x1, x1, x3
addw x1, x1, x23
lw x3, 24(x14)
addw x1, x1, x3
addw x27, x27, x1
slli x3, x24, 30
srliw x4, x24, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x24, x25
and x3, x31, x10
xor x3, x3, x25
addw x30, x30, x3
addw x23, x1, x30
slli x3, x27, 26
srliw x4, x27, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x28, x29
and x3, x3, x27
xor x3, x3, x29
addw x1, x1, x3
addw x1, x1, x22
lw x3, 28(x14)
addw x1, x1, x3
addw x26, x26, x1
slli x3, x23, 30
srliw x4, x23, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x23, x24
and x3, x10, x31
xor x3, x3, x24
addw x30, x30, x3
addw x22, x1, x30
addi x14, x14, 32
bne x14, x15, .Lmerkle_padding_loop
ld a0, 120(sp)
addw x1, x22, x5
sw x1, 0(a0)
addw x1, x23, x6
sw x1, 4(a0)
addw x1, x24, x7
sw x1, 8(a0)
addw x1, x25, x8
sw x1, 12(a0)
addw x1, x26, x9
sw x1, 16(a0)
addw x1, x27, x11
sw x1, 20(a0)
addw x1, x28, x12
sw x1, 24(a0)
addw x1, x29, x13
sw x1, 28(a0)
ld x1, 0(sp)
ld x3, 8(sp)
ld x4, 16(sp)
ld x8, 24(sp)
ld x9, 32(sp)
ld x18, 40(sp)
ld x19, 48(sp)
ld x20, 56(sp)
ld x21, 64(sp)
ld x22, 72(sp)
ld x23, 80(sp)
ld x24, 88(sp)
ld x25, 96(sp)
ld x26, 104(sp)
ld x27, 112(sp)
addi sp, sp, 160
ret
.size merkle_pair_registers, .-merkle_pair_registers
.option pop
.option push
.option norvc
.option norelax
.section .text.merkle_seed_registers,"ax",@progbits
.balign 4
.global merkle_seed_registers
.type merkle_seed_registers,@function
merkle_seed_registers:
addi sp, sp, -176
sd x1, 0(sp)
sd x3, 8(sp)
sd x4, 16(sp)
sd x8, 24(sp)
sd x9, 32(sp)
sd x18, 40(sp)
sd x19, 48(sp)
sd x20, 56(sp)
sd x21, 64(sp)
sd x22, 72(sp)
sd x23, 80(sp)
sd x24, 88(sp)
sd x25, 96(sp)
sd x26, 104(sp)
sd x27, 112(sp)
sd a0, 120(sp)
sd a1, 144(sp)
sd a2, 152(sp)
# fixed public message-metadata mode 0
ld a1, 144(sp)
ld a2, 152(sp)
li a3, 0x80000000
lw x22, 0(a2)
lw x23, 4(a2)
lw x24, 8(a2)
lw x25, 12(a2)
lw x26, 16(a2)
lw x27, 20(a2)
lw x28, 24(a2)
lw x29, 28(a2)
addw x22, x22, a3
addw x26, x26, a3
addi x30, a1, 0
lw x5, 0(x30)
slli x3, x5, 32
srli x4, x3, 32
or x5, x3, x4
lw x6, 4(x30)
slli x3, x6, 32
srli x4, x3, 32
or x6, x3, x4
lw x7, 8(x30)
slli x3, x7, 32
srli x4, x3, 32
or x7, x3, x4
lw x8, 12(x30)
slli x3, x8, 32
srli x4, x3, 32
or x8, x3, x4
lw x9, 16(x30)
slli x3, x9, 32
srli x4, x3, 32
or x9, x3, x4
lw x11, 20(x30)
slli x3, x11, 32
srli x4, x3, 32
or x11, x3, x4
lw x12, 24(x30)
slli x3, x12, 32
srli x4, x3, 32
or x12, x3, x4
lw x13, 28(x30)
slli x3, x13, 32
srli x4, x3, 32
or x13, x3, x4
li x14, 0x80000000
addi x15, x0, 0
addi x16, x0, 0
addi x17, x0, 0
addi x18, x0, 0
addi x19, x0, 0
addi x20, x0, 0
addi x21, x0, 256
xor x10, x23, x24
# seed round 9
slli x3, x26, 26
srliw x4, x26, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
sw x1, 160(sp)
xor x3, x27, x28
and x3, x3, x26
xor x3, x3, x28
addw x1, x1, x3
addw x1, x1, x29
lw x3, 292(x0)
addw x1, x1, x3
addw x25, x25, x1
slli x3, x22, 30
srliw x4, x22, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
sw x30, 164(sp)
xor x31, x22, x23
and x3, x31, x10
xor x3, x3, x23
addw x30, x30, x3
addw x29, x1, x30
# seed round 10
slli x3, x25, 26
srliw x4, x25, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x26, x27
and x3, x3, x25
xor x3, x3, x27
addw x1, x1, x3
addw x1, x1, x28
lw x3, 296(x0)
addw x1, x1, x3
addw x24, x24, x1
slli x3, x29, 30
srliw x4, x29, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x29, x22
and x3, x10, x31
xor x3, x3, x22
addw x30, x30, x3
addw x28, x1, x30
# seed round 11
slli x3, x24, 26
srliw x4, x24, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x25, x26
and x3, x3, x24
xor x3, x3, x26
addw x1, x1, x3
addw x1, x1, x27
lw x3, 300(x0)
addw x1, x1, x3
addw x23, x23, x1
slli x3, x28, 30
srliw x4, x28, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x28, x29
and x3, x31, x10
xor x3, x3, x29
addw x30, x30, x3
addw x27, x1, x30
# seed round 12
slli x3, x23, 26
srliw x4, x23, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x24, x25
and x3, x3, x23
xor x3, x3, x25
addw x1, x1, x3
addw x1, x1, x26
lw x3, 304(x0)
addw x1, x1, x3
addw x22, x22, x1
slli x3, x27, 30
srliw x4, x27, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x27, x28
and x3, x10, x31
xor x3, x3, x28
addw x30, x30, x3
addw x26, x1, x30
# seed round 13
slli x3, x22, 26
srliw x4, x22, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x23, x24
and x3, x3, x22
xor x3, x3, x24
addw x1, x1, x3
addw x1, x1, x25
lw x3, 308(x0)
addw x1, x1, x3
addw x29, x29, x1
slli x3, x26, 30
srliw x4, x26, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x26, x27
and x3, x31, x10
xor x3, x3, x27
addw x30, x30, x3
addw x25, x1, x30
# seed round 14
slli x3, x29, 26
srliw x4, x29, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x22, x23
and x3, x3, x29
xor x3, x3, x23
addw x1, x1, x3
addw x1, x1, x24
lw x3, 312(x0)
addw x1, x1, x3
addw x28, x28, x1
slli x3, x25, 30
srliw x4, x25, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x25, x26
and x3, x10, x31
xor x3, x3, x26
addw x30, x30, x3
addw x24, x1, x30
# seed round 15
slli x3, x28, 26
srliw x4, x28, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x29, x22
and x3, x3, x28
xor x3, x3, x22
addw x1, x1, x3
addw x1, x1, x23
lw x3, 316(x0)
addw x1, x1, x3
addw x1, x1, x21
addw x27, x27, x1
slli x3, x24, 30
srliw x4, x24, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x24, x25
and x3, x31, x10
xor x3, x3, x25
addw x30, x30, x3
addw x23, x1, x30
# seed round 16
srli x1, x6, 7
srli x4, x6, 18
xor x1, x1, x4
srliw x4, x6, 3
xor x1, x1, x4
addw x5, x5, x1
slli x3, x5, 32
srli x4, x3, 32
or x5, x3, x4
slli x3, x27, 26
srliw x4, x27, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x28, x29
and x3, x3, x27
xor x3, x3, x29
addw x1, x1, x3
addw x1, x1, x22
lw x3, 320(x0)
addw x1, x1, x3
addw x1, x1, x5
addw x26, x26, x1
slli x3, x23, 30
srliw x4, x23, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x23, x24
and x3, x10, x31
xor x3, x3, x24
addw x30, x30, x3
addw x22, x1, x30
# seed round 17
srli x1, x7, 7
srli x4, x7, 18
xor x1, x1, x4
srliw x4, x7, 3
xor x1, x1, x4
addw x6, x6, x1
li x1, 0x00a00000
addw x6, x6, x1
slli x3, x6, 32
srli x4, x3, 32
or x6, x3, x4
slli x3, x26, 26
srliw x4, x26, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x27, x28
and x3, x3, x26
xor x3, x3, x28
addw x1, x1, x3
addw x1, x1, x29
lw x3, 324(x0)
addw x1, x1, x3
addw x1, x1, x6
addw x25, x25, x1
slli x3, x22, 30
srliw x4, x22, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x22, x23
and x3, x31, x10
xor x3, x3, x23
addw x30, x30, x3
addw x29, x1, x30
# seed round 18
srli x1, x8, 7
srli x4, x8, 18
xor x1, x1, x4
srliw x4, x8, 3
xor x1, x1, x4
addw x7, x7, x1
srli x1, x5, 17
srli x4, x5, 19
xor x1, x1, x4
srliw x4, x5, 10
xor x1, x1, x4
addw x7, x7, x1
slli x3, x7, 32
srli x4, x3, 32
or x7, x3, x4
slli x3, x25, 26
srliw x4, x25, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x26, x27
and x3, x3, x25
xor x3, x3, x27
addw x1, x1, x3
addw x1, x1, x28
lw x3, 328(x0)
addw x1, x1, x3
addw x1, x1, x7
addw x24, x24, x1
slli x3, x29, 30
srliw x4, x29, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x29, x22
and x3, x10, x31
xor x3, x3, x22
addw x30, x30, x3
addw x28, x1, x30
# seed round 19
srli x1, x9, 7
srli x4, x9, 18
xor x1, x1, x4
srliw x4, x9, 3
xor x1, x1, x4
addw x8, x8, x1
srli x1, x6, 17
srli x4, x6, 19
xor x1, x1, x4
srliw x4, x6, 10
xor x1, x1, x4
addw x8, x8, x1
slli x3, x8, 32
srli x4, x3, 32
or x8, x3, x4
slli x3, x24, 26
srliw x4, x24, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x25, x26
and x3, x3, x24
xor x3, x3, x26
addw x1, x1, x3
addw x1, x1, x27
lw x3, 332(x0)
addw x1, x1, x3
addw x1, x1, x8
addw x23, x23, x1
slli x3, x28, 30
srliw x4, x28, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x28, x29
and x3, x31, x10
xor x3, x3, x29
addw x30, x30, x3
addw x27, x1, x30
# seed round 20
srli x1, x11, 7
srli x4, x11, 18
xor x1, x1, x4
srliw x4, x11, 3
xor x1, x1, x4
addw x9, x9, x1
srli x1, x7, 17
srli x4, x7, 19
xor x1, x1, x4
srliw x4, x7, 10
xor x1, x1, x4
addw x9, x9, x1
slli x3, x9, 32
srli x4, x3, 32
or x9, x3, x4
slli x3, x23, 26
srliw x4, x23, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x24, x25
and x3, x3, x23
xor x3, x3, x25
addw x1, x1, x3
addw x1, x1, x26
lw x3, 336(x0)
addw x1, x1, x3
addw x1, x1, x9
addw x22, x22, x1
slli x3, x27, 30
srliw x4, x27, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x27, x28
and x3, x10, x31
xor x3, x3, x28
addw x30, x30, x3
addw x26, x1, x30
# seed round 21
srli x1, x12, 7
srli x4, x12, 18
xor x1, x1, x4
srliw x4, x12, 3
xor x1, x1, x4
addw x11, x11, x1
srli x1, x8, 17
srli x4, x8, 19
xor x1, x1, x4
srliw x4, x8, 10
xor x1, x1, x4
addw x11, x11, x1
slli x3, x11, 32
srli x4, x3, 32
or x11, x3, x4
slli x3, x22, 26
srliw x4, x22, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x23, x24
and x3, x3, x22
xor x3, x3, x24
addw x1, x1, x3
addw x1, x1, x25
lw x3, 340(x0)
addw x1, x1, x3
addw x1, x1, x11
addw x29, x29, x1
slli x3, x26, 30
srliw x4, x26, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x26, x27
and x3, x31, x10
xor x3, x3, x27
addw x30, x30, x3
addw x25, x1, x30
# seed round 22
srli x1, x13, 7
srli x4, x13, 18
xor x1, x1, x4
srliw x4, x13, 3
xor x1, x1, x4
addw x12, x12, x1
addw x12, x12, x21
srli x1, x9, 17
srli x4, x9, 19
xor x1, x1, x4
srliw x4, x9, 10
xor x1, x1, x4
addw x12, x12, x1
slli x3, x12, 32
srli x4, x3, 32
or x12, x3, x4
slli x3, x29, 26
srliw x4, x29, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x22, x23
and x3, x3, x29
xor x3, x3, x23
addw x1, x1, x3
addw x1, x1, x24
lw x3, 344(x0)
addw x1, x1, x3
addw x1, x1, x12
addw x28, x28, x1
slli x3, x25, 30
srliw x4, x25, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x25, x26
and x3, x10, x31
xor x3, x3, x26
addw x30, x30, x3
addw x24, x1, x30
# seed round 23
li x1, 0x11002000
addw x13, x13, x1
addw x13, x13, x5
srli x1, x11, 17
srli x4, x11, 19
xor x1, x1, x4
srliw x4, x11, 10
xor x1, x1, x4
addw x13, x13, x1
slli x3, x13, 32
srli x4, x3, 32
or x13, x3, x4
slli x3, x28, 26
srliw x4, x28, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x29, x22
and x3, x3, x28
xor x3, x3, x22
addw x1, x1, x3
addw x1, x1, x23
lw x3, 348(x0)
addw x1, x1, x3
addw x1, x1, x13
addw x27, x27, x1
slli x3, x24, 30
srliw x4, x24, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x24, x25
and x3, x31, x10
xor x3, x3, x25
addw x30, x30, x3
addw x23, x1, x30
# seed round 24
addw x14, x14, x6
srli x1, x12, 17
srli x4, x12, 19
xor x1, x1, x4
srliw x4, x12, 10
xor x1, x1, x4
addw x14, x14, x1
slli x3, x14, 32
srli x4, x3, 32
or x14, x3, x4
slli x3, x27, 26
srliw x4, x27, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x28, x29
and x3, x3, x27
xor x3, x3, x29
addw x1, x1, x3
addw x1, x1, x22
lw x3, 352(x0)
addw x1, x1, x3
addw x1, x1, x14
addw x26, x26, x1
slli x3, x23, 30
srliw x4, x23, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x23, x24
and x3, x10, x31
xor x3, x3, x24
addw x30, x30, x3
addw x22, x1, x30
# seed round 25
addi x15, x7, 0
srli x1, x13, 17
srli x4, x13, 19
xor x1, x1, x4
srliw x4, x13, 10
xor x1, x1, x4
addw x15, x15, x1
slli x3, x15, 32
srli x4, x3, 32
or x15, x3, x4
slli x3, x26, 26
srliw x4, x26, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x27, x28
and x3, x3, x26
xor x3, x3, x28
addw x1, x1, x3
addw x1, x1, x29
lw x3, 356(x0)
addw x1, x1, x3
addw x1, x1, x15
addw x25, x25, x1
slli x3, x22, 30
srliw x4, x22, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x22, x23
and x3, x31, x10
xor x3, x3, x23
addw x30, x30, x3
addw x29, x1, x30
# seed round 26
addi x16, x8, 0
srli x1, x14, 17
srli x4, x14, 19
xor x1, x1, x4
srliw x4, x14, 10
xor x1, x1, x4
addw x16, x16, x1
slli x3, x16, 32
srli x4, x3, 32
or x16, x3, x4
slli x3, x25, 26
srliw x4, x25, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x26, x27
and x3, x3, x25
xor x3, x3, x27
addw x1, x1, x3
addw x1, x1, x28
lw x3, 360(x0)
addw x1, x1, x3
addw x1, x1, x16
addw x24, x24, x1
slli x3, x29, 30
srliw x4, x29, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x29, x22
and x3, x10, x31
xor x3, x3, x22
addw x30, x30, x3
addw x28, x1, x30
# seed round 27
addi x17, x9, 0
srli x1, x15, 17
srli x4, x15, 19
xor x1, x1, x4
srliw x4, x15, 10
xor x1, x1, x4
addw x17, x17, x1
slli x3, x17, 32
srli x4, x3, 32
or x17, x3, x4
slli x3, x24, 26
srliw x4, x24, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x25, x26
and x3, x3, x24
xor x3, x3, x26
addw x1, x1, x3
addw x1, x1, x27
lw x3, 364(x0)
addw x1, x1, x3
addw x1, x1, x17
addw x23, x23, x1
slli x3, x28, 30
srliw x4, x28, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x28, x29
and x3, x31, x10
xor x3, x3, x29
addw x30, x30, x3
addw x27, x1, x30
# seed round 28
addi x18, x11, 0
srli x1, x16, 17
srli x4, x16, 19
xor x1, x1, x4
srliw x4, x16, 10
xor x1, x1, x4
addw x18, x18, x1
slli x3, x18, 32
srli x4, x3, 32
or x18, x3, x4
slli x3, x23, 26
srliw x4, x23, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x24, x25
and x3, x3, x23
xor x3, x3, x25
addw x1, x1, x3
addw x1, x1, x26
lw x3, 368(x0)
addw x1, x1, x3
addw x1, x1, x18
addw x22, x22, x1
slli x3, x27, 30
srliw x4, x27, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x27, x28
and x3, x10, x31
xor x3, x3, x28
addw x30, x30, x3
addw x26, x1, x30
# seed round 29
addi x19, x12, 0
srli x1, x17, 17
srli x4, x17, 19
xor x1, x1, x4
srliw x4, x17, 10
xor x1, x1, x4
addw x19, x19, x1
slli x3, x19, 32
srli x4, x3, 32
or x19, x3, x4
slli x3, x22, 26
srliw x4, x22, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x23, x24
and x3, x3, x22
xor x3, x3, x24
addw x1, x1, x3
addw x1, x1, x25
lw x3, 372(x0)
addw x1, x1, x3
addw x1, x1, x19
addw x29, x29, x1
slli x3, x26, 30
srliw x4, x26, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x26, x27
and x3, x31, x10
xor x3, x3, x27
addw x30, x30, x3
addw x25, x1, x30
# seed round 30
li x1, 0x00400022
addi x20, x1, 0
addw x20, x20, x13
srli x1, x18, 17
srli x4, x18, 19
xor x1, x1, x4
srliw x4, x18, 10
xor x1, x1, x4
addw x20, x20, x1
slli x3, x20, 32
srli x4, x3, 32
or x20, x3, x4
slli x3, x29, 26
srliw x4, x29, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x22, x23
and x3, x3, x29
xor x3, x3, x23
addw x1, x1, x3
addw x1, x1, x24
lw x3, 376(x0)
addw x1, x1, x3
addw x1, x1, x20
addw x28, x28, x1
slli x3, x25, 30
srliw x4, x25, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x25, x26
and x3, x10, x31
xor x3, x3, x26
addw x30, x30, x3
addw x24, x1, x30
# seed round 31
srli x1, x5, 7
srli x4, x5, 18
xor x1, x1, x4
srliw x4, x5, 3
xor x1, x1, x4
addw x21, x21, x1
addw x21, x21, x14
srli x1, x19, 17
srli x4, x19, 19
xor x1, x1, x4
srliw x4, x19, 10
xor x1, x1, x4
addw x21, x21, x1
slli x3, x21, 32
srli x4, x3, 32
or x21, x3, x4
slli x3, x28, 26
srliw x4, x28, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x29, x22
and x3, x3, x28
xor x3, x3, x22
addw x1, x1, x3
addw x1, x1, x23
lw x3, 380(x0)
addw x1, x1, x3
addw x1, x1, x21
addw x27, x27, x1
slli x3, x24, 30
srliw x4, x24, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x24, x25
and x3, x31, x10
xor x3, x3, x25
addw x30, x30, x3
addw x23, x1, x30
# seed round 32
srli x1, x6, 7
srli x4, x6, 18
xor x1, x1, x4
srliw x4, x6, 3
xor x1, x1, x4
addw x5, x5, x1
addw x5, x5, x15
srli x1, x20, 17
srli x4, x20, 19
xor x1, x1, x4
srliw x4, x20, 10
xor x1, x1, x4
addw x5, x5, x1
slli x3, x5, 32
srli x4, x3, 32
or x5, x3, x4
slli x3, x27, 26
srliw x4, x27, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x28, x29
and x3, x3, x27
xor x3, x3, x29
addw x1, x1, x3
addw x1, x1, x22
lw x3, 384(x0)
addw x1, x1, x3
addw x1, x1, x5
addw x26, x26, x1
slli x3, x23, 30
srliw x4, x23, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x23, x24
and x3, x10, x31
xor x3, x3, x24
addw x30, x30, x3
addw x22, x1, x30
# seed round 33
srli x1, x7, 7
srli x4, x7, 18
xor x1, x1, x4
srliw x4, x7, 3
xor x1, x1, x4
addw x6, x6, x1
addw x6, x6, x16
srli x1, x21, 17
srli x4, x21, 19
xor x1, x1, x4
srliw x4, x21, 10
xor x1, x1, x4
addw x6, x6, x1
slli x3, x6, 32
srli x4, x3, 32
or x6, x3, x4
slli x3, x26, 26
srliw x4, x26, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x27, x28
and x3, x3, x26
xor x3, x3, x28
addw x1, x1, x3
addw x1, x1, x29
lw x3, 388(x0)
addw x1, x1, x3
addw x1, x1, x6
addw x25, x25, x1
slli x3, x22, 30
srliw x4, x22, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x22, x23
and x3, x31, x10
xor x3, x3, x23
addw x30, x30, x3
addw x29, x1, x30
# seed round 34
srli x1, x8, 7
srli x4, x8, 18
xor x1, x1, x4
srliw x4, x8, 3
xor x1, x1, x4
addw x7, x7, x1
addw x7, x7, x17
srli x1, x5, 17
srli x4, x5, 19
xor x1, x1, x4
srliw x4, x5, 10
xor x1, x1, x4
addw x7, x7, x1
slli x3, x7, 32
srli x4, x3, 32
or x7, x3, x4
slli x3, x25, 26
srliw x4, x25, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x26, x27
and x3, x3, x25
xor x3, x3, x27
addw x1, x1, x3
addw x1, x1, x28
lw x3, 392(x0)
addw x1, x1, x3
addw x1, x1, x7
addw x24, x24, x1
slli x3, x29, 30
srliw x4, x29, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x29, x22
and x3, x10, x31
xor x3, x3, x22
addw x30, x30, x3
addw x28, x1, x30
# seed round 35
srli x1, x9, 7
srli x4, x9, 18
xor x1, x1, x4
srliw x4, x9, 3
xor x1, x1, x4
addw x8, x8, x1
addw x8, x8, x18
srli x1, x6, 17
srli x4, x6, 19
xor x1, x1, x4
srliw x4, x6, 10
xor x1, x1, x4
addw x8, x8, x1
slli x3, x8, 32
srli x4, x3, 32
or x8, x3, x4
slli x3, x24, 26
srliw x4, x24, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x25, x26
and x3, x3, x24
xor x3, x3, x26
addw x1, x1, x3
addw x1, x1, x27
lw x3, 396(x0)
addw x1, x1, x3
addw x1, x1, x8
addw x23, x23, x1
slli x3, x28, 30
srliw x4, x28, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x28, x29
and x3, x31, x10
xor x3, x3, x29
addw x30, x30, x3
addw x27, x1, x30
# seed round 36
srli x1, x11, 7
srli x4, x11, 18
xor x1, x1, x4
srliw x4, x11, 3
xor x1, x1, x4
addw x9, x9, x1
addw x9, x9, x19
srli x1, x7, 17
srli x4, x7, 19
xor x1, x1, x4
srliw x4, x7, 10
xor x1, x1, x4
addw x9, x9, x1
slli x3, x9, 32
srli x4, x3, 32
or x9, x3, x4
slli x3, x23, 26
srliw x4, x23, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x24, x25
and x3, x3, x23
xor x3, x3, x25
addw x1, x1, x3
addw x1, x1, x26
lw x3, 400(x0)
addw x1, x1, x3
addw x1, x1, x9
addw x22, x22, x1
slli x3, x27, 30
srliw x4, x27, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x27, x28
and x3, x10, x31
xor x3, x3, x28
addw x30, x30, x3
addw x26, x1, x30
# seed round 37
srli x1, x12, 7
srli x4, x12, 18
xor x1, x1, x4
srliw x4, x12, 3
xor x1, x1, x4
addw x11, x11, x1
addw x11, x11, x20
srli x1, x8, 17
srli x4, x8, 19
xor x1, x1, x4
srliw x4, x8, 10
xor x1, x1, x4
addw x11, x11, x1
slli x3, x11, 32
srli x4, x3, 32
or x11, x3, x4
slli x3, x22, 26
srliw x4, x22, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x23, x24
and x3, x3, x22
xor x3, x3, x24
addw x1, x1, x3
addw x1, x1, x25
lw x3, 404(x0)
addw x1, x1, x3
addw x1, x1, x11
addw x29, x29, x1
slli x3, x26, 30
srliw x4, x26, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x26, x27
and x3, x31, x10
xor x3, x3, x27
addw x30, x30, x3
addw x25, x1, x30
# seed round 38
srli x1, x13, 7
srli x4, x13, 18
xor x1, x1, x4
srliw x4, x13, 3
xor x1, x1, x4
addw x12, x12, x1
addw x12, x12, x21
srli x1, x9, 17
srli x4, x9, 19
xor x1, x1, x4
srliw x4, x9, 10
xor x1, x1, x4
addw x12, x12, x1
slli x3, x12, 32
srli x4, x3, 32
or x12, x3, x4
slli x3, x29, 26
srliw x4, x29, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x22, x23
and x3, x3, x29
xor x3, x3, x23
addw x1, x1, x3
addw x1, x1, x24
lw x3, 408(x0)
addw x1, x1, x3
addw x1, x1, x12
addw x28, x28, x1
slli x3, x25, 30
srliw x4, x25, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x25, x26
and x3, x10, x31
xor x3, x3, x26
addw x30, x30, x3
addw x24, x1, x30
# seed round 39
srli x1, x14, 7
srli x4, x14, 18
xor x1, x1, x4
srliw x4, x14, 3
xor x1, x1, x4
addw x13, x13, x1
addw x13, x13, x5
srli x1, x11, 17
srli x4, x11, 19
xor x1, x1, x4
srliw x4, x11, 10
xor x1, x1, x4
addw x13, x13, x1
slli x3, x13, 32
srli x4, x3, 32
or x13, x3, x4
slli x3, x28, 26
srliw x4, x28, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x29, x22
and x3, x3, x28
xor x3, x3, x22
addw x1, x1, x3
addw x1, x1, x23
lw x3, 412(x0)
addw x1, x1, x3
addw x1, x1, x13
addw x27, x27, x1
slli x3, x24, 30
srliw x4, x24, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x24, x25
and x3, x31, x10
xor x3, x3, x25
addw x30, x30, x3
addw x23, x1, x30
# seed round 40
srli x1, x15, 7
srli x4, x15, 18
xor x1, x1, x4
srliw x4, x15, 3
xor x1, x1, x4
addw x14, x14, x1
addw x14, x14, x6
srli x1, x12, 17
srli x4, x12, 19
xor x1, x1, x4
srliw x4, x12, 10
xor x1, x1, x4
addw x14, x14, x1
slli x3, x14, 32
srli x4, x3, 32
or x14, x3, x4
slli x3, x27, 26
srliw x4, x27, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x28, x29
and x3, x3, x27
xor x3, x3, x29
addw x1, x1, x3
addw x1, x1, x22
lw x3, 416(x0)
addw x1, x1, x3
addw x1, x1, x14
addw x26, x26, x1
slli x3, x23, 30
srliw x4, x23, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x23, x24
and x3, x10, x31
xor x3, x3, x24
addw x30, x30, x3
addw x22, x1, x30
# seed round 41
srli x1, x16, 7
srli x4, x16, 18
xor x1, x1, x4
srliw x4, x16, 3
xor x1, x1, x4
addw x15, x15, x1
addw x15, x15, x7
srli x1, x13, 17
srli x4, x13, 19
xor x1, x1, x4
srliw x4, x13, 10
xor x1, x1, x4
addw x15, x15, x1
slli x3, x15, 32
srli x4, x3, 32
or x15, x3, x4
slli x3, x26, 26
srliw x4, x26, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x27, x28
and x3, x3, x26
xor x3, x3, x28
addw x1, x1, x3
addw x1, x1, x29
lw x3, 420(x0)
addw x1, x1, x3
addw x1, x1, x15
addw x25, x25, x1
slli x3, x22, 30
srliw x4, x22, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x22, x23
and x3, x31, x10
xor x3, x3, x23
addw x30, x30, x3
addw x29, x1, x30
# seed round 42
srli x1, x17, 7
srli x4, x17, 18
xor x1, x1, x4
srliw x4, x17, 3
xor x1, x1, x4
addw x16, x16, x1
addw x16, x16, x8
srli x1, x14, 17
srli x4, x14, 19
xor x1, x1, x4
srliw x4, x14, 10
xor x1, x1, x4
addw x16, x16, x1
slli x3, x16, 32
srli x4, x3, 32
or x16, x3, x4
slli x3, x25, 26
srliw x4, x25, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x26, x27
and x3, x3, x25
xor x3, x3, x27
addw x1, x1, x3
addw x1, x1, x28
lw x3, 424(x0)
addw x1, x1, x3
addw x1, x1, x16
addw x24, x24, x1
slli x3, x29, 30
srliw x4, x29, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x29, x22
and x3, x10, x31
xor x3, x3, x22
addw x30, x30, x3
addw x28, x1, x30
# seed round 43
srli x1, x18, 7
srli x4, x18, 18
xor x1, x1, x4
srliw x4, x18, 3
xor x1, x1, x4
addw x17, x17, x1
addw x17, x17, x9
srli x1, x15, 17
srli x4, x15, 19
xor x1, x1, x4
srliw x4, x15, 10
xor x1, x1, x4
addw x17, x17, x1
slli x3, x17, 32
srli x4, x3, 32
or x17, x3, x4
slli x3, x24, 26
srliw x4, x24, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x25, x26
and x3, x3, x24
xor x3, x3, x26
addw x1, x1, x3
addw x1, x1, x27
lw x3, 428(x0)
addw x1, x1, x3
addw x1, x1, x17
addw x23, x23, x1
slli x3, x28, 30
srliw x4, x28, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x28, x29
and x3, x31, x10
xor x3, x3, x29
addw x30, x30, x3
addw x27, x1, x30
# seed round 44
srli x1, x19, 7
srli x4, x19, 18
xor x1, x1, x4
srliw x4, x19, 3
xor x1, x1, x4
addw x18, x18, x1
addw x18, x18, x11
srli x1, x16, 17
srli x4, x16, 19
xor x1, x1, x4
srliw x4, x16, 10
xor x1, x1, x4
addw x18, x18, x1
slli x3, x18, 32
srli x4, x3, 32
or x18, x3, x4
slli x3, x23, 26
srliw x4, x23, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x24, x25
and x3, x3, x23
xor x3, x3, x25
addw x1, x1, x3
addw x1, x1, x26
lw x3, 432(x0)
addw x1, x1, x3
addw x1, x1, x18
addw x22, x22, x1
slli x3, x27, 30
srliw x4, x27, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x27, x28
and x3, x10, x31
xor x3, x3, x28
addw x30, x30, x3
addw x26, x1, x30
# seed round 45
srli x1, x20, 7
srli x4, x20, 18
xor x1, x1, x4
srliw x4, x20, 3
xor x1, x1, x4
addw x19, x19, x1
addw x19, x19, x12
srli x1, x17, 17
srli x4, x17, 19
xor x1, x1, x4
srliw x4, x17, 10
xor x1, x1, x4
addw x19, x19, x1
slli x3, x19, 32
srli x4, x3, 32
or x19, x3, x4
slli x3, x22, 26
srliw x4, x22, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x23, x24
and x3, x3, x22
xor x3, x3, x24
addw x1, x1, x3
addw x1, x1, x25
lw x3, 436(x0)
addw x1, x1, x3
addw x1, x1, x19
addw x29, x29, x1
slli x3, x26, 30
srliw x4, x26, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x26, x27
and x3, x31, x10
xor x3, x3, x27
addw x30, x30, x3
addw x25, x1, x30
# seed round 46
srli x1, x21, 7
srli x4, x21, 18
xor x1, x1, x4
srliw x4, x21, 3
xor x1, x1, x4
addw x20, x20, x1
addw x20, x20, x13
srli x1, x18, 17
srli x4, x18, 19
xor x1, x1, x4
srliw x4, x18, 10
xor x1, x1, x4
addw x20, x20, x1
slli x3, x20, 32
srli x4, x3, 32
or x20, x3, x4
slli x3, x29, 26
srliw x4, x29, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x22, x23
and x3, x3, x29
xor x3, x3, x23
addw x1, x1, x3
addw x1, x1, x24
lw x3, 440(x0)
addw x1, x1, x3
addw x1, x1, x20
addw x28, x28, x1
slli x3, x25, 30
srliw x4, x25, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x25, x26
and x3, x10, x31
xor x3, x3, x26
addw x30, x30, x3
addw x24, x1, x30
# seed round 47
srli x1, x5, 7
srli x4, x5, 18
xor x1, x1, x4
srliw x4, x5, 3
xor x1, x1, x4
addw x21, x21, x1
addw x21, x21, x14
srli x1, x19, 17
srli x4, x19, 19
xor x1, x1, x4
srliw x4, x19, 10
xor x1, x1, x4
addw x21, x21, x1
slli x3, x21, 32
srli x4, x3, 32
or x21, x3, x4
slli x3, x28, 26
srliw x4, x28, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x29, x22
and x3, x3, x28
xor x3, x3, x22
addw x1, x1, x3
addw x1, x1, x23
lw x3, 444(x0)
addw x1, x1, x3
addw x1, x1, x21
addw x27, x27, x1
slli x3, x24, 30
srliw x4, x24, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x24, x25
and x3, x31, x10
xor x3, x3, x25
addw x30, x30, x3
addw x23, x1, x30
# seed round 48
srli x1, x6, 7
srli x4, x6, 18
xor x1, x1, x4
srliw x4, x6, 3
xor x1, x1, x4
addw x5, x5, x1
addw x5, x5, x15
srli x1, x20, 17
srli x4, x20, 19
xor x1, x1, x4
srliw x4, x20, 10
xor x1, x1, x4
addw x5, x5, x1
slli x3, x5, 32
srli x4, x3, 32
or x5, x3, x4
slli x3, x27, 26
srliw x4, x27, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x28, x29
and x3, x3, x27
xor x3, x3, x29
addw x1, x1, x3
addw x1, x1, x22
lw x3, 448(x0)
addw x1, x1, x3
addw x1, x1, x5
addw x26, x26, x1
slli x3, x23, 30
srliw x4, x23, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x23, x24
and x3, x10, x31
xor x3, x3, x24
addw x30, x30, x3
addw x22, x1, x30
# seed round 49
srli x1, x7, 7
srli x4, x7, 18
xor x1, x1, x4
srliw x4, x7, 3
xor x1, x1, x4
addw x6, x6, x1
addw x6, x6, x16
srli x1, x21, 17
srli x4, x21, 19
xor x1, x1, x4
srliw x4, x21, 10
xor x1, x1, x4
addw x6, x6, x1
slli x3, x6, 32
srli x4, x3, 32
or x6, x3, x4
slli x3, x26, 26
srliw x4, x26, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x27, x28
and x3, x3, x26
xor x3, x3, x28
addw x1, x1, x3
addw x1, x1, x29
lw x3, 452(x0)
addw x1, x1, x3
addw x1, x1, x6
addw x25, x25, x1
slli x3, x22, 30
srliw x4, x22, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x22, x23
and x3, x31, x10
xor x3, x3, x23
addw x30, x30, x3
addw x29, x1, x30
# seed round 50
srli x1, x8, 7
srli x4, x8, 18
xor x1, x1, x4
srliw x4, x8, 3
xor x1, x1, x4
addw x7, x7, x1
addw x7, x7, x17
srli x1, x5, 17
srli x4, x5, 19
xor x1, x1, x4
srliw x4, x5, 10
xor x1, x1, x4
addw x7, x7, x1
slli x3, x7, 32
srli x4, x3, 32
or x7, x3, x4
slli x3, x25, 26
srliw x4, x25, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x26, x27
and x3, x3, x25
xor x3, x3, x27
addw x1, x1, x3
addw x1, x1, x28
lw x3, 456(x0)
addw x1, x1, x3
addw x1, x1, x7
addw x24, x24, x1
slli x3, x29, 30
srliw x4, x29, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x29, x22
and x3, x10, x31
xor x3, x3, x22
addw x30, x30, x3
addw x28, x1, x30
# seed round 51
srli x1, x9, 7
srli x4, x9, 18
xor x1, x1, x4
srliw x4, x9, 3
xor x1, x1, x4
addw x8, x8, x1
addw x8, x8, x18
srli x1, x6, 17
srli x4, x6, 19
xor x1, x1, x4
srliw x4, x6, 10
xor x1, x1, x4
addw x8, x8, x1
slli x3, x8, 32
srli x4, x3, 32
or x8, x3, x4
slli x3, x24, 26
srliw x4, x24, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x25, x26
and x3, x3, x24
xor x3, x3, x26
addw x1, x1, x3
addw x1, x1, x27
lw x3, 460(x0)
addw x1, x1, x3
addw x1, x1, x8
addw x23, x23, x1
slli x3, x28, 30
srliw x4, x28, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x28, x29
and x3, x31, x10
xor x3, x3, x29
addw x30, x30, x3
addw x27, x1, x30
# seed round 52
srli x1, x11, 7
srli x4, x11, 18
xor x1, x1, x4
srliw x4, x11, 3
xor x1, x1, x4
addw x9, x9, x1
addw x9, x9, x19
srli x1, x7, 17
srli x4, x7, 19
xor x1, x1, x4
srliw x4, x7, 10
xor x1, x1, x4
addw x9, x9, x1
slli x3, x9, 32
srli x4, x3, 32
or x9, x3, x4
slli x3, x23, 26
srliw x4, x23, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x24, x25
and x3, x3, x23
xor x3, x3, x25
addw x1, x1, x3
addw x1, x1, x26
lw x3, 464(x0)
addw x1, x1, x3
addw x1, x1, x9
addw x22, x22, x1
slli x3, x27, 30
srliw x4, x27, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x27, x28
and x3, x10, x31
xor x3, x3, x28
addw x30, x30, x3
addw x26, x1, x30
# seed round 53
srli x1, x12, 7
srli x4, x12, 18
xor x1, x1, x4
srliw x4, x12, 3
xor x1, x1, x4
addw x11, x11, x1
addw x11, x11, x20
srli x1, x8, 17
srli x4, x8, 19
xor x1, x1, x4
srliw x4, x8, 10
xor x1, x1, x4
addw x11, x11, x1
slli x3, x11, 32
srli x4, x3, 32
or x11, x3, x4
slli x3, x22, 26
srliw x4, x22, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x23, x24
and x3, x3, x22
xor x3, x3, x24
addw x1, x1, x3
addw x1, x1, x25
lw x3, 468(x0)
addw x1, x1, x3
addw x1, x1, x11
addw x29, x29, x1
slli x3, x26, 30
srliw x4, x26, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x26, x27
and x3, x31, x10
xor x3, x3, x27
addw x30, x30, x3
addw x25, x1, x30
# seed round 54
srli x1, x13, 7
srli x4, x13, 18
xor x1, x1, x4
srliw x4, x13, 3
xor x1, x1, x4
addw x12, x12, x1
addw x12, x12, x21
srli x1, x9, 17
srli x4, x9, 19
xor x1, x1, x4
srliw x4, x9, 10
xor x1, x1, x4
addw x12, x12, x1
slli x3, x12, 32
srli x4, x3, 32
or x12, x3, x4
slli x3, x29, 26
srliw x4, x29, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x22, x23
and x3, x3, x29
xor x3, x3, x23
addw x1, x1, x3
addw x1, x1, x24
lw x3, 472(x0)
addw x1, x1, x3
addw x1, x1, x12
addw x28, x28, x1
slli x3, x25, 30
srliw x4, x25, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x25, x26
and x3, x10, x31
xor x3, x3, x26
addw x30, x30, x3
addw x24, x1, x30
# seed round 55
srli x1, x14, 7
srli x4, x14, 18
xor x1, x1, x4
srliw x4, x14, 3
xor x1, x1, x4
addw x13, x13, x1
addw x13, x13, x5
srli x1, x11, 17
srli x4, x11, 19
xor x1, x1, x4
srliw x4, x11, 10
xor x1, x1, x4
addw x13, x13, x1
slli x3, x13, 32
srli x4, x3, 32
or x13, x3, x4
slli x3, x28, 26
srliw x4, x28, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x29, x22
and x3, x3, x28
xor x3, x3, x22
addw x1, x1, x3
addw x1, x1, x23
lw x3, 476(x0)
addw x1, x1, x3
addw x1, x1, x13
addw x27, x27, x1
slli x3, x24, 30
srliw x4, x24, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x24, x25
and x3, x31, x10
xor x3, x3, x25
addw x30, x30, x3
addw x23, x1, x30
# seed round 56
srli x1, x15, 7
srli x4, x15, 18
xor x1, x1, x4
srliw x4, x15, 3
xor x1, x1, x4
addw x14, x14, x1
addw x14, x14, x6
srli x1, x12, 17
srli x4, x12, 19
xor x1, x1, x4
srliw x4, x12, 10
xor x1, x1, x4
addw x14, x14, x1
slli x3, x14, 32
srli x4, x3, 32
or x14, x3, x4
slli x3, x27, 26
srliw x4, x27, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x28, x29
and x3, x3, x27
xor x3, x3, x29
addw x1, x1, x3
addw x1, x1, x22
lw x3, 480(x0)
addw x1, x1, x3
addw x1, x1, x14
addw x26, x26, x1
slli x3, x23, 30
srliw x4, x23, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x23, x24
and x3, x10, x31
xor x3, x3, x24
addw x30, x30, x3
addw x22, x1, x30
# seed round 57
srli x1, x16, 7
srli x4, x16, 18
xor x1, x1, x4
srliw x4, x16, 3
xor x1, x1, x4
addw x15, x15, x1
addw x15, x15, x7
srli x1, x13, 17
srli x4, x13, 19
xor x1, x1, x4
srliw x4, x13, 10
xor x1, x1, x4
addw x15, x15, x1
slli x3, x15, 32
srli x4, x3, 32
or x15, x3, x4
slli x3, x26, 26
srliw x4, x26, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x27, x28
and x3, x3, x26
xor x3, x3, x28
addw x1, x1, x3
addw x1, x1, x29
lw x3, 484(x0)
addw x1, x1, x3
addw x1, x1, x15
addw x25, x25, x1
slli x3, x22, 30
srliw x4, x22, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x22, x23
and x3, x31, x10
xor x3, x3, x23
addw x30, x30, x3
addw x29, x1, x30
# seed round 58
srli x1, x17, 7
srli x4, x17, 18
xor x1, x1, x4
srliw x4, x17, 3
xor x1, x1, x4
addw x16, x16, x1
addw x16, x16, x8
srli x1, x14, 17
srli x4, x14, 19
xor x1, x1, x4
srliw x4, x14, 10
xor x1, x1, x4
addw x16, x16, x1
slli x3, x16, 32
srli x4, x3, 32
or x16, x3, x4
slli x3, x25, 26
srliw x4, x25, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x26, x27
and x3, x3, x25
xor x3, x3, x27
addw x1, x1, x3
addw x1, x1, x28
lw x3, 488(x0)
addw x1, x1, x3
addw x1, x1, x16
addw x24, x24, x1
slli x3, x29, 30
srliw x4, x29, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x29, x22
and x3, x10, x31
xor x3, x3, x22
addw x30, x30, x3
addw x28, x1, x30
# seed round 59
srli x1, x18, 7
srli x4, x18, 18
xor x1, x1, x4
srliw x4, x18, 3
xor x1, x1, x4
addw x17, x17, x1
addw x17, x17, x9
srli x1, x15, 17
srli x4, x15, 19
xor x1, x1, x4
srliw x4, x15, 10
xor x1, x1, x4
addw x17, x17, x1
slli x3, x17, 32
srli x4, x3, 32
or x17, x3, x4
slli x3, x24, 26
srliw x4, x24, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x25, x26
and x3, x3, x24
xor x3, x3, x26
addw x1, x1, x3
addw x1, x1, x27
lw x3, 492(x0)
addw x1, x1, x3
addw x1, x1, x17
addw x23, x23, x1
slli x3, x28, 30
srliw x4, x28, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x28, x29
and x3, x31, x10
xor x3, x3, x29
addw x30, x30, x3
addw x27, x1, x30
# seed round 60
srli x1, x19, 7
srli x4, x19, 18
xor x1, x1, x4
srliw x4, x19, 3
xor x1, x1, x4
addw x18, x18, x1
addw x18, x18, x11
srli x1, x16, 17
srli x4, x16, 19
xor x1, x1, x4
srliw x4, x16, 10
xor x1, x1, x4
addw x18, x18, x1
slli x3, x18, 32
srli x4, x3, 32
or x18, x3, x4
slli x3, x23, 26
srliw x4, x23, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x24, x25
and x3, x3, x23
xor x3, x3, x25
addw x1, x1, x3
addw x1, x1, x26
lw x3, 496(x0)
addw x1, x1, x3
addw x1, x1, x18
addw x22, x22, x1
slli x3, x27, 30
srliw x4, x27, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x27, x28
and x3, x10, x31
xor x3, x3, x28
addw x30, x30, x3
addw x26, x1, x30
# seed round 61
srli x1, x20, 7
srli x4, x20, 18
xor x1, x1, x4
srliw x4, x20, 3
xor x1, x1, x4
addw x19, x19, x1
addw x19, x19, x12
srli x1, x17, 17
srli x4, x17, 19
xor x1, x1, x4
srliw x4, x17, 10
xor x1, x1, x4
addw x19, x19, x1
slli x3, x19, 32
srli x4, x3, 32
or x19, x3, x4
slli x3, x22, 26
srliw x4, x22, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x23, x24
and x3, x3, x22
xor x3, x3, x24
addw x1, x1, x3
addw x1, x1, x25
lw x3, 500(x0)
addw x1, x1, x3
addw x1, x1, x19
addw x29, x29, x1
slli x3, x26, 30
srliw x4, x26, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x26, x27
and x3, x31, x10
xor x3, x3, x27
addw x30, x30, x3
addw x25, x1, x30
# seed round 62
srli x1, x21, 7
srli x4, x21, 18
xor x1, x1, x4
srliw x4, x21, 3
xor x1, x1, x4
addw x20, x20, x1
addw x20, x20, x13
srli x1, x18, 17
srli x4, x18, 19
xor x1, x1, x4
srliw x4, x18, 10
xor x1, x1, x4
addw x20, x20, x1
slli x3, x20, 32
srli x4, x3, 32
or x20, x3, x4
slli x3, x29, 26
srliw x4, x29, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x22, x23
and x3, x3, x29
xor x3, x3, x23
addw x1, x1, x3
addw x1, x1, x24
lw x3, 504(x0)
addw x1, x1, x3
addw x1, x1, x20
addw x28, x28, x1
slli x3, x25, 30
srliw x4, x25, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x25, x26
and x3, x10, x31
xor x3, x3, x26
addw x30, x30, x3
addw x24, x1, x30
# seed round 63
srli x1, x5, 7
srli x4, x5, 18
xor x1, x1, x4
srliw x4, x5, 3
xor x1, x1, x4
addw x21, x21, x1
addw x21, x21, x14
srli x1, x19, 17
srli x4, x19, 19
xor x1, x1, x4
srliw x4, x19, 10
xor x1, x1, x4
addw x21, x21, x1
slli x3, x21, 32
srli x4, x3, 32
or x21, x3, x4
slli x3, x28, 26
srliw x4, x28, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x29, x22
and x3, x3, x28
xor x3, x3, x22
addw x1, x1, x3
addw x1, x1, x23
lw x3, 508(x0)
addw x1, x1, x3
addw x1, x1, x21
addw x27, x27, x1
slli x3, x24, 30
srliw x4, x24, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x24, x25
and x3, x31, x10
xor x3, x3, x25
addw x30, x30, x3
addw x23, x1, x30
ld a0, 120(sp)
li x1, 0x6a09e667
addw x1, x23, x1
sw x1, 0(a0)
li x1, 0xbb67ae85
addw x1, x24, x1
sw x1, 4(a0)
li x1, 0x3c6ef372
addw x1, x25, x1
sw x1, 8(a0)
li x1, 0xa54ff53a
addw x1, x26, x1
sw x1, 12(a0)
li x1, 0x510e527f
addw x1, x27, x1
sw x1, 16(a0)
li x1, 0x9b05688c
addw x1, x28, x1
sw x1, 20(a0)
li x1, 0x1f83d9ab
addw x1, x29, x1
sw x1, 24(a0)
li x1, 0x5be0cd19
addw x1, x22, x1
sw x1, 28(a0)
# fixed public message-metadata mode 1
ld a1, 144(sp)
ld a2, 152(sp)
li a3, 0x00800000
lw x22, 0(a2)
lw x23, 4(a2)
lw x24, 8(a2)
lw x25, 12(a2)
lw x26, 16(a2)
lw x27, 20(a2)
lw x28, 24(a2)
lw x29, 28(a2)
addw x22, x22, a3
addw x26, x26, a3
addi x30, a1, 0
lw x5, 0(x30)
slli x3, x5, 32
srli x4, x3, 32
or x5, x3, x4
lw x6, 4(x30)
slli x3, x6, 32
srli x4, x3, 32
or x6, x3, x4
lw x7, 8(x30)
slli x3, x7, 32
srli x4, x3, 32
or x7, x3, x4
lw x8, 12(x30)
slli x3, x8, 32
srli x4, x3, 32
or x8, x3, x4
lw x9, 16(x30)
slli x3, x9, 32
srli x4, x3, 32
or x9, x3, x4
lw x11, 20(x30)
slli x3, x11, 32
srli x4, x3, 32
or x11, x3, x4
lw x12, 24(x30)
slli x3, x12, 32
srli x4, x3, 32
or x12, x3, x4
lw x13, 28(x30)
slli x3, x13, 32
srli x4, x3, 32
or x13, x3, x4
li x14, 0x00800000
addi x15, x0, 0
addi x16, x0, 0
addi x17, x0, 0
addi x18, x0, 0
addi x19, x0, 0
addi x20, x0, 0
addi x21, x0, 264
xor x10, x23, x24
# seed round 9
srliw x3, x26, 23
slli x3, x3, 4
lw x1, 772(x3)
lw x3, 160(sp)
xor x1, x1, x3
xor x3, x27, x28
and x3, x3, x26
xor x3, x3, x28
addw x1, x1, x3
addw x1, x1, x29
lw x3, 292(x0)
addw x1, x1, x3
addw x25, x25, x1
srliw x3, x22, 23
slli x3, x3, 4
lw x30, 768(x3)
lw x3, 164(sp)
xor x30, x30, x3
xor x31, x22, x23
and x3, x31, x10
xor x3, x3, x23
addw x30, x30, x3
addw x29, x1, x30
# seed round 10
slli x3, x25, 26
srliw x4, x25, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x26, x27
and x3, x3, x25
xor x3, x3, x27
addw x1, x1, x3
addw x1, x1, x28
lw x3, 296(x0)
addw x1, x1, x3
addw x24, x24, x1
slli x3, x29, 30
srliw x4, x29, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x29, x22
and x3, x10, x31
xor x3, x3, x22
addw x30, x30, x3
addw x28, x1, x30
# seed round 11
slli x3, x24, 26
srliw x4, x24, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x25, x26
and x3, x3, x24
xor x3, x3, x26
addw x1, x1, x3
addw x1, x1, x27
lw x3, 300(x0)
addw x1, x1, x3
addw x23, x23, x1
slli x3, x28, 30
srliw x4, x28, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x28, x29
and x3, x31, x10
xor x3, x3, x29
addw x30, x30, x3
addw x27, x1, x30
# seed round 12
slli x3, x23, 26
srliw x4, x23, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x24, x25
and x3, x3, x23
xor x3, x3, x25
addw x1, x1, x3
addw x1, x1, x26
lw x3, 304(x0)
addw x1, x1, x3
addw x22, x22, x1
slli x3, x27, 30
srliw x4, x27, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x27, x28
and x3, x10, x31
xor x3, x3, x28
addw x30, x30, x3
addw x26, x1, x30
# seed round 13
slli x3, x22, 26
srliw x4, x22, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x23, x24
and x3, x3, x22
xor x3, x3, x24
addw x1, x1, x3
addw x1, x1, x25
lw x3, 308(x0)
addw x1, x1, x3
addw x29, x29, x1
slli x3, x26, 30
srliw x4, x26, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x26, x27
and x3, x31, x10
xor x3, x3, x27
addw x30, x30, x3
addw x25, x1, x30
# seed round 14
slli x3, x29, 26
srliw x4, x29, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x22, x23
and x3, x3, x29
xor x3, x3, x23
addw x1, x1, x3
addw x1, x1, x24
lw x3, 312(x0)
addw x1, x1, x3
addw x28, x28, x1
slli x3, x25, 30
srliw x4, x25, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x25, x26
and x3, x10, x31
xor x3, x3, x26
addw x30, x30, x3
addw x24, x1, x30
# seed round 15
slli x3, x28, 26
srliw x4, x28, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x29, x22
and x3, x3, x28
xor x3, x3, x22
addw x1, x1, x3
addw x1, x1, x23
lw x3, 316(x0)
addw x1, x1, x3
addw x1, x1, x21
addw x27, x27, x1
slli x3, x24, 30
srliw x4, x24, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x24, x25
and x3, x31, x10
xor x3, x3, x25
addw x30, x30, x3
addw x23, x1, x30
# seed round 16
srli x1, x6, 7
srli x4, x6, 18
xor x1, x1, x4
srliw x4, x6, 3
xor x1, x1, x4
addw x5, x5, x1
slli x3, x5, 32
srli x4, x3, 32
or x5, x3, x4
slli x3, x27, 26
srliw x4, x27, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x28, x29
and x3, x3, x27
xor x3, x3, x29
addw x1, x1, x3
addw x1, x1, x22
lw x3, 320(x0)
addw x1, x1, x3
addw x1, x1, x5
addw x26, x26, x1
slli x3, x23, 30
srliw x4, x23, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x23, x24
and x3, x10, x31
xor x3, x3, x24
addw x30, x30, x3
addw x22, x1, x30
# seed round 17
srli x1, x7, 7
srli x4, x7, 18
xor x1, x1, x4
srliw x4, x7, 3
xor x1, x1, x4
addw x6, x6, x1
li x1, 0x00a50000
addw x6, x6, x1
slli x3, x6, 32
srli x4, x3, 32
or x6, x3, x4
slli x3, x26, 26
srliw x4, x26, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x27, x28
and x3, x3, x26
xor x3, x3, x28
addw x1, x1, x3
addw x1, x1, x29
lw x3, 324(x0)
addw x1, x1, x3
addw x1, x1, x6
addw x25, x25, x1
slli x3, x22, 30
srliw x4, x22, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x22, x23
and x3, x31, x10
xor x3, x3, x23
addw x30, x30, x3
addw x29, x1, x30
# seed round 18
srli x1, x8, 7
srli x4, x8, 18
xor x1, x1, x4
srliw x4, x8, 3
xor x1, x1, x4
addw x7, x7, x1
srli x1, x5, 17
srli x4, x5, 19
xor x1, x1, x4
srliw x4, x5, 10
xor x1, x1, x4
addw x7, x7, x1
slli x3, x7, 32
srli x4, x3, 32
or x7, x3, x4
slli x3, x25, 26
srliw x4, x25, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x26, x27
and x3, x3, x25
xor x3, x3, x27
addw x1, x1, x3
addw x1, x1, x28
lw x3, 328(x0)
addw x1, x1, x3
addw x1, x1, x7
addw x24, x24, x1
slli x3, x29, 30
srliw x4, x29, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x29, x22
and x3, x10, x31
xor x3, x3, x22
addw x30, x30, x3
addw x28, x1, x30
# seed round 19
srli x1, x9, 7
srli x4, x9, 18
xor x1, x1, x4
srliw x4, x9, 3
xor x1, x1, x4
addw x8, x8, x1
srli x1, x6, 17
srli x4, x6, 19
xor x1, x1, x4
srliw x4, x6, 10
xor x1, x1, x4
addw x8, x8, x1
slli x3, x8, 32
srli x4, x3, 32
or x8, x3, x4
slli x3, x24, 26
srliw x4, x24, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x25, x26
and x3, x3, x24
xor x3, x3, x26
addw x1, x1, x3
addw x1, x1, x27
lw x3, 332(x0)
addw x1, x1, x3
addw x1, x1, x8
addw x23, x23, x1
slli x3, x28, 30
srliw x4, x28, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x28, x29
and x3, x31, x10
xor x3, x3, x29
addw x30, x30, x3
addw x27, x1, x30
# seed round 20
srli x1, x11, 7
srli x4, x11, 18
xor x1, x1, x4
srliw x4, x11, 3
xor x1, x1, x4
addw x9, x9, x1
srli x1, x7, 17
srli x4, x7, 19
xor x1, x1, x4
srliw x4, x7, 10
xor x1, x1, x4
addw x9, x9, x1
slli x3, x9, 32
srli x4, x3, 32
or x9, x3, x4
slli x3, x23, 26
srliw x4, x23, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x24, x25
and x3, x3, x23
xor x3, x3, x25
addw x1, x1, x3
addw x1, x1, x26
lw x3, 336(x0)
addw x1, x1, x3
addw x1, x1, x9
addw x22, x22, x1
slli x3, x27, 30
srliw x4, x27, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x27, x28
and x3, x10, x31
xor x3, x3, x28
addw x30, x30, x3
addw x26, x1, x30
# seed round 21
srli x1, x12, 7
srli x4, x12, 18
xor x1, x1, x4
srliw x4, x12, 3
xor x1, x1, x4
addw x11, x11, x1
srli x1, x8, 17
srli x4, x8, 19
xor x1, x1, x4
srliw x4, x8, 10
xor x1, x1, x4
addw x11, x11, x1
slli x3, x11, 32
srli x4, x3, 32
or x11, x3, x4
slli x3, x22, 26
srliw x4, x22, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x23, x24
and x3, x3, x22
xor x3, x3, x24
addw x1, x1, x3
addw x1, x1, x25
lw x3, 340(x0)
addw x1, x1, x3
addw x1, x1, x11
addw x29, x29, x1
slli x3, x26, 30
srliw x4, x26, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x26, x27
and x3, x31, x10
xor x3, x3, x27
addw x30, x30, x3
addw x25, x1, x30
# seed round 22
srli x1, x13, 7
srli x4, x13, 18
xor x1, x1, x4
srliw x4, x13, 3
xor x1, x1, x4
addw x12, x12, x1
addw x12, x12, x21
srli x1, x9, 17
srli x4, x9, 19
xor x1, x1, x4
srliw x4, x9, 10
xor x1, x1, x4
addw x12, x12, x1
slli x3, x12, 32
srli x4, x3, 32
or x12, x3, x4
slli x3, x29, 26
srliw x4, x29, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x22, x23
and x3, x3, x29
xor x3, x3, x23
addw x1, x1, x3
addw x1, x1, x24
lw x3, 344(x0)
addw x1, x1, x3
addw x1, x1, x12
addw x28, x28, x1
slli x3, x25, 30
srliw x4, x25, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x25, x26
and x3, x10, x31
xor x3, x3, x26
addw x30, x30, x3
addw x24, x1, x30
# seed round 23
li x1, 0x00110020
addw x13, x13, x1
addw x13, x13, x5
srli x1, x11, 17
srli x4, x11, 19
xor x1, x1, x4
srliw x4, x11, 10
xor x1, x1, x4
addw x13, x13, x1
slli x3, x13, 32
srli x4, x3, 32
or x13, x3, x4
slli x3, x28, 26
srliw x4, x28, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x29, x22
and x3, x3, x28
xor x3, x3, x22
addw x1, x1, x3
addw x1, x1, x23
lw x3, 348(x0)
addw x1, x1, x3
addw x1, x1, x13
addw x27, x27, x1
slli x3, x24, 30
srliw x4, x24, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x24, x25
and x3, x31, x10
xor x3, x3, x25
addw x30, x30, x3
addw x23, x1, x30
# seed round 24
addw x14, x14, x6
srli x1, x12, 17
srli x4, x12, 19
xor x1, x1, x4
srliw x4, x12, 10
xor x1, x1, x4
addw x14, x14, x1
slli x3, x14, 32
srli x4, x3, 32
or x14, x3, x4
slli x3, x27, 26
srliw x4, x27, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x28, x29
and x3, x3, x27
xor x3, x3, x29
addw x1, x1, x3
addw x1, x1, x22
lw x3, 352(x0)
addw x1, x1, x3
addw x1, x1, x14
addw x26, x26, x1
slli x3, x23, 30
srliw x4, x23, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x23, x24
and x3, x10, x31
xor x3, x3, x24
addw x30, x30, x3
addw x22, x1, x30
# seed round 25
addi x15, x7, 0
srli x1, x13, 17
srli x4, x13, 19
xor x1, x1, x4
srliw x4, x13, 10
xor x1, x1, x4
addw x15, x15, x1
slli x3, x15, 32
srli x4, x3, 32
or x15, x3, x4
slli x3, x26, 26
srliw x4, x26, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x27, x28
and x3, x3, x26
xor x3, x3, x28
addw x1, x1, x3
addw x1, x1, x29
lw x3, 356(x0)
addw x1, x1, x3
addw x1, x1, x15
addw x25, x25, x1
slli x3, x22, 30
srliw x4, x22, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x22, x23
and x3, x31, x10
xor x3, x3, x23
addw x30, x30, x3
addw x29, x1, x30
# seed round 26
addi x16, x8, 0
srli x1, x14, 17
srli x4, x14, 19
xor x1, x1, x4
srliw x4, x14, 10
xor x1, x1, x4
addw x16, x16, x1
slli x3, x16, 32
srli x4, x3, 32
or x16, x3, x4
slli x3, x25, 26
srliw x4, x25, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x26, x27
and x3, x3, x25
xor x3, x3, x27
addw x1, x1, x3
addw x1, x1, x28
lw x3, 360(x0)
addw x1, x1, x3
addw x1, x1, x16
addw x24, x24, x1
slli x3, x29, 30
srliw x4, x29, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x29, x22
and x3, x10, x31
xor x3, x3, x22
addw x30, x30, x3
addw x28, x1, x30
# seed round 27
addi x17, x9, 0
srli x1, x15, 17
srli x4, x15, 19
xor x1, x1, x4
srliw x4, x15, 10
xor x1, x1, x4
addw x17, x17, x1
slli x3, x17, 32
srli x4, x3, 32
or x17, x3, x4
slli x3, x24, 26
srliw x4, x24, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x25, x26
and x3, x3, x24
xor x3, x3, x26
addw x1, x1, x3
addw x1, x1, x27
lw x3, 364(x0)
addw x1, x1, x3
addw x1, x1, x17
addw x23, x23, x1
slli x3, x28, 30
srliw x4, x28, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x28, x29
and x3, x31, x10
xor x3, x3, x29
addw x30, x30, x3
addw x27, x1, x30
# seed round 28
addi x18, x11, 0
srli x1, x16, 17
srli x4, x16, 19
xor x1, x1, x4
srliw x4, x16, 10
xor x1, x1, x4
addw x18, x18, x1
slli x3, x18, 32
srli x4, x3, 32
or x18, x3, x4
slli x3, x23, 26
srliw x4, x23, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x24, x25
and x3, x3, x23
xor x3, x3, x25
addw x1, x1, x3
addw x1, x1, x26
lw x3, 368(x0)
addw x1, x1, x3
addw x1, x1, x18
addw x22, x22, x1
slli x3, x27, 30
srliw x4, x27, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x27, x28
and x3, x10, x31
xor x3, x3, x28
addw x30, x30, x3
addw x26, x1, x30
# seed round 29
addi x19, x12, 0
srli x1, x17, 17
srli x4, x17, 19
xor x1, x1, x4
srliw x4, x17, 10
xor x1, x1, x4
addw x19, x19, x1
slli x3, x19, 32
srli x4, x3, 32
or x19, x3, x4
slli x3, x22, 26
srliw x4, x22, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x23, x24
and x3, x3, x22
xor x3, x3, x24
addw x1, x1, x3
addw x1, x1, x25
lw x3, 372(x0)
addw x1, x1, x3
addw x1, x1, x19
addw x29, x29, x1
slli x3, x26, 30
srliw x4, x26, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x26, x27
and x3, x31, x10
xor x3, x3, x27
addw x30, x30, x3
addw x25, x1, x30
# seed round 30
li x1, 0x10420023
addi x20, x1, 0
addw x20, x20, x13
srli x1, x18, 17
srli x4, x18, 19
xor x1, x1, x4
srliw x4, x18, 10
xor x1, x1, x4
addw x20, x20, x1
slli x3, x20, 32
srli x4, x3, 32
or x20, x3, x4
slli x3, x29, 26
srliw x4, x29, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x22, x23
and x3, x3, x29
xor x3, x3, x23
addw x1, x1, x3
addw x1, x1, x24
lw x3, 376(x0)
addw x1, x1, x3
addw x1, x1, x20
addw x28, x28, x1
slli x3, x25, 30
srliw x4, x25, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x25, x26
and x3, x10, x31
xor x3, x3, x26
addw x30, x30, x3
addw x24, x1, x30
# seed round 31
srli x1, x5, 7
srli x4, x5, 18
xor x1, x1, x4
srliw x4, x5, 3
xor x1, x1, x4
addw x21, x21, x1
addw x21, x21, x14
srli x1, x19, 17
srli x4, x19, 19
xor x1, x1, x4
srliw x4, x19, 10
xor x1, x1, x4
addw x21, x21, x1
slli x3, x21, 32
srli x4, x3, 32
or x21, x3, x4
slli x3, x28, 26
srliw x4, x28, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x29, x22
and x3, x3, x28
xor x3, x3, x22
addw x1, x1, x3
addw x1, x1, x23
lw x3, 380(x0)
addw x1, x1, x3
addw x1, x1, x21
addw x27, x27, x1
slli x3, x24, 30
srliw x4, x24, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x24, x25
and x3, x31, x10
xor x3, x3, x25
addw x30, x30, x3
addw x23, x1, x30
# seed round 32
srli x1, x6, 7
srli x4, x6, 18
xor x1, x1, x4
srliw x4, x6, 3
xor x1, x1, x4
addw x5, x5, x1
addw x5, x5, x15
srli x1, x20, 17
srli x4, x20, 19
xor x1, x1, x4
srliw x4, x20, 10
xor x1, x1, x4
addw x5, x5, x1
slli x3, x5, 32
srli x4, x3, 32
or x5, x3, x4
slli x3, x27, 26
srliw x4, x27, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x28, x29
and x3, x3, x27
xor x3, x3, x29
addw x1, x1, x3
addw x1, x1, x22
lw x3, 384(x0)
addw x1, x1, x3
addw x1, x1, x5
addw x26, x26, x1
slli x3, x23, 30
srliw x4, x23, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x23, x24
and x3, x10, x31
xor x3, x3, x24
addw x30, x30, x3
addw x22, x1, x30
# seed round 33
srli x1, x7, 7
srli x4, x7, 18
xor x1, x1, x4
srliw x4, x7, 3
xor x1, x1, x4
addw x6, x6, x1
addw x6, x6, x16
srli x1, x21, 17
srli x4, x21, 19
xor x1, x1, x4
srliw x4, x21, 10
xor x1, x1, x4
addw x6, x6, x1
slli x3, x6, 32
srli x4, x3, 32
or x6, x3, x4
slli x3, x26, 26
srliw x4, x26, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x27, x28
and x3, x3, x26
xor x3, x3, x28
addw x1, x1, x3
addw x1, x1, x29
lw x3, 388(x0)
addw x1, x1, x3
addw x1, x1, x6
addw x25, x25, x1
slli x3, x22, 30
srliw x4, x22, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x22, x23
and x3, x31, x10
xor x3, x3, x23
addw x30, x30, x3
addw x29, x1, x30
# seed round 34
srli x1, x8, 7
srli x4, x8, 18
xor x1, x1, x4
srliw x4, x8, 3
xor x1, x1, x4
addw x7, x7, x1
addw x7, x7, x17
srli x1, x5, 17
srli x4, x5, 19
xor x1, x1, x4
srliw x4, x5, 10
xor x1, x1, x4
addw x7, x7, x1
slli x3, x7, 32
srli x4, x3, 32
or x7, x3, x4
slli x3, x25, 26
srliw x4, x25, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x26, x27
and x3, x3, x25
xor x3, x3, x27
addw x1, x1, x3
addw x1, x1, x28
lw x3, 392(x0)
addw x1, x1, x3
addw x1, x1, x7
addw x24, x24, x1
slli x3, x29, 30
srliw x4, x29, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x29, x22
and x3, x10, x31
xor x3, x3, x22
addw x30, x30, x3
addw x28, x1, x30
# seed round 35
srli x1, x9, 7
srli x4, x9, 18
xor x1, x1, x4
srliw x4, x9, 3
xor x1, x1, x4
addw x8, x8, x1
addw x8, x8, x18
srli x1, x6, 17
srli x4, x6, 19
xor x1, x1, x4
srliw x4, x6, 10
xor x1, x1, x4
addw x8, x8, x1
slli x3, x8, 32
srli x4, x3, 32
or x8, x3, x4
slli x3, x24, 26
srliw x4, x24, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x25, x26
and x3, x3, x24
xor x3, x3, x26
addw x1, x1, x3
addw x1, x1, x27
lw x3, 396(x0)
addw x1, x1, x3
addw x1, x1, x8
addw x23, x23, x1
slli x3, x28, 30
srliw x4, x28, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x28, x29
and x3, x31, x10
xor x3, x3, x29
addw x30, x30, x3
addw x27, x1, x30
# seed round 36
srli x1, x11, 7
srli x4, x11, 18
xor x1, x1, x4
srliw x4, x11, 3
xor x1, x1, x4
addw x9, x9, x1
addw x9, x9, x19
srli x1, x7, 17
srli x4, x7, 19
xor x1, x1, x4
srliw x4, x7, 10
xor x1, x1, x4
addw x9, x9, x1
slli x3, x9, 32
srli x4, x3, 32
or x9, x3, x4
slli x3, x23, 26
srliw x4, x23, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x24, x25
and x3, x3, x23
xor x3, x3, x25
addw x1, x1, x3
addw x1, x1, x26
lw x3, 400(x0)
addw x1, x1, x3
addw x1, x1, x9
addw x22, x22, x1
slli x3, x27, 30
srliw x4, x27, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x27, x28
and x3, x10, x31
xor x3, x3, x28
addw x30, x30, x3
addw x26, x1, x30
# seed round 37
srli x1, x12, 7
srli x4, x12, 18
xor x1, x1, x4
srliw x4, x12, 3
xor x1, x1, x4
addw x11, x11, x1
addw x11, x11, x20
srli x1, x8, 17
srli x4, x8, 19
xor x1, x1, x4
srliw x4, x8, 10
xor x1, x1, x4
addw x11, x11, x1
slli x3, x11, 32
srli x4, x3, 32
or x11, x3, x4
slli x3, x22, 26
srliw x4, x22, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x23, x24
and x3, x3, x22
xor x3, x3, x24
addw x1, x1, x3
addw x1, x1, x25
lw x3, 404(x0)
addw x1, x1, x3
addw x1, x1, x11
addw x29, x29, x1
slli x3, x26, 30
srliw x4, x26, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x26, x27
and x3, x31, x10
xor x3, x3, x27
addw x30, x30, x3
addw x25, x1, x30
# seed round 38
srli x1, x13, 7
srli x4, x13, 18
xor x1, x1, x4
srliw x4, x13, 3
xor x1, x1, x4
addw x12, x12, x1
addw x12, x12, x21
srli x1, x9, 17
srli x4, x9, 19
xor x1, x1, x4
srliw x4, x9, 10
xor x1, x1, x4
addw x12, x12, x1
slli x3, x12, 32
srli x4, x3, 32
or x12, x3, x4
slli x3, x29, 26
srliw x4, x29, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x22, x23
and x3, x3, x29
xor x3, x3, x23
addw x1, x1, x3
addw x1, x1, x24
lw x3, 408(x0)
addw x1, x1, x3
addw x1, x1, x12
addw x28, x28, x1
slli x3, x25, 30
srliw x4, x25, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x25, x26
and x3, x10, x31
xor x3, x3, x26
addw x30, x30, x3
addw x24, x1, x30
# seed round 39
srli x1, x14, 7
srli x4, x14, 18
xor x1, x1, x4
srliw x4, x14, 3
xor x1, x1, x4
addw x13, x13, x1
addw x13, x13, x5
srli x1, x11, 17
srli x4, x11, 19
xor x1, x1, x4
srliw x4, x11, 10
xor x1, x1, x4
addw x13, x13, x1
slli x3, x13, 32
srli x4, x3, 32
or x13, x3, x4
slli x3, x28, 26
srliw x4, x28, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x29, x22
and x3, x3, x28
xor x3, x3, x22
addw x1, x1, x3
addw x1, x1, x23
lw x3, 412(x0)
addw x1, x1, x3
addw x1, x1, x13
addw x27, x27, x1
slli x3, x24, 30
srliw x4, x24, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x24, x25
and x3, x31, x10
xor x3, x3, x25
addw x30, x30, x3
addw x23, x1, x30
# seed round 40
srli x1, x15, 7
srli x4, x15, 18
xor x1, x1, x4
srliw x4, x15, 3
xor x1, x1, x4
addw x14, x14, x1
addw x14, x14, x6
srli x1, x12, 17
srli x4, x12, 19
xor x1, x1, x4
srliw x4, x12, 10
xor x1, x1, x4
addw x14, x14, x1
slli x3, x14, 32
srli x4, x3, 32
or x14, x3, x4
slli x3, x27, 26
srliw x4, x27, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x28, x29
and x3, x3, x27
xor x3, x3, x29
addw x1, x1, x3
addw x1, x1, x22
lw x3, 416(x0)
addw x1, x1, x3
addw x1, x1, x14
addw x26, x26, x1
slli x3, x23, 30
srliw x4, x23, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x23, x24
and x3, x10, x31
xor x3, x3, x24
addw x30, x30, x3
addw x22, x1, x30
# seed round 41
srli x1, x16, 7
srli x4, x16, 18
xor x1, x1, x4
srliw x4, x16, 3
xor x1, x1, x4
addw x15, x15, x1
addw x15, x15, x7
srli x1, x13, 17
srli x4, x13, 19
xor x1, x1, x4
srliw x4, x13, 10
xor x1, x1, x4
addw x15, x15, x1
slli x3, x15, 32
srli x4, x3, 32
or x15, x3, x4
slli x3, x26, 26
srliw x4, x26, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x27, x28
and x3, x3, x26
xor x3, x3, x28
addw x1, x1, x3
addw x1, x1, x29
lw x3, 420(x0)
addw x1, x1, x3
addw x1, x1, x15
addw x25, x25, x1
slli x3, x22, 30
srliw x4, x22, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x22, x23
and x3, x31, x10
xor x3, x3, x23
addw x30, x30, x3
addw x29, x1, x30
# seed round 42
srli x1, x17, 7
srli x4, x17, 18
xor x1, x1, x4
srliw x4, x17, 3
xor x1, x1, x4
addw x16, x16, x1
addw x16, x16, x8
srli x1, x14, 17
srli x4, x14, 19
xor x1, x1, x4
srliw x4, x14, 10
xor x1, x1, x4
addw x16, x16, x1
slli x3, x16, 32
srli x4, x3, 32
or x16, x3, x4
slli x3, x25, 26
srliw x4, x25, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x26, x27
and x3, x3, x25
xor x3, x3, x27
addw x1, x1, x3
addw x1, x1, x28
lw x3, 424(x0)
addw x1, x1, x3
addw x1, x1, x16
addw x24, x24, x1
slli x3, x29, 30
srliw x4, x29, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x29, x22
and x3, x10, x31
xor x3, x3, x22
addw x30, x30, x3
addw x28, x1, x30
# seed round 43
srli x1, x18, 7
srli x4, x18, 18
xor x1, x1, x4
srliw x4, x18, 3
xor x1, x1, x4
addw x17, x17, x1
addw x17, x17, x9
srli x1, x15, 17
srli x4, x15, 19
xor x1, x1, x4
srliw x4, x15, 10
xor x1, x1, x4
addw x17, x17, x1
slli x3, x17, 32
srli x4, x3, 32
or x17, x3, x4
slli x3, x24, 26
srliw x4, x24, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x25, x26
and x3, x3, x24
xor x3, x3, x26
addw x1, x1, x3
addw x1, x1, x27
lw x3, 428(x0)
addw x1, x1, x3
addw x1, x1, x17
addw x23, x23, x1
slli x3, x28, 30
srliw x4, x28, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x28, x29
and x3, x31, x10
xor x3, x3, x29
addw x30, x30, x3
addw x27, x1, x30
# seed round 44
srli x1, x19, 7
srli x4, x19, 18
xor x1, x1, x4
srliw x4, x19, 3
xor x1, x1, x4
addw x18, x18, x1
addw x18, x18, x11
srli x1, x16, 17
srli x4, x16, 19
xor x1, x1, x4
srliw x4, x16, 10
xor x1, x1, x4
addw x18, x18, x1
slli x3, x18, 32
srli x4, x3, 32
or x18, x3, x4
slli x3, x23, 26
srliw x4, x23, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x24, x25
and x3, x3, x23
xor x3, x3, x25
addw x1, x1, x3
addw x1, x1, x26
lw x3, 432(x0)
addw x1, x1, x3
addw x1, x1, x18
addw x22, x22, x1
slli x3, x27, 30
srliw x4, x27, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x27, x28
and x3, x10, x31
xor x3, x3, x28
addw x30, x30, x3
addw x26, x1, x30
# seed round 45
srli x1, x20, 7
srli x4, x20, 18
xor x1, x1, x4
srliw x4, x20, 3
xor x1, x1, x4
addw x19, x19, x1
addw x19, x19, x12
srli x1, x17, 17
srli x4, x17, 19
xor x1, x1, x4
srliw x4, x17, 10
xor x1, x1, x4
addw x19, x19, x1
slli x3, x19, 32
srli x4, x3, 32
or x19, x3, x4
slli x3, x22, 26
srliw x4, x22, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x23, x24
and x3, x3, x22
xor x3, x3, x24
addw x1, x1, x3
addw x1, x1, x25
lw x3, 436(x0)
addw x1, x1, x3
addw x1, x1, x19
addw x29, x29, x1
slli x3, x26, 30
srliw x4, x26, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x26, x27
and x3, x31, x10
xor x3, x3, x27
addw x30, x30, x3
addw x25, x1, x30
# seed round 46
srli x1, x21, 7
srli x4, x21, 18
xor x1, x1, x4
srliw x4, x21, 3
xor x1, x1, x4
addw x20, x20, x1
addw x20, x20, x13
srli x1, x18, 17
srli x4, x18, 19
xor x1, x1, x4
srliw x4, x18, 10
xor x1, x1, x4
addw x20, x20, x1
slli x3, x20, 32
srli x4, x3, 32
or x20, x3, x4
slli x3, x29, 26
srliw x4, x29, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x22, x23
and x3, x3, x29
xor x3, x3, x23
addw x1, x1, x3
addw x1, x1, x24
lw x3, 440(x0)
addw x1, x1, x3
addw x1, x1, x20
addw x28, x28, x1
slli x3, x25, 30
srliw x4, x25, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x25, x26
and x3, x10, x31
xor x3, x3, x26
addw x30, x30, x3
addw x24, x1, x30
# seed round 47
srli x1, x5, 7
srli x4, x5, 18
xor x1, x1, x4
srliw x4, x5, 3
xor x1, x1, x4
addw x21, x21, x1
addw x21, x21, x14
srli x1, x19, 17
srli x4, x19, 19
xor x1, x1, x4
srliw x4, x19, 10
xor x1, x1, x4
addw x21, x21, x1
slli x3, x21, 32
srli x4, x3, 32
or x21, x3, x4
slli x3, x28, 26
srliw x4, x28, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x29, x22
and x3, x3, x28
xor x3, x3, x22
addw x1, x1, x3
addw x1, x1, x23
lw x3, 444(x0)
addw x1, x1, x3
addw x1, x1, x21
addw x27, x27, x1
slli x3, x24, 30
srliw x4, x24, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x24, x25
and x3, x31, x10
xor x3, x3, x25
addw x30, x30, x3
addw x23, x1, x30
# seed round 48
srli x1, x6, 7
srli x4, x6, 18
xor x1, x1, x4
srliw x4, x6, 3
xor x1, x1, x4
addw x5, x5, x1
addw x5, x5, x15
srli x1, x20, 17
srli x4, x20, 19
xor x1, x1, x4
srliw x4, x20, 10
xor x1, x1, x4
addw x5, x5, x1
slli x3, x5, 32
srli x4, x3, 32
or x5, x3, x4
slli x3, x27, 26
srliw x4, x27, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x28, x29
and x3, x3, x27
xor x3, x3, x29
addw x1, x1, x3
addw x1, x1, x22
lw x3, 448(x0)
addw x1, x1, x3
addw x1, x1, x5
addw x26, x26, x1
slli x3, x23, 30
srliw x4, x23, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x23, x24
and x3, x10, x31
xor x3, x3, x24
addw x30, x30, x3
addw x22, x1, x30
# seed round 49
srli x1, x7, 7
srli x4, x7, 18
xor x1, x1, x4
srliw x4, x7, 3
xor x1, x1, x4
addw x6, x6, x1
addw x6, x6, x16
srli x1, x21, 17
srli x4, x21, 19
xor x1, x1, x4
srliw x4, x21, 10
xor x1, x1, x4
addw x6, x6, x1
slli x3, x6, 32
srli x4, x3, 32
or x6, x3, x4
slli x3, x26, 26
srliw x4, x26, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x27, x28
and x3, x3, x26
xor x3, x3, x28
addw x1, x1, x3
addw x1, x1, x29
lw x3, 452(x0)
addw x1, x1, x3
addw x1, x1, x6
addw x25, x25, x1
slli x3, x22, 30
srliw x4, x22, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x22, x23
and x3, x31, x10
xor x3, x3, x23
addw x30, x30, x3
addw x29, x1, x30
# seed round 50
srli x1, x8, 7
srli x4, x8, 18
xor x1, x1, x4
srliw x4, x8, 3
xor x1, x1, x4
addw x7, x7, x1
addw x7, x7, x17
srli x1, x5, 17
srli x4, x5, 19
xor x1, x1, x4
srliw x4, x5, 10
xor x1, x1, x4
addw x7, x7, x1
slli x3, x7, 32
srli x4, x3, 32
or x7, x3, x4
slli x3, x25, 26
srliw x4, x25, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x26, x27
and x3, x3, x25
xor x3, x3, x27
addw x1, x1, x3
addw x1, x1, x28
lw x3, 456(x0)
addw x1, x1, x3
addw x1, x1, x7
addw x24, x24, x1
slli x3, x29, 30
srliw x4, x29, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x29, x22
and x3, x10, x31
xor x3, x3, x22
addw x30, x30, x3
addw x28, x1, x30
# seed round 51
srli x1, x9, 7
srli x4, x9, 18
xor x1, x1, x4
srliw x4, x9, 3
xor x1, x1, x4
addw x8, x8, x1
addw x8, x8, x18
srli x1, x6, 17
srli x4, x6, 19
xor x1, x1, x4
srliw x4, x6, 10
xor x1, x1, x4
addw x8, x8, x1
slli x3, x8, 32
srli x4, x3, 32
or x8, x3, x4
slli x3, x24, 26
srliw x4, x24, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x25, x26
and x3, x3, x24
xor x3, x3, x26
addw x1, x1, x3
addw x1, x1, x27
lw x3, 460(x0)
addw x1, x1, x3
addw x1, x1, x8
addw x23, x23, x1
slli x3, x28, 30
srliw x4, x28, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x28, x29
and x3, x31, x10
xor x3, x3, x29
addw x30, x30, x3
addw x27, x1, x30
# seed round 52
srli x1, x11, 7
srli x4, x11, 18
xor x1, x1, x4
srliw x4, x11, 3
xor x1, x1, x4
addw x9, x9, x1
addw x9, x9, x19
srli x1, x7, 17
srli x4, x7, 19
xor x1, x1, x4
srliw x4, x7, 10
xor x1, x1, x4
addw x9, x9, x1
slli x3, x9, 32
srli x4, x3, 32
or x9, x3, x4
slli x3, x23, 26
srliw x4, x23, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x24, x25
and x3, x3, x23
xor x3, x3, x25
addw x1, x1, x3
addw x1, x1, x26
lw x3, 464(x0)
addw x1, x1, x3
addw x1, x1, x9
addw x22, x22, x1
slli x3, x27, 30
srliw x4, x27, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x27, x28
and x3, x10, x31
xor x3, x3, x28
addw x30, x30, x3
addw x26, x1, x30
# seed round 53
srli x1, x12, 7
srli x4, x12, 18
xor x1, x1, x4
srliw x4, x12, 3
xor x1, x1, x4
addw x11, x11, x1
addw x11, x11, x20
srli x1, x8, 17
srli x4, x8, 19
xor x1, x1, x4
srliw x4, x8, 10
xor x1, x1, x4
addw x11, x11, x1
slli x3, x11, 32
srli x4, x3, 32
or x11, x3, x4
slli x3, x22, 26
srliw x4, x22, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x23, x24
and x3, x3, x22
xor x3, x3, x24
addw x1, x1, x3
addw x1, x1, x25
lw x3, 468(x0)
addw x1, x1, x3
addw x1, x1, x11
addw x29, x29, x1
slli x3, x26, 30
srliw x4, x26, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x26, x27
and x3, x31, x10
xor x3, x3, x27
addw x30, x30, x3
addw x25, x1, x30
# seed round 54
srli x1, x13, 7
srli x4, x13, 18
xor x1, x1, x4
srliw x4, x13, 3
xor x1, x1, x4
addw x12, x12, x1
addw x12, x12, x21
srli x1, x9, 17
srli x4, x9, 19
xor x1, x1, x4
srliw x4, x9, 10
xor x1, x1, x4
addw x12, x12, x1
slli x3, x12, 32
srli x4, x3, 32
or x12, x3, x4
slli x3, x29, 26
srliw x4, x29, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x22, x23
and x3, x3, x29
xor x3, x3, x23
addw x1, x1, x3
addw x1, x1, x24
lw x3, 472(x0)
addw x1, x1, x3
addw x1, x1, x12
addw x28, x28, x1
slli x3, x25, 30
srliw x4, x25, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x25, x26
and x3, x10, x31
xor x3, x3, x26
addw x30, x30, x3
addw x24, x1, x30
# seed round 55
srli x1, x14, 7
srli x4, x14, 18
xor x1, x1, x4
srliw x4, x14, 3
xor x1, x1, x4
addw x13, x13, x1
addw x13, x13, x5
srli x1, x11, 17
srli x4, x11, 19
xor x1, x1, x4
srliw x4, x11, 10
xor x1, x1, x4
addw x13, x13, x1
slli x3, x13, 32
srli x4, x3, 32
or x13, x3, x4
slli x3, x28, 26
srliw x4, x28, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x29, x22
and x3, x3, x28
xor x3, x3, x22
addw x1, x1, x3
addw x1, x1, x23
lw x3, 476(x0)
addw x1, x1, x3
addw x1, x1, x13
addw x27, x27, x1
slli x3, x24, 30
srliw x4, x24, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x24, x25
and x3, x31, x10
xor x3, x3, x25
addw x30, x30, x3
addw x23, x1, x30
# seed round 56
srli x1, x15, 7
srli x4, x15, 18
xor x1, x1, x4
srliw x4, x15, 3
xor x1, x1, x4
addw x14, x14, x1
addw x14, x14, x6
srli x1, x12, 17
srli x4, x12, 19
xor x1, x1, x4
srliw x4, x12, 10
xor x1, x1, x4
addw x14, x14, x1
slli x3, x14, 32
srli x4, x3, 32
or x14, x3, x4
slli x3, x27, 26
srliw x4, x27, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x28, x29
and x3, x3, x27
xor x3, x3, x29
addw x1, x1, x3
addw x1, x1, x22
lw x3, 480(x0)
addw x1, x1, x3
addw x1, x1, x14
addw x26, x26, x1
slli x3, x23, 30
srliw x4, x23, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x23, x24
and x3, x10, x31
xor x3, x3, x24
addw x30, x30, x3
addw x22, x1, x30
# seed round 57
srli x1, x16, 7
srli x4, x16, 18
xor x1, x1, x4
srliw x4, x16, 3
xor x1, x1, x4
addw x15, x15, x1
addw x15, x15, x7
srli x1, x13, 17
srli x4, x13, 19
xor x1, x1, x4
srliw x4, x13, 10
xor x1, x1, x4
addw x15, x15, x1
slli x3, x15, 32
srli x4, x3, 32
or x15, x3, x4
slli x3, x26, 26
srliw x4, x26, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x27, x28
and x3, x3, x26
xor x3, x3, x28
addw x1, x1, x3
addw x1, x1, x29
lw x3, 484(x0)
addw x1, x1, x3
addw x1, x1, x15
addw x25, x25, x1
slli x3, x22, 30
srliw x4, x22, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x22, x23
and x3, x31, x10
xor x3, x3, x23
addw x30, x30, x3
addw x29, x1, x30
# seed round 58
srli x1, x17, 7
srli x4, x17, 18
xor x1, x1, x4
srliw x4, x17, 3
xor x1, x1, x4
addw x16, x16, x1
addw x16, x16, x8
srli x1, x14, 17
srli x4, x14, 19
xor x1, x1, x4
srliw x4, x14, 10
xor x1, x1, x4
addw x16, x16, x1
slli x3, x16, 32
srli x4, x3, 32
or x16, x3, x4
slli x3, x25, 26
srliw x4, x25, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x26, x27
and x3, x3, x25
xor x3, x3, x27
addw x1, x1, x3
addw x1, x1, x28
lw x3, 488(x0)
addw x1, x1, x3
addw x1, x1, x16
addw x24, x24, x1
slli x3, x29, 30
srliw x4, x29, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x29, x22
and x3, x10, x31
xor x3, x3, x22
addw x30, x30, x3
addw x28, x1, x30
# seed round 59
srli x1, x18, 7
srli x4, x18, 18
xor x1, x1, x4
srliw x4, x18, 3
xor x1, x1, x4
addw x17, x17, x1
addw x17, x17, x9
srli x1, x15, 17
srli x4, x15, 19
xor x1, x1, x4
srliw x4, x15, 10
xor x1, x1, x4
addw x17, x17, x1
slli x3, x17, 32
srli x4, x3, 32
or x17, x3, x4
slli x3, x24, 26
srliw x4, x24, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x25, x26
and x3, x3, x24
xor x3, x3, x26
addw x1, x1, x3
addw x1, x1, x27
lw x3, 492(x0)
addw x1, x1, x3
addw x1, x1, x17
addw x23, x23, x1
slli x3, x28, 30
srliw x4, x28, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x28, x29
and x3, x31, x10
xor x3, x3, x29
addw x30, x30, x3
addw x27, x1, x30
# seed round 60
srli x1, x19, 7
srli x4, x19, 18
xor x1, x1, x4
srliw x4, x19, 3
xor x1, x1, x4
addw x18, x18, x1
addw x18, x18, x11
srli x1, x16, 17
srli x4, x16, 19
xor x1, x1, x4
srliw x4, x16, 10
xor x1, x1, x4
addw x18, x18, x1
slli x3, x18, 32
srli x4, x3, 32
or x18, x3, x4
slli x3, x23, 26
srliw x4, x23, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x24, x25
and x3, x3, x23
xor x3, x3, x25
addw x1, x1, x3
addw x1, x1, x26
lw x3, 496(x0)
addw x1, x1, x3
addw x1, x1, x18
addw x22, x22, x1
slli x3, x27, 30
srliw x4, x27, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x27, x28
and x3, x10, x31
xor x3, x3, x28
addw x30, x30, x3
addw x26, x1, x30
# seed round 61
srli x1, x20, 7
srli x4, x20, 18
xor x1, x1, x4
srliw x4, x20, 3
xor x1, x1, x4
addw x19, x19, x1
addw x19, x19, x12
srli x1, x17, 17
srli x4, x17, 19
xor x1, x1, x4
srliw x4, x17, 10
xor x1, x1, x4
addw x19, x19, x1
slli x3, x19, 32
srli x4, x3, 32
or x19, x3, x4
slli x3, x22, 26
srliw x4, x22, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x23, x24
and x3, x3, x22
xor x3, x3, x24
addw x1, x1, x3
addw x1, x1, x25
lw x3, 500(x0)
addw x1, x1, x3
addw x1, x1, x19
addw x29, x29, x1
slli x3, x26, 30
srliw x4, x26, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x26, x27
and x3, x31, x10
xor x3, x3, x27
addw x30, x30, x3
addw x25, x1, x30
# seed round 62
srli x1, x21, 7
srli x4, x21, 18
xor x1, x1, x4
srliw x4, x21, 3
xor x1, x1, x4
addw x20, x20, x1
addw x20, x20, x13
srli x1, x18, 17
srli x4, x18, 19
xor x1, x1, x4
srliw x4, x18, 10
xor x1, x1, x4
addw x20, x20, x1
slli x3, x20, 32
srli x4, x3, 32
or x20, x3, x4
slli x3, x29, 26
srliw x4, x29, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x22, x23
and x3, x3, x29
xor x3, x3, x23
addw x1, x1, x3
addw x1, x1, x24
lw x3, 504(x0)
addw x1, x1, x3
addw x1, x1, x20
addw x28, x28, x1
slli x3, x25, 30
srliw x4, x25, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x25, x26
and x3, x10, x31
xor x3, x3, x26
addw x30, x30, x3
addw x24, x1, x30
# seed round 63
srli x1, x5, 7
srli x4, x5, 18
xor x1, x1, x4
srliw x4, x5, 3
xor x1, x1, x4
addw x21, x21, x1
addw x21, x21, x14
srli x1, x19, 17
srli x4, x19, 19
xor x1, x1, x4
srliw x4, x19, 10
xor x1, x1, x4
addw x21, x21, x1
slli x3, x21, 32
srli x4, x3, 32
or x21, x3, x4
slli x3, x28, 26
srliw x4, x28, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x29, x22
and x3, x3, x28
xor x3, x3, x22
addw x1, x1, x3
addw x1, x1, x23
lw x3, 508(x0)
addw x1, x1, x3
addw x1, x1, x21
addw x27, x27, x1
slli x3, x24, 30
srliw x4, x24, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x24, x25
and x3, x31, x10
xor x3, x3, x25
addw x30, x30, x3
addw x23, x1, x30
ld a0, 120(sp)
addi a0, a0, 32
li x1, 0x6a09e667
addw x1, x23, x1
sw x1, 0(a0)
li x1, 0xbb67ae85
addw x1, x24, x1
sw x1, 4(a0)
li x1, 0x3c6ef372
addw x1, x25, x1
sw x1, 8(a0)
li x1, 0xa54ff53a
addw x1, x26, x1
sw x1, 12(a0)
li x1, 0x510e527f
addw x1, x27, x1
sw x1, 16(a0)
li x1, 0x9b05688c
addw x1, x28, x1
sw x1, 20(a0)
li x1, 0x1f83d9ab
addw x1, x29, x1
sw x1, 24(a0)
li x1, 0x5be0cd19
addw x1, x22, x1
sw x1, 28(a0)
# fixed public message-metadata mode 2
ld a1, 144(sp)
ld a2, 152(sp)
li a3, 0x01800000
lw x22, 0(a2)
lw x23, 4(a2)
lw x24, 8(a2)
lw x25, 12(a2)
lw x26, 16(a2)
lw x27, 20(a2)
lw x28, 24(a2)
lw x29, 28(a2)
addw x22, x22, a3
addw x26, x26, a3
addi x30, a1, 0
lw x5, 0(x30)
slli x3, x5, 32
srli x4, x3, 32
or x5, x3, x4
lw x6, 4(x30)
slli x3, x6, 32
srli x4, x3, 32
or x6, x3, x4
lw x7, 8(x30)
slli x3, x7, 32
srli x4, x3, 32
or x7, x3, x4
lw x8, 12(x30)
slli x3, x8, 32
srli x4, x3, 32
or x8, x3, x4
lw x9, 16(x30)
slli x3, x9, 32
srli x4, x3, 32
or x9, x3, x4
lw x11, 20(x30)
slli x3, x11, 32
srli x4, x3, 32
or x11, x3, x4
lw x12, 24(x30)
slli x3, x12, 32
srli x4, x3, 32
or x12, x3, x4
lw x13, 28(x30)
slli x3, x13, 32
srli x4, x3, 32
or x13, x3, x4
li x14, 0x01800000
addi x15, x0, 0
addi x16, x0, 0
addi x17, x0, 0
addi x18, x0, 0
addi x19, x0, 0
addi x20, x0, 0
addi x21, x0, 264
xor x10, x23, x24
# seed round 9
srliw x3, x26, 23
slli x3, x3, 4
lw x1, 780(x3)
lw x3, 160(sp)
xor x1, x1, x3
xor x3, x27, x28
and x3, x3, x26
xor x3, x3, x28
addw x1, x1, x3
addw x1, x1, x29
lw x3, 292(x0)
addw x1, x1, x3
addw x25, x25, x1
srliw x3, x22, 23
slli x3, x3, 4
lw x30, 776(x3)
lw x3, 164(sp)
xor x30, x30, x3
xor x31, x22, x23
and x3, x31, x10
xor x3, x3, x23
addw x30, x30, x3
addw x29, x1, x30
# seed round 10
slli x3, x25, 26
srliw x4, x25, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x26, x27
and x3, x3, x25
xor x3, x3, x27
addw x1, x1, x3
addw x1, x1, x28
lw x3, 296(x0)
addw x1, x1, x3
addw x24, x24, x1
slli x3, x29, 30
srliw x4, x29, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x29, x22
and x3, x10, x31
xor x3, x3, x22
addw x30, x30, x3
addw x28, x1, x30
# seed round 11
slli x3, x24, 26
srliw x4, x24, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x25, x26
and x3, x3, x24
xor x3, x3, x26
addw x1, x1, x3
addw x1, x1, x27
lw x3, 300(x0)
addw x1, x1, x3
addw x23, x23, x1
slli x3, x28, 30
srliw x4, x28, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x28, x29
and x3, x31, x10
xor x3, x3, x29
addw x30, x30, x3
addw x27, x1, x30
# seed round 12
slli x3, x23, 26
srliw x4, x23, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x24, x25
and x3, x3, x23
xor x3, x3, x25
addw x1, x1, x3
addw x1, x1, x26
lw x3, 304(x0)
addw x1, x1, x3
addw x22, x22, x1
slli x3, x27, 30
srliw x4, x27, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x27, x28
and x3, x10, x31
xor x3, x3, x28
addw x30, x30, x3
addw x26, x1, x30
# seed round 13
slli x3, x22, 26
srliw x4, x22, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x23, x24
and x3, x3, x22
xor x3, x3, x24
addw x1, x1, x3
addw x1, x1, x25
lw x3, 308(x0)
addw x1, x1, x3
addw x29, x29, x1
slli x3, x26, 30
srliw x4, x26, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x26, x27
and x3, x31, x10
xor x3, x3, x27
addw x30, x30, x3
addw x25, x1, x30
# seed round 14
slli x3, x29, 26
srliw x4, x29, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x22, x23
and x3, x3, x29
xor x3, x3, x23
addw x1, x1, x3
addw x1, x1, x24
lw x3, 312(x0)
addw x1, x1, x3
addw x28, x28, x1
slli x3, x25, 30
srliw x4, x25, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x25, x26
and x3, x10, x31
xor x3, x3, x26
addw x30, x30, x3
addw x24, x1, x30
# seed round 15
slli x3, x28, 26
srliw x4, x28, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x29, x22
and x3, x3, x28
xor x3, x3, x22
addw x1, x1, x3
addw x1, x1, x23
lw x3, 316(x0)
addw x1, x1, x3
addw x1, x1, x21
addw x27, x27, x1
slli x3, x24, 30
srliw x4, x24, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x24, x25
and x3, x31, x10
xor x3, x3, x25
addw x30, x30, x3
addw x23, x1, x30
# seed round 16
srli x1, x6, 7
srli x4, x6, 18
xor x1, x1, x4
srliw x4, x6, 3
xor x1, x1, x4
addw x5, x5, x1
slli x3, x5, 32
srli x4, x3, 32
or x5, x3, x4
slli x3, x27, 26
srliw x4, x27, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x28, x29
and x3, x3, x27
xor x3, x3, x29
addw x1, x1, x3
addw x1, x1, x22
lw x3, 320(x0)
addw x1, x1, x3
addw x1, x1, x5
addw x26, x26, x1
slli x3, x23, 30
srliw x4, x23, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x23, x24
and x3, x10, x31
xor x3, x3, x24
addw x30, x30, x3
addw x22, x1, x30
# seed round 17
srli x1, x7, 7
srli x4, x7, 18
xor x1, x1, x4
srliw x4, x7, 3
xor x1, x1, x4
addw x6, x6, x1
li x1, 0x00a50000
addw x6, x6, x1
slli x3, x6, 32
srli x4, x3, 32
or x6, x3, x4
slli x3, x26, 26
srliw x4, x26, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x27, x28
and x3, x3, x26
xor x3, x3, x28
addw x1, x1, x3
addw x1, x1, x29
lw x3, 324(x0)
addw x1, x1, x3
addw x1, x1, x6
addw x25, x25, x1
slli x3, x22, 30
srliw x4, x22, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x22, x23
and x3, x31, x10
xor x3, x3, x23
addw x30, x30, x3
addw x29, x1, x30
# seed round 18
srli x1, x8, 7
srli x4, x8, 18
xor x1, x1, x4
srliw x4, x8, 3
xor x1, x1, x4
addw x7, x7, x1
srli x1, x5, 17
srli x4, x5, 19
xor x1, x1, x4
srliw x4, x5, 10
xor x1, x1, x4
addw x7, x7, x1
slli x3, x7, 32
srli x4, x3, 32
or x7, x3, x4
slli x3, x25, 26
srliw x4, x25, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x26, x27
and x3, x3, x25
xor x3, x3, x27
addw x1, x1, x3
addw x1, x1, x28
lw x3, 328(x0)
addw x1, x1, x3
addw x1, x1, x7
addw x24, x24, x1
slli x3, x29, 30
srliw x4, x29, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x29, x22
and x3, x10, x31
xor x3, x3, x22
addw x30, x30, x3
addw x28, x1, x30
# seed round 19
srli x1, x9, 7
srli x4, x9, 18
xor x1, x1, x4
srliw x4, x9, 3
xor x1, x1, x4
addw x8, x8, x1
srli x1, x6, 17
srli x4, x6, 19
xor x1, x1, x4
srliw x4, x6, 10
xor x1, x1, x4
addw x8, x8, x1
slli x3, x8, 32
srli x4, x3, 32
or x8, x3, x4
slli x3, x24, 26
srliw x4, x24, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x25, x26
and x3, x3, x24
xor x3, x3, x26
addw x1, x1, x3
addw x1, x1, x27
lw x3, 332(x0)
addw x1, x1, x3
addw x1, x1, x8
addw x23, x23, x1
slli x3, x28, 30
srliw x4, x28, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x28, x29
and x3, x31, x10
xor x3, x3, x29
addw x30, x30, x3
addw x27, x1, x30
# seed round 20
srli x1, x11, 7
srli x4, x11, 18
xor x1, x1, x4
srliw x4, x11, 3
xor x1, x1, x4
addw x9, x9, x1
srli x1, x7, 17
srli x4, x7, 19
xor x1, x1, x4
srliw x4, x7, 10
xor x1, x1, x4
addw x9, x9, x1
slli x3, x9, 32
srli x4, x3, 32
or x9, x3, x4
slli x3, x23, 26
srliw x4, x23, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x24, x25
and x3, x3, x23
xor x3, x3, x25
addw x1, x1, x3
addw x1, x1, x26
lw x3, 336(x0)
addw x1, x1, x3
addw x1, x1, x9
addw x22, x22, x1
slli x3, x27, 30
srliw x4, x27, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x27, x28
and x3, x10, x31
xor x3, x3, x28
addw x30, x30, x3
addw x26, x1, x30
# seed round 21
srli x1, x12, 7
srli x4, x12, 18
xor x1, x1, x4
srliw x4, x12, 3
xor x1, x1, x4
addw x11, x11, x1
srli x1, x8, 17
srli x4, x8, 19
xor x1, x1, x4
srliw x4, x8, 10
xor x1, x1, x4
addw x11, x11, x1
slli x3, x11, 32
srli x4, x3, 32
or x11, x3, x4
slli x3, x22, 26
srliw x4, x22, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x23, x24
and x3, x3, x22
xor x3, x3, x24
addw x1, x1, x3
addw x1, x1, x25
lw x3, 340(x0)
addw x1, x1, x3
addw x1, x1, x11
addw x29, x29, x1
slli x3, x26, 30
srliw x4, x26, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x26, x27
and x3, x31, x10
xor x3, x3, x27
addw x30, x30, x3
addw x25, x1, x30
# seed round 22
srli x1, x13, 7
srli x4, x13, 18
xor x1, x1, x4
srliw x4, x13, 3
xor x1, x1, x4
addw x12, x12, x1
addw x12, x12, x21
srli x1, x9, 17
srli x4, x9, 19
xor x1, x1, x4
srliw x4, x9, 10
xor x1, x1, x4
addw x12, x12, x1
slli x3, x12, 32
srli x4, x3, 32
or x12, x3, x4
slli x3, x29, 26
srliw x4, x29, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x22, x23
and x3, x3, x29
xor x3, x3, x23
addw x1, x1, x3
addw x1, x1, x24
lw x3, 344(x0)
addw x1, x1, x3
addw x1, x1, x12
addw x28, x28, x1
slli x3, x25, 30
srliw x4, x25, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x25, x26
and x3, x10, x31
xor x3, x3, x26
addw x30, x30, x3
addw x24, x1, x30
# seed round 23
li x1, 0x00330060
addw x13, x13, x1
addw x13, x13, x5
srli x1, x11, 17
srli x4, x11, 19
xor x1, x1, x4
srliw x4, x11, 10
xor x1, x1, x4
addw x13, x13, x1
slli x3, x13, 32
srli x4, x3, 32
or x13, x3, x4
slli x3, x28, 26
srliw x4, x28, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x29, x22
and x3, x3, x28
xor x3, x3, x22
addw x1, x1, x3
addw x1, x1, x23
lw x3, 348(x0)
addw x1, x1, x3
addw x1, x1, x13
addw x27, x27, x1
slli x3, x24, 30
srliw x4, x24, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x24, x25
and x3, x31, x10
xor x3, x3, x25
addw x30, x30, x3
addw x23, x1, x30
# seed round 24
addw x14, x14, x6
srli x1, x12, 17
srli x4, x12, 19
xor x1, x1, x4
srliw x4, x12, 10
xor x1, x1, x4
addw x14, x14, x1
slli x3, x14, 32
srli x4, x3, 32
or x14, x3, x4
slli x3, x27, 26
srliw x4, x27, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x28, x29
and x3, x3, x27
xor x3, x3, x29
addw x1, x1, x3
addw x1, x1, x22
lw x3, 352(x0)
addw x1, x1, x3
addw x1, x1, x14
addw x26, x26, x1
slli x3, x23, 30
srliw x4, x23, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x23, x24
and x3, x10, x31
xor x3, x3, x24
addw x30, x30, x3
addw x22, x1, x30
# seed round 25
addi x15, x7, 0
srli x1, x13, 17
srli x4, x13, 19
xor x1, x1, x4
srliw x4, x13, 10
xor x1, x1, x4
addw x15, x15, x1
slli x3, x15, 32
srli x4, x3, 32
or x15, x3, x4
slli x3, x26, 26
srliw x4, x26, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x27, x28
and x3, x3, x26
xor x3, x3, x28
addw x1, x1, x3
addw x1, x1, x29
lw x3, 356(x0)
addw x1, x1, x3
addw x1, x1, x15
addw x25, x25, x1
slli x3, x22, 30
srliw x4, x22, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x22, x23
and x3, x31, x10
xor x3, x3, x23
addw x30, x30, x3
addw x29, x1, x30
# seed round 26
addi x16, x8, 0
srli x1, x14, 17
srli x4, x14, 19
xor x1, x1, x4
srliw x4, x14, 10
xor x1, x1, x4
addw x16, x16, x1
slli x3, x16, 32
srli x4, x3, 32
or x16, x3, x4
slli x3, x25, 26
srliw x4, x25, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x26, x27
and x3, x3, x25
xor x3, x3, x27
addw x1, x1, x3
addw x1, x1, x28
lw x3, 360(x0)
addw x1, x1, x3
addw x1, x1, x16
addw x24, x24, x1
slli x3, x29, 30
srliw x4, x29, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x29, x22
and x3, x10, x31
xor x3, x3, x22
addw x30, x30, x3
addw x28, x1, x30
# seed round 27
addi x17, x9, 0
srli x1, x15, 17
srli x4, x15, 19
xor x1, x1, x4
srliw x4, x15, 10
xor x1, x1, x4
addw x17, x17, x1
slli x3, x17, 32
srli x4, x3, 32
or x17, x3, x4
slli x3, x24, 26
srliw x4, x24, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x25, x26
and x3, x3, x24
xor x3, x3, x26
addw x1, x1, x3
addw x1, x1, x27
lw x3, 364(x0)
addw x1, x1, x3
addw x1, x1, x17
addw x23, x23, x1
slli x3, x28, 30
srliw x4, x28, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x28, x29
and x3, x31, x10
xor x3, x3, x29
addw x30, x30, x3
addw x27, x1, x30
# seed round 28
addi x18, x11, 0
srli x1, x16, 17
srli x4, x16, 19
xor x1, x1, x4
srliw x4, x16, 10
xor x1, x1, x4
addw x18, x18, x1
slli x3, x18, 32
srli x4, x3, 32
or x18, x3, x4
slli x3, x23, 26
srliw x4, x23, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x24, x25
and x3, x3, x23
xor x3, x3, x25
addw x1, x1, x3
addw x1, x1, x26
lw x3, 368(x0)
addw x1, x1, x3
addw x1, x1, x18
addw x22, x22, x1
slli x3, x27, 30
srliw x4, x27, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x27, x28
and x3, x10, x31
xor x3, x3, x28
addw x30, x30, x3
addw x26, x1, x30
# seed round 29
addi x19, x12, 0
srli x1, x17, 17
srli x4, x17, 19
xor x1, x1, x4
srliw x4, x17, 10
xor x1, x1, x4
addw x19, x19, x1
slli x3, x19, 32
srli x4, x3, 32
or x19, x3, x4
slli x3, x22, 26
srliw x4, x22, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x23, x24
and x3, x3, x22
xor x3, x3, x24
addw x1, x1, x3
addw x1, x1, x25
lw x3, 372(x0)
addw x1, x1, x3
addw x1, x1, x19
addw x29, x29, x1
slli x3, x26, 30
srliw x4, x26, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x26, x27
and x3, x31, x10
xor x3, x3, x27
addw x30, x30, x3
addw x25, x1, x30
# seed round 30
li x1, 0x10420023
addi x20, x1, 0
addw x20, x20, x13
srli x1, x18, 17
srli x4, x18, 19
xor x1, x1, x4
srliw x4, x18, 10
xor x1, x1, x4
addw x20, x20, x1
slli x3, x20, 32
srli x4, x3, 32
or x20, x3, x4
slli x3, x29, 26
srliw x4, x29, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x22, x23
and x3, x3, x29
xor x3, x3, x23
addw x1, x1, x3
addw x1, x1, x24
lw x3, 376(x0)
addw x1, x1, x3
addw x1, x1, x20
addw x28, x28, x1
slli x3, x25, 30
srliw x4, x25, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x25, x26
and x3, x10, x31
xor x3, x3, x26
addw x30, x30, x3
addw x24, x1, x30
# seed round 31
srli x1, x5, 7
srli x4, x5, 18
xor x1, x1, x4
srliw x4, x5, 3
xor x1, x1, x4
addw x21, x21, x1
addw x21, x21, x14
srli x1, x19, 17
srli x4, x19, 19
xor x1, x1, x4
srliw x4, x19, 10
xor x1, x1, x4
addw x21, x21, x1
slli x3, x21, 32
srli x4, x3, 32
or x21, x3, x4
slli x3, x28, 26
srliw x4, x28, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x29, x22
and x3, x3, x28
xor x3, x3, x22
addw x1, x1, x3
addw x1, x1, x23
lw x3, 380(x0)
addw x1, x1, x3
addw x1, x1, x21
addw x27, x27, x1
slli x3, x24, 30
srliw x4, x24, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x24, x25
and x3, x31, x10
xor x3, x3, x25
addw x30, x30, x3
addw x23, x1, x30
# seed round 32
srli x1, x6, 7
srli x4, x6, 18
xor x1, x1, x4
srliw x4, x6, 3
xor x1, x1, x4
addw x5, x5, x1
addw x5, x5, x15
srli x1, x20, 17
srli x4, x20, 19
xor x1, x1, x4
srliw x4, x20, 10
xor x1, x1, x4
addw x5, x5, x1
slli x3, x5, 32
srli x4, x3, 32
or x5, x3, x4
slli x3, x27, 26
srliw x4, x27, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x28, x29
and x3, x3, x27
xor x3, x3, x29
addw x1, x1, x3
addw x1, x1, x22
lw x3, 384(x0)
addw x1, x1, x3
addw x1, x1, x5
addw x26, x26, x1
slli x3, x23, 30
srliw x4, x23, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x23, x24
and x3, x10, x31
xor x3, x3, x24
addw x30, x30, x3
addw x22, x1, x30
# seed round 33
srli x1, x7, 7
srli x4, x7, 18
xor x1, x1, x4
srliw x4, x7, 3
xor x1, x1, x4
addw x6, x6, x1
addw x6, x6, x16
srli x1, x21, 17
srli x4, x21, 19
xor x1, x1, x4
srliw x4, x21, 10
xor x1, x1, x4
addw x6, x6, x1
slli x3, x6, 32
srli x4, x3, 32
or x6, x3, x4
slli x3, x26, 26
srliw x4, x26, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x27, x28
and x3, x3, x26
xor x3, x3, x28
addw x1, x1, x3
addw x1, x1, x29
lw x3, 388(x0)
addw x1, x1, x3
addw x1, x1, x6
addw x25, x25, x1
slli x3, x22, 30
srliw x4, x22, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x22, x23
and x3, x31, x10
xor x3, x3, x23
addw x30, x30, x3
addw x29, x1, x30
# seed round 34
srli x1, x8, 7
srli x4, x8, 18
xor x1, x1, x4
srliw x4, x8, 3
xor x1, x1, x4
addw x7, x7, x1
addw x7, x7, x17
srli x1, x5, 17
srli x4, x5, 19
xor x1, x1, x4
srliw x4, x5, 10
xor x1, x1, x4
addw x7, x7, x1
slli x3, x7, 32
srli x4, x3, 32
or x7, x3, x4
slli x3, x25, 26
srliw x4, x25, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x26, x27
and x3, x3, x25
xor x3, x3, x27
addw x1, x1, x3
addw x1, x1, x28
lw x3, 392(x0)
addw x1, x1, x3
addw x1, x1, x7
addw x24, x24, x1
slli x3, x29, 30
srliw x4, x29, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x29, x22
and x3, x10, x31
xor x3, x3, x22
addw x30, x30, x3
addw x28, x1, x30
# seed round 35
srli x1, x9, 7
srli x4, x9, 18
xor x1, x1, x4
srliw x4, x9, 3
xor x1, x1, x4
addw x8, x8, x1
addw x8, x8, x18
srli x1, x6, 17
srli x4, x6, 19
xor x1, x1, x4
srliw x4, x6, 10
xor x1, x1, x4
addw x8, x8, x1
slli x3, x8, 32
srli x4, x3, 32
or x8, x3, x4
slli x3, x24, 26
srliw x4, x24, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x25, x26
and x3, x3, x24
xor x3, x3, x26
addw x1, x1, x3
addw x1, x1, x27
lw x3, 396(x0)
addw x1, x1, x3
addw x1, x1, x8
addw x23, x23, x1
slli x3, x28, 30
srliw x4, x28, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x28, x29
and x3, x31, x10
xor x3, x3, x29
addw x30, x30, x3
addw x27, x1, x30
# seed round 36
srli x1, x11, 7
srli x4, x11, 18
xor x1, x1, x4
srliw x4, x11, 3
xor x1, x1, x4
addw x9, x9, x1
addw x9, x9, x19
srli x1, x7, 17
srli x4, x7, 19
xor x1, x1, x4
srliw x4, x7, 10
xor x1, x1, x4
addw x9, x9, x1
slli x3, x9, 32
srli x4, x3, 32
or x9, x3, x4
slli x3, x23, 26
srliw x4, x23, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x24, x25
and x3, x3, x23
xor x3, x3, x25
addw x1, x1, x3
addw x1, x1, x26
lw x3, 400(x0)
addw x1, x1, x3
addw x1, x1, x9
addw x22, x22, x1
slli x3, x27, 30
srliw x4, x27, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x27, x28
and x3, x10, x31
xor x3, x3, x28
addw x30, x30, x3
addw x26, x1, x30
# seed round 37
srli x1, x12, 7
srli x4, x12, 18
xor x1, x1, x4
srliw x4, x12, 3
xor x1, x1, x4
addw x11, x11, x1
addw x11, x11, x20
srli x1, x8, 17
srli x4, x8, 19
xor x1, x1, x4
srliw x4, x8, 10
xor x1, x1, x4
addw x11, x11, x1
slli x3, x11, 32
srli x4, x3, 32
or x11, x3, x4
slli x3, x22, 26
srliw x4, x22, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x23, x24
and x3, x3, x22
xor x3, x3, x24
addw x1, x1, x3
addw x1, x1, x25
lw x3, 404(x0)
addw x1, x1, x3
addw x1, x1, x11
addw x29, x29, x1
slli x3, x26, 30
srliw x4, x26, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x26, x27
and x3, x31, x10
xor x3, x3, x27
addw x30, x30, x3
addw x25, x1, x30
# seed round 38
srli x1, x13, 7
srli x4, x13, 18
xor x1, x1, x4
srliw x4, x13, 3
xor x1, x1, x4
addw x12, x12, x1
addw x12, x12, x21
srli x1, x9, 17
srli x4, x9, 19
xor x1, x1, x4
srliw x4, x9, 10
xor x1, x1, x4
addw x12, x12, x1
slli x3, x12, 32
srli x4, x3, 32
or x12, x3, x4
slli x3, x29, 26
srliw x4, x29, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x22, x23
and x3, x3, x29
xor x3, x3, x23
addw x1, x1, x3
addw x1, x1, x24
lw x3, 408(x0)
addw x1, x1, x3
addw x1, x1, x12
addw x28, x28, x1
slli x3, x25, 30
srliw x4, x25, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x25, x26
and x3, x10, x31
xor x3, x3, x26
addw x30, x30, x3
addw x24, x1, x30
# seed round 39
srli x1, x14, 7
srli x4, x14, 18
xor x1, x1, x4
srliw x4, x14, 3
xor x1, x1, x4
addw x13, x13, x1
addw x13, x13, x5
srli x1, x11, 17
srli x4, x11, 19
xor x1, x1, x4
srliw x4, x11, 10
xor x1, x1, x4
addw x13, x13, x1
slli x3, x13, 32
srli x4, x3, 32
or x13, x3, x4
slli x3, x28, 26
srliw x4, x28, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x29, x22
and x3, x3, x28
xor x3, x3, x22
addw x1, x1, x3
addw x1, x1, x23
lw x3, 412(x0)
addw x1, x1, x3
addw x1, x1, x13
addw x27, x27, x1
slli x3, x24, 30
srliw x4, x24, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x24, x25
and x3, x31, x10
xor x3, x3, x25
addw x30, x30, x3
addw x23, x1, x30
# seed round 40
srli x1, x15, 7
srli x4, x15, 18
xor x1, x1, x4
srliw x4, x15, 3
xor x1, x1, x4
addw x14, x14, x1
addw x14, x14, x6
srli x1, x12, 17
srli x4, x12, 19
xor x1, x1, x4
srliw x4, x12, 10
xor x1, x1, x4
addw x14, x14, x1
slli x3, x14, 32
srli x4, x3, 32
or x14, x3, x4
slli x3, x27, 26
srliw x4, x27, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x28, x29
and x3, x3, x27
xor x3, x3, x29
addw x1, x1, x3
addw x1, x1, x22
lw x3, 416(x0)
addw x1, x1, x3
addw x1, x1, x14
addw x26, x26, x1
slli x3, x23, 30
srliw x4, x23, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x23, x24
and x3, x10, x31
xor x3, x3, x24
addw x30, x30, x3
addw x22, x1, x30
# seed round 41
srli x1, x16, 7
srli x4, x16, 18
xor x1, x1, x4
srliw x4, x16, 3
xor x1, x1, x4
addw x15, x15, x1
addw x15, x15, x7
srli x1, x13, 17
srli x4, x13, 19
xor x1, x1, x4
srliw x4, x13, 10
xor x1, x1, x4
addw x15, x15, x1
slli x3, x15, 32
srli x4, x3, 32
or x15, x3, x4
slli x3, x26, 26
srliw x4, x26, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x27, x28
and x3, x3, x26
xor x3, x3, x28
addw x1, x1, x3
addw x1, x1, x29
lw x3, 420(x0)
addw x1, x1, x3
addw x1, x1, x15
addw x25, x25, x1
slli x3, x22, 30
srliw x4, x22, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x22, x23
and x3, x31, x10
xor x3, x3, x23
addw x30, x30, x3
addw x29, x1, x30
# seed round 42
srli x1, x17, 7
srli x4, x17, 18
xor x1, x1, x4
srliw x4, x17, 3
xor x1, x1, x4
addw x16, x16, x1
addw x16, x16, x8
srli x1, x14, 17
srli x4, x14, 19
xor x1, x1, x4
srliw x4, x14, 10
xor x1, x1, x4
addw x16, x16, x1
slli x3, x16, 32
srli x4, x3, 32
or x16, x3, x4
slli x3, x25, 26
srliw x4, x25, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x26, x27
and x3, x3, x25
xor x3, x3, x27
addw x1, x1, x3
addw x1, x1, x28
lw x3, 424(x0)
addw x1, x1, x3
addw x1, x1, x16
addw x24, x24, x1
slli x3, x29, 30
srliw x4, x29, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x29, x22
and x3, x10, x31
xor x3, x3, x22
addw x30, x30, x3
addw x28, x1, x30
# seed round 43
srli x1, x18, 7
srli x4, x18, 18
xor x1, x1, x4
srliw x4, x18, 3
xor x1, x1, x4
addw x17, x17, x1
addw x17, x17, x9
srli x1, x15, 17
srli x4, x15, 19
xor x1, x1, x4
srliw x4, x15, 10
xor x1, x1, x4
addw x17, x17, x1
slli x3, x17, 32
srli x4, x3, 32
or x17, x3, x4
slli x3, x24, 26
srliw x4, x24, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x25, x26
and x3, x3, x24
xor x3, x3, x26
addw x1, x1, x3
addw x1, x1, x27
lw x3, 428(x0)
addw x1, x1, x3
addw x1, x1, x17
addw x23, x23, x1
slli x3, x28, 30
srliw x4, x28, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x28, x29
and x3, x31, x10
xor x3, x3, x29
addw x30, x30, x3
addw x27, x1, x30
# seed round 44
srli x1, x19, 7
srli x4, x19, 18
xor x1, x1, x4
srliw x4, x19, 3
xor x1, x1, x4
addw x18, x18, x1
addw x18, x18, x11
srli x1, x16, 17
srli x4, x16, 19
xor x1, x1, x4
srliw x4, x16, 10
xor x1, x1, x4
addw x18, x18, x1
slli x3, x18, 32
srli x4, x3, 32
or x18, x3, x4
slli x3, x23, 26
srliw x4, x23, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x24, x25
and x3, x3, x23
xor x3, x3, x25
addw x1, x1, x3
addw x1, x1, x26
lw x3, 432(x0)
addw x1, x1, x3
addw x1, x1, x18
addw x22, x22, x1
slli x3, x27, 30
srliw x4, x27, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x27, x28
and x3, x10, x31
xor x3, x3, x28
addw x30, x30, x3
addw x26, x1, x30
# seed round 45
srli x1, x20, 7
srli x4, x20, 18
xor x1, x1, x4
srliw x4, x20, 3
xor x1, x1, x4
addw x19, x19, x1
addw x19, x19, x12
srli x1, x17, 17
srli x4, x17, 19
xor x1, x1, x4
srliw x4, x17, 10
xor x1, x1, x4
addw x19, x19, x1
slli x3, x19, 32
srli x4, x3, 32
or x19, x3, x4
slli x3, x22, 26
srliw x4, x22, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x23, x24
and x3, x3, x22
xor x3, x3, x24
addw x1, x1, x3
addw x1, x1, x25
lw x3, 436(x0)
addw x1, x1, x3
addw x1, x1, x19
addw x29, x29, x1
slli x3, x26, 30
srliw x4, x26, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x26, x27
and x3, x31, x10
xor x3, x3, x27
addw x30, x30, x3
addw x25, x1, x30
# seed round 46
srli x1, x21, 7
srli x4, x21, 18
xor x1, x1, x4
srliw x4, x21, 3
xor x1, x1, x4
addw x20, x20, x1
addw x20, x20, x13
srli x1, x18, 17
srli x4, x18, 19
xor x1, x1, x4
srliw x4, x18, 10
xor x1, x1, x4
addw x20, x20, x1
slli x3, x20, 32
srli x4, x3, 32
or x20, x3, x4
slli x3, x29, 26
srliw x4, x29, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x22, x23
and x3, x3, x29
xor x3, x3, x23
addw x1, x1, x3
addw x1, x1, x24
lw x3, 440(x0)
addw x1, x1, x3
addw x1, x1, x20
addw x28, x28, x1
slli x3, x25, 30
srliw x4, x25, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x25, x26
and x3, x10, x31
xor x3, x3, x26
addw x30, x30, x3
addw x24, x1, x30
# seed round 47
srli x1, x5, 7
srli x4, x5, 18
xor x1, x1, x4
srliw x4, x5, 3
xor x1, x1, x4
addw x21, x21, x1
addw x21, x21, x14
srli x1, x19, 17
srli x4, x19, 19
xor x1, x1, x4
srliw x4, x19, 10
xor x1, x1, x4
addw x21, x21, x1
slli x3, x21, 32
srli x4, x3, 32
or x21, x3, x4
slli x3, x28, 26
srliw x4, x28, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x29, x22
and x3, x3, x28
xor x3, x3, x22
addw x1, x1, x3
addw x1, x1, x23
lw x3, 444(x0)
addw x1, x1, x3
addw x1, x1, x21
addw x27, x27, x1
slli x3, x24, 30
srliw x4, x24, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x24, x25
and x3, x31, x10
xor x3, x3, x25
addw x30, x30, x3
addw x23, x1, x30
# seed round 48
srli x1, x6, 7
srli x4, x6, 18
xor x1, x1, x4
srliw x4, x6, 3
xor x1, x1, x4
addw x5, x5, x1
addw x5, x5, x15
srli x1, x20, 17
srli x4, x20, 19
xor x1, x1, x4
srliw x4, x20, 10
xor x1, x1, x4
addw x5, x5, x1
slli x3, x5, 32
srli x4, x3, 32
or x5, x3, x4
slli x3, x27, 26
srliw x4, x27, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x28, x29
and x3, x3, x27
xor x3, x3, x29
addw x1, x1, x3
addw x1, x1, x22
lw x3, 448(x0)
addw x1, x1, x3
addw x1, x1, x5
addw x26, x26, x1
slli x3, x23, 30
srliw x4, x23, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x23, x24
and x3, x10, x31
xor x3, x3, x24
addw x30, x30, x3
addw x22, x1, x30
# seed round 49
srli x1, x7, 7
srli x4, x7, 18
xor x1, x1, x4
srliw x4, x7, 3
xor x1, x1, x4
addw x6, x6, x1
addw x6, x6, x16
srli x1, x21, 17
srli x4, x21, 19
xor x1, x1, x4
srliw x4, x21, 10
xor x1, x1, x4
addw x6, x6, x1
slli x3, x6, 32
srli x4, x3, 32
or x6, x3, x4
slli x3, x26, 26
srliw x4, x26, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x27, x28
and x3, x3, x26
xor x3, x3, x28
addw x1, x1, x3
addw x1, x1, x29
lw x3, 452(x0)
addw x1, x1, x3
addw x1, x1, x6
addw x25, x25, x1
slli x3, x22, 30
srliw x4, x22, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x22, x23
and x3, x31, x10
xor x3, x3, x23
addw x30, x30, x3
addw x29, x1, x30
# seed round 50
srli x1, x8, 7
srli x4, x8, 18
xor x1, x1, x4
srliw x4, x8, 3
xor x1, x1, x4
addw x7, x7, x1
addw x7, x7, x17
srli x1, x5, 17
srli x4, x5, 19
xor x1, x1, x4
srliw x4, x5, 10
xor x1, x1, x4
addw x7, x7, x1
slli x3, x7, 32
srli x4, x3, 32
or x7, x3, x4
slli x3, x25, 26
srliw x4, x25, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x26, x27
and x3, x3, x25
xor x3, x3, x27
addw x1, x1, x3
addw x1, x1, x28
lw x3, 456(x0)
addw x1, x1, x3
addw x1, x1, x7
addw x24, x24, x1
slli x3, x29, 30
srliw x4, x29, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x29, x22
and x3, x10, x31
xor x3, x3, x22
addw x30, x30, x3
addw x28, x1, x30
# seed round 51
srli x1, x9, 7
srli x4, x9, 18
xor x1, x1, x4
srliw x4, x9, 3
xor x1, x1, x4
addw x8, x8, x1
addw x8, x8, x18
srli x1, x6, 17
srli x4, x6, 19
xor x1, x1, x4
srliw x4, x6, 10
xor x1, x1, x4
addw x8, x8, x1
slli x3, x8, 32
srli x4, x3, 32
or x8, x3, x4
slli x3, x24, 26
srliw x4, x24, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x25, x26
and x3, x3, x24
xor x3, x3, x26
addw x1, x1, x3
addw x1, x1, x27
lw x3, 460(x0)
addw x1, x1, x3
addw x1, x1, x8
addw x23, x23, x1
slli x3, x28, 30
srliw x4, x28, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x28, x29
and x3, x31, x10
xor x3, x3, x29
addw x30, x30, x3
addw x27, x1, x30
# seed round 52
srli x1, x11, 7
srli x4, x11, 18
xor x1, x1, x4
srliw x4, x11, 3
xor x1, x1, x4
addw x9, x9, x1
addw x9, x9, x19
srli x1, x7, 17
srli x4, x7, 19
xor x1, x1, x4
srliw x4, x7, 10
xor x1, x1, x4
addw x9, x9, x1
slli x3, x9, 32
srli x4, x3, 32
or x9, x3, x4
slli x3, x23, 26
srliw x4, x23, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x24, x25
and x3, x3, x23
xor x3, x3, x25
addw x1, x1, x3
addw x1, x1, x26
lw x3, 464(x0)
addw x1, x1, x3
addw x1, x1, x9
addw x22, x22, x1
slli x3, x27, 30
srliw x4, x27, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x27, x28
and x3, x10, x31
xor x3, x3, x28
addw x30, x30, x3
addw x26, x1, x30
# seed round 53
srli x1, x12, 7
srli x4, x12, 18
xor x1, x1, x4
srliw x4, x12, 3
xor x1, x1, x4
addw x11, x11, x1
addw x11, x11, x20
srli x1, x8, 17
srli x4, x8, 19
xor x1, x1, x4
srliw x4, x8, 10
xor x1, x1, x4
addw x11, x11, x1
slli x3, x11, 32
srli x4, x3, 32
or x11, x3, x4
slli x3, x22, 26
srliw x4, x22, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x23, x24
and x3, x3, x22
xor x3, x3, x24
addw x1, x1, x3
addw x1, x1, x25
lw x3, 468(x0)
addw x1, x1, x3
addw x1, x1, x11
addw x29, x29, x1
slli x3, x26, 30
srliw x4, x26, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x26, x27
and x3, x31, x10
xor x3, x3, x27
addw x30, x30, x3
addw x25, x1, x30
# seed round 54
srli x1, x13, 7
srli x4, x13, 18
xor x1, x1, x4
srliw x4, x13, 3
xor x1, x1, x4
addw x12, x12, x1
addw x12, x12, x21
srli x1, x9, 17
srli x4, x9, 19
xor x1, x1, x4
srliw x4, x9, 10
xor x1, x1, x4
addw x12, x12, x1
slli x3, x12, 32
srli x4, x3, 32
or x12, x3, x4
slli x3, x29, 26
srliw x4, x29, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x22, x23
and x3, x3, x29
xor x3, x3, x23
addw x1, x1, x3
addw x1, x1, x24
lw x3, 472(x0)
addw x1, x1, x3
addw x1, x1, x12
addw x28, x28, x1
slli x3, x25, 30
srliw x4, x25, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x25, x26
and x3, x10, x31
xor x3, x3, x26
addw x30, x30, x3
addw x24, x1, x30
# seed round 55
srli x1, x14, 7
srli x4, x14, 18
xor x1, x1, x4
srliw x4, x14, 3
xor x1, x1, x4
addw x13, x13, x1
addw x13, x13, x5
srli x1, x11, 17
srli x4, x11, 19
xor x1, x1, x4
srliw x4, x11, 10
xor x1, x1, x4
addw x13, x13, x1
slli x3, x13, 32
srli x4, x3, 32
or x13, x3, x4
slli x3, x28, 26
srliw x4, x28, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x29, x22
and x3, x3, x28
xor x3, x3, x22
addw x1, x1, x3
addw x1, x1, x23
lw x3, 476(x0)
addw x1, x1, x3
addw x1, x1, x13
addw x27, x27, x1
slli x3, x24, 30
srliw x4, x24, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x24, x25
and x3, x31, x10
xor x3, x3, x25
addw x30, x30, x3
addw x23, x1, x30
# seed round 56
srli x1, x15, 7
srli x4, x15, 18
xor x1, x1, x4
srliw x4, x15, 3
xor x1, x1, x4
addw x14, x14, x1
addw x14, x14, x6
srli x1, x12, 17
srli x4, x12, 19
xor x1, x1, x4
srliw x4, x12, 10
xor x1, x1, x4
addw x14, x14, x1
slli x3, x14, 32
srli x4, x3, 32
or x14, x3, x4
slli x3, x27, 26
srliw x4, x27, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x28, x29
and x3, x3, x27
xor x3, x3, x29
addw x1, x1, x3
addw x1, x1, x22
lw x3, 480(x0)
addw x1, x1, x3
addw x1, x1, x14
addw x26, x26, x1
slli x3, x23, 30
srliw x4, x23, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x23, x24
and x3, x10, x31
xor x3, x3, x24
addw x30, x30, x3
addw x22, x1, x30
# seed round 57
srli x1, x16, 7
srli x4, x16, 18
xor x1, x1, x4
srliw x4, x16, 3
xor x1, x1, x4
addw x15, x15, x1
addw x15, x15, x7
srli x1, x13, 17
srli x4, x13, 19
xor x1, x1, x4
srliw x4, x13, 10
xor x1, x1, x4
addw x15, x15, x1
slli x3, x15, 32
srli x4, x3, 32
or x15, x3, x4
slli x3, x26, 26
srliw x4, x26, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x27, x28
and x3, x3, x26
xor x3, x3, x28
addw x1, x1, x3
addw x1, x1, x29
lw x3, 484(x0)
addw x1, x1, x3
addw x1, x1, x15
addw x25, x25, x1
slli x3, x22, 30
srliw x4, x22, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x22, x23
and x3, x31, x10
xor x3, x3, x23
addw x30, x30, x3
addw x29, x1, x30
# seed round 58
srli x1, x17, 7
srli x4, x17, 18
xor x1, x1, x4
srliw x4, x17, 3
xor x1, x1, x4
addw x16, x16, x1
addw x16, x16, x8
srli x1, x14, 17
srli x4, x14, 19
xor x1, x1, x4
srliw x4, x14, 10
xor x1, x1, x4
addw x16, x16, x1
slli x3, x16, 32
srli x4, x3, 32
or x16, x3, x4
slli x3, x25, 26
srliw x4, x25, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x26, x27
and x3, x3, x25
xor x3, x3, x27
addw x1, x1, x3
addw x1, x1, x28
lw x3, 488(x0)
addw x1, x1, x3
addw x1, x1, x16
addw x24, x24, x1
slli x3, x29, 30
srliw x4, x29, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x29, x22
and x3, x10, x31
xor x3, x3, x22
addw x30, x30, x3
addw x28, x1, x30
# seed round 59
srli x1, x18, 7
srli x4, x18, 18
xor x1, x1, x4
srliw x4, x18, 3
xor x1, x1, x4
addw x17, x17, x1
addw x17, x17, x9
srli x1, x15, 17
srli x4, x15, 19
xor x1, x1, x4
srliw x4, x15, 10
xor x1, x1, x4
addw x17, x17, x1
slli x3, x17, 32
srli x4, x3, 32
or x17, x3, x4
slli x3, x24, 26
srliw x4, x24, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x25, x26
and x3, x3, x24
xor x3, x3, x26
addw x1, x1, x3
addw x1, x1, x27
lw x3, 492(x0)
addw x1, x1, x3
addw x1, x1, x17
addw x23, x23, x1
slli x3, x28, 30
srliw x4, x28, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x28, x29
and x3, x31, x10
xor x3, x3, x29
addw x30, x30, x3
addw x27, x1, x30
# seed round 60
srli x1, x19, 7
srli x4, x19, 18
xor x1, x1, x4
srliw x4, x19, 3
xor x1, x1, x4
addw x18, x18, x1
addw x18, x18, x11
srli x1, x16, 17
srli x4, x16, 19
xor x1, x1, x4
srliw x4, x16, 10
xor x1, x1, x4
addw x18, x18, x1
slli x3, x18, 32
srli x4, x3, 32
or x18, x3, x4
slli x3, x23, 26
srliw x4, x23, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x24, x25
and x3, x3, x23
xor x3, x3, x25
addw x1, x1, x3
addw x1, x1, x26
lw x3, 496(x0)
addw x1, x1, x3
addw x1, x1, x18
addw x22, x22, x1
slli x3, x27, 30
srliw x4, x27, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x27, x28
and x3, x10, x31
xor x3, x3, x28
addw x30, x30, x3
addw x26, x1, x30
# seed round 61
srli x1, x20, 7
srli x4, x20, 18
xor x1, x1, x4
srliw x4, x20, 3
xor x1, x1, x4
addw x19, x19, x1
addw x19, x19, x12
srli x1, x17, 17
srli x4, x17, 19
xor x1, x1, x4
srliw x4, x17, 10
xor x1, x1, x4
addw x19, x19, x1
slli x3, x19, 32
srli x4, x3, 32
or x19, x3, x4
slli x3, x22, 26
srliw x4, x22, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x23, x24
and x3, x3, x22
xor x3, x3, x24
addw x1, x1, x3
addw x1, x1, x25
lw x3, 500(x0)
addw x1, x1, x3
addw x1, x1, x19
addw x29, x29, x1
slli x3, x26, 30
srliw x4, x26, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x26, x27
and x3, x31, x10
xor x3, x3, x27
addw x30, x30, x3
addw x25, x1, x30
# seed round 62
srli x1, x21, 7
srli x4, x21, 18
xor x1, x1, x4
srliw x4, x21, 3
xor x1, x1, x4
addw x20, x20, x1
addw x20, x20, x13
srli x1, x18, 17
srli x4, x18, 19
xor x1, x1, x4
srliw x4, x18, 10
xor x1, x1, x4
addw x20, x20, x1
slli x3, x20, 32
srli x4, x3, 32
or x20, x3, x4
slli x3, x29, 26
srliw x4, x29, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x22, x23
and x3, x3, x29
xor x3, x3, x23
addw x1, x1, x3
addw x1, x1, x24
lw x3, 504(x0)
addw x1, x1, x3
addw x1, x1, x20
addw x28, x28, x1
slli x3, x25, 30
srliw x4, x25, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x10, x25, x26
and x3, x10, x31
xor x3, x3, x26
addw x30, x30, x3
addw x24, x1, x30
# seed round 63
srli x1, x5, 7
srli x4, x5, 18
xor x1, x1, x4
srliw x4, x5, 3
xor x1, x1, x4
addw x21, x21, x1
addw x21, x21, x14
srli x1, x19, 17
srli x4, x19, 19
xor x1, x1, x4
srliw x4, x19, 10
xor x1, x1, x4
addw x21, x21, x1
slli x3, x21, 32
srli x4, x3, 32
or x21, x3, x4
slli x3, x28, 26
srliw x4, x28, 6
or x3, x3, x4
srli x1, x3, 5
xor x1, x1, x3
srli x4, x3, 19
xor x1, x1, x4
xor x3, x29, x22
and x3, x3, x28
xor x3, x3, x22
addw x1, x1, x3
addw x1, x1, x23
lw x3, 508(x0)
addw x1, x1, x3
addw x1, x1, x21
addw x27, x27, x1
slli x3, x24, 30
srliw x4, x24, 2
or x3, x3, x4
srli x30, x3, 11
xor x30, x30, x3
srli x4, x3, 20
xor x30, x30, x4
xor x31, x24, x25
and x3, x31, x10
xor x3, x3, x25
addw x30, x30, x3
addw x23, x1, x30
ld a0, 120(sp)
addi a0, a0, 64
li x1, 0x6a09e667
addw x1, x23, x1
sw x1, 0(a0)
li x1, 0xbb67ae85
addw x1, x24, x1
sw x1, 4(a0)
li x1, 0x3c6ef372
addw x1, x25, x1
sw x1, 8(a0)
li x1, 0xa54ff53a
addw x1, x26, x1
sw x1, 12(a0)
li x1, 0x510e527f
addw x1, x27, x1
sw x1, 16(a0)
li x1, 0x9b05688c
addw x1, x28, x1
sw x1, 20(a0)
li x1, 0x1f83d9ab
addw x1, x29, x1
sw x1, 24(a0)
li x1, 0x5be0cd19
addw x1, x22, x1
sw x1, 28(a0)
ld x1, 0(sp)
ld x3, 8(sp)
ld x4, 16(sp)
ld x8, 24(sp)
ld x9, 32(sp)
ld x18, 40(sp)
ld x19, 48(sp)
ld x20, 56(sp)
ld x21, 64(sp)
ld x22, 72(sp)
ld x23, 80(sp)
ld x24, 88(sp)
ld x25, 96(sp)
ld x26, 104(sp)
ld x27, 112(sp)
addi sp, sp, 176
ret
.size merkle_seed_registers, .-merkle_seed_registers
.option pop

.section .rodata.merkle_diff,"a",@progbits
.balign 4
merkle_carry_corrections:
.word 0x1fe3fdfe,0xc1f1f03f,0x1fa3f5fa,0x41f5d03f
.word 0x20240602,0x42121040,0x1fe3fdfe,0xc1f1f03f
.word 0x20640e06,0xc2163040,0x1fa3f5fa,0x41f5d03f
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x21e43e1e,0xc20ef043,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x21e43e1e,0xc20ef043
.word 0x20640e06,0xc2163040,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x23e47e3e,0xc22ff047,0x23a4763a,0x422bd047
.word 0x20240602,0x42121040,0x23e47e3e,0xc22ff047
.word 0x20640e06,0xc2163040,0x23a4763a,0x422bd047
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x21e43e1e,0xc20ef043,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x21e43e1e,0xc20ef043
.word 0x20640e06,0xc2163040,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x27e4fe7e,0xc26df04f,0x27a4f67a,0x4269d04f
.word 0x20240602,0x42121040,0x27e4fe7e,0xc26df04f
.word 0x20640e06,0xc2163040,0x27a4f67a,0x4269d04f
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x21e43e1e,0xc20ef043,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x21e43e1e,0xc20ef043
.word 0x20640e06,0xc2163040,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x23e47e3e,0xc22ff047,0x23a4763a,0x422bd047
.word 0x20240602,0x42121040,0x23e47e3e,0xc22ff047
.word 0x20640e06,0xc2163040,0x23a4763a,0x422bd047
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x21e43e1e,0xc20ef043,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x21e43e1e,0xc20ef043
.word 0x20640e06,0xc2163040,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x2fe5fefe,0xc2e9f05f,0x2fa5f6fa,0x42edd05f
.word 0x20240602,0x42121040,0x2fe5fefe,0xc2e9f05f
.word 0x20640e06,0xc2163040,0x2fa5f6fa,0x42edd05f
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x21e43e1e,0xc20ef043,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x21e43e1e,0xc20ef043
.word 0x20640e06,0xc2163040,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x23e47e3e,0xc22ff047,0x23a4763a,0x422bd047
.word 0x20240602,0x42121040,0x23e47e3e,0xc22ff047
.word 0x20640e06,0xc2163040,0x23a4763a,0x422bd047
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x21e43e1e,0xc20ef043,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x21e43e1e,0xc20ef043
.word 0x20640e06,0xc2163040,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x27e4fe7e,0xc26df04f,0x27a4f67a,0x4269d04f
.word 0x20240602,0x42121040,0x27e4fe7e,0xc26df04f
.word 0x20640e06,0xc2163040,0x27a4f67a,0x4269d04f
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x21e43e1e,0xc20ef043,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x21e43e1e,0xc20ef043
.word 0x20640e06,0xc2163040,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x23e47e3e,0xc22ff047,0x23a4763a,0x422bd047
.word 0x20240602,0x42121040,0x23e47e3e,0xc22ff047
.word 0x20640e06,0xc2163040,0x23a4763a,0x422bd047
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x21e43e1e,0xc20ef043,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x21e43e1e,0xc20ef043
.word 0x20640e06,0xc2163040,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x3fe7fffe,0xc3e1f07f,0x3fa7f7fa,0x43e5d07f
.word 0x20240602,0x42121040,0x3fe7fffe,0xc3e1f07f
.word 0x20640e06,0xc2163040,0x3fa7f7fa,0x43e5d07f
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x21e43e1e,0xc20ef043,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x21e43e1e,0xc20ef043
.word 0x20640e06,0xc2163040,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x23e47e3e,0xc22ff047,0x23a4763a,0x422bd047
.word 0x20240602,0x42121040,0x23e47e3e,0xc22ff047
.word 0x20640e06,0xc2163040,0x23a4763a,0x422bd047
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x21e43e1e,0xc20ef043,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x21e43e1e,0xc20ef043
.word 0x20640e06,0xc2163040,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x27e4fe7e,0xc26df04f,0x27a4f67a,0x4269d04f
.word 0x20240602,0x42121040,0x27e4fe7e,0xc26df04f
.word 0x20640e06,0xc2163040,0x27a4f67a,0x4269d04f
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x21e43e1e,0xc20ef043,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x21e43e1e,0xc20ef043
.word 0x20640e06,0xc2163040,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x23e47e3e,0xc22ff047,0x23a4763a,0x422bd047
.word 0x20240602,0x42121040,0x23e47e3e,0xc22ff047
.word 0x20640e06,0xc2163040,0x23a4763a,0x422bd047
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x21e43e1e,0xc20ef043,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x21e43e1e,0xc20ef043
.word 0x20640e06,0xc2163040,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x2fe5fefe,0xc2e9f05f,0x2fa5f6fa,0x42edd05f
.word 0x20240602,0x42121040,0x2fe5fefe,0xc2e9f05f
.word 0x20640e06,0xc2163040,0x2fa5f6fa,0x42edd05f
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x21e43e1e,0xc20ef043,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x21e43e1e,0xc20ef043
.word 0x20640e06,0xc2163040,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x23e47e3e,0xc22ff047,0x23a4763a,0x422bd047
.word 0x20240602,0x42121040,0x23e47e3e,0xc22ff047
.word 0x20640e06,0xc2163040,0x23a4763a,0x422bd047
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x21e43e1e,0xc20ef043,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x21e43e1e,0xc20ef043
.word 0x20640e06,0xc2163040,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x27e4fe7e,0xc26df04f,0x27a4f67a,0x4269d04f
.word 0x20240602,0x42121040,0x27e4fe7e,0xc26df04f
.word 0x20640e06,0xc2163040,0x27a4f67a,0x4269d04f
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x21e43e1e,0xc20ef043,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x21e43e1e,0xc20ef043
.word 0x20640e06,0xc2163040,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x23e47e3e,0xc22ff047,0x23a4763a,0x422bd047
.word 0x20240602,0x42121040,0x23e47e3e,0xc22ff047
.word 0x20640e06,0xc2163040,0x23a4763a,0x422bd047
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x21e43e1e,0xc20ef043,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x21e43e1e,0xc20ef043
.word 0x20640e06,0xc2163040,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x1fe3fdfe,0xc1f1f03f,0x1fa3f5fa,0x41f5d03f
.word 0x20240602,0x42121040,0x1fe3fdfe,0xc1f1f03f
.word 0x20640e06,0xc2163040,0x1fa3f5fa,0x41f5d03f
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x21e43e1e,0xc20ef043,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x21e43e1e,0xc20ef043
.word 0x20640e06,0xc2163040,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x23e47e3e,0xc22ff047,0x23a4763a,0x422bd047
.word 0x20240602,0x42121040,0x23e47e3e,0xc22ff047
.word 0x20640e06,0xc2163040,0x23a4763a,0x422bd047
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x21e43e1e,0xc20ef043,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x21e43e1e,0xc20ef043
.word 0x20640e06,0xc2163040,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x27e4fe7e,0xc26df04f,0x27a4f67a,0x4269d04f
.word 0x20240602,0x42121040,0x27e4fe7e,0xc26df04f
.word 0x20640e06,0xc2163040,0x27a4f67a,0x4269d04f
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x21e43e1e,0xc20ef043,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x21e43e1e,0xc20ef043
.word 0x20640e06,0xc2163040,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x23e47e3e,0xc22ff047,0x23a4763a,0x422bd047
.word 0x20240602,0x42121040,0x23e47e3e,0xc22ff047
.word 0x20640e06,0xc2163040,0x23a4763a,0x422bd047
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x21e43e1e,0xc20ef043,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x21e43e1e,0xc20ef043
.word 0x20640e06,0xc2163040,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x2fe5fefe,0xc2e9f05f,0x2fa5f6fa,0x42edd05f
.word 0x20240602,0x42121040,0x2fe5fefe,0xc2e9f05f
.word 0x20640e06,0xc2163040,0x2fa5f6fa,0x42edd05f
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x21e43e1e,0xc20ef043,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x21e43e1e,0xc20ef043
.word 0x20640e06,0xc2163040,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x23e47e3e,0xc22ff047,0x23a4763a,0x422bd047
.word 0x20240602,0x42121040,0x23e47e3e,0xc22ff047
.word 0x20640e06,0xc2163040,0x23a4763a,0x422bd047
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x21e43e1e,0xc20ef043,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x21e43e1e,0xc20ef043
.word 0x20640e06,0xc2163040,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x27e4fe7e,0xc26df04f,0x27a4f67a,0x4269d04f
.word 0x20240602,0x42121040,0x27e4fe7e,0xc26df04f
.word 0x20640e06,0xc2163040,0x27a4f67a,0x4269d04f
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x21e43e1e,0xc20ef043,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x21e43e1e,0xc20ef043
.word 0x20640e06,0xc2163040,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x23e47e3e,0xc22ff047,0x23a4763a,0x422bd047
.word 0x20240602,0x42121040,0x23e47e3e,0xc22ff047
.word 0x20640e06,0xc2163040,0x23a4763a,0x422bd047
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x21e43e1e,0xc20ef043,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x21e43e1e,0xc20ef043
.word 0x20640e06,0xc2163040,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x3fe7fffe,0xc3e1f07f,0x3fa7f7fa,0x43e5d07f
.word 0x20240602,0x42121040,0x3fe7fffe,0xc3e1f07f
.word 0x20640e06,0xc2163040,0x3fa7f7fa,0x43e5d07f
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x21e43e1e,0xc20ef043,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x21e43e1e,0xc20ef043
.word 0x20640e06,0xc2163040,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x23e47e3e,0xc22ff047,0x23a4763a,0x422bd047
.word 0x20240602,0x42121040,0x23e47e3e,0xc22ff047
.word 0x20640e06,0xc2163040,0x23a4763a,0x422bd047
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x21e43e1e,0xc20ef043,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x21e43e1e,0xc20ef043
.word 0x20640e06,0xc2163040,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x27e4fe7e,0xc26df04f,0x27a4f67a,0x4269d04f
.word 0x20240602,0x42121040,0x27e4fe7e,0xc26df04f
.word 0x20640e06,0xc2163040,0x27a4f67a,0x4269d04f
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x21e43e1e,0xc20ef043,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x21e43e1e,0xc20ef043
.word 0x20640e06,0xc2163040,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x23e47e3e,0xc22ff047,0x23a4763a,0x422bd047
.word 0x20240602,0x42121040,0x23e47e3e,0xc22ff047
.word 0x20640e06,0xc2163040,0x23a4763a,0x422bd047
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x21e43e1e,0xc20ef043,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x21e43e1e,0xc20ef043
.word 0x20640e06,0xc2163040,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x2fe5fefe,0xc2e9f05f,0x2fa5f6fa,0x42edd05f
.word 0x20240602,0x42121040,0x2fe5fefe,0xc2e9f05f
.word 0x20640e06,0xc2163040,0x2fa5f6fa,0x42edd05f
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x21e43e1e,0xc20ef043,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x21e43e1e,0xc20ef043
.word 0x20640e06,0xc2163040,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x23e47e3e,0xc22ff047,0x23a4763a,0x422bd047
.word 0x20240602,0x42121040,0x23e47e3e,0xc22ff047
.word 0x20640e06,0xc2163040,0x23a4763a,0x422bd047
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x21e43e1e,0xc20ef043,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x21e43e1e,0xc20ef043
.word 0x20640e06,0xc2163040,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x27e4fe7e,0xc26df04f,0x27a4f67a,0x4269d04f
.word 0x20240602,0x42121040,0x27e4fe7e,0xc26df04f
.word 0x20640e06,0xc2163040,0x27a4f67a,0x4269d04f
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x21e43e1e,0xc20ef043,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x21e43e1e,0xc20ef043
.word 0x20640e06,0xc2163040,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x23e47e3e,0xc22ff047,0x23a4763a,0x422bd047
.word 0x20240602,0x42121040,0x23e47e3e,0xc22ff047
.word 0x20640e06,0xc2163040,0x23a4763a,0x422bd047
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x21e43e1e,0xc20ef043,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x21e43e1e,0xc20ef043
.word 0x20640e06,0xc2163040,0x21a4361a,0x420ad043
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
.word 0x20e41e0e,0xc21e7041,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20e41e0e,0xc21e7041
.word 0x20640e06,0xc2163040,0x20a4160a,0x421a5041
.word 0x20240602,0x42121040,0x20640e06,0xc2163040
