#![no_std]
#![no_main]
use core::arch::global_asm;
global_asm!(r#"
.option norvc
.section .text._start,"ax",@progbits
.globl _start
_start:
.globl rc_00_0
rc_00_0:
xori x10, x10, 1
.globl rc_00_0_end
rc_00_0_end:
.globl rc_00_1
rc_00_1:
xori x10, x10, 1
.globl rc_00_1_end
rc_00_1_end:
.globl rc_01_0
rc_01_0:
li x1, 0x8082
xor x10, x10, x1
.globl rc_01_0_end
rc_01_0_end:
.globl rc_01_1
rc_01_1:
li x1, 0x8000
xor x10, x10, x1
xori x10, x10, 130
.globl rc_01_1_end
rc_01_1_end:
.globl rc_02_0
rc_02_0:
li x1, 0x800000000000808a
xor x10, x10, x1
.globl rc_02_0_end
rc_02_0_end:
.globl rc_02_1
rc_02_1:
li x1, 0x8000000000008000
xor x10, x10, x1
xori x10, x10, 138
.globl rc_02_1_end
rc_02_1_end:
.globl rc_02_2
rc_02_2:
addi x1, x0, 1
slli x1, x1, 63
xor x10, x10, x1
li x1, 0x808a
xor x10, x10, x1
.globl rc_02_2_end
rc_02_2_end:
.globl rc_03_0
rc_03_0:
li x1, 0x8000000080008000
xor x10, x10, x1
.globl rc_03_0_end
rc_03_0_end:
.globl rc_03_1
rc_03_1:
li x1, 0x8000000080008000
xor x10, x10, x1
.globl rc_03_1_end
rc_03_1_end:
.globl rc_03_2
rc_03_2:
addi x1, x0, 1
slli x1, x1, 31
xor x10, x10, x1
li x1, 0x8000000000008000
xor x10, x10, x1
.globl rc_03_2_end
rc_03_2_end:
.globl rc_03_3
rc_03_3:
addi x1, x0, 1
slli x1, x1, 63
xor x10, x10, x1
li x1, 0x80008000
xor x10, x10, x1
.globl rc_03_3_end
rc_03_3_end:
.globl rc_04_0
rc_04_0:
li x1, 0x808b
xor x10, x10, x1
.globl rc_04_0_end
rc_04_0_end:
.globl rc_04_1
rc_04_1:
li x1, 0x8000
xor x10, x10, x1
xori x10, x10, 139
.globl rc_04_1_end
rc_04_1_end:
.globl rc_05_0
rc_05_0:
li x1, 0x80000001
xor x10, x10, x1
.globl rc_05_0_end
rc_05_0_end:
.globl rc_05_1
rc_05_1:
li x1, 0x80000000
xor x10, x10, x1
xori x10, x10, 1
.globl rc_05_1_end
rc_05_1_end:
.globl rc_05_2
rc_05_2:
addi x1, x0, 1
slli x1, x1, 31
xor x10, x10, x1
xori x10, x10, 1
.globl rc_05_2_end
rc_05_2_end:
.globl rc_06_0
rc_06_0:
li x1, 0x8000000080008081
xor x10, x10, x1
.globl rc_06_0_end
rc_06_0_end:
.globl rc_06_1
rc_06_1:
li x1, 0x8000000080008000
xor x10, x10, x1
xori x10, x10, 129
.globl rc_06_1_end
rc_06_1_end:
.globl rc_06_2
rc_06_2:
addi x1, x0, 1
slli x1, x1, 31
xor x10, x10, x1
li x1, 0x8000000000008081
xor x10, x10, x1
.globl rc_06_2_end
rc_06_2_end:
.globl rc_06_3
rc_06_3:
addi x1, x0, 1
slli x1, x1, 63
xor x10, x10, x1
li x1, 0x80008081
xor x10, x10, x1
.globl rc_06_3_end
rc_06_3_end:
.globl rc_07_0
rc_07_0:
li x1, 0x8000000000008009
xor x10, x10, x1
.globl rc_07_0_end
rc_07_0_end:
.globl rc_07_1
rc_07_1:
li x1, 0x8000000000008000
xor x10, x10, x1
xori x10, x10, 9
.globl rc_07_1_end
rc_07_1_end:
.globl rc_07_2
rc_07_2:
addi x1, x0, 1
slli x1, x1, 63
xor x10, x10, x1
li x1, 0x8009
xor x10, x10, x1
.globl rc_07_2_end
rc_07_2_end:
.globl rc_08_0
rc_08_0:
xori x10, x10, 138
.globl rc_08_0_end
rc_08_0_end:
.globl rc_08_1
rc_08_1:
xori x10, x10, 138
.globl rc_08_1_end
rc_08_1_end:
.globl rc_09_0
rc_09_0:
xori x10, x10, 136
.globl rc_09_0_end
rc_09_0_end:
.globl rc_09_1
rc_09_1:
xori x10, x10, 136
.globl rc_09_1_end
rc_09_1_end:
.globl rc_10_0
rc_10_0:
li x1, 0x80008009
xor x10, x10, x1
.globl rc_10_0_end
rc_10_0_end:
.globl rc_10_1
rc_10_1:
li x1, 0x80008000
xor x10, x10, x1
xori x10, x10, 9
.globl rc_10_1_end
rc_10_1_end:
.globl rc_10_2
rc_10_2:
addi x1, x0, 1
slli x1, x1, 31
xor x10, x10, x1
li x1, 0x8009
xor x10, x10, x1
.globl rc_10_2_end
rc_10_2_end:
.globl rc_11_0
rc_11_0:
li x1, 0x8000000a
xor x10, x10, x1
.globl rc_11_0_end
rc_11_0_end:
.globl rc_11_1
rc_11_1:
li x1, 0x80000000
xor x10, x10, x1
xori x10, x10, 10
.globl rc_11_1_end
rc_11_1_end:
.globl rc_11_2
rc_11_2:
addi x1, x0, 1
slli x1, x1, 31
xor x10, x10, x1
xori x10, x10, 10
.globl rc_11_2_end
rc_11_2_end:
.globl rc_12_0
rc_12_0:
li x1, 0x8000808b
xor x10, x10, x1
.globl rc_12_0_end
rc_12_0_end:
.globl rc_12_1
rc_12_1:
li x1, 0x80008000
xor x10, x10, x1
xori x10, x10, 139
.globl rc_12_1_end
rc_12_1_end:
.globl rc_12_2
rc_12_2:
addi x1, x0, 1
slli x1, x1, 31
xor x10, x10, x1
li x1, 0x808b
xor x10, x10, x1
.globl rc_12_2_end
rc_12_2_end:
.globl rc_13_0
rc_13_0:
li x1, 0x800000000000008b
xor x10, x10, x1
.globl rc_13_0_end
rc_13_0_end:
.globl rc_13_1
rc_13_1:
li x1, 0x8000000000000000
xor x10, x10, x1
xori x10, x10, 139
.globl rc_13_1_end
rc_13_1_end:
.globl rc_13_2
rc_13_2:
addi x1, x0, 1
slli x1, x1, 63
xor x10, x10, x1
xori x10, x10, 139
.globl rc_13_2_end
rc_13_2_end:
.globl rc_14_0
rc_14_0:
li x1, 0x8000000000008089
xor x10, x10, x1
.globl rc_14_0_end
rc_14_0_end:
.globl rc_14_1
rc_14_1:
li x1, 0x8000000000008000
xor x10, x10, x1
xori x10, x10, 137
.globl rc_14_1_end
rc_14_1_end:
.globl rc_14_2
rc_14_2:
addi x1, x0, 1
slli x1, x1, 63
xor x10, x10, x1
li x1, 0x8089
xor x10, x10, x1
.globl rc_14_2_end
rc_14_2_end:
.globl rc_15_0
rc_15_0:
li x1, 0x8000000000008003
xor x10, x10, x1
.globl rc_15_0_end
rc_15_0_end:
.globl rc_15_1
rc_15_1:
li x1, 0x8000000000008000
xor x10, x10, x1
xori x10, x10, 3
.globl rc_15_1_end
rc_15_1_end:
.globl rc_15_2
rc_15_2:
addi x1, x0, 1
slli x1, x1, 63
xor x10, x10, x1
li x1, 0x8003
xor x10, x10, x1
.globl rc_15_2_end
rc_15_2_end:
.globl rc_16_0
rc_16_0:
li x1, 0x8000000000008002
xor x10, x10, x1
.globl rc_16_0_end
rc_16_0_end:
.globl rc_16_1
rc_16_1:
li x1, 0x8000000000008000
xor x10, x10, x1
xori x10, x10, 2
.globl rc_16_1_end
rc_16_1_end:
.globl rc_16_2
rc_16_2:
addi x1, x0, 1
slli x1, x1, 63
xor x10, x10, x1
li x1, 0x8002
xor x10, x10, x1
.globl rc_16_2_end
rc_16_2_end:
.globl rc_17_0
rc_17_0:
li x1, 0x8000000000000080
xor x10, x10, x1
.globl rc_17_0_end
rc_17_0_end:
.globl rc_17_1
rc_17_1:
li x1, 0x8000000000000000
xor x10, x10, x1
xori x10, x10, 128
.globl rc_17_1_end
rc_17_1_end:
.globl rc_17_2
rc_17_2:
addi x1, x0, 1
slli x1, x1, 63
xor x10, x10, x1
xori x10, x10, 128
.globl rc_17_2_end
rc_17_2_end:
.globl rc_18_0
rc_18_0:
li x1, 0x800a
xor x10, x10, x1
.globl rc_18_0_end
rc_18_0_end:
.globl rc_18_1
rc_18_1:
li x1, 0x8000
xor x10, x10, x1
xori x10, x10, 10
.globl rc_18_1_end
rc_18_1_end:
.globl rc_19_0
rc_19_0:
li x1, 0x800000008000000a
xor x10, x10, x1
.globl rc_19_0_end
rc_19_0_end:
.globl rc_19_1
rc_19_1:
li x1, 0x8000000080000000
xor x10, x10, x1
xori x10, x10, 10
.globl rc_19_1_end
rc_19_1_end:
.globl rc_19_2
rc_19_2:
addi x1, x0, 1
slli x1, x1, 31
xor x10, x10, x1
li x1, 0x800000000000000a
xor x10, x10, x1
.globl rc_19_2_end
rc_19_2_end:
.globl rc_19_3
rc_19_3:
addi x1, x0, 1
slli x1, x1, 63
xor x10, x10, x1
li x1, 0x8000000a
xor x10, x10, x1
.globl rc_19_3_end
rc_19_3_end:
.globl rc_20_0
rc_20_0:
li x1, 0x8000000080008081
xor x10, x10, x1
.globl rc_20_0_end
rc_20_0_end:
.globl rc_20_1
rc_20_1:
li x1, 0x8000000080008000
xor x10, x10, x1
xori x10, x10, 129
.globl rc_20_1_end
rc_20_1_end:
.globl rc_20_2
rc_20_2:
addi x1, x0, 1
slli x1, x1, 31
xor x10, x10, x1
li x1, 0x8000000000008081
xor x10, x10, x1
.globl rc_20_2_end
rc_20_2_end:
.globl rc_20_3
rc_20_3:
addi x1, x0, 1
slli x1, x1, 63
xor x10, x10, x1
li x1, 0x80008081
xor x10, x10, x1
.globl rc_20_3_end
rc_20_3_end:
.globl rc_21_0
rc_21_0:
li x1, 0x8000000000008080
xor x10, x10, x1
.globl rc_21_0_end
rc_21_0_end:
.globl rc_21_1
rc_21_1:
li x1, 0x8000000000008000
xor x10, x10, x1
xori x10, x10, 128
.globl rc_21_1_end
rc_21_1_end:
.globl rc_21_2
rc_21_2:
addi x1, x0, 1
slli x1, x1, 63
xor x10, x10, x1
li x1, 0x8080
xor x10, x10, x1
.globl rc_21_2_end
rc_21_2_end:
.globl rc_22_0
rc_22_0:
li x1, 0x80000001
xor x10, x10, x1
.globl rc_22_0_end
rc_22_0_end:
.globl rc_22_1
rc_22_1:
li x1, 0x80000000
xor x10, x10, x1
xori x10, x10, 1
.globl rc_22_1_end
rc_22_1_end:
.globl rc_22_2
rc_22_2:
addi x1, x0, 1
slli x1, x1, 31
xor x10, x10, x1
xori x10, x10, 1
.globl rc_22_2_end
rc_22_2_end:
.globl rc_23_0
rc_23_0:
li x1, 0x8000000080008008
xor x10, x10, x1
.globl rc_23_0_end
rc_23_0_end:
.globl rc_23_1
rc_23_1:
li x1, 0x8000000080008000
xor x10, x10, x1
xori x10, x10, 8
.globl rc_23_1_end
rc_23_1_end:
.globl rc_23_2
rc_23_2:
addi x1, x0, 1
slli x1, x1, 31
xor x10, x10, x1
li x1, 0x8000000000008008
xor x10, x10, x1
.globl rc_23_2_end
rc_23_2_end:
.globl rc_23_3
rc_23_3:
addi x1, x0, 1
slli x1, x1, 63
xor x10, x10, x1
li x1, 0x80008008
xor x10, x10, x1
.globl rc_23_3_end
rc_23_3_end:
addi x10,x0,0
addi x17,x0,93
ecall
"#);
#[panic_handler]
fn panic(_: &core::panic::PanicInfo)->! {loop {}}
