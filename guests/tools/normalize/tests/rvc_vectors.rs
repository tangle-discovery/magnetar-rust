// Directed RV64C expansion vectors, encoded/verified against llvm-mc
// (llvm-mc -triple riscv64 -show-encoding): each pair is
// (compressed halfword, exact uncompressed RV64I word).
// Plus relocation checks: absolute branch/jump targets are preserved when
// 16-bit instructions grow to 32 bits, and forbidden encodings reject loudly.

use normalize::elf::{Phdr, Segment};
use normalize::rewrite::expand_text;
use normalize::rvc::{expand_c, imm_b, imm_j, opcode, validate_rv64i, OP_BRANCH, OP_JAL};

const VECTORS: &[(u16, u32)] = &[
    // quadrant 0
    (0x1ff0, 0x3fc10613), // c.addi4spn a2, 1020 -> addi a2, sp, 1020
    (0x0810, 0x01010613), // c.addi4spn a2, 16
    (0x5ef0, 0x07c6a603), // c.lw a2, 124(a3)
    (0x4354, 0x00472683), // c.lw a3, 4(a4)
    (0x7ff8, 0x0f87b703), // c.ld a4, 248(a5)
    (0x641c, 0x00843783), // c.ld a5, 8(s0)
    (0xc600, 0x00862423), // c.sw s0, 8(a2)
    (0xfee4, 0x0e96bc23), // c.sd s1, 248(a3)
    (0xe710, 0x00c73423), // c.sd a2, 8(a4)
    // quadrant 1
    (0x157d, 0xfff50513), // c.addi a0, -1
    (0x057d, 0x01f50513), // c.addi a0, 31
    (0x0001, 0x00000013), // c.nop
    (0x357d, 0xfff5051b), // c.addiw a0, -1
    (0x25e1, 0x0185859b), // c.addiw a1, 24
    (0x5501, 0xfe000513), // c.li a0, -32
    (0x42fd, 0x01f00293), // c.li t0, 31
    (0x6505, 0x00001537), // c.lui a0, 1
    (0x637d, 0x0001f337), // c.lui t1, 31
    (0x617d, 0x1f010113), // c.addi16sp 496
    (0x7101, 0xe0010113), // c.addi16sp -512
    (0x157e, 0x03f51513), // c.slli a0, 63
    (0x0386, 0x00139393), // c.slli t2, 1
    (0x917d, 0x03f55513), // c.srli a0, 63
    (0x8505, 0x40155513), // c.srai a0, 1
    (0x997d, 0xfff57513), // c.andi a0, -1
    (0x8d0d, 0x40b50533), // c.sub a0, a1
    (0x8e35, 0x00d64633), // c.xor a2, a3
    (0x8f5d, 0x00f76733), // c.or a4, a5
    (0x9d0d, 0x40b5053b), // c.subw a0, a1
    (0x9e35, 0x00d6063b), // c.addw a2, a3
    // quadrant 2
    (0x50fe, 0x0fc12083), // c.lwsp ra, 252(sp)
    (0x4292, 0x00412283), // c.lwsp t0, 4(sp)
    (0x737e, 0x1f813303), // c.ldsp t1, 504(sp)
    (0x63a2, 0x00813383), // c.ldsp t2, 8(sp)
    (0xdfa2, 0x0e812e23), // c.swsp s0, 252(sp)
    (0xc226, 0x00912223), // c.swsp s1, 4(sp)
    (0xffca, 0x1f213c23), // c.sdsp s2, 504(sp)
    (0xe44e, 0x01313423), // c.sdsp s3, 8(sp)
    (0x829a, 0x006002b3), // c.mv t0, t1 -> add t0, zero, t1
    (0x93f2, 0x01c383b3), // c.add t2, t3
    (0x8282, 0x00028067), // c.jr t0
    (0x9302, 0x000300e7), // c.jalr t1
    // c.j / c.beqz / c.bnez are relocation-tested below (pc-relative)
    (0xdd75, 0xfe050ee3), // c.beqz a0, -4 -> beq a0, zero, -4
    (0xe109, 0x00051163), // c.bnez a0, 2   -> bne a0, zero, 2
    (0xbfe5, 0xff9ff06f), // c.j -8         -> jal zero, -8
    (0xa019, 0x0060006f), // c.j 6          -> jal zero, 6
];

#[test]
fn expansion_vectors() {
    for &(c, want) in VECTORS {
        let got = expand_c(c).unwrap_or_else(|e| panic!("expand_c({c:#06x}): {e}"));
        assert_eq!(
            got, want,
            "expand_c({c:#06x}) = {got:#010x}, want {want:#010x}"
        );
        // every expansion must itself validate as base RV64I
        validate_rv64i(want).unwrap_or_else(|e| panic!("vector {want:#010x} invalid: {e}"));
    }
}

/// Forbidden encodings must be rejected loudly.
#[test]
fn rejects_forbidden() {
    // M extension: MULHU a4, a1, a0 (0x025fb533)
    assert!(validate_rv64i(0x025f_b533).is_err());
    // DIVU a3, a3, a1
    assert!(validate_rv64i(0x03b6_86b3).is_err());
    // AMO (opcode 0x2f)
    assert!(validate_rv64i(0x1000_282f).is_err());
    // F/D load (opcode 0x07)
    assert!(validate_rv64i(0x0005_b507).is_err());
    // CSR (opcode 0x73, funct3 != 0)
    assert!(validate_rv64i(0x3050_2073).is_err());
    // c.fld (quadrant 0, funct3 001)
    assert!(expand_c(0x2000).is_err());
    // c.fsdsp (quadrant 2, funct3 101)
    assert!(expand_c(0xb000).is_err());
    // reserved: quadrant 0 funct3 100
    assert!(expand_c(0x8000).is_err());
    // c.addi4spn with nzuimm 0
    assert!(expand_c(0x0000).is_err());
    // c.slli with shamt 0 (c.slli64)
    assert!(expand_c(0x0502).is_err());
    // c.lui with nzimm 0 (rd != sp)
    assert!(expand_c(0x6401).is_err());
    // c.jr with rs1 = x0
    assert!(expand_c(0x8002).is_err());
}

/// Synthetic text segment: verify relocation preserves absolute targets when
/// 16-bit instructions grow to 32 bits.
/// Layout (old pcs at base 0x10000):
///   +0:  c.li a0, 0       (2B)   -> new +0
///   +2:  c.nop            (2B)   -> new +4
///   +4:  c.nop            (2B)   -> new +8
///   +6:  c.beqz a0, -6    (2B)   -> new +12  target old +0
///   +8:  c.j -8           (2B)   -> new +16  target old +0
///   +10: ecall            (4B)   -> new +20
#[test]
fn relocation_preserves_targets() {
    let bytes: Vec<u8> = [
        &0x4501u16.to_le_bytes()[..],     // c.li a0, 0
        &0x0001u16.to_le_bytes()[..],     // c.nop
        &0x0001u16.to_le_bytes()[..],     // c.nop
        &0xdd6du16.to_le_bytes()[..],     // c.beqz a0, -6
        &0xbfe5u16.to_le_bytes()[..],     // c.j -8
        &0x00000073u32.to_le_bytes()[..], // ecall
    ]
    .concat();
    let seg = Segment {
        phdr: Phdr {
            p_type: 1,
            p_flags: 5,
            p_offset: 0,
            p_vaddr: 0x10000,
            p_filesz: bytes.len() as u64,
            p_memsz: bytes.len() as u64,
        },
        bytes,
    };
    let tr = expand_text(&seg).expect("expand_text");
    assert_eq!(tr.bytes.len(), 6 * 4);
    // slot order: li, nop, nop, beq, jal, ecall
    let w: Vec<u32> = tr
        .bytes
        .chunks(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
        .collect();
    assert_eq!(opcode(w[3]), OP_BRANCH);
    assert_eq!(opcode(w[4]), OP_JAL);
    // new branch at new pc 0x1000c must still target 0x10000
    assert_eq!((0x1000cu64).wrapping_add(imm_b(w[3]) as u64), 0x10000u64);
    // new jal at new pc 0x10010 must still target 0x10000
    assert_eq!((0x10010u64).wrapping_add(imm_j(w[4]) as u64), 0x10000u64);
    // old map sanity
    assert_eq!(tr.slots[0].old_pc, 0x10000);
    assert_eq!(tr.slots[0].new_pc, 0x10000);
    assert_eq!(tr.slots[3].old_pc, 0x10006);
    assert_eq!(tr.slots[3].new_pc, 0x1000c);
    assert_eq!(tr.slots[5].old_pc, 0x1000a);
    assert_eq!(tr.slots[5].new_pc, 0x10014);
}
