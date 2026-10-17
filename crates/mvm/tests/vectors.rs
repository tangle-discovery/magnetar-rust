//! Assembler helpers and hand-computed literal constants for the
//! conformance suite. Independent of the mvm interpreter (uses only the
//! raw encoders in `mvm::elf::testutil::enc`).

use mvm::elf::testutil::enc as e;

/// Data segment contents at DBASE (0x2000), 32 bytes, chosen so every byte
/// and alignment lane is identifiable.
pub const DATA: [u8; 32] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
    0xff, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5,
    0xf6, 0xf7,
];

/// The same 32 bytes, used as an ECALL-2 input pattern.
pub const INPUT32: [u8; 32] = DATA;

pub const ZERO: u8 = 0;
pub const RA: u8 = 1;
pub const SP: u8 = 2;
pub const T0: u8 = 5;
pub const T1: u8 = 6;
pub const T2: u8 = 7;
pub const T3: u8 = 28;
pub const T4: u8 = 29;
pub const T5: u8 = 30;
pub const A0: u8 = 10;
pub const A1: u8 = 11;
pub const A7: u8 = 17;

pub const XBASE: u32 = 0x1000;
pub const DBASE: u32 = 0x2000;

fn imm12(lo: u32) -> i32 {
    ((lo << 20) as i32) >> 20
}

fn li32(rd: u8, v: u32, out: &mut Vec<u32>) {
    let lo = v & 0xfff;
    let hi = (v.wrapping_add(0x800) >> 12) & 0xfffff;
    out.push(e::u_type(hi, rd, e::LUI));
    if lo != 0 {
        out.push(e::i_type(imm12(lo), rd, 0, rd, e::OP_IMM));
    }
}

/// Load a u64 constant into `rd`. Uses T5 (x30) as scratch for full 64-bit
/// values; callers must not target T5.
pub fn li_seq(rd: u8, v: u64, out: &mut Vec<u32>) {
    if (-2048..=2047).contains(&(v as i64)) {
        out.push(e::i_type(v as i32, ZERO, 0, rd, e::OP_IMM));
        return;
    }
    let lo32 = v as u32;
    let hi32 = (v >> 32) as u32;
    if hi32 == 0 || hi32 == 0xffff_ffff {
        li32(rd, v as u32, out);
        return;
    }
    let hi_adj = hi32.wrapping_add(u32::from(lo32 >= 0x8000_0000));
    li32(T5, hi_adj, out);
    out.push(e::i_type(32, T5, 1, T5, e::OP_IMM)); // slli t5, t5, 32
    if lo32 != 0 {
        li32(rd, lo32, out);
        out.push(e::r_type(0, T5, rd, 0, rd, e::OP)); // add rd, rd, t5
    } else {
        out.push(e::i_type(0, T5, 0, rd, e::OP_IMM)); // addi rd, t5, 0
    }
}

/// Number of instructions `li_seq` emits for this constant.
pub fn li_len(rd: u8, v: u64) -> usize {
    let mut out = Vec::new();
    li_seq(rd, v, &mut out);
    out.len()
}

/// Tail: emit the low 8 bytes of `out` via ECALL 3, then halt via ECALL 93.
pub fn emit_halt(out: u8, prog: &mut Vec<u32>) {
    prog.push(e::i_type(0, out, 0, A0, e::OP_IMM)); // a0 = out
    prog.push(e::i_type(8, ZERO, 0, A1, e::OP_IMM)); // a1 = 8
    prog.push(e::i_type(3, ZERO, 0, A7, e::OP_IMM)); // a7 = 3
    prog.push(e::ECALL);
    prog.push(e::i_type(0, ZERO, 0, A0, e::OP_IMM)); // a0 = 0
    prog.push(e::i_type(93, ZERO, 0, A7, e::OP_IMM)); // a7 = 93
    prog.push(e::ECALL);
}

/// Halt-only tail (no emission).
pub fn halt(prog: &mut Vec<u32>) {
    prog.push(e::i_type(0, ZERO, 0, A0, e::OP_IMM));
    prog.push(e::i_type(93, ZERO, 0, A7, e::OP_IMM));
    prog.push(e::ECALL);
}

pub fn words_bytes(w: &[u32]) -> Vec<u8> {
    w.iter().flat_map(|x| x.to_le_bytes()).collect()
}
