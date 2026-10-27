//! Fresh-ELF witness regression gates (battery follow-up; the full end-to-end
//! battery lives in guests/tools/fresh_battery_run.sh). These are the FAST
//! checks that pin the two marith witness bugs the fresh-ELF battery found,
//! at the relation level (build_dual + full R1CS row satisfaction, no
//! proving):
//!   1. SLTI with a NEGATIVE immediate: cmp.sgn must read the sign-extended
//!      immediate (RAW), not the x0 register port — every negative-imm SLTI
//!      row was misproven before the fix.
//!   2. PASS rows (rd=0 register shifts, FENCE): the witness must set
//!      TAKEN = 1 (the old TAKP[6] temp is gone; [DIET#1b] taken.alu binds
//!      T = OPOH[PASS] on ALU rows) and SELS[7] = OPOH[PASS] (sel.imm1).

use mvm::elf::testutil::build_test_elf;
use mvm::elf::{load, PF_R, PF_X};
use marith::r1cs::{build_z, check_row, Scalar, SparseR1cs};

fn check_all<T: Scalar>(
    which: &'static str,
    mats: &SparseR1cs<T>,
    w_bits: &marith::trace::PackedBits,
    x_bits: &[u8],
) {
    for i in 0..w_bits.rows() {
        let w = w_bits.to_row_bytes(i);
        let z = build_z(&w, x_bits);
        for row in &mats.rows {
            if let Err(_) = check_row(row, &z, &z) {
                panic!("{which} row id {} violated at instance {i}", row.id);
            }
        }
    }
}

fn assert_relations_satisfied(words: &[u32]) {
    let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let elf = build_test_elf(0x1000, &[(0x1000, PF_X | PF_R, code)]);
    let prog = load(&elf).unwrap();
    let input = [0u8; 32];
    let dual = mprove::protocol3::build_dual(&prog, input, 64, 30).unwrap();
    let x_bits = marith::layout::Layout::public_input_poly(&input);
    check_all("s1", &dual.s1.mats, &dual.w_bits, &x_bits);
    check_all("s2", &dual.s2.mats, &dual.w_bits, &x_bits);
}

fn addi(rd: u32, rs1: u32, imm: i32) -> u32 {
    ((imm as u32 & 0xfff) << 20) | (rs1 << 15) | (rd << 7) | 0x13
}
fn r_type(op: u32, f3: u32, f7: u32, rd: u32, rs1: u32, rs2: u32) -> u32 {
    (f7 << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | op
}
const ECALL: u32 = 0x0000_0073;
const FENCE: u32 = 0x0FF0_000F;

#[test]
fn slti_negative_immediate_rows_satisfy() {
    // a7=2; a0=0; ecall; t0=a0 (input word 0); SLTI t1, t0, {-2048,-1,1,2047};
    // a0=t1; a1=8; a7=3; ecall (emit); a7=93; a0=0; ecall.
    let mut words = vec![
        addi(17, 0, 2),
        addi(10, 0, 0),
        ECALL,
        addi(5, 10, 0),
    ];
    for imm in [-2048i32, -1, 1, 2047] {
        words.push(addi(6, 5, imm));
        // slti rd=6 rs1=5 imm
        let last = words.len() - 1;
        words[last] = ((imm as u32 & 0xfff) << 20) | (5 << 15) | (2 << 12) | (6 << 7) | 0x13;
    }
    words.extend_from_slice(&[
        addi(10, 6, 0),
        addi(11, 0, 8),
        addi(17, 0, 3),
        ECALL,
        addi(17, 0, 93),
        addi(10, 0, 0),
        ECALL,
    ]);
    assert_relations_satisfied(&words);
}

#[test]
fn pass_rows_satisfy() {
    // SLL x0, t0, t1 (rd=0 register shift -> PASS row) + FENCE + a live op.
    let words = [
        r_type(0x33, 1, 0x00, 0, 5, 6), // sll x0, t0, t1  -> PASS
        FENCE,
        r_type(0x33, 0, 0x00, 5, 5, 6), // add t0, t0, t1
        r_type(0x33, 5, 0x20, 0, 5, 6), // sra x0, t0, t1  -> PASS
        addi(17, 0, 93),
        addi(10, 0, 0),
        ECALL,
    ];
    assert_relations_satisfied(&words);
}
