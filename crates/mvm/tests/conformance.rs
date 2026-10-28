//! mvm conformance suite.
//!
//! 1. DIRECTED per-instruction vectors (>= 3 per RV64I instruction) with
//!    hand-computed expected register/memory values as literal constants.
//! 2. Fault vectors (fetch/decode/alignment/IMEM/EBREAK/system).
//! 3. WHOLE-PROGRAM workloads (fibonacci, hot-cell-increment) per
//!    docs/WORKLOADS.md, expected values from independent u64 loops.
//! 4. DIFFERENTIAL random testing (fixed-seed LCG) against the independent
//!    reference in `refvm.rs`: 2000 safe programs with per-instruction
//!    state equality, plus 300 risky programs with fault-equality.
//! 5. Loader rejection matrix (24 cases, exact reasons).
//! 6. ECALL edge vectors.

mod refvm;
mod vectors;

use std::collections::BTreeMap;

use mvm::abi::{Fault, SP_INIT};
use mvm::elf::testutil::build_test_elf;
use mvm::elf::testutil::enc as e;
use mvm::elf::{load, ElfError, Program, PF_R, PF_W, PF_X};
use mvm::interp::{run, run_traced, RunEnd};
use refvm::RefVM;
use vectors::{
    emit_halt, halt, li_len, li_seq, words_bytes, A0, A1, A7, DATA, DBASE, INPUT32, RA, SP, T0, T1,
    T2, T3, T4, T5, XBASE, ZERO,
};

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

fn build(init: &[(u8, u64)], body: &[u32], out: u8, data: Option<Vec<u8>>) -> Program {
    let mut w = Vec::new();
    for &(r, v) in init {
        li_seq(r, v, &mut w);
    }
    w.extend_from_slice(body);
    emit_halt(out, &mut w);
    let mut segs = vec![(XBASE, PF_X | PF_R, words_bytes(&w))];
    if let Some(d) = data {
        segs.push((DBASE, PF_W | PF_R, d));
    }
    load(&build_test_elf(XBASE, &segs)).unwrap()
}

fn expect_value(name: &str, init: &[(u8, u64)], body: &[u32], out: u8, want: u64) {
    expect_full(name, init, body, out, want, Some(DATA.to_vec()), [0u8; 32])
}

fn expect_value_data(
    name: &str,
    init: &[(u8, u64)],
    body: &[u32],
    out: u8,
    want: u64,
    data: Option<Vec<u8>>,
) {
    expect_full(name, init, body, out, want, data, [0u8; 32])
}

fn expect_value_in(
    name: &str,
    init: &[(u8, u64)],
    body: &[u32],
    out: u8,
    want: u64,
    input: [u8; 32],
) {
    expect_full(name, init, body, out, want, None, input)
}

fn expect_full(
    name: &str,
    init: &[(u8, u64)],
    body: &[u32],
    out: u8,
    want: u64,
    data: Option<Vec<u8>>,
    input: [u8; 32],
) {
    let prog = build(init, body, out, data);
    match run(&prog, input, u64::MAX) {
        Ok(RunEnd::Halted { cycles, output }) => {
            assert_eq!(
                output,
                want.to_le_bytes(),
                "{name}: wrong value (halted after {cycles} cycles)"
            );
        }
        other => panic!("{name}: expected halt with a value, got {other:?}"),
    }
}

fn expect_fault(name: &str, init: &[(u8, u64)], body: &[u32], want: Fault) {
    let prog = build(init, body, A0, Some(DATA.to_vec()));
    let got = run(&prog, [0u8; 32], u64::MAX).unwrap_err();
    assert_eq!(got, want, "{name}: wrong fault (got {got})");
}

/// pc of the first body word, given the li_seq setup lengths.
fn pc_of_setup(init: &[(u8, u64)]) -> u32 {
    let n: usize = init.iter().map(|&(r, v)| li_len(r, v)).sum();
    XBASE + 4 * n as u32
}

// ---------------------------------------------------------------------------
// 1. Directed vectors
// ---------------------------------------------------------------------------

#[test]
fn directed_lui() {
    expect_value(
        "lui/0x80000",
        &[],
        &[e::u_type(0x80000, T0, e::LUI)],
        T0,
        0xffff_ffff_8000_0000,
    );
    expect_value("lui/0", &[], &[e::u_type(0, T0, e::LUI)], T0, 0);
    expect_value(
        "lui/0xfffff",
        &[],
        &[e::u_type(0xfffff, T0, e::LUI)],
        T0,
        0xffff_ffff_ffff_f000,
    );
    expect_value(
        "lui/0x12345",
        &[],
        &[e::u_type(0x12345, T0, e::LUI)],
        T0,
        0x1234_5000,
    );
    expect_value("lui/x0", &[], &[e::u_type(0xfffff, ZERO, e::LUI)], A0, 0);
}

#[test]
fn directed_auipc() {
    // auipc is the first instruction => pc = 0x1000.
    expect_value("auipc/+1", &[], &[e::u_type(1, T0, e::AUIPC)], T0, 0x2000);
    expect_value("auipc/0", &[], &[e::u_type(0, T0, e::AUIPC)], T0, 0x1000);
    expect_value(
        "auipc/wrap",
        &[],
        &[e::u_type(0xfffff, T0, e::AUIPC)],
        T0,
        0,
    );
    // One single-instruction setup (lui t1,2): auipc runs at pc = 0x1004.
    expect_value(
        "auipc/pc1004",
        &[(T1, 0x2000)],
        &[e::u_type(0xfffff, T0, e::AUIPC)],
        T0,
        4,
    );
    // Director ruling: FULL 64-bit sum, no 32-bit truncation — the high
    // bits differ from the old wrap semantics exactly here.
    expect_value(
        "auipc64/high",
        &[],
        &[e::u_type(0x80000, T0, e::AUIPC)],
        T0,
        0xffff_ffff_8000_1000, // 0x1000 + sext64(0x80000 << 12)
    );
}

#[test]
fn directed_jal_jalr() {
    expect_value(
        "jal/link",
        &[],
        &[
            e::j_type(8, RA, e::JAL),
            e::i_type(0x7f0, ZERO, 0, T0, e::OP_IMM), // poison (skipped)
            e::i_type(1, ZERO, 0, T0, e::OP_IMM),     // landing
        ],
        RA,
        0x1004,
    );
    expect_value(
        "jal/skip",
        &[],
        &[
            e::j_type(8, ZERO, e::JAL),
            e::i_type(0x7f0, ZERO, 0, T0, e::OP_IMM),
            e::i_type(1, ZERO, 0, T0, e::OP_IMM),
        ],
        T0,
        1,
    );
    expect_value(
        "jal/x0-link-stays-0",
        &[],
        &[
            e::j_type(8, ZERO, e::JAL),
            e::i_type(0x7f0, ZERO, 0, T3, e::OP_IMM),
            e::i_type(1, ZERO, 0, T3, e::OP_IMM),
        ],
        A0,
        0,
    );
    // jalr t0, t1, 0 with t1 = 0x1010 (absolute; JALR is NOT pc-relative):
    // target idx4, link = 0x100c (jalr at idx2).
    let jalr_body = vec![
        e::u_type(1, T1, e::LUI),                 // idx0: t1 = 0x1000
        e::i_type(0x10, T1, 0, T1, e::OP_IMM),    // idx1: t1 = 0x1010
        e::i_type(0, T1, 0, T0, e::JALR),         // idx2: jalr t0, t1, 0
        e::i_type(0x7f0, ZERO, 0, T3, e::OP_IMM), // idx3: skipped
        e::i_type(1, ZERO, 0, T3, e::OP_IMM),     // idx4 = 0x1010: landing
    ];
    expect_value("jalr/link", &[], &jalr_body, T0, 0x100c);
    expect_value("jalr/landed", &[], &jalr_body, T3, 1);
    // jalr x0, t1, 1 with t1 = 0x102f: LSB cleared -> lands at 0x1030 (idx 12).
    // Two setup instructions => jalr at idx 2.
    let mut body = vec![
        e::u_type(1, T1, e::LUI),              // idx0: t1 = 0x1000
        e::i_type(0x2f, T1, 0, T1, e::OP_IMM), // idx1: t1 = 0x102f
        e::i_type(1, T1, 0, ZERO, e::JALR),    // idx2: jalr x0, t1, 1 -> 0x1030
    ];
    for i in 0..9 {
        // idx3..11 poison: t3 = 0x700 + i (distinct values)
        body.push(e::i_type(0x700 + i, ZERO, 0, T3, e::OP_IMM));
    }
    body.push(e::i_type(1, ZERO, 0, T3, e::OP_IMM)); // idx12 = 0x1030: landing
    expect_value("jalr/lsb-clear", &[], &body, T3, 1);
}

#[test]
fn jalr_rd_equals_rs1() {
    // jalr t1, t1, 0 with t1 = 0x1010: target uses the OLD t1 (0x1010 = idx 4);
    // t1 then becomes the link 0x100c (rd written after reading rs1).
    let body = vec![
        e::u_type(1, T1, e::LUI),                 // idx0: t1 = 0x1000
        e::i_type(0x10, T1, 0, T1, e::OP_IMM),    // idx1: t1 = 0x1010
        e::i_type(0, T1, 0, T1, e::JALR),         // idx2: jalr t1, t1, 0 -> 0x1010
        e::i_type(0x7f0, ZERO, 0, T3, e::OP_IMM), // idx3 (skipped)
        e::i_type(1, ZERO, 0, T3, e::OP_IMM),     // idx4 = 0x1010 landing
    ];
    expect_value("jalr/old-rs1-then-link", &[], &body, T1, 0x100c);
    expect_value("jalr/landed-at-0x1010", &[], &body, T3, 1);
}

/// Branch vector: diamond layout so taken/not-taken end with different
/// markers. [branch +12; t0=0x7f0; jal +8; t0=1] — taken lands on the final
/// addi (1); fall-through sets 0x7f0 then jumps past it.
fn br_case(name: &str, taken: bool, word: u32, init: &[(u8, u64)]) {
    let want: u64 = if taken { 1 } else { 0x7f0 };
    expect_value(
        name,
        init,
        &[
            word,                                     // branch +12
            e::i_type(0x7f0, ZERO, 0, T0, e::OP_IMM), // fall-through marker
            e::j_type(8, ZERO, e::JAL),               // skip the taken marker
            e::i_type(1, ZERO, 0, T0, e::OP_IMM),     // taken marker
        ],
        T0,
        want,
    );
}

#[test]
fn directed_branches() {
    use e::BRANCH as B;
    let m = -1i64 as u64;
    // bl(f3, rs1, rs2) => branch if x[rs1] OP x[rs2]; diamond via br_case.
    let bl = |f3: u32, r1: u8, r2: u8| e::b_type(12, r2, r1, f3, B);
    br_case("beq/00", true, bl(0, ZERO, ZERO), &[]);
    br_case("beq/0!=1", false, bl(0, ZERO, T1), &[(T1, 1)]);
    br_case("beq/t1-t1", true, bl(0, T1, T1), &[(T1, 0x1234)]);
    br_case("bne/00", false, bl(1, ZERO, ZERO), &[]);
    br_case("bne/0!=1", true, bl(1, ZERO, T1), &[(T1, 1)]);
    br_case("bne/max!=min", true, bl(1, T1, T2), &[(T1, m), (T2, 0)]);
    br_case("blt/-1<0", true, bl(4, T1, T2), &[(T1, m), (T2, 0)]);
    br_case("blt/0<-1", false, bl(4, T2, T1), &[(T1, m), (T2, 0)]);
    br_case(
        "blt/min<-1",
        true,
        bl(4, T1, T2),
        &[(T1, i64::MIN as u64), (T2, m)],
    );
    br_case("blt/equal", false, bl(4, T1, T1), &[(T1, 7)]);
    br_case("bge/0>=-1", true, bl(5, T2, T1), &[(T1, m), (T2, 0)]);
    br_case("bge/-1>=0", false, bl(5, T1, T2), &[(T1, m), (T2, 0)]);
    br_case(
        "bge/max>=min",
        true,
        bl(5, T1, T2),
        &[(T1, i64::MAX as u64), (T2, i64::MIN as u64)],
    );
    br_case("bltu/max<0", false, bl(6, T1, T2), &[(T1, m), (T2, 0)]);
    br_case("bltu/0<max", true, bl(6, T2, T1), &[(T1, m), (T2, 0)]);
    br_case("bltu/5<5", false, bl(6, T1, T1), &[(T1, 5)]);
    br_case(
        "bltu/ffffffff<0",
        false,
        bl(6, T1, T2),
        &[(T1, 0xffff_ffff), (T2, 0)],
    );
    br_case("bgeu/max>=1", true, bl(7, T1, T2), &[(T1, m), (T2, 1)]);
    br_case("bgeu/1>=max", false, bl(7, T2, T1), &[(T1, m), (T2, 1)]);
    br_case("bgeu/0>=0", true, bl(7, ZERO, ZERO), &[]);
}

#[test]
fn directed_loads() {
    // Hand-computed from the DATA literal (see vectors::DATA).
    expect_value(
        "lb/0",
        &[(T1, 0x2000)],
        &[e::i_type(0, T1, 0, T0, e::LOAD)],
        T0,
        0x00,
    );
    expect_value(
        "lb/1",
        &[(T1, 0x2001)],
        &[e::i_type(0, T1, 0, T0, e::LOAD)],
        T0,
        0x11,
    );
    expect_value(
        "lb/f",
        &[(T1, 0x200f)],
        &[e::i_type(0, T1, 0, T0, e::LOAD)],
        T0,
        0xffff_ffff_ffff_ffff,
    );
    expect_value(
        "lb/7",
        &[(T1, 0x2007)],
        &[e::i_type(0, T1, 0, T0, e::LOAD)],
        T0,
        0x77,
    );
    expect_value(
        "lh/0",
        &[(T1, 0x2000)],
        &[e::i_type(0, T1, 1, T0, e::LOAD)],
        T0,
        0x1100,
    );
    expect_value(
        "lh/+8",
        &[(T1, 0x2000)],
        &[e::i_type(8, T1, 1, T0, e::LOAD)],
        T0,
        0xffff_ffff_ffff_9988,
    );
    expect_value(
        "lh/e",
        &[(T1, 0x200e)],
        &[e::i_type(0, T1, 1, T0, e::LOAD)],
        T0,
        0xffff_ffff_ffff_ffee,
    );
    expect_value(
        "lw/0",
        &[(T1, 0x2000)],
        &[e::i_type(0, T1, 2, T0, e::LOAD)],
        T0,
        0x3322_1100,
    );
    expect_value(
        "lw/+4",
        &[(T1, 0x2000)],
        &[e::i_type(4, T1, 2, T0, e::LOAD)],
        T0,
        0x7766_5544,
    );
    expect_value(
        "lw/c",
        &[(T1, 0x200c)],
        &[e::i_type(0, T1, 2, T0, e::LOAD)],
        T0,
        0xffff_ffff_ffee_ddcc,
    );
    expect_value(
        "ld/0",
        &[(T1, 0x2000)],
        &[e::i_type(0, T1, 3, T0, e::LOAD)],
        T0,
        0x7766_5544_3322_1100,
    );
    expect_value(
        "ld/8",
        &[(T1, 0x2008)],
        &[e::i_type(0, T1, 3, T0, e::LOAD)],
        T0,
        0xffee_ddcc_bbaa_9988,
    );
    expect_value(
        "ld/10",
        &[(T1, 0x2010)],
        &[e::i_type(0, T1, 3, T0, e::LOAD)],
        T0,
        0x0807_0605_0403_0201,
    );
    expect_value(
        "lbu/f",
        &[(T1, 0x200f)],
        &[e::i_type(0, T1, 4, T0, e::LOAD)],
        T0,
        0xff,
    );
    expect_value(
        "lbu/0",
        &[(T1, 0x2000)],
        &[e::i_type(0, T1, 4, T0, e::LOAD)],
        T0,
        0x00,
    );
    expect_value(
        "lhu/e",
        &[(T1, 0x200e)],
        &[e::i_type(0, T1, 5, T0, e::LOAD)],
        T0,
        0xffee,
    );
    expect_value(
        "lwu/c",
        &[(T1, 0x200c)],
        &[e::i_type(0, T1, 6, T0, e::LOAD)],
        T0,
        0xffee_ddcc,
    );
    expect_value(
        "lwu/0",
        &[(T1, 0x2000)],
        &[e::i_type(0, T1, 6, T0, e::LOAD)],
        T0,
        0x3322_1100,
    );
    // Harvard: data reads at X-range addresses see ZERO, never IMEM bytes.
    expect_value(
        "ld/at-imem",
        &[(T1, 0x1000)],
        &[e::i_type(0, T1, 3, T0, e::LOAD)],
        T0,
        0,
    );
    expect_value(
        "lbu/at-imem",
        &[(T1, 0x1000)],
        &[e::i_type(0, T1, 4, T0, e::LOAD)],
        T0,
        0,
    );
    // Zero fill in holes.
    expect_value(
        "ld/hole",
        &[(T1, 0x3000)],
        &[e::i_type(0, T1, 3, T0, e::LOAD)],
        T0,
        0,
    );
    expect_value("ld/sp", &[], &[e::i_type(0, SP, 3, T0, e::LOAD)], T0, 0);
}

#[test]
fn directed_stores() {
    // Each stores, then loads the containing aligned word back.
    let sv = |off: i32, f3: u32, val: u64, rdback: i32, want: u64| {
        let mut body = Vec::new();
        li_seq(T5, 0x2000, &mut body);
        body.push(e::s_type(off, T2, T1, f3, e::STORE));
        body.push(e::i_type(rdback, T5, 3, T0, e::LOAD));
        expect_value_data(
            "store",
            &[(T1, 0x2000), (T2, val)],
            &body,
            T0,
            want,
            Some(DATA.to_vec()),
        );
    };
    sv(4, 0, 0xdef0, 0, 0x7766_55f0_3322_1100); // sb: byte 4 <- f0
    sv(1, 0, 0xf0, 0, 0x7766_5544_3322_f000); // sb at odd address
    sv(6, 1, 0xbeef, 0, 0xbeef_5544_3322_1100); // sh: bytes 6,7 <- ef,be
    sv(8, 2, 0xdead_beef, 8, 0xffee_ddcc_dead_beef); // sw: low half of word@8
    sv(0x18, 3, 0x0123_4567_89ab_cdef, 0x18, 0x0123_4567_89ab_cdef); // sd
    sv(0x18, 3, u64::MAX, 0x18, u64::MAX); // sd -1
                                           // Store 0xff low byte only; neighbors untouched.
    sv(0x10, 0, 0xff, 0x10, 0x0807_0605_0403_02ff);
}

#[test]
fn directed_op_imm() {
    use e::OP_IMM as O;
    expect_value("addi/0+0", &[(T1, 0)], &[e::i_type(0, T1, 0, T0, O)], T0, 0);
    expect_value(
        "addi/-1+-1",
        &[(T1, -1i64 as u64)],
        &[e::i_type(-1, T1, 0, T0, O)],
        T0,
        0xffff_ffff_ffff_fffe,
    );
    expect_value(
        "addi/-1+1",
        &[(T1, -1i64 as u64)],
        &[e::i_type(1, T1, 0, T0, O)],
        T0,
        0,
    );
    expect_value(
        "addi/2047",
        &[(T1, 0)],
        &[e::i_type(2047, T1, 0, T0, O)],
        T0,
        0x7ff,
    );
    expect_value(
        "slti/0<-1",
        &[(T1, 0)],
        &[e::i_type(-1, T1, 2, T0, O)],
        T0,
        0,
    ); // 0 < -1 is false
    expect_value(
        "slti/-1<-1",
        &[(T1, -1i64 as u64)],
        &[e::i_type(-1, T1, 2, T0, O)],
        T0,
        0,
    );
    expect_value(
        "slti/min<-1",
        &[(T1, i64::MIN as u64)],
        &[e::i_type(-1, T1, 2, T0, O)],
        T0,
        1,
    );
    expect_value("slti/0<0", &[(T1, 0)], &[e::i_type(0, T1, 2, T0, O)], T0, 0);
    expect_value(
        "sltiu/0<max",
        &[(T1, 0)],
        &[e::i_type(-1, T1, 3, T0, O)],
        T0,
        1,
    );
    expect_value(
        "sltiu/max<max",
        &[(T1, u64::MAX)],
        &[e::i_type(-1, T1, 3, T0, O)],
        T0,
        0,
    );
    expect_value(
        "sltiu/5<5",
        &[(T1, 5)],
        &[e::i_type(5, T1, 3, T0, O)],
        T0,
        0,
    );
    expect_value(
        "sltiu/4<5",
        &[(T1, 4)],
        &[e::i_type(5, T1, 3, T0, O)],
        T0,
        1,
    );
    expect_value(
        "xori/complement",
        &[(T1, 0x0123_4567_89ab_cdef)],
        &[e::i_type(-1, T1, 4, T0, O)],
        T0,
        0xfedc_ba98_7654_3210,
    );
    expect_value(
        "xori/x^0",
        &[(T1, 0xffff_ffff_dead_beef)],
        &[e::i_type(0, T1, 4, T0, O)],
        T0,
        0xffff_ffff_dead_beef,
    ); // li sign-extends
    expect_value(
        "xori/0^2047",
        &[(T1, 0)],
        &[e::i_type(2047, T1, 4, T0, O)],
        T0,
        0x7ff,
    );
    expect_value(
        "ori/0|-1",
        &[(T1, 0)],
        &[e::i_type(-1, T1, 6, T0, O)],
        T0,
        0xffff_ffff_ffff_ffff,
    );
    expect_value(
        "ori/x|0",
        &[(T1, 0x1234)],
        &[e::i_type(0, T1, 6, T0, O)],
        T0,
        0x1234,
    );
    expect_value(
        "andi/-1&0x7f0",
        &[(T1, -1i64 as u64)],
        &[e::i_type(0x7f0, T1, 7, T0, O)],
        T0,
        0x7f0,
    );
    expect_value(
        "andi/deadbeef&0x7f0",
        &[(T1, 0xdead_beef)],
        &[e::i_type(0x7f0, T1, 7, T0, O)],
        T0,
        0x6e0,
    );
    expect_value(
        "andi/x&0",
        &[(T1, 0xdead_beef)],
        &[e::i_type(0, T1, 7, T0, O)],
        T0,
        0,
    );
    // Shift-immediates: shamt 0 and 63 edges.
    expect_value(
        "slli/0",
        &[(T1, 0xffff_ffff_dead_beef)],
        &[e::i_type(0, T1, 1, T0, O)],
        T0,
        0xffff_ffff_dead_beef,
    ); // li sign-extends
    expect_value(
        "slli/1<<63",
        &[(T1, 1)],
        &[e::i_type(63, T1, 1, T0, O)],
        T0,
        0x8000_0000_0000_0000,
    );
    expect_value(
        "slli/-1<<40",
        &[(T1, -1i64 as u64)],
        &[e::i_type(40, T1, 1, T0, O)],
        T0,
        0xffff_ff00_0000_0000,
    );
    expect_value(
        "srli/-1>>63",
        &[(T1, -1i64 as u64)],
        &[e::i_type(63, T1, 5, T0, O)],
        T0,
        1,
    );
    expect_value(
        "srli/-1>>1",
        &[(T1, -1i64 as u64)],
        &[e::i_type(1, T1, 5, T0, O)],
        T0,
        0x7fff_ffff_ffff_ffff,
    );
    expect_value(
        "srli/-1>>40",
        &[(T1, -1i64 as u64)],
        &[e::i_type(40, T1, 5, T0, O)],
        T0,
        0xff_ffff,
    );
    expect_value(
        "srli/0",
        &[(T1, 0x8000_0000_0000_0000)],
        &[e::i_type(0, T1, 5, T0, O)],
        T0,
        0x8000_0000_0000_0000,
    );
    let srai = |sh: i32, rs1: u8, rd: u8, op: u32| {
        (0b010000u32 << 26)
            | ((sh as u32) << 20)
            | ((rs1 as u32) << 15)
            | (5 << 12)
            | ((rd as u32) << 7)
            | op
    };
    expect_value(
        "srai/-1>>63",
        &[(T1, -1i64 as u64)],
        &[srai(63, T1, T0, O)],
        T0,
        0xffff_ffff_ffff_ffff,
    );
    expect_value(
        "srai/min>>63",
        &[(T1, i64::MIN as u64)],
        &[srai(63, T1, T0, O)],
        T0,
        0xffff_ffff_ffff_ffff,
    );
    expect_value(
        "srai/-16>>2",
        &[(T1, -16i64 as u64)],
        &[srai(2, T1, T0, O)],
        T0,
        0xffff_ffff_ffff_fffc,
    );
    expect_value("srai/1>>63", &[(T1, 1)], &[srai(63, T1, T0, O)], T0, 0);
    expect_value(
        "srai/0",
        &[(T1, 0x8000_0000_0000_0000)],
        &[srai(0, T1, T0, O)],
        T0,
        0x8000_0000_0000_0000,
    );
}

#[test]
fn directed_op() {
    use e::OP as O;
    let m = -1i64 as u64;
    expect_value(
        "add/max+1",
        &[(T1, i64::MAX as u64), (T2, 1)],
        &[e::r_type(0, T2, T1, 0, T0, O)],
        T0,
        0x8000_0000_0000_0000,
    );
    expect_value(
        "add/-1+1",
        &[(T1, m), (T2, 1)],
        &[e::r_type(0, T2, T1, 0, T0, O)],
        T0,
        0,
    );
    expect_value(
        "add/0+0",
        &[(T1, 0), (T2, 0)],
        &[e::r_type(0, T2, T1, 0, T0, O)],
        T0,
        0,
    );
    expect_value(
        "add/min+min",
        &[(T1, i64::MIN as u64), (T2, i64::MIN as u64)],
        &[e::r_type(0, T2, T1, 0, T0, O)],
        T0,
        0,
    );
    expect_value(
        "sub/0-1",
        &[(T1, 0), (T2, 1)],
        &[e::r_type(0b0100000, T2, T1, 0, T0, O)],
        T0,
        m,
    );
    expect_value(
        "sub/min-1",
        &[(T1, i64::MIN as u64), (T2, 1)],
        &[e::r_type(0b0100000, T2, T1, 0, T0, O)],
        T0,
        0x7fff_ffff_ffff_ffff,
    );
    expect_value(
        "sub/x-x",
        &[(T1, 0x1234_5678_9abc_def0)],
        &[e::r_type(0b0100000, T1, T1, 0, T0, O)],
        T0,
        0,
    );
    expect_value(
        "sll/1<<63",
        &[(T1, 1), (T2, 63)],
        &[e::r_type(0, T2, T1, 1, T0, O)],
        T0,
        0x8000_0000_0000_0000,
    );
    expect_value(
        "sll/shamt64",
        &[(T1, 0xdead), (T2, 64)],
        &[e::r_type(0, T2, T1, 1, T0, O)],
        T0,
        0xdead,
    );
    expect_value(
        "sll/0",
        &[(T1, 0xdead), (T2, 0)],
        &[e::r_type(0, T2, T1, 1, T0, O)],
        T0,
        0xdead,
    );
    expect_value(
        "slt/-1<0",
        &[(T1, m), (T2, 0)],
        &[e::r_type(0, T2, T1, 2, T0, O)],
        T0,
        1,
    );
    expect_value(
        "slt/0<-1",
        &[(T1, 0), (T2, m)],
        &[e::r_type(0, T2, T1, 2, T0, O)],
        T0,
        0,
    );
    expect_value(
        "slt/min<max",
        &[(T1, i64::MIN as u64), (T2, i64::MAX as u64)],
        &[e::r_type(0, T2, T1, 2, T0, O)],
        T0,
        1,
    );
    expect_value(
        "sltu/max<0",
        &[(T1, m), (T2, 0)],
        &[e::r_type(0, T2, T1, 3, T0, O)],
        T0,
        0,
    );
    expect_value(
        "sltu/0<max",
        &[(T1, 0), (T2, m)],
        &[e::r_type(0, T2, T1, 3, T0, O)],
        T0,
        1,
    );
    expect_value(
        "sltu/x<x",
        &[(T1, 42)],
        &[e::r_type(0, T1, T1, 3, T0, O)],
        T0,
        0,
    );
    expect_value(
        "xor/-1^-1",
        &[(T1, m)],
        &[e::r_type(0, T1, T1, 4, T0, O)],
        T0,
        0,
    );
    expect_value(
        "xor/ff00^0ff0",
        &[(T1, 0xff00), (T2, 0x0ff0)],
        &[e::r_type(0, T2, T1, 4, T0, O)],
        T0,
        0xf0f0,
    );
    expect_value(
        "xor/x^0",
        &[(T1, 0xc0de), (T2, 0)],
        &[e::r_type(0, T2, T1, 4, T0, O)],
        T0,
        0xc0de,
    );
    expect_value(
        "or/x|0",
        &[(T1, 0xaa00), (T2, 0)],
        &[e::r_type(0, T2, T1, 6, T0, O)],
        T0,
        0xaa00,
    );
    expect_value(
        "or/aa|55",
        &[(T1, 0xaa), (T2, 0x55)],
        &[e::r_type(0, T2, T1, 6, T0, O)],
        T0,
        0xff,
    );
    expect_value(
        "and/-1&x",
        &[(T1, m), (T2, 0x1234)],
        &[e::r_type(0, T2, T1, 7, T0, O)],
        T0,
        0x1234,
    );
    expect_value(
        "and/ff&0f",
        &[(T1, 0xff), (T2, 0x0f)],
        &[e::r_type(0, T2, T1, 7, T0, O)],
        T0,
        0x0f,
    );
    expect_value(
        "and/x&0",
        &[(T1, 0xff), (T2, 0)],
        &[e::r_type(0, T2, T1, 7, T0, O)],
        T0,
        0,
    );
    expect_value(
        "srl/-1>>63",
        &[(T1, m), (T2, 63)],
        &[e::r_type(0, T2, T1, 5, T0, O)],
        T0,
        1,
    );
    expect_value(
        "srl/shamt64",
        &[(T1, m), (T2, 64)],
        &[e::r_type(0, T2, T1, 5, T0, O)],
        T0,
        m,
    );
    expect_value(
        "srl/min>>1",
        &[(T1, i64::MIN as u64), (T2, 1)],
        &[e::r_type(0, T2, T1, 5, T0, O)],
        T0,
        0x4000_0000_0000_0000,
    );
    expect_value(
        "sra/-1>>63",
        &[(T1, m), (T2, 63)],
        &[e::r_type(0b0100000, T2, T1, 5, T0, O)],
        T0,
        m,
    );
    expect_value(
        "sra/min>>63",
        &[(T1, i64::MIN as u64), (T2, 63)],
        &[e::r_type(0b0100000, T2, T1, 5, T0, O)],
        T0,
        m,
    );
    expect_value(
        "sra/8>>2",
        &[(T1, 8), (T2, 2)],
        &[e::r_type(0b0100000, T2, T1, 5, T0, O)],
        T0,
        2,
    );
    expect_value(
        "sra/shamt64",
        &[(T1, -32i64 as u64), (T2, 64)],
        &[e::r_type(0b0100000, T2, T1, 5, T0, O)],
        T0,
        -32i64 as u64,
    );
}

#[test]
fn directed_w_ops() {
    use e::OP_32 as O;
    use e::OP_IMM_32 as OI;
    expect_value(
        "addiw/-1+1",
        &[(T1, -1i64 as u64)],
        &[e::i_type(1, T1, 0, T0, OI)],
        T0,
        0,
    );
    expect_value(
        "addiw/7fff+1",
        &[(T1, 0x7fff)],
        &[e::i_type(1, T1, 0, T0, OI)],
        T0,
        0x8000,
    ); // 0x8000 has bit31 clear
    expect_value(
        "addiw/0+-1",
        &[(T1, 0)],
        &[e::i_type(-1, T1, 0, T0, OI)],
        T0,
        0xffff_ffff_ffff_ffff,
    );
    expect_value(
        "addiw/high",
        &[(T1, 0x1234_0000_0000_0005)],
        &[e::i_type(1, T1, 0, T0, OI)],
        T0,
        6,
    );
    expect_value(
        "slliw/1<<31",
        &[(T1, 1)],
        &[e::i_type(31, T1, 1, T0, OI)],
        T0,
        0xffff_ffff_8000_0000,
    );
    expect_value(
        "slliw/0",
        &[(T1, 0x1234_5678)],
        &[e::i_type(0, T1, 1, T0, OI)],
        T0,
        0x1234_5678,
    );
    expect_value(
        "slliw/high",
        &[(T1, 0x1_0000_0005)],
        &[e::i_type(4, T1, 1, T0, OI)],
        T0,
        0x50,
    );
    expect_value(
        "srliw/min32>>1",
        &[(T1, 0xffff_ffff_8000_0000)],
        &[e::i_type(1, T1, 5, T0, OI)],
        T0,
        0x4000_0000,
    );
    expect_value(
        "srliw/min32>>31",
        &[(T1, 0x8000_0000)],
        &[e::i_type(31, T1, 5, T0, OI)],
        T0,
        1,
    );
    expect_value(
        "srliw/0",
        &[(T1, 0x8000_0000)],
        &[e::i_type(0, T1, 5, T0, OI)],
        T0,
        0xffff_ffff_8000_0000,
    );
    let sraiw = |sh: i32, rs1: u8, rd: u8| {
        (0b0100000u32 << 25)
            | ((sh as u32) << 20)
            | ((rs1 as u32) << 15)
            | (5 << 12)
            | ((rd as u32) << 7)
            | OI
    };
    expect_value(
        "sraiw/min>>1",
        &[(T1, 0xffff_ffff_8000_0000)],
        &[sraiw(1, T1, T0)],
        T0,
        0xffff_ffff_c000_0000,
    );
    expect_value(
        "sraiw/min>>31",
        &[(T1, 0x8000_0000)],
        &[sraiw(31, T1, T0)],
        T0,
        0xffff_ffff_ffff_ffff,
    );
    expect_value(
        "sraiw/-8>>2",
        &[(T1, -8i64 as u64)],
        &[sraiw(2, T1, T0)],
        T0,
        0xffff_ffff_ffff_fffe,
    );
    expect_value(
        "sraiw/0",
        &[(T1, 0xffff_ffff_dead_beef)],
        &[sraiw(0, T1, T0)],
        T0,
        0xffff_ffff_dead_beef,
    );
    expect_value(
        "addw/-1+1",
        &[(T1, -1i64 as u64), (T2, 1)],
        &[e::r_type(0, T2, T1, 0, T0, O)],
        T0,
        0,
    );
    expect_value(
        "addw/7fffffff+1",
        &[(T1, 0x7fff_ffff), (T2, 1)],
        &[e::r_type(0, T2, T1, 0, T0, O)],
        T0,
        0xffff_ffff_8000_0000,
    );
    expect_value(
        "addw/ffffffff+1",
        &[(T1, 0xffff_ffff), (T2, 1)],
        &[e::r_type(0, T2, T1, 0, T0, O)],
        T0,
        0,
    );
    expect_value(
        "addw/-1+-1",
        &[(T1, -1i64 as u64), (T2, -1i64 as u64)],
        &[e::r_type(0, T2, T1, 0, T0, O)],
        T0,
        0xffff_ffff_ffff_fffe,
    );
    expect_value(
        "subw/0-1",
        &[(T1, 0), (T2, 1)],
        &[e::r_type(0b0100000, T2, T1, 0, T0, O)],
        T0,
        0xffff_ffff_ffff_ffff,
    );
    expect_value(
        "subw/min32-1",
        &[(T1, 0x8000_0000), (T2, 1)],
        &[e::r_type(0b0100000, T2, T1, 0, T0, O)],
        T0,
        0x7fff_ffff,
    );
    expect_value(
        "subw/x-x",
        &[(T1, 0xdead_beef)],
        &[e::r_type(0b0100000, T1, T1, 0, T0, O)],
        T0,
        0,
    );
    expect_value(
        "sllw/1<<31",
        &[(T1, 1), (T2, 31)],
        &[e::r_type(0, T2, T1, 1, T0, O)],
        T0,
        0xffff_ffff_8000_0000,
    );
    expect_value(
        "sllw/shamt32",
        &[(T1, 0xffff_ffff_0000_00ff), (T2, 32)],
        &[e::r_type(0, T2, T1, 1, T0, O)],
        T0,
        0xff,
    );
    expect_value(
        "sllw/shamt64",
        &[(T1, 0xffff_ffff_dead_beef), (T2, 64)],
        &[e::r_type(0, T2, T1, 1, T0, O)],
        T0,
        0xffff_ffff_dead_beef,
    );
    expect_value(
        "srlw/min32>>31",
        &[(T1, 0x8000_0000), (T2, 31)],
        &[e::r_type(0, T2, T1, 5, T0, O)],
        T0,
        1,
    );
    expect_value(
        "srlw/shamt32",
        &[(T1, 0x1_0000_0080), (T2, 32)],
        &[e::r_type(0, T2, T1, 5, T0, O)],
        T0,
        0x80,
    ); // low32 0x80 >> 0, positive
    expect_value(
        "sraw/min32>>31",
        &[(T1, 0x8000_0000), (T2, 31)],
        &[e::r_type(0b0100000, T2, T1, 5, T0, O)],
        T0,
        0xffff_ffff_ffff_ffff,
    );
    expect_value(
        "sraw/-8>>2",
        &[(T1, -8i64 as u64), (T2, 2)],
        &[e::r_type(0b0100000, T2, T1, 5, T0, O)],
        T0,
        0xffff_ffff_ffff_fffe,
    );
    expect_value(
        "sraw/shamt33",
        &[(T1, -8i64 as u64), (T2, 33)],
        &[e::r_type(0b0100000, T2, T1, 5, T0, O)],
        T0,
        0xffff_ffff_ffff_fffc,
    );
}

/// W REGISTER shifts with rs2 in [32, 63]: the RISC-V unprivileged spec
/// (rv-64i.adoc: "the shift amount is encoded in the lower 5 bits of rs2"
/// for SLLW/SRLW/SRAW; spike implements `RS2 & 0x1f`, QEMU likewise) takes
/// rs2[4:0] — exactly mirroring the 5-bit W immediate encodings that the
/// decoder must reject bit 6 of. These vectors PIN that semantics against
/// the contrary reading (full 6-bit amount) that appeared in Q3.
#[test]
fn directed_w_shifts_register_amount_mask() {
    use e::OP_32 as O;
    // x = 0xdeadbeefcafebabe -> low32 = 0xcafebabe (bit 31 set).
    // rs2 in [32,63] shifts by rs2 & 31.
    expect_value(
        "sllw/rs2=32->0",
        &[(T1, 0xdead_beef_cafe_babe), (T2, 32)],
        &[e::r_type(0, T2, T1, 1, T0, O)],
        T0,
        0xffff_ffff_cafe_babe,
    );
    expect_value(
        "sllw/rs2=33->1",
        &[(T1, 0xdead_beef_cafe_babe), (T2, 33)],
        &[e::r_type(0, T2, T1, 1, T0, O)],
        T0,
        0xffff_ffff_95fd_757c,
    );
    expect_value(
        "sllw/rs2=63->31",
        &[(T1, 0xdead_beef_cafe_babe), (T2, 63)],
        &[e::r_type(0, T2, T1, 1, T0, O)],
        T0,
        0, // bit 0 of 0xcafebabe is 0; shifting left 31 drops it
    );
    expect_value(
        "sllw/rs2=63->31-alt",
        &[(T1, 1), (T2, 63)],
        &[e::r_type(0, T2, T1, 1, T0, O)],
        T0,
        0xffff_ffff_8000_0000,
    );
    expect_value(
        "srlw/rs2=32->0",
        &[(T1, 0xdead_beef_cafe_babe), (T2, 32)],
        &[e::r_type(0, T2, T1, 5, T0, O)],
        T0,
        0xffff_ffff_cafe_babe,
    );
    expect_value(
        "srlw/rs2=33->1",
        &[(T1, 0xdead_beef_cafe_babe), (T2, 33)],
        &[e::r_type(0, T2, T1, 5, T0, O)],
        T0,
        0x657f_5d5f,
    );
    expect_value(
        "srlw/rs2=47->15",
        &[(T1, 0xdead_beef_cafe_babe), (T2, 47)],
        &[e::r_type(0, T2, T1, 5, T0, O)],
        T0,
        0x195fd,
    );
    expect_value(
        "srlw/rs2=63->31",
        &[(T1, 0xdead_beef_cafe_babe), (T2, 63)],
        &[e::r_type(0, T2, T1, 5, T0, O)],
        T0,
        1,
    );
    // SRAW: rs2 = 32 shifts by ZERO (NOT a sign fill) — the "SRAW is
    // coincidentally safe" claim is false at rs2 = 32.
    expect_value(
        "sraw/rs2=32->0",
        &[(T1, 0xdead_beef_cafe_babe), (T2, 32)],
        &[e::r_type(0b0100000, T2, T1, 5, T0, O)],
        T0,
        0xffff_ffff_cafe_babe,
    );
    expect_value(
        "sraw/rs2=33->1",
        &[(T1, 0xdead_beef_cafe_babe), (T2, 33)],
        &[e::r_type(0b0100000, T2, T1, 5, T0, O)],
        T0,
        0xffff_ffff_e57f_5d5f,
    );
    expect_value(
        "sraw/rs2=47->15",
        &[(T1, 0xdead_beef_cafe_babe), (T2, 47)],
        &[e::r_type(0b0100000, T2, T1, 5, T0, O)],
        T0,
        0xffff_ffff_ffff_95fd,
    );
    expect_value(
        "sraw/rs2=63->31",
        &[(T1, 0xdead_beef_cafe_babe), (T2, 63)],
        &[e::r_type(0b0100000, T2, T1, 5, T0, O)],
        T0,
        0xffff_ffff_ffff_ffff,
    );
}

#[test]
fn directed_system_and_x0() {
    expect_value("fence/plain", &[(T0, 0x1234)], &[0x0ff0_000f], T0, 0x1234);
    expect_value(
        "fence/tso",
        &[(T0, 0x1234)],
        &[(8u32 << 28) | 0x0f0f_000f],
        T0,
        0x1234,
    );
    expect_value(
        "fence/pred-succ",
        &[(T0, u64::MAX)],
        &[(0x33u32 << 20) | 0x0f],
        T0,
        u64::MAX,
    );
    expect_value(
        "ecall1/a0=32",
        &[(A0, 99)],
        &[e::i_type(1, ZERO, 0, A7, e::OP_IMM), e::ECALL],
        A0,
        32,
    );
    expect_value(
        "ecall1/clobber-max",
        &[(A0, -1i64 as u64)],
        &[e::i_type(1, ZERO, 0, A7, e::OP_IMM), e::ECALL],
        A0,
        32,
    );
    expect_value(
        "x0/addi",
        &[],
        &[e::i_type(5, ZERO, 0, ZERO, e::OP_IMM)],
        A0,
        0,
    );
    expect_value(
        "x0/add",
        &[(T1, 5)],
        &[e::r_type(0, T1, ZERO, 0, ZERO, e::OP)],
        A0,
        0,
    );
}

#[test]
fn ecall93_halts_before_tail() {
    let mut w = vec![
        e::i_type(93, ZERO, 0, A7, e::OP_IMM),
        e::ECALL,
        e::i_type(1, ZERO, 0, T0, e::OP_IMM), // never retires
    ];
    emit_halt(T0, &mut w); // never runs
    let prog = load(&build_test_elf(
        XBASE,
        &[(XBASE, PF_X | PF_R, words_bytes(&w))],
    ))
    .unwrap();
    match run(&prog, [0; 32], u64::MAX).unwrap() {
        RunEnd::Halted { cycles, output } => {
            assert_eq!(cycles, 2);
            assert!(output.is_empty());
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn sp_is_initialized() {
    // x2 == 0xfffff000 at start (emit sp).
    let prog = build(&[], &[], SP, None);
    match run(&prog, [0; 32], u64::MAX).unwrap() {
        RunEnd::Halted { output, .. } => assert_eq!(output, 0xffff_f000u64.to_le_bytes()),
        other => panic!("{other:?}"),
    }
}

/// Director-ruled 64-bit pc semantics: JAL/JALR link = (pc as u64)+4 (FULL
/// 64-bit; at pc = 0xfffffffc the link is exactly 2^32), and jump/branch
/// targets are computed in u64 space — a target >= 2^32 faults
/// FetchOutsideImem, an in-range misaligned target faults FetchMisaligned.
#[test]
fn directed_pc64_links_and_targets() {
    // --- High-PC ELF: X segment [0xfffff000, 2^32), entry 0xfffffffc. ---
    let high_elf = |entry: u32, mut w: Vec<u32>| -> Program {
        w.resize(1024, 0x0000_0013); // nop-fill to the last word (idx 1023)
        let code = words_bytes(&w);
        let elf = build_test_elf(entry, &[(0xffff_f000, PF_X | PF_R, code)]);
        load(&elf).unwrap()
    };
    // idx 1004 = 0xffffffd0. jal a0 at idx 1023 (pc 0xfffffffc) jumps back
    // to the emit+halt sequence; its link = 0xfffffffc + 4 = 2^32 exactly.
    let mut w = Vec::new();
    w.resize(1004, 0x0000_0013);
    w.push(e::i_type(8, ZERO, 0, A1, e::OP_IMM)); // a1 = 8
    w.push(e::i_type(3, ZERO, 0, A7, e::OP_IMM)); // a7 = 3
    w.push(e::ECALL); // emit LE64(a0) = LE64(2^32)
    w.push(e::i_type(0, ZERO, 0, A0, e::OP_IMM));
    w.push(e::i_type(93, ZERO, 0, A7, e::OP_IMM));
    w.push(e::ECALL);
    w.resize(1023, 0x0000_0013);
    w.push(e::j_type(-76, A0, e::JAL)); // idx 1023, pc 0xfffffffc -> idx 1004
    let prog = high_elf(0xffff_fffc, w);
    match run(&prog, [0; 32], u64::MAX).unwrap() {
        RunEnd::Halted { output, .. } => {
            assert_eq!(
                output,
                0x1_0000_0000u64.to_le_bytes(),
                "jal link must be 2^32"
            );
        }
        other => panic!("{other:?}"),
    }

    // Branch target = pc + 8 from 0xfffffff8 -> 0x1_0000_0000: fault.
    let prog = high_elf(0xffff_fff8, vec![e::b_type(8, ZERO, ZERO, 0, e::BRANCH)]);
    assert_eq!(
        run(&prog, [0; 32], 10).unwrap_err(),
        Fault::FetchOutsideImem { pc: 0 }
    );
    // JAL target = pc + 4 from 0xfffffffc -> 2^32: fault.
    let prog = high_elf(0xffff_fffc, vec![e::j_type(4, ZERO, e::JAL)]);
    assert_eq!(
        run(&prog, [0; 32], 10).unwrap_err(),
        Fault::FetchOutsideImem { pc: 0 }
    );

    // --- Low-PC JALR faults (rs1 carries the 64-bit target). ---
    expect_fault(
        "jalr/target>=2^32",
        &[(T1, 0x1_0000_0000)],
        &[e::i_type(0, T1, 0, ZERO, e::JALR)],
        Fault::FetchOutsideImem { pc: 0 },
    );
    expect_fault(
        "jalr/misaligned-target",
        &[(T1, 0x1006)],
        &[e::i_type(0, T1, 0, ZERO, e::JALR)],
        Fault::FetchMisaligned { pc: 0x1006 },
    );
    // JAL misaligned target (+2 from pc 0x1000): faults AT the jump.
    expect_fault(
        "jal/misaligned-target",
        &[],
        &[e::j_type(2, ZERO, e::JAL)],
        Fault::FetchMisaligned { pc: 0x1002 },
    );
}

// ---------------------------------------------------------------------------
// 2. Fault vectors
// ---------------------------------------------------------------------------

#[test]
fn faults_fetch_decode() {
    expect_fault(
        "fetch/misaligned",
        &[],
        &[e::b_type(2, ZERO, ZERO, 0, e::BRANCH)],
        Fault::FetchMisaligned { pc: 0x1002 },
    );
    {
        // Entry misaligned: e_entry = 0x1002.
        let elf = build_test_elf(0x1002, &[(XBASE, PF_X | PF_R, words_bytes(&[0x13, 0x13]))]);
        let prog = load(&elf).unwrap();
        assert_eq!(
            run(&prog, [0; 32], 10).unwrap_err(),
            Fault::FetchMisaligned { pc: 0x1002 }
        );
    }
    expect_fault(
        "fetch/outside",
        &[],
        &[e::b_type(256, ZERO, ZERO, 0, e::BRANCH)],
        Fault::FetchOutsideImem { pc: 0x1100 },
    );
    expect_fault(
        "decode/all-ones",
        &[],
        &[0xffff_ffff],
        Fault::DecodeInvalid {
            pc: 0x1000,
            word: 0xffff_ffff,
        },
    );
    let mul = e::r_type(1, T2, T1, 0, T0, e::OP);
    let init = [(T1, 6u64), (T2, 7u64)];
    expect_fault(
        "decode/mul",
        &init,
        &[mul],
        Fault::DecodeInvalid {
            pc: pc_of_setup(&init),
            word: mul,
        },
    );
    expect_fault(
        "ebreak",
        &[(T1, 1)],
        &[e::EBREAK],
        Fault::Ebreak {
            pc: pc_of_setup(&[(T1, 1)]),
        },
    );
}

#[test]
fn faults_memory() {
    expect_fault(
        "lh/odd",
        &[(T1, 0x2001)],
        &[e::i_type(0, T1, 1, T0, e::LOAD)],
        Fault::LoadMisaligned {
            addr: 0x2001,
            width: 2,
        },
    );
    expect_fault(
        "lw/+2",
        &[(T1, 0x2002)],
        &[e::i_type(0, T1, 2, T0, e::LOAD)],
        Fault::LoadMisaligned {
            addr: 0x2002,
            width: 4,
        },
    );
    expect_fault(
        "lw/+1",
        &[(T1, 0x2000)],
        &[e::i_type(1, T1, 2, T0, e::LOAD)],
        Fault::LoadMisaligned {
            addr: 0x2001,
            width: 4,
        },
    );
    expect_fault(
        "ld/+4",
        &[(T1, 0x2004)],
        &[e::i_type(0, T1, 3, T0, e::LOAD)],
        Fault::LoadMisaligned {
            addr: 0x2004,
            width: 8,
        },
    );
    expect_fault(
        "ld/1ffc",
        &[(T1, 0x2000)],
        &[e::i_type(-4, T1, 3, T0, e::LOAD)],
        Fault::LoadMisaligned {
            addr: 0x1ffc,
            width: 8,
        },
    );
    expect_fault(
        "sh/odd",
        &[(T1, 0x2001), (T2, 1)],
        &[e::s_type(0, T2, T1, 1, e::STORE)],
        Fault::StoreMisaligned {
            addr: 0x2001,
            width: 2,
        },
    );
    expect_fault(
        "sw/+2",
        &[(T1, 0x2000), (T2, 1)],
        &[e::s_type(2, T2, T1, 2, e::STORE)],
        Fault::StoreMisaligned {
            addr: 0x2002,
            width: 4,
        },
    );
    expect_fault(
        "sd/+4",
        &[(T1, 0x2000), (T2, 1)],
        &[e::s_type(4, T2, T1, 3, e::STORE)],
        Fault::StoreMisaligned {
            addr: 0x2004,
            width: 8,
        },
    );
    expect_fault(
        "sd/at-imem",
        &[(T1, 0x1000), (T2, 1)],
        &[e::s_type(0, T2, T1, 3, e::STORE)],
        Fault::StoreToImem { addr: 0x1000 },
    );
    expect_fault(
        "sb/at-imem+3",
        &[(T1, 0x1003), (T2, 1)],
        &[e::s_type(0, T2, T1, 0, e::STORE)],
        Fault::StoreToImem { addr: 0x1003 },
    );
    // Misaligned AND hitting IMEM: alignment fault wins (checked first).
    expect_fault(
        "sw/misaligned-in-imem",
        &[(T1, 0x1001), (T2, 1)],
        &[e::s_type(0, T2, T1, 2, e::STORE)],
        Fault::StoreMisaligned {
            addr: 0x1001,
            width: 4,
        },
    );
}

#[test]
fn fault_store_straddles_xseg_end() {
    // X = [0x1000, 0x1014) (EXACTLY 5 words of code), data at 0x1014.
    // sd at 0x1010 covers [0x1010,0x1018): bytes 0x1010..0x1014 are IMEM,
    // 0x1014..0x1018 are data -> StoreToImem.
    let mut w = Vec::new();
    li_seq(T1, 0x1010, &mut w); // 2 instructions
    w.push(e::s_type(0, T2, T1, 3, e::STORE)); // idx2: sd t2, 0(t1)
    w.push(e::i_type(0, ZERO, 0, ZERO, e::OP_IMM)); // pad
    w.push(e::i_type(0, ZERO, 0, ZERO, e::OP_IMM)); // pad
    assert_eq!(w.len(), 5); // no tail: the store faults before the end
    let elf = build_test_elf(
        XBASE,
        &[
            (XBASE, PF_X | PF_R, words_bytes(&w)),
            (0x1014, PF_W | PF_R, vec![0; 16]),
        ],
    );
    let prog = load(&elf).unwrap();
    assert_eq!(
        run(&prog, [0; 32], u64::MAX).unwrap_err(),
        Fault::StoreToImem { addr: 0x1010 }
    );
}

// ---------------------------------------------------------------------------
// 3. Whole-program workloads
// ---------------------------------------------------------------------------

fn word_at(input: &[u8; 32], i: usize) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&input[i..i + 8]);
    u64::from_le_bytes(b)
}

fn fib_workload_elf() -> Vec<u8> {
    let mut w = Vec::new();
    w.push(e::i_type(2, ZERO, 0, A7, e::OP_IMM)); // a7 = 2
    w.push(e::i_type(0, ZERO, 0, A0, e::OP_IMM)); // a0 = 0
    w.push(e::ECALL); // a0 = a
    w.push(e::i_type(31, A0, 7, T1, e::OP_IMM)); // t1 = a & 31
    w.push(e::i_type(16, T1, 0, T1, e::OP_IMM)); // t1 = 16 + (a&31)
    w.push(e::i_type(8, ZERO, 0, A0, e::OP_IMM)); // a0 = 8
    w.push(e::ECALL); // a0 = b
    w.push(e::i_type(0, A0, 0, T2, e::OP_IMM)); // x = b
    w.push(e::i_type(16, ZERO, 0, A0, e::OP_IMM)); // a0 = 16
    w.push(e::ECALL); // a0 = c
    w.push(e::i_type(0, A0, 0, T3, e::OP_IMM)); // y = c
    let loop_start = w.len();
    w.push(e::b_type(24, ZERO, T1, 0, e::BRANCH)); // beq t1, zero, done
    w.push(e::r_type(0, T3, T2, 0, T4, e::OP)); // t4 = x + y
    w.push(e::i_type(0, T3, 0, T2, e::OP_IMM)); // x = y
    w.push(e::i_type(0, T4, 0, T3, e::OP_IMM)); // y = t4
    w.push(e::i_type(-1, T1, 0, T1, e::OP_IMM)); // t1 -= 1
    w.push(e::j_type(-20, ZERO, e::JAL)); // jal zero, loop
    debug_assert_eq!(w.len(), loop_start + 6);
    w.push(e::i_type(0, T2, 0, A0, e::OP_IMM)); // a0 = x
    emit_halt_tail(&mut w);
    build_test_elf(XBASE, &[(XBASE, PF_X | PF_R, words_bytes(&w))])
}

fn emit_halt_tail(w: &mut Vec<u32>) {
    w.push(e::i_type(8, ZERO, 0, A1, e::OP_IMM));
    w.push(e::i_type(3, ZERO, 0, A7, e::OP_IMM));
    w.push(e::ECALL);
    halt(w);
}

#[test]
fn whole_fibonacci() {
    let prog = load(&fib_workload_elf()).unwrap();
    let expect = |input: &[u8; 32]| {
        let (a, b, c) = (word_at(input, 0), word_at(input, 8), word_at(input, 16));
        let (mut x, mut y) = (b, c);
        for _ in 0..(16 + (a & 31)) {
            let t = x.wrapping_add(y);
            x = y;
            y = t;
        }
        x
    };
    let mk = |a: u64, b: u64, c: u64| {
        let mut v = [0u8; 32];
        v[0..8].copy_from_slice(&a.to_le_bytes());
        v[8..16].copy_from_slice(&b.to_le_bytes());
        v[16..24].copy_from_slice(&c.to_le_bytes());
        v
    };
    let seeds = vec![
        mk(0, 1, 1), // 16 iterations
        mk(
            0xffff_ffff_ffff_ff1f,
            0xdead_beef_cafe_f00d,
            0x1234_5678_9abc_def0,
        ), // 47
        mk(777, i64::MAX as u64, 1), // wraparound adds
    ];
    for (i, input) in seeds.iter().enumerate() {
        let want = expect(input);
        match run(&prog, *input, u64::MAX).unwrap() {
            RunEnd::Halted { output, .. } => assert_eq!(output, want.to_le_bytes(), "fib seed {i}"),
            other => panic!("seed {i}: {other:?}"),
        }
    }
    assert_eq!(16 + (word_at(&seeds[0], 0) & 31), 16);
    assert_eq!(16 + (word_at(&seeds[1], 0) & 31), 47);
    assert_eq!(16 + (word_at(&seeds[2], 0) & 31), 25);
}

#[test]
fn whole_hot_cell_increment() {
    let mut w = Vec::new();
    w.push(e::i_type(2, ZERO, 0, A7, e::OP_IMM));
    w.push(e::i_type(8, ZERO, 0, A0, e::OP_IMM));
    w.push(e::ECALL); // a0 = b
    w.push(e::u_type(2, T1, e::LUI)); // t1 = 0x2000
    w.push(e::s_type(0, A0, T1, 3, e::STORE)); // cell = b
    w.push(e::i_type(0, ZERO, 0, A0, e::OP_IMM));
    w.push(e::ECALL); // a0 = a
    w.push(e::i_type(31, A0, 7, T2, e::OP_IMM));
    w.push(e::i_type(16, T2, 0, T2, e::OP_IMM)); // n = 16 + (a&31)
    let loop_start = w.len();
    w.push(e::i_type(0, T1, 3, T0, e::LOAD));
    w.push(e::i_type(1, T0, 0, T0, e::OP_IMM));
    w.push(e::s_type(0, T0, T1, 3, e::STORE));
    w.push(e::i_type(-1, T2, 0, T2, e::OP_IMM));
    // bne t2, zero, loop: 4 words back
    w.push(e::b_type(
        -((w.len() as i32 - loop_start as i32) * 4),
        ZERO,
        T2,
        1,
        e::BRANCH,
    ));
    w.push(e::i_type(0, T1, 3, A0, e::LOAD)); // a0 = cell
    emit_halt_tail(&mut w);
    let elf = build_test_elf(
        XBASE,
        &[
            (XBASE, PF_X | PF_R, words_bytes(&w)),
            (DBASE, PF_W | PF_R, vec![0u8; 8]),
        ],
    );
    let prog = load(&elf).unwrap();
    let inputs = vec![
        {
            let mut v = [7u8; 32];
            v[0..8].copy_from_slice(&3u64.to_le_bytes());
            v[8..16].copy_from_slice(&100u64.to_le_bytes());
            v
        },
        {
            let mut v = [0xffu8; 32];
            v[8..16].copy_from_slice(&u64::MAX.to_le_bytes()); // wraps
            v
        },
    ];
    for (i, input) in inputs.iter().enumerate() {
        let (a, b) = (word_at(input, 0), word_at(input, 8));
        let mut cell = b;
        for _ in 0..(16 + (a & 31)) {
            cell = cell.wrapping_add(1);
        }
        match run(&prog, *input, u64::MAX).unwrap() {
            RunEnd::Halted { output, .. } => assert_eq!(output, cell.to_le_bytes(), "hot-cell {i}"),
            other => panic!("{other:?}"),
        }
    }
}

// ---------------------------------------------------------------------------
// 4. Differential random testing (fixed-seed LCG, deterministic)
// ---------------------------------------------------------------------------

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

const BODY: usize = 32;
const SETUP: usize = 2; // lui x5,2 ; lui x6,1
const TAIL: usize = 3; // a0=0 ; a7=93 ; ecall
const TOTAL: usize = SETUP + BODY + TAIL; // 37 words

fn gen_word(rng: &mut Rng, abs_idx: usize, risky: bool) -> u32 {
    let rd = |rng: &mut Rng| -> u8 {
        let r = rng.below(32) as u8;
        if !risky && (r == 5 || r == 6) {
            0
        } else {
            r
        }
    };
    match rng.below(100) {
        0..=14 => {
            // loads: rs1 = x5 (scratch) or, when risky, sometimes x6 (IMEM)
            let k = rng.below(7) as u32;
            let width = 1u32 << k.min(3);
            let rs1 = if risky && rng.below(8) == 0 { 6 } else { 5 };
            let imm = if risky && rng.below(4) == 0 {
                rng.below(64)
            } else {
                rng.below(64) & !(width as u64 - 1)
            };
            e::i_type(imm as i32, rs1, k, rd(rng), e::LOAD)
        }
        15..=29 => {
            // stores: rs1 = x5 aligned; risky may misalign or target IMEM
            let k = rng.below(4) as u32;
            let width = 1u32 << k;
            let (rs1, imm) = if risky && rng.below(5) == 0 {
                (6u8, rng.below(64)) // store into IMEM (x6 = 0x1000)
            } else if risky && rng.below(4) == 0 {
                (5u8, rng.below(64)) // possibly misaligned
            } else {
                (5u8, rng.below(64) & !(width as u64 - 1))
            };
            e::s_type(imm as i32, rng.below(32) as u8, rs1, k, e::STORE)
        }
        30..=59 => {
            let (f3, f7) = OP_TABLE[rng.below(OP_TABLE.len() as u64) as usize];
            e::r_type(
                f7,
                rng.below(32) as u8,
                rng.below(32) as u8,
                f3,
                rd(rng),
                e::OP,
            )
        }
        60..=79 => match rng.below(9) {
            0 => e::i_type(
                rng.below(64) as i32,
                rng.below(32) as u8,
                1,
                rd(rng),
                e::OP_IMM,
            ), // slli
            1 => e::i_type(
                rng.below(64) as i32,
                rng.below(32) as u8,
                5,
                rd(rng),
                e::OP_IMM,
            ), // srli
            2 => {
                (0b010000u32 << 26)
                    | ((rng.below(64) as u32) << 20)
                    | ((rng.below(32) as u32) << 15)
                    | (5 << 12)
                    | ((rd(rng) as u32) << 7)
                    | e::OP_IMM
            } // srai
            _ => {
                let f3 = [0u32, 2, 3, 4, 6, 7][rng.below(6) as usize];
                let imm = rng.below(4096) as i32 - 2048;
                e::i_type(imm, rng.below(32) as u8, f3, rd(rng), e::OP_IMM)
            }
        },
        80..=87 => match rng.below(4) {
            0 => e::i_type(
                rng.below(4096) as i32 - 2048,
                rng.below(32) as u8,
                0,
                rd(rng),
                e::OP_IMM_32,
            ), // addiw
            1 => e::i_type(
                rng.below(32) as i32,
                rng.below(32) as u8,
                1,
                rd(rng),
                e::OP_IMM_32,
            ), // slliw
            2 => e::i_type(
                rng.below(32) as i32,
                rng.below(32) as u8,
                5,
                rd(rng),
                e::OP_IMM_32,
            ), // srliw
            _ => {
                (0b0100000u32 << 25)
                    | ((rng.below(32) as u32) << 20)
                    | ((rng.below(32) as u32) << 15)
                    | (5 << 12)
                    | ((rd(rng) as u32) << 7)
                    | e::OP_IMM_32
            } // sraiw
        },
        88..=91 => e::u_type(
            rng.below(0x10_0000) as u32,
            rd(rng),
            if rng.below(2) == 0 { e::LUI } else { e::AUIPC },
        ),
        92..=94 => {
            // neutral branches (imm = +4): same next pc taken or not
            let f3 = [0u32, 1, 4, 5, 6, 7][rng.below(6) as usize];
            e::b_type(4, rng.below(32) as u8, rng.below(32) as u8, f3, e::BRANCH)
        }
        95..=96 => e::j_type(4, rd(rng), e::JAL),
        97 => 0x0ff0_000f, // fence
        98 if risky => {
            // wild branch/jal, bounded to land inside the program image
            let back = rng.below(abs_idx as u64 + 1) as i32;
            let fwd = rng.below((TOTAL as u64) - abs_idx as u64) as i32;
            let imm = if rng.below(2) == 0 {
                -4 * back
            } else {
                4 * fwd
            };
            if rng.below(2) == 0 {
                let f3 = [0u32, 1, 4, 5, 6, 7][rng.below(6) as usize];
                e::b_type(imm, rng.below(32) as u8, rng.below(32) as u8, f3, e::BRANCH)
            } else {
                e::j_type(imm, rd(rng), e::JAL)
            }
        }
        99 if risky => match rng.below(4) {
            0 => e::ECALL, // random a7/a1 in regs
            1 => e::EBREAK,
            2 => e::i_type(
                rng.below(64) as i32 - 32,
                rng.below(32) as u8,
                0,
                rng.below(32) as u8,
                e::JALR,
            ),
            _ => 0x0000_0013,
        },
        _ => 0x0000_0013, // nop
    }
}

const OP_TABLE: [(u32, u32); 10] = [
    (0, 0),
    (0, 0b0100000),
    (1, 0),
    (2, 0),
    (3, 0),
    (4, 0),
    (5, 0),
    (5, 0b0100000),
    (6, 0),
    (7, 0),
];

fn gen_program(rng: &mut Rng, risky: bool) -> Program {
    let mut w = vec![e::u_type(2, 5, e::LUI), e::u_type(1, 6, e::LUI)];
    for i in 0..BODY {
        let abs = SETUP + i;
        w.push(gen_word(rng, abs, risky));
    }
    halt(&mut w);
    debug_assert_eq!(w.len(), TOTAL);
    let elf = build_test_elf(
        XBASE,
        &[
            (XBASE, PF_X | PF_R, words_bytes(&w)),
            (DBASE, PF_W | PF_R, vec![0u8; 64]),
        ],
    );
    load(&elf).unwrap()
}

fn make_ref(prog: &Program, input: [u8; 32]) -> RefVM {
    let mut x = [0u64; 32];
    x[2] = SP_INIT as u64;
    RefVM {
        x,
        pc: prog.entry,
        dmem: prog.dsegs.clone(),
        holes: BTreeMap::new(),
        xsegs: prog.xsegs.clone(),
        ximgs: prog.ximgs.clone(),
        input,
        output: Vec::new(),
        halted: false,
        retired: 0,
    }
}

fn diff_input(rng: &mut Rng) -> [u8; 32] {
    let mut v = [0u8; 32];
    for b in v.iter_mut() {
        *b = rng.below(256) as u8;
    }
    v
}

#[test]
fn differential_safe_per_instruction() {
    let mut rng = Rng(0x2026_1017_dead_beef);
    let mut total = 0usize;
    for seq in 0..2000u32 {
        let prog = gen_program(&mut rng, false);
        let input = diff_input(&mut rng);
        let mut steps = Vec::new();
        let end = run_traced(&prog, input, 64, &mut |s| steps.push(s))
            .unwrap_or_else(|f| panic!("safe program {seq} faulted: {f}"));
        let mut r = make_ref(&prog, input);
        let mut i = 0usize;
        while !r.halted && r.retired < 64 {
            r.step()
                .unwrap_or_else(|f| panic!("ref faulted on safe program {seq}: {f}"));
            let s = &steps[i];
            assert_eq!(s.pc, r.pc, "program {seq} step {i}: pc diverged");
            assert_eq!(s.regs, r.x, "program {seq} step {i}: regs diverged");
            assert_eq!(
                s.retired, r.retired,
                "program {seq} step {i}: retired diverged"
            );
            assert_eq!(
                s.out_len,
                r.output.len(),
                "program {seq} step {i}: output len diverged"
            );
            i += 1;
        }
        assert_eq!(i, steps.len(), "program {seq}: step count diverged");
        assert!(
            matches!(end, RunEnd::Halted { .. }),
            "program {seq}: safe program must halt"
        );
        total += i;
    }
    assert!(total >= 2000, "compared {total} instructions");
}

#[test]
fn differential_risky_fault_equality() {
    let mut rng = Rng(0xfeed_face_c0ff_ee01);
    for seq in 0..300u32 {
        let prog = gen_program(&mut rng, true);
        let input = diff_input(&mut rng);
        let mut steps = Vec::new();
        let mvm_end = run_traced(&prog, input, 64, &mut |s| steps.push(s));
        let mut r = make_ref(&prog, input);
        let ref_end = r.run(64);
        match (&mvm_end, ref_end) {
            (Ok(end), Ok((halted, cycles))) => {
                let last = steps.last().expect("at least one step");
                assert_eq!(last.regs, r.x, "risky {seq}: final regs diverged");
                assert_eq!(last.pc, r.pc, "risky {seq}: final pc diverged");
                assert_eq!(last.halted, halted, "risky {seq}: halt flag diverged");
                assert_eq!(end.cycles(), cycles, "risky {seq}: cycles diverged");
                assert_eq!(
                    end.output(),
                    r.output.as_slice(),
                    "risky {seq}: output diverged"
                );
                // Per-instruction equality on the non-faulting prefix.
                let mut rr = make_ref(&prog, input);
                for (i, s) in steps.iter().enumerate() {
                    rr.step()
                        .unwrap_or_else(|f| panic!("risky {seq} ref faulted early at {i}: {f}"));
                    assert_eq!(s.regs, rr.x, "risky {seq} step {i}: regs diverged");
                    assert_eq!(s.pc, rr.pc, "risky {seq} step {i}: pc diverged");
                }
            }
            (Err(f), Err(rf)) => {
                assert_eq!(*f, rf, "risky {seq}: fault diverged");
            }
            (a, b) => panic!("risky {seq}: outcome kinds diverged: mvm {a:?} vs ref {b:?}"),
        }
    }
}

// ---------------------------------------------------------------------------
// 5. Loader rejection matrix
// ---------------------------------------------------------------------------

fn base_elf() -> Vec<u8> {
    build_test_elf(
        XBASE,
        &[
            (XBASE, PF_X | PF_R, words_bytes(&[0x13, 0x13])),
            (DBASE, PF_W | PF_R, vec![0u8; 8]),
        ],
    )
}

fn patched<F: FnOnce(&mut Vec<u8>)>(f: F) -> Vec<u8> {
    let mut v = base_elf();
    f(&mut v);
    v
}

fn put16(v: &mut Vec<u8>, off: usize, x: u16) {
    v[off..off + 2].copy_from_slice(&x.to_le_bytes());
}
fn put32(v: &mut Vec<u8>, off: usize, x: u32) {
    v[off..off + 4].copy_from_slice(&x.to_le_bytes());
}
fn put64(v: &mut Vec<u8>, off: usize, x: u64) {
    v[off..off + 8].copy_from_slice(&x.to_le_bytes());
}

#[test]
fn loader_rejection_matrix() {
    // (elf, expected) pairs; phdr0 starts at 64, phdr1 at 120.
    let ph0 = 64usize;
    let ph1 = 120usize;
    let cases: Vec<(Vec<u8>, ElfError)> = vec![
        (Vec::new(), ElfError::TooShort),
        (base_elf()[..63].to_vec(), ElfError::TooShort),
        (patched(|v| v[0] = b'X'), ElfError::BadMagic),
        (patched(|v| v[4] = 1), ElfError::NotElf64),
        (patched(|v| v[5] = 2), ElfError::NotLittleEndian),
        (patched(|v| v[6] = 0), ElfError::BadIdentVersion),
        (patched(|v| put16(v, 16, 3)), ElfError::NotExec),
        (patched(|v| put16(v, 18, 62)), ElfError::BadMachine),
        (patched(|v| put32(v, 20, 0)), ElfError::BadVersion),
        (patched(|v| put32(v, 48, 4)), ElfError::FlagsNotZero),
        (patched(|v| put16(v, 54, 52)), ElfError::BadPhentsize),
        (patched(|v| put64(v, 32, 4096)), ElfError::BadPhoff),
        (patched(|v| put16(v, 56, 0xffff)), ElfError::BadPhoff),
        (
            patched(|v| put32(v, ph0, 4)),
            ElfError::UnknownSegmentType {
                p_type: 4,
                index: 0,
            },
        ),
        (
            patched(|v| put32(v, ph1, 0x6474_e551)),
            ElfError::UnknownSegmentType {
                p_type: 0x6474_e551,
                index: 1,
            },
        ),
        (
            patched(|v| put64(v, ph0 + 16, 0xffff_fffc)),
            ElfError::SegmentTooLarge { index: 0 },
        ),
        (
            patched(|v| put64(v, ph0 + 40, 64 * 1024 * 1024 + 1)),
            ElfError::SegmentTooBig { index: 0 },
        ),
        (
            patched(|v| {
                put64(v, ph0 + 32, 16);
                put64(v, ph0 + 40, 8);
            }),
            ElfError::FileszMemsz { index: 0 },
        ),
        (
            patched(|v| put64(v, ph0 + 8, v.len() as u64)),
            ElfError::FileTruncated { index: 0 },
        ),
        (
            patched(|v| put64(v, ph0 + 48, 3)),
            ElfError::BadAlign { index: 0, align: 3 },
        ),
        (
            patched(|v| put64(v, ph1 + 16, 0x1004)),
            ElfError::Overlap { i: 0, j: 1 },
        ),
        (patched(|v| put64(v, 24, 1 << 32)), ElfError::EntryTooHigh),
    ];
    assert!(cases.len() >= 20, "matrix size {}", cases.len());
    for (i, (elf, want)) in cases.into_iter().enumerate() {
        assert_eq!(load(&elf).unwrap_err(), want, "matrix case {i}");
    }

    // Entry outside every xseg: loads fine, faults at RUN time.
    let elf = patched(|v| put64(v, 24, 0x9000));
    let prog = load(&elf).expect("loads: entry-in-xseg is a runtime rule");
    assert_eq!(
        run(&prog, [0; 32], 10).unwrap_err(),
        Fault::FetchOutsideImem { pc: 0x9000 }
    );

    // Zero PT_LOADs: same runtime rule.
    let empty = build_test_elf(XBASE, &[]);
    let prog = load(&empty).unwrap();
    assert_eq!(
        run(&prog, [0; 32], 10).unwrap_err(),
        Fault::FetchOutsideImem { pc: XBASE }
    );
}

// ---------------------------------------------------------------------------
// 6. ECALL edge vectors
// ---------------------------------------------------------------------------

#[test]
fn ecall2_read_offsets() {
    // INPUT32 = DATA pattern. Hand-computed partial reads.
    let cases: Vec<(u64, u64)> = vec![
        (0, 0x7766_5544_3322_1100),
        (8, 0xffee_ddcc_bbaa_9988),
        (24, 0xf7f6_f5f4_f3f2_f1f0),
        (25, 0x00f7_f6f5_f4f3_f2f1), // 7 bytes + zero pad right
        (26, 0x0000_f7f6_f5f4_f3f2), // 6 bytes
        (27, 0x0000_00f7_f6f5_f4f3),
        (31, 0xf7), // 1 byte
        (32, 0),
        (33, 0),
        (0x1_0000_0020, 0),
        (u64::MAX, 0),
    ];
    for (off, want) in cases {
        let mut body = Vec::new();
        li_seq(A0, off, &mut body);
        body.push(e::i_type(2, ZERO, 0, A7, e::OP_IMM));
        body.push(e::ECALL);
        expect_value_in("ecall2", &[], &body, A0, want, INPUT32);
    }
}

#[test]
fn ecall3_len_faults_and_values() {
    // a1 outside 1..=8 faults with EcallBadLen.
    for bad in [0u64, 9, 15, u64::MAX] {
        let mut body = Vec::new();
        li_seq(A0, 0x1234_5678_9abc_def0, &mut body);
        li_seq(A1, bad, &mut body);
        body.push(e::i_type(3, ZERO, 0, A7, e::OP_IMM));
        body.push(e::ECALL);
        expect_fault("ecall3/badlen", &[], &body, Fault::EcallBadLen { a1: bad });
    }
    // a1 = 1..=8 all work: exactly the low a1 bytes of a0, LE, are appended.
    for a1 in 1u64..=8 {
        let mut w = Vec::new();
        li_seq(A0, 0x0807_0605_0403_0201, &mut w);
        w.push(e::i_type(a1 as i32, ZERO, 0, A1, e::OP_IMM));
        w.push(e::i_type(3, ZERO, 0, A7, e::OP_IMM));
        w.push(e::ECALL);
        halt(&mut w);
        let elf = build_test_elf(XBASE, &[(XBASE, PF_X | PF_R, words_bytes(&w))]);
        let prog = load(&elf).unwrap();
        match run(&prog, [0; 32], u64::MAX).unwrap() {
            RunEnd::Halted { output, .. } => {
                assert_eq!(output.len(), a1 as usize, "a1={a1}");
                assert_eq!(
                    output.as_slice(),
                    &0x0807_0605_0403_0201u64.to_le_bytes()[..a1 as usize],
                    "a1={a1}"
                );
            }
            other => panic!("{other:?}"),
        }
    }
}

/// [rc18 hotfix regression, re-pinned for repr stage 2v3 — the SHADOW
/// window] Two emissions into the SAME output-window word: the second
/// emit's shadow `old` word must be the bytes the FIRST emission placed.
/// The pre-fix engine wrote the window bytes at `wa*8 + b` (a u32 overflow
/// landing in low memory), so the second emission read `old = 0` and the
/// prover's twist-stage RamR/RamWv prior claims diverged from the engine —
/// the "mosaic batch: round 0 sum check failed" class that broke the chaos
/// corpus at rc17. [2v3] the window is now the SHADOW: the pair rides in
/// `store_copy` (the proof-side virtual store), the row is NOT a RAM
/// access (ram_r = ram_wv = 0, store_en = false — the twist/router never
/// see it), and the increment src ⊕ old still equals the placed bytes.
#[test]
fn ecall3_same_word_second_emission_reads_placed_bytes() {
    use mvm::abi::OUT_BASE;
    use mvm::micro::run_micro_trace;
    use mvm::virt::expand;

    // emit(LE(0x0807060504030201), 3) then emit(LE(0xF1E2D3C4B5A69788), 5):
    // λ = 3 after the first, so the second emission shares window word 0
    // (a = 3, w = 8) — bytes [01 02 03] then [88 97 a6 b5 c4] at lanes 3..8.
    let mut w = Vec::new();
    li_seq(A0, 0x0807_0605_0403_0201, &mut w);
    li_seq(A1, 3, &mut w);
    w.push(e::i_type(3, ZERO, 0, A7, e::OP_IMM));
    w.push(e::ECALL);
    li_seq(A0, 0xF1E2_D3C4_B5A6_9788, &mut w);
    w.push(e::i_type(5, ZERO, 0, A1, e::OP_IMM));
    w.push(e::i_type(3, ZERO, 0, A7, e::OP_IMM));
    w.push(e::ECALL);
    halt(&mut w);
    let elf = build_test_elf(XBASE, &[(XBASE, PF_X | PF_R, words_bytes(&w))]);
    let prog = load(&elf).unwrap();
    let exp = expand(&prog).unwrap();
    let mut emit_recs: Vec<(u64, u64, u32, u64, u64, bool)> = Vec::new();
    // bounded budget: run_micro_trace pads records up to max_virtual_cycles
    // (u64::MAX would never return)
    let end = run_micro_trace(&prog, &exp, [0; 32], 1000, &mut |rec, _| {
        if rec.ecall_kind == 3 {
            emit_recs.push((
                rec.ram_r,
                rec.ram_wv,
                rec.ram_wa,
                rec.store_copy.0,
                rec.store_copy.1,
                rec.store_en,
            ));
        }
    })
    .unwrap();
    assert_eq!(emit_recs.len(), 2, "two emit records");
    assert_eq!(emit_recs[0].2, OUT_BASE, "first emit addresses window word 0");
    assert_eq!(emit_recs[1].2, OUT_BASE, "second emit addresses the SAME word");
    // [2v3] the row is NOT a RAM access: ram_r = ram_wv = 0, store_en = false.
    for (i, r) in emit_recs.iter().enumerate() {
        assert_eq!(r.0, 0, "emit {i}: ram_r stays 0 (the shadow is not RAM)");
        assert_eq!(r.1, 0, "emit {i}: ram_wv stays 0 (the shadow is not RAM)");
        assert!(!r.5, "emit {i}: store_en stays false (the twist/router never see it)");
    }
    // First: old = 0 (virgin word), new = bytes 01 02 03 at lanes 0..3.
    assert_eq!(emit_recs[0].3, 0, "virgin shadow word");
    assert_eq!(emit_recs[0].4, 0x0000_0000_0003_0201, "placed low 3 bytes");
    // Second: old = the FIRST emission's placed bytes (the regression).
    assert_eq!(
        emit_recs[1].3, 0x0000_0000_0003_0201,
        "second emission reads the placed bytes (the rc17 bug read 0)"
    );
    assert_eq!(
        emit_recs[1].4, 0xC4B5_A697_8803_0201,
        "flushed pending + new 5 bytes"
    );
    match end {
        mvm::micro::MicroEnd::Halted { output, .. } => {
            assert_eq!(
                output,
                vec![0x01, 0x02, 0x03, 0x88, 0x97, 0xa6, 0xb5, 0xc4],
                "output stream unaffected"
            );
        }
        other => panic!("{other:?}"),
    }
}

/// [repr stage 2v3 regression — the rc17/rc18 hidden crash class] Guest
/// stores into the OLD output-window region [2^29, 2^29+2^20) are LEGAL
/// flat-memory stores (the commission's data memory is the whole 2^32-byte
/// space with no reserved region): a store/load round-trip there must
/// succeed, and emissions must stay fully independent of guest memory at
/// the same addresses (the shadow window is not RAM). Pre-2v3 the executor
/// faulted these with StoreToOutput — exit 1, stderr-only — which the
/// check's fresh-ELF generator drew as draw 0 at rc17 AND rc18.
#[test]
fn window_region_guest_stores_are_legal_flat_memory() {
    use mvm::abi::OUT_BASE;
    use mvm::micro::run_micro_trace;
    use mvm::virt::expand;

    // store 0xdeadbeef at OUT_BASE+0x40; emit 4 bytes (λ=0 → the SAME
    // region virtually, word 0 — must NOT touch guest memory); store INTO
    // the emission's virtual word address (OUT_BASE+0) after emitting;
    // emit again; halt.
    let mut w = Vec::new();
    li_seq(A0, OUT_BASE as u64 + 0x40, &mut w);
    li_seq(A1, 0xdead_beef_cafe_f00d, &mut w);
    w.push(e::s_type(0, A1, A0, 3, e::STORE)); // sd
    li_seq(A0, 0x1413_1211_1009_0807, &mut w);
    li_seq(A1, 4, &mut w);
    w.push(e::i_type(3, ZERO, 0, A7, e::OP_IMM));
    w.push(e::ECALL); // emit 4 bytes (virtual word OUT_BASE+0)
    li_seq(T0, 8, &mut w);
    li_seq(A0, OUT_BASE as u64, &mut w);
    w.push(e::s_type(0, T0, A0, 3, e::STORE)); // sd at the virtual word
    li_seq(A0, 0x2122_2324_2526_2728, &mut w);
    li_seq(A1, 8, &mut w);
    w.push(e::i_type(3, ZERO, 0, A7, e::OP_IMM));
    w.push(e::ECALL); // emit 8 more (crosses words; still no RAM touch)
    w.push(e::i_type(0, ZERO, 0, A0, e::OP_IMM));
    w.push(e::i_type(0, ZERO, 0, A1, e::OP_IMM));
    w.push(e::i_type(93, ZERO, 0, A7, e::OP_IMM));
    w.push(e::ECALL); // halt
    let elf = build_test_elf(XBASE, &[(XBASE, PF_X | PF_R, words_bytes(&w))]);
    let prog = load(&elf).unwrap();
    let exp = expand(&prog).unwrap();
    let mut shadow_writes: Vec<(u64, u64)> = Vec::new();
    let mut guest_stores: Vec<(u32, u64)> = Vec::new();
    let end = run_micro_trace(&prog, &exp, [0; 32], 1000, &mut |rec, _| {
        if rec.ecall_kind == 3 {
            shadow_writes.push(rec.store_copy);
        }
        if rec.row.class == mvm::rom::class_lane::STORE {
            guest_stores.push((rec.ram_wa, rec.ram_wv));
        }
    })
    .unwrap();
    // the two guest stores land in FLAT memory (no StoreToOutput fault).
    assert_eq!(guest_stores.len(), 2, "both window-region stores execute");
    assert_eq!(guest_stores[0].0, OUT_BASE + 0x40);
    assert_eq!(guest_stores[0].1, 0xdead_beef_cafe_f00d);
    assert_eq!(guest_stores[1].0, OUT_BASE, "a store AT the virtual word base");
    assert_eq!(guest_stores[1].1, 8);
    // the emissions never see the guest's stores: word 0's shadow old is
    // the placed bytes only (the guest's sd at OUT_BASE is invisible).
    assert_eq!(shadow_writes.len(), 2);
    assert_eq!(shadow_writes[0].0, 0, "virgin shadow word 0");
    assert_eq!(shadow_writes[0].1 & 0xffff_ffff, 0x1009_0807, "placed 4 bytes");
    match end {
        mvm::micro::MicroEnd::Halted { output, .. } => {
            assert_eq!(
                output.len(),
                12,
                "12 emitted bytes, unaffected by the guest's window stores"
            );
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn ecall_invalid_a7_and_exit_nonzero() {
    for a7 in [0u64, 4, 92, 94, 1000, u64::MAX] {
        let mut body = Vec::new();
        li_seq(A7, a7, &mut body);
        body.push(e::ECALL);
        expect_fault("ecall/bad-a7", &[], &body, Fault::EcallInvalidA7 { a7 });
    }
    for a0 in [1u64, 7, 0xffff_ffff_dead_beef, u64::MAX] {
        // li of a 32-bit const sign-extends
        let mut body = Vec::new();
        li_seq(A0, a0, &mut body);
        body.push(e::i_type(93, ZERO, 0, A7, e::OP_IMM));
        body.push(e::ECALL);
        expect_fault("ecall93/nonzero", &[], &body, Fault::ExitNonzero { a0 });
    }
}

#[test]
fn ecall3_output_cap() {
    // Exactly 1 MiB (131072 emissions of 8 bytes) is fine...
    let mut w = vec![e::u_type(0x20, T1, e::LUI)]; // t1 = 0x20000 = 131072
    w.push(e::i_type(3, ZERO, 0, A7, e::OP_IMM));
    w.push(e::i_type(8, ZERO, 0, A1, e::OP_IMM));
    w.push(e::i_type(0x5a, ZERO, 0, A0, e::OP_IMM));
    let loop_start = w.len();
    w.push(e::ECALL);
    w.push(e::i_type(-1, T1, 0, T1, e::OP_IMM));
    w.push(e::b_type(-8, ZERO, T1, 1, e::BRANCH)); // bne t1, zero, loop
    debug_assert_eq!(w.len(), loop_start + 3);
    halt(&mut w);
    let elf = build_test_elf(XBASE, &[(XBASE, PF_X | PF_R, words_bytes(&w))]);
    let prog = load(&elf).unwrap();
    match run(&prog, [0; 32], u64::MAX).unwrap() {
        RunEnd::Halted { cycles, output } => {
            assert_eq!(output.len(), 1024 * 1024);
            let mut expect = Vec::with_capacity(1024 * 1024);
            for _ in 0..131072 {
                expect.extend_from_slice(&[0x5a, 0, 0, 0, 0, 0, 0, 0]);
            }
            assert_eq!(output, expect);
            assert_eq!(cycles, 1 + 3 + 131072 * 3 + 1 + 2);
        }
        other => panic!("{other:?}"),
    }
    // ...one more byte past the cap faults.
    let mut w = vec![
        e::u_type(0x20, T1, e::LUI),
        e::i_type(1, T1, 0, T1, e::OP_IMM), // t1 = 0x20001
        e::i_type(3, ZERO, 0, A7, e::OP_IMM),
        e::i_type(8, ZERO, 0, A1, e::OP_IMM),
        e::i_type(0x5a, ZERO, 0, A0, e::OP_IMM),
    ];
    let loop_start = w.len();
    w.push(e::ECALL);
    w.push(e::i_type(-1, T1, 0, T1, e::OP_IMM));
    w.push(e::b_type(-8, ZERO, T1, 1, e::BRANCH));
    debug_assert_eq!(w.len(), loop_start + 3);
    halt(&mut w);
    let elf = build_test_elf(XBASE, &[(XBASE, PF_X | PF_R, words_bytes(&w))]);
    let prog = load(&elf).unwrap();
    assert_eq!(
        run(&prog, [0; 32], u64::MAX).unwrap_err(),
        Fault::OutputOverflow
    );
}
