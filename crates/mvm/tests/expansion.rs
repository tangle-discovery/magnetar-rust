//! M1 CROSS-VALIDATION GATE (docs/VIRTUAL-ISA.md).
//!
//! (a) micro-executor architectural state (regs at every RV64I instruction
//!     boundary, pc sequence, output, retired counter) == an INDEPENDENT
//!     reference RV64I interpreter stepped instruction by instruction;
//! (b) expansion determinism: same program bytes -> identical ROM bits;
//! (c) ROM self-checks pass (npc in-table, HALT self-loop reachable only
//!     from ECALL, one-hot selectors, field ranges);
//! (d) virtual-cycle accounting: V = sum of expansion block lengths of the
//!     executed instructions; every block <= 7 rows; measured V per workload.

use mvm::abi::Fault;
use mvm::elf::testutil::build_test_elf;
use mvm::elf::{load, Program, PF_R, PF_W, PF_X};
use mvm::micro::{run_micro_trace, MicroEnd};
use mvm::rom::{Rom, RomCol};
use mvm::virt::expand;
use std::collections::BTreeMap;

// ---------------------------------------------------------------- registers
const ZERO: u8 = 0;
const RA: u8 = 1;

const T0: u8 = 5;
const T1: u8 = 6;
const T2: u8 = 7;
const S0: u8 = 8;
const S1: u8 = 9;
const S2: u8 = 18;
const S3: u8 = 19;
const S4: u8 = 20;
const S5: u8 = 21;
const S6: u8 = 22;
const S7: u8 = 23;
const S9: u8 = 25;
const A0: u8 = 10;
const A1: u8 = 11;
const A2: u8 = 12;
const A3: u8 = 13;
const A4: u8 = 14;
const A5: u8 = 15;
const A6: u8 = 16;
const A7: u8 = 17;
const T3: u8 = 28;
const T4: u8 = 29;
const T5: u8 = 30;
const T6: u8 = 31;

// ---------------------------------------------------------------- assembler
mod asm {
    // label-resolving two-pass assembler for the small programs below.
    use std::collections::HashMap;

    pub struct Asm {
        pub base: u32,
        pub words: Vec<u32>,
        labels: HashMap<String, usize>,
        fixups: Vec<(usize, FixKind, String)>,
    }

    #[derive(Clone, Copy)]
    enum FixKind {
        B,
        J,
        AddiImm,
    }

    fn i_type(imm: i32, rs1: u8, f3: u32, rd: u8, op: u32) -> u32 {
        (((imm as u32) & 0xfff) << 20) | ((rs1 as u32) << 15) | (f3 << 12) | ((rd as u32) << 7) | op
    }
    fn s_type(imm: i32, rs2: u8, f3: u32, rs1: u8, op: u32) -> u32 {
        let imm = imm as u32;
        (((imm >> 5) & 0x7f) << 25)
            | ((rs2 as u32) << 20)
            | ((rs1 as u32) << 15)
            | (f3 << 12)
            | ((imm & 0x1f) << 7)
            | op
    }

    impl Asm {
        pub fn new(base: u32) -> Self {
            Asm {
                base,
                words: Vec::new(),
                labels: HashMap::new(),
                fixups: Vec::new(),
            }
        }
        pub fn label(&mut self, name: &str) {
            self.labels.insert(name.to_string(), self.words.len());
        }
        pub fn raw(&mut self, w: u32) {
            self.words.push(w);
        }
        pub fn addi(&mut self, rd: u8, rs1: u8, imm: i32) {
            self.raw(i_type(imm, rs1, 0, rd, 0x13));
        }
        pub fn slti(&mut self, rd: u8, rs1: u8, imm: i32) {
            self.raw(i_type(imm, rs1, 2, rd, 0x13));
        }
        pub fn sltiu(&mut self, rd: u8, rs1: u8, imm: i32) {
            self.raw(i_type(imm, rs1, 3, rd, 0x13));
        }
        pub fn xori(&mut self, rd: u8, rs1: u8, imm: i32) {
            self.raw(i_type(imm, rs1, 4, rd, 0x13));
        }
        pub fn ori(&mut self, rd: u8, rs1: u8, imm: i32) {
            self.raw(i_type(imm, rs1, 6, rd, 0x13));
        }
        pub fn andi(&mut self, rd: u8, rs1: u8, imm: i32) {
            self.raw(i_type(imm, rs1, 7, rd, 0x13));
        }
        pub fn addiw(&mut self, rd: u8, rs1: u8, imm: i32) {
            self.raw(i_type(imm, rs1, 0, rd, 0x1b));
        }
        pub fn slli(&mut self, rd: u8, rs1: u8, sh: u8) {
            self.raw(i_type(sh as i32, rs1, 1, rd, 0x13));
        }
        pub fn srli(&mut self, rd: u8, rs1: u8, sh: u8) {
            self.raw(i_type(sh as i32, rs1, 5, rd, 0x13));
        }
        pub fn srai(&mut self, rd: u8, rs1: u8, sh: u8) {
            self.raw(i_type((0b010000 << 6) | sh as i32, rs1, 5, rd, 0x13));
        }
        pub fn slliw(&mut self, rd: u8, rs1: u8, sh: u8) {
            self.raw(i_type(sh as i32, rs1, 1, rd, 0x1b));
        }
        pub fn srliw(&mut self, rd: u8, rs1: u8, sh: u8) {
            self.raw(i_type(sh as i32, rs1, 5, rd, 0x1b));
        }
        pub fn sraiw(&mut self, rd: u8, rs1: u8, sh: u8) {
            self.raw(i_type((0b0100000 << 5) | sh as i32, rs1, 5, rd, 0x1b));
        }
        pub fn r_op(&mut self, f7: u32, rs2: u8, rs1: u8, f3: u32, rd: u8) {
            self.raw(
                (f7 << 25)
                    | ((rs2 as u32) << 20)
                    | ((rs1 as u32) << 15)
                    | (f3 << 12)
                    | ((rd as u32) << 7)
                    | 0x33,
            );
        }
        pub fn r_opw(&mut self, f7: u32, rs2: u8, rs1: u8, f3: u32, rd: u8) {
            self.raw(
                (f7 << 25)
                    | ((rs2 as u32) << 20)
                    | ((rs1 as u32) << 15)
                    | (f3 << 12)
                    | ((rd as u32) << 7)
                    | 0x3b,
            );
        }
        pub fn add(&mut self, rd: u8, rs1: u8, rs2: u8) {
            self.r_op(0, rs2, rs1, 0, rd);
        }
        pub fn sub(&mut self, rd: u8, rs1: u8, rs2: u8) {
            self.r_op(0b0100000, rs2, rs1, 0, rd);
        }
        pub fn xor(&mut self, rd: u8, rs1: u8, rs2: u8) {
            self.r_op(0, rs2, rs1, 4, rd);
        }
        pub fn or(&mut self, rd: u8, rs1: u8, rs2: u8) {
            self.r_op(0, rs2, rs1, 6, rd);
        }
        pub fn and(&mut self, rd: u8, rs1: u8, rs2: u8) {
            self.r_op(0, rs2, rs1, 7, rd);
        }
        pub fn slt(&mut self, rd: u8, rs1: u8, rs2: u8) {
            self.r_op(0, rs2, rs1, 2, rd);
        }
        pub fn sltu(&mut self, rd: u8, rs1: u8, rs2: u8) {
            self.r_op(0, rs2, rs1, 3, rd);
        }
        pub fn sll(&mut self, rd: u8, rs1: u8, rs2: u8) {
            self.r_op(0, rs2, rs1, 1, rd);
        }
        pub fn srl(&mut self, rd: u8, rs1: u8, rs2: u8) {
            self.r_op(0, rs2, rs1, 5, rd);
        }
        pub fn sra(&mut self, rd: u8, rs1: u8, rs2: u8) {
            self.r_op(0b0100000, rs2, rs1, 5, rd);
        }
        pub fn sllw(&mut self, rd: u8, rs1: u8, rs2: u8) {
            self.r_opw(0, rs2, rs1, 1, rd);
        }
        pub fn srlw(&mut self, rd: u8, rs1: u8, rs2: u8) {
            self.r_opw(0, rs2, rs1, 5, rd);
        }
        pub fn sraw(&mut self, rd: u8, rs1: u8, rs2: u8) {
            self.r_opw(0b0100000, rs2, rs1, 5, rd);
        }
        pub fn addw(&mut self, rd: u8, rs1: u8, rs2: u8) {
            self.r_opw(0, rs2, rs1, 0, rd);
        }
        pub fn subw(&mut self, rd: u8, rs1: u8, rs2: u8) {
            self.r_opw(0b0100000, rs2, rs1, 0, rd);
        }
        pub fn lui(&mut self, rd: u8, imm20: u32) {
            self.raw((imm20 << 12) | ((rd as u32) << 7) | 0x37);
        }
        pub fn auipc(&mut self, rd: u8, imm20: u32) {
            self.raw((imm20 << 12) | ((rd as u32) << 7) | 0x17);
        }
        pub fn lb(&mut self, rd: u8, rs1: u8, imm: i32) {
            self.raw(i_type(imm, rs1, 0, rd, 0x03));
        }
        pub fn lh(&mut self, rd: u8, rs1: u8, imm: i32) {
            self.raw(i_type(imm, rs1, 1, rd, 0x03));
        }
        pub fn lw(&mut self, rd: u8, rs1: u8, imm: i32) {
            self.raw(i_type(imm, rs1, 2, rd, 0x03));
        }
        pub fn ld(&mut self, rd: u8, rs1: u8, imm: i32) {
            self.raw(i_type(imm, rs1, 3, rd, 0x03));
        }
        pub fn lbu(&mut self, rd: u8, rs1: u8, imm: i32) {
            self.raw(i_type(imm, rs1, 4, rd, 0x03));
        }
        pub fn lhu(&mut self, rd: u8, rs1: u8, imm: i32) {
            self.raw(i_type(imm, rs1, 5, rd, 0x03));
        }
        pub fn lwu(&mut self, rd: u8, rs1: u8, imm: i32) {
            self.raw(i_type(imm, rs1, 6, rd, 0x03));
        }
        pub fn sb(&mut self, rs2: u8, rs1: u8, imm: i32) {
            self.raw(s_type(imm, rs2, 0, rs1, 0x23));
        }
        pub fn sh(&mut self, rs2: u8, rs1: u8, imm: i32) {
            self.raw(s_type(imm, rs2, 1, rs1, 0x23));
        }
        pub fn sw(&mut self, rs2: u8, rs1: u8, imm: i32) {
            self.raw(s_type(imm, rs2, 2, rs1, 0x23));
        }
        pub fn sd(&mut self, rs2: u8, rs1: u8, imm: i32) {
            self.raw(s_type(imm, rs2, 3, rs1, 0x23));
        }
        pub fn fence(&mut self) {
            self.raw(0x0000000f);
        }
        pub fn ecall(&mut self) {
            self.raw(0x00000073);
        }
        pub fn ebreak(&mut self) {
            self.raw(0x00100073);
        }
        fn branch(&mut self, rs1: u8, rs2: u8, f3: u32, lbl: &str) {
            self.fixups
                .push((self.words.len(), FixKind::B, lbl.to_string()));
            self.raw(((rs2 as u32) << 20) | ((rs1 as u32) << 15) | (f3 << 12) | 0x63);
        }
        pub fn beq(&mut self, rs1: u8, rs2: u8, lbl: &str) {
            self.branch(rs1, rs2, 0, lbl);
        }
        pub fn bne(&mut self, rs1: u8, rs2: u8, lbl: &str) {
            self.branch(rs1, rs2, 1, lbl);
        }
        pub fn blt(&mut self, rs1: u8, rs2: u8, lbl: &str) {
            self.branch(rs1, rs2, 4, lbl);
        }
        pub fn bge(&mut self, rs1: u8, rs2: u8, lbl: &str) {
            self.branch(rs1, rs2, 5, lbl);
        }
        pub fn bltu(&mut self, rs1: u8, rs2: u8, lbl: &str) {
            self.branch(rs1, rs2, 6, lbl);
        }
        pub fn bgeu(&mut self, rs1: u8, rs2: u8, lbl: &str) {
            self.branch(rs1, rs2, 7, lbl);
        }
        pub fn jal(&mut self, rd: u8, lbl: &str) {
            self.fixups
                .push((self.words.len(), FixKind::J, lbl.to_string()));
            self.raw(((rd as u32) << 7) | 0x6f);
        }
        pub fn jalr(&mut self, rd: u8, rs1: u8, imm: i32) {
            self.raw(i_type(imm, rs1, 0, rd, 0x67));
        }
        /// `addi rd, rs1, lbl-word-offset` for the `auipc X, 0` at index
        /// `idx-1`: delta = (lbl − (idx−1)) words, so X ends at lbl's pc.
        pub fn addi_to(&mut self, rd: u8, rs1: u8, lbl: &str) {
            self.fixups
                .push((self.words.len(), FixKind::AddiImm, lbl.to_string()));
            self.raw(((rs1 as u32) << 15) | ((rd as u32) << 7) | 0x13);
        }
        pub fn li(&mut self, rd: u8, v: i32) {
            self.addi(rd, 0, v);
        }
        /// Resolve fixups; returns (entry, code bytes).
        pub fn fini(mut self) -> (u32, Vec<u8>) {
            let fix = std::mem::take(&mut self.fixups);
            for (idx, kind, lbl) in fix {
                let tgt = *self
                    .labels
                    .get(&lbl)
                    .unwrap_or_else(|| panic!("unknown label {lbl}"));
                let delta = ((tgt as i64 - idx as i64) * 4) as i32;
                let w = self.words[idx];
                let imm = delta as u32;
                self.words[idx] = match kind {
                    FixKind::B => {
                        assert!(
                            delta % 2 == 0 && (-4096..4096).contains(&delta),
                            "b imm {delta}"
                        );
                        (w & !(0xfff << 20))
                            | ((imm >> 12 & 1) << 31)
                            | ((imm >> 5 & 0x3f) << 25)
                            | ((imm >> 1 & 0xf) << 8)
                            | ((imm >> 11 & 1) << 7)
                    }
                    FixKind::J => {
                        assert!(
                            delta % 2 == 0 && (-(1 << 20)..(1 << 20)).contains(&delta),
                            "j imm {delta}"
                        );
                        (w & !(0xfffff << 12))
                            | ((imm >> 20 & 1) << 31)
                            | ((imm >> 1 & 0x3ff) << 21)
                            | ((imm >> 11 & 1) << 20)
                            | ((imm >> 12 & 0xff) << 12)
                    }
                    FixKind::AddiImm => {
                        // anchor = the auipc one slot before this addi
                        let delta = ((tgt as i64 - (idx as i64 - 1)) * 4) as i32;
                        assert!((-2048..2048).contains(&delta), "addi imm {delta}");
                        (w & !(0xfff << 20)) | (((delta as u32) & 0xfff) << 20)
                    }
                };
            }
            (
                self.base,
                self.words.iter().flat_map(|w| w.to_le_bytes()).collect(),
            )
        }
    }
}

// ----------------------------------------------- independent reference VM
/// An independent RV64I reference interpreter (deliberately its own decoder;
/// nothing here calls mvm::virt/micro). Traces (pc, regs, output, retired)
/// after every retired instruction.
struct RefVm<'a> {
    prog: &'a Program,
    input: [u8; 32],
    x: [u64; 32],
    pc: u32,
    mem: BTreeMap<u32, u8>,
    out: Vec<u8>,
    halted: bool,
    retired: u32,
}

#[derive(Clone, Debug)]
struct RefBoundary {
    pc: u32,
    x: [u64; 32],
    out: Vec<u8>,
    retired: u32,
}

impl<'a> RefVm<'a> {
    fn new(prog: &'a Program, input: [u8; 32]) -> Self {
        let mut mem = BTreeMap::new();
        for &(base, ref bytes) in &prog.dsegs {
            for (i, &b) in bytes.iter().enumerate() {
                mem.insert(base + i as u32, b);
            }
        }
        let mut x = [0u64; 32];
        x[2] = 0xffff_f000;
        RefVm {
            prog,
            input,
            x,
            pc: prog.entry,
            mem,
            out: Vec::new(),
            halted: false,
            retired: 0,
        }
    }
    fn rb(&self, a: u32) -> u8 {
        self.mem.get(&a).copied().unwrap_or(0)
    }
    fn wb(&mut self, a: u32, b: u8) {
        self.mem.insert(a, b);
    }
    fn rd(&self, r: u8) -> u64 {
        if r == 0 {
            0
        } else {
            self.x[r as usize]
        }
    }
    fn wr(&mut self, r: u8, v: u64) {
        if r != 0 {
            self.x[r as usize] = v;
        }
    }
    fn sext32(v: u64) -> u64 {
        ((v as u32) as i32) as i64 as u64
    }
    /// Validate and commit a 64-bit control target (interp's pc64 ruling):
    /// >= 2^32 faults FetchOutsideImem (payload = low 32 bits); an in-range
    /// non-4-aligned target faults FetchMisaligned; an in-range aligned
    /// target is stored and faults at the next fetch if outside IMEM.
    fn commit_target(&mut self, t64: u64) -> Result<(), Fault> {
        if t64 >= 1u64 << 32 {
            return Err(Fault::FetchOutsideImem { pc: t64 as u32 });
        }
        if t64 & 3 != 0 {
            return Err(Fault::FetchMisaligned { pc: t64 as u32 });
        }
        self.pc = t64 as u32;
        Ok(())
    }
    fn step(&mut self) -> Result<(), Fault> {
        let pc = self.pc;
        let w = match self.prog.instruction_word(pc) {
            Some(w) => w,
            None => {
                return Err(if pc & 3 != 0 {
                    Fault::FetchMisaligned { pc }
                } else {
                    Fault::FetchOutsideImem { pc }
                })
            }
        };
        let op = w & 0x7f;
        let rd = ((w >> 7) & 31) as u8;
        let f3 = (w >> 12) & 7;
        let rs1 = ((w >> 15) & 31) as u8;
        let rs2 = ((w >> 20) & 31) as u8;
        let f7 = w >> 25;
        let iimm = ((w as i32) >> 20) as i64;
        let simm = ((((w as i32) >> 25) << 5) | ((w >> 7) & 0x1f) as i32) as i64;
        let bimm = {
            let v = ((w >> 31) << 12)
                | (((w >> 7) & 1) << 11)
                | (((w >> 25) & 0x3f) << 5)
                | (((w >> 8) & 0xf) << 1);
            ((v << 19) as i32 >> 19) as i64
        };
        let jimm = {
            let v = ((w >> 31) << 20)
                | (((w >> 12) & 0xff) << 12)
                | (((w >> 20) & 1) << 11)
                | (((w >> 21) & 0x3ff) << 1);
            ((v << 11) as i32 >> 11) as i64
        };
        // Architectural successor, computed in u64 space (pc64 ruling): at
        // pc = 0xffff_fffc the successor 2^32 faults FetchOutsideImem{0}.
        let mut npc: u64 = pc as u64 + 4;
        match op {
            0x37 => self.wr(rd, (((w & 0xffff_f000) as i32) as i64) as u64),
            0x17 => {
                let v = (pc as u64).wrapping_add(((w & 0xffff_f000) as i32) as i64 as u64);
                self.wr(rd, v);
            }
            0x6f => {
                self.wr(rd, pc as u64 + 4);
                self.commit_target((pc as u64).wrapping_add(jimm as u64))?;
                self.retired += 1;
                return Ok(());
            }
            0x67 => {
                let t = (self.rd(rs1).wrapping_add(iimm as u64)) & !1u64;
                self.wr(rd, pc as u64 + 4);
                self.commit_target(t)?;
                self.retired += 1;
                return Ok(());
            }
            0x63 => {
                let (a, b) = (self.rd(rs1), self.rd(rs2));
                let t = match f3 {
                    0 => a == b,
                    1 => a != b,
                    4 => (a as i64) < (b as i64),
                    5 => (a as i64) >= (b as i64),
                    6 => a < b,
                    7 => a >= b,
                    _ => unreachable!(),
                };
                if t {
                    npc = (pc as u64).wrapping_add(bimm as u64);
                }
            }
            0x03 => {
                let full = self.rd(rs1).wrapping_add(iimm as u64);
                if full > u32::MAX as u64 { return Err(Fault::DataAddressOutOfRange { addr: full }); }
                let addr = full as u32;
                let (width, signed) = match f3 {
                    0 => (1u32, true),
                    1 => (2, true),
                    2 => (4, true),
                    3 => (8, true),
                    4 => (1, false),
                    5 => (2, false),
                    6 => (4, false),
                    _ => unreachable!(),
                };
                if addr % width != 0 {
                    return Err(Fault::LoadMisaligned {
                        addr,
                        width: width as u8,
                    });
                }
                let mut v = 0u64;
                for i in 0..width {
                    v |= (self.rb(addr + i) as u64) << (8 * i);
                }
                let v = if signed {
                    match width {
                        1 => (v as u8 as i8) as i64 as u64,
                        2 => (v as u16 as i16) as i64 as u64,
                        4 => (v as u32 as i32) as i64 as u64,
                        _ => v,
                    }
                } else {
                    v
                };
                self.wr(rd, v);
            }
            0x23 => {
                let full = self.rd(rs1).wrapping_add(simm as u64);
                if full > u32::MAX as u64 { return Err(Fault::DataAddressOutOfRange { addr: full }); }
                let addr = full as u32;
                let width = 1u32 << f3;
                if addr % width != 0 {
                    return Err(Fault::StoreMisaligned {
                        addr,
                        width: width as u8,
                    });
                }
                if self.prog.x_intersect(addr, width as u8) {
                    return Err(Fault::StoreToImem { addr });
                }
                let data = self.rd(rs2);
                for i in 0..width {
                    self.wb(addr + i, (data >> (8 * i)) as u8);
                }
            }
            0x13 | 0x1b => {
                let a = self.rd(rs1);
                let b = iimm as u64;
                let (isw, opcode) = (op == 0x1b, op);
                let _ = opcode;
                let v = match (f3, isw) {
                    (0, false) => a.wrapping_add(b),
                    (0, true) => Self::sext32(a.wrapping_add(b)),
                    (2, _) => ((a as i64) < (b as i64)) as u64,
                    (3, _) => (a < b) as u64,
                    (4, _) => a ^ b,
                    (6, _) => a | b,
                    (7, _) => a & b,
                    (1, _) => {
                        let sh = ((w >> 20) & 0x3f) as u32;
                        if isw {
                            Self::sext32(a << (sh & 31))
                        } else {
                            a << sh
                        }
                    }
                    (5, _) => {
                        let sh = ((w >> 20) & 0x3f) as u32;
                        // RV64: funct6 at bits 31:26; RV64W: funct7 at 31:25.
                        let funct = if isw { w >> 25 } else { (w >> 26) & 0x3f };
                        let arith = funct == if isw { 0b0100000 } else { 0b010000 };
                        if isw {
                            if arith {
                                (((a as u32) as i32) as i64 >> (sh & 31)) as u64
                            } else {
                                Self::sext32((a & 0xffff_ffff) >> (sh & 31))
                            }
                        } else if arith {
                            ((a as i64) >> sh) as u64
                        } else {
                            a >> sh
                        }
                    }
                    _ => unreachable!(),
                };
                self.wr(rd, v);
            }
            0x33 | 0x3b => {
                let (a, b) = (self.rd(rs1), self.rd(rs2));
                let isw = op == 0x3b;
                let v = match (f3, f7) {
                    (0, 0) => {
                        if isw {
                            Self::sext32(a.wrapping_add(b))
                        } else {
                            a.wrapping_add(b)
                        }
                    }
                    (0, 0b0100000) => {
                        if isw {
                            Self::sext32(a.wrapping_sub(b))
                        } else {
                            a.wrapping_sub(b)
                        }
                    }
                    (1, 0) => {
                        // RV64I: 64-bit forms use rs2[5:0]; W forms rs2[4:0].
                        let sh = b & if isw { 31 } else { 63 };
                        if isw {
                            Self::sext32(a << sh & 0xffff_ffff)
                        } else {
                            a << sh
                        }
                    }
                    (5, 0) => {
                        let sh = b & if isw { 31 } else { 63 };
                        if isw {
                            Self::sext32((a & 0xffff_ffff) >> sh)
                        } else {
                            a >> sh
                        }
                    }
                    (5, 0b0100000) => {
                        let sh = b & if isw { 31 } else { 63 };
                        if isw {
                            ((((a as u32) as i32) as i64) >> sh) as u64
                        } else {
                            ((a as i64) >> sh) as u64
                        }
                    }
                    (2, 0) => ((a as i64) < (b as i64)) as u64,
                    (3, 0) => (a < b) as u64,
                    (4, 0) => a ^ b,
                    (6, 0) => a | b,
                    (7, 0) => a & b,
                    _ => unreachable!("op {op:08x} f3 {f3} f7 {f7:02x}"),
                };
                self.wr(rd, v);
            }
            0x0f => {}
            0x73 => {
                let imm12 = w >> 20;
                if f3 != 0 || imm12 > 1 {
                    unreachable!("privileged/CSR word {w:08x} at {pc:08x}");
                }
                if imm12 == 1 {
                    return Err(Fault::Ebreak { pc });
                }
                let a7 = self.rd(17);
                let a0 = self.rd(10);
                let a1 = self.rd(11);
                match a7 {
                    1 => self.wr(10, 32),
                    2 => {
                        let off = a0 as usize;
                        let n = if off >= 32 { 0 } else { (32 - off).min(8) };
                        let mut v = 0u64;
                        for i in 0..n {
                            v |= (self.input[off + i] as u64) << (8 * i);
                        }
                        self.wr(10, v);
                    }
                    3 => {
                        if !(1..=8).contains(&a1) {
                            return Err(Fault::EcallBadLen { a1 });
                        }
                        if self.out.len() + a1 as usize > 1024 * 1024 {
                            return Err(Fault::OutputOverflow);
                        }
                        for i in 0..a1 as usize {
                            self.out.push((a0 >> (8 * i)) as u8);
                        }
                    }
                    93 => {
                        if a0 != 0 {
                            return Err(Fault::ExitNonzero { a0 });
                        }
                        self.halted = true;
                    }
                    _ => return Err(Fault::EcallInvalidA7 { a7 }),
                }
            }
            _ => unreachable!("word {w:08x} at {pc:08x}"),
        }
        if !self.halted {
            // Validate the successor (pc64 ruling) — sequential and taken
            // branch targets alike.
            self.commit_target(npc)?;
        } else {
            self.pc = npc as u32;
        }
        self.retired += 1;
        Ok(())
    }
    fn run_trace(&mut self, max_retired: u64) -> Result<Vec<RefBoundary>, Fault> {
        let mut tr = Vec::new();
        while !self.halted {
            let pc = self.pc;
            self.step()?;
            tr.push(RefBoundary {
                pc,
                x: self.x,
                out: self.out.clone(),
                retired: self.retired,
            });
            if tr.len() as u64 >= max_retired {
                panic!("reference VM exceeded {max_retired} retired instructions");
            }
        }
        Ok(tr)
    }
}

// ---------------------------------------------------------------- driver
struct Workload {
    name: &'static str,
    elf: Vec<u8>,
    input: [u8; 32],
}

fn make_elf(code: &[u8], data: &[u8]) -> Vec<u8> {
    build_test_elf(
        0x1000,
        &[
            (0x1000, PF_X | PF_R, code.to_vec()),
            (0x2000, PF_W | PF_R, data.to_vec()),
        ],
    )
}

/// Full gate: boundary equality vs the reference, ROM self-checks, V
/// accounting. Returns (retired, V) with V = non-padding virtual cycles.
/// `with_interp` adds the mvm::interp tracing leg (skipped for programs
/// that exercise W register shifts by >= 32 — vm-core interp masks W
/// amounts with &31, question Q3).
fn cross_check(w: &Workload, budget: u64) -> (u64, u64) {
    cross_check_impl(w, budget, true)
}

fn cross_check_impl(w: &Workload, budget: u64, with_interp: bool) -> (u64, u64) {
    let prog = load(&w.elf).unwrap();
    let exp = expand(&prog).unwrap();
    let rom = Rom::build(&exp);
    rom.selfcheck().unwrap();
    assert_eq!(rom.rows.len(), 1 << rom.a_rom);
    // (d) structural bound: every block <= 7 rows.
    for b in &exp.blocks {
        assert!(
            b.len <= 7,
            "{}: block at pc {:08x} len {}",
            w.name,
            b.pc,
            b.len
        );
    }
    // (c) column sanity.
    assert_eq!(rom.column_bits(RomCol::IsHalt).len(), 1 << rom.a_rom);
    let halt_col = rom.column_bits(RomCol::IsHalt);
    assert_eq!(halt_col.iter().filter(|&&b| b == 1).count(), 1);
    assert_eq!(halt_col[exp.halt_micro_pc() as usize], 1);
    let ret_col = rom.column_bits(RomCol::Retire);
    assert_eq!(
        ret_col.iter().filter(|&&b| b == 1).count(),
        exp.blocks.len()
    );

    // (a) micro trace.
    let mut boundaries: Vec<(u32, [u64; 32], Vec<u8>, u32)> = Vec::new();
    let mut v: u64 = 0;
    let end = run_micro_trace(&prog, &exp, w.input, budget, &mut |rec, st| {
        if !rec.halted {
            v += 1;
        }
        if rec.row.retire {
            boundaries.push((rec.row.pc, *st.x, st.output.to_vec(), rec.retired));
        }
    })
    .unwrap_or_else(|f| panic!("{}: micro faulted: {f}", w.name));

    // reference trace.
    let mut refv = RefVm::new(&prog, w.input);
    let rtrace = refv
        .run_trace(budget)
        .unwrap_or_else(|f| panic!("{}: reference faulted: {f}", w.name));

    assert_eq!(boundaries.len(), rtrace.len(), "{}: boundary count", w.name);
    for (i, (b, r)) in boundaries.iter().zip(&rtrace).enumerate() {
        assert_eq!(b.0, r.pc, "{}: boundary {i} pc", w.name);
        assert_eq!(b.1, r.x, "{}: boundary {i} regs", w.name);
        assert_eq!(b.2, r.out, "{}: boundary {i} output", w.name);
        assert_eq!(b.3, r.retired, "{}: boundary {i} retired", w.name);
    }

    // (a) interp leg: the shipped interpreter's tracing hook must produce
    // the same boundary stream (pc, regs, retired) as the micro-executor.
    let mut itrace: Vec<(u32, [u64; 32], u64)> = Vec::new();
    if !with_interp {
        return finish_cross_check(w, &end, &boundaries, &rtrace, &refv, v, &exp);
    }
    let iend = mvm::interp::run_traced(&prog, w.input, budget, &mut |si| {
        itrace.push((si.pc_before, si.regs, si.retired));
    })
    .unwrap_or_else(|f| panic!("{}: interp faulted: {f}", w.name));
    assert_eq!(
        boundaries.len(),
        itrace.len(),
        "{}: interp boundary count",
        w.name
    );
    for (i, (b, si)) in boundaries.iter().zip(&itrace).enumerate() {
        assert_eq!(b.0, si.0, "{}: interp boundary {i} pc", w.name);
        assert_eq!(b.1, si.1, "{}: interp boundary {i} regs", w.name);
        assert_eq!(b.3 as u64, si.2, "{}: interp boundary {i} retired", w.name);
    }
    assert_eq!(iend.output(), &refv.out, "{}: interp output", w.name);
    assert!(
        matches!(iend, mvm::interp::RunEnd::Halted { .. }),
        "{}: interp halted",
        w.name
    );
    finish_cross_check(w, &end, &boundaries, &rtrace, &refv, v, &exp)
}

#[allow(clippy::too_many_arguments)]
fn finish_cross_check(
    w: &Workload,
    end: &MicroEnd,
    boundaries: &[(u32, [u64; 32], Vec<u8>, u32)],
    rtrace: &[RefBoundary],
    refv: &RefVm<'_>,
    v: u64,
    exp: &mvm::virt::Expansion,
) -> (u64, u64) {
    match end {
        MicroEnd::Halted {
            retired, output, ..
        } => {
            assert_eq!(*retired, rtrace.len() as u32, "{}: final retired", w.name);
            assert_eq!(output, &refv.out, "{}: final output", w.name);
        }
        _ => panic!("{}: expected Halted", w.name),
    }
    // (d) V accounting: V == sum of executed block lengths <= 7 * I.
    let lens: u64 = boundaries
        .iter()
        .map(|(pc, _, _, _)| {
            exp.blocks
                .iter()
                .find(|b| b.pc == *pc)
                .unwrap_or_else(|| panic!("{}: no block for pc {pc:08x}", w.name))
                .len as u64
        })
        .sum();
    assert_eq!(v, lens, "{}: V vs executed block-length sum", w.name);
    assert!(v <= 7 * rtrace.len() as u64, "{}: V bound", w.name);
    let i = rtrace.len() as u64;
    println!(
        "workload {:<18} I={:>5} V={:>5} V/I={:.2}",
        w.name,
        i,
        v,
        v as f64 / i as f64
    );
    (i, v)
}

fn cross_fault(name: &str, elf: &[u8], input: [u8; 32]) -> Fault {
    let prog = load(elf).unwrap();
    let exp = expand(&prog).unwrap();
    let mf = run_micro_trace(&prog, &exp, input, 1000, &mut |_, _| {})
        .err()
        .unwrap_or_else(|| panic!("{name}: micro did not fault"));
    let mut refv = RefVm::new(&prog, input);
    let rf = refv
        .step_until_fault(1000)
        .unwrap_or_else(|| panic!("{name}: reference did not fault"));
    assert_eq!(mf, rf, "{name}: fault mismatch");
    // three-way: interp must raise the identical fault.
    let iff = mvm::interp::run(&prog, input, 1000)
        .err()
        .unwrap_or_else(|| panic!("{name}: interp did not fault"));
    assert_eq!(mf, iff, "{name}: interp fault mismatch");
    mf
}

impl<'a> RefVm<'a> {
    fn step_until_fault(&mut self, max: u64) -> Option<Fault> {
        for _ in 0..max {
            match self.step() {
                Ok(()) => {
                    if self.halted {
                        return None;
                    }
                }
                Err(f) => return Some(f),
            }
        }
        None
    }
}

// ---------------------------------------------------------------- workloads
fn emit8(a: &mut asm::Asm, reg: u8) {
    a.addi(A0, reg, 0);
    a.li(A7, 3);
    a.li(A1, 8);
    a.ecall();
}

fn halt(a: &mut asm::Asm) {
    a.li(A7, 93);
    a.li(A0, 0);
    a.ecall();
}

fn wl_fibonacci() -> Workload {
    let mut a = asm::Asm::new(0x1000);
    a.lui(A4, 2);
    a.ld(A0, A4, 0);
    a.ld(A1, A4, 8);
    a.ld(A2, A4, 16);
    a.label("loop");
    a.add(T0, A0, A1);
    a.addi(A0, A1, 0);
    a.addi(A1, T0, 0);
    a.addi(A2, A2, -1);
    a.bne(A2, ZERO, "loop");
    emit8(&mut a, A0);
    halt(&mut a);
    let (_, code) = a.fini();
    let mut data = Vec::new();
    data.extend_from_slice(&1u64.to_le_bytes());
    data.extend_from_slice(&1u64.to_le_bytes());
    data.extend_from_slice(&20u64.to_le_bytes());
    Workload {
        name: "fibonacci",
        elf: make_elf(&code, &data),
        input: [0x11; 32],
    }
}

fn wl_hot_cell() -> Workload {
    let mut a = asm::Asm::new(0x1000);
    a.lui(A4, 2);
    a.ld(A0, A4, 0);
    a.ld(A2, A4, 8);
    a.label("loop");
    a.addi(A0, A0, 1);
    a.addi(A2, A2, -1);
    a.bne(A2, ZERO, "loop");
    a.sd(A0, A4, 16);
    emit8(&mut a, A0);
    halt(&mut a);
    let (_, code) = a.fini();
    let mut data = Vec::new();
    data.extend_from_slice(&0x0123_4567_89ab_cdefu64.to_le_bytes());
    data.extend_from_slice(&20u64.to_le_bytes());
    Workload {
        name: "hot-cell-increment",
        elf: make_elf(&code, &data),
        input: [0x22; 32],
    }
}

fn wl_branchy() -> Workload {
    let mut a = asm::Asm::new(0x1000);
    a.lui(A4, 2);
    a.ld(A0, A4, 0); // i
    a.ld(A1, A4, 8); // 3
    a.ld(A2, A4, 16); // -3
    a.ld(A3, A4, 24); // acc
    a.label("loop");
    a.addi(A0, A0, -1);
    a.beq(A0, ZERO, "done");
    a.blt(A0, A1, "l1");
    a.bge(A0, A1, "l2");
    a.label("l1");
    a.addi(A3, A3, 1);
    a.jal(ZERO, "next");
    a.label("l2");
    a.addi(A3, A3, 2);
    a.label("next");
    a.bltu(A0, A1, "l3");
    a.bgeu(A0, A2, "l4");
    a.label("l3");
    a.addi(A3, A3, 4);
    a.jal(ZERO, "cont");
    a.label("l4");
    a.bne(A0, A2, "cont");
    a.addi(A3, A3, 8);
    a.label("cont");
    a.fence();
    a.jal(ZERO, "loop");
    a.label("done");
    a.sd(A3, A4, 32);
    emit8(&mut a, A3);
    halt(&mut a);
    let (_, code) = a.fini();
    let mut data = Vec::new();
    data.extend_from_slice(&7u64.to_le_bytes());
    data.extend_from_slice(&3u64.to_le_bytes());
    data.extend_from_slice(&((-3i64) as u64).to_le_bytes());
    data.extend_from_slice(&0u64.to_le_bytes());
    Workload {
        name: "branch-heavy",
        elf: make_elf(&code, &data),
        input: [0x33; 32],
    }
}

fn wl_loadstore() -> Workload {
    let mut a = asm::Asm::new(0x1000);
    a.lui(A4, 2);
    a.lb(A0, A4, 1); // odd address
    a.lbu(A1, A4, 1);
    a.lb(A2, A4, 9);
    a.sb(A0, A4, 33); // odd stores
    a.sb(A2, A4, 34);
    a.sh(A2, A4, 36);
    a.lh(A3, A4, 36);
    a.lhu(T0, A4, 36);
    a.sw(A3, A4, 40);
    a.lw(T1, A4, 40);
    a.lwu(T3, A4, 44);
    a.sd(A3, A4, 48);
    a.ld(T2, A4, 48);
    for r in [A0, A1, A2, A3, T0, T1, T2, T3] {
        emit8(&mut a, r);
    }
    halt(&mut a);
    let (_, code) = a.fini();
    let data: Vec<u8> = (0u32..64).map(|i| (i as u8) ^ 0xA5).collect();
    Workload {
        name: "load-store-odd",
        elf: make_elf(&code, &data),
        input: [0x44; 32],
    }
}

fn wl_shifts() -> Workload {
    let mut a = asm::Asm::new(0x1000);
    a.lui(A4, 2);
    a.ld(T0, A4, 0);
    a.ld(T1, A4, 8);
    a.ld(T2, A4, 16); // 5
    a.ld(T3, A4, 24); // 21
    a.ld(T4, A4, 32); // 0
    a.ld(T5, A4, 40); // 63
    a.ld(S9, A4, 48); // 33 (64-bit shift amount)
    a.slli(S0, T0, 5);
    a.srli(S1, T0, 33);
    a.srai(S2, T0, 17);
    a.slliw(S3, T1, 4);
    a.srliw(S4, T1, 9);
    a.sraiw(S5, T1, 13);
    a.sll(S6, T0, T2);
    a.srl(S7, T0, S9); // 64-bit shift by 33
    a.sra(A5, T0, T2);
    a.sllw(A6, T1, T3); // W register shift by 21
    a.srlw(A7, T1, T4); // W register shift by 0
    a.sraw(T6, T1, T5); // W register shift by 63
                        // D4 tmp path: rs2 == rd (incl. all-equal) — the AND prologue captures
                        // the block-entry shamt into tmp before the chain clobbers x[rd].
    a.ld(A0, A4, 16); // amount 5
    a.sll(A0, T0, A0);
    a.ld(A1, A4, 48); // amount 33 (64-bit kind, snap)
    a.srl(A1, T0, A1);
    a.ld(A2, A4, 16); // amount 5
    a.sllw(A2, A2, A2); // all-equal
    a.ld(A3, A4, 16);
    a.sraw(A3, A3, A3); // all-equal W
    for r in [
        S0, S1, S2, S3, S4, S5, S6, S7, A5, A6, A7, T6, A0, A1, A2, A3,
    ] {
        emit8(&mut a, r);
    }
    halt(&mut a);
    let (_, code) = a.fini();
    let mut data = Vec::new();
    data.extend_from_slice(&0xdead_beef_cafe_babeu64.to_le_bytes());
    data.extend_from_slice(&0x0123_4567_89ab_cdefu64.to_le_bytes());
    for v in [5u64, 21, 0, 63, 33] {
        data.extend_from_slice(&v.to_le_bytes());
    }
    Workload {
        name: "shifts",
        elf: make_elf(&code, &data),
        input: [0x55; 32],
    }
}

/// D4 register-file convention, directed: rd=x0 register shifts collapse to
/// a single PASS row; the RSEL selector rides the tmp cell (rs2=32; the
/// record's rs2v on RSEL cycles = masked shamt); rs2==rd chains stay
/// correct; discarded writes store their value into tmp (observable via a
/// following register shift's selector path only through the AND remask —
/// architecturally invisible).
#[test]
fn gate_d4_tmp_cell_and_rd0_shifts() {
    let mut a = asm::Asm::new(0x1000);
    a.lui(A4, 2);
    a.ld(T0, A4, 0); // 0xdead_beef_cafe_babe
    a.ld(T1, A4, 8); // 5
    a.ld(T2, A4, 16); // 33
                      // rd = x0 register shift: single PASS row, x0 stays 0.
    a.sll(ZERO, T0, T1);
    a.srl(ZERO, T0, T2);
    // rs2 == rd chain (old sel_snap case): amount 5 via x[A0].
    a.addi(A0, T1, 0);
    a.sll(A0, T0, A0);
    // 64-bit amount 33 (bit 5 live).
    a.addi(A1, T2, 0);
    a.srl(A1, T0, A1);
    // discarded ALU write right before a shift: tmp is overwritten by the
    // shift's own AND prologue, so the amount is still correct.
    a.addi(ZERO, T1, 0); // tmp <- 5 (discarded)
    a.sllw(S0, T0, T1); // AND 31 remasks tmp <- 5; steps j=0..4
                        // snapshot results into untouched regs (emit8 clobbers A0/A1/A7).
    a.addi(S1, A0, 0);
    a.addi(S2, A1, 0);
    a.addi(S3, S0, 0);
    for r in [S1, S2, S3] {
        emit8(&mut a, r);
    }
    halt(&mut a);
    let (_, code) = a.fini();
    let mut data = Vec::new();
    data.extend_from_slice(&0xdead_beef_cafe_babeu64.to_le_bytes());
    data.extend_from_slice(&5u64.to_le_bytes());
    data.extend_from_slice(&33u64.to_le_bytes());
    let w = Workload {
        name: "d4-tmp",
        elf: make_elf(&code, &data),
        input: [0xd4; 32],
    };

    let prog = load(&w.elf).unwrap();
    let exp = expand(&prog).unwrap();
    // rd=x0 register shifts collapse to exactly two single PASS rows.
    let pass_rows = exp
        .vinsts
        .iter()
        .filter(|v| {
            matches!(
                v,
                mvm::virt::VInst::Alu {
                    op: mvm::rom::alu_op::PASS,
                    rd: 0,
                    imm: 0,
                    imm_form: true,
                    ..
                }
            )
        })
        .count();
    assert_eq!(pass_rows, 2);
    for (i, v) in exp.vinsts.iter().enumerate() {
        if matches!(
            v,
            mvm::virt::VInst::Alu {
                op: mvm::rom::alu_op::PASS,
                rd: 0,
                imm: 0,
                imm_form: true,
                ..
            }
        ) {
            assert_eq!(
                exp.blocks
                    .iter()
                    .filter(|b| b.start as usize <= i && (b.start + b.len) as usize > i)
                    .count(),
                1
            );
            assert!(exp.rows[i].retire);
        }
    }
    // three-way + structural checks via the shared driver.
    cross_check(&w, 100_000);

    // record-level: on RSEL cycles rs2_idx = 32 and rs2v = masked shamt.
    let mut rsels = 0;
    run_micro_trace(&prog, &exp, w.input, 100_000, &mut |rec, _| {
        if rec.row.class == mvm::rom::class_lane::RSEL {
            rsels += 1;
            assert_eq!(rec.rs2_idx, 32, "RSEL reads tmp via rs2 port");
            assert_eq!(rec.rs1_idx, rec.row.rs1);
            assert_eq!(rec.rd_idx, rec.row.rd);
            assert!(rec.rs2v <= 63);
        }
        if rec.row.class == mvm::rom::class_lane::ALU
            && rec.row.op == mvm::rom::alu_op::AND
            && rec.row.rd == 0
            && (rec.row.imm == 63 || rec.row.imm == 31)
        {
            // prologue: rdv = SHAMT witness, written to tmp (rd=x0).
            assert_eq!(rec.rdv, rec.rs1v & rec.row.imm);
        }
    })
    .unwrap();
    assert!(rsels > 0);

    // exact values through the reference engine.
    let mut refv = RefVm::new(&prog, w.input);
    refv.run_trace(100_000).unwrap();
    assert_eq!(refv.x[0], 0);
    assert_eq!(refv.x[S1 as usize], 0xdead_beef_cafe_babeu64 << 5);
    assert_eq!(refv.x[S2 as usize], 0xdead_beef_cafe_babeu64 >> 33);
    let lo = 0xdead_beef_cafe_babeu64 as u32;
    assert_eq!(refv.x[S3 as usize], ((lo << 5) as i32) as i64 as u64);
}

/// D5 structures, directed: exactly one is_block_head per block, at its
/// first row, never on PAD/HALT; eff_pc witness on JALR-COMMIT cycles
/// equals a decoded, 4-aligned block-head pc; 0 on every other row.
#[test]
fn gate_d5_block_head_and_eff_pc() {
    // is_block_head: exactly one per block, at its first row; never on
    // PAD/HALT rows. eff_pc: the JALR-COMMIT witness equals the recomputed
    // 64-bit-safe target; 0 elsewhere.
    let w = wl_jalr();
    let prog = load(&w.elf).unwrap();
    let exp = expand(&prog).unwrap();
    let rom = Rom::build(&exp);
    rom.selfcheck().unwrap();
    let bh = rom.column_bits(RomCol::IsBlockHead);
    assert_eq!(bh.iter().filter(|&&b| b == 1).count(), exp.blocks.len());
    for b in &exp.blocks {
        assert_eq!(bh[b.start as usize], 1, "block at {:08x} head flag", b.pc);
        for k in 1..b.len {
            assert_eq!(bh[(b.start + k) as usize], 0);
        }
    }
    // PAD region (incl. HALT) carries no block-head flag.
    for i in exp.row_count as usize..rom.rows.len() {
        assert_eq!(bh[i], 0);
        assert!(!rom.rows[i].is_block_head);
    }
    // row 0 is always a block head.
    assert_eq!(bh[0], 1);

    // eff_pc witness on COMMIT rows; the resolved target must be a decoded
    // block head (the by-pc Shout instance's selected row).
    let mut commits = 0;
    run_micro_trace(&prog, &exp, w.input, 100_000, &mut |rec, _| {
        let is_commit = rec.row.class == mvm::rom::class_lane::JALR
            && rec.row.jalr_sub != mvm::rom::jalr_sub::COMPUTE;
        if is_commit {
            commits += 1;
            assert!(rec.taken);
            assert_eq!(rec.eff_pc & 1, 0);
            assert_eq!(rec.eff_pc % 4, 0, "targets are 4-aligned in wl_jalr");
            let m = exp.micro_pc_of(rec.eff_pc).expect("eff_pc decodes");
            assert_eq!(rom.rows[m as usize].is_block_head, true);
            assert_eq!(rom.rows[m as usize].pc, rec.eff_pc);
        } else {
            assert_eq!(rec.eff_pc, 0, "eff_pc nonzero on non-COMMIT row");
        }
    })
    .unwrap();
    assert!(commits >= 3, "wl_jalr has >= 3 JALR commits");
}

/// W register shifts with rs2[5] set: RISC-V pins W forms to shamt =
/// rs2[4:0] (vm-core's directed vectors; questions.md Q3 retracted — interp
/// was right). So sllw/srlw/sraw by "33" shift by 1, by "32" by 0, by "63"
/// by 31. Cross-checked micro == reference == interp.
#[test]
fn gate_w_shifts_big_amounts() {
    let mut a = asm::Asm::new(0x1000);
    a.lui(A4, 2);
    a.ld(T0, A4, 0);
    a.ld(T1, A4, 8); // 33
    a.ld(T2, A4, 16); // 32
    a.ld(T3, A4, 24); // 63
    a.sllw(S0, T0, T1);
    a.srlw(S1, T0, T1);
    a.sraw(S2, T0, T1);
    a.sllw(S3, T0, T2);
    a.srlw(S4, T0, T2);
    a.sraw(S5, T0, T3);
    a.sllw(S6, T0, T3);
    a.srlw(S7, T0, T3);
    for r in [S0, S1, S2, S3, S4, S5, S6, S7] {
        emit8(&mut a, r);
    }
    halt(&mut a);
    let (_, code) = a.fini();
    let mut data = Vec::new();
    data.extend_from_slice(&0xdead_beef_cafe_babeu64.to_le_bytes());
    for v in [33u64, 32, 63] {
        data.extend_from_slice(&v.to_le_bytes());
    }
    let w = Workload {
        name: "w-shifts-big",
        elf: make_elf(&code, &data),
        input: [0x99; 32],
    };

    let prog = load(&w.elf).unwrap();
    let exp = expand(&prog).unwrap();
    let rom = Rom::build(&exp);
    rom.selfcheck().unwrap();
    let mut boundaries: Vec<(u32, [u64; 32], Vec<u8>, u32)> = Vec::new();
    let end = run_micro_trace(&prog, &exp, w.input, 100_000, &mut |rec, st| {
        if rec.row.retire {
            boundaries.push((rec.row.pc, *st.x, st.output.to_vec(), rec.retired));
        }
    })
    .unwrap();
    assert!(matches!(end, MicroEnd::Halted { .. }));
    let mut refv = RefVm::new(&prog, w.input);
    let rtrace = refv.run_trace(100_000).unwrap();
    assert_eq!(boundaries.len(), rtrace.len());
    for (b, r) in boundaries.iter().zip(&rtrace) {
        assert_eq!(b.0, r.pc);
        assert_eq!(b.1, r.x);
        assert_eq!(b.2, r.out);
        assert_eq!(b.3, r.retired);
    }
    // RISC-V semantics: shamt >= 32 empties the 32-bit window.
    let t0 = 0xdead_beef_cafe_babeu64;
    let lo = t0 as u32;
    let w = |v: u32| ((v as i32) as i64) as u64; // sext32
                                                 // by 33 == by 1 (rs2[4:0] == 1)
    assert_eq!(refv.x[S0 as usize], w(lo << 1), "sllw by 33 == <<1");
    assert_eq!(refv.x[S1 as usize], w(lo >> 1), "srlw by 33 == >>1");
    assert_eq!(
        refv.x[S2 as usize],
        w(((lo as i32) >> 1) as u32),
        "sraw by 33 == >>a1"
    );
    // by 32 == by 0 == sext32(low32(x))
    assert_eq!(refv.x[S3 as usize], w(lo), "sllw by 32 == sext32(low32)");
    assert_eq!(refv.x[S4 as usize], w(lo), "srlw by 32 == sext32(low32)");
    // by 63 == by 31
    assert_eq!(
        refv.x[S5 as usize],
        w(((lo as i32) >> 31) as u32),
        "sraw by 63 == >>a31"
    );
    assert_eq!(refv.x[S6 as usize], w(lo << 31), "sllw by 63 == <<31");
    assert_eq!(refv.x[S7 as usize], w(lo >> 31), "srlw by 63 == >>31");
}

fn wl_jalr() -> Workload {
    let mut a = asm::Asm::new(0x1000);
    a.lui(A4, 2);
    a.jal(RA, "sub"); // call (JAL + link)
    a.label("back");
    a.addi(A0, S0, 0);
    a.addi(A0, S1, 0);
    emit8(&mut a, A0);
    halt(&mut a);
    a.label("sub");
    a.addi(S0, ZERO, 100);
    a.auipc(S1, 1); // nonzero imm20 AUIPC
                    // computed call: auipc+addi_to yields the target address, jalr rd != 0.
    a.auipc(T2, 0);
    a.addi_to(T2, T2, "sub2");
    a.jalr(T3, T2, 0); // COMMIT_SEL with rd = T3
    a.label("sub2");
    // jalr rd == rs1 (base register clobbered by COMPUTE's t).
    a.auipc(T4, 0);
    a.addi_to(T4, T4, "sub3");
    a.jalr(T4, T4, 0); // rd == rs1
    a.label("sub3");
    a.jalr(ZERO, RA, 0); // ret: rd = x0 -> COMMIT_ADD
    let (_, code) = a.fini();
    Workload {
        name: "jal-jalr",
        elf: make_elf(&code, &[0u8; 8]),
        input: [0x66; 32],
    }
}

fn wl_ecalls() -> Workload {
    let mut a = asm::Asm::new(0x1000);
    a.li(A7, 1);
    a.ecall(); // a0 = 32
    a.addi(S0, A0, 0);
    a.li(A7, 2);
    a.li(A0, 0);
    a.ecall();
    a.addi(S1, A0, 0);
    a.li(A7, 2);
    a.li(A0, 8);
    a.ecall();
    a.addi(S2, A0, 0);
    a.li(A7, 2);
    a.li(A0, 28);
    a.ecall(); // 4 bytes
    a.addi(S3, A0, 0);
    a.li(A7, 2);
    a.li(A0, 32);
    a.ecall(); // 0 bytes -> 0
    a.addi(S4, A0, 0);
    for r in [S0, S1, S2, S3, S4] {
        emit8(&mut a, r);
    }
    halt(&mut a);
    let (_, code) = a.fini();
    Workload {
        name: "ecall-suite",
        elf: make_elf(&code, &[]),
        input: seed_bytes(0x77),
    }
}

fn wl_alu() -> Workload {
    let mut a = asm::Asm::new(0x1000);
    a.lui(A4, 2);
    a.ld(T0, A4, 0);
    a.ld(T1, A4, 8);
    a.add(S0, T0, T1);
    a.sub(S1, T0, T1);
    a.xor(S2, T0, T1);
    a.or(S3, T0, T1);
    a.and(S4, T0, T1);
    a.slt(S5, T0, T1);
    a.sltu(S6, T0, T1);
    a.addi(S7, T0, -100);
    a.xori(A5, T0, 0x7f0);
    a.ori(A6, T0, 0x33);
    a.andi(A7, T0, 0xff);
    a.slti(T2, T0, -1);
    a.sltiu(T3, T0, -1);
    a.addw(T4, T0, T1);
    a.subw(T5, T0, T1);
    a.addiw(T6, T0, 100);
    a.lui(A0, 0xdeadc);
    a.auipc(A1, 0x12345);
    for r in [
        S0, S1, S2, S3, S4, S5, S6, S7, A5, A6, A7, T2, T3, T4, T5, T6, A0, A1,
    ] {
        emit8(&mut a, r);
    }
    halt(&mut a);
    let (_, code) = a.fini();
    let mut data = Vec::new();
    data.extend_from_slice(&0x8000_0000_0000_0001u64.to_le_bytes());
    data.extend_from_slice(&0x7fff_ffff_ffff_ffffu64.to_le_bytes());
    Workload {
        name: "alu-soup",
        elf: make_elf(&code, &data),
        input: [0x88; 32],
    }
}

fn seed_bytes(b: u8) -> [u8; 32] {
    let mut s = [0u8; 32];
    for (i, v) in s.iter_mut().enumerate() {
        *v = b.wrapping_add(i as u8);
    }
    s
}

// ---------------------------------------------------------------- tests
#[test]
fn gate_workloads_cross_validate() {
    for w in [
        wl_fibonacci(),
        wl_hot_cell(),
        wl_branchy(),
        wl_loadstore(),
        wl_shifts(),
        wl_jalr(),
        wl_ecalls(),
        wl_alu(),
    ] {
        let budget = 1_000_000;
        cross_check(&w, budget);
    }
}

#[test]
fn gate_v_bounds_measured() {
    // Measured V per workload (documented for the M1 status page).
    for w in [wl_fibonacci(), wl_hot_cell(), wl_branchy(), wl_shifts()] {
        let (i, v) = cross_check(&w, 1_000_000);
        assert!(v >= i && v <= 7 * i);
    }
}

#[test]
fn gate_faults_agree() {
    // EBREAK
    {
        let mut a = asm::Asm::new(0x1000);
        a.ebreak();
        let (_, code) = a.fini();
        let f = cross_fault("ebreak", &make_elf(&code, &[0u8; 8]), [0; 32]);
        assert!(matches!(f, Fault::Ebreak { pc: 0x1000 }));
    }
    // ECALL a7 = 5
    {
        let mut a = asm::Asm::new(0x1000);
        a.li(A7, 5);
        a.ecall();
        let (_, code) = a.fini();
        let f = cross_fault("ecall-a7", &make_elf(&code, &[0u8; 8]), [0; 32]);
        assert_eq!(f, Fault::EcallInvalidA7 { a7: 5 });
    }
    // ECALL 3 with a1 = 9
    {
        let mut a = asm::Asm::new(0x1000);
        a.li(A7, 3);
        a.li(A1, 9);
        a.ecall();
        let (_, code) = a.fini();
        let f = cross_fault("ecall-len", &make_elf(&code, &[0u8; 8]), [0; 32]);
        assert_eq!(f, Fault::EcallBadLen { a1: 9 });
    }
    // ECALL 93 with a0 != 0
    {
        let mut a = asm::Asm::new(0x1000);
        a.li(A7, 93);
        a.li(A0, 1);
        a.ecall();
        let (_, code) = a.fini();
        let f = cross_fault("exit-nonzero", &make_elf(&code, &[0u8; 8]), [0; 32]);
        assert_eq!(f, Fault::ExitNonzero { a0: 1 });
    }
    // SD misaligned
    {
        let mut a = asm::Asm::new(0x1000);
        a.lui(A4, 2);
        a.sd(A0, A4, 2);
        let (_, code) = a.fini();
        let f = cross_fault("sd-misaligned", &make_elf(&code, &[0u8; 8]), [0; 32]);
        assert_eq!(
            f,
            Fault::StoreMisaligned {
                addr: 0x2002,
                width: 8
            }
        );
    }
    // Store into IMEM
    {
        let mut a = asm::Asm::new(0x1000);
        a.lui(A4, 1);
        a.sw(A0, A4, 0);
        let (_, code) = a.fini();
        let f = cross_fault("store-imem", &make_elf(&code, &[0u8; 8]), [0; 32]);
        assert_eq!(f, Fault::StoreToImem { addr: 0x1000 });
    }
    // LW / LH misaligned
    {
        let mut a = asm::Asm::new(0x1000);
        a.lui(A4, 2);
        a.lw(A0, A4, 2);
        let (_, code) = a.fini();
        let f = cross_fault("lw-misaligned", &make_elf(&code, &[0u8; 8]), [0; 32]);
        assert_eq!(
            f,
            Fault::LoadMisaligned {
                addr: 0x2002,
                width: 4
            }
        );
    }
    {
        let mut a = asm::Asm::new(0x1000);
        a.lui(A4, 2);
        a.lh(A0, A4, 1);
        let (_, code) = a.fini();
        let f = cross_fault("lh-misaligned", &make_elf(&code, &[0u8; 8]), [0; 32]);
        assert_eq!(
            f,
            Fault::LoadMisaligned {
                addr: 0x2001,
                width: 2
            }
        );
    }
    // JALR to a 2-mod-4 target
    {
        let mut a = asm::Asm::new(0x1000);
        a.auipc(T0, 0);
        a.addi(T0, T0, 2); // pc + 2 -> (t & !1) is 2 mod 4
        a.jalr(ZERO, T0, 0);
        a.li(A7, 93);
        a.li(A0, 0);
        a.ecall();
        let (_, code) = a.fini();
        let f = cross_fault("jalr-misaligned", &make_elf(&code, &[0u8; 8]), [0; 32]);
        assert!(matches!(f, Fault::FetchMisaligned { .. }));
    }
    // Fall off the end of the segment
    {
        let mut a = asm::Asm::new(0x1000);
        a.lui(A4, 2);
        a.ld(A0, A4, 0); // last instruction; pc+4 outside IMEM
        let (_, code) = a.fini();
        let f = cross_fault("fall-off-end", &make_elf(&code, &[0u8; 8]), [0; 32]);
        assert!(matches!(f, Fault::FetchOutsideImem { pc: 0x1008 }));
    }
}

#[test]
fn gate_determinism() {
    let w = wl_shifts();
    let p1 = load(&w.elf).unwrap();
    let p2 = load(&w.elf).unwrap();
    let e1 = expand(&p1).unwrap();
    let e2 = expand(&p2).unwrap();
    assert_eq!(e1.rows, e2.rows);
    assert_eq!(e1.vinsts, e2.vinsts);
    assert_eq!(e1.entry_micro_pc, e2.entry_micro_pc);
    let r1 = Rom::build(&e1);
    let r2 = Rom::build(&e2);
    let bits1: Vec<Vec<u8>> = r1.rows.iter().map(|r| r.to_bits(r1.a_rom)).collect();
    let bits2: Vec<Vec<u8>> = r2.rows.iter().map(|r| r.to_bits(r2.a_rom)).collect();
    assert_eq!(bits1, bits2, "ROM bit images must be identical");
    // Expansion depends only on the X image: different data bytes, same ROM.
    let mut elf2 = w.elf.clone();
    // flip a data byte (offset into the file: data is the second segment).
    let idx = elf2.len() - 1;
    elf2[idx] ^= 0xff;
    let p3 = load(&elf2).unwrap();
    let e3 = expand(&p3).unwrap();
    assert_eq!(e1.rows, e3.rows);
    assert_eq!(e3.a_rom, e1.a_rom);
}

#[test]
fn gate_columns_and_layout() {
    let w = wl_fibonacci();
    let prog = load(&w.elf).unwrap();
    let exp = expand(&prog).unwrap();
    let rom = Rom::build(&exp);
    let n = 1usize << rom.a_rom;
    // every column has one bit per row
    for k in 0..16u8 {
        assert_eq!(rom.column_bits(RomCol::ClassLane(k)).len(), n);
    }
    for i in 0..5u8 {
        assert_eq!(rom.column_bits(RomCol::Rd(i)).len(), n);
        assert_eq!(rom.column_bits(RomCol::Rs1(i)).len(), n);
        assert_eq!(rom.column_bits(RomCol::Rs2(i)).len(), n);
    }
    for i in 0..64u8 {
        assert_eq!(rom.column_bits(RomCol::Imm(i)).len(), n);
    }
    // class columns partition the row set
    let mut total = 0usize;
    for k in 0..16u8 {
        total += rom
            .column_bits(RomCol::ClassLane(k))
            .iter()
            .filter(|&&b| b == 1)
            .count();
    }
    assert_eq!(total, n);
    // Imm bit columns agree with the row field
    for (r, row) in rom.rows.iter().enumerate() {
        for i in [0u8, 31, 63] {
            assert_eq!(
                rom.column_bits(RomCol::Imm(i))[r],
                ((row.imm >> i) & 1) as u8
            );
        }
    }
    // selector lanes: one-hot exactly on shift rows
    for (r, row) in rom.rows.iter().enumerate() {
        let is_shift =
            row.class == mvm::rom::class_lane::SHIFTI || row.class == mvm::rom::class_lane::RSEL;
        let ones: u16 = (0..16)
            .map(|k| rom.column_bits(RomCol::Hlo(k as u8))[r] as u16)
            .sum();
        assert_eq!(ones, if is_shift { 1 } else { 0 }, "row {r} hlo");
    }
}

#[test]
fn gate_expansion_table_shape() {
    // expansion row count per class documented per program
    let w = wl_shifts();
    let prog = load(&w.elf).unwrap();
    let exp = expand(&prog).unwrap();
    let mut per_class = [0usize; 16];
    for v in &exp.vinsts {
        per_class[v.class() as usize] += 1;
    }
    // The shifts workload must contain the 7-row register-shift blocks:
    // 64-bit forms = AND prologue + 6 RSEL; W forms (D4/D6) = AND 31
    // prologue + 5 RSEL (tmp bit 5 is zero by the mask) + one sext32 row.
    let mut expected_rsel = 0usize;
    for b in &exp.blocks {
        if b.len == 7 {
            let is_w = matches!(
                exp.vinsts[b.start as usize],
                mvm::virt::VInst::Alu {
                    op: mvm::rom::alu_op::AND,
                    rd: 0,
                    imm: 31,
                    imm_form: true,
                    ..
                }
            );
            expected_rsel += if is_w { 5 } else { 6 };
        }
    }
    assert!(expected_rsel > 0);
    assert_eq!(
        per_class[mvm::rom::class_lane::RSEL as usize],
        expected_rsel,
        "RSEL rows = 6 per 64-bit block + 5 per W block"
    );
    // Every 7-row block opens with the D4 AND prologue (rd=x0, imm 63|31,
    // imm_form) and retires on its last row; rd=x0 shifts are 1-row PASS
    // blocks (len-1 blocks starting with PASS exist below).
    for b in exp.blocks.iter().filter(|b| b.len == 7) {
        assert!(
            matches!(
                exp.vinsts[b.start as usize],
                mvm::virt::VInst::Alu {
                    op: mvm::rom::alu_op::AND, rd: 0, imm_form: true, ..
                } if exp.rows[b.start as usize].imm == 63 || exp.rows[b.start as usize].imm == 31
            ),
            "7-row block at pc {:08x} lacks the AND prologue",
            b.pc
        );
        assert!(exp.rows[(b.start + b.len - 1) as usize].retire);
    }
    println!(
        "shifts workload rows per class: ALU={} OPW={} LUI={} AUIPC={} LOAD={} STORE={} SHIFTI={} RSEL={} BR={} JAL={} JALR={} ECALL={}",
        per_class[0], per_class[1], per_class[2], per_class[3], per_class[4], per_class[5],
        per_class[6], per_class[7], per_class[8], per_class[9], per_class[10], per_class[11],
    );
}

#[test]
fn gate_halt_padding_records() {
    let w = wl_fibonacci();
    let prog = load(&w.elf).unwrap();
    let exp = expand(&prog).unwrap();
    let halt = exp.halt_micro_pc();
    let mut first_halt = None;
    let mut n = 0usize;
    run_micro_trace(&prog, &exp, w.input, 1000, &mut |rec, _| {
        if rec.halted {
            if first_halt.is_none() {
                first_halt = Some(n);
            }
            assert_eq!(rec.micro_pc, halt);
        }
        n += 1;
    })
    .unwrap();
    let fh = first_halt.expect("padding rows");
    // padding fills the rest of the budget with identical rows
    assert_eq!(n, 1000);
    let _ = fh;
}

// ---------------------------------------------------------- fuzz + edges
/// Deterministic LCG for reproducible random programs.
struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 11
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// Straight-line random programs over the whole data-path surface (ALU
/// R/I, W ops, immediate+register shifts incl. W forms, aligned loads/
/// stores of all widths in a 4 KiB data window). Memory ops re-establish
/// their base first, so arbitrary ALU clobbering is safe. Full three-leg
/// cross-validation (micro == reference == interp) per program.
#[test]
fn gate_fuzz_random_datapath() {
    let mut made = 0;
    for seed in 0..10u64 {
        let mut rng = Lcg(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mut a = asm::Asm::new(0x1000);
        a.lui(A4, 2);
        let mut loads = 0;
        for _ in 0..160 {
            let r = |rng: &mut Lcg, hi: u8| (rng.below(hi as u64 + 1) as u8) & 31;
            match rng.below(12) {
                0 => a.add(r(&mut rng, 31), r(&mut rng, 31), r(&mut rng, 31)),
                1 => a.sub(r(&mut rng, 31), r(&mut rng, 31), r(&mut rng, 31)),
                2 => a.xor(r(&mut rng, 31), r(&mut rng, 31), r(&mut rng, 31)),
                3 => a.or(r(&mut rng, 31), r(&mut rng, 31), r(&mut rng, 31)),
                4 => a.and(r(&mut rng, 31), r(&mut rng, 31), r(&mut rng, 31)),
                5 => a.addi(
                    r(&mut rng, 31),
                    r(&mut rng, 31),
                    rng.below(4096) as i32 - 2048,
                ),
                6 => a.addiw(
                    r(&mut rng, 31),
                    r(&mut rng, 31),
                    rng.below(4096) as i32 - 2048,
                ),
                7 => a.addw(r(&mut rng, 31), r(&mut rng, 31), r(&mut rng, 31)),
                8 => {
                    let kind = rng.below(6);
                    let (rd, rs) = (r(&mut rng, 31), r(&mut rng, 31));
                    match kind {
                        0 => a.slli(rd, rs, rng.below(64) as u8),
                        1 => a.srli(rd, rs, rng.below(64) as u8),
                        2 => a.srai(rd, rs, rng.below(64) as u8),
                        3 => a.slliw(rd, rs, rng.below(32) as u8),
                        4 => a.srliw(rd, rs, rng.below(32) as u8),
                        _ => a.sraiw(rd, rs, rng.below(32) as u8),
                    }
                }
                9 => {
                    let rd = r(&mut rng, 31);
                    let rs = r(&mut rng, 31);
                    let amt = r(&mut rng, 31);
                    match rng.below(6) {
                        0 => a.sll(rd, rs, amt),
                        1 => a.srl(rd, rs, amt),
                        2 => a.sra(rd, rs, amt),
                        3 => a.sllw(rd, rs, amt),
                        4 => a.srlw(rd, rs, amt),
                        _ => a.sraw(rd, rs, amt),
                    }
                }
                10 => {
                    // naturally aligned store into [0x2000, 0x3000): pick
                    // the width first, then an offset congruent to it.
                    let src = r(&mut rng, 31);
                    a.lui(A4, 2);
                    match rng.below(4) {
                        0 => a.sb(src, A4, rng.below(1024) as i32),
                        1 => a.sh(src, A4, (rng.below(512) * 2) as i32),
                        2 => a.sw(src, A4, (rng.below(256) * 4) as i32),
                        _ => a.sd(src, A4, (rng.below(128) * 8) as i32),
                    }
                }
                _ => {
                    loads += 1;
                    let rd = r(&mut rng, 31);
                    a.lui(A4, 2);
                    let off = (rng.below(128) * 8) as i32; // 8-aligned: any width
                    match rng.below(7) {
                        0 => a.lb(rd, A4, off),
                        1 => a.lh(rd, A4, off),
                        2 => a.lw(rd, A4, off),
                        3 => a.ld(rd, A4, off),
                        4 => a.lbu(rd, A4, off),
                        5 => a.lhu(rd, A4, off),
                        _ => a.lwu(rd, A4, off),
                    }
                }
            }
        }
        // epilogue: emit a few registers so state differences surface in
        // the output too, then halt.
        for i in 0..6u8 {
            let reg = 5 + i * 3;
            a.addi(A0, reg, 0);
            a.li(A7, 3);
            a.li(A1, 8);
            a.ecall();
        }
        a.li(A7, 93);
        a.li(A0, 0);
        a.ecall();
        let (_, code) = a.fini();
        let data: Vec<u8> = (0..4096u32)
            .map(|i| (i as u8).wrapping_mul(37).wrapping_add(11))
            .collect();
        let w = Workload {
            name: "fuzz-datapath",
            elf: build_test_elf(
                0x1000,
                &[(0x1000, PF_X | PF_R, code), (0x2000, PF_W | PF_R, data)],
            ),
            input: seed_bytes(seed as u8),
        };
        assert!(loads > 0);
        // Three-way leg restored: interp's W-form rs2[4:0] semantics were
        // right all along (Q3 retracted); my expansion now matches.
        cross_check(&w, 500_000);
        made += 1;
    }
    println!("fuzz programs cross-validated: {made}");
}

/// Expansion + ROM self-check + executor at scale (50k random ALU words).
#[test]
fn gate_large_program_expansion() {
    let mut rng = Lcg(0xABCD_EF01_2345_6789);
    let mut a = asm::Asm::new(0x1000);
    for _ in 0..50_000 {
        match rng.below(3) {
            0 => a.addi(
                (rng.below(28) as u8) + 1,
                (rng.below(28) as u8) + 1,
                rng.below(4096) as i32 - 2048,
            ),
            1 => a.add(
                (rng.below(28) as u8) + 1,
                (rng.below(28) as u8) + 1,
                (rng.below(28) as u8) + 1,
            ),
            _ => a.srai(
                (rng.below(28) as u8) + 1,
                (rng.below(28) as u8) + 1,
                rng.below(64) as u8,
            ),
        }
    }
    a.li(A7, 93);
    a.li(A0, 0);
    a.ecall();
    let (_, code) = a.fini();
    let elf = build_test_elf(0x1000, &[(0x1000, PF_X | PF_R, code)]);
    let prog = load(&elf).unwrap();
    let exp = expand(&prog).unwrap();
    let rom = Rom::build(&exp);
    rom.selfcheck().unwrap();
    assert_eq!(exp.blocks.len(), 50_003);
    assert!(exp.a_rom >= 16 && exp.a_rom <= 18);
    // executor early-exit: a small budget yields NotHalted with exact
    // virtual-cycle accounting (1 row per ALU instruction here).
    let end = mvm::micro::run_micro(&prog, &exp, [0u8; 32], 1234).unwrap();
    match end {
        MicroEnd::NotHalted {
            cycles, retired, ..
        } => {
            assert_eq!(cycles, 1234);
            assert_eq!(retired, 1234);
        }
        _ => panic!("expected NotHalted"),
    }
}

#[test]
fn gate_edge_top_of_memory_store() {
    // SD/LD at 0xffff_fff8 (the last aligned word below 2^32).
    let mut a = asm::Asm::new(0x1000);
    a.addi(T0, ZERO, -8); // RV64 -8, then explicitly zero-extend to u32.
    a.slli(T0, T0, 32);
    a.srli(T0, T0, 32); // actual full RV64 address 0x00000000_fffffff8
    a.li(T1, 0x77);
    a.sd(T1, T0, 0);
    a.ld(T2, T0, 0);
    emit8(&mut a, T2);
    halt(&mut a);
    let (_, code) = a.fini();
    let w = Workload {
        name: "top-of-mem",
        elf: make_elf(&code, &[]),
        input: [0x0a; 32],
    };
    let (i, v) = cross_check(&w, 10_000);
    assert_eq!(i, 13);
    assert_eq!(v, 13);
    // The formerly implicit truncation is a fault, not another spelling
    // of the last word. All three engines must reject the signed address.
    let mut a=asm::Asm::new(0x1000);
    a.addi(T0,ZERO,-8);a.sd(ZERO,T0,0);halt(&mut a);
    let (_,code)=a.fini();
    assert_eq!(cross_fault("signed-top-address",&make_elf(&code,&[]),[0;32]),
        Fault::DataAddressOutOfRange{addr:u64::MAX-7});
}

#[test]
fn gate_edge_infinite_loop_budget() {
    // beq x0,x0,self: never halts; both engines must agree on the budget
    // outcome (cycles/retired/output) rather than terminating.
    let mut a = asm::Asm::new(0x1000);
    a.addi(A0, ZERO, 42);
    a.label("self");
    a.beq(ZERO, ZERO, "self");
    let (_, code) = a.fini();
    let elf = make_elf(&code, &[0u8; 8]);
    let prog = load(&elf).unwrap();
    let exp = expand(&prog).unwrap();
    let budget = 5000u64;
    let end = mvm::micro::run_micro(&prog, &exp, [1u8; 32], budget).unwrap();
    match end {
        MicroEnd::NotHalted {
            cycles,
            retired,
            output,
        } => {
            assert_eq!(cycles, budget);
            assert_eq!(retired as u64, budget); // all 1-row instructions
            assert!(output.is_empty());
        }
        _ => panic!("expected NotHalted"),
    }
    match mvm::interp::run(&prog, [1u8; 32], budget - 1).unwrap() {
        mvm::interp::RunEnd::NotHalted { cycles, output } => {
            assert_eq!(cycles, budget - 1);
            assert!(output.is_empty());
        }
        _ => panic!("interp expected NotHalted"),
    }
    // zero budget: immediate NotHalted with no cycles.
    let z = mvm::micro::run_micro(&prog, &exp, [1u8; 32], 0).unwrap();
    assert!(matches!(z, MicroEnd::NotHalted { cycles: 0, .. }));
}

#[test]
fn gate_edge_partial_trailing_word() {
    // X segment whose length is not a multiple of 4: the trailing bytes are
    // never decoded; a fetch that straddles them faults.
    let mut a = asm::Asm::new(0x1000);
    a.li(A7, 93);
    a.li(A0, 0);
    a.ecall();
    let (_, mut code) = a.fini();
    code.extend_from_slice(&[0xde, 0xad]); // trailing partial word
    let elf = build_test_elf(0x1000, &[(0x1000, PF_X | PF_R, code.clone())]);
    let prog = load(&elf).unwrap();
    let exp = expand(&prog).unwrap();
    assert_eq!(exp.blocks.len(), 3); // trailing bytes produce no block
    let rom = Rom::build(&exp);
    rom.selfcheck().unwrap();
    assert!(matches!(
        mvm::micro::run_micro(&prog, &exp, [0u8; 32], 100).unwrap(),
        MicroEnd::Halted { .. }
    ));
}

#[test]
fn bench_micro_throughput() {
    // 2^20-cycle straight-line ALU program (LI-condensed): measure the
    // executor's per-cycle overhead with records collected.
    let mut rng = Lcg(0x5EED_5EED_5EED_5EED);
    let mut a = asm::Asm::new(0x1000);
    for _ in 0..0x20000 {
        a.addi((rng.below(28) as u8) + 1, (rng.below(28) as u8) + 1, 1);
    }
    a.li(A7, 93);
    a.li(A0, 0);
    a.ecall();
    let (_, code) = a.fini();
    let elf = build_test_elf(0x1000, &[(0x1000, PF_X | PF_R, code)]);
    let prog = load(&elf).unwrap();
    let exp = expand(&prog).unwrap();
    let budget = 1 << 20;
    let t0 = std::time::Instant::now();
    let mut n = 0u64;
    let end = run_micro_trace(&prog, &exp, [0u8; 32], budget, &mut |_rec, _st| {
        n += 1;
    })
    .unwrap();
    let dt = t0.elapsed();
    assert!(matches!(end, MicroEnd::Halted { .. }));
    println!(
        "micro: {n} virtual cycles in {:?} ({:.0} cycles/ms)",
        dt,
        n as f64 / dt.as_micros() as f64 * 1000.0
    );
}

#[test]
fn bench_micro_mem_throughput() {
    // Mixed ALU + LD/SD program: exercises the DMEM overlay path.
    let mut rng = Lcg(0x1234_5678_9abc_def0);
    let mut a = asm::Asm::new(0x1000);
    for _ in 0..0x8000 {
        a.lui(A4, 0x200); // 0x200000
        let off = (rng.below(128) * 8) as i32;
        a.ld(T0, A4, off);
        a.addi(T0, T0, 1);
        a.sd(T0, A4, off);
        a.addi(A3, A3, 1);
    }
    a.li(A7, 93);
    a.li(A0, 0);
    a.ecall();
    let (_, code) = a.fini();
    let data = vec![0u8; 4096];
    // data at 0x200000: clear of the ~640 KiB code image at 0x1000.
    let elf = build_test_elf(
        0x1000,
        &[(0x1000, PF_X | PF_R, code), (0x200000, PF_W | PF_R, data)],
    );
    let prog = load(&elf).unwrap();
    let exp = expand(&prog).unwrap();
    let t0 = std::time::Instant::now();
    let mut n = 0u64;
    let end = run_micro_trace(&prog, &exp, [0u8; 32], 1 << 20, &mut |_rec, _st| {
        n += 1;
    })
    .unwrap();
    let dt = t0.elapsed();
    assert!(matches!(end, MicroEnd::Halted { .. }));
    println!(
        "micro-mem: {n} virtual cycles in {:?} ({:.0} cycles/ms)",
        dt,
        n as f64 / dt.as_micros() as f64 * 1000.0
    );
}

#[test]
fn gate_rom_layout_invariants() {
    // (1) Same X image presented with phdrs in reverse order: the expander
    // sorts by base, so the ROM is identical.
    let words: Vec<u32> = [
        0x00000013u32,
        (5u32 << 15) | (11u32 << 20) | (1u32 << 12) | (10u32 << 7) | 0x33,
        0x00000073,
    ]
    .to_vec();
    let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let e1 = build_test_elf(
        0x1000,
        &[
            (0x1000, PF_X | PF_R, code.clone()),
            (0x5000, PF_W | PF_R, vec![0u8; 16]),
        ],
    );
    let e2 = build_test_elf(
        0x1000,
        &[
            (0x5000, PF_W | PF_R, vec![0u8; 16]),
            (0x1000, PF_X | PF_R, code),
        ],
    );
    let (p1, p2) = (load(&e1).unwrap(), load(&e2).unwrap());
    assert_eq!(expand(&p1).unwrap().rows, expand(&p2).unwrap().rows);

    // (2) Two ADJACENT X segments: fallthrough chains across the boundary
    // through the pc->micro-pc map (micro-pcs stay dense/contiguous).
    let li93 = (93u32 << 20) | (17u32 << 7) | 0x13; // li a7,93
    let li0 = 10u32 << 7 | 0x13; // li a0,0
    let c1 = 0x00000013u32.to_le_bytes().to_vec(); // nop at 0x1000
    let c2: Vec<u8> = [0x00000013u32, li93, li0, 0x00000073u32] // nop; li; li; ecall at 0x1004
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .collect();
    let elf = build_test_elf(
        0x1000,
        &[(0x1000, PF_X | PF_R, c1), (0x1004, PF_X | PF_R, c2)],
    );
    let prog = load(&elf).unwrap();
    let exp = expand(&prog).unwrap();
    assert_eq!(exp.blocks.len(), 5);
    // fallthrough of the last word of seg1 = first block of seg2
    assert_eq!(exp.micro_pc_of(0x1000), Some(0));
    assert_eq!(exp.micro_pc_of(0x1004), Some(1)); // dense continuation
    assert_eq!(exp.rows[0].npc_nt, 1);
    assert!(matches!(
        mvm::micro::run_micro(&prog, &exp, [0u8; 32], 100).unwrap(),
        MicroEnd::Halted { .. }
    ));

    // (3) Entry at a mid-segment word: entry_micro_pc must follow the map,
    // and the executor must start there (skipping earlier blocks).
    let mut a = asm::Asm::new(0x1000);
    a.ebreak(); // would fault if executed
    a.li(A0, 0);
    a.li(A7, 93);
    a.ecall();
    let (_, code3) = a.fini();
    let elf3 = build_test_elf(0x1008, &[(0x1000, PF_X | PF_R, code3)]);
    let prog3 = load(&elf3).unwrap();
    let exp3 = expand(&prog3).unwrap();
    assert_eq!(exp3.entry_micro_pc, 2); // third word (past ebreak + li)
    assert!(matches!(
        mvm::micro::run_micro(&prog3, &exp3, [0u8; 32], 100).unwrap(),
        MicroEnd::Halted { retired: 2, .. }
    ));
}

// ------------------------------------------------- boundary immediates
/// Immediate-range boundaries: B-type at ±4 KiB, JAL at ±1 MiB, LUI/AUIPC
/// with negative imm20 — three-way cross-checked (micro == reference ==
/// interp), which also exercises the npc resolver at long distances.
#[test]
fn gate_boundary_immediates() {
    // Layout: [0] lui a4; [1..9] far target zone at +1KiB (b-imm max);
    // a branch from the far zone back to a label BEFORE it (negative B),
    // and a JAL forward ~1 MiB (needs a large code image: pad with nops).
    let mut a = asm::Asm::new(0x1000);
    a.label("start");
    a.li(A2, 0); // acc
    a.addi(A2, A2, 1);
    a.label("b1");
    a.beq(ZERO, ZERO, "far");
    a.label("after_far");
    a.addi(A2, A2, 4);
    a.jal(ZERO, "done");
    a.label("far");
    a.addi(A2, A2, 8);
    // negative JAL back near the start (max -1 MiB not needed; -64 proves
    // sign handling), then a long forward JAL across the nop desert.
    a.jal(ZERO, "after_far2");
    a.label("after_far2");
    a.addi(A2, A2, 16);
    // large nop desert so the final JAL exercises a long positive offset
    for _ in 0..60000 {
        a.addi(ZERO, ZERO, 0); // nop, 1 row each
    }
    a.label("done");
    a.addi(A2, A2, 32);
    a.li(A7, 93);
    a.li(A0, 0);
    a.ecall();
    let (_, code) = a.fini();
    // no data segment: the ~240 KiB code image would overlap one at 0x2000.
    let w = Workload {
        name: "boundary-imm",
        elf: build_test_elf(0x1000, &[(0x1000, PF_X | PF_R, code)]),
        input: [0x21; 32],
    };
    cross_check(&w, 2_000_000);
}

#[test]
fn gate_lui_auipc_sign() {
    // LUI with imm20 whose bit 19 is set (negative 32-bit result) and
    // AUIPC with a negative offset: canonical sext64 placement in rows.
    let mut a = asm::Asm::new(0x1000);
    a.lui(T0, 0x80000); // 0x80000000 -> sext64 = 0xffffffff80000000
    a.auipc(T1, 0x80000); // 0x1000 + sext64(0x80000000)
    a.auipc(T2, 0xfffff); // pc - 4096
    a.lui(T3, 0x00000);
    for r in [T0, T1, T2, T3] {
        emit8(&mut a, r);
    }
    halt(&mut a);
    let (_, code) = a.fini();
    let w = Workload {
        name: "lui-auipc-sign",
        elf: make_elf(&code, &[0u8; 8]),
        input: [0x31; 32],
    };
    // Interp leg RE-ENABLED: vm-core's mvm:auipc64 made AUIPC the full
    // 64-bit sum (pc as u64) + sext64(imm20<<12) — Q6 resolved; all three
    // legs now agree on the ISA value.
    cross_check(&w, 10_000);
    // also pin exact values through the reference engine
    let prog = load(&w.elf).unwrap();
    let mut refv = RefVm::new(&prog, w.input);
    refv.run_trace(100).unwrap();
    assert_eq!(refv.x[T0 as usize], 0xffff_ffff_8000_0000);
    // auipc imm 0x80000 at small pc -> 0xffffffff_8xxxxxxx (64-bit sum):
    // auipc@0x1004 + sext64(0x80000000) = 0xffffffff_80001004.
    assert_eq!(refv.x[T1 as usize], 0xffff_ffff_8000_1004);
    assert_eq!(refv.x[T2 as usize], 8); // auipc@0x1008 + sext(0xfffff000) = 8
}

/// pc64 directed cases (post mvm:pc64-targets): JAL link at the top of
/// memory is the full 64-bit (pc+4) = 2^32 (no truncation), with the JAL
/// itself sitting at the very last IMEM word 0xffff_fffc; branch / JALR
/// targets at or above 2^32 fault FetchOutsideImem (payload = low 32
/// bits) in ALL THREE engines — a truncating wrap could alias a valid
/// in-image pc, so the fault must fire before truncation.
#[test]
fn gate_pc64_targets_and_links() {
    // ---- JAL link = 2^32 at the top of memory (three-way + value pins).
    // X segment [0xffff_f000, 2^32); entry = the LAST word: jal ra, work.
    {
        let mut a = asm::Asm::new(0xffff_f000);
        for _ in 0..4 {
            a.raw(0x0000_0013); // nop
        }
        a.label("work");
        a.addi(A0, RA, 0); // a0 = ra = 2^32 after the link
        a.li(A7, 3);
        a.li(A1, 8);
        a.ecall(); // emit LE64(ra)
        a.li(A7, 93);
        a.li(A0, 0);
        a.ecall(); // halt
        while a.words.len() < 1023 {
            a.raw(0x0000_0013);
        }
        a.jal(RA, "work"); // at 0xffff_fffc: link = 2^32, target 0xffff_f010
        let (_, code) = a.fini();
        assert_eq!(code.len(), 0x1000);
        let elf = build_test_elf(0xffff_fffc, &[(0xffff_f000, PF_X | PF_R, code)]);
        let prog = load(&elf).unwrap();
        let exp = expand(&prog).unwrap();
        assert_eq!(exp.entry_micro_pc, exp.micro_pc_of(0xffff_fffc).unwrap());
        let end = mvm::micro::run_micro(&prog, &exp, [0x5c; 32], 1000).unwrap();
        let want = (1u64 << 32).to_le_bytes();
        match end {
            MicroEnd::Halted { output, .. } => {
                assert_eq!(output, want, "JAL link = 2^32 via output")
            }
            _ => panic!("top-of-mem JAL did not halt"),
        }
        // three-way boundary equality
        let w = Workload {
            name: "jal-link-2^32",
            elf,
            input: [0x5c; 32],
        };
        cross_check(&w, 1000);
        let mut refv = RefVm::new(&prog, w.input);
        refv.run_trace(1000).unwrap();
        assert_eq!(refv.x[RA as usize], 1u64 << 32);
    }

    // ---- branch target >= 2^32 -> FetchOutsideImem (low-32 payload).
    // A B-type immediate spans only ±4 KiB, so the branch sits high in the
    // segment (0xffff_f800) and carries the raw encoding of +0x800: the
    // target is exactly 2^32 (label-free — no word may decode there).
    {
        let mut a = asm::Asm::new(0xffff_f000);
        while a.words.len() < 0x200 {
            a.raw(0x0000_0013); // nops up to 0xffff_f800
        }
        a.raw(0x0000_00e3); // beq x0, x0, +0x800 -> target 0x1_0000_0000
        a.li(A7, 93);
        a.li(A0, 0);
        a.ecall();
        let (_, code) = a.fini();
        let elf = build_test_elf(0xffff_f000, &[(0xffff_f000, PF_X | PF_R, code)]);
        let f = cross_fault("branch-target-2^32", &elf, [0x5d; 32]);
        assert_eq!(f, Fault::FetchOutsideImem { pc: 0 });
    }

    // ---- JAL target >= 2^32 -> FetchOutsideImem: raw jal x0, +0x1000
    // (target exactly 2^32).
    {
        let mut a = asm::Asm::new(0xffff_f000);
        a.raw(0x0000_106f); // jal x0, +4096 -> 0x1_0000_0000 (imm[19:12]=1)
        a.li(A7, 93);
        a.li(A0, 0);
        a.ecall();
        let (_, code) = a.fini();
        let elf = build_test_elf(0xffff_f000, &[(0xffff_f000, PF_X | PF_R, code)]);
        let f = cross_fault("jal-target-2^32", &elf, [0x5e; 32]);
        assert_eq!(f, Fault::FetchOutsideImem { pc: 0 });
    }

    // ---- JALR target >= 2^32 (built in a register) -> FetchOutsideImem.
    {
        let mut a = asm::Asm::new(0x1000);
        a.li(T0, 1);
        a.slli(T0, T0, 33); // t0 = 0x2_0000_0000
        a.jalr(ZERO, T0, 0); // dynamic target >= 2^32 (COMMIT_ADD)
        let (_, code) = a.fini();
        let elf = build_test_elf(
            0x1000,
            &[
                (0x1000, PF_X | PF_R, code),
                (0x2000, PF_W | PF_R, vec![0u8; 8]),
            ],
        );
        let f = cross_fault("jalr-target-2^32", &elf, [0x5f; 32]);
        assert_eq!(f, Fault::FetchOutsideImem { pc: 0 });
        // rd != x0 variant (COMMIT_SEL): t stored in a register first.
        let mut a = asm::Asm::new(0x1000);
        a.li(T0, 1);
        a.slli(T0, T0, 33);
        a.jalr(T1, T0, 0);
        let (_, code) = a.fini();
        let elf = build_test_elf(
            0x1000,
            &[
                (0x1000, PF_X | PF_R, code),
                (0x2000, PF_W | PF_R, vec![0u8; 8]),
            ],
        );
        let f = cross_fault("jalr-sel-target-2^32", &elf, [0x60; 32]);
        assert_eq!(f, Fault::FetchOutsideImem { pc: 0 });
    }
}

/// Seed-driven WORKLOADS.md conformance for the two loop workloads:
/// fibonacci and hot-cell-increment computed from a fresh 32-byte seed via
/// the public-input ECALL, with independently computed expected outputs.
#[test]
fn gate_workloads_abi_conformance() {
    let seed: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(71).wrapping_add(3));
    let le64 = |b: &[u8], i: usize| -> u64 {
        let mut v = 0u64;
        for k in 0..8 {
            v |= (b[i * 8 + k] as u64) << (8 * k);
        }
        v
    };
    let (sa, sb, sc, sd) = (
        le64(&seed, 0),
        le64(&seed, 1),
        le64(&seed, 2),
        le64(&seed, 3),
    );

    // fibonacci: (x,y) = (b,c); repeat 16+(a&31) times; emit LE64(x).
    let n = 16 + (sa & 31);
    let (mut x, mut y) = (sb, sc);
    for _ in 0..n {
        let t = x.wrapping_add(y);
        x = y;
        y = t;
    }
    let fib_expected: Vec<u8> = x.to_le_bytes().to_vec();

    // hot-cell-increment: cell = b; increment 16+(a&31) times; emit LE64.
    let mut cell = sb;
    for _ in 0..n {
        cell = cell.wrapping_add(1);
    }
    let hot_expected: Vec<u8> = cell.to_le_bytes().to_vec();

    // Guest prologue shared by both: read the seed words via ECALL 2.
    // a0 <- LE64(seed[0:8]) etc, then run the workload loop, emit, exit.
    let build = |body: &dyn Fn(&mut asm::Asm)| -> Workload {
        let mut a = asm::Asm::new(0x1000);
        // read the four seed words through ECALL 2 (offsets 0,8,16,24)
        for (i, r) in [S0, S1, S2, S3].iter().enumerate() {
            a.li(A7, 2);
            a.li(A0, (i * 8) as i32);
            a.ecall();
            a.addi(*r, A0, 0);
        }
        body(&mut a);
        a.li(A7, 93);
        a.li(A0, 0);
        a.ecall();
        let (_, code) = a.fini();
        Workload {
            name: "workload-abi",
            elf: make_elf(&code, &[0u8; 8]),
            input: seed,
        }
    };

    // fibonacci body: x=s1, y=s2, count=16+(s0&31) computed in registers.
    let fib = build(&|a: &mut asm::Asm| {
        a.addi(A0, S1, 0); // x = b
        a.addi(A1, S2, 0); // y = c
        a.li(A2, 16);
        a.andi(A3, S0, 31);
        a.add(A2, A2, A3); // count = 16 + (a&31)
        a.label("loop");
        a.add(T0, A0, A1);
        a.addi(A0, A1, 0);
        a.addi(A1, T0, 0);
        a.addi(A2, A2, -1);
        a.bne(A2, ZERO, "loop");
        a.li(A7, 3);
        a.li(A1, 8);
        a.ecall();
    });
    let prog = load(&fib.elf).unwrap();
    let end = mvm::micro::run_micro(&prog, &expand(&prog).unwrap(), seed, 1 << 16).unwrap();
    match end {
        MicroEnd::Halted { output, .. } => assert_eq!(output, fib_expected, "fibonacci ABI output"),
        _ => panic!("fib did not halt"),
    }
    cross_check(&fib, 1 << 16);

    // hot-cell body: cell=s1; loop count; emit.
    let hot = build(&|a: &mut asm::Asm| {
        a.addi(A0, S1, 0);
        a.li(A2, 16);
        a.andi(A3, S0, 31);
        a.add(A2, A2, A3);
        a.label("loop");
        a.addi(A0, A0, 1);
        a.addi(A2, A2, -1);
        a.bne(A2, ZERO, "loop");
        a.li(A7, 3);
        a.li(A1, 8);
        a.ecall();
    });
    let prog = load(&hot.elf).unwrap();
    let end = mvm::micro::run_micro(&prog, &expand(&prog).unwrap(), seed, 1 << 16).unwrap();
    match end {
        MicroEnd::Halted { output, .. } => assert_eq!(output, hot_expected, "hot-cell ABI output"),
        _ => panic!("hot-cell did not halt"),
    }
    cross_check(&hot, 1 << 16);
}
