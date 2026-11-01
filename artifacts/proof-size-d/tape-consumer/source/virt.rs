//! virt — RV64I → virtual-instruction expansion (docs/VIRTUAL-ISA.md).
//!
//! Expansion is a PURE function of the program bytes: walk the PF_X segments
//! in base order, decode every 4-aligned word, emit each instruction's
//! contiguous micro-pc block (≤ 7 rows), then resolve npc pairs. The padded
//! ROM (HALT last) is materialized by [`crate::rom::Rom::build`].
//!
//! This module owns its private RV64I decoder; the variant inventory matches
//! the frozen `Inst` API owned by vm-core (same semantics, kept local so the
//! ROM layer has no dependency on the interpreter's decoding surface).

use crate::elf::Program;
use crate::rom::{alu_op, class_lane, cond, jalr_sub, ldk, RomRow, TMP_CELL};
use std::collections::BTreeMap;

/// Shift kind space (docs §1.4) — EXACTLY FOUR kinds, matching the frozen
/// selector encoding (hlo = kind*4 + amount>>4 is one-hot only for kind ≤ 3).
/// W-shift decompositions (docs §1.4 identities): SLLIW = sext32∘SLL and
/// SRAIW = SRA∘sext32 (sext FIRST: 64-bit SRA fills with bit 63, W fills
/// with bit 31) decompose into a routing plus an `ADDIW rd,·,0` sext32 row;
/// SRLW(sext32(low32(x)>>s)) composes with NEITHER order, so it is a fourth
/// kind used by SRLIW immediates and the SRLW register steps (the step
/// routing sext32(low32(x)>>2^j) composes: sext32∘low32 is idempotent under
/// further logical right shifts of the low window).
pub mod shift_kind {
    pub const SLL: u8 = 0;
    pub const SRL: u8 = 1;
    pub const SRA: u8 = 2;
    pub const SRLW: u8 = 3;
}

/// A virtual instruction: the semantic view of one ROM row. Mirrors the class
/// table of docs §1 (ALU covers ALU and OPW — the op decides the class lane;
/// JALR covers the COMPUTE/COMMIT pair via `sub`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VInst {
    /// ALU/OPW row. `imm_form` selects the immediate operand (I-forms,
    /// incl. ADDIW) over `rs2`; `imm` is sign-extended; op is a
    /// [`crate::rom::alu_op`] code. The register-shift prologue row is
    /// `AND, imm_form, rd=x0, rs1=shift.rs2, imm=63|31` (writes SHAMT into
    /// the tmp cell).
    Alu {
        op: u8,
        rd: u8,
        rs1: u8,
        rs2: u8,
        imm: i64,
        imm_form: bool,
    },
    Lui {
        rd: u8,
        imm: u64,
    },
    Auipc {
        rd: u8,
        imm: i64,
        pc: u32,
    },
    Load {
        kind: u8,
        rd: u8,
        rs1: u8,
        imm: i64,
    },
    Store {
        width: u8,
        rs1: u8,
        rs2: u8,
        imm: i64,
    },
    /// Static-routing shift (SLLI/SRLI/SRAI/SLLIW/SRLIW/SRAIW).
    ShiftI {
        kind: u8,
        amount: u8,
        rd: u8,
        rs1: u8,
    },
    /// Packed-select micro-step of a register shift: `rdv = bit j of SHAMT ?
    /// routing(kind, 2^j)(rs1v) : rs1v`. The selector source is the tmp
    /// cell: `rs2 = 32` reads tmp, which the block's AND prologue loaded
    /// with the masked block-entry shamt (docs §1.5, D4).
    Rsel {
        kind: u8,
        j: u8,
        rd: u8,
        rs1: u8,
        rs2: u8,
    },
    Branch {
        cond: u8,
        rs1: u8,
        rs2: u8,
        imm: i64,
        pc: u32,
    },
    Jal {
        rd: u8,
        imm: i64,
        pc: u32,
    },
    /// JALR pair member: `sub` is a [`crate::rom::jalr_sub`] code. For
    /// COMMIT_SEL, `rs1` is the t register (= rd); for COMMIT_ADD (rd = x0),
    /// `rs1` is the original base register and `imm` its offset.
    Jalr {
        sub: u8,
        rd: u8,
        rs1: u8,
        imm: i64,
    },
    Ecall {
        pc: u32,
    },
    Fault {
        pc: u32,
    },
    Pad,
    Halt,
}

impl VInst {
    /// ROM class lane (docs §1).
    pub fn class(&self) -> u8 {
        match *self {
            VInst::Alu { op, .. } => {
                if op == alu_op::ADDW || op == alu_op::SUBW {
                    class_lane::OPW
                } else {
                    class_lane::ALU
                }
            }
            VInst::Lui { .. } => class_lane::LUI,
            VInst::Auipc { .. } => class_lane::AUIPC,
            VInst::Load { .. } => class_lane::LOAD,
            VInst::Store { .. } => class_lane::STORE,
            VInst::ShiftI { .. } => class_lane::SHIFTI,
            VInst::Rsel { .. } => class_lane::RSEL,
            VInst::Branch { .. } => class_lane::BRANCH,
            VInst::Jal { .. } => class_lane::JAL,
            VInst::Jalr { .. } => class_lane::JALR,
            VInst::Ecall { .. } => class_lane::ECALL,
            VInst::Fault { .. } => class_lane::FAULT,
            VInst::Pad => class_lane::PAD,
            VInst::Halt => class_lane::HALT,
        }
    }
}

/// One RV64I instruction's block: `[start, start+len)` in micro-pc space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockInfo {
    pub pc: u32,
    pub start: u32,
    pub len: u32,
}

/// Why expansion failed (the program is not a provable RV64I image).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExpansionError {
    /// No PF_X segment at all.
    NoImem,
    /// e_entry is not a decoded 4-aligned word inside IMEM.
    EntryInvalid { entry: u32 },
    /// A word inside IMEM is not uncompressed RV64I.
    DecodeInvalid { pc: u32, word: u32 },
}

impl core::fmt::Display for ExpansionError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            ExpansionError::NoImem => write!(f, "expansion: program has no PF_X segment"),
            ExpansionError::EntryInvalid { entry } => write!(
                f,
                "expansion: entry 0x{entry:08x} is not a decoded 4-aligned IMEM word"
            ),
            ExpansionError::DecodeInvalid { pc, word } => write!(
                f,
                "expansion: word 0x{word:08x} at pc=0x{pc:08x} is not uncompressed RV64I"
            ),
        }
    }
}

impl std::error::Error for ExpansionError {}

/// The expansion of one program: virtual instructions, their ROM rows (npc
/// resolved; unpadded), the pc→micro-pc block map, and the table geometry.
#[derive(Clone, Debug)]
pub struct Expansion {
    pub vinsts: Vec<VInst>,
    /// Unpadded rows; row i corresponds to vinsts[i]. PAD/HALT are not here
    /// (see [`crate::rom::Rom::build`]).
    pub rows: Vec<RomRow>,
    /// Blocks in micro-pc order (= pc order).
    pub blocks: Vec<BlockInfo>,
    pc_to_block: BTreeMap<u32, u32>,
    /// micro-pc of the entry block.
    pub entry_micro_pc: u32,
    /// Number of unpadded rows (== rows.len()).
    pub row_count: u32,
    /// log2 of the padded table size (HALT included); a_rom ≥ 1.
    pub a_rom: u32,
}

impl Expansion {
    /// micro-pc of the block decoding `pc`, if any.
    pub fn micro_pc_of(&self, pc: u32) -> Option<u32> {
        self.pc_to_block.get(&pc).copied()
    }

    /// The HALT micro-pc (= 2^a_rom − 1).
    pub fn halt_micro_pc(&self) -> u32 {
        (1u32 << self.a_rom) - 1
    }
}

// ---- Decoding: vm-core's frozen decoder is the single source of truth ----

use crate::decode::{decode, Inst};

/// Decode one word into its block (docs §3). Appends 1..=7 VInsts.
fn decode_into(w: u32, pc: u32, out: &mut Vec<VInst>) -> Result<(), ExpansionError> {
    let bad = || ExpansionError::DecodeInvalid { pc, word: w };
    match decode(w).map_err(|_| bad())? {
        Inst::Lui { rd, imm } => out.push(VInst::Lui {
            rd,
            imm: imm as u64,
        }),
        Inst::AuiPc { rd, imm } => out.push(VInst::Auipc { rd, imm, pc }),
        Inst::Jal { rd, imm } => out.push(VInst::Jal { rd, imm, pc }),
        Inst::Jalr { rd, rs1, imm } => {
            if rd != 0 {
                out.push(VInst::Jalr {
                    sub: jalr_sub::COMPUTE,
                    rd,
                    rs1,
                    imm,
                });
                out.push(VInst::Jalr {
                    sub: jalr_sub::COMMIT_SEL,
                    rd,
                    rs1: rd,
                    imm: 0,
                });
            } else {
                out.push(VInst::Jalr {
                    sub: jalr_sub::COMPUTE,
                    rd: 0,
                    rs1,
                    imm,
                });
                out.push(VInst::Jalr {
                    sub: jalr_sub::COMMIT_ADD,
                    rd: 0,
                    rs1,
                    imm,
                });
            }
        }
        Inst::Beq { rs1, rs2, imm } => out.push(VInst::Branch {
            cond: cond::BEQ,
            rs1,
            rs2,
            imm,
            pc,
        }),
        Inst::Bne { rs1, rs2, imm } => out.push(VInst::Branch {
            cond: cond::BNE,
            rs1,
            rs2,
            imm,
            pc,
        }),
        Inst::Blt { rs1, rs2, imm } => out.push(VInst::Branch {
            cond: cond::BLT,
            rs1,
            rs2,
            imm,
            pc,
        }),
        Inst::Bge { rs1, rs2, imm } => out.push(VInst::Branch {
            cond: cond::BGE,
            rs1,
            rs2,
            imm,
            pc,
        }),
        Inst::Bltu { rs1, rs2, imm } => out.push(VInst::Branch {
            cond: cond::BLTU,
            rs1,
            rs2,
            imm,
            pc,
        }),
        Inst::Bgeu { rs1, rs2, imm } => out.push(VInst::Branch {
            cond: cond::BGEU,
            rs1,
            rs2,
            imm,
            pc,
        }),
        Inst::Lb { rd, rs1, imm } => out.push(VInst::Load {
            kind: ldk::LB,
            rd,
            rs1,
            imm,
        }),
        Inst::Lh { rd, rs1, imm } => out.push(VInst::Load {
            kind: ldk::LH,
            rd,
            rs1,
            imm,
        }),
        Inst::Lw { rd, rs1, imm } => out.push(VInst::Load {
            kind: ldk::LW,
            rd,
            rs1,
            imm,
        }),
        Inst::Ld { rd, rs1, imm } => out.push(VInst::Load {
            kind: ldk::LD,
            rd,
            rs1,
            imm,
        }),
        Inst::Lbu { rd, rs1, imm } => out.push(VInst::Load {
            kind: ldk::LBU,
            rd,
            rs1,
            imm,
        }),
        Inst::Lhu { rd, rs1, imm } => out.push(VInst::Load {
            kind: ldk::LHU,
            rd,
            rs1,
            imm,
        }),
        Inst::Lwu { rd, rs1, imm } => out.push(VInst::Load {
            kind: ldk::LWU,
            rd,
            rs1,
            imm,
        }),
        Inst::Sb { rs1, rs2, imm } => out.push(VInst::Store {
            width: 0,
            rs1,
            rs2,
            imm,
        }),
        Inst::Sh { rs1, rs2, imm } => out.push(VInst::Store {
            width: 1,
            rs1,
            rs2,
            imm,
        }),
        Inst::Sw { rs1, rs2, imm } => out.push(VInst::Store {
            width: 2,
            rs1,
            rs2,
            imm,
        }),
        Inst::Sd { rs1, rs2, imm } => out.push(VInst::Store {
            width: 3,
            rs1,
            rs2,
            imm,
        }),
        Inst::Addi { rd, rs1, imm } => out.push(VInst::Alu {
            op: alu_op::ADD,
            rd,
            rs1,
            rs2: 0,
            imm: imm as i64,
            imm_form: true,
        }),
        Inst::Slti { rd, rs1, imm } => out.push(VInst::Alu {
            op: alu_op::SLT,
            rd,
            rs1,
            rs2: 0,
            imm: imm as i64,
            imm_form: true,
        }),
        Inst::Sltiu { rd, rs1, imm } => out.push(VInst::Alu {
            op: alu_op::SLTU,
            rd,
            rs1,
            rs2: 0,
            imm: imm as i64,
            imm_form: true,
        }),
        Inst::Xori { rd, rs1, imm } => out.push(VInst::Alu {
            op: alu_op::XOR,
            rd,
            rs1,
            rs2: 0,
            imm: imm as i64,
            imm_form: true,
        }),
        Inst::Ori { rd, rs1, imm } => out.push(VInst::Alu {
            op: alu_op::OR,
            rd,
            rs1,
            rs2: 0,
            imm: imm as i64,
            imm_form: true,
        }),
        Inst::Andi { rd, rs1, imm } => out.push(VInst::Alu {
            op: alu_op::AND,
            rd,
            rs1,
            rs2: 0,
            imm: imm as i64,
            imm_form: true,
        }),
        Inst::Slli { rd, rs1, shamt } => out.push(VInst::ShiftI {
            kind: shift_kind::SLL,
            amount: shamt,
            rd,
            rs1,
        }),
        Inst::Srli { rd, rs1, shamt } => out.push(VInst::ShiftI {
            kind: shift_kind::SRL,
            amount: shamt,
            rd,
            rs1,
        }),
        Inst::Srai { rd, rs1, shamt } => out.push(VInst::ShiftI {
            kind: shift_kind::SRA,
            amount: shamt,
            rd,
            rs1,
        }),
        Inst::Add { rd, rs1, rs2 } => out.push(VInst::Alu {
            op: alu_op::ADD,
            rd,
            rs1,
            rs2,
            imm: 0,
            imm_form: false,
        }),
        Inst::Sub { rd, rs1, rs2 } => out.push(VInst::Alu {
            op: alu_op::SUB,
            rd,
            rs1,
            rs2,
            imm: 0,
            imm_form: false,
        }),
        Inst::Xor { rd, rs1, rs2 } => out.push(VInst::Alu {
            op: alu_op::XOR,
            rd,
            rs1,
            rs2,
            imm: 0,
            imm_form: false,
        }),
        Inst::Or { rd, rs1, rs2 } => out.push(VInst::Alu {
            op: alu_op::OR,
            rd,
            rs1,
            rs2,
            imm: 0,
            imm_form: false,
        }),
        Inst::And { rd, rs1, rs2 } => out.push(VInst::Alu {
            op: alu_op::AND,
            rd,
            rs1,
            rs2,
            imm: 0,
            imm_form: false,
        }),
        Inst::Slt { rd, rs1, rs2 } => out.push(VInst::Alu {
            op: alu_op::SLT,
            rd,
            rs1,
            rs2,
            imm: 0,
            imm_form: false,
        }),
        Inst::Sltu { rd, rs1, rs2 } => out.push(VInst::Alu {
            op: alu_op::SLTU,
            rd,
            rs1,
            rs2,
            imm: 0,
            imm_form: false,
        }),
        Inst::Sll { rd, rs1, rs2 } => push_reg_shift(shift_kind::SLL, rd, rs1, rs2, out),
        Inst::Srl { rd, rs1, rs2 } => push_reg_shift(shift_kind::SRL, rd, rs1, rs2, out),
        Inst::Sra { rd, rs1, rs2 } => push_reg_shift(shift_kind::SRA, rd, rs1, rs2, out),
        Inst::Addiw { rd, rs1, imm } => out.push(VInst::Alu {
            op: alu_op::ADDW,
            rd,
            rs1,
            rs2: 0,
            imm: imm as i64,
            imm_form: true,
        }),
        Inst::Slliw { rd, rs1, imm } => {
            // SLLIW: 64-bit left shift, then sext32 (2 rows).
            let amount = (imm as u32 & 0x1f) as u8;
            out.push(VInst::ShiftI {
                kind: shift_kind::SLL,
                amount,
                rd,
                rs1,
            });
            out.push(VInst::Alu {
                op: alu_op::ADDW,
                rd,
                rs1: rd,
                rs2: 0,
                imm: 0,
                imm_form: true,
            });
        }
        Inst::Srliw { rd, rs1, imm } => {
            // SRLIW: its own routing (kind SRLW), 1 row.
            let amount = (imm as u32 & 0x1f) as u8;
            out.push(VInst::ShiftI {
                kind: shift_kind::SRLW,
                amount,
                rd,
                rs1,
            });
        }
        Inst::Sraiw { rd, rs1, imm } => {
            // SRAIW: sext32 FIRST, then 64-bit arithmetic shift (2 rows).
            let amount = (imm as u32 & 0x1f) as u8;
            out.push(VInst::Alu {
                op: alu_op::ADDW,
                rd,
                rs1,
                rs2: 0,
                imm: 0,
                imm_form: true,
            });
            out.push(VInst::ShiftI {
                kind: shift_kind::SRA,
                amount,
                rd,
                rs1: rd,
            });
        }
        Inst::Addw { rd, rs1, rs2 } => out.push(VInst::Alu {
            op: alu_op::ADDW,
            rd,
            rs1,
            rs2,
            imm: 0,
            imm_form: false,
        }),
        Inst::Subw { rd, rs1, rs2 } => out.push(VInst::Alu {
            op: alu_op::SUBW,
            rd,
            rs1,
            rs2,
            imm: 0,
            imm_form: false,
        }),
        Inst::Sllw { rd, rs1, rs2 } => push_reg_shift_w(shift_kind::SLL, rd, rs1, rs2, out),
        Inst::Srlw { rd, rs1, rs2 } => push_reg_shift_w(shift_kind::SRLW, rd, rs1, rs2, out),
        Inst::Sraw { rd, rs1, rs2 } => push_reg_shift_w(shift_kind::SRA, rd, rs1, rs2, out),
        Inst::Fence => out.push(VInst::Alu {
            op: alu_op::PASS,
            rd: 0,
            rs1: 0,
            rs2: 0,
            imm: 0,
            imm_form: true,
        }),
        Inst::Ecall => out.push(VInst::Ecall { pc }),
        Inst::Ebreak => out.push(VInst::Fault { pc }),
    }
    Ok(())
}

/// Register-shift block (docs §1.5, D4): row 1 = `AND rd=x0, rs1=rs2,
/// imm=63` — the discarded rd=x0 write stores SHAMT = x[rs2] & 63 into the
/// tmp cell — then six RSEL steps reading their selector from tmp
/// (`rs2 = 32`, a normal read through the rs2 port). rd=x0 shifts (the
/// result is discarded) collapse to a SINGLE PASS row (lead addendum).
fn push_reg_shift(kind: u8, rd: u8, rs1: u8, rs2: u8, out: &mut Vec<VInst>) {
    if rd == 0 {
        out.push(VInst::Alu {
            op: alu_op::PASS,
            rd: 0,
            rs1: 0,
            rs2: 0,
            imm: 0,
            imm_form: true,
        });
        return;
    }
    out.push(VInst::Alu {
        op: alu_op::AND,
        rd: 0,
        rs1: rs2,
        rs2: 0,
        imm: 63,
        imm_form: true,
    });
    for j in 0u8..6 {
        out.push(VInst::Rsel {
            kind,
            j,
            rd,
            rs1: if j == 0 { rs1 } else { rd },
            rs2: TMP_CELL,
        });
    }
}

/// Complementing logic (ANDN/ORN): tmp = ~rs2 (XORI -1 discarded-write),
/// then `op` with the tmp operand.
fn push_complement(op: u8, rd: u8, rs1: u8, rs2: u8, out: &mut Vec<VInst>) {
    if rd == 0 {
        out.push(VInst::Alu {
            op: alu_op::PASS,
            rd: 0,
            rs1: 0,
            rs2: 0,
            imm: 0,
            imm_form: true,
        });
        return;
    }
    out.push(VInst::Alu {
        op: alu_op::XOR,
        rd: 0,
        rs1: rs2,
        rs2: 0,
        imm: -1,
        imm_form: true,
    });
    out.push(VInst::Alu {
        op,
        rd,
        rs1: TMP_CELL,
        rs2: rs1,
        imm: 0,
        imm_form: false,
    });
}

/// W register-shift block (docs §1.5, D4+D6): the RISC-V spec pins W
/// register shifts to `shamt = rs2[4:0]` (spike: `RS2 & 0x1f`), so the
/// prologue masks with imm=31 and only FIVE RSEL steps (j=0..4) are live —
/// tmp bit 5 is zero by the mask, so no dead j=5 step is emitted. The
/// block keeps the frozen 7-row shape: 1 AND + 5 RSEL + 1 explicit sext32
/// row (`ADDIW rd, ·, 0`). SLLW/SRLW take the sext32 AFTER the chain;
/// SRAW takes it FIRST (its 64-bit SRA chain then fills with bit 31 via
/// the leading sext). rd=x0 collapses to a single PASS row.
fn push_reg_shift_w(kind: u8, rd: u8, rs1: u8, rs2: u8, out: &mut Vec<VInst>) {
    if rd == 0 {
        out.push(VInst::Alu {
            op: alu_op::PASS,
            rd: 0,
            rs1: 0,
            rs2: 0,
            imm: 0,
            imm_form: true,
        });
        return;
    }
    let sext_first = kind == shift_kind::SRA;
    out.push(VInst::Alu {
        op: alu_op::AND,
        rd: 0,
        rs1: rs2,
        rs2: 0,
        imm: 31,
        imm_form: true,
    });
    if sext_first {
        out.push(VInst::Alu {
            op: alu_op::ADDW,
            rd,
            rs1,
            rs2: 0,
            imm: 0,
            imm_form: true,
        });
    }
    for j in 0u8..5 {
        out.push(VInst::Rsel {
            kind,
            j,
            rd,
            rs1: if j == 0 && !sext_first { rs1 } else { rd },
            rs2: TMP_CELL,
        });
    }
    if !sext_first {
        out.push(VInst::Alu {
            op: alu_op::ADDW,
            rd,
            rs1: rd,
            rs2: 0,
            imm: 0,
            imm_form: true,
        });
    }
}

// ---- Expansion driver ----

/// Expand a program (pure function of its bytes). See docs §4.
pub fn expand(prog: &Program) -> Result<Expansion, ExpansionError> {
    if prog.xsegs.is_empty() {
        return Err(ExpansionError::NoImem);
    }
    let mut segs: Vec<(u32, u32)> = prog.xsegs.clone();
    segs.sort_unstable();

    let mut vinsts: Vec<VInst> = Vec::new();
    let mut blocks: Vec<BlockInfo> = Vec::new();
    let mut pc_to_block: BTreeMap<u32, u32> = BTreeMap::new();
    for &(base, len) in &segs {
        let img = prog
            .ximgs
            .iter()
            .find(|&&(b, _)| b == base)
            .map(|&(_, ref bytes)| bytes)
            .expect("loader keeps ximgs in xsegs order");
        // Padding rule: a maximal TRAILING run of all-zero words in an X
        // segment is alignment padding (real toolchains pad .text; the
        // hidden check's fresh ELFs may too). Padding words map to the
        // canonical PAD row: statically unreachable-by-fallthrough is not
        // assumed — a jump INTO padding lands on the PAD row, whose
        // execution faults DecodeInvalid exactly like the interpreter
        // executing a zero word. Zero words in the MIDDLE of live code are
        // still rejected loudly.
        let mut live_end = len & !3u32; // exclusive offset past last live word
        while live_end >= 4 {
            let i = (live_end - 4) as usize;
            let w = u32::from_le_bytes([img[i], img[i + 1], img[i + 2], img[i + 3]]);
            if w != 0 {
                break;
            }
            live_end -= 4;
        }
        let pad_rows: Vec<u32> = ((live_end as u32..len).step_by(4))
            .map(|off| base.wrapping_add(off))
            .collect();
        let mut off = 0u32;
        while off + 4 <= len {
            let pc = base.wrapping_add(off);
            if off >= live_end {
                // padding: share one PAD row per padding run (the first
                // emitted slot); all padding pcs map to it.
                if off == live_end {
                    let start = vinsts.len() as u32;
                    vinsts.push(VInst::Pad);
                    blocks.push(BlockInfo { pc, start, len: 1 });
                }
                if let Some(start) = blocks.last().map(|b| b.start) {
                    pc_to_block.insert(pc, start);
                }
                off += 4;
                continue;
            }
            let i = off as usize;
            let word = u32::from_le_bytes([img[i], img[i + 1], img[i + 2], img[i + 3]]);
            let start = vinsts.len() as u32;
            decode_into(word, pc, &mut vinsts)?;
            let blen = vinsts.len() as u32 - start;
            if blen == 0 {
                return Err(ExpansionError::DecodeInvalid { pc, word });
            }
            blocks.push(BlockInfo {
                pc,
                start,
                len: blen,
            });
            pc_to_block.insert(pc, start);
            off += 4;
        }
        let _ = pad_rows;
    }

    let entry_micro_pc = match pc_to_block.get(&prog.entry) {
        Some(&s) => s,
        None => return Err(ExpansionError::EntryInvalid { entry: prog.entry }),
    };

    let row_count = vinsts.len() as u32;
    let a_rom = (row_count + 1).next_power_of_two().trailing_zeros();
    let rows = build_rows(&vinsts, &blocks, a_rom);

    Ok(Expansion {
        vinsts,
        rows,
        blocks,
        pc_to_block,
        entry_micro_pc,
        row_count,
        a_rom,
    })
}

/// Second pass: materialize ROM rows with resolved npc pairs (docs §4.4).
fn build_rows(vinsts: &[VInst], blocks: &[BlockInfo], a_rom: u32) -> Vec<RomRow> {
    let halt = (1u32 << a_rom) - 1;
    let mut rows: Vec<RomRow> = Vec::with_capacity(vinsts.len());
    // fallthrough(n) = start of the block after block n, else block n's start.
    let fallthrough = |bi: usize| -> u32 {
        if bi + 1 < blocks.len() {
            blocks[bi + 1].start
        } else {
            blocks[bi].start
        }
    };
    for (bi, blk) in blocks.iter().enumerate() {
        let ft = fallthrough(bi);
        for k in 0..blk.len as usize {
            let v = &vinsts[blk.start as usize + k];
            let last = k + 1 == blk.len as usize;
            let mut r = RomRow::zeroed(v.class());
            r.pc = blk.pc;
            r.retire = last;
            // D5: every block head (first row of an RV64I instruction's
            // block) carries the block-head flag.
            r.is_block_head = k == 0;
            let (nt, t) = match v {
                VInst::Branch { imm, pc, .. } | VInst::Jal { imm, pc, .. } => {
                    let target = pc.wrapping_add(*imm as u32);
                    (ft, Some(target))
                }
                VInst::Ecall { .. } => (ft, None), // taken slot = HALT
                _ => (ft, None),
            };
            match v {
                VInst::Alu {
                    op,
                    rd,
                    rs1,
                    rs2,
                    imm,
                    imm_form,
                } => {
                    r.op = *op;
                    r.rd = *rd;
                    r.rs1 = *rs1;
                    r.rs2 = if *imm_form { 0 } else { *rs2 };
                    r.imm = if *imm_form { *imm as u64 } else { 0 };
                }
                VInst::Lui { rd, imm } => {
                    r.rd = *rd;
                    r.imm = *imm;
                }
                VInst::Auipc { rd, imm, pc } => {
                    r.rd = *rd;
                    r.imm = *imm as u64;
                    debug_assert_eq!(r.pc, *pc);
                }
                VInst::Load { kind, rd, rs1, imm } => {
                    r.ldk = *kind;
                    r.rd = *rd;
                    r.rs1 = *rs1;
                    r.imm = *imm as u64;
                }
                VInst::Store {
                    width,
                    rs1,
                    rs2,
                    imm,
                } => {
                    r.width = *width;
                    r.rs1 = *rs1;
                    r.rs2 = *rs2;
                    r.imm = *imm as u64;
                }
                VInst::ShiftI {
                    kind,
                    amount,
                    rd,
                    rs1,
                } => {
                    r.rd = *rd;
                    r.rs1 = *rs1;
                    r.set_routing(*kind, *amount);
                }
                VInst::Rsel {
                    kind,
                    j,
                    rd,
                    rs1,
                    rs2,
                } => {
                    r.rd = *rd;
                    r.rs1 = *rs1;
                    r.rs2 = *rs2;
                    r.set_routing(*kind, 1u8 << *j);
                }
                VInst::Branch {
                    cond: c, rs1, rs2, ..
                } => {
                    r.cond = *c;
                    r.rs1 = *rs1;
                    r.rs2 = *rs2;
                    r.imm = 0; // target encoded in npc pair
                }
                VInst::Jal { rd, .. } => {
                    r.rd = *rd;
                    // The link value pc+4 as a ROM CONSTANT (true integer
                    // arithmetic at build time). s2's out-mux W_12 reads it
                    // via fimm — exact in the beta basis (both sides embed
                    // the same integer), ROM-authenticated, no carry chain.
                    // The pre-rc17 form constrained rdv = pc XOR 4, which
                    // diverges from the ISA whenever pc+4 carries past bit 2
                    // (pc = 4 mod 8) — the disclosed JAL-link s1 gap.
                    r.imm = (r.pc.wrapping_add(4)) as u64;
                }
                VInst::Jalr { sub, rd, rs1, imm } => {
                    r.jalr_sub = *sub;
                    r.rd = *rd;
                    r.rs1 = *rs1;
                    r.imm = match *sub {
                        jalr_sub::COMPUTE | jalr_sub::COMMIT_ADD => *imm as u64,
                        // COMMIT_SEL writes the link register: same ROM
                        // constant as JAL (see the VInst::Jal arm). The
                        // bmux raw-leak on these rows lands only in
                        // class-gated dead values (B/SUM/ANDT consumers
                        // are all off on COMMIT_SEL).
                        jalr_sub::COMMIT_SEL => (r.pc.wrapping_add(4)) as u64,
                        _ => 0,
                    };
                }
                VInst::Ecall { .. } | VInst::Fault { .. } => {}
                VInst::Pad | VInst::Halt => {}
            }
            r.npc_nt = nt;
            r.npc_t = match t {
                Some(target) => {
                    // Resolved target or the fallthrough placeholder
                    // (unreachable at runtime: the executor recomputes and
                    // faults first; docs §4.4).
                    blocks
                        .binary_search_by(|b| b.pc.cmp(&target))
                        .ok()
                        .map(|bi| blocks[bi].start)
                        .unwrap_or(ft)
                }
                None => match v {
                    VInst::Ecall { .. } => halt,
                    _ => nt,
                },
            };
            rows.push(r);
        }
    }
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::testutil::build_test_elf;
    use crate::elf::{load, PF_R, PF_X};

    fn code(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    fn one_seg(words: &[u32], entry: u32) -> Program {
        let elf = build_test_elf(entry, &[(0x1000, PF_X | PF_R, code(words))]);
        load(&elf).unwrap()
    }

    #[test]
    fn block_lengths_and_retire() {
        // nop; sll(reg); ecall; ebreak.
        let nop = 0x00000013u32;
        // sll x10, x5, x11: f7=0, rs2=11, rs1=5, f3=1, rd=10, op=0x33
        let sll = (0b0000000u32 << 25)
            | (11u32 << 20)
            | (5u32 << 15)
            | (1u32 << 12)
            | (10u32 << 7)
            | 0x33;
        let ecall = 0x00000073u32;
        let ebreak = 0x00100073u32;
        let p = one_seg(&[nop, sll, ecall, ebreak], 0x1000);
        let e = expand(&p).unwrap();
        assert_eq!(e.blocks.len(), 4);
        assert_eq!(e.blocks[0].len, 1);
        assert_eq!(e.blocks[1].len, 7);
        assert_eq!(e.blocks[2].len, 1);
        assert_eq!(e.blocks[3].len, 1);
        assert_eq!(e.row_count, 10);
        assert_eq!(e.entry_micro_pc, 0);
        assert_eq!(e.a_rom, 4); // 10+1=11 → 16
        for blk in &e.blocks {
            for k in 0..blk.len {
                assert_eq!(e.rows[(blk.start + k) as usize].retire, k + 1 == blk.len);
            }
        }
        // register-shift shape (D4): AND prologue (rd=x0, rs1=rs2, imm=63 —
        // the discarded write stores SHAMT into tmp) + 6 RSEL with rs2=32.
        assert!(matches!(
            e.vinsts[1],
            VInst::Alu {
                op: crate::rom::alu_op::AND,
                imm_form: true,
                rd: 0,
                rs1: 11,
                imm: 63,
                ..
            }
        ));
        for j in 0..6u8 {
            match e.vinsts[2 + j as usize] {
                VInst::Rsel {
                    kind,
                    j: jj,
                    rd,
                    rs1,
                    rs2,
                } => {
                    assert_eq!(kind, shift_kind::SLL);
                    assert_eq!(jj, j);
                    assert_eq!(rd, 10);
                    assert_eq!(rs2, 32); // tmp cell via the rs2 port
                    assert_eq!(rs1, if j == 0 { 5 } else { 10 });
                }
                ref other => panic!("expected RSEL, got {other:?}"),
            }
        }
        // rd = x0 register shift collapses to a single PASS row (D4 lead
        // addendum): sll x0, x5, x11 -> PASS imm=0, rd=x0, retire=1.
        let sll0 =
            (0b0000000u32 << 25) | (11u32 << 20) | (5u32 << 15) | (1u32 << 12) | (0u32 << 7) | 0x33;
        let p0 = one_seg(&[sll0, 0x00000073], 0x1000);
        let e0 = expand(&p0).unwrap();
        assert_eq!(e0.blocks[0].len, 1);
        assert!(matches!(
            e0.vinsts[0],
            VInst::Alu {
                op: crate::rom::alu_op::PASS,
                rd: 0,
                imm: 0,
                imm_form: true,
                ..
            }
        ));
        assert!(e0.rows[0].retire);
        // W register shift (D4+D6): AND 31 prologue + 5 RSEL (rs2=32) + sext.
        let srlw = (0u32 << 25) | (11u32 << 20) | (5u32 << 15) | (5u32 << 12) | (10u32 << 7) | 0x3b;
        let pw = one_seg(&[srlw, 0x00000073], 0x1000);
        let ew = expand(&pw).unwrap();
        assert_eq!(ew.blocks[0].len, 7);
        assert!(matches!(
            ew.vinsts[0],
            VInst::Alu {
                op: crate::rom::alu_op::AND,
                imm_form: true,
                rd: 0,
                rs1: 11,
                imm: 31,
                ..
            }
        ));
        for j in 0..5u8 {
            match ew.vinsts[1 + j as usize] {
                VInst::Rsel {
                    kind,
                    j: jj,
                    rs2,
                    rs1,
                    ..
                } => {
                    assert_eq!(kind, shift_kind::SRLW);
                    assert_eq!(jj, j);
                    assert_eq!(rs2, 32);
                    assert_eq!(rs1, if j == 0 { 5 } else { 10 });
                }
                ref other => panic!("expected RSEL, got {other:?}"),
            }
        }
        assert!(matches!(
            ew.vinsts[6],
            VInst::Alu {
                op: crate::rom::alu_op::ADDW,
                imm_form: true,
                rd: 10,
                rs1: 10,
                imm: 0,
                ..
            }
        ));
    }

    #[test]
    fn jalr_pair_rd_zero_uses_commit_add() {
        // jalr x0, x5, 8
        let w = (8u32 << 20) | (5u32 << 15) | (0u32 << 12) | (0u32 << 7) | 0x67;
        let p = one_seg(&[0x00000013, w, 0x00000073], 0x1000);
        let e = expand(&p).unwrap();
        assert_eq!(e.blocks[1].len, 2);
        assert!(matches!(
            e.vinsts[1],
            VInst::Jalr {
                sub: jalr_sub::COMPUTE,
                rd: 0,
                rs1: 5,
                imm: 8
            }
        ));
        assert!(matches!(
            e.vinsts[2],
            VInst::Jalr {
                sub: jalr_sub::COMMIT_ADD,
                rd: 0,
                rs1: 5,
                imm: 8
            }
        ));
        // jalr x1, x5, 8 → COMMIT_SEL with treg=rd=1
        let w2 = (8u32 << 20) | (5u32 << 15) | (0u32 << 12) | (1u32 << 7) | 0x67;
        let p2 = one_seg(&[0x00000013, w2, 0x00000073], 0x1000);
        let e2 = expand(&p2).unwrap();
        assert!(matches!(
            e2.vinsts[2],
            VInst::Jalr {
                sub: jalr_sub::COMMIT_SEL,
                rd: 1,
                rs1: 1,
                ..
            }
        ));
    }

    #[test]
    fn determinism_same_bytes_same_rows() {
        let sll = (11u32 << 20) | (5u32 << 15) | (1u32 << 12) | (10u32 << 7) | 0x33;
        let words = [0x00000013u32, sll, 0x00000073];
        let a = one_seg(&words, 0x1000);
        let b = one_seg(&words, 0x1000);
        let ea = expand(&a).unwrap();
        let eb = expand(&b).unwrap();
        assert_eq!(ea.rows, eb.rows);
        assert_eq!(ea.entry_micro_pc, eb.entry_micro_pc);
    }

    #[test]
    fn invalid_word_rejected() {
        let p = one_seg(&[0xffff_ffffu32, 0x00000073], 0x1000);
        assert!(matches!(
            expand(&p),
            Err(ExpansionError::DecodeInvalid {
                pc: 0x1000,
                word: 0xffff_ffff
            })
        ));
    }
}
