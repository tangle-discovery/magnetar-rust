//! ROM — the public bytecode table of the virtual-instruction layer.
//!
//! Implements the row bit layout of docs/VIRTUAL-ISA.md §2: fixed-width rows
//! `{ class one-hot, rd/rs1/rs2 (6-bit cell indices), imm, npc pair, selector
//! pair, width, alu_op/cond/ldk/jalr_sub/retire, pc }`, pow2-padded, HALT
//! last and self-looping, reachable only from an ECALL row's taken path.
//!
//! The ROM is a pure function of the program: build it only through
//! [`Rom::build`] from an [`crate::virt::Expansion`].

use crate::virt::Expansion;

/// Number of class one-hot lanes (docs/VIRTUAL-ISA.md §1).
pub const CLASS_LANES: usize = 16;

/// Register-file cell indices (D4): the rd/rs1/rs2 row fields are 6-bit cell
/// indices into the 64-cell register file. Cells 0..31 are the architectural
/// x0..x31 (reads of cell 0 forced 0; ANY architectural write with rd = x0
/// stores its value into cell 32), cell 32 is `tmp` (the most recent
/// discarded-write value; read normally through any port), and cells 33..63
/// are reserved and permanently zero.
pub const TMP_CELL: u8 = 32;

/// Class lanes (bit index in the class one-hot field).
pub mod class_lane {
    pub const ALU: u8 = 0;
    pub const OPW: u8 = 1;
    pub const LUI: u8 = 2;
    pub const AUIPC: u8 = 3;
    pub const LOAD: u8 = 4;
    pub const STORE: u8 = 5;
    pub const SHIFTI: u8 = 6;
    pub const RSEL: u8 = 7;
    pub const BRANCH: u8 = 8;
    pub const JAL: u8 = 9;
    pub const JALR: u8 = 10;
    pub const ECALL: u8 = 11;
    pub const HALT: u8 = 12;
    pub const FAULT: u8 = 13;
    pub const PAD: u8 = 14;
    // lane 15 reserved
}

/// ALU op codes (docs/VIRTUAL-ISA.md §1.1).
pub mod alu_op {
    pub const ADD: u8 = 0;
    pub const SUB: u8 = 1;
    pub const XOR: u8 = 2;
    pub const OR: u8 = 3;
    pub const AND: u8 = 4;
    pub const SLT: u8 = 5;
    pub const SLTU: u8 = 6;
    pub const ADDW: u8 = 7;
    pub const SUBW: u8 = 8;
    pub const PASS: u8 = 9;
}

/// Branch condition codes (docs/VIRTUAL-ISA.md §1.6).
pub mod cond {
    pub const BEQ: u8 = 0;
    pub const BNE: u8 = 1;
    pub const BLT: u8 = 2;
    pub const BGE: u8 = 3;
    pub const BLTU: u8 = 4;
    pub const BGEU: u8 = 5;
}

/// Load kind codes (docs/VIRTUAL-ISA.md §1.2).
pub mod ldk {
    pub const LB: u8 = 0;
    pub const LH: u8 = 1;
    pub const LW: u8 = 2;
    pub const LD: u8 = 3;
    pub const LBU: u8 = 4;
    pub const LHU: u8 = 5;
    pub const LWU: u8 = 6;
}

/// JALR sub-step codes (docs/VIRTUAL-ISA.md §1.8).
pub mod jalr_sub {
    pub const COMPUTE: u8 = 0;
    pub const COMMIT_SEL: u8 = 1;
    pub const COMMIT_ADD: u8 = 2;
}

/// One ROM row: named fields; the bit view is [`RomRow::bits_at`] /
/// [`Rom::column_bits`]. Canonical zeros in unused fields (docs §2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RomRow {
    /// Class lane (0..16). One lane per class; see [`class_lane`].
    pub class: u8,
    /// 6-bit destination cell index (0..32 in practice; 32 = tmp is never a
    /// legal rd because rd = x0 writes route to cell 32 by convention).
    pub rd: u8,
    /// 6-bit source cell index (0..31 architectural, 32 tmp).
    pub rs1: u8,
    /// 6-bit source cell index (0..31 architectural, 32 tmp).
    pub rs2: u8,
    /// Two's-complement 64-bit immediate (sign-extended; canonical placement
    /// = the value as u64).
    pub imm: u64,
    /// npc pair: (notTaken, taken) micro-pc indices.
    pub npc_nt: u32,
    pub npc_t: u32,
    /// One-hot 16-bit patterns (1<<value); 0 = "no shift this cycle".
    pub hlo: u16,
    pub hhi: u16,
    /// Store width (0 SB .. 3 SD).
    pub width: u8,
    pub op: u8,
    pub cond: u8,
    pub ldk: u8,
    pub jalr_sub: u8,
    pub retire: bool,
    /// RV64I byte address of the source instruction (0 for PAD/HALT).
    pub pc: u32,
    /// D5: set on EVERY block head — the FIRST row of each RV64I
    /// instruction's block. PAD/HALT rows are never block heads.
    pub is_block_head: bool,
}

impl RomRow {
    /// Canonical zeroed row of a given class.
    pub fn zeroed(class: u8) -> Self {
        RomRow {
            class,
            rd: 0,
            rs1: 0,
            rs2: 0,
            imm: 0,
            npc_nt: 0,
            npc_t: 0,
            hlo: 0,
            hhi: 0,
            width: 0,
            op: 0,
            cond: 0,
            ldk: 0,
            jalr_sub: 0,
            retire: false,
            pc: 0,
            is_block_head: false,
        }
    }

    /// Selector-pair encoding (frozen): hlo = kind*4 + (amount>>4),
    /// hhi = amount & 15, each stored as a one-hot 16-bit pattern.
    pub fn set_routing(&mut self, kind: u8, amount: u8) {
        let hlo = kind * 4 + (amount >> 4);
        let hhi = amount & 15;
        self.hlo = 1 << hlo;
        self.hhi = 1 << hhi;
    }

    /// Row width in bits: 178 + 2*a (docs §2; D4 widened registers to 6-bit
    /// cell indices and dropped sel_snap; D5 adds the is_block_head MSB).
    /// [witness-diet DIET#2, s13-gen2 2026-10-27] +36 pre-decoded one-hot
    /// bits (opoh 16, condoh 8, suboh 4, ldkoh 8) appended after
    /// is_block_head — the paper's own layout (SS5.4 l.1564-1567: "the
    /// bytecode row stores the routing index in two shorter one-hot
    /// fields"); Shout authenticates them with the rest of the row, and the
    /// s1 eq-decode trees die (they pinned public constants).
    pub fn width_bits(a_rom: u32) -> usize {
        214 + 2 * a_rom as usize
    }

    /// Bit `i` of the fixed-width row serialization (LSB-first layout of
    /// docs §2). `a_rom` is the table's address bit count.
    pub fn bits_at(&self, i: usize, a_rom: u32) -> u8 {
        let a = a_rom as usize;
        let get = |v: u64, lo: usize, w: usize| -> u8 {
            if i >= lo && i < lo + w {
                ((v >> (i - lo)) & 1) as u8
            } else {
                0
            }
        };
        // [DIET#2] pre-decoded one-hots: EXACT functions of the serialized
        // row bits (fields masked to their serialized widths, gated by the
        // row's own class lanes), so the decode property holds by
        // construction and needs no witness tree. u64::MAX = "gate off"
        // (never equals a lane index).
        let oh = |hit: u64, lo: usize, w: usize| -> u8 {
            if i >= lo && i < lo + w {
                (hit == (i - lo) as u64) as u8
            } else {
                0
            }
        };
        let op = (self.op as u64) & 15;
        let cond = (self.cond as u64) & 7;
        let jsub = (self.jalr_sub as u64) & 3;
        let ldk = (self.ldk as u64) & 7;
        let gate = |on: bool, v: u64| if on { v } else { u64::MAX };
        let mut b = get(1u64 << self.class, 0, 16)
            | get(self.rd as u64, 16, 6)
            | get(self.rs1 as u64, 22, 6)
            | get(self.rs2 as u64, 28, 6)
            | get(self.imm, 34, 64)
            | get(self.npc_nt as u64, 98, a)
            | get(self.npc_t as u64, 98 + a, a)
            | get(self.hlo as u64, 98 + 2 * a, 16)
            | get(self.hhi as u64, 114 + 2 * a, 16)
            | get(self.width as u64, 130 + 2 * a, 2)
            | get(self.op as u64, 132 + 2 * a, 4)
            | get(self.cond as u64, 136 + 2 * a, 3)
            | get(self.ldk as u64, 139 + 2 * a, 3)
            | get(self.jalr_sub as u64, 142 + 2 * a, 2)
            | get(self.retire as u64, 144 + 2 * a, 1)
            | get(self.pc as u64, 145 + 2 * a, 32)
            | get(self.is_block_head as u64, 177 + 2 * a, 1)
            | oh(op, 178 + 2 * a, 16)
            | oh(gate(self.class == class_lane::BRANCH, cond), 194 + 2 * a, 8)
            | oh(gate(self.class == class_lane::JALR, jsub), 202 + 2 * a, 4)
            | oh(gate(self.class == class_lane::LOAD, ldk), 206 + 2 * a, 8);
        b &= 1;
        b
    }

    /// Full fixed-width serialization (docs §2 layout).
    pub fn to_bits(&self, a_rom: u32) -> Vec<u8> {
        (0..Self::width_bits(a_rom))
            .map(|i| self.bits_at(i, a_rom))
            .collect()
    }
}

/// Every addressable ROM column (one bit per row). Exhaustive over the row
/// fields of docs §2; used by preprocess (column commitments) and tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RomCol {
    /// Class one-hot lane k (0..16).
    ClassLane(u8),
    /// rd cell-index bit i (0..6).
    Rd(u8),
    /// rs1 cell-index bit i (0..6).
    Rs1(u8),
    /// rs2 cell-index bit i (0..6).
    Rs2(u8),
    /// imm bit i (0..64).
    Imm(u8),
    /// npc_notTaken bit i (0..a_rom).
    NpcNotTaken(u8),
    /// npc_taken bit i (0..a_rom).
    NpcTaken(u8),
    /// hlo one-hot lane k (0..16).
    Hlo(u8),
    /// hhi one-hot lane k (0..16).
    Hhi(u8),
    /// store width bit i (0..2).
    Width(u8),
    /// alu_op bit i (0..4).
    AluOp(u8),
    /// cond bit i (0..3).
    Cond(u8),
    /// ldk bit i (0..3).
    Ldk(u8),
    /// jalr_sub bit i (0..2).
    JalrSub(u8),
    Retire,
    /// D5: block-head flag (set on the first row of every RV64I block).
    IsBlockHead,
    /// The HALT class lane (class one-hot bit 12), exposed by name.
    IsHalt,
    /// pc bit i (0..32).
    Pc(u8),
}

/// The padded bytecode table.
#[derive(Clone, Debug)]
pub struct Rom {
    /// log2(row count); rows.len() == 1 << a_rom.
    pub a_rom: u32,
    /// Padded rows; index = micro-pc. Row (1<<a_rom) − 1 is HALT.
    pub rows: Vec<RomRow>,
}

/// Why a ROM could not be built/validated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RomError {
    /// An npc field points outside [0, 2^a_rom).
    NpcOutOfRange { row: usize, npc: u32 },
    /// The HALT row's npc pair is not its own index.
    HaltNotSelfLoop { row: usize, npc: u32 },
    /// A non-ECALL row names the HALT index in an npc field.
    HaltNamedBy { row: u32 },
    /// A class field is not a valid lane (< 16).
    BadClass { row: usize, class: u8 },
    /// A shift class row carries a non-one-hot selector pattern.
    BadSelector { row: usize },
    /// A non-shift class row carries a nonzero selector pattern.
    StraySelector { row: usize },
    /// An ALU/OPW row carries an undefined alu_op (> 9).
    BadAluOp { row: usize, op: u8 },
    /// A BRANCH row carries cond > 5.
    BadCond { row: usize, cond: u8 },
    /// A LOAD row carries ldk > 6.
    BadLdk { row: usize, ldk: u8 },
    /// A JALR row carries jalr_sub > 2.
    BadJalrSub { row: usize, sub: u8 },
    /// A register field names a reserved cell (> 32) or rd names the tmp
    /// cell itself (rd = x0 writes route to cell 32 by convention, so 32 is
    /// never a legal explicit rd).
    ReservedCell { row: usize, field: u8 },
}

impl core::fmt::Display for RomError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        use RomError::*;
        match *self {
            NpcOutOfRange { row, npc } => {
                write!(
                    f,
                    "ROM self-check: npc {npc} of row {row} outside the table"
                )
            }
            HaltNotSelfLoop { row, npc } => {
                write!(f, "ROM self-check: HALT row {row} npc {npc} != own index")
            }
            HaltNamedBy { row } => write!(
                f,
                "ROM self-check: row {row} (not ECALL) names the HALT index"
            ),
            BadClass { row, class } => write!(f, "ROM self-check: row {row} class {class} >= 16"),
            BadSelector { row } => write!(f, "ROM self-check: row {row} selector not one-hot"),
            StraySelector { row } => write!(
                f,
                "ROM self-check: row {row} non-shift class carries selector bits"
            ),
            BadAluOp { row, op } => write!(f, "ROM self-check: row {row} alu_op {op} undefined"),
            BadCond { row, cond } => write!(f, "ROM self-check: row {row} cond {cond} > 5"),
            BadLdk { row, ldk } => write!(f, "ROM self-check: row {row} ldk {ldk} > 6"),
            BadJalrSub { row, sub } => write!(f, "ROM self-check: row {row} jalr_sub {sub} > 2"),
            ReservedCell { row, field } => {
                write!(
                    f,
                    "ROM self-check: row {row} register field {field} names a reserved cell"
                )
            }
        }
    }
}

impl std::error::Error for RomError {}

impl Rom {
    /// Build the padded table from an expansion: append PAD rows up to
    /// 2^a_rom − 1, then the HALT row at index 2^a_rom − 1. `a_rom` comes
    /// from the expansion (dense block rows + 1 for HALT, pow2-rounded).
    pub fn build(exp: &Expansion) -> Rom {
        let a = exp.a_rom;
        let n = 1usize << a;
        let mut rows = exp.rows.clone();
        debug_assert_eq!(rows.len(), exp.row_count as usize);
        rows.resize(n, {
            let r = RomRow::zeroed(class_lane::PAD);
            // PAD rows self-loop (in-table, never HALT), retire=0.
            // npc fixed below once the row's own index is known.
            r
        });
        for i in exp.row_count as usize..n - 1 {
            rows[i].npc_nt = i as u32;
            rows[i].npc_t = i as u32;
        }
        let halt = (n - 1) as u32;
        let mut h = RomRow::zeroed(class_lane::HALT);
        h.npc_nt = halt;
        h.npc_t = halt;
        rows[n - 1] = h;
        Rom { a_rom: a, rows }
    }

    /// The HALT micro-pc (last row).
    pub fn halt_pc(&self) -> u32 {
        (1u32 << self.a_rom) - 1
    }

    /// One bit per row for a column.
    pub fn column_bits(&self, col: RomCol) -> Vec<u8> {
        let bit = |r: &RomRow| -> u8 {
            use RomCol::*;
            match col {
                ClassLane(k) => (r.class == k) as u8,
                Rd(i) => (r.rd >> i) & 1,
                Rs1(i) => (r.rs1 >> i) & 1,
                Rs2(i) => (r.rs2 >> i) & 1,
                Imm(i) => ((r.imm >> i) & 1) as u8,
                NpcNotTaken(i) => ((r.npc_nt >> i) & 1) as u8,
                NpcTaken(i) => ((r.npc_t >> i) & 1) as u8,
                Hlo(k) => ((r.hlo >> k) & 1) as u8,
                Hhi(k) => ((r.hhi >> k) & 1) as u8,
                Width(i) => (r.width >> i) & 1,
                AluOp(i) => (r.op >> i) & 1,
                Cond(i) => (r.cond >> i) & 1,
                Ldk(i) => (r.ldk >> i) & 1,
                JalrSub(i) => (r.jalr_sub >> i) & 1,
                Retire => r.retire as u8,
                IsBlockHead => r.is_block_head as u8,
                IsHalt => (r.class == class_lane::HALT) as u8,
                Pc(i) => ((r.pc >> i) & 1) as u8,
            }
        };
        self.rows.iter().map(|r| bit(r)).collect()
    }

    /// Self-check per docs §2/§4: every npc inside the table; HALT npc ==
    /// own index; only ECALL rows name the HALT index; class fields valid;
    /// selector pairs one-hot exactly on SHIFTI/RSEL rows; coded sub-fields
    /// in range.
    pub fn selfcheck(&self) -> Result<(), RomError> {
        let n = (1u32 << self.a_rom) - 1;
        for (i, r) in self.rows.iter().enumerate() {
            let i = i as u32;
            if r.class >= 16 {
                return Err(RomError::BadClass {
                    row: i as usize,
                    class: r.class,
                });
            }
            // D4 cell convention: 0..31 architectural, 32 tmp (rs2/rs1 port
            // only), 33..63 reserved-zero — no row may name a reserved cell,
            // and rd never names tmp explicitly.
            if r.rd > TMP_CELL {
                return Err(RomError::ReservedCell {
                    row: i as usize,
                    field: r.rd,
                });
            }
            if r.rs1 > TMP_CELL || r.rs2 > TMP_CELL || r.rd == TMP_CELL {
                return Err(RomError::ReservedCell {
                    row: i as usize,
                    field: r.rd.max(r.rs1).max(r.rs2),
                });
            }
            if r.npc_nt > n || r.npc_t > n {
                return Err(RomError::NpcOutOfRange {
                    row: i as usize,
                    npc: r.npc_nt.max(r.npc_t),
                });
            }
            let is_halt = r.class == class_lane::HALT;
            let is_ecall = r.class == class_lane::ECALL;
            if is_halt {
                if r.npc_nt != i || r.npc_t != i {
                    return Err(RomError::HaltNotSelfLoop {
                        row: i as usize,
                        npc: r.npc_nt,
                    });
                }
            } else if is_ecall {
                // ECALL rows: only the taken slot may name HALT (the 93/a0==0
                // path); the not-taken slot must stay inside the blocks.
                if r.npc_nt == n {
                    return Err(RomError::HaltNamedBy { row: i });
                }
            } else if r.npc_nt == n || r.npc_t == n {
                return Err(RomError::HaltNamedBy { row: i });
            }
            let shift_row = r.class == class_lane::SHIFTI || r.class == class_lane::RSEL;
            if shift_row {
                if r.hlo == 0 || r.hlo.count_ones() != 1 || r.hhi == 0 || r.hhi.count_ones() != 1 {
                    return Err(RomError::BadSelector { row: i as usize });
                }
            } else if r.hlo != 0 || r.hhi != 0 {
                return Err(RomError::StraySelector { row: i as usize });
            }
            match r.class {
                x if x == class_lane::ALU || x == class_lane::OPW => {
                    if r.op > alu_op::PASS {
                        return Err(RomError::BadAluOp {
                            row: i as usize,
                            op: r.op,
                        });
                    }
                }
                x if x == class_lane::BRANCH => {
                    if r.cond > cond::BGEU {
                        return Err(RomError::BadCond {
                            row: i as usize,
                            cond: r.cond,
                        });
                    }
                }
                x if x == class_lane::LOAD => {
                    if r.ldk > ldk::LWU {
                        return Err(RomError::BadLdk {
                            row: i as usize,
                            ldk: r.ldk,
                        });
                    }
                }
                x if x == class_lane::JALR => {
                    if r.jalr_sub > jalr_sub::COMMIT_ADD {
                        return Err(RomError::BadJalrSub {
                            row: i as usize,
                            sub: r.jalr_sub,
                        });
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn row_bit_layout_matches_spec_ranges() {
        // docs §2 (D4+D5): a_rom = 4 ⇒ width 178 + 8 = 186 bits; spot-check
        // fields at their shifted positions. [witness-diet DIET#2, s13-gen2
        // 2026-10-27] +36 pre-decoded one-hot bits ⇒ width 214 + 8 = 222.
        let a = 4u32;
        assert_eq!(RomRow::width_bits(a), 222);
        let mut r = RomRow::zeroed(class_lane::STORE);
        r.width = 3; // SD
        r.rs2 = 5;
        r.rs1 = 32; // tmp via the rs1 port (6-bit field)
        r.imm = u64::MAX; // -1
        r.pc = 0x1234_5678;
        r.is_block_head = true; // D5 MSB
        assert_eq!(r.bits_at(5, a), 1); // class lane STORE
        assert_eq!(r.bits_at(28 + 0, a), 1); // rs2 cell bit 0 = 1
        assert_eq!(r.bits_at(28 + 2, a), 1); // rs2 cell bit 2 = 1
        assert_eq!(r.bits_at(22 + 5, a), 1); // rs1 = cell 32: bit 5 set
        assert_eq!(r.bits_at(34 + 63, a), 1); // imm sign bit
        assert_eq!(r.bits_at(130 + 2 * a as usize + 1, a), 1); // width bit 1
        assert_eq!(r.bits_at(0, a), 0); // not ALU lane
        assert_eq!(r.bits_at(177 + 2 * a as usize, a), 1); // is_block_head MSB
                                                           // [DIET#2] pre-decoded one-hots: op 0 ⇒ opoh lane 0 (ungated
                                                           // exact-one); a STORE row ⇒ condoh/suboh/ldkoh all-zero (gates off).
        let opoh0 = 178 + 2 * a as usize;
        assert_eq!(r.bits_at(opoh0, a), 1);
        assert_eq!(r.bits_at(opoh0 + 7, a), 0);
        let condoh0 = 194 + 2 * a as usize;
        for k in 0..8 {
            assert_eq!(r.bits_at(condoh0 + k, a), 0);
        }
        let suboh0 = 202 + 2 * a as usize;
        for k in 0..4 {
            assert_eq!(r.bits_at(suboh0 + k, a), 0);
        }
        let ldkoh0 = 206 + 2 * a as usize;
        for k in 0..8 {
            assert_eq!(r.bits_at(ldkoh0 + k, a), 0);
        }
        // gated decode on its own class: a BRANCH row with cond 3 ⇒
        // condoh lane 3 fires.
        let mut br = RomRow::zeroed(class_lane::BRANCH);
        br.cond = 3;
        assert_eq!(br.bits_at(194 + 2 * a as usize + 3, a), 1);
        assert_eq!(br.bits_at(194 + 2 * a as usize + 2, a), 0);
        // full serialization width and a round-trip spot check
        let bits = r.to_bits(a);
        assert_eq!(bits.len(), 222);
        assert_eq!(bits[145 + 2 * a as usize + 20], 1); // pc bit 20
    }

    #[test]
    fn diet2_predecode_is_exact_decode_of_serialized_fields() {
        // The pre-decoded one-hots are EXACTLY the eq-decodes of the
        // serialized row bits (fields masked to serialized width), gated
        // by the row's own class lanes — the property the s1 eq-trees used
        // to pin on the witness side (s13-gen2, DIET#2).
        let a = 6u32;
        let mut checks = 0;
        for class in 0u8..16 {
            for op in [0u8, 1, 7, 15, 16, 39] {
                for cond in [0u8, 3, 7, 9] {
                    for js in [0u8, 2, 5] {
                        for ldk in [0u8, 4, 7, 11] {
                            let mut r = RomRow::zeroed(class);
                            r.op = op;
                            r.cond = cond;
                            r.jalr_sub = js;
                            r.ldk = ldk;
                            for k in 0..16u16 {
                                let want = ((op & 15) == k as u8) as u8;
                                assert_eq!(
                                    r.bits_at(178 + 2 * a as usize + k as usize, a),
                                    want,
                                    "opoh class={class} op={op} k={k}"
                                );
                                checks += 1;
                            }
                            for k in 0..8u16 {
                                let want =
                                    (class == class_lane::BRANCH && (cond & 7) == k as u8) as u8;
                                assert_eq!(
                                    r.bits_at(194 + 2 * a as usize + k as usize, a),
                                    want,
                                    "condoh class={class} cond={cond} k={k}"
                                );
                                checks += 1;
                            }
                            for k in 0..4u16 {
                                let want = (class == class_lane::JALR && (js & 3) == k as u8) as u8;
                                assert_eq!(
                                    r.bits_at(202 + 2 * a as usize + k as usize, a),
                                    want,
                                    "suboh class={class} js={js} k={k}"
                                );
                                checks += 1;
                            }
                            for k in 0..8u16 {
                                let want =
                                    (class == class_lane::LOAD && (ldk & 7) == k as u8) as u8;
                                assert_eq!(
                                    r.bits_at(206 + 2 * a as usize + k as usize, a),
                                    want,
                                    "ldkoh class={class} ldk={ldk} k={k}"
                                );
                                checks += 1;
                            }
                        }
                    }
                }
            }
        }
        assert!(checks > 1000);
    }

    #[test]
    fn routing_encoding_is_frozen_pair() {
        let mut r = RomRow::zeroed(class_lane::SHIFTI);
        r.set_routing(2, 33); // SRA by 33: hlo = 2*4 + 2 = 10, hhi = 1
        assert_eq!(r.hlo, 1 << 10);
        assert_eq!(r.hhi, 1 << 1);
        r.set_routing(0, 15);
        assert_eq!(r.hlo, 1 << 0);
        assert_eq!(r.hhi, 1 << 15);
    }
}
