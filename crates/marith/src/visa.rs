//! marith virtual ISA v1 — the micro-class set and the bit layout of the
//! `fetch`, `alu`, and `flags` segments. PROPOSAL pending vm-rom's
//! docs/VIRTUAL-ISA.md (see questions page); all remapping on merge is
//! confined to this module.
//!
//! # Micro-classes (fetch CLASS one-hot, 16 slots)
//!
//! Each virtual cycle executes ONE micro-instruction; RV64I instructions
//! expand (vm-rom) into ≥1 steps; the step that completes a guest
//! instruction carries VALID=1 (retired increments on it).
//!
//! | slot | class | semantics (one cycle) |
//! |------|-------|------------------------|
//! | 0  | ALU    | rd = op(rs1v, B): add/sub/xor/or/and/slt/sltu; B = bsel(rs2v, imm, ~rs2v, ~imm, 0) |
//! | 1  | WADD   | rd = sext32(rs1v + B + cin) — addw/subw/addiw |
//! | 2  | IMM    | rd = imm (LUI, AUIPC and JAL/JALR links are baked constants) |
//! | 3  | LOAD   | addr = rs1v+imm; rd = select+sext(ram_r, addr[2:0], op) |
//! | 4  | STORE  | addr = rs1v+imm; binds store_copy/ram_wa/lowbits; ram_wv via Router |
//! | 5  | SHIFT  | RSEL: rd = sel ? shift_out : rs1v; sel = Σ_{k<6} OPOH[k]·rs2v[k] ⊕ OPOH[6] (k = shamt bit for register shifts; 6 = static) |
//! | 6  | BRANCH | flags eq/lt/ltu from (rs1v, ~rs2v, cin=1) wiring; TAKEN = cond(op); pc' = taken ? npc_t : npc_u |
//! | 7  | JAL    | rd = imm (link); TAKEN≡1; pc' = npc_t |
//! | 8  | JALR   | rd = imm (link); pc' = addr & ~1 (addr = rs1v+imm) |
//! | 9  | ECALL  | rs1=a7 (kind), rs2=a0, rs3=a1 (third port: requested from vm-rom); behaviors per kind |
//! | 10 | FENCE  | no-op, VALID=1 |
//!
//! ECALL kinds (decoded into flags ECALL_OH one-hot over low 7 bits of rs1v
//! with the high 57 bits range-checked to zero): slots 1,2,3,93.
//!
//! # fetch segment layout (width = 128 + 2·a_rom)
//!
//! | field | bits | rel offset | meaning |
//! |-------|------|-----------|---------|
//! | CLASS | 16 | 0 | micro-class one-hot |
//! | OP | 8 | 16 | sub-opcode (per class; SHIFT: shamt-bit index 0..5, 6=static) |
//! | VALID | 1 | 24 | retires a guest instruction |
//! | WE | 1 | 25 | rd write-enable (ROM bakes rd≠0) |
//! | BSEL | 3 | 26 | 0=rs2v 1=imm 2=~rs2v 3=~imm 4=zero |
//! | IMM | 64 | 29 | immediate / baked constant / link value |
//! | RS1/RS2/RD | 5 each | 93/98/103 | register indices (for aux one-hots) |
//! | ROUTE_LO/HI | 8 each | 108/116 | shift-routing one-hot pair factors (Router) |
//! | PCSRC | 2 | 124 | 0=seq(npc_u) 1=branch-select 2=jalr(addr&~1) 3=latch |
//! | MEM | 2 | 126 | 0=none 1=read 2=write |
//! | NPC_U | a_rom | 128 | sequential next micro-pc |
//! | NPC_T | a_rom | 128+a_rom | taken/alt next micro-pc |

/// Micro-class slots (fetch CLASS one-hot indices).
pub mod class {
    pub const ALU: u32 = 0;
    pub const WADD: u32 = 1;
    pub const IMM: u32 = 2;
    pub const LOAD: u32 = 3;
    pub const STORE: u32 = 4;
    pub const SHIFT: u32 = 5;
    pub const BRANCH: u32 = 6;
    pub const JAL: u32 = 7;
    pub const JALR: u32 = 8;
    pub const ECALL: u32 = 9;
    pub const FENCE: u32 = 10;
    pub const COUNT: u32 = 11;
    pub const OH_W: u32 = 16;
}

/// ALU sub-opcodes (OP field for class ALU).
pub mod alu_op {
    pub const ADD: u32 = 0;
    pub const SUB: u32 = 1;
    pub const XOR: u32 = 2;
    pub const OR: u32 = 3;
    pub const AND: u32 = 4;
    pub const SLT: u32 = 5;
    pub const SLTU: u32 = 6;
}

/// LOAD sub-opcodes (OP field for class LOAD).
pub mod load_op {
    pub const LB: u32 = 0;
    pub const LBU: u32 = 1;
    pub const LH: u32 = 2;
    pub const LHU: u32 = 3;
    pub const LW: u32 = 4;
    pub const LWU: u32 = 5;
    pub const LD: u32 = 6;
}

/// STORE sub-opcodes (OP field for class STORE; also fixes lowbits width mode).
pub mod store_op {
    pub const SB: u32 = 0;
    pub const SH: u32 = 1;
    pub const SW: u32 = 2;
    pub const SD: u32 = 3;
}

/// BRANCH sub-opcodes (OP field for class BRANCH).
pub mod branch_op {
    pub const BEQ: u32 = 0;
    pub const BNE: u32 = 1;
    pub const BLT: u32 = 2;
    pub const BGE: u32 = 3;
    pub const BLTU: u32 = 4;
    pub const BGEU: u32 = 5;
}

/// BSEL codes.
pub mod bsel {
    pub const RS2: u32 = 0;
    pub const IMM: u32 = 1;
    pub const NOT_RS2: u32 = 2;
    pub const NOT_IMM: u32 = 3;
    pub const ZERO: u32 = 4;
}

/// PCSRC codes.
pub mod pcsrc {
    pub const SEQ: u32 = 0;
    pub const BRANCH: u32 = 1;
    pub const JALR: u32 = 2;
    pub const LATCH: u32 = 3;
}

/// MEM codes.
pub mod mem {
    pub const NONE: u32 = 0;
    pub const READ: u32 = 1;
    pub const WRITE: u32 = 2;
}

/// ECALL kind slots in flags ECALL_OH (one-hot over kinds; slot 0 = none).
pub mod ecall_kind {
    pub const NONE: u32 = 0;
    pub const GET_LEN: u32 = 1; // a7=1: a0 := 32
    pub const READ_INPUT: u32 = 2; // a7=2: a0 := LE word from public x at offset a0
    pub const WRITE_OUTPUT: u32 = 3; // a7=3: append low a1 bytes of a0 to tape
    pub const EXIT: u32 = 4; // a7=93: halt iff a0=0
    pub const OH_W: u32 = 8;
}

/// Relative offsets inside the fetch segment (see table above).
#[derive(Clone, Copy, Debug)]
pub struct FetchOfs {
    pub class: u32,   // 16
    pub op: u32,      // 8
    pub valid: u32,   // 1
    pub we: u32,      // 1
    pub bsel: u32,    // 3
    pub imm: u32,     // 64
    pub rs1: u32,     // 5
    pub rs2: u32,     // 5
    pub rd: u32,      // 5
    pub route_lo: u32, // 8
    pub route_hi: u32, // 8
    pub pcsrc: u32,   // 2
    pub mem: u32,     // 2
    pub npc_u: u32,   // a_rom
    pub npc_t: u32,   // a_rom
    pub width: u32,
}

impl FetchOfs {
    pub fn new(a_rom: u32) -> FetchOfs {
        FetchOfs {
            class: 0,
            op: 16,
            valid: 24,
            we: 25,
            bsel: 26,
            imm: 29,
            rs1: 93,
            rs2: 98,
            rd: 103,
            route_lo: 108,
            route_hi: 116,
            pcsrc: 124,
            mem: 126,
            npc_u: 128,
            npc_t: 128 + a_rom,
            width: 128 + 2 * a_rom,
        }
    }
}

/// Relative offsets inside the alu segment (exact width 707; every block
/// documented; the adder is the shared 64-bit ripple adder over (rs1v, B,
/// CIN), where SUB/SLT*/BRANCH wiring uses B=~rs2v, CIN=1).
pub mod alu_bits {
    /// B operand, 64 bits: output of the BSEL mux.
    pub const B: u32 = 0;
    /// carry-in bit (1 exactly for sub-family wiring).
    pub const CIN: u32 = 64;
    /// carries c_1..c_64 (c_{i+1} = maj(rs1v_i, B_i, c_i), c_0 = CIN);
    /// COUT = CARRY bit 63 (= c_64).
    pub const CARRY: u32 = 65; // 64 bits
    /// sum bits sum_i = rs1v_i ⊕ B_i ⊕ c_i (also the load/store/jalr addr).
    pub const SUM: u32 = 129; // 64 bits
    /// AND tree leaf products o_i = rs1v_i · B_i (used by or/and logic ops).
    pub const ANDT: u32 = 193; // 64 bits
    /// final out-mux output (the word rd is written with, pre-WE).
    pub const OUT: u32 = 257; // 64 bits
    /// load byte-select one-hot (8 bits): sel_k ⟺ addr[2:0] == k.
    pub const LDSEL: u32 = 321; // 8 bits
    /// load result after byte select + sign extension.
    pub const LDEXT: u32 = 329; // 64 bits
    /// eq(rs1v, rs2v) AND-tree internals (63 nodes; root = last bit).
    pub const EQ12: u32 = 393; // 63 bits
    /// eq(rs2v, 0) AND-tree internals (63 nodes).
    pub const EQ2Z: u32 = 456; // 63 bits
    /// branch pc-delta temp: WDEL = TAKEN·(NPC_T ⊕ NPC_U), a_rom bits.
    pub const WDEL: u32 = 519; // 32 bits
    /// SGN = rs1v_63 ⊕ rs2v_63 (signed-compare helper).
    pub const SGN: u32 = 551;
    /// LT1 = SGN · rs1v_63.
    pub const LT1: u32 = 552;
    /// LT2 = (1⊕SGN) · (1⊕COUT)  [ltu = 1⊕COUT under sub wiring].
    pub const LT2: u32 = 553;
    /// high-zero tree: all of rs1v[7..64] are zero (a7 range), 56 nodes.
    pub const KINDZ: u32 = 554; // 56 bits
    /// kind eq-trees: eq(low7(rs1v), k) for k ∈ {1,2,3,93}: 4 × 6 nodes.
    pub const KINDEQ: u32 = 610; // 24 bits
    /// OP one-hot decode (8 bits).
    pub const OPOH: u32 = 634; // 8 bits
    /// RSEL selector bit: sel = Σ_{k<6} OPOH[k]·rs2v[k] ⊕ OPOH[6].
    pub const RSELSEL: u32 = 642;
    /// RSEL packed select temp: RSELT = sel·(rs1v ⊕ shift_out) (64 bits).
    pub const RSELT: u32 = 643; // 64 bits
    /// exact alu width.
    pub const WIDTH: u32 = 707;
}

/// Additional flags bits beyond layout::flags_bits (STORE_EN).
pub mod flags_ext {
    /// store-enable (mem write) — linear in fetch MEM bits.
    pub const STORE_EN: u32 = 14;
}

/// Which micro-classes exist (machine config for the builders).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MachineConfig {
    pub has_alu: bool,
    pub has_wadd: bool,
    pub has_imm: bool,
    pub has_load: bool,
    pub has_store: bool,
    pub has_shift: bool,
    pub has_branch: bool,
    pub has_jal: bool,
    pub has_jalr: bool,
    pub has_ecall: bool,
    pub has_fence: bool,
}

impl MachineConfig {
    /// Full RV64I machine.
    pub const FULL: MachineConfig = MachineConfig {
        has_alu: true,
        has_wadd: true,
        has_imm: true,
        has_load: true,
        has_store: true,
        has_shift: true,
        has_branch: true,
        has_jal: true,
        has_jalr: true,
        has_ecall: true,
        has_fence: true,
    };

    pub fn class_enabled(&self, c: u32) -> bool {
        match c {
            class::ALU => self.has_alu,
            class::WADD => self.has_wadd,
            class::IMM => self.has_imm,
            class::LOAD => self.has_load,
            class::STORE => self.has_store,
            class::SHIFT => self.has_shift,
            class::BRANCH => self.has_branch,
            class::JAL => self.has_jal,
            class::JALR => self.has_jalr,
            class::ECALL => self.has_ecall,
            class::FENCE => self.has_fence,
            _ => false,
        }
    }

    pub fn to_bits(&self) -> [u8; class::COUNT as usize] {
        let mut b = [0u8; class::COUNT as usize];
        for c in 0..class::COUNT as usize {
            b[c] = self.class_enabled(c as u32) as u8;
        }
        b
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fetch_layout_consistent() {
        for a in [8u32, 12, 16, 20] {
            let f = FetchOfs::new(a);
            assert_eq!(f.npc_t, f.npc_u + a);
            assert_eq!(f.width, f.npc_t + a);
            assert_eq!(f.width, 128 + 2 * a);
            // fields are disjoint and ordered
            assert!(f.op + 8 <= f.valid);
            assert!(f.bsel + 3 <= f.imm);
            assert!(f.imm + 64 <= f.rs1);
            assert!(f.rd + 5 <= f.route_lo);
            assert!(f.mem + 2 <= f.npc_u);
        }
    }

    #[test]
    fn alu_blocks_disjoint() {
        use alu_bits::*;
        let blocks: [(u32, u32); 16] = [
            (B, 64),
            (CIN, 1),
            (CARRY, 64),
            (SUM, 64),
            (ANDT, 64),
            (OUT, 64),
            (LDSEL, 8),
            (LDEXT, 64),
            (EQ12, 63),
            (EQ2Z, 63),
            (WDEL, 32),
            (SGN, 1),
            (LT1, 1),
            (LT2, 1),
            (OPOH, 8),
            (RSELT, 64),
        ];
        // KINDZ/KINDZ+56 == KINDEQ, RSELSEL checked separately
        let mut ranges: Vec<(u32, u32)> = blocks.to_vec();
        ranges.push((KINDZ, 56));
        ranges.push((RSELSEL, 1));
        let mut sorted = ranges.clone();
        sorted.sort();
        for w in sorted.windows(2) {
            assert!(w[0].0 + w[0].1 <= w[1].0, "overlap");
        }
        assert_eq!(RSELT + 64, WIDTH);
        assert_eq!(KINDEQ + 24, OPOH);
    }

    #[test]
    fn machine_config_class_map() {
        let m = MachineConfig::FULL;
        for c in 0..class::COUNT {
            assert!(m.class_enabled(c));
        }
        assert!(!m.class_enabled(class::COUNT));
        let bits = m.to_bits();
        assert!(bits.iter().all(|&b| b == 1));
    }
}
