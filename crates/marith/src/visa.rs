//! Virtual-ISA facing layout: the fetch (= ROM row) field offsets of
//! docs/VIRTUAL-ISA.md §2, the alu/flags sub-block offsets of the marith
//! witness, and the machine config for the s1/s2 builders.
//!
//! RECONCILED with vm-rom's binding spec (merged): fetch IS the ROM row
//! (width 175 + 2·a_rom); class lanes / op codes are re-exported from
//! `mvm::rom`. The alu/flags blocks below are marith's own (frozen with the
//! width table in layout.rs).
//!
//! ECALL NOTE (Q-rom-1, questions page): the ECALL RomRow currently has
//! rs1=rs2=0, so StepRecord.rs1v/rs2v are 0 on ecall cycles. The trace
//! builder reconstructs the architectural a7/a0/a1 (shadow register file over
//! the write log) and writes them into the row's rs1v/rs2v/RSELB-style
//! ecall ports; the circuit constrains against those. When vm-rom lands
//! rs1=17/rs2=10 (+rs3v), only `trace::ecall_ports` changes.

use mvm::rom::{alu_op as aop, class_lane, jalr_sub as jsub, ldk};

/// Class lanes (re-exported; docs §1).
pub mod class {
    pub const ALU: u32 = super::class_lane::ALU as u32;
    pub const OPW: u32 = super::class_lane::OPW as u32;
    pub const LUI: u32 = super::class_lane::LUI as u32;
    pub const AUIPC: u32 = super::class_lane::AUIPC as u32;
    pub const LOAD: u32 = super::class_lane::LOAD as u32;
    pub const STORE: u32 = super::class_lane::STORE as u32;
    pub const SHIFTI: u32 = super::class_lane::SHIFTI as u32;
    pub const RSEL: u32 = super::class_lane::RSEL as u32;
    pub const BRANCH: u32 = super::class_lane::BRANCH as u32;
    pub const JAL: u32 = super::class_lane::JAL as u32;
    pub const JALR: u32 = super::class_lane::JALR as u32;
    pub const ECALL: u32 = super::class_lane::ECALL as u32;
    pub const HALT: u32 = super::class_lane::HALT as u32;
    pub const FAULT: u32 = super::class_lane::FAULT as u32;
    pub const PAD: u32 = super::class_lane::PAD as u32;
    pub const OH_W: u32 = 16;
}

/// ALU op codes (re-exported).
pub mod op {
    pub const ADD: u32 = super::aop::ADD as u32;
    pub const SUB: u32 = super::aop::SUB as u32;
    pub const XOR: u32 = super::aop::XOR as u32;
    pub const OR: u32 = super::aop::OR as u32;
    pub const AND: u32 = super::aop::AND as u32;
    pub const SLT: u32 = super::aop::SLT as u32;
    pub const SLTU: u32 = super::aop::SLTU as u32;
    pub const ADDW: u32 = super::aop::ADDW as u32;
    pub const SUBW: u32 = super::aop::SUBW as u32;
    pub const PASS: u32 = super::aop::PASS as u32;
    pub const OH_W: u32 = 16;
}

/// LOAD kinds (re-exported; ldk codes 0..=6).
pub mod loadk {
    pub const LB: u32 = super::ldk::LB as u32;
    pub const LH: u32 = super::ldk::LH as u32;
    pub const LW: u32 = super::ldk::LW as u32;
    pub const LD: u32 = super::ldk::LD as u32;
    pub const LBU: u32 = super::ldk::LBU as u32;
    pub const LHU: u32 = super::ldk::LHU as u32;
    pub const LWU: u32 = super::ldk::LWU as u32;
}

/// JALR sub-steps (re-exported).
pub mod jsubc {
    pub const COMPUTE: u32 = super::jsub::COMPUTE as u32;
    pub const COMMIT_SEL: u32 = super::jsub::COMMIT_SEL as u32;
    pub const COMMIT_ADD: u32 = super::jsub::COMMIT_ADD as u32;
}

/// Branch condition codes (docs §1.6).
pub mod cond {
    pub const BEQ: u32 = 0;
    pub const BNE: u32 = 1;
    pub const BLT: u32 = 2;
    pub const BGE: u32 = 3;
    pub const BLTU: u32 = 4;
    pub const BGEU: u32 = 5;
    pub const OH_W: u32 = 8;
}

/// ECALL kind slots in flags ECALL_OH.
pub mod ecall_kind {
    pub const NONE: u32 = 0;
    pub const GET_LEN: u32 = 1; // a7=1
    pub const READ_INPUT: u32 = 2; // a7=2
    pub const WRITE_OUTPUT: u32 = 3; // a7=3
    pub const EXIT: u32 = 4; // a7=93
    pub const OH_W: u32 = 8;
}

/// Relative offsets inside the fetch segment = the ROM row serialization of
/// docs §2 (D4+D5): class[16] rd[6] rs1[6] rs2[6] imm[64] npc_nt[a] npc_t[a]
/// hlo[16] hhi[16] width[2] op[4] cond[3] ldk[3] jalr_sub[2] retire[1]
/// pc[32] is_block_head[1] opoh[16] condoh[8] suboh[4] ldkoh[8]; total width
/// 214 + 2·a (sel_snap dropped in D4; the RSEL selector reads the tmp cell
/// through the rs2 port; D5 adds the is_block_head MSB consumed by the
/// memory lead's gated by-pc instance; [DIET#2, s13-gen2 2026-10-27] the
/// four pre-decoded one-hot fields ride the PUBLIC ROM row per paper
/// SS5.4 l.1564-1567 — the s1 eq-decode trees and their witness columns
/// die).
#[derive(Clone, Copy, Debug)]
pub struct FetchOfs {
    pub class: u32,
    pub rd: u32,
    pub rs1: u32,
    pub rs2: u32,
    pub imm: u32,
    pub npc_nt: u32,
    pub npc_t: u32,
    pub hlo: u32,
    pub hhi: u32,
    pub width: u32,
    pub op: u32,
    pub cond: u32,
    pub ldk: u32,
    pub jalr_sub: u32,
    pub retire: u32,
    pub pc: u32,
    pub is_block_head: u32,
    /// [DIET#2] pre-decoded one-hots (exact functions of the serialized
    /// op/cond/jalr_sub/ldk bits, gated by the row's own class lanes).
    pub opoh: u32,
    pub condoh: u32,
    pub suboh: u32,
    pub ldkoh: u32,
    pub width_total: u32,
}

impl FetchOfs {
    pub fn new(a_rom: u32) -> FetchOfs {
        let a = a_rom;
        FetchOfs {
            class: 0,
            rd: 16,
            rs1: 22,
            rs2: 28,
            imm: 34,
            npc_nt: 98,
            npc_t: 98 + a,
            hlo: 98 + 2 * a,
            hhi: 114 + 2 * a,
            width: 130 + 2 * a,
            op: 132 + 2 * a,
            cond: 136 + 2 * a,
            ldk: 139 + 2 * a,
            jalr_sub: 142 + 2 * a,
            retire: 144 + 2 * a,
            pc: 145 + 2 * a,
            is_block_head: 177 + 2 * a,
            opoh: 178 + 2 * a,
            condoh: 194 + 2 * a,
            suboh: 202 + 2 * a,
            ldkoh: 206 + 2 * a,
            width_total: 214 + 2 * a,
        }
    }
}

/// Relative offsets inside the alu segment. Blocks (in order):
///
/// | block | width | meaning |
/// |-------|-------|---------|
/// | A | 64 | adder A operand (rs1v, or pc for AUIPC rows) |
/// | B | 64 | adder B operand (raw ⊕ neg, neg on sub-family/branch) |
/// | RAW | 64 | raw second operand (imm if imm_form else rs2v) |
/// | CIN | 1 | adder carry-in (= neg) |
/// | CARRY | 64 | carries c_1..c_64 (COUT = bit 63) |
/// | SUM | 64 | ripple sums (also load/store/jalr addr, link sums) |
/// | M1 | 64 | A_i·B_i (maj product) |
/// | MACT | 64 | c_i·(A_i⊕B_i) (maj product) |
/// | ANDT | 64 | rs1v_i·RAW_i (and/or logic leaf) |
/// | (opoh/condoh/suboh/ldkoh + trees) | (removed) | [DIET#2] the
/// instruction-derived one-hot decodes are PRE-DECODED FIELDS of the public
/// ROM row (fetch segment, Shout-authenticated); the s1 eq-decode trees and
/// their witness columns are gone |
/// | WEO | 4 | rd≠0 or-tree internals (rd is a ROM field but the eq0 tree
/// stays a witness decode for now — the audit did not rank it) |
/// | LDSEL | 8 | load byte-select one-hot over addr[0..3) (DATA-derived:
/// eq3 of the SUM low bits — stays a witness decode) |
/// | LSELB | 64 | selected load bytes (byte k at bits 8k) |
/// | LDEXT | 64 | load result after width-truncate + extension |
/// | EQ12 | 63 | eq(rs1v, rs2v) AND-tree (root = bit 62) |
/// | EQ2Z | 63 | eq(rs2v, 0) AND-tree (root = bit 62) |
/// | SGN,LT1,LT2 | 3 | signed-compare helpers |
/// | SELS | 16 | out-mux selects (one per source, see s1.rs) |
/// | EXIT93 | 1 | class[ECALL]·OH[EXIT]·EQ2Z-root |
/// | HLATCH | 1 | (1⊕halted)·EXIT93 |
/// | RSELB | 1 | RSEL selector bit b |
/// | RSELG | 1 | [DIET#1b] SELS[11]·RSELB — the guarded RSEL out-mux arm |
/// | JPC | 32 | jalr COMMIT_SEL pc' bits (rs1v & !1, low a_rom) |
/// | JPCA | 32 | jalr COMMIT_ADD pc' bits (SUM & !1, low a_rom) |
/// | RCARRY | 32 | retired-increment carry chain |
/// | KINDZ | 56 | a7 high-zero tree (rs1v[7..64] all zero) |
/// | KINDEQ | 28 | eq(low7 rs1v, k) trees for k ∈ {1,2,3,93}: 4×7 |
/// | OFFZ | 63 | input-offset high-zero tree (rs2v[6..64] all zero) |
/// | OFFP/TAPEP/LDSELPT/LDPT/SELT | (removed) | [DIET#1] the one-hot×word
/// select products are no longer witness columns; select-equality rows in
/// s1/s2 bind the anchors (ECIN, TAPE.BYTES, LSELB, LDEXT, OUT) directly |
/// | T1/T2/D1 | (removed) | [DIET#1b] the s2 B-/A-mux product temps are
/// gone; bmux/amux select-equality rows bind RAW and A directly |
/// | TAKP | (removed) | [DIET#1b] the branch-taken product temps are gone;
/// taken.eq/taken.alu/taken.zero select-equality rows bind flags.TAKEN |
/// | RSELT | (removed) | [DIET#1b] the RSEL packed select temp is gone;
/// outmux.rsel0/1 + the RSELG gate bind OUT on RSEL rows |
/// | WDEL | (removed) | [DIET#1b] the branch pc-delta temp is gone;
/// pc.wdel0/1 fold the npc select into the state_out.pc bind |
/// | WEFFP | (removed) | [DIET#1b] the ecall weff product temps are gone;
/// weff.k1/k2/zero select-equality rows bind flags.WEFF |
/// | ECIN | 64 | ecall kind-2 input-read result word |
pub mod alu_bits {
    pub const A: u32 = 0; // 64
    pub const B: u32 = 64; // 64
    pub const RAW: u32 = 128; // 64
    pub const CIN: u32 = 192; // 1
    pub const CARRY: u32 = 193; // 64: c_1..c_64, COUT = CARRY[63]
    pub const SUM: u32 = 257; // 64
    pub const M1: u32 = 321; // 64
    pub const MACT: u32 = 385; // 64
    pub const ANDT: u32 = 449; // 64
                               // [witness-diet DIET#2, s13-gen2 2026-10-27] OPOH_TREE (48), OPOH (16),
                               // CONDOH_TREE (16), CONDOH (8), SUBOH_TREE (4), SUBOH (4), LDKOH_TREE
                               // (16), LDKOH (8) = 120 bits are GONE: the instruction-derived one-hots
                               // are pre-decoded fields of the PUBLIC ROM row (fetch columns
                               // FetchOfs::opoh/condoh/suboh/ldkoh, Shout-authenticated vs cm_rom);
                               // every s1/s2 consumer reads the fetch one-hots directly.
    pub const WEO: u32 = 513; // 4 (rd≠0 or-tree; WE = WEO[3])
    pub const RS2Z: u32 = 517; // 5 (6-bit rs2==0 tree; root = RS2Z[4])
    pub const RS2ZG: u32 = 522; // 1 (RS2Z ∧ (ALU∨OPW))
    pub const LDSEL_TREE: u32 = 523; // 16
    pub const LDSEL: u32 = 539; // 8
    pub const LSELB: u32 = 547; // 64
    pub const LDEXT: u32 = 611; // 64
    pub const EQ12: u32 = 675; // 63 (root = EQ12[62])
    pub const EQ2Z: u32 = 738; // 63 (root = EQ2Z[62])
    pub const SGN: u32 = 801; // 1
    pub const LT1: u32 = 802; // 1
    pub const LT2: u32 = 803; // 1
    pub const SELS: u32 = 804; // 16
    pub const TAKJ: u32 = 820; // 1
    pub const TAKB: u32 = 821; // 1
    pub const EXIT93: u32 = 822; // 1
    pub const HLATCH: u32 = 823; // 1
    pub const RSELB: u32 = 824; // 1
    pub const RSELBT: u32 = 825; // 6
    pub const RSELG: u32 = 831; // 1 (SELS[11]·RSELB — [DIET#1b] RSEL arm gate)
    pub const JSEL: u32 = 832; // 1
    pub const JSELA: u32 = 833; // 1
    pub const JPC: u32 = 834; // 32
    pub const JPCA: u32 = 866; // 32
    pub const RCARRY: u32 = 898; // 32
    pub const KINDZ: u32 = 930; // 56
    pub const KINDEQ: u32 = 986; // 24 (4 kinds × 6; root_k = KINDEQ[6k+5])
    pub const OFFZ: u32 = 1010; // 57
    pub const OFFLO: u32 = 1067; // 1
    pub const OH32_TREE: u32 = 1068; // 128
    pub const OH32: u32 = 1196; // 32
    pub const OHR: u32 = 1228; // 32
                               // [witness-diet DIET#1, s13 2026-10-26] OFFP (2048), TAPEP (64),
                               // LDSELPT (512), LDPT (448), SELT (1024) are GONE: the five one-hot
                               // select-product families were replaced by select-equality constraints
                               // (s1 load.window/kindext/ecall.window/ecall.zero/tape.byte/tape.zero,
                               // s2 outmux.seleq/outmux.zero) that force the anchor (LSELB/LDEXT/ECIN/
                               // TAPE.BYTES/OUT) to equal the selected source without materializing
                               // the products as witness columns. 4,096 bits/row leave the committed G.
                               //
                               // [witness-diet DIET#1b, s13-gen2 2026-10-27] T1/T2/D1 (192), TAKP (8),
                               // RSELT (64), WDEL (32), WEFFP (3) are GONE too (299 bits): the s2
                               // bmux/amux/pc.wdel/rsel.select product rows and the s1 takp/weffp
                               // products became select-equality rows on the surviving anchors
                               // (RAW, A, state_out.pc, OUT, flags.TAKEN, flags.WEFF); the RSEL arm
                               // needs its guarded conjunction SELS[11]·RSELB, kept as the ONE new
                               // bit RSELG above (+1). Net: 298 bits/row leave the committed G.
    pub const ECIN: u32 = 1260; // 64
    pub const EC_A1: u32 = 1324; // 64 (ecall a1 third port, pending rs3v)
    pub const TAPEOH_TREE: u32 = 1388; // 24
    pub const TAPEOH: u32 = 1412; // 8 (one-hot of LEN value 1..=8)
    pub const LDWD: u32 = 1420; // 64 (the selected 8-byte window)
    pub const OUT: u32 = 1484; // 64 (final out-mux output word)
    pub const JSEQ: u32 = 1548; // 32 (sequential npc gated by ¬class[JALR])
    pub const DTGT1: u32 = 1580; // 32 (pc+1 increment result, a_rom bits used)
    pub const DTGT2: u32 = 1612; // 32 (dynamic JALR target micro-pc; Shout Q2 binds it)
    pub const JPCM: u32 = 1644; // 32 ((JSEL∨JSELA)·DTGT2)
    pub const PCINC: u32 = 1676; // 32 (pc+1 carries)
    pub const JCOMP: u32 = 1708; // 1 (class[JALR]·SUBOH[COMPUTE])
    pub const INC: u32 = 1709; // 32 (INCG·DTGT1: pc+1 on non-final non-HALT rows)
    pub const RETNE: u32 = 1741; // 1 ((1⊕class[JALR])·RETIRE)
    pub const INCG: u32 = 1742; // 1 ((1⊕RETIRE)·(1⊕class[HALT]))
                                // [repr stage 2 -> rc19 shadow window] the emit aux. The running
                                // output length λW is PLAIN PER-ROW WITNESS (no state channel, no
                                // cross-row chain): the OWT's random-point fold against out' is
                                // position-exact, so misplacement, duplication AND permutation of
                                // emission bytes all break it. OH8A is the emit-gated one-hot of
                                // a = λW[0:3] (tree in OH8A_TREE); AW is the len-masked emission
                                // [rc19 shadow window] the emit aux MOVED to its own PINNED
                                // Emit segment (claimable by the shadow output stage's
                                // discharge claims — the unpinned Alu splits into mixed
                                // subcubes no stage claim can name). Only OH8A_TREE stays
                                // here (an s1-internal temp, never claimed); HW (the pending
                                // word), OHW and WEX DIED with the RAM window.
    pub const OH8A_TREE: u32 = 1743; // 16 (2 eq-tree bits per lane)
    pub const WIDTH: u32 = 1759;
}

/// [rc19 shadow window] The EMIT segment's bit blocks (a PINNED 256-col
/// subcube): the emission's address/value witness, moved off the unpinned
/// Alu so the shadow output stage can claim the columns (the v_t discharge
/// + the telescope's PW/OW value claims land here as mosaic claims).
pub mod emit_bits {
    /// OH8A: the emit-gated one-hot of a = λW[0:3].
    pub const OH8A: u32 = 0; // 8
    /// CO: the crossing bit [a+n > 8].
    pub const CO: u32 = 8; // 1
    /// LAMW: the running output length λ (row-local witness).
    pub const LAMW: u32 = 9; // 20
    /// SW: the shadow overflow-target word = (λW>>3) + CO (row-local).
    pub const SW: u32 = 29; // 17
    /// CT: SW's add carry-chain temps.
    pub const CT: u32 = 46; // 17
    /// AW: the len-masked emission word (a0's bytes [0,n)).
    pub const AW: u32 = 63; // 64
    /// PW: the in-word contribution view (lanes [a, min(a+n,8))).
    pub const PW: u32 = 127; // 64
    /// OW: the overflow contribution view (lanes [0, a+n-8)).
    pub const OW: u32 = 191; // 64
    pub const WIDTH: u32 = 255;
}

/// Machine config: which classes the emitted matrices cover.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MachineConfig {
    pub has_alu: bool,
    pub has_opw: bool,
    pub has_lui: bool,
    pub has_auipc: bool,
    pub has_load: bool,
    pub has_store: bool,
    pub has_shifti: bool,
    pub has_rsel: bool,
    pub has_branch: bool,
    pub has_jal: bool,
    pub has_jalr: bool,
    pub has_ecall: bool,
    pub has_halt_pad: bool,
    pub has_fault: bool,
}

impl MachineConfig {
    /// Full RV64I machine.
    pub const FULL: MachineConfig = MachineConfig {
        has_alu: true,
        has_opw: true,
        has_lui: true,
        has_auipc: true,
        has_load: true,
        has_store: true,
        has_shifti: true,
        has_rsel: true,
        has_branch: true,
        has_jal: true,
        has_jalr: true,
        has_ecall: true,
        has_halt_pad: true,
        has_fault: true,
    };

    pub fn class_enabled(&self, c: u32) -> bool {
        match c {
            class::ALU => self.has_alu,
            class::OPW => self.has_opw,
            class::LUI => self.has_lui,
            class::AUIPC => self.has_auipc,
            class::LOAD => self.has_load,
            class::STORE => self.has_store,
            class::SHIFTI => self.has_shifti,
            class::RSEL => self.has_rsel,
            class::BRANCH => self.has_branch,
            class::JAL => self.has_jal,
            class::JALR => self.has_jalr,
            class::ECALL => self.has_ecall,
            class::HALT => self.has_halt_pad,
            class::FAULT => self.has_fault,
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fetch_offsets_match_spec() {
        for a in [6u32, 8, 12, 16] {
            let f = FetchOfs::new(a);
            // docs §2 ranges, in order and disjoint.
            assert_eq!(f.class + 16, f.rd);
            assert_eq!(f.rd + 6, f.rs1);
            assert_eq!(f.rs1 + 6, f.rs2);
            assert_eq!(f.rs2 + 6, f.imm);
            assert_eq!(f.imm + 64, f.npc_nt);
            assert_eq!(f.npc_nt + a, f.npc_t);
            assert_eq!(f.npc_t + a, f.hlo);
            assert_eq!(f.hlo + 16, f.hhi);
            assert_eq!(f.hhi + 16, f.width);
            assert_eq!(f.width + 2, f.op);
            assert_eq!(f.op + 4, f.cond);
            assert_eq!(f.cond + 3, f.ldk);
            assert_eq!(f.ldk + 3, f.jalr_sub);
            assert_eq!(f.jalr_sub + 2, f.retire);
            assert_eq!(f.retire + 1, f.pc);
            assert_eq!(f.pc + 32, f.is_block_head);
            assert_eq!(f.is_block_head + 1, f.opoh);
            assert_eq!(f.opoh + 16, f.condoh);
            assert_eq!(f.condoh + 8, f.suboh);
            assert_eq!(f.suboh + 4, f.ldkoh);
            assert_eq!(f.ldkoh + 8, f.width_total);
            assert_eq!(f.width_total, 214 + 2 * a);
        }
    }

    #[test]
    fn alu_blocks_disjoint_and_tight() {
        use alu_bits::*;
        let blocks = [
            (A, 64),
            (B, 64),
            (RAW, 64),
            (CIN, 1),
            (CARRY, 64),
            (SUM, 64),
            (M1, 64),
            (MACT, 64),
            (ANDT, 64),
            // [DIET#2] OPOH_TREE/OPOH/CONDOH_TREE/CONDOH/SUBOH_TREE/SUBOH/
            // LDKOH_TREE/LDKOH (120 bits) are gone — fetch (ROM) columns.
            (WEO, 4),
            (RS2Z, 5),
            (RS2ZG, 1),
            (LDSEL_TREE, 16),
            (LDSEL, 8),
            (LSELB, 64),
            (LDEXT, 64),
            (EQ12, 63),
            (EQ2Z, 63),
            (SGN, 1),
            (LT1, 1),
            (LT2, 1),
            (SELS, 16),
            (TAKJ, 1),
            (TAKB, 1),
            (EXIT93, 1),
            (HLATCH, 1),
            (RSELB, 1),
            (RSELBT, 6),
            (RSELG, 1),
            (JSEL, 1),
            (JSELA, 1),
            (JPC, 32),
            (JPCA, 32),
            (RCARRY, 32),
            (KINDZ, 56),
            (KINDEQ, 24),
            (OFFZ, 57),
            (OFFLO, 1),
            (OH32_TREE, 128),
            (OH32, 32),
            (OHR, 32),
            (ECIN, 64),
            (EC_A1, 64),
            (TAPEOH_TREE, 24),
            (TAPEOH, 8),
            (LDWD, 64),
            (OUT, 64),
            (JSEQ, 32),
            (DTGT1, 32),
            (DTGT2, 32),
            (JPCM, 32),
            (PCINC, 32),
            (JCOMP, 1),
            (INC, 32),
            (RETNE, 1),
            (INCG, 1),
            (OH8A_TREE, 16),
        ];
        let mut sorted = blocks.to_vec();
        sorted.sort();
        for w in sorted.windows(2) {
            assert!(w[0].0 + w[0].1 <= w[1].0, "alu block overlap at {}", w[0].0);
        }
        assert_eq!(blocks.iter().map(|b| b.1).sum::<u32>(), WIDTH);
    }

    #[test]
    fn emit_blocks_disjoint_and_tight() {
        use super::emit_bits::*;
        let blocks = [
            (OH8A, 8),
            (CO, 1),
            (LAMW, 20),
            (SW, 17),
            (CT, 17),
            (AW, 64),
            (PW, 64),
            (OW, 64),
        ];
        let mut sorted = blocks.to_vec();
        sorted.sort();
        for w in sorted.windows(2) {
            assert!(w[0].0 + w[0].1 <= w[1].0, "emit block overlap at {}", w[0].0);
        }
        assert_eq!(blocks.iter().map(|b| b.1).sum::<u32>(), WIDTH);
    }

    #[test]
    fn class_lanes_match_mvm() {
        assert_eq!(class::ALU, mvm::rom::class_lane::ALU as u32);
        assert_eq!(class::ECALL, mvm::rom::class_lane::ECALL as u32);
        assert_eq!(op::ADDW, mvm::rom::alu_op::ADDW as u32);
        assert!(MachineConfig::FULL.class_enabled(class::LOAD));
    }
}
