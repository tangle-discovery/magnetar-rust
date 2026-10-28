//! Absolute column resolver: every named witness field's absolute column
//! index in a W row, derived from the Layout + visa offsets. Shared by the
//! trace builder (writes), s1/s2 builders (reference), and the gate.

use crate::layout::{flags_bits, state_extra_bits, Layout, SegId};
use crate::visa::{alu_bits, FetchOfs};

#[derive(Clone, Debug)]
pub struct Cols {
    pub layout: Layout,
    pub f: FetchOfs,
    // segment bases
    pub pc: u32,
    pub fetch: u32,
    pub rs1v: u32,
    pub rs2v: u32,
    pub rdv: u32,
    pub ram_r: u32,
    pub ram_wa: u32,
    pub ram_wv: u32,
    pub shift_out: u32,
    pub state_in: u32,
    pub state_out: u32,
    pub alu: u32,
    pub flags: u32,
    pub store_copy: u32,
    pub lowbits: u32,
    pub inc_state: u32,
    pub a_rom: u32,
}

impl Cols {
    pub fn new(layout: Layout) -> Cols {
        let f = FetchOfs::new(layout.a_rom);
        Cols {
            pc: layout.col_base(SegId::Pc) as u32,
            fetch: layout.col_base(SegId::Fetch) as u32,
            rs1v: layout.col_base(SegId::Rs1v) as u32,
            rs2v: layout.col_base(SegId::Rs2v) as u32,
            rdv: layout.col_base(SegId::Rdv) as u32,
            ram_r: layout.col_base(SegId::RamR) as u32,
            ram_wa: layout.col_base(SegId::RamWa) as u32,
            ram_wv: layout.col_base(SegId::RamWv) as u32,
            shift_out: layout.col_base(SegId::ShiftOut) as u32,
            state_in: layout.col_base(SegId::StateIn) as u32,
            state_out: layout.col_base(SegId::StateOut) as u32,
            alu: layout.col_base(SegId::Alu) as u32,
            flags: layout.col_base(SegId::Flags) as u32,
            store_copy: layout.col_base(SegId::StoreCopy) as u32,
            lowbits: layout.col_base(SegId::LowBits) as u32,
            inc_state: layout.col_base(SegId::IncState) as u32,
            a_rom: layout.a_rom,
            f,
            layout,
        }
    }

    // ---- fetch (ROM row) fields, absolute ----
    pub fn fclass(&self, k: u32) -> u32 {
        self.fetch as u32 + self.f.class + k
    }
    pub fn frd(&self, i: u32) -> u32 {
        self.fetch as u32 + self.f.rd + i
    }
    pub fn frs1(&self, i: u32) -> u32 {
        self.fetch as u32 + self.f.rs1 + i
    }
    pub fn frs2(&self, i: u32) -> u32 {
        self.fetch as u32 + self.f.rs2 + i
    }
    pub fn fimm(&self, i: u32) -> u32 {
        self.fetch as u32 + self.f.imm + i
    }
    pub fn fnpc_nt(&self, i: u32) -> u32 {
        self.fetch as u32 + self.f.npc_nt + i
    }
    pub fn fnpc_t(&self, i: u32) -> u32 {
        self.fetch as u32 + self.f.npc_t + i
    }
    pub fn fhlo(&self, k: u32) -> u32 {
        self.fetch as u32 + self.f.hlo + k
    }
    pub fn fhhi(&self, k: u32) -> u32 {
        self.fetch as u32 + self.f.hhi + k
    }
    pub fn fwidth(&self, i: u32) -> u32 {
        self.fetch as u32 + self.f.width + i
    }
    pub fn fop(&self, i: u32) -> u32 {
        self.fetch as u32 + self.f.op + i
    }
    pub fn fcond(&self, i: u32) -> u32 {
        self.fetch as u32 + self.f.cond + i
    }
    pub fn fldk(&self, i: u32) -> u32 {
        self.fetch as u32 + self.f.ldk + i
    }
    pub fn fjalr_sub(&self, i: u32) -> u32 {
        self.fetch as u32 + self.f.jalr_sub + i
    }
    pub fn fretire(&self) -> u32 {
        self.fetch as u32 + self.f.retire
    }
    pub fn fpc(&self, i: u32) -> u32 {
        self.fetch as u32 + self.f.pc + i
    }
    // ---- fetch pre-decoded one-hots ([DIET#2] public ROM row fields) ----
    pub fn fopoh(&self, k: u32) -> u32 {
        self.fetch as u32 + self.f.opoh + k
    }
    pub fn fcondoh(&self, k: u32) -> u32 {
        self.fetch as u32 + self.f.condoh + k
    }
    pub fn fsuboh(&self, k: u32) -> u32 {
        self.fetch as u32 + self.f.suboh + k
    }
    pub fn fldkoh(&self, k: u32) -> u32 {
        self.fetch as u32 + self.f.ldkoh + k
    }

    // ---- alu fields ----
    pub fn a(&self, blk: u32, i: u32) -> u32 {
        self.alu as u32 + blk + i
    }
    pub fn carry_in(&self, i: u32) -> u32 {
        // carry into bit i: c_0 = CIN, c_i = CARRY[i-1]
        if i == 0 {
            self.a(alu_bits::CIN, 0)
        } else {
            self.a(alu_bits::CARRY, i - 1)
        }
    }

    // ---- flags bits ----
    pub fn fl(&self, bit: u32) -> u32 {
        self.flags as u32 + bit
    }
    pub fn fl_retired(&self, i: u32) -> u32 {
        self.flags as u32 + flags_bits::RETIRED + i
    }

    // ---- state segments (v2.1): pc[a_rom] | halted | retired[32] ----
    pub fn st_in_pc(&self, i: u32) -> u32 {
        self.state_in + i
    }
    pub fn st_in_halted(&self) -> u32 {
        self.state_in + self.a_rom
    }
    pub fn st_in_retired(&self, i: u32) -> u32 {
        self.state_in + self.a_rom + 1 + i
    }
    pub fn st_out_pc(&self, i: u32) -> u32 {
        self.state_out + i
    }
    pub fn st_out_halted(&self) -> u32 {
        self.state_out + self.a_rom
    }
    pub fn st_out_retired(&self, i: u32) -> u32 {
        self.state_out + self.a_rom + 1 + i
    }
    pub fn st_inc(&self, k: u32) -> u32 {
        self.inc_state + k
    }

    // ---- other segments ----
    pub fn store_old(&self, i: u32) -> u32 {
        self.store_copy as u32 + i
    }
    pub fn store_src(&self, i: u32) -> u32 {
        self.store_copy as u32 + 64 + i
    }
    pub fn low_addr(&self, i: u32) -> u32 {
        self.lowbits as u32 + i
    }
    pub fn width_mode(&self, i: u32) -> u32 {
        self.lowbits as u32 + 3 + i
    }
    // [repr stage 2] state extra sub-word: λ (20) | H (64) at a_rom+33.
    pub fn st_in_lam(&self, i: u32) -> u32 {
        self.state_in + self.a_rom + 33 + state_extra_bits::LAM + i
    }
    pub fn st_out_lam(&self, i: u32) -> u32 {
        self.state_out + self.a_rom + 33 + state_extra_bits::LAM + i
    }
    pub fn st_in_hold(&self, i: u32) -> u32 {
        self.state_in + self.a_rom + 33 + state_extra_bits::HOLD + i
    }
    pub fn st_out_hold(&self, i: u32) -> u32 {
        self.state_out + self.a_rom + 33 + state_extra_bits::HOLD + i
    }
}
