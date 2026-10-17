//! Absolute column resolver: every named witness field's absolute column
//! index in a W row, derived from the Layout + visa offsets. Shared by the
//! trace builder (writes), s1/s2 builders (reference), and the gate.

use crate::layout::{flags_bits, Layout, SegId};
use crate::visa::{alu_bits, FetchOfs};

#[derive(Clone, Debug)]
pub struct Cols {
    pub layout: Layout,
    pub f: FetchOfs,
    // segment bases
    pub pc: u64,
    pub fetch: u64,
    pub rs1v: u64,
    pub rs2v: u64,
    pub rdv: u64,
    pub ram_r: u64,
    pub ram_wa: u64,
    pub ram_wv: u64,
    pub shift_out: u64,
    pub alu: u64,
    pub flags: u64,
    pub store_copy: u64,
    pub lowbits: u64,
    pub tape: u64,
    pub a_rom: u32,
}

impl Cols {
    pub fn new(layout: Layout) -> Cols {
        let f = FetchOfs::new(layout.a_rom);
        Cols {
            pc: layout.col_base(SegId::Pc),
            fetch: layout.col_base(SegId::Fetch),
            rs1v: layout.col_base(SegId::Rs1v),
            rs2v: layout.col_base(SegId::Rs2v),
            rdv: layout.col_base(SegId::Rdv),
            ram_r: layout.col_base(SegId::RamR),
            ram_wa: layout.col_base(SegId::RamWa),
            ram_wv: layout.col_base(SegId::RamWv),
            shift_out: layout.col_base(SegId::ShiftOut),
            alu: layout.col_base(SegId::Alu),
            flags: layout.col_base(SegId::Flags),
            store_copy: layout.col_base(SegId::StoreCopy),
            lowbits: layout.col_base(SegId::LowBits),
            tape: layout.col_base(SegId::Tape),
            a_rom: layout.a_rom,
            f,
            layout,
        }
    }

    // ---- fetch (ROM row) fields, absolute ----
    pub fn fclass(&self, k: u32) -> u64 {
        self.fetch + self.f.class as u64 + k as u64
    }
    pub fn frd(&self, i: u32) -> u64 {
        self.fetch + self.f.rd as u64 + i as u64
    }
    pub fn frs1(&self, i: u32) -> u64 {
        self.fetch + self.f.rs1 as u64 + i as u64
    }
    pub fn frs2(&self, i: u32) -> u64 {
        self.fetch + self.f.rs2 as u64 + i as u64
    }
    pub fn fimm(&self, i: u32) -> u64 {
        self.fetch + self.f.imm as u64 + i as u64
    }
    pub fn fnpc_nt(&self, i: u32) -> u64 {
        self.fetch + self.f.npc_nt as u64 + i as u64
    }
    pub fn fnpc_t(&self, i: u32) -> u64 {
        self.fetch + self.f.npc_t as u64 + i as u64
    }
    pub fn fhlo(&self, k: u32) -> u64 {
        self.fetch + self.f.hlo as u64 + k as u64
    }
    pub fn fhhi(&self, k: u32) -> u64 {
        self.fetch + self.f.hhi as u64 + k as u64
    }
    pub fn fwidth(&self, i: u32) -> u64 {
        self.fetch + self.f.width as u64 + i as u64
    }
    pub fn fop(&self, i: u32) -> u64 {
        self.fetch + self.f.op as u64 + i as u64
    }
    pub fn fcond(&self, i: u32) -> u64 {
        self.fetch + self.f.cond as u64 + i as u64
    }
    pub fn fldk(&self, i: u32) -> u64 {
        self.fetch + self.f.ldk as u64 + i as u64
    }
    pub fn fjalr_sub(&self, i: u32) -> u64 {
        self.fetch + self.f.jalr_sub as u64 + i as u64
    }
    pub fn fsel_snap(&self) -> u64 {
        self.fetch + self.f.sel_snap as u64
    }
    pub fn fretire(&self) -> u64 {
        self.fetch + self.f.retire as u64
    }
    pub fn fpc(&self, i: u32) -> u64 {
        self.fetch + self.f.pc as u64 + i as u64
    }

    // ---- alu fields ----
    pub fn a(&self, blk: u32, i: u32) -> u64 {
        self.alu + blk as u64 + i as u64
    }
    pub fn carry_in(&self, i: u32) -> u64 {
        // carry into bit i: c_0 = CIN, c_i = CARRY[i-1]
        if i == 0 {
            self.a(alu_bits::CIN, 0)
        } else {
            self.a(alu_bits::CARRY, i - 1)
        }
    }

    // ---- flags bits ----
    pub fn fl(&self, bit: u32) -> u64 {
        self.flags + bit as u64
    }
    pub fn fl_retired(&self, i: u32) -> u64 {
        self.flags + flags_bits::RETIRED as u64 + i as u64
    }

    // ---- other segments ----
    pub fn store_old(&self, i: u32) -> u64 {
        self.store_copy + i as u64
    }
    pub fn store_src(&self, i: u32) -> u64 {
        self.store_copy + 64 + i as u64
    }
    pub fn low_addr(&self, i: u32) -> u64 {
        self.lowbits + i as u64
    }
    pub fn width_mode(&self, i: u32) -> u64 {
        self.lowbits + 3 + i as u64
    }
    pub fn tape_byte(&self, j: u32, i: u32) -> u64 {
        self.tape + (8 * j + i) as u64
    }
    pub fn tape_len(&self, i: u32) -> u64 {
        self.tape + 64 + i as u64
    }
    pub fn tape_valid(&self) -> u64 {
        self.tape + 68
    }
}
