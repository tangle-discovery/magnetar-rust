//! Witness-layout registry — the shared spine (docs/ARCHITECTURE.md
//! "Witness layout registry (marith)").
//!
//! One virtual cycle = one SIMD instance (C=1; q=T instances). The bit
//! witness W is a matrix, row j = cycle j; columns are SEGMENTS, each an
//! aligned subcube of the column space. This module is the single source of
//! truth for segment identity, order, exact widths, allocated (power-of-two)
//! widths, and column bases. Names are code identifiers per ARCHITECTURE.md
//! and are FROZEN after M2 review per machine version.
//!
//! # Alignment rule
//!
//! Segments occupy aligned subcubes of the column space in the registry
//! order below (virtual first, then direct). The subcube allocated to a
//! segment has power-of-two width `alloc = 2^ceil(log2(exact_width))` and its
//! base column is a multiple of `alloc` (bases are cumulative aligned sums in
//! registry order). The column space itself is a cube of dimension
//! `log2(total_cols)` with `total_cols = 2^ceil(log2(aligned_end))`; columns
//! beyond `aligned_end` are zero padding. Auxiliary vectors get the same
//! treatment in their own column space.
//!
//! # Width table (exact widths; every choice justified)
//!
//! | segment  | width | justification |
//! |----------|-------|---------------|
//! | pc       | a_rom | "micro-PC bits (width = a_rom)" — ARCHITECTURE registry |
//! | fetch    | 178+2·a_rom | the decoded ROM row itself (docs §2 D4+D5: class oh 16, rd/rs1/rs2 6×3 cell indices, imm 64, npc pair 2·a, hlo/hhi 16×2, width 2, op 4, cond 3, ldk 3, jalr_sub 2, retire, pc 32, is_block_head MSB) |
//! | rs1v     | 64    | "register read values (64b each)" |
//! | rs2v     | 64    | "register read values (64b each)" |
//! | rdv      | 64    | "register write value" |
//! | ram_r    | 64    | "RAM word read this cycle" |
//! | ram_wa   | 30    | "RAM write addr" = a_ram bits (2^30 words) |
//! | ram_wv   | 64    | "RAM write value" |
//! | shift_out | 64 | routed shift result (BinaryRouter output) |
//! | state_in | a_rom+33 | CPU state read this cycle: micro-pc[a_rom], halted[1], retired[32] (v2.1 state tape) |
//! | state_out | a_rom+33 | CPU state written this cycle (Twist-state chains in[j+1]=out[j]) |
//! | alu      | 6257  | bit-level temporaries per visa.rs alu_bits (A/B/RAW muxes, ripple adder M1/MACT/CARRY/SUM, logic ANDT, one-hot decodes OPOH/CONDOH/SUBOH/LDKOH/LDSEL, load select LSELB/LDEXT, eq trees EQ12/EQ2Z, compare SGN/LT1/LT2, out-mux SELS, taken TAKP, exit/latch EXIT93/HLATCH, RSEL B/T, pc-select JPC/JPCA/WDEL, retired carries RCARRY, ecall decode KINDZ/KINDEQ, input read OFFZ/OFFOH/ECIN); finalized with s1/s2 |
//! | flags    | 48    | halted/valid/ecall-oh(8)/eq/lt/ltu/taken/store_en/weff (16 used) + retired u32 @16..48; finalized with s1/s2 |
//! | store_copy | 128 | "copy of (old RAM word, store source word)" = 2×64 |
//! | lowbits  | 5     | "3 low address bits of stores (+ width bits)" = 3 + 2 (store size 1/2/4/8) |
//! | tape | 69 | ≤8 emitted bytes (64) + len in 0..=8 (4 bits) + emission-valid (1) |
//! | inc.state | a_rom+33 | state_in XOR state_out (s1 linear; prefix-XOR tape for the state Twist) |
//!
//! | aux      | width | justification |
//! |----------|-------|---------------|
//! | oh.rs1/2/rd | 6  | D4 64-cell register file ⇒ 6-bit cell-index one-hot |
//! | oh.ramr/ramw | a_ram | address one-hot components (per ARCHITECTURE: "a_ram-bit one-hot") |
//! | inc.regs / inc.ram | 64 | "64b each" increments |
//! | oh.tape | 16     | tape write-port one-hot (8 byte slots + 8 unused, pow2; tuned with mmem) |
//! | inc.tape | 64    | "output tape" increment word |

use std::fmt;

/// Fetch row width = the ROM row width of docs/VIRTUAL-ISA.md §2.
pub const FETCH_FIXED_W: u32 = 178;
/// Alu width (visa.rs alu_blocks; finalized with s1/s2).
pub const ALU_WIDTH: u32 = 6257;
/// Flags width (15 used bits + retired u32 @16..48).
pub const FLAGS_WIDTH: u32 = 48;

/// Segment identity + registry order (virtual first, then direct).
/// Names/quotes from ARCHITECTURE.md "Witness layout registry (marith)".
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum SegId {
    /// "micro-PC bits (width = a_rom)" — virtual.
    Pc,
    /// "decoded ROM fields consumed by the circuit (opcode/imm/select/npc pairs)" — virtual.
    Fetch,
    /// "register read values (64b each)" — virtual.
    Rs1v,
    /// "register read values (64b each)" — virtual.
    Rs2v,
    /// "register write value" — virtual.
    Rdv,
    /// "RAM word read this cycle" — virtual.
    RamR,
    /// "RAM write addr" — virtual.
    RamWa,
    /// "RAM write value" — virtual.
    RamWv,
    /// "shift router output word" — virtual.
    ShiftOut,
    /// "CPU state read this cycle: micro-pc[a_rom], halted[1], retired[32]" — virtual (v2.1 state tape).
    StateIn,
    /// "CPU state written this cycle; the state Twist chains in[j+1] = out[j]" — virtual (v2.1).
    StateOut,
    /// "bit-level temporaries (adders, xor/and trees, one-hot decodes)" — direct, committed inside G.
    Alu,
    /// "condition/halt/ecall-kind/valid bits, retired-instruction counter" — direct.
    Flags,
    /// "copy of (old RAM word, store source word) bound to the virtual originals" — direct.
    StoreCopy,
    /// "the 3 low address bits of stores (+ width bits)" — direct.
    LowBits,
    /// "bytes emitted this cycle + emission valid/len bits" — direct.
    Tape,
    /// "CPU state increment = state_in XOR state_out per bit; the prefix-XOR
    /// tape the memory lead's state Twist folds" — DIRECT (committed, read
    /// by s1; ARCHITECTURE v2.1).
    IncState,
}

/// Auxiliary vector identity + registry order (committed inside G, produced by
/// memory arguments; not read by R1CS).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum AuxId {
    /// 5b register-index one-hot ×3 ("oh.rs1,oh.rs2,oh.rd").
    OhRs1,
    /// 5b one-hot.
    OhRs2,
    /// 5b one-hot.
    OhRd,
    /// a_ram-bit one-hot read address components.
    OhRamR,
    /// a_ram-bit one-hot write address components.
    OhRamW,
    /// 64b register-memory increment.
    IncRegs,
    /// 64b RAM increment.
    IncRam,
    /// output-tape write-port one-hot.
    OhTape,
    /// output-tape increment word.
    IncTape,
}

impl SegId {
    /// Stable numeric code (registry order index) — the mapping core's
    /// `mpoly::PolyId::Segment(u32)` consumes ([DIV-note] in mpoly).
    pub fn code(self) -> u32 {
        Self::ORDER.iter().position(|&s| s == self).unwrap_or(usize::MAX) as u32
    }
    /// Inverse of `code`.
    pub fn from_code(c: u32) -> Option<SegId> {
        Self::ORDER.get(c as usize).copied()
    }
    /// Registry order (ARCHITECTURE lists virtual first, then direct).
    pub const ORDER: [SegId; 17] = [
        SegId::Pc,
        SegId::Fetch,
        SegId::Rs1v,
        SegId::Rs2v,
        SegId::Rdv,
        SegId::RamR,
        SegId::RamWa,
        SegId::RamWv,
        SegId::ShiftOut,
        SegId::StateIn,
        SegId::StateOut,
        SegId::Alu,
        SegId::Flags,
        SegId::StoreCopy,
        SegId::LowBits,
        SegId::Tape,
        SegId::IncState,
    ];
    pub const fn name(self) -> &'static str {
        match self {
            SegId::Pc => "pc",
            SegId::Fetch => "fetch",
            SegId::Rs1v => "rs1v",
            SegId::Rs2v => "rs2v",
            SegId::Rdv => "rdv",
            SegId::RamR => "ram_r",
            SegId::RamWa => "ram_wa",
            SegId::RamWv => "ram_wv",
            SegId::ShiftOut => "shift_out",
            SegId::StateIn => "state_in",
            SegId::StateOut => "state_out",
            SegId::Alu => "alu",
            SegId::Flags => "flags",
            SegId::StoreCopy => "store_copy",
            SegId::LowBits => "lowbits",
            SegId::Tape => "tape",
            SegId::IncState => "inc.state",
        }
    }
}

impl AuxId {
    /// Stable numeric code (registry order index) for claim plumbing.
    pub fn code(self) -> u32 {
        Self::ORDER.iter().position(|&a| a == self).unwrap_or(usize::MAX) as u32
    }
    pub fn from_code(c: u32) -> Option<AuxId> {
        Self::ORDER.get(c as usize).copied()
    }
    /// Registry order.
    pub const ORDER: [AuxId; 9] = [
        AuxId::OhRs1,
        AuxId::OhRs2,
        AuxId::OhRd,
        AuxId::OhRamR,
        AuxId::OhRamW,
        AuxId::IncRegs,
        AuxId::IncRam,
        AuxId::OhTape,
        AuxId::IncTape,
    ];
    pub const fn name(self) -> &'static str {
        match self {
            AuxId::OhRs1 => "oh.rs1",
            AuxId::OhRs2 => "oh.rs2",
            AuxId::OhRd => "oh.rd",
            AuxId::OhRamR => "oh.ramr",
            AuxId::OhRamW => "oh.ramw",
            AuxId::IncRegs => "inc.regs",
            AuxId::IncRam => "inc.ram",
            AuxId::OhTape => "oh.tape",
            AuxId::IncTape => "inc.tape",
        }
    }
}

/// Bit offsets of named flags inside the `flags` segment (part of the
/// registry; consumed by trace builder, s1/s2, boundary binding).
pub mod flags_bits {
    /// halted latch (1 once the machine has halted; padding rows keep it).
    pub const HALTED: u32 = 0;
    /// cycle-valid bit (1 on real cycles, 0 never — padding rows repeat
    /// halted state with valid=1 semantics; see trace.rs; kept explicit).
    pub const VALID: u32 = 1;
    /// ecall-kind one-hot, 8 bits (kinds 0..=93 encoded one-hot over 8).
    pub const ECALL_OH: u32 = 2;
    pub const ECALL_OH_W: u32 = 8;
    /// equality flag (beq/bne, and eq used by chain select).
    pub const EQ: u32 = 10;
    /// signed less-than flag (slt, blt via subtraction borrows).
    pub const LT: u32 = 11;
    /// unsigned less-than flag (sltu, bltu).
    pub const LTU: u32 = 12;
    /// taken flag for conditional branch / jal / jalr-commit / ecall-exit.
    pub const TAKEN: u32 = 13;
    /// store-enable (class[STORE]).
    pub const STORE_EN: u32 = 14;
    /// effective rd write-enable (ROM rd≠0 for most classes; data-dependent
    /// on ECALL kinds 1/2).
    pub const WEFF: u32 = 15;
    /// retired-instruction counter, 32 bits.
    pub const RETIRED: u32 = 16;
    pub const RETIRED_W: u32 = 32;
}

/// Bit offsets inside the `lowbits` segment.
pub mod lowbits_bits {
    /// 3 low address bits of the store address.
    pub const LOW_ADDR: u32 = 0; // 3 bits
    /// store width mode: 0=byte,1=half,2=word,3=dword.
    pub const WIDTH_MODE: u32 = 3; // 2 bits
}

/// Bit offsets inside the `store_copy` segment.
pub mod store_copy_bits {
    /// old RAM word (before the store).
    pub const OLD_WORD: u32 = 0; // 64 bits
    /// store source word (the rs2v-aligned source).
    pub const SRC_WORD: u32 = 64; // 64 bits
}

/// Bit offsets inside the `tape` segment.
pub mod tape_bits {
    /// ≤8 emitted bytes, byte k at bits 8k.
    pub const BYTES: u32 = 0; // 64 bits
    /// number of emitted bytes, 0..=8.
    pub const LEN: u32 = 64; // 4 bits
    /// emission valid (an ECALL-3 fired this cycle).
    pub const VALID: u32 = 68;
}

/// One segment's placement (derived; not free-form).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegSpec {
    pub id: SegId,
    /// exact bit width (used bits).
    pub width: u32,
    /// allocated power-of-two subcube width 2^ceil(log2(width)).
    pub alloc: u32,
    /// aligned base column.
    pub base: u64,
}

/// One aux vector's placement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuxSpec {
    pub id: AuxId,
    pub width: u32,
    pub alloc: u32,
    pub base: u64,
}

/// The layout registry. Construct with [`Layout::new`]; widths are derived
/// from (a_rom, a_ram, log_t) plus the fixed width table above, so the
/// serialization round-trip re-derives and checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    /// log2 of ROM rows (micro-PC width).
    pub a_rom: u32,
    /// log2 of RAM words; contract fixes a_ram = 30.
    pub a_ram: u32,
    /// log2 of the trace length T (instances = cycles, C=1).
    pub log_t: u32,
    /// ordered segment table (BTreeMap-equivalent: canonical Vec in
    /// registry order; lookup by scan, 14 entries).
    pub segs: Vec<SegSpec>,
    /// ordered aux table.
    pub aux: Vec<AuxSpec>,
    /// total (power-of-two) width of the segment column space.
    pub total: u64,
    /// total (power-of-two) width of the aux column space.
    pub aux_total: u64,
}

/// ceil(log2(x)) for x ≥ 1: e such that 2^e ≥ x > 2^(e-1) (equals log2 when
/// x is a power of two).
fn ceil_log2(x: u32) -> u32 {
    debug_assert!(x >= 1);
    u32::BITS - (x - 1).leading_zeros()
}

fn next_pow2(x: u64) -> u64 {
    debug_assert!(x >= 1);
    1u64 << (u64::BITS - (x - 1).leading_zeros())
}

impl Layout {
    /// Build the registry from the machine shape. a_ram must be 30 per the
    /// architecture contract.
    pub fn new(a_rom: u32, a_ram: u32, log_t: u32) -> Layout {
        assert_eq!(a_ram, 30, "contract: a_ram = 30");
        assert!(a_rom >= 1 && a_rom <= 30, "micro-pc width sanity");
        let widths: Vec<(SegId, u32)> = SegId::ORDER
            .iter()
            .map(|&s| (s, Layout::exact_width(s, a_rom, a_ram)))
            .collect();
        let mut segs = Vec::with_capacity(widths.len());
        let mut cursor: u64 = 0;
        for (id, w) in widths {
            let alloc = 1u64 << ceil_log2(w.max(1));
            let base = cursor.div_ceil(alloc) * alloc;
            segs.push(SegSpec { id, width: w, alloc: alloc as u32, base });
            cursor = base + alloc;
        }
        let total = next_pow2(cursor.max(1));

        let aux_widths: Vec<(AuxId, u32)> = AuxId::ORDER
            .iter()
            .map(|&a| (a, Layout::aux_exact_width(a, a_ram)))
            .collect();
        let mut aux = Vec::with_capacity(aux_widths.len());
        let mut cursor: u64 = 0;
        for (id, w) in aux_widths {
            let alloc = 1u64 << ceil_log2(w.max(1));
            let base = cursor.div_ceil(alloc) * alloc;
            aux.push(AuxSpec { id, width: w, alloc: alloc as u32, base });
            cursor = base + alloc;
        }
        let aux_total = next_pow2(cursor.max(1));

        Layout { a_rom, a_ram, log_t, segs, aux, total, aux_total }
    }

    /// Exact bit width per segment (the width table above).
    pub fn exact_width(s: SegId, a_rom: u32, a_ram: u32) -> u32 {
        match s {
            SegId::Pc => a_rom,
            SegId::Fetch => FETCH_FIXED_W + 2 * a_rom,
            SegId::Rs1v | SegId::Rs2v | SegId::Rdv | SegId::RamR | SegId::RamWv
            | SegId::ShiftOut => 64,
            SegId::RamWa => a_ram,
            SegId::StateIn | SegId::StateOut | SegId::IncState => a_rom + 33,
            SegId::Alu => ALU_WIDTH,
            SegId::Flags => FLAGS_WIDTH,
            SegId::StoreCopy => 128,
            SegId::LowBits => 5,
            SegId::Tape => 69,
        }
    }

    /// Exact bit width per aux vector.
    pub fn aux_exact_width(a: AuxId, a_ram: u32) -> u32 {
        match a {
            AuxId::OhRs1 | AuxId::OhRs2 | AuxId::OhRd => 6,
            AuxId::OhRamR | AuxId::OhRamW => a_ram,
            AuxId::IncRegs | AuxId::IncRam | AuxId::IncTape => 64,
            AuxId::OhTape => 16,
        }
    }

    /// Exact used width of a segment.
    pub fn width(&self, s: SegId) -> u32 {
        self.segs.iter().find(|t| t.id == s).expect("registry segment").width
    }

    /// Allocated power-of-two subcube width of a segment.
    pub fn alloc_width(&self, s: SegId) -> u32 {
        self.segs.iter().find(|t| t.id == s).expect("registry segment").alloc
    }

    /// Aligned base column of a segment.
    pub fn col_base(&self, s: SegId) -> u64 {
        self.segs.iter().find(|t| t.id == s).expect("registry segment").base
    }

    /// Exact width of an aux vector.
    pub fn aux_width(&self, a: AuxId) -> u32 {
        self.aux.iter().find(|t| t.id == a).expect("registry aux").width
    }

    pub fn aux_alloc_width(&self, a: AuxId) -> u32 {
        self.aux.iter().find(|t| t.id == a).expect("registry aux").alloc
    }

    pub fn aux_col_base(&self, a: AuxId) -> u64 {
        self.aux.iter().find(|t| t.id == a).expect("registry aux").base
    }

    /// Total (power-of-two) column count of the segment space.
    pub fn total_cols(&self) -> u64 {
        self.total
    }

    /// log2 of total_cols.
    pub fn log_total_cols(&self) -> u32 {
        ceil_log2(self.total as u32)
    }

    /// Total (power-of-two) column count of the aux space.
    pub fn aux_total_cols(&self) -> u64 {
        self.aux_total
    }

    /// Public input width in bits: 32 input bytes + zero padding to 256.
    pub const PUBLIC_INPUT_BITS: u32 = 256;

    /// The uniform per-instance public input x: 32 input bytes (bit i =
    /// byte i/8, bit i%8, little-endian per byte) + zero padding to 256
    /// bits. "identical across instances; folded once" (ARCHITECTURE).
    pub fn public_input_poly(input32: &[u8; 32]) -> Vec<u8> {
        let mut x = vec![0u8; Self::PUBLIC_INPUT_BITS as usize];
        for (k, b) in input32.iter().enumerate() {
            for i in 0..8 {
                x[8 * k + i] = (b >> i) & 1;
            }
        }
        x
    }
}

/// A public constant bound to one column of one instance row (linear form
/// "z[col] = value" with unit coefficient; the boundary mechanism of paper
/// Remark 4 evaluates these over the first/last instance).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoundaryBind {
    pub seg: SegId,
    pub bit: u32,
    pub value: u8,
    pub which: BoundaryRow,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoundaryRow {
    First,
    Last,
}

/// Public parameters of the boundary binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoundarySpec {
    /// entry micro-PC (from the preprocessed ROM; vk field entry_micro_pc).
    pub entry_micro_pc: u32,
    /// prover-declared final retired count R; the verifier checks R ≤ N
    /// against the proof header's cycles N.
    pub final_retired: u32,
}

impl Layout {
    /// Initial-state linear forms over the FIRST instance (cycle 0):
    /// pc segment = entry micro-pc. The "all-zero registers + sp=0xfffff000"
    /// part of the initial state lives in the register memory (BinaryTwist
    /// regs, initial image constant), NOT in W columns; marith re-exports the
    /// constants here so boundary.rs and mmem agree:
    pub const SP_INIT: u64 = 0xffff_f000;
    /// registers other than x2 (sp) start at zero.
    pub const SP_REG: u32 = 2;

    pub fn initial_bounds(&self, spec: &BoundarySpec) -> Vec<BoundaryBind> {
        let pc = self.width(SegId::Pc);
        (0..pc)
            .map(|i| BoundaryBind {
                seg: SegId::Pc,
                bit: i,
                value: ((spec.entry_micro_pc >> i) & 1) as u8,
                which: BoundaryRow::First,
            })
            .collect()
    }

    /// Final-state linear forms over the LAST instance (cycle T-1):
    /// {halted=1, retired = R ≤ N}. (Padding repeats the halted state, so
    /// halted is also 1 on all rows after the real halt.)
    pub fn final_bounds(&self, spec: &BoundarySpec) -> Vec<BoundaryBind> {
        let mut b = vec![
            BoundaryBind {
                seg: SegId::Flags,
                bit: flags_bits::HALTED,
                value: 1,
                which: BoundaryRow::Last,
            },
        ];
        for i in 0..flags_bits::RETIRED_W {
            b.push(BoundaryBind {
                seg: SegId::Flags,
                bit: flags_bits::RETIRED + i,
                value: ((spec.final_retired >> i) & 1) as u8,
                which: BoundaryRow::Last,
            });
        }
        b
    }
}

// ---------- stable JSON-ish serialization (hand-rolled, no serde) ----------

impl fmt::Display for Layout {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{{\"version\":1,\"a_rom\":{},\"a_ram\":{},\"log_t\":{},\"segs\":[",
            self.a_rom, self.a_ram, self.log_t
        )?;
        for (i, s) in self.segs.iter().enumerate() {
            if i > 0 {
                write!(f, ",")?;
            }
            write!(
                f,
                "{{\"name\":\"{}\",\"width\":{},\"alloc\":{},\"base\":{}}}",
                s.id.name(),
                s.width,
                s.alloc,
                s.base
            )?;
        }
        write!(f, "],\"total\":{},\"aux\":[", self.total)?;
        for (i, a) in self.aux.iter().enumerate() {
            if i > 0 {
                write!(f, ",")?;
            }
            write!(
                f,
                "{{\"name\":\"{}\",\"width\":{},\"alloc\":{},\"base\":{}}}",
                a.id.name(),
                a.width,
                a.alloc,
                a.base
            )?;
        }
        write!(f, "],\"aux_total\":{}}}", self.aux_total)
    }
}

impl Layout {
    /// Parse the stable JSON-ish serialization. Re-derives the layout from
    /// (a_rom, a_ram, log_t) and cross-checks every recorded field, so a
    /// round-trip only succeeds on internally-consistent registries.
    pub fn parse(s: &str) -> Result<Layout, String> {
        let val = parse_json(s).map_err(|e| format!("parse: {e}"))?;
        let obj = val.as_obj().ok_or("top level must be an object")?;
        let get = |k: &str| obj.iter().find(|(key, _)| *key == k).map(|(_, v)| v);
        let a_rom = get("a_rom").and_then(|v| v.as_int()).ok_or("a_rom")? as u32;
        let a_ram = get("a_ram").and_then(|v| v.as_int()).ok_or("a_ram")? as u32;
        let log_t = get("log_t").and_then(|v| v.as_int()).ok_or("log_t")? as u32;
        let derived = Layout::new(a_rom, a_ram, log_t);
        // Cross-check serialized fields against the derivation.
        let fmt_derived = derived.to_string();
        if normalize(&fmt_derived) != normalize(s) {
            return Err(format!(
                "serialized fields disagree with derived registry:\n derived: {fmt_derived}\n parsed:   {s}"
            ));
        }
        Ok(derived)
    }
}

fn normalize(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}

/// Minimal JSON-ish value parser (objects, arrays, ints, strings) — enough
/// for the Layout serialization; kept private and panic-free.
struct Json<'a> {
    b: &'a [u8],
    i: usize,
}
#[derive(Clone, Debug, PartialEq, Eq)]
enum Val {
    Obj(Vec<(String, Val)>),
    Arr(Vec<Val>),
    Int(i128),
    Str(String),
}
impl Val {
    fn as_obj(&self) -> Option<&Vec<(String, Val)>> {
        if let Val::Obj(o) = self {
            Some(o)
        } else {
            None
        }
    }
    fn as_int(&self) -> Option<i128> {
        if let Val::Int(v) = self {
            Some(*v)
        } else {
            None
        }
    }
}

fn parse_json(s: &str) -> Result<Val, String> {
    let mut p = Json { b: s.as_bytes(), i: 0 };
    p.ws();
    let v = p.value()?;
    p.ws();
    if p.i != p.b.len() {
        return Err("trailing bytes".into());
    }
    Ok(v)
}

impl<'a> Json<'a> {
    fn ws(&mut self) {
        while self.i < self.b.len() && self.b[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
    }
    fn value(&mut self) -> Result<Val, String> {
        self.ws();
        match self.b.get(self.i) {
            Some(b'{') => self.obj(),
            Some(b'[') => self.arr(),
            Some(b'"') => self.string().map(Val::Str),
            Some(c) if c.is_ascii_digit() || *c == b'-' => self.int(),
            _ => Err(format!("unexpected byte at {}", self.i)),
        }
    }
    fn obj(&mut self) -> Result<Val, String> {
        self.i += 1; // {
        let mut out = Vec::new();
        self.ws();
        if self.b.get(self.i) == Some(&b'}') {
            self.i += 1;
            return Ok(Val::Obj(out));
        }
        loop {
            self.ws();
            let k = self.string()?;
            self.ws();
            if self.b.get(self.i) != Some(&b':') {
                return Err("expected ':'".into());
            }
            self.i += 1;
            let v = self.value()?;
            out.push((k, v));
            self.ws();
            match self.b.get(self.i) {
                Some(b',') => {
                    self.i += 1;
                }
                Some(b'}') => {
                    self.i += 1;
                    return Ok(Val::Obj(out));
                }
                _ => return Err("expected ',' or '}'".into()),
            }
        }
    }
    fn arr(&mut self) -> Result<Val, String> {
        self.i += 1; // [
        let mut out = Vec::new();
        self.ws();
        if self.b.get(self.i) == Some(&b']') {
            self.i += 1;
            return Ok(Val::Arr(out));
        }
        loop {
            let v = self.value()?;
            out.push(v);
            self.ws();
            match self.b.get(self.i) {
                Some(b',') => {
                    self.i += 1;
                }
                Some(b']') => {
                    self.i += 1;
                    return Ok(Val::Arr(out));
                }
                _ => return Err("expected ',' or ']'".into()),
            }
        }
    }
    fn string(&mut self) -> Result<String, String> {
        if self.b.get(self.i) != Some(&b'"') {
            return Err("expected string".into());
        }
        self.i += 1;
        let mut s = String::new();
        while let Some(&c) = self.b.get(self.i) {
            self.i += 1;
            match c {
                b'"' => return Ok(s),
                0x20..=0x7e => s.push(c as char),
                _ => return Err("non-printable in string".into()),
            }
        }
        Err("unterminated string".into())
    }
    fn int(&mut self) -> Result<Val, String> {
        let start = self.i;
        if self.b.get(self.i) == Some(&b'-') {
            self.i += 1;
        }
        while matches!(self.b.get(self.i), Some(c) if c.is_ascii_digit()) {
            self.i += 1;
        }
        let txt = std::str::from_utf8(&self.b[start..self.i]).map_err(|_| "utf8")?;
        txt.parse::<i128>().map(Val::Int).map_err(|e| e.to_string())
    }
}
