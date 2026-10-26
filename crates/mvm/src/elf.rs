//! ELF64 little-endian loader/validator for Magnetar guests.
//!
//! Enforced ABI (docs/ARCHITECTURE.md, constraints item 2):
//! - `e_ident`: ELF magic, `ELFCLASS64`, `ELFDATA2LSB`, `EV_CURRENT`.
//! - `e_type == ET_EXEC` (2), `e_machine == 243`, `e_version == 1`,
//!   `e_flags == 0`, `e_phentsize == 56`.
//! - Program headers: only `PT_NULL` (ignored) and `PT_LOAD` are accepted;
//!   anything else is a loud rejection.
//! - Every `PT_LOAD`: `p_vaddr + p_memsz <= 2^32`, `p_memsz <= 64 MiB`,
//!   `p_filesz <= p_memsz`, `p_offset + p_filesz <= file length`,
//!   `p_align == 0` or a power of two (offset congruence NOT enforced),
//!   and the `[p_vaddr, p_vaddr + p_memsz)` ranges of PT_LOADs are pairwise
//!   disjoint (PF_X and non-X included).
//! - `e_entry < 2^32` (the whole guest lives below `ADDR_LIMIT`).
//!
//! Read model of the loaded image (Harvard):
//! - IMEM = union of the `[base, base+len)` ranges of PF_X segments, where
//!   `len` is the full `p_memsz` range. Instruction bytes come ONLY from the
//!   file image of those segments, zero-padded past `p_filesz`; a fetch from
//!   the BSS tail of an X segment therefore reads 0x00000000 and later faults
//!   in the decoder, as it should.
//! - DMEM (data) = the full 32-bit space, zero-initialized, with the non-X
//!   PT_LOAD images placed at their vaddrs (file bytes, then zero padding to
//!   `p_memsz`). A data read NEVER sees IMEM bytes: X ranges are disjoint
//!   from all data ranges, so a load at an X address reads the zero fill.
//! - Stores into any X range fault at run time (see `interp`).

use crate::abi::{ADDR_LIMIT, SEGMENT_MAX};
use crate::sha256::sha256;

pub const PT_NULL: u32 = 0;
pub const PT_LOAD: u32 = 1;
pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;

const ET_EXEC: u16 = 2;
const E_MACHINE_RISCV: u16 = 243;
const EH_SIZE: usize = 64;
const PH_SIZE: usize = 56;

/// A validated guest program: the loaded image plus its identity digest.
///
/// Built by [`load`]; other crates should treat construction as private so
/// the validation invariants cannot be bypassed. `sha256` is the SHA-256
/// digest of the *entire* ELF file (the `program` identity bound by the vk).
///
/// `ximgs` holds, in the same order as `xsegs`, the zero-padded file image of
/// each PF_X segment: this is the IMEM byte read model used by
/// [`Program::instruction_word`]. The same bytes also seed DMEM (see
/// `dsegs`), matching the guest execution ABI.
#[derive(Clone, Debug)]
pub struct Program {
    /// `(base, len)` of each PF_X segment; `len` covers the full memsz range.
    /// The union of these ranges is IMEM.
    pub xsegs: Vec<(u32, u32)>,
    /// `(base, contents)` of every PT_LOAD segment (PF_X segments included,
    /// in program-header order); contents are file bytes zero-padded to
    /// `p_memsz`. Their union seeds DMEM — loads from PF_X ranges read the
    /// segment's initial bytes — while stores into PF_X ranges fault (the
    /// ranges are immutable per the ABI); every other DMEM byte below 2^32
    /// reads (and, in the interpreter, writes) as zero-initialized memory.
    pub dsegs: Vec<(u32, Vec<u8>)>,
    /// Entry point (`e_entry`), the initial pc.
    pub entry: u32,
    /// SHA-256 of the whole ELF file.
    pub sha256: [u8; 32],
    /// Same order as `xsegs`: `(base, bytes)` with bytes zero-padded to the
    /// segment's full `len`. IMEM byte source; the same image also seeds
    /// DMEM via `dsegs`.
    pub ximgs: Vec<(u32, Vec<u8>)>,
}

impl Program {
    /// Fetch the instruction word at `pc`: `Some(word)` iff `pc` is 4-byte
    /// aligned, lies inside an X segment, and the whole 4-byte word stays
    /// inside that segment; little-endian. `None` otherwise (the interpreter
    /// classifies misaligned vs outside itself, before calling this).
    pub fn instruction_word(&self, pc: u32) -> Option<u32> {
        if pc & 3 != 0 {
            return None;
        }
        for &(base, ref bytes) in &self.ximgs {
            let off = pc.wrapping_sub(base);
            if off + 4 <= bytes.len() as u32 {
                let i = off as usize;
                return Some(u32::from_le_bytes([
                    bytes[i],
                    bytes[i + 1],
                    bytes[i + 2],
                    bytes[i + 3],
                ]));
            }
        }
        None
    }

    /// Is `pc` inside some X segment range (any byte of the range, alignment
    /// and span not considered)?
    pub fn in_xseg(&self, pc: u32) -> bool {
        self.xsegs.iter().any(|&(b, l)| pc >= b && pc < b.wrapping_add(l))
    }

    /// Does the byte range `[addr, addr+width)` intersect any X range?
    pub fn x_intersect(&self, addr: u32, width: u8) -> bool {
        let end = addr as u64 + width as u64;
        self.xsegs.iter().any(|&(b, l)| {
            let xend = b as u64 + l as u64;
            (addr as u64) < xend && end > b as u64
        })
    }

    /// DMEM read model: dseg byte at `addr`, else 0 (never IMEM bytes).
    pub fn dmem_byte(&self, addr: u32) -> u8 {
        for &(base, ref bytes) in &self.dsegs {
            if addr >= base {
                let off = (addr - base) as usize;
                if off < bytes.len() {
                    return bytes[off];
                }
            }
        }
        0
    }
}

/// Why an ELF was rejected. The `Display` text is the loud, greppable reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ElfError {
    TooShort,
    BadMagic,
    NotElf64,
    NotLittleEndian,
    BadIdentVersion,
    NotExec,
    BadMachine,
    BadVersion,
    FlagsNotZero,
    BadPhentsize,
    BadPhoff,
    EntryTooHigh,
    UnknownSegmentType { p_type: u32, index: usize },
    SegmentTooBig { index: usize },
    SegmentTooLarge { index: usize }, // vaddr+memsz above 2^32
    FileszMemsz { index: usize },
    FileTruncated { index: usize },
    BadAlign { index: usize, align: u64 },
    Overlap { i: usize, j: usize },
}

impl core::fmt::Display for ElfError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        use ElfError::*;
        match *self {
            TooShort => write!(f, "ELF rejected: file shorter than the 64-byte ELF64 header"),
            BadMagic => write!(f, "ELF rejected: bad magic (not \\x7fELF)"),
            NotElf64 => write!(f, "ELF rejected: EI_CLASS != ELFCLASS64"),
            NotLittleEndian => write!(f, "ELF rejected: EI_DATA != ELFDATA2LSB (big-endian)"),
            BadIdentVersion => write!(f, "ELF rejected: EI_VERSION != EV_CURRENT(1)"),
            NotExec => write!(f, "ELF rejected: e_type != ET_EXEC"),
            BadMachine => write!(f, "ELF rejected: e_machine != 243 (RISC-V)"),
            BadVersion => write!(f, "ELF rejected: e_version != 1"),
            FlagsNotZero => write!(f, "ELF rejected: e_flags != 0 (compressed/float ABIs forbidden)"),
            BadPhentsize => write!(f, "ELF rejected: e_phentsize != 56"),
            BadPhoff => write!(f, "ELF rejected: e_phoff/e_phnum out of file bounds"),
            EntryTooHigh => write!(f, "ELF rejected: e_entry >= 2^32"),
            UnknownSegmentType { p_type, index } => {
                write!(f, "ELF rejected: phdr[{index}] p_type=0x{p_type:08x} is not PT_LOAD/PT_NULL")
            }
            SegmentTooBig { index } => write!(f, "ELF rejected: phdr[{index}] p_memsz > 64 MiB"),
            SegmentTooLarge { index } => {
                write!(f, "ELF rejected: phdr[{index}] p_vaddr+p_memsz exceeds 2^32")
            }
            FileszMemsz { index } => write!(f, "ELF rejected: phdr[{index}] p_filesz > p_memsz"),
            FileTruncated { index } => {
                write!(f, "ELF rejected: phdr[{index}] p_offset+p_filesz exceeds file length")
            }
            BadAlign { index, align } => {
                write!(f, "ELF rejected: phdr[{index}] p_align=0x{align:x} not 0 or power of two")
            }
            Overlap { i, j } => write!(f, "ELF rejected: PT_LOAD[{i}] and PT_LOAD[{j}] vaddr ranges overlap"),
        }
    }
}

impl std::error::Error for ElfError {}

struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    fn u8at(&self, off: usize) -> Result<u8, ElfError> {
        self.buf.get(off).copied().ok_or(ElfError::TooShort)
    }
    fn u16at(&self, off: usize) -> Result<u16, ElfError> {
        let b = self.buf.get(off..off + 2).ok_or(ElfError::TooShort)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }
    fn u32at(&self, off: usize) -> Result<u32, ElfError> {
        let b = self.buf.get(off..off + 4).ok_or(ElfError::TooShort)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64at(&self, off: usize) -> Result<u64, ElfError> {
        let b = self.buf.get(off..off + 8).ok_or(ElfError::TooShort)?;
        Ok(u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
    }
}

/// Validate and load an ELF64 LE RV64I guest. See the module docs for the
/// full rule list. The returned [`Program`] is the read model shared by the
/// interpreter, preprocessing, and the ROM builder.
pub fn load(bytes: &[u8]) -> Result<Program, ElfError> {
    let r = Reader { buf: bytes };
    if bytes.len() < EH_SIZE {
        return Err(ElfError::TooShort);
    }
    if r.u8at(0)? != 0x7f || r.u8at(1)? != b'E' || r.u8at(2)? != b'L' || r.u8at(3)? != b'F' {
        return Err(ElfError::BadMagic);
    }
    if r.u8at(4)? != 2 {
        return Err(ElfError::NotElf64);
    }
    if r.u8at(5)? != 1 {
        return Err(ElfError::NotLittleEndian);
    }
    if r.u8at(6)? != 1 {
        return Err(ElfError::BadIdentVersion);
    }
    if r.u16at(16)? != ET_EXEC {
        return Err(ElfError::NotExec);
    }
    if r.u16at(18)? != E_MACHINE_RISCV {
        return Err(ElfError::BadMachine);
    }
    if r.u32at(20)? != 1 {
        return Err(ElfError::BadVersion);
    }
    let entry = r.u64at(24)?;
    let phoff = r.u64at(32)? as usize;
    let flags = r.u32at(48)?;
    let phentsize = r.u16at(54)? as usize;
    let phnum = r.u16at(56)? as usize;
    if flags != 0 {
        return Err(ElfError::FlagsNotZero);
    }
    if phentsize != PH_SIZE {
        return Err(ElfError::BadPhentsize);
    }
    if entry >= ADDR_LIMIT {
        return Err(ElfError::EntryTooHigh);
    }
    if phnum > 0 {
        let end = phoff.checked_add(phnum.checked_mul(PH_SIZE).ok_or(ElfError::BadPhoff)?);
        match end {
            Some(e) if e <= bytes.len() => {}
            _ => return Err(ElfError::BadPhoff),
        }
    }

    // First pass: validate every phdr; collect PT_LOAD descriptors.
    struct Seg {
        vaddr: u64,
        filesz: u64,
        memsz: u64,
        offset: u64,
        flags: u32,
    }
    let mut segs: Vec<Seg> = Vec::new();
    for i in 0..phnum {
        let base = phoff + i * PH_SIZE;
        let p_type = r.u32at(base)?;
        if p_type != PT_LOAD && p_type != PT_NULL {
            return Err(ElfError::UnknownSegmentType { p_type, index: i });
        }
        let p_flags = r.u32at(base + 4)?;
        let p_offset = r.u64at(base + 8)?;
        let p_vaddr = r.u64at(base + 16)?;
        let p_filesz = r.u64at(base + 32)?;
        let p_memsz = r.u64at(base + 40)?;
        let p_align = r.u64at(base + 48)?;
        if p_type == PT_NULL {
            continue;
        }
        if p_memsz > SEGMENT_MAX {
            return Err(ElfError::SegmentTooBig { index: i });
        }
        if p_vaddr
            .checked_add(p_memsz)
            .map(|e| e > ADDR_LIMIT)
            .unwrap_or(true)
        {
            return Err(ElfError::SegmentTooLarge { index: i });
        }
        if p_filesz > p_memsz {
            return Err(ElfError::FileszMemsz { index: i });
        }
        if p_offset
            .checked_add(p_filesz)
            .map(|e| e > bytes.len() as u64)
            .unwrap_or(true)
        {
            return Err(ElfError::FileTruncated { index: i });
        }
        if p_align != 0 && !p_align.is_power_of_two() {
            return Err(ElfError::BadAlign { index: i, align: p_align });
        }
        segs.push(Seg { vaddr: p_vaddr, filesz: p_filesz, memsz: p_memsz, offset: p_offset, flags: p_flags });
    }

    // Pairwise non-overlap over the memsz ranges.
    for i in 0..segs.len() {
        for j in i + 1..segs.len() {
            let (a, b) = (&segs[i], &segs[j]);
            let a_end = a.vaddr + a.memsz;
            let b_end = b.vaddr + b.memsz;
            if a.vaddr < b_end && b.vaddr < a_end {
                return Err(ElfError::Overlap { i, j });
            }
        }
    }

    // Build the image.
    let mut prog = Program {
        xsegs: Vec::new(),
        dsegs: Vec::new(),
        entry: entry as u32,
        sha256: sha256(bytes),
        ximgs: Vec::new(),
    };
    for s in &segs {
        let base = s.vaddr as u32;
        let mut contents = vec![0u8; s.memsz as usize];
        let off = s.offset as usize;
        contents[..s.filesz as usize]
            .copy_from_slice(&bytes[off..off + s.filesz as usize]);
        if s.flags & PF_X != 0 {
            prog.xsegs.push((base, s.memsz as u32));
            // The guest execution ABI seeds data memory with "the segment
            // contents" of every PT_LOAD — PF_X segments included; PF_X
            // ranges are only IMMUTABLE (stores into them fault). Loads
            // from an X range read its initial bytes (hidden-probe-hunt
            // divergence class, fixed 2026-10-26: literal pools / data
            // embedded in .text), so the X image seeds DMEM as well.
            prog.dsegs.push((base, contents.clone()));
            prog.ximgs.push((base, contents));
        } else {
            prog.dsegs.push((base, contents));
        }
    }
    Ok(prog)
}

/// Test-only ELF builder and raw instruction encoders. Public
/// unconditionally (other workers synthesize guest programs with them);
/// not used by production paths.
#[doc(hidden)]
pub mod testutil {
    /// Raw RV64I instruction word encoders (no checks beyond range asserts;
    /// callers build valid programs). Opcode constants included.
    pub mod enc {
        pub const LUI: u32 = 0x37;
        pub const AUIPC: u32 = 0x17;
        pub const JAL: u32 = 0x6f;
        pub const JALR: u32 = 0x67;
        pub const BRANCH: u32 = 0x63;
        pub const LOAD: u32 = 0x03;
        pub const STORE: u32 = 0x23;
        pub const OP_IMM: u32 = 0x13;
        pub const OP: u32 = 0x33;
        pub const OP_IMM_32: u32 = 0x1b;
        pub const OP_32: u32 = 0x3b;
        pub const FENCE: u32 = 0x0f;
        pub const SYSTEM: u32 = 0x73;
        pub const ECALL: u32 = 0x0000_0073;
        pub const EBREAK: u32 = 0x0010_0073;

        #[inline]
        fn reg(n: u8) -> u32 {
            debug_assert!(n < 32);
            n as u32
        }

        pub fn r_type(f7: u32, rs2: u8, rs1: u8, f3: u32, rd: u8, op: u32) -> u32 {
            (f7 << 25) | (reg(rs2) << 20) | (reg(rs1) << 15) | (f3 << 12) | (reg(rd) << 7) | op
        }
        pub fn i_type(imm: i32, rs1: u8, f3: u32, rd: u8, op: u32) -> u32 {
            debug_assert!((-2048..=2047).contains(&imm));
            (((imm as u32) & 0xfff) << 20) | (reg(rs1) << 15) | (f3 << 12) | (reg(rd) << 7) | op
        }
        pub fn s_type(imm: i32, rs2: u8, rs1: u8, f3: u32, op: u32) -> u32 {
            debug_assert!((-2048..=2047).contains(&imm));
            let i = imm as u32;
            ((i >> 5) << 25) | (reg(rs2) << 20) | (reg(rs1) << 15) | (f3 << 12)
                | ((i & 0x1f) << 7) | op
        }
        pub fn b_type(imm: i32, rs2: u8, rs1: u8, f3: u32, op: u32) -> u32 {
            debug_assert!((-4096..=4094).contains(&imm) && imm % 2 == 0);
            let i = imm as u32;
            (((i >> 12) & 1) << 31)
                | (((i >> 5) & 0x3f) << 25)
                | (reg(rs2) << 20)
                | (reg(rs1) << 15)
                | (f3 << 12)
                | (((i >> 1) & 0xf) << 8)
                | (((i >> 11) & 1) << 7)
                | op
        }
        /// imm20 is the raw 20-bit U-type immediate field (0..=0xfffff).
        pub fn u_type(imm20: u32, rd: u8, op: u32) -> u32 {
            debug_assert!(imm20 <= 0xfffff);
            (imm20 << 12) | (reg(rd) << 7) | op
        }
        pub fn j_type(imm: i32, rd: u8, op: u32) -> u32 {
            debug_assert!((-0x100000..=0xffffe).contains(&imm) && imm % 2 == 0);
            let i = imm as u32;
            (((i >> 20) & 1) << 31)
                | (((i >> 1) & 0x3ff) << 21)
                | (((i >> 11) & 1) << 20)
                | (((i >> 12) & 0xff) << 12)
                | (reg(rd) << 7)
                | op
        }
    }

    use super::*;

    /// One segment spec for [`build_test_elf`]: `(vaddr, flags, bytes)`.
    /// `flags` use `PF_X`/`PF_W`/`PF_R`. The builder sets
    /// `p_filesz = p_memsz = bytes.len()`; callers encode BSS as explicit
    /// zero bytes. `p_align` is 0x1000 for every segment.
    pub fn build_test_elf(entry: u32, segs: &[(u32, u32, Vec<u8>)]) -> Vec<u8> {
        let phnum = segs.len();
        let mut header_area = 64 + 56 * phnum;
        let mut offsets = Vec::with_capacity(phnum);
        for (_, _, bytes) in segs {
            offsets.push(header_area);
            header_area += bytes.len();
        }
        let mut out = vec![0u8; header_area];
        // e_ident
        out[0] = 0x7f;
        out[1] = b'E';
        out[2] = b'L';
        out[3] = b'F';
        out[4] = 2; // ELFCLASS64
        out[5] = 1; // ELFDATA2LSB
        out[6] = 1; // EV_CURRENT
        out[7] = 0; // ELFOSABI_NONE
        out[16..18].copy_from_slice(&2u16.to_le_bytes()); // e_type = ET_EXEC
        out[18..20].copy_from_slice(&243u16.to_le_bytes()); // e_machine
        out[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
        out[24..32].copy_from_slice(&(entry as u64).to_le_bytes()); // e_entry
        out[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        out[40..48].copy_from_slice(&0u64.to_le_bytes()); // e_shoff
        out[48..52].copy_from_slice(&0u32.to_le_bytes()); // e_flags
        out[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        out[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        out[56..58].copy_from_slice(&(phnum as u16).to_le_bytes()); // e_phnum
        for (i, (vaddr, flags, bytes)) in segs.iter().enumerate() {
            let p = 64 + 56 * i;
            out[p..p + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
            out[p + 4..p + 8].copy_from_slice(&flags.to_le_bytes());
            out[p + 8..p + 16].copy_from_slice(&(offsets[i] as u64).to_le_bytes());
            out[p + 16..p + 24].copy_from_slice(&(*vaddr as u64).to_le_bytes());
            out[p + 24..p + 32].copy_from_slice(&(*vaddr as u64).to_le_bytes()); // p_paddr
            out[p + 32..p + 40].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
            out[p + 40..p + 48].copy_from_slice(&(bytes.len() as u64).to_le_bytes());
            out[p + 48..p + 56].copy_from_slice(&0x1000u64.to_le_bytes());
            out[offsets[i]..offsets[i] + bytes.len()].copy_from_slice(bytes);
        }
        out
    }

    /// Same as [`build_test_elf`] but each segment may carry `p_memsz > len`
    /// (a BSS tail): pass `(vaddr, flags, bytes, memsz)`.
    pub fn build_test_elf_bss(entry: u32, segs: &[(u32, u32, Vec<u8>, u64)]) -> Vec<u8> {
        let simple: Vec<(u32, u32, Vec<u8>)> =
            segs.iter().map(|(v, f, b, _)| (*v, *f, b.clone())).collect();
        let mut out = build_test_elf(entry, &simple);
        for (i, (_, _, _, memsz)) in segs.iter().enumerate() {
            let p = 64 + 56 * i + 40;
            out[p..p + 8].copy_from_slice(&memsz.to_le_bytes());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::build_test_elf;
    use super::*;

    fn code(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    #[test]
    fn load_roundtrip() {
        let x = code(&[0x00000013, 0x00000013]); // nop; nop
        let d = vec![1u8, 2, 3, 4, 5, 6, 7, 8];
        let elf = build_test_elf(
            0x1000,
            &[
                (0x1000, PF_X | PF_R, x.clone()),
                (0x2000, PF_W | PF_R, d.clone()),
            ],
        );
        let p = load(&elf).unwrap();
        assert_eq!(p.entry, 0x1000);
        assert_eq!(p.xsegs, vec![(0x1000, 8)]);
        // dsegs now seeds from EVERY PT_LOAD, PF_X contents included (the
        // ABI's "data memory is initially the segment contents"; X ranges
        // are immutable against stores only).
        assert_eq!(p.dsegs, vec![(0x1000, x.clone()), (0x2000, d)]);
        assert_eq!(p.instruction_word(0x1000), Some(0x13));
        assert_eq!(p.instruction_word(0x1004), Some(0x13));
        assert_eq!(p.instruction_word(0x1008), None); // past end
        assert_eq!(p.instruction_word(0x1002), None); // misaligned
        assert!(!p.in_xseg(0xffc));
        assert!(p.in_xseg(0x1007));
        assert_eq!(p.dmem_byte(0x2000), 1);
        assert_eq!(p.dmem_byte(0x2008), 0); // zero fill
        // Loads from an X range read its initial bytes (regression for the
        // hidden-probe-hunt divergence: literal pools in .text).
        assert_eq!(p.dmem_byte(0x1000), 0x13);
        assert_eq!(p.dmem_byte(0x1001), 0x00);
        assert_eq!(p.dmem_byte(0x1007), 0x00);
        assert!(p.x_intersect(0xffe, 4)); // store straddling X start
        assert!(!p.x_intersect(0x2000, 8));
        assert_eq!(p.sha256, crate::sha256::sha256(&elf));
    }

    #[test]
    fn bss_tail_of_xseg_reads_zero_words() {
        // X segment with filesz < memsz encoded as explicit zero bytes is the
        // builder's model; here we hand-craft filesz=4, memsz=8.
        let mut elf = build_test_elf(0x1000, &[(0x1000, PF_X, code(&[0x13]))]);
        // patch p_filesz to 4, p_memsz to 8, extend file by 4 zero bytes.
        let ph = 64;
        elf[ph + 32..ph + 40].copy_from_slice(&4u64.to_le_bytes());
        elf[ph + 40..ph + 48].copy_from_slice(&8u64.to_le_bytes());
        elf.extend_from_slice(&[0, 0, 0, 0]);
        let p = load(&elf).unwrap();
        assert_eq!(p.xsegs, vec![(0x1000, 8)]);
        assert_eq!(p.instruction_word(0x1000), Some(0x13));
        assert_eq!(p.instruction_word(0x1004), Some(0)); // BSS tail of IMEM
        assert_eq!(p.instruction_word(0x1008), None); // outside
    }

    #[test]
    fn rejects_pt_note() {
        let elf = build_test_elf(0x1000, &[(0x1000, PF_X, code(&[0x13]))]);
        let mut bad = elf.clone();
        bad[64..68].copy_from_slice(&4u32.to_le_bytes()); // PT_NOTE
        assert_eq!(load(&bad).unwrap_err(), ElfError::UnknownSegmentType { p_type: 4, index: 0 });
        // PT_NULL is fine.
        let mut null = elf;
        null[64..68].copy_from_slice(&PT_NULL.to_le_bytes());
        assert!(load(&null).is_ok());
    }

    #[test]
    fn overlap_rejected() {
        let elf = build_test_elf(
            0x1000,
            &[
                (0x1000, PF_X, code(&[0x13])),
                (0x1002, PF_W, vec![0; 8]), // overlaps first memsz range
            ],
        );
        assert_eq!(load(&elf).unwrap_err(), ElfError::Overlap { i: 0, j: 1 });
    }

    #[test]
    fn zero_phnum_loads_but_fetch_faults_at_runtime() {
        let elf = build_test_elf(0x1000, &[]);
        let p = load(&elf).unwrap();
        assert!(p.xsegs.is_empty());
        assert!(!p.in_xseg(p.entry));
    }
}
