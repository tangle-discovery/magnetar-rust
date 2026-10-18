//! The fast RV64I interpreter — the prover's execution ground truth.
//!
//! Semantics (docs/ARCHITECTURE.md items 1-2, binding):
//! - Registers: 32 x u64, x0 hardwired to 0; initial state all zero except
//!   `sp = SP_INIT`. pc starts at `entry`.
//! - One cycle per retired instruction, ECALL included; `max_cycles` bounds
//!   the run; halting is ECALL 93 with a0 == 0.
//! - Loads/stores must be naturally aligned (`addr % width == 0`), else
//!   `LoadMisaligned`/`StoreMisaligned`. Effective address =
//!   `(rs1 + imm) mod 2^64`, then taken modulo 2^32 (the address space
//!   wraps; conforming programs never rely on it).
//! - Stores fault with `StoreToImem` if ANY byte of `[addr, addr+width)`
//!   intersects a PF_X range. Check order: alignment first, then IMEM.
//! - Harvard memory: loads read the data image (dsegs) with zero fill for
//!   every byte below 2^32, INCLUDING at X-range addresses — data reads
//!   never see IMEM bytes. Stores outside loaded dsegs write into a sparse
//!   zero-initialized shadow (the whole space is RAM, "zero-init").
//! - W-suffix ops compute in u32 and SIGN-extend to 64. SRA/SLTI/BLT signed.
//!   Register-form shifts use `shamt & 63` (W-forms `& 31`).
//! - `JALR` target = `(rs1 + imm) & !1` (64-bit). AUIPC is the FULL 64-bit
//!   sum `(pc as u64) + sext64(imm20<<12)` mod 2^64 — no 32-bit truncation
//!   (director ruling).
//! - FENCE is a no-op. EBREAK faults. ECALL table (a7): 1 -> a0 = 32;
//!   2 -> a0 = LE u64 of `input[a0 .. a0+min(8,32-a0)]`, zero-padded right
//!   (a0 >= 32 gives 0); 3 -> append low a1 (1..=8) bytes of a0 LE to the
//!   output (OutputOverflow past 1 MiB); 93 -> halt iff a0 == 0 (else
//!   ExitNonzero); anything else -> EcallInvalidA7.
//!
//! Speed: decoded instructions are cached per X segment in a
//! `Vec<Option<Inst>>` indexed by `(pc - base) >> 2` (no HashMap anywhere
//! in the hot path; allocation happens once per segment on first fetch).
//! The execute step is one flat `match` on the cached, `Copy` `Inst`.
//!
//! Tracing: [`run_traced`] invokes a callback after every retired
//! instruction with a full architectural snapshot (see [`StepInfo`]).

use std::collections::BTreeMap;

use crate::abi::*;
use crate::decode::{decode, Inst};
use crate::elf::Program;

/// How a run ended. Faults are the `Err` side of `run`/`run_traced`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RunEnd {
    Halted { cycles: u64, output: Vec<u8> },
    NotHalted { cycles: u64, output: Vec<u8> },
}

impl RunEnd {
    pub fn cycles(&self) -> u64 {
        match self {
            RunEnd::Halted { cycles, .. } | RunEnd::NotHalted { cycles, .. } => *cycles,
        }
    }
    pub fn output(&self) -> &[u8] {
        match self {
            RunEnd::Halted { output, .. } | RunEnd::NotHalted { output, .. } => output,
        }
    }
}

/// Post-state snapshot for one retired instruction. Enough to reconstruct
/// the per-cycle architectural state (register file, pc, output tape); RAM
/// is deliberately NOT copied (too large to snapshot per cycle — the trace
/// builder reads RAM transitions off the memory arguments instead).
#[derive(Clone, Copy, Debug)]
pub struct StepInfo {
    /// pc of the retired instruction.
    pub pc_before: u32,
    /// pc after the instruction retired (pc + 4 / branch / jump target).
    pub pc: u32,
    /// Retired-instruction count including this one (== cycle index + 1).
    pub retired: u64,
    /// Register file after the instruction; x0 == 0 always.
    pub regs: [u64; 32],
    /// Output tape length after the instruction.
    pub out_len: usize,
    /// Bytes appended by this instruction (ECALL 3): `appended[..appended_len]`.
    pub appended: [u8; 8],
    pub appended_len: u8,
    /// True iff this instruction was ECALL 93 with a0 == 0.
    pub halted: bool,
}

/// The machine: architectural state plus private execution structures.
/// Build one with [`Machine::new`], then drive it with [`run_machine`] /
/// [`run_machine_traced`], or use the [`run`] convenience wrapper.
pub struct Machine {
    /// Register file, x0 always 0.
    pub x: [u64; 32],
    /// Program counter.
    pub pc: u32,
    /// Retired instructions.
    pub retired: u64,
    /// True after ECALL 93 with a0 == 0.
    pub halted: bool,
    /// Output tape.
    pub output: Vec<u8>,
    /// Public input.
    pub input: [u8; INPUT_LEN],
    // Private:
    dmem: Vec<(u32, Vec<u8>)>,
    holes: BTreeMap<u32, u8>,
    xsegs: Vec<(u32, u32)>,
    ximgs: Vec<(u32, Vec<u8>)>,
    caches: Vec<Vec<Option<Inst>>>,
}

impl Machine {
    pub fn new(prog: &Program, input: [u8; INPUT_LEN]) -> Machine {
        let mut x = [0u64; 32];
        x[2] = SP_INIT as u64;
        Machine {
            x,
            pc: prog.entry,
            retired: 0,
            halted: false,
            output: Vec::new(),
            input,
            dmem: prog.dsegs.clone(),
            holes: BTreeMap::new(),
            xsegs: prog.xsegs.clone(),
            ximgs: prog
                .ximgs
                .iter()
                .map(|&(b, ref v)| (b, v.clone()))
                .collect(),
            caches: prog.xsegs.iter().map(|_| Vec::new()).collect(),
        }
    }

    /// Program counter.
    pub fn pc(&self) -> u32 {
        self.pc
    }

    /// Register file (x0 == 0).
    pub fn regs(&self) -> &[u64; 32] {
        &self.x
    }

    /// Read one data byte (dseg, else hole, else 0). Never IMEM.
    #[inline]
    fn byte(&self, addr: u32) -> u8 {
        for &(base, ref bytes) in &self.dmem {
            if addr >= base {
                let off = (addr - base) as usize;
                if off < bytes.len() {
                    return bytes[off];
                }
            }
        }
        self.holes.get(&addr).copied().unwrap_or(0)
    }

    /// Read `width` naturally-aligned LE bytes at `addr`. Caller has already
    /// validated alignment. Fast path: whole word inside one dseg; slow
    /// path: byte-wise (segment straddles / zero fill).
    #[inline]
    fn load_raw(&self, addr: u32, width: u8) -> u64 {
        let w = width as usize;
        for &(base, ref bytes) in &self.dmem {
            if addr >= base {
                let off = (addr - base) as usize;
                if off + w <= bytes.len() {
                    return match width {
                        1 => bytes[off] as u64,
                        2 => u16::from_le_bytes([bytes[off], bytes[off + 1]]) as u64,
                        4 => u32::from_le_bytes([
                            bytes[off],
                            bytes[off + 1],
                            bytes[off + 2],
                            bytes[off + 3],
                        ]) as u64,
                        _ => u64::from_le_bytes([
                            bytes[off],
                            bytes[off + 1],
                            bytes[off + 2],
                            bytes[off + 3],
                            bytes[off + 4],
                            bytes[off + 5],
                            bytes[off + 6],
                            bytes[off + 7],
                        ]),
                    };
                }
            }
        }
        let mut v = 0u64;
        for i in 0..w {
            v |= (self.byte(addr.wrapping_add(i as u32)) as u64) << (8 * i);
        }
        v
    }

    #[inline]
    fn store_byte_slow(&mut self, addr: u32, b: u8) {
        for &mut (base, ref mut bytes) in &mut self.dmem {
            if addr >= base {
                let off = (addr - base) as usize;
                if off < bytes.len() {
                    bytes[off] = b;
                    return;
                }
            }
        }
        self.holes.insert(addr, b);
    }

    /// Write `width` naturally-aligned LE bytes at `addr` (caller validated
    /// alignment and IMEM exclusion).
    #[inline]
    fn store_raw(&mut self, addr: u32, width: u8, val: u64) {
        let w = width as usize;
        for &mut (base, ref mut bytes) in &mut self.dmem {
            if addr >= base {
                let off = (addr - base) as usize;
                if off + w <= bytes.len() {
                    bytes[off..off + w].copy_from_slice(&val.to_le_bytes()[..w]);
                    return;
                }
            }
        }
        for i in 0..w {
            let b = (val >> (8 * i)) as u8;
            self.store_byte_slow(addr.wrapping_add(i as u32), b);
        }
    }

    /// Fetch+decode with the pc-keyed cache. Faults: FetchMisaligned,
    /// FetchOutsideImem (including a word straddling an X segment end),
    /// DecodeInvalid.
    fn fetch(&mut self) -> Result<Inst, Fault> {
        let pc = self.pc;
        if pc & 3 != 0 {
            return Err(Fault::FetchMisaligned { pc });
        }
        for si in 0..self.xsegs.len() {
            let (base, len) = self.xsegs[si];
            let off = pc.wrapping_sub(base);
            if off < len && off.wrapping_add(4) <= len {
                let idx = (off >> 2) as usize;
                if self.caches[si].is_empty() {
                    self.caches[si] = vec![None; (len as usize + 3) >> 2];
                }
                if let Some(inst) = self.caches[si][idx] {
                    return Ok(inst);
                }
                let b = &self.ximgs[si].1;
                let o = off as usize;
                let word = u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
                match decode(word) {
                    Ok(inst) => {
                        self.caches[si][idx] = Some(inst);
                        return Ok(inst);
                    }
                    Err(_) => return Err(Fault::DecodeInvalid { pc, word }),
                }
            }
        }
        Err(Fault::FetchOutsideImem { pc })
    }

    /// Validate and commit a 64-bit jump target (director ruling): a
    /// target >= 2^32 faults `FetchOutsideImem`; an
    /// in-range non-4-aligned target faults `FetchMisaligned`; payload pc
    /// is the low 32 bits. Mirrors what the next fetch would raise.
    #[inline]
    fn commit_target(&mut self, t64: u64) -> Result<(), Fault> {
        if t64 >= ADDR_LIMIT {
            return Err(Fault::FetchOutsideImem { pc: t64 as u32 });
        }
        if t64 & 3 != 0 {
            return Err(Fault::FetchMisaligned { pc: t64 as u32 });
        }
        self.pc = t64 as u32;
        Ok(())
    }

    /// Retire one instruction. Returns Ok(()) — check `self.halted` after.
    /// `ximg_xcheck` is the precomputed X-intersection predicate.
    fn step(&mut self) -> Result<(), Fault> {
        let inst = self.fetch()?;
        let pc = self.pc;
        // Fallthrough pc+4 computed in u64 space: at pc = 0xfffffffc the
        // successor (2^32) is outside the address space -> the next fetch
        // would fault; fault here with the payload that fetch would use.
        let next4 = |pc: u32| -> Result<u32, Fault> {
            if pc == 0xffff_fffc {
                Err(Fault::FetchOutsideImem { pc: 0 })
            } else {
                Ok(pc.wrapping_add(4))
            }
        };
        macro_rules! wr {
            ($rd:expr, $v:expr) => {{
                let v: u64 = $v;
                let r = $rd as usize;
                if r != 0 {
                    self.x[r] = v;
                }
            }};
        }
        match inst {
            Inst::Lui { rd, imm } => {
                wr!(rd, imm as u64);
                self.pc = next4(pc)?;
            }
            Inst::AuiPc { rd, imm } => {
                // Director ruling: AUIPC is the FULL 64-bit sum
                // rd = (pc as u64) + sext64(imm20 << 12), mod 2^64 — no
                // 32-bit truncation (e.g. imm 0x80000 at pc 0x1000 yields
                // 0xffffffff_80001000).
                wr!(rd, (pc as u64).wrapping_add(imm as u64));
                self.pc = next4(pc)?;
            }
            Inst::Jal { rd, imm } => {
                // Director ruling: link = (pc as u64) + 4 (full 64-bit, no
                // truncation); target validated in u64 space.
                wr!(rd, (pc as u64) + 4);
                let t64 = (pc as u64).wrapping_add(imm as u64);
                self.commit_target(t64)?;
                self.retired += 1;
                return Ok(());
            }
            Inst::Jalr { rd, rs1, imm } => {
                // Read rs1 BEFORE writing rd (rd may equal rs1); target is
                // the 64-bit (rs1v + imm) & !1 with NO 2^32 mask (director
                // ruling); link = (pc as u64) + 4.
                let v1 = self.x[rs1 as usize];
                let t64 = v1.wrapping_add(imm as u64) & !1;
                wr!(rd, (pc as u64) + 4);
                self.commit_target(t64)?;
                self.retired += 1;
                return Ok(());
            }
            Inst::Beq { rs1, rs2, imm } => {
                if self.x[rs1 as usize] == self.x[rs2 as usize] {
                    self.commit_target((pc as u64).wrapping_add(imm as u64))?;
                } else {
                    self.pc = next4(pc)?;
                }
            }
            Inst::Bne { rs1, rs2, imm } => {
                if self.x[rs1 as usize] != self.x[rs2 as usize] {
                    self.commit_target((pc as u64).wrapping_add(imm as u64))?;
                } else {
                    self.pc = next4(pc)?;
                }
            }
            Inst::Blt { rs1, rs2, imm } => {
                if (self.x[rs1 as usize] as i64) < (self.x[rs2 as usize] as i64) {
                    self.commit_target((pc as u64).wrapping_add(imm as u64))?;
                } else {
                    self.pc = next4(pc)?;
                }
            }
            Inst::Bge { rs1, rs2, imm } => {
                if (self.x[rs1 as usize] as i64) >= (self.x[rs2 as usize] as i64) {
                    self.commit_target((pc as u64).wrapping_add(imm as u64))?;
                } else {
                    self.pc = next4(pc)?;
                }
            }
            Inst::Bltu { rs1, rs2, imm } => {
                if self.x[rs1 as usize] < self.x[rs2 as usize] {
                    self.commit_target((pc as u64).wrapping_add(imm as u64))?;
                } else {
                    self.pc = next4(pc)?;
                }
            }
            Inst::Bgeu { rs1, rs2, imm } => {
                if self.x[rs1 as usize] >= self.x[rs2 as usize] {
                    self.commit_target((pc as u64).wrapping_add(imm as u64))?;
                } else {
                    self.pc = next4(pc)?;
                }
            }
            Inst::Lb { rd, rs1, imm } => {
                let addr = ea(self.x[rs1 as usize], imm);
                let v = self.load_raw(addr, 1);
                wr!(rd, (v as u8 as i8) as i64 as u64);
                self.pc = next4(pc)?;
            }
            Inst::Lh { rd, rs1, imm } => {
                let addr = ea(self.x[rs1 as usize], imm);
                if addr % 2 != 0 {
                    return Err(Fault::LoadMisaligned { addr, width: 2 });
                }
                let v = self.load_raw(addr, 2);
                wr!(rd, (v as u16 as i16) as i64 as u64);
                self.pc = next4(pc)?;
            }
            Inst::Lw { rd, rs1, imm } => {
                let addr = ea(self.x[rs1 as usize], imm);
                if addr % 4 != 0 {
                    return Err(Fault::LoadMisaligned { addr, width: 4 });
                }
                let v = self.load_raw(addr, 4);
                wr!(rd, (v as u32 as i32) as i64 as u64);
                self.pc = next4(pc)?;
            }
            Inst::Ld { rd, rs1, imm } => {
                let addr = ea(self.x[rs1 as usize], imm);
                if addr % 8 != 0 {
                    return Err(Fault::LoadMisaligned { addr, width: 8 });
                }
                let v = self.load_raw(addr, 8);
                wr!(rd, v);
                self.pc = next4(pc)?;
            }
            Inst::Lbu { rd, rs1, imm } => {
                let addr = ea(self.x[rs1 as usize], imm);
                let v = self.load_raw(addr, 1);
                wr!(rd, v & 0xff);
                self.pc = next4(pc)?;
            }
            Inst::Lhu { rd, rs1, imm } => {
                let addr = ea(self.x[rs1 as usize], imm);
                if addr % 2 != 0 {
                    return Err(Fault::LoadMisaligned { addr, width: 2 });
                }
                let v = self.load_raw(addr, 2);
                wr!(rd, v & 0xffff);
                self.pc = next4(pc)?;
            }
            Inst::Lwu { rd, rs1, imm } => {
                let addr = ea(self.x[rs1 as usize], imm);
                if addr % 4 != 0 {
                    return Err(Fault::LoadMisaligned { addr, width: 4 });
                }
                let v = self.load_raw(addr, 4);
                wr!(rd, v & 0xffff_ffff);
                self.pc = next4(pc)?;
            }
            Inst::Sb { rs1, rs2, imm } => {
                let (addr, val) = (ea(self.x[rs1 as usize], imm), self.x[rs2 as usize]);
                self.store(addr, 1, val)?;
                self.pc = next4(pc)?;
            }
            Inst::Sh { rs1, rs2, imm } => {
                let (addr, val) = (ea(self.x[rs1 as usize], imm), self.x[rs2 as usize]);
                if addr % 2 != 0 {
                    return Err(Fault::StoreMisaligned { addr, width: 2 });
                }
                self.store(addr, 2, val)?;
                self.pc = next4(pc)?;
            }
            Inst::Sw { rs1, rs2, imm } => {
                let (addr, val) = (ea(self.x[rs1 as usize], imm), self.x[rs2 as usize]);
                if addr % 4 != 0 {
                    return Err(Fault::StoreMisaligned { addr, width: 4 });
                }
                self.store(addr, 4, val)?;
                self.pc = next4(pc)?;
            }
            Inst::Sd { rs1, rs2, imm } => {
                let (addr, val) = (ea(self.x[rs1 as usize], imm), self.x[rs2 as usize]);
                if addr % 8 != 0 {
                    return Err(Fault::StoreMisaligned { addr, width: 8 });
                }
                self.store(addr, 8, val)?;
                self.pc = next4(pc)?;
            }
            Inst::Addi { rd, rs1, imm } => {
                wr!(rd, self.x[rs1 as usize].wrapping_add(imm as i64 as u64));
                self.pc = next4(pc)?;
            }
            Inst::Slti { rd, rs1, imm } => {
                wr!(rd, ((self.x[rs1 as usize] as i64) < imm as i64) as u64);
                self.pc = next4(pc)?;
            }
            Inst::Sltiu { rd, rs1, imm } => {
                wr!(rd, (self.x[rs1 as usize] < imm as i64 as u64) as u64);
                self.pc = next4(pc)?;
            }
            Inst::Xori { rd, rs1, imm } => {
                wr!(rd, self.x[rs1 as usize] ^ imm as i64 as u64);
                self.pc = next4(pc)?;
            }
            Inst::Ori { rd, rs1, imm } => {
                wr!(rd, self.x[rs1 as usize] | imm as i64 as u64);
                self.pc = next4(pc)?;
            }
            Inst::Andi { rd, rs1, imm } => {
                wr!(rd, self.x[rs1 as usize] & imm as i64 as u64);
                self.pc = next4(pc)?;
            }
            Inst::Slli { rd, rs1, shamt } => {
                wr!(rd, self.x[rs1 as usize] << shamt);
                self.pc = next4(pc)?;
            }
            Inst::Srli { rd, rs1, shamt } => {
                wr!(rd, self.x[rs1 as usize] >> shamt);
                self.pc = next4(pc)?;
            }
            Inst::Srai { rd, rs1, shamt } => {
                wr!(rd, ((self.x[rs1 as usize] as i64) >> shamt) as u64);
                self.pc = next4(pc)?;
            }
            Inst::Add { rd, rs1, rs2 } => {
                wr!(rd, self.x[rs1 as usize].wrapping_add(self.x[rs2 as usize]));
                self.pc = next4(pc)?;
            }
            Inst::Sub { rd, rs1, rs2 } => {
                wr!(rd, self.x[rs1 as usize].wrapping_sub(self.x[rs2 as usize]));
                self.pc = next4(pc)?;
            }
            Inst::Sll { rd, rs1, rs2 } => {
                wr!(rd, self.x[rs1 as usize] << (self.x[rs2 as usize] & 63));
                self.pc = next4(pc)?;
            }
            Inst::Slt { rd, rs1, rs2 } => {
                wr!(rd, ((self.x[rs1 as usize] as i64) < (self.x[rs2 as usize] as i64)) as u64);
                self.pc = next4(pc)?;
            }
            Inst::Sltu { rd, rs1, rs2 } => {
                wr!(rd, (self.x[rs1 as usize] < self.x[rs2 as usize]) as u64);
                self.pc = next4(pc)?;
            }
            Inst::Xor { rd, rs1, rs2 } => {
                wr!(rd, self.x[rs1 as usize] ^ self.x[rs2 as usize]);
                self.pc = next4(pc)?;
            }
            Inst::Srl { rd, rs1, rs2 } => {
                wr!(rd, self.x[rs1 as usize] >> (self.x[rs2 as usize] & 63));
                self.pc = next4(pc)?;
            }
            Inst::Sra { rd, rs1, rs2 } => {
                wr!(rd, ((self.x[rs1 as usize] as i64) >> (self.x[rs2 as usize] & 63)) as u64);
                self.pc = next4(pc)?;
            }
            Inst::Or { rd, rs1, rs2 } => {
                wr!(rd, self.x[rs1 as usize] | self.x[rs2 as usize]);
                self.pc = next4(pc)?;
            }
            Inst::And { rd, rs1, rs2 } => {
                wr!(rd, self.x[rs1 as usize] & self.x[rs2 as usize]);
                self.pc = next4(pc)?;
            }
            Inst::Addiw { rd, rs1, imm } => {
                let v = (self.x[rs1 as usize] as u32).wrapping_add(imm as u32);
                wr!(rd, sext32(v));
                self.pc = next4(pc)?;
            }
            Inst::Slliw { rd, rs1, imm } => {
                let v = (self.x[rs1 as usize] as u32) << (imm & 31);
                wr!(rd, sext32(v));
                self.pc = next4(pc)?;
            }
            Inst::Srliw { rd, rs1, imm } => {
                let v = (self.x[rs1 as usize] as u32) >> (imm & 31);
                wr!(rd, sext32(v));
                self.pc = next4(pc)?;
            }
            Inst::Sraiw { rd, rs1, imm } => {
                let v = ((self.x[rs1 as usize] as i32) >> (imm & 31)) as u32;
                wr!(rd, sext32(v));
                self.pc = next4(pc)?;
            }
            Inst::Addw { rd, rs1, rs2 } => {
                let v = (self.x[rs1 as usize] as u32).wrapping_add(self.x[rs2 as usize] as u32);
                wr!(rd, sext32(v));
                self.pc = next4(pc)?;
            }
            Inst::Subw { rd, rs1, rs2 } => {
                let v = (self.x[rs1 as usize] as u32).wrapping_sub(self.x[rs2 as usize] as u32);
                wr!(rd, sext32(v));
                self.pc = next4(pc)?;
            }
            Inst::Sllw { rd, rs1, rs2 } => {
                let v = (self.x[rs1 as usize] as u32) << (self.x[rs2 as usize] as u32 & 31);
                wr!(rd, sext32(v));
                self.pc = next4(pc)?;
            }
            Inst::Srlw { rd, rs1, rs2 } => {
                let v = (self.x[rs1 as usize] as u32) >> (self.x[rs2 as usize] as u32 & 31);
                wr!(rd, sext32(v));
                self.pc = next4(pc)?;
            }
            Inst::Sraw { rd, rs1, rs2 } => {
                let v = ((self.x[rs1 as usize] as i32) >> (self.x[rs2 as usize] as u32 & 31)) as u32;
                wr!(rd, sext32(v));
                self.pc = next4(pc)?;
            }
            Inst::Fence => {
                self.pc = next4(pc)?;
            }
            // ---- Zbb subset (superset doctrine; see decode.rs) ----
            Inst::Rol { rd, rs1, rs2 } => {
                let s = self.x[rs2 as usize] as u32 & 63;
                wr!(rd, self.x[rs1 as usize].rotate_left(s));
                self.pc = next4(pc)?;
            }
            Inst::Ror { rd, rs1, rs2 } => {
                let s = self.x[rs2 as usize] as u32 & 63;
                wr!(rd, self.x[rs1 as usize].rotate_right(s));
                self.pc = next4(pc)?;
            }
            Inst::Rolw { rd, rs1, rs2 } => {
                let s = self.x[rs2 as usize] as u32 & 31;
                let v = (self.x[rs1 as usize] as u32).rotate_left(s);
                wr!(rd, sext32(v));
                self.pc = next4(pc)?;
            }
            Inst::Rorw { rd, rs1, rs2 } => {
                let s = self.x[rs2 as usize] as u32 & 31;
                let v = (self.x[rs1 as usize] as u32).rotate_right(s);
                wr!(rd, sext32(v));
                self.pc = next4(pc)?;
            }
            Inst::Andn { rd, rs1, rs2 } => {
                wr!(rd, self.x[rs1 as usize] & !self.x[rs2 as usize]);
                self.pc = next4(pc)?;
            }
            Inst::Orn { rd, rs1, rs2 } => {
                wr!(rd, self.x[rs1 as usize] | !self.x[rs2 as usize]);
                self.pc = next4(pc)?;
            }
            Inst::Xnor { rd, rs1, rs2 } => {
                wr!(rd, !(self.x[rs1 as usize] ^ self.x[rs2 as usize]));
                self.pc = next4(pc)?;
            }
            Inst::Rori { rd, rs1, shamt } => {
                wr!(rd, self.x[rs1 as usize].rotate_right(shamt as u32));
                self.pc = next4(pc)?;
            }
            Inst::Roriw { rd, rs1, shamt } => {
                let v = (self.x[rs1 as usize] as u32).rotate_right(shamt as u32);
                wr!(rd, sext32(v));
                self.pc = next4(pc)?;
            }
            Inst::SlliUw { rd, rs1, shamt } => {
                let v = ((self.x[rs1 as usize] as u32) << shamt) as u64;
                wr!(rd, v);
                self.pc = next4(pc)?;
            }
            Inst::Rev8 { rd, rs1 } => {
                wr!(rd, self.x[rs1 as usize].swap_bytes());
                self.pc = next4(pc)?;
            }
            Inst::Ebreak => return Err(Fault::Ebreak { pc }),
            Inst::Ecall => {
                let a7 = self.x[17];
                let a0 = self.x[10];
                let a1 = self.x[11];
                match a7 {
                    ECALL_INPUT_LEN => {
                        self.x[10] = INPUT_LEN as u64;
                        self.pc = next4(pc)?;
                    }
                    ECALL_READ_INPUT => {
                        self.x[10] = read_input(self.input, a0);
                        self.pc = next4(pc)?;
                    }
                    ECALL_WRITE_OUTPUT => {
                        if a1 < 1 || a1 > 8 {
                            return Err(Fault::EcallBadLen { a1 });
                        }
                        if self.output.len() + a1 as usize > OUTPUT_CAP {
                            return Err(Fault::OutputOverflow);
                        }
                        let bytes = a0.to_le_bytes();
                        self.output.extend_from_slice(&bytes[..a1 as usize]);
                        self.pc = next4(pc)?;
                    }
                    ECALL_EXIT => {
                        if a0 != 0 {
                            return Err(Fault::ExitNonzero { a0 });
                        }
                        self.halted = true;
                        self.pc = next4(pc)?;
                    }
                    _ => return Err(Fault::EcallInvalidA7 { a7 }),
                }
            }
        }
        self.retired += 1;
        Ok(())
    }

    /// Common store tail: IMEM-intersection check then raw write.
    /// (Alignment checked by the caller per width.)
    #[inline]
    fn store(&mut self, addr: u32, width: u8, val: u64) -> Result<(), Fault> {
        let end = addr as u64 + width as u64;
        for &(b, l) in &self.xsegs {
            if (addr as u64) < b as u64 + l as u64 && end > b as u64 {
                return Err(Fault::StoreToImem { addr });
            }
        }
        self.store_raw(addr, width, val);
        Ok(())
    }
}

/// Effective address: (rs1 + imm) mod 2^32.
#[inline]
fn ea(rs1v: u64, imm: i64) -> u32 {
    rs1v.wrapping_add(imm as u64) as u32
}

/// Sign-extend a u32 to u64.
#[inline]
fn sext32(v: u32) -> u64 {
    v as i32 as i64 as u64
}

/// ECALL 2 semantics.
fn read_input(input: [u8; INPUT_LEN], off: u64) -> u64 {
    if off >= INPUT_LEN as u64 {
        return 0;
    }
    let off = off as usize;
    let n = core::cmp::min(8, INPUT_LEN - off);
    let mut v = 0u64;
    for i in 0..n {
        v |= (input[off + i] as u64) << (8 * i);
    }
    v
}

/// Run `prog` for at most `max_cycles` retired instructions.
pub fn run(prog: &Program, input: [u8; INPUT_LEN], max_cycles: u64) -> Result<RunEnd, Fault> {
    run_machine(&mut Machine::new(prog, input), max_cycles)
}

/// Drive an existing machine to its halt or cycle limit.
pub fn run_machine(m: &mut Machine, max_cycles: u64) -> Result<RunEnd, Fault> {
    while !m.halted && m.retired < max_cycles {
        m.step()?;
    }
    let end = if m.halted {
        RunEnd::Halted { cycles: m.retired, output: m.output.clone() }
    } else {
        RunEnd::NotHalted { cycles: m.retired, output: m.output.clone() }
    };
    Ok(end)
}

/// Traced variant: `f` is invoked after EVERY retired instruction (the
/// halting ECALL included) with the post-state snapshot. The faulting
/// instruction itself does not retire, so a fault surfaces as `Err` without
/// a final callback. RAM is not snapshotted (see [`StepInfo`]).
pub fn run_traced(
    prog: &Program,
    input: [u8; INPUT_LEN],
    max_cycles: u64,
    f: &mut dyn FnMut(StepInfo),
) -> Result<RunEnd, Fault> {
    let m = &mut Machine::new(prog, input);
    while !m.halted && m.retired < max_cycles {
        let pc_before = m.pc;
        let out_before = m.output.len();
        m.step()?;
        let mut appended = [0u8; 8];
        let alen = m.output.len() - out_before;
        appended[..alen].copy_from_slice(&m.output[out_before..]);
        f(StepInfo {
            pc_before,
            pc: m.pc,
            retired: m.retired,
            regs: m.x,
            out_len: m.output.len(),
            appended,
            appended_len: alen as u8,
            halted: m.halted,
        });
    }
    let end = if m.halted {
        RunEnd::Halted { cycles: m.retired, output: m.output.clone() }
    } else {
        RunEnd::NotHalted { cycles: m.retired, output: m.output.clone() }
    };
    Ok(end)
}
