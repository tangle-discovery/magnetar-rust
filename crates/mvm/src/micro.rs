//! micro — the MICRO-EXECUTOR: runs the expansion (not RV64I directly),
//! maintains the architectural state of docs/ARCHITECTURE.md's execution ABI,
//! and emits one StepRecord per virtual cycle (the witness-row interface of
//! docs/VIRTUAL-ISA.md §6).
//!
//! Semantics are exactly docs/VIRTUAL-ISA.md §1. Faults use [`crate::abi::Fault`]
//! (a fault is an invalid execution — never provable). Halted-state padding
//! repeats [`halted_record`] until the virtual-cycle budget.

use crate::abi::*;
use crate::elf::Program;
use crate::rom::{alu_op, class_lane, cond as bcond, jalr_sub, ldk, RomRow};
use crate::virt::{Expansion, VInst};
use std::collections::BTreeMap;

/// One virtual cycle's witness row (docs §6).
#[derive(Clone, Debug)]
pub struct StepRecord {
    pub micro_pc: u32,
    /// The ROM row executed this cycle.
    pub row: RomRow,
    /// The 6-bit cell indices the row actually uses (0..63; D4: 0..31
    /// architectural, 32 = tmp), mirroring the row's rd/rs1/rs2 fields —
    /// marith's 6-bit one-hots bind to these.
    pub rs1_idx: u8,
    pub rs2_idx: u8,
    pub rd_idx: u8,
    pub rs1v: u64,
    pub rs2v: u64,
    pub rdv: u64,
    /// DMEM word at `addr & !7` read this cycle: the load's word on LOAD
    /// rows; on every other row the proof model's DEFAULT RAM PORT (cell 0)
    /// — the true current value of DMEM word 0, which the memory argument
    /// checks like any read. Zero unless word 0 is or has been nonzero
    /// (code/data at vaddr 0; default-port-noncolliding).
    pub ram_r: u64,
    pub ram_wa: u32,
    /// New DMEM word on STORE rows; on every other row the default port's
    /// true current value (no-op write event: new == old, inc 0).
    pub ram_wv: u64,
    /// D5 witness (JALR-COMMIT rows only): the in-row computed dynamic
    /// fetch target `(rs1v + imm) & !1`, computed in u64 and faulted
    /// (FetchOutsideImem) if it reaches 2^32 before truncation — the key
    /// of the by-pc Shout lookup (docs §1.8). 0 on every other row.
    pub eff_pc: u32,
    /// BinaryRouter shift output (the row's fixed routing applied to rs1v).
    pub shift_out: u64,
    pub taken: bool,
    pub halted: bool,
    /// 0 none, 1, 2, 3, or 93.
    pub ecall_kind: u8,
    pub store_en: bool,
    /// (old RAM word, store data word) — the direct copy read by
    /// BinaryRouter-stores.
    pub store_copy: (u64, u64),
    /// `addr[0..3) | width<<3` of a store.
    pub lowbits: u8,
    pub tape_val: u64,
    pub tape_len: u8,
    /// Retired-instruction counter AFTER this virtual cycle.
    pub retired: u32,
}

impl StepRecord {
    fn zero(micro_pc: u32, row: RomRow) -> Self {
        let (rs1_idx, rs2_idx, rd_idx) = (row.rs1, row.rs2, row.rd);
        StepRecord {
            micro_pc,
            row,
            rs1_idx,
            rs2_idx,
            rd_idx,
            rs1v: 0,
            rs2v: 0,
            rdv: 0,
            ram_r: 0,
            ram_wa: 0,
            ram_wv: 0,
            eff_pc: 0,
            shift_out: 0,
            taken: false,
            halted: false,
            ecall_kind: 0,
            store_en: false,
            store_copy: (0, 0),
            lowbits: 0,
            tape_val: 0,
            tape_len: 0,
            retired: 0,
        }
    }
}

/// The repeating halted-state row (docs §1.10): micro_pc = HALT index,
/// halted = 1, retired constant, everything else zero.
pub fn halted_record(micro_pc: u32, retired: u32) -> StepRecord {
    let mut r = StepRecord::zero(micro_pc, RomRow::zeroed(class_lane::HALT));
    r.row.npc_nt = micro_pc;
    r.row.npc_t = micro_pc;
    r.halted = true;
    r.retired = retired;
    r
}

/// End state. `cycles` counts VIRTUAL cycles (including halted padding).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MicroEnd {
    Halted { cycles: u64, retired: u32, output: Vec<u8> },
    NotHalted { cycles: u64, retired: u32, output: Vec<u8> },
}

/// Writable sparse DMEM: overlay over the initial dsegs image (zero fill
/// elsewhere; loads inside X ranges read the segment's initial bytes —
/// matches `elf.rs`).
struct Mem<'a> {
    prog: &'a Program,
    dirty: BTreeMap<u32, u8>,
}

impl<'a> Mem<'a> {
    fn read_byte(&self, addr: u32) -> u8 {
        match self.dirty.get(&addr) {
            Some(&b) => b,
            None => self.prog.dmem_byte(addr),
        }
    }
    fn write_byte(&mut self, addr: u32, b: u8) {
        self.dirty.insert(addr, b);
    }
    fn read_word(&self, addr8: u32) -> u64 {
        let mut w = 0u64;
        for i in 0..8u32 {
            w |= (self.read_byte(addr8.wrapping_add(i)) as u64) << (8 * i);
        }
        w
    }
}

fn sext32(v: u64) -> u64 {
    ((v as u32) as i32) as i64 as u64
}

/// The routing of docs §1.4: every output bit is one source bit (or zero).
/// Only the three 64-bit kinds exist; W shifts decompose into a routing plus
/// an explicit sext32 ALU row at expansion time.
fn route(kind: u8, amount: u8, x: u64) -> u64 {
    let s = amount as u32;
    match kind {
        crate::virt::shift_kind::SLL => {
            if s >= 64 {
                0
            } else {
                x << s
            }
        }
        crate::virt::shift_kind::SRL => {
            if s >= 64 {
                0
            } else {
                x >> s
            }
        }
        crate::virt::shift_kind::SRA => {
            if s >= 64 {
                ((x as i64) >> 63) as u64
            } else {
                ((x as i64) >> s) as u64
            }
        }
        crate::virt::shift_kind::SRLW => sext32((x & 0xffff_ffff) >> s),
        _ => 0,
    }
}

struct Cpu<'a> {
    prog: &'a Program,
    exp: &'a Expansion,
    input: [u8; 32],
    /// The 64-cell register file (D4): cells 0..31 = architectural x0..x31
    /// (cell 0 reads 0 and is never written), cell 32 = tmp (the most
    /// recent discarded-write value: ANY architectural write with rd = x0
    /// stores its value there), cells 33..63 permanently zero.
    cells: [u64; 64],
    micro_pc: u32,
    retired: u32,
    halted: bool,
    output: Vec<u8>,
    mem: Mem<'a>,
    /// True while DMEM word 0 (the proof model's default RAM port on
    /// non-memory rows) is or has ever been nonzero: gates the per-cycle
    /// `read_word(0)` that keeps off-lane RamR/RamWv at the port's true
    /// current value (default-port-noncolliding). Stays false — zero cost,
    /// byte-identical witness — for every guest whose word 0 is and stays 0.
    word0_live: bool,
}

impl<'a> Cpu<'a> {
    fn read(&self, r: u8) -> u64 {
        if r == 0 {
            0
        } else {
            self.cells[r as usize]
        }
    }
    fn write(&mut self, r: u8, v: u64) {
        if r != 0 {
            self.cells[r as usize] = v;
        } else {
            // Discarded architectural writes land in tmp (cell 32).
            self.cells[32] = v;
        }
    }

    /// Resolve an architectural next-pc to a micro-pc (fault if invalid).
    fn fetch_target(&self, pc: u32) -> Result<u32, Fault> {
        if pc & 3 != 0 {
            return Err(Fault::FetchMisaligned { pc });
        }
        match self.exp.micro_pc_of(pc) {
            Some(m) => Ok(m),
            None => Err(Fault::FetchOutsideImem { pc }),
        }
    }

    /// Architectural fallthrough pc+4 (interp's `next4`): at pc =
    /// 0xffff_fffc the successor 2^32 is outside the address space — fault
    /// here with the payload that fetch would use.
    fn next4(&self, pc: u32) -> Result<u32, Fault> {
        if pc == 0xffff_fffc {
            return Err(Fault::FetchOutsideImem { pc: 0 });
        }
        self.fetch_target(pc.wrapping_add(4))
    }

    /// Validate a 64-bit control target (director pc64 ruling; interp's
    /// `commit_target`): a target >= 2^32 faults `FetchOutsideImem` with
    /// the low 32 bits as payload (BEFORE truncation — a wrap could alias
    /// a valid in-image pc); an in-range non-4-aligned target faults
    /// `FetchMisaligned`; otherwise resolve map[target].
    fn commit_target(&self, t64: u64) -> Result<u32, Fault> {
        if t64 >= 1u64 << 32 {
            return Err(Fault::FetchOutsideImem { pc: t64 as u32 });
        }
        self.fetch_target(t64 as u32)
    }

    /// Execute one non-halted virtual cycle at `self.micro_pc`.
    /// Returns the record and the next micro-pc (halt handled by caller via
    /// `self.halted`).
    #[allow(clippy::too_many_lines)]
    fn step(&mut self) -> Result<(StepRecord, u32), Fault> {
        let mpc = self.micro_pc;
        let row = self.exp.rows[mpc as usize].clone();
        let vi = self.exp.vinsts[mpc as usize].clone();
        let mut rec = StepRecord::zero(mpc, row.clone());
        rec.rs1v = self.read(row.rs1);
        rec.rs2v = self.read(row.rs2);
        // Next micro-pc: control classes set `next_opt`; everyone else takes
        // the ARCHITECTURAL fallthrough, recomputed (never the stored
        // placeholder; a pc+4 outside IMEM faults, docs §4.4).
        let mut next_opt: Option<u32> = None;

        match vi {
            VInst::Alu { op, rd, rs1, rs2, imm, imm_form } => {
                let a = self.read(rs1);
                let b = if imm_form { imm as u64 } else { self.read(rs2) };
                let v = match op {
                    alu_op::ADD => a.wrapping_add(b),
                    alu_op::SUB => a.wrapping_sub(b),
                    alu_op::XOR => a ^ b,
                    alu_op::OR => a | b,
                    alu_op::AND => a & b,
                    alu_op::SLT => ((a as i64) < (b as i64)) as u64,
                    alu_op::SLTU => (a < b) as u64,
                    alu_op::ADDW => sext32(a.wrapping_add(b)),
                    alu_op::SUBW => sext32(a.wrapping_sub(b)),
                    alu_op::PASS => imm as u64,
                    _ => 0,
                };
                rec.rdv = v;
                self.write(rd, v);
            }
            VInst::Lui { rd, imm } => {
                rec.rdv = imm;
                self.write(rd, imm);
            }
            VInst::Auipc { rd, imm, pc } => {
                let v = (pc as u64).wrapping_add(imm as u64);
                rec.rdv = v;
                self.write(rd, v);
            }
            VInst::Load { kind, rd, rs1, imm } => {
                let addr = self.read(rs1).wrapping_add(imm as u64) as u32;
                let (width, signed, _w) = match kind {
                    ldk::LB => (1u32, true, 1),
                    ldk::LH => (2, true, 2),
                    ldk::LW => (4, true, 4),
                    ldk::LD => (8, true, 8),
                    ldk::LBU => (1, false, 1),
                    ldk::LHU => (2, false, 2),
                    ldk::LWU => (4, false, 4),
                    _ => return Err(Fault::LoadMisaligned { addr, width: 0 }),
                };
                if addr % width != 0 {
                    return Err(Fault::LoadMisaligned { addr, width: width as u8 });
                }
                rec.ram_r = self.mem.read_word(addr & !7);
                let mut v = 0u64;
                for i in 0..width {
                    v |= (self.mem.read_byte(addr.wrapping_add(i)) as u64) << (8 * i);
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
                rec.rdv = v;
                self.write(rd, v);
            }
            VInst::Store { width, rs1, rs2, imm } => {
                let addr = self.read(rs1).wrapping_add(imm as u64) as u32;
                let w = 1u32 << width;
                if addr % w != 0 {
                    return Err(Fault::StoreMisaligned { addr, width: w as u8 });
                }
                if self.prog.x_intersect(addr, w as u8) {
                    return Err(Fault::StoreToImem { addr });
                }
                let data = self.read(rs2);
                let wa = addr & !7;
                let low = (addr & 7) as u32;
                let old = self.mem.read_word(wa);
                let mut new = old;
                for i in 0..w {
                    let byte = (data >> (8 * i)) as u8;
                    let sh = 8 * (low + i);
                    new = (new & !(0xffu64 << sh)) | ((byte as u64) << sh);
                    self.mem.write_byte(addr.wrapping_add(i), byte);
                }
                rec.ram_wa = wa;
                rec.ram_wv = new;
                rec.store_en = true;
                rec.store_copy = (old, data);
                rec.lowbits = (addr & 7) as u8 | (width << 3);
                if wa == 0 {
                    // A store into bytes 0..8 makes the default port live.
                    self.word0_live = true;
                }
            }
            VInst::ShiftI { kind, amount, rd, rs1 } => {
                let v = route(kind, amount, self.read(rs1));
                rec.shift_out = v;
                rec.rdv = v;
                self.write(rd, v);
            }
            VInst::Rsel { kind, j, rd, rs1, rs2 } => {
                let cur = self.read(rs1);
                // Selector source (D4): rs2 = 32 reads the tmp cell, which
                // the block's AND prologue loaded with the masked shamt
                // (block-entry x[rs2] & 63|31) — stable through the block.
                let shamt_src = self.read(rs2);
                let b = (shamt_src >> j) & 1;
                let d = route(kind, 1u8 << j, cur);
                let v = if b == 1 { d } else { cur };
                rec.shift_out = d;
                rec.rdv = v;
                self.write(rd, v);
            }
            VInst::Branch { cond: c, rs1, rs2, imm, pc } => {
                let a = self.read(rs1);
                let b = self.read(rs2);
                let t = match c {
                    bcond::BEQ => a == b,
                    bcond::BNE => a != b,
                    bcond::BLT => (a as i64) < (b as i64),
                    bcond::BGE => (a as i64) >= (b as i64),
                    bcond::BLTU => a < b,
                    bcond::BGEU => a >= b,
                    _ => false,
                };
                rec.taken = t;
                if t {
                    // 64-bit target (pc64 ruling): no u32 wrap. imm is a
                    // sign-extended i64; as u64 it is huge for negative
                    // offsets, so the add must wrap (mod 2^64) — a plain +
                    // panics under debug overflow checks.
                    let t64 = (pc as u64).wrapping_add(imm as u64);
                    let m = self.commit_target(t64)?;
                    debug_assert_eq!(m, row.npc_t);
                    next_opt = Some(m);
                } else {
                    // Lazy: an always-taken branch may legally sit at the
                    // end of IMEM with an invalid fallthrough.
                    let nt = self.next4(pc)?;
                    debug_assert_eq!(nt, row.npc_nt);
                    next_opt = Some(nt);
                }
            }
            VInst::Jal { rd, imm, pc } => {
                let link = pc as u64 + 4;
                rec.rdv = link;
                self.write(rd, link);
                rec.taken = true;
                let m = self.commit_target((pc as u64).wrapping_add(imm as u64))?;
                debug_assert_eq!(m, row.npc_t);
                next_opt = Some(m);
            }
            VInst::Jalr { sub, rd, rs1, imm } => match sub {
                jalr_sub::COMPUTE => {
                    next_opt = Some(mpc + 1); // the COMMIT row (contiguous pair)
                    let t = self.read(rs1).wrapping_add(imm as u64) & !1u64;
                    rec.rdv = t;
                    self.write(rd, t);
                }
                jalr_sub::COMMIT_SEL => {
                    let t = self.read(rs1); // rs1-field = the t register (rd)
                    let tgt64 = t & !1u64;
                    if tgt64 >= 1u64 << 32 {
                        return Err(Fault::FetchOutsideImem { pc: tgt64 as u32 });
                    }
                    let target = tgt64 as u32;
                    rec.eff_pc = target;
                    let link = row.pc as u64 + 4;
                    rec.rdv = link;
                    self.write(rd, link);
                    rec.taken = true;
                    next_opt = Some(self.commit_target(tgt64)?);
                }
                _ => {
                    // COMMIT_ADD (rd = x0): recompute from the original base.
                    let tgt64 =
                        self.read(rs1).wrapping_add(imm as u64) & !1u64;
                    if tgt64 >= 1u64 << 32 {
                        return Err(Fault::FetchOutsideImem { pc: tgt64 as u32 });
                    }
                    rec.eff_pc = tgt64 as u32;
                    rec.taken = true;
                    next_opt = Some(self.commit_target(tgt64)?);
                }
            },
            VInst::Ecall { .. } => {
                let a7 = self.read(17);
                let a0 = self.read(10);
                let a1 = self.read(11);
                match a7 {
                    ECALL_INPUT_LEN => {
                        rec.ecall_kind = 1;
                        rec.rdv = 32;
                        self.write(10, 32);
                    }
                    ECALL_READ_INPUT => {
                        rec.ecall_kind = 2;
                        let off = a0 as usize;
                        let n = if off >= INPUT_LEN { 0 } else { (INPUT_LEN - off).min(8) };
                        let mut v = 0u64;
                        for i in 0..n {
                            v |= (self.input[off + i] as u64) << (8 * i);
                        }
                        rec.rdv = v;
                        self.write(10, v);
                    }
                    ECALL_WRITE_OUTPUT => {
                        rec.ecall_kind = 3;
                        if !(1..=8).contains(&a1) {
                            return Err(Fault::EcallBadLen { a1 });
                        }
                        if self.output.len() + a1 as usize > OUTPUT_CAP {
                            return Err(Fault::OutputOverflow);
                        }
                        let n = a1 as usize;
                        let mut tv = 0u64;
                        for i in 0..n {
                            let byte = (a0 >> (8 * i)) as u8;
                            self.output.push(byte);
                            tv |= (byte as u64) << (8 * i);
                        }
                        rec.tape_val = tv;
                        rec.tape_len = n as u8;
                    }
                    ECALL_EXIT => {
                        rec.ecall_kind = 93;
                        if a0 != 0 {
                            return Err(Fault::ExitNonzero { a0 });
                        }
                        rec.taken = true;
                        self.halted = true;
                        next_opt = Some(row.npc_t); // the HALT row
                        debug_assert_eq!(row.npc_t, self.exp.halt_micro_pc());
                    }
                    _ => return Err(Fault::EcallInvalidA7 { a7 }),
                }
                if !self.halted {
                    debug_assert_eq!(row.npc_nt, {
                        // The stored fallthrough equals the recomputed one
                        // whenever pc+4 decodes; skip when it does not.
                        match self.fetch_target(row.pc.wrapping_add(4)) {
                            Ok(m) => m,
                            Err(_) => row.npc_nt,
                        }
                    });
                }
            }
            VInst::Fault { pc } => return Err(Fault::Ebreak { pc }),
            VInst::Pad | VInst::Halt => {
                // Adversarial control flow CAN land here: the wide fuzzers
                // f-pad-entry/f-pad-jump (guests/repro/pad-{entry,jump}.elf,
                // committed 2026-10-21) jump into an X segment's trailing
                // zero padding, and a live jump at a HALT row is the same
                // shape. The pad word is 0x00000000 — not a valid RV64I
                // encoding — and a HALT row holds no executable insn, so
                // both are fetch/decode faults: clean reject, never the
                // abort this used to be. (Honest traces never reach here:
                // pads have no incoming npc and HALT only enters via the
                // ECALL-93 taken path, which sets `halted` instead.)
                return Err(Fault::DecodeInvalid { pc: row.pc, word: 0 });
            }
        }

        // [default-port-noncolliding] The memory argument's default RAM
        // port is cell 0 on non-memory rows (aux oh_ramr/oh_ramw are
        // all-zero there), so the committed RamR/RamWv must carry the
        // port's TRUE current value — not zero — whenever DMEM word 0 is
        // nonzero (code or data at vaddr 0, or a store into bytes 0..8).
        // LOAD/STORE rows keep their own lane values (the load word; the
        // store's new word), which the memory argument checks on-lane.
        if self.word0_live {
            let cell0 = self.mem.read_word(0);
            if !matches!(vi, VInst::Load { .. }) {
                rec.ram_r = cell0;
            }
            if !matches!(vi, VInst::Store { .. }) {
                rec.ram_wv = cell0;
            }
        }

        let next = match next_opt {
            Some(n) => n,
            None if !row.retire => mpc + 1, // intra-block chaining
            None => self.next4(row.pc)?,
        };
        if row.retire {
            self.retired += 1;
        }
        rec.retired = self.retired;
        Ok((rec, next))
    }
}

/// Architectural state view handed to the tracing callback (read-only).
pub struct MicroState<'a> {
    pub x: &'a [u64; 32],
    pub output: &'a [u8],
    pub retired: u32,
    pub halted: bool,
}

/// Run the micro-executor without recording.
pub fn run_micro(
    prog: &Program,
    exp: &Expansion,
    input: [u8; 32],
    max_virtual_cycles: u64,
) -> Result<MicroEnd, Fault> {
    run_micro_trace(prog, exp, input, max_virtual_cycles, &mut |_, _| {})
}

/// Run the micro-executor, emitting a [`StepRecord`] plus an architectural
/// state view for EVERY virtual cycle (halted padding included). `cycles` in
/// the end state counts all emitted records.
pub fn run_micro_with(
    prog: &Program,
    exp: &Expansion,
    input: [u8; 32],
    max_virtual_cycles: u64,
    on_step: &mut dyn FnMut(&StepRecord),
) -> Result<MicroEnd, Fault> {
    run_micro_trace(prog, exp, input, max_virtual_cycles, &mut |r, _| on_step(r))
}

/// `run_micro_with` from an explicit start micro-pc (see
/// [`run_micro_trace_from`]).
pub fn run_micro_with_from(
    prog: &Program,
    exp: &Expansion,
    input: [u8; 32],
    max_virtual_cycles: u64,
    start_micro_pc: u32,
    on_step: &mut dyn FnMut(&StepRecord),
) -> Result<MicroEnd, Fault> {
    run_micro_trace_from(prog, exp, input, max_virtual_cycles, start_micro_pc, &mut |r, _| {
        on_step(r)
    })
}

/// Full-trace variant: the callback receives the record and the state AFTER
/// the cycle (regs, output, retired, halted).
pub fn run_micro_trace(
    prog: &Program,
    exp: &Expansion,
    input: [u8; 32],
    max_virtual_cycles: u64,
    on_step: &mut dyn FnMut(&StepRecord, MicroState<'_>),
) -> Result<MicroEnd, Fault> {
    run_micro_trace_from(prog, exp, input, max_virtual_cycles, exp.entry_micro_pc, on_step)
}

/// `run_micro_trace` with an explicit start micro-pc. The honest path
/// (above) always starts at `exp.entry_micro_pc`; this variant exists for
/// the C3 forged-entry regression test, which must run the SAME engine from
/// a decoy start pc the way the referee's patched workspace did
/// (scripts/referee/, finding 1 @ rc7). Starting anywhere else yields a
/// legal execution of the committed ROM from that pc — the exact class the
/// verifier's M0 entry binding exists to reject.
pub fn run_micro_trace_from(
    prog: &Program,
    exp: &Expansion,
    input: [u8; 32],
    max_virtual_cycles: u64,
    start_micro_pc: u32,
    on_step: &mut dyn FnMut(&StepRecord, MicroState<'_>),
) -> Result<MicroEnd, Fault> {
    let halt = exp.halt_micro_pc();
    let mut cpu = Cpu {
        prog,
        exp,
        input,
        cells: [0; 64],
        micro_pc: start_micro_pc,
        retired: 0,
        halted: false,
        output: Vec::new(),
        mem: Mem { prog, dirty: BTreeMap::new() },
        word0_live: {
            // DMEM word 0's initial image (dsegs cover base 0 with nonzero
            // bytes — e.g. code at vaddr 0 — exactly when this is true).
            let mut w0 = 0u64;
            for i in 0..8u32 {
                w0 |= (prog.dmem_byte(i) as u64) << (8 * i);
            }
            w0 != 0
        },
    };
    cpu.cells[2] = SP_INIT as u64;

    let mut cycles = 0u64;
    if max_virtual_cycles == 0 {
        return Ok(MicroEnd::NotHalted { cycles: 0, retired: 0, output: cpu.output });
    }
    loop {
        if cpu.halted || cpu.micro_pc == halt {
            if !cpu.halted && cpu.micro_pc == halt {
                // Defensive: only the ECALL taken path transitions here.
                cpu.halted = true;
            }
            // Halted padding rows keep the default port live too: their
            // off-lane RamR/RamWv must still carry cell 0's current value
            // (the memory argument checks padding rows like any other).
            let mut rec = halted_record(halt, cpu.retired);
            if cpu.word0_live {
                let cell0 = cpu.mem.read_word(0);
                rec.ram_r = cell0;
                rec.ram_wv = cell0;
            }
            let x32: &[u64; 32] = (&cpu.cells[0..32]).try_into().unwrap();
            on_step(&rec, MicroState {
                x: x32,
                output: &cpu.output,
                retired: cpu.retired,
                halted: true,
            });
            cycles += 1;
            if cycles == max_virtual_cycles {
                return Ok(MicroEnd::Halted {
                    cycles,
                    retired: cpu.retired,
                    output: cpu.output,
                });
            }
            continue;
        }
        let (rec, next) = cpu.step()?;
        cpu.micro_pc = next;
        let halted = cpu.halted;
        let retired = cpu.retired;
        let x32: &[u64; 32] = (&cpu.cells[0..32]).try_into().unwrap();
        on_step(&rec, MicroState {
            x: x32,
            output: &cpu.output,
            retired,
            halted,
        });
        cycles += 1;
        if cycles == max_virtual_cycles {
            return Ok(if cpu.halted {
                MicroEnd::Halted { cycles, retired: cpu.retired, output: cpu.output }
            } else {
                MicroEnd::NotHalted { cycles, retired: cpu.retired, output: cpu.output }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::testutil::build_test_elf;
    use crate::elf::{load, PF_R, PF_W, PF_X};
    use crate::virt::expand;

    fn code(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    #[test]
    fn halt_and_padding() {
        // addi a0,x0,0 ; ecall(93) via a7=93,a0=0: program:
        // li a7,93 = addi x17,x0,93 ; li a0,0 = addi x10,x0,0 ; ecall
        let li_a7 = (93u32 << 20) | (0u32 << 15) | (0u32 << 12) | (17u32 << 7) | 0x13;
        let li_a0 = 0u32 << 0 | (10u32 << 7) | 0x13;
        let ecall = 0x00000073u32;
        let elf = build_test_elf(
            0x1000,
            &[(0x1000, PF_X | PF_R, code(&[li_a7, li_a0, ecall]))],
        );
        let prog = load(&elf).unwrap();
        let exp = expand(&prog).unwrap();
        let mut recs = Vec::new();
        let end = run_micro_with(&prog, &exp, [0u8; 32], 10, &mut |r| recs.push(r.clone())).unwrap();
        assert!(matches!(end, MicroEnd::Halted { cycles: 10, retired: 3, .. }));
        assert_eq!(recs.len(), 10);
        // cycles 0..3 execute; 3..10 are padding rows
        for r in &recs[3..] {
            assert!(r.halted);
            assert_eq!(r.micro_pc, exp.halt_micro_pc());
            assert_eq!(r.retired, 3);
        }
        assert_eq!(recs[2].ecall_kind, 93);
        assert!(recs[2].taken);
        assert!(!recs[2].halted); // halted lands from the next cycle on
    }

    /// Shared builder for the default-port regressions: a writable data
    /// segment with a NONZERO initial word at vaddr 0, and a program at
    /// 0x1000 that loads word 0, increments it, stores it back, halts.
    fn cell0_program() -> (crate::elf::Program, Expansion, u64) {
        use crate::elf::testutil::enc as e;
        let data0: [u8; 8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let w = vec![
            e::i_type(0, 0, 3, 5, e::LOAD),   // ld t0, 0(x0)
            e::i_type(1, 5, 0, 5, e::OP_IMM), // addi t0, t0, 1
            e::s_type(0, 5, 0, 3, e::STORE),  // sd t0, 0(x0)
            e::i_type(0, 0, 3, 5, e::LOAD),   // ld t0, 0(x0)
            e::i_type(93, 0, 0, 17, e::OP_IMM), // li a7, 93
            e::i_type(0, 0, 0, 10, e::OP_IMM), // li a0, 0
            e::ECALL,
        ];
        let xbase = 0x1000u32;
        let elf = build_test_elf(
            xbase,
            &[
                (0x0, PF_W | PF_R, data0.to_vec()),
                (xbase, PF_X | PF_R, code(&w)),
                (0x80000, PF_W | PF_R, vec![0u8; 64]),
            ],
        );
        let prog = load(&elf).unwrap();
        let exp = expand(&prog).unwrap();
        (prog, exp, u64::from_le_bytes(data0))
    }

    #[test]
    fn default_port_records_track_cell0() {
        // [default-port-noncolliding] With a nonzero initial word at vaddr
        // 0 (data segment at base 0), the proof model's default RAM port
        // (cell 0) is live: every non-LOAD row's ram_r and every non-STORE
        // row's ram_wv must carry the cell's TRUE CURRENT value — the
        // initial word before the store, the stored word after — including
        // halted-padding rows. The memory argument checks these no-op
        // events like any other read/write.
        use crate::rom::class_lane::{LOAD, STORE};
        let (prog, exp, init0) = cell0_program();
        let mut recs = Vec::new();
        run_micro_with(&prog, &exp, [0u8; 32], 64, &mut |r| recs.push(r.clone()))
            .unwrap();
        assert_ne!(init0, 0);
        let mut expect = init0;
        let mut saw_pre_store = false;
        let mut saw_post_store = false;
        for r in &recs {
            let is_load = r.row.class == LOAD;
            let is_store = r.row.class == STORE && r.store_en;
            if is_store {
                assert_eq!(r.ram_wv, init0.wrapping_add(1), "store new word");
                expect = r.ram_wv;
                continue;
            }
            if !is_load {
                assert_eq!(
                    r.ram_r, expect,
                    "row {:?} off-lane ram_r must carry cell 0's current value",
                    r.row.class
                );
                saw_pre_store |= expect == init0;
                saw_post_store |= expect == init0.wrapping_add(1);
            }
            assert_eq!(
                r.ram_wv, expect,
                "row {:?} off-lane ram_wv must carry cell 0's current value",
                r.row.class
            );
            if is_load {
                // This program's loads all read word 0 on-lane too.
                assert_eq!(r.ram_r, expect, "load of word 0 reads current value");
            }
        }
        assert!(saw_pre_store && saw_post_store, "both phases exercised");
        // Halted padding carries the final value.
        for r in recs.iter().filter(|r| r.halted) {
            assert_eq!(r.ram_r, init0.wrapping_add(1));
            assert_eq!(r.ram_wv, init0.wrapping_add(1));
        }
    }

    #[test]
    fn default_port_idle_when_word0_zero() {
        // Word 0 is and stays zero (no segment at 0): the default port is
        // idle and every off-lane RamR/RamWv stays 0 — the witness is
        // byte-identical to the pre-fix behavior for such guests.
        let li_a7 = (93u32 << 20) | (17u32 << 7) | 0x13;
        let li_a0 = (10u32 << 7) | 0x13;
        let ecall = 0x0000_0073u32;
        let elf = build_test_elf(
            0x1000,
            &[(0x1000, PF_X | PF_R, code(&[li_a7, li_a0, ecall]))],
        );
        let prog = load(&elf).unwrap();
        let exp = expand(&prog).unwrap();
        let mut recs = Vec::new();
        run_micro_with(&prog, &exp, [0u8; 32], 8, &mut |r| recs.push(r.clone()))
            .unwrap();
        for r in &recs {
            assert_eq!(r.ram_r, 0);
            assert_eq!(r.ram_wv, 0);
            assert_eq!(r.ram_wa, 0);
        }
    }
}
