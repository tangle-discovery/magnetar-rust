// Independent reference RV64I interpreter implementing the guest execution
// ABI (used to test our ELFs before mvm lands, and to cross-check mvm after).

use crate::elf::{self, PF_X};
use crate::rvc::{imm_b, imm_i, imm_j, opcode};
use std::collections::HashMap;

pub const STACK_TOP: u64 = 0xffff_f000;

#[derive(Debug, Clone)]
pub struct Fault {
    pub pc: u64,
    pub cycle: u64,
    pub msg: String,
}

impl std::fmt::Display for Fault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "fault at pc={:#x} cycle={}: {}", self.pc, self.cycle, self.msg)
    }
}

pub struct RunOutcome {
    pub output: Vec<u8>,
    pub cycles: u64,
    /// false = ran to the cycle budget without halting (mvm's NotHalted).
    pub halted: bool,
}

struct Mem {
    pages: HashMap<u32, Box<[u8; 4096]>>,
}

impl Mem {
    fn new() -> Self {
        Mem { pages: HashMap::new() }
    }
    #[inline]
    fn page_of(addr: u64) -> (u32, usize) {
        ((addr >> 12) as u32, (addr & 0xfff) as usize)
    }
    fn page_mut(&mut self, idx: u32) -> &mut [u8; 4096] {
        self.pages.entry(idx).or_insert_with(|| Box::new([0u8; 4096]))
    }
    fn read_byte(&self, addr: u64) -> u8 {
        let (p, o) = Self::page_of(addr);
        self.pages.get(&p).map_or(0, |pg| pg[o])
    }
    fn write_byte(&mut self, addr: u64, v: u8) {
        let (p, o) = Self::page_of(addr);
        self.page_mut(p)[o] = v;
    }
    fn read(&self, addr: u64, n: usize) -> u64 {
        let mut v = 0u64;
        for k in 0..n {
            v |= (self.read_byte(addr + k as u64) as u64) << (8 * k);
        }
        v
    }
    fn write(&mut self, addr: u64, n: usize, v: u64) {
        for k in 0..n {
            self.write_byte(addr + k as u64, ((v >> (8 * k)) & 0xff) as u8);
        }
    }
}

pub struct Machine {
    regs: [u64; 32],
    pc: u64,
    mem: Mem,
    input: [u8; 32],
    output: Vec<u8>,
    /// (start, end) virtual ranges of executable segments (immutable IMEM).
    xranges: Vec<(u64, u64)>,
}

fn sext(v: u64, bits: u32) -> u64 {
    let shift = 64 - bits;
    ((v << shift) as i64 >> shift) as u64
}

impl Machine {
    pub fn new(elf_bytes: &[u8], input: &[u8; 32]) -> Result<Machine, String> {
        let img = elf::parse(elf_bytes)?;
        let mut m = Machine {
            regs: [0; 32],
            pc: img.entry,
            mem: Mem::new(),
            input: *input,
            output: Vec::new(),
            xranges: Vec::new(),
        };
        for seg in &img.loads {
            let base = seg.phdr.p_vaddr;
            for (i, b) in seg.bytes.iter().enumerate() {
                m.mem.write_byte(base + i as u64, *b);
            }
            if seg.phdr.p_flags & PF_X != 0 {
                m.xranges.push((base, base + seg.phdr.p_memsz));
            }
        }
        m.regs[2] = STACK_TOP; // sp
        Ok(m)
    }

    fn is_x(&self, addr: u64) -> bool {
        self.xranges.iter().any(|&(s, e)| addr >= s && addr < e)
    }

    fn fault(&self, cycle: u64, msg: impl Into<String>) -> Fault {
        Fault { pc: self.pc, cycle, msg: msg.into() }
    }

    fn fetch(&self) -> Result<u32, Fault> {
        if self.pc & 3 != 0 {
            return Err(self.fault(0, format!("misaligned fetch pc={:#x}", self.pc)));
        }
        if !self.is_x(self.pc) {
            return Err(self.fault(0, format!("fetch outside IMEM at {:#x}", self.pc)));
        }
        Ok(self.mem.read(self.pc, 4) as u32)
    }

    #[inline]
    fn wreg(&mut self, i: usize, v: u64) {
        if i != 0 {
            self.regs[i] = v;
        }
    }

    #[inline]
    fn rreg(&self, i: usize) -> u64 {
        if i == 0 { 0 } else { self.regs[i] }
    }

    fn load(&self, addr: u64, n: u64, signed: bool, cycle: u64) -> Result<u64, Fault> {
        // effective address is taken modulo 2^32 (the machine's address space)
        let addr = addr & 0xffff_ffff;
        if addr % n != 0 {
            return Err(self.fault(cycle, format!("misaligned {n}-byte load at {addr:#x}")));
        }
        if addr + n > 1 << 32 {
            return Err(self.fault(cycle, format!("load at {addr:#x} out of range")));
        }
        let v = self.mem.read(addr, n as usize);
        Ok(if signed { sext(v, 8 * n as u32) } else { v })
    }

    fn store(&mut self, addr: u64, n: u64, v: u64, cycle: u64) -> Result<(), Fault> {
        let addr = addr & 0xffff_ffff;
        if addr % n != 0 {
            return Err(self.fault(cycle, format!("misaligned {n}-byte store at {addr:#x}")));
        }
        if self.is_x(addr) {
            return Err(self.fault(cycle, format!("store into IMEM at {addr:#x}")));
        }
        if addr + n > 1 << 32 {
            return Err(self.fault(cycle, format!("store at {addr:#x} out of range")));
        }
        self.mem.write(addr, n as usize, v);
        Ok(())
    }

    /// Run up to `max_cycles` retired instructions; Ok(outcome) on clean halt.
    pub fn run(&mut self, max_cycles: u64) -> Result<RunOutcome, Fault> {
        let mut cycle: u64 = 0;
        loop {
            if cycle >= max_cycles {
                return Ok(RunOutcome {
                    output: std::mem::take(&mut self.output),
                    cycles: cycle,
                    halted: false,
                });
            }
            let w = self.fetch().map_err(|f| Fault { cycle, ..f })?;
            if cfg!(feature = "trace") {
                eprintln!(
                    "cyc {cycle} pc {pc:#x} w {w:#010x} a0={r0:#x} a1={r1:#x} a2={r2:#x} a5={r5:#x} a7={r7:#x}",
                    pc = self.pc,
                    r0 = self.regs[10],
                    r1 = self.regs[11],
                    r2 = self.regs[12],
                    r5 = self.regs[15],
                    r7 = self.regs[17]
                );
            }
            let rd_i = ((w >> 7) & 0x1f) as usize;
            let f3 = (w >> 12) & 7;
            let rs1_i = ((w >> 15) & 0x1f) as usize;
            let rs2_i = ((w >> 20) & 0x1f) as usize;
            let f7 = (w >> 25) & 0x7f;
            let a = self.rreg(rs1_i);
            let b = self.rreg(rs2_i);
            let mut next_pc = self.pc.wrapping_add(4);

            match opcode(w) {
                0x37 => {
                    // LUI: sign-extended 32-bit (imm<<12) to 64
                    self.wreg(rd_i, sext(((w & 0xffff_f000) as u32) as u64, 32));
                }
                0x17 => {
                    // AUIPC
                    let imm = sext(((w & 0xffff_f000) as u32) as u64, 32);
                    self.wreg(rd_i, self.pc.wrapping_add(imm));
                }
                0x6f => {
                    // JAL (pc arithmetic mod 2^32, matching mvm/the machine)
                    let imm = imm_j(w) as i64;
                    self.wreg(rd_i, (self.pc as u32).wrapping_add(4) as u64);
                    next_pc = (self.pc as u32).wrapping_add(imm as u32) as u64;
                }
                0x67 => {
                    // JALR: target = (rs1 + imm) & !1, address space mod 2^32
                    if f3 != 0 {
                        return Err(self.fault(cycle, format!("JALR funct3={f3}")));
                    }
                    let t = ((a.wrapping_add(imm_i(w) as u64) & !1u64) & 0xffff_ffff) as u64;
                    self.wreg(rd_i, (self.pc as u32).wrapping_add(4) as u64);
                    next_pc = t;
                }
                0x63 => {
                    let taken = match f3 {
                        0 => a == b,
                        1 => a != b,
                        4 => (a as i64) < (b as i64),
                        5 => (a as i64) >= (b as i64),
                        6 => a < b,
                        7 => a >= b,
                        _ => return Err(self.fault(cycle, format!("branch funct3={f3}"))),
                    };
                    if taken {
                        next_pc = (self.pc as u32).wrapping_add(imm_b(w) as u32) as u64;
                    }
                }
                0x03 => {
                    let (n, signed) = match f3 {
                        0 => (1u64, true),   // LB
                        1 => (2, true),      // LH
                        2 => (4, true),      // LW
                        4 => (1, false),     // LBU
                        5 => (2, false),     // LHU
                        6 => (4, false),     // LWU
                        3 => (8, true),      // LD
                        _ => return Err(self.fault(cycle, format!("load funct3={f3}"))),
                    };
                    let v = self.load(a.wrapping_add(imm_i(w) as u64), n, signed, cycle)?;
                    self.wreg(rd_i, v);
                }
                0x23 => {
                    let raw = (((w >> 25) & 0x7f) << 5) | ((w >> 7) & 0x1f);
                    let imm = ((raw << 20) as i32 >> 20) as i64;
                    let n = match f3 {
                        0 => 1u64,
                        1 => 2,
                        2 => 4,
                        3 => 8,
                        _ => return Err(self.fault(cycle, format!("store funct3={f3}"))),
                    };
                    self.store(a.wrapping_add(imm as u64), n, b, cycle)?;
                }
                0x13 => {
                    // OP-IMM
                    let sh = (w >> 20) & 0x3f;
                    let v = match f3 {
                        0 => a.wrapping_add(imm_i(w) as u64),
                        2 => ((a as i64) < imm_i(w) as i64) as u64,
                        3 => (a < imm_i(w) as u64) as u64,
                        4 => a ^ imm_i(w) as u64,
                        7 => a & imm_i(w) as u64,
                        1 => match w >> 26 {
                            0 => a << sh,
                            0x1a => (((a as u32) << sh) as u64), // Zba SLLI_UW
                            _ => return Err(self.fault(cycle, "SLLI funct6 illegal")),
                        },
                        5 => match w >> 26 {
                            0 => a >> sh,
                            0x10 => ((a as i64) >> sh) as u64,
                            0x18 => a.rotate_right(sh), // Zbb RORI
                            0x1a => a.swap_bytes(), // Zbb REV8 (RV64)
                            _ => return Err(self.fault(cycle, "SRLI/SRAI funct6 illegal")),
                        },
                        6 => {
                            if w >> 20 == 0x6b6 {
                                a.swap_bytes() // Zbb REV8
                            } else {
                                a | imm_i(w) as u64
                            }
                        }
                        _ => unreachable!(),
                    };
                    self.wreg(rd_i, v);
                }
                0x33 => {
                    // OP (register; incl. the Zbb subset the mvm decoder
                    // accepts under the superset doctrine)
                    let sh = (b & 63) as u32;
                    let v = match (f7, f3) {
                        (0, 0) => a.wrapping_add(b),
                        (0x20, 0) => a.wrapping_sub(b),
                        (0, 1) => a << sh,
                        (0, 2) => ((a as i64) < (b as i64)) as u64,
                        (0, 3) => (a < b) as u64,
                        (0, 4) => a ^ b,
                        (0x20, 4) => !(a ^ b),
                        (0, 5) => a >> sh,
                        (0x20, 5) => ((a as i64) >> sh) as u64,
                        (0, 6) => a | b,
                        (0x20, 6) => a | !b,
                        (0, 7) => a & b,
                        (0x20, 7) => a & !b,
                        (0x30, 1) => a.rotate_left(sh),
                        (0x30, 5) => a.rotate_right(sh),
                        _ => {
                            return Err(self.fault(cycle, format!("OP f7={f7:#x} f3={f3} (M?)")))
                        }
                    };
                    self.wreg(rd_i, v);
                }
                0x1b => {
                    // OP-IMM-32: ADDIW, SLLIW, SRLIW, SRAIW
                    let v = match f3 {
                        0 => sext((a.wrapping_add(imm_i(w) as u64) as u32) as u64, 32),
                        1 => {
                            if (w >> 25) & 0x7f != 0 {
                                return Err(self.fault(cycle, "SLLIW funct7 illegal"));
                            }
                            let sh = (w >> 20) & 0x1f;
                            sext(((a as u32) << sh) as u64, 32)
                        }
                        5 => {
                            let sh = (w >> 20) & 0x1f;
                            match (w >> 25) & 0x7f {
                                0 => sext(((a as u32) >> sh) as u64, 32),
                                0x20 => sext((((a as u32) as i32 >> sh) as u32) as u64, 32),
                                0x30 => sext((a as u32).rotate_right(sh) as u64, 32), // Zbb RORIW
                                _ => return Err(self.fault(cycle, "SRLIW/SRAIW funct7 illegal")),
                            }
                        }
                        _ => return Err(self.fault(cycle, format!("OP-IMM-32 funct3={f3}"))),
                    };
                    self.wreg(rd_i, v);
                }
                0x3b => {
                    // OP-32 (register): ADDW/SUBW/SLLW/SRLW/SRAW
                    let sh = (b & 31) as u32;
                    let v = match (f7, f3) {
                        (0, 0) => sext((a.wrapping_add(b) as u32) as u64, 32),
                        (0x20, 0) => sext((a.wrapping_sub(b) as u32) as u64, 32),
                        (0, 1) => sext(((a as u32) << sh) as u64, 32),
                        (0, 5) => sext(((a as u32) >> sh) as u64, 32),
                        (0x20, 5) => sext((((a as u32) as i32 >> sh) as u32) as u64, 32),
                        (0x30, 1) => sext((a as u32).rotate_left(b as u32 & 31) as u64, 32), // Zbb ROLW
                        (0x30, 5) => sext((a as u32).rotate_right(b as u32 & 31) as u64, 32), // Zbb RORW
                        _ => {
                            return Err(self.fault(cycle, format!("OP-32 f7={f7:#x} f3={f3} (M32?)")))
                        }
                    };
                    self.wreg(rd_i, v);
                }
                0x0f => {
                    // FENCE: no-op (FENCE.I would be funct3=1, not base I)
                    if f3 != 0 {
                        return Err(self.fault(cycle, format!("MISC-MEM funct3={f3}")));
                    }
                }
                0x73 => {
                    let a7 = self.regs[17];
                    let mut a0 = self.regs[10];
                    let a1 = self.regs[11];
                    match a7 {
                        1 => a0 = 32,
                        2 => {
                            let off = a0 as usize;
                            let mut v = 0u64;
                            if off < 32 {
                                for k in 0..8usize {
                                    let idx = off + k;
                                    let byte = if idx < 32 { self.input[idx] } else { 0 };
                                    v |= (byte as u64) << (8 * k);
                                }
                            }
                            a0 = v;
                        }
                        3 => {
                            if !(1..=8).contains(&a1) {
                                return Err(
                                    self.fault(cycle, format!("ECALL 3 with a1={a1} outside 1..=8"))
                                );
                            }
                            if self.output.len() + a1 as usize > 1 << 20 {
                                return Err(self.fault(cycle, "output exceeds 1 MiB"));
                            }
                            for k in 0..a1 as usize {
                                self.output.push(((a0 >> (8 * k)) & 0xff) as u8);
                            }
                        }
                        93 => {
                            cycle += 1;
                            if a0 == 0 {
                                return Ok(RunOutcome {
                                    output: std::mem::take(&mut self.output),
                                    cycles: cycle,
                                    halted: true,
                                });
                            }
                            return Err(self.fault(cycle, format!("exit with a0={a0}")));
                        }
                        _ => return Err(self.fault(cycle, format!("unsupported ECALL a7={a7}"))),
                    }
                    self.regs[10] = a0;
                }
                0x00 => return Err(self.fault(cycle, "illegal instruction 0x0000")),
                _ => return Err(self.fault(cycle, format!("illegal opcode {:#04x}", w & 0x7f))),
            }
            self.pc = next_pc;
            cycle += 1;
        }
    }
}

pub fn run(elf_bytes: &[u8], input: &[u8; 32], max_cycles: u64) -> Result<RunOutcome, Fault> {
    Machine::new(elf_bytes, input)
        .map_err(|e| Fault { pc: 0, cycle: 0, msg: format!("load: {e}") })?
        .run(max_cycles)
}
