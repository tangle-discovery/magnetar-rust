//! Independent RV64I semantics reference for differential testing.
//!
//! Deliberately structured differently from `mvm`: no `Inst` enum, fused
//! table-driven decode+execute in one big match on `(opcode, funct3,
//! funct7)` tuples, bitfield extraction via a `bits(w, hi, lo)` helper, and
//! sign extension via a width-parameterized `sx`. Written to the same
//! execution ABI (docs/ARCHITECTURE.md items 1-2) from scratch.

use std::collections::BTreeMap;

use mvm::abi::Fault;

pub struct RefVM {
    pub x: [u64; 32],
    pub pc: u32,
    pub dmem: Vec<(u32, Vec<u8>)>,
    pub holes: BTreeMap<u32, u8>,
    pub xsegs: Vec<(u32, u32)>,
    pub ximgs: Vec<(u32, Vec<u8>)>,
    pub input: [u8; 32],
    pub output: Vec<u8>,
    pub halted: bool,
    pub retired: u64,
}

#[inline]
fn bits(w: u32, hi: u32, lo: u32) -> u32 {
    (w >> lo) & ((1u32 << (hi - lo + 1)) - 1)
}

#[inline]
fn sx(v: u64, b: u32) -> u64 {
    let s = 64 - b;
    (((v << s) as i64) >> s) as u64
}

fn imm_i(w: u32) -> i64 {
    sx(bits(w, 31, 20) as u64, 12) as i64
}
fn imm_s(w: u32) -> i64 {
    sx(((bits(w, 31, 25) as u64) << 5) | bits(w, 11, 7) as u64, 12) as i64
}
fn imm_b(w: u32) -> i64 {
    sx(
        ((bits(w, 31, 31) as u64) << 12)
            | ((bits(w, 7, 7) as u64) << 11)
            | ((bits(w, 30, 25) as u64) << 5)
            | ((bits(w, 11, 8) as u64) << 1),
        13,
    ) as i64
}
fn imm_u(w: u32) -> i64 {
    sx((w & 0xffff_f000) as u64, 32) as i64
}
fn imm_j(w: u32) -> i64 {
    sx(
        ((bits(w, 31, 31) as u64) << 20)
            | ((bits(w, 19, 12) as u64) << 12)
            | ((bits(w, 20, 20) as u64) << 11)
            | ((bits(w, 30, 21) as u64) << 1),
        21,
    ) as i64
}

impl RefVM {
    pub fn step(&mut self) -> Result<(), Fault> {
        let pc = self.pc;
        let w = self.fetch_word()?;
        let op = w & 0x7f;
        let f3 = bits(w, 14, 12);
        let f7 = bits(w, 31, 25);
        let rd = bits(w, 11, 7) as usize;
        let r1 = bits(w, 19, 15) as usize;
        let r2 = bits(w, 24, 20) as usize;
        let v1 = self.x[r1];
        let v2 = self.x[r2];
        macro_rules! w64 {
            ($v:expr) => {{
                let v: u64 = $v;
                if rd != 0 {
                    self.x[rd] = v;
                }
            }};
        }
        let npc = pc.wrapping_add(4);
        match (op, f3, f7) {
            (0x37, _, _) => w64!(imm_u(w) as u64),
            (0x17, _, _) => w64!((pc as u64).wrapping_add(imm_u(w) as u64)),
            (0x6f, _, _) => {
                // Full 64-bit link + validated target (director ruling).
                w64!((pc as u64) + 4);
                let t64 = (pc as u64).wrapping_add(imm_j(w) as u64);
                if t64 >= 1 << 32 {
                    return Err(Fault::FetchOutsideImem { pc: t64 as u32 });
                }
                if t64 & 3 != 0 {
                    return Err(Fault::FetchMisaligned { pc: t64 as u32 });
                }
                self.pc = t64 as u32;
                self.retired += 1;
                return Ok(());
            }
            (0x67, 0, _) => {
                let t64 = v1.wrapping_add(imm_i(w) as u64) & !1;
                w64!((pc as u64) + 4);
                if t64 >= 1 << 32 {
                    return Err(Fault::FetchOutsideImem { pc: t64 as u32 });
                }
                if t64 & 3 != 0 {
                    return Err(Fault::FetchMisaligned { pc: t64 as u32 });
                }
                self.pc = t64 as u32;
                self.retired += 1;
                return Ok(());
            }
            (0x63, k, _) => {
                let taken = match k {
                    0 => v1 == v2,
                    1 => v1 != v2,
                    4 => (v1 as i64) < (v2 as i64),
                    5 => (v1 as i64) >= (v2 as i64),
                    6 => v1 < v2,
                    7 => v1 >= v2,
                    _ => return Err(Fault::DecodeInvalid { pc, word: w }),
                };
                if taken {
                    let t64 = (pc as u64).wrapping_add(imm_b(w) as u64);
                    if t64 >= 1 << 32 {
                        return Err(Fault::FetchOutsideImem { pc: t64 as u32 });
                    }
                    if t64 & 3 != 0 {
                        return Err(Fault::FetchMisaligned { pc: t64 as u32 });
                    }
                    self.pc = t64 as u32;
                } else if pc == 0xffff_fffc {
                    return Err(Fault::FetchOutsideImem { pc: 0 });
                } else {
                    self.pc = npc;
                }
                self.retired += 1;
                return Ok(());
            }
            (0x03, k, _) if k <= 6 => {
                let addr = self.addr(v1, imm_i(w))?;
                let v = match k {
                    0 => sx(self.load(addr, 1)?, 8),
                    1 => sx(self.load(addr, 2)?, 16),
                    2 => sx(self.load(addr, 4)?, 32),
                    3 => self.load(addr, 8)?,
                    4 => self.load(addr, 1)? & 0xff,
                    5 => self.load(addr, 2)? & 0xffff,
                    _ => self.load(addr, 4)? & 0xffff_ffff,
                };
                w64!(v);
            }
            (0x23, k, _) if k <= 3 => {
                let addr = self.addr(v1, imm_s(w))?;
                self.store(addr, 1u32 << k, v2)?;
            }
            (0x13, 0, _) => w64!(v1.wrapping_add(imm_i(w) as u64)),
            (0x13, 2, _) => w64!(u64::from((v1 as i64) < imm_i(w))),
            (0x13, 3, _) => w64!(u64::from(v1 < imm_i(w) as u64)),
            (0x13, 4, _) => w64!(v1 ^ imm_i(w) as u64),
            (0x13, 6, _) => w64!(v1 | imm_i(w) as u64),
            (0x13, 7, _) => w64!(v1 & imm_i(w) as u64),
            // RV64 shift-immediates: 6-bit shamt in bits 25:20 with a
            // funct6 in bits 31:26 (NOT a funct7 check: shamt may be >= 32).
            (0x13, 1, _) if w >> 26 == 0 => w64!(v1 << bits(w, 25, 20)),
            (0x13, 5, _) if w >> 26 == 0 => w64!(v1 >> bits(w, 25, 20)),
            (0x13, 5, _) if w >> 26 == 0b010000 => {
                w64!(((v1 as i64) >> bits(w, 25, 20)) as u64)
            }
            (0x33, 0, 0) => w64!(v1.wrapping_add(v2)),
            (0x33, 0, 0b0100000) => w64!(v1.wrapping_sub(v2)),
            (0x33, 1, 0) => w64!(v1 << (v2 & 63)),
            (0x33, 2, 0) => w64!(u64::from((v1 as i64) < (v2 as i64))),
            (0x33, 3, 0) => w64!(u64::from(v1 < v2)),
            (0x33, 4, 0) => w64!(v1 ^ v2),
            (0x33, 5, 0) => w64!(v1 >> (v2 & 63)),
            (0x33, 5, 0b0100000) => w64!(((v1 as i64) >> (v2 & 63)) as u64),
            (0x33, 6, 0) => w64!(v1 | v2),
            (0x33, 7, 0) => w64!(v1 & v2),
            (0x1b, 0, _) => {
                let v = (v1 as u32).wrapping_add(imm_i(w) as u32);
                w64!(sx(v as u64, 32));
            }
            (0x1b, 1, 0) => {
                let v = (v1 as u32) << bits(w, 24, 20);
                w64!(sx(v as u64, 32));
            }
            (0x1b, 5, 0) => {
                let v = (v1 as u32) >> bits(w, 24, 20);
                w64!(sx(v as u64, 32));
            }
            (0x1b, 5, 0b0100000) => {
                let v = ((v1 as i32) >> bits(w, 24, 20)) as u32;
                w64!(sx(v as u64, 32));
            }
            (0x3b, 0, 0) => {
                let v = (v1 as u32).wrapping_add(v2 as u32);
                w64!(sx(v as u64, 32));
            }
            (0x3b, 0, 0b0100000) => {
                let v = (v1 as u32).wrapping_sub(v2 as u32);
                w64!(sx(v as u64, 32));
            }
            (0x3b, 1, 0) => {
                let v = (v1 as u32) << (v2 as u32 & 31);
                w64!(sx(v as u64, 32));
            }
            (0x3b, 5, 0) => {
                let v = (v1 as u32) >> (v2 as u32 & 31);
                w64!(sx(v as u64, 32));
            }
            (0x3b, 5, 0b0100000) => {
                let v = ((v1 as i32) >> (v2 as u32 & 31)) as u32;
                w64!(sx(v as u64, 32));
            }
            (0x0f, 0, _) => {}
            (0x73, 0, 0) if w == 0x0000_0073 => {
                let (a7, a0, a1) = (self.x[17], self.x[10], self.x[11]);
                match a7 {
                    1 => self.x[10] = 32,
                    2 => {
                        self.x[10] = if a0 >= 32 {
                            0
                        } else {
                            let off = a0 as usize;
                            let n = 8.min(32 - off);
                            let mut v = 0u64;
                            for i in 0..n {
                                v |= (self.input[off + i] as u64) << (8 * i);
                            }
                            v
                        };
                    }
                    3 => {
                        if !(1..=8).contains(&a1) {
                            return Err(Fault::EcallBadLen { a1 });
                        }
                        if self.output.len() + a1 as usize > 1024 * 1024 {
                            return Err(Fault::OutputOverflow);
                        }
                        let b = a0.to_le_bytes();
                        self.output.extend_from_slice(&b[..a1 as usize]);
                    }
                    93 => {
                        if a0 != 0 {
                            return Err(Fault::ExitNonzero { a0 });
                        }
                        self.halted = true;
                    }
                    _ => return Err(Fault::EcallInvalidA7 { a7 }),
                }
            }
            (0x73, 0, 0) if w == 0x0010_0073 => return Err(Fault::Ebreak { pc }),
            _ => return Err(Fault::DecodeInvalid { pc, word: w }),
        }
        if pc == 0xffff_fffc {
            return Err(Fault::FetchOutsideImem { pc: 0 });
        }
        self.pc = npc;
        self.retired += 1;
        Ok(())
    }

    fn addr(&self, base: u64, imm: i64) -> Result<u32, Fault> {
        // Independent implementation of the bounded RV64 data space;
        // do not call the production effective-address helper here.
        let full = base.wrapping_add(imm as u64);
        if full >= 0x1_0000_0000 { Err(Fault::DataAddressOutOfRange { addr: full }) }
        else { Ok(full as u32) }
    }

    fn fetch_word(&self) -> Result<u32, Fault> {
        let pc = self.pc;
        if pc % 4 != 0 {
            return Err(Fault::FetchMisaligned { pc });
        }
        for i in 0..self.xsegs.len() {
            let (b, l) = self.xsegs[i];
            let off = pc.wrapping_sub(b);
            if off < l && off + 4 <= l {
                let img = &self.ximgs[i].1;
                let o = off as usize;
                return Ok(u32::from_le_bytes([
                    img[o],
                    img[o + 1],
                    img[o + 2],
                    img[o + 3],
                ]));
            }
        }
        Err(Fault::FetchOutsideImem { pc })
    }

    fn load(&self, addr: u32, width: u32) -> Result<u64, Fault> {
        if addr % width != 0 {
            return Err(Fault::LoadMisaligned {
                addr,
                width: width as u8,
            });
        }
        let mut v = 0u64;
        for i in 0..width {
            v |= (self.byte(addr.wrapping_add(i)) as u64) << (8 * i);
        }
        Ok(v)
    }

    fn byte(&self, addr: u32) -> u8 {
        for &(b, ref img) in &self.dmem {
            if addr >= b && ((addr - b) as usize) < img.len() {
                return img[(addr - b) as usize];
            }
        }
        self.holes.get(&addr).copied().unwrap_or(0)
    }

    fn store(&mut self, addr: u32, width: u32, val: u64) -> Result<(), Fault> {
        if addr % width != 0 {
            return Err(Fault::StoreMisaligned {
                addr,
                width: width as u8,
            });
        }
        let end = addr as u64 + width as u64;
        for &(b, l) in &self.xsegs {
            if (addr as u64) < b as u64 + l as u64 && end > b as u64 {
                return Err(Fault::StoreToImem { addr });
            }
        }
        for i in 0..width {
            let byte = (val >> (8 * i)) as u8;
            let a = addr.wrapping_add(i);
            let mut hit = false;
            for seg in self.dmem.iter_mut() {
                if a >= seg.0 && ((a - seg.0) as usize) < seg.1.len() {
                    seg.1[(a - seg.0) as usize] = byte;
                    hit = true;
                    break;
                }
            }
            if !hit {
                self.holes.insert(a, byte);
            }
        }
        Ok(())
    }

    /// Run to halt/fault/cycle limit, mirroring interp::run semantics.
    pub fn run(&mut self, max_cycles: u64) -> Result<(bool, u64), Fault> {
        while !self.halted && self.retired < max_cycles {
            self.step()?;
        }
        Ok((self.halted, self.retired))
    }
}
