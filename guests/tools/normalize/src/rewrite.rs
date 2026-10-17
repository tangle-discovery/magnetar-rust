// The normalizer: read a rustc/lld-produced riscv64imac ELF, expand every
// RV64C instruction to uncompressed RV64I, re-express every pc-relative
// immediate so absolute targets are preserved, and emit a clean minimal ELF
// with e_flags=0, PT_LOAD-only phdrs, and no section headers.

use crate::elf::{self, Elf, PF_X, Segment};
use crate::rvc::{
    enc_b, enc_i, enc_j, enc_u, expand_c, funct3, imm_b, imm_i, imm_j, imm_u20, opcode, rd, rs1,
    rs2,
    validate_rv64i, OP_AUIPC, OP_BRANCH, OP_IMM, OP_JAL, OP_JALR, OP_LUI,
};

/// One instruction before/after relocation.
#[derive(Clone, Copy, Debug)]
pub struct Slot {
    pub old_pc: u64,
    pub new_pc: u64,
    pub old_word: u32, // after C-expansion, before immediate rewriting
    pub new_word: u32, // final emitted word
}

pub struct TextResult {
    pub slots: Vec<Slot>,
    pub base: u64,
    pub bytes: Vec<u8>,
}

fn rd_u16(b: &[u8], i: usize) -> u16 {
    u16::from_le_bytes([b[i], b[i + 1]])
}

fn rd_u32(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]])
}

/// Expand one executable segment: decode -> validate -> expand C -> relocate
/// pc-relative immediates. Returns new bytes plus the per-instruction map.
pub fn expand_text(seg: &Segment) -> Result<TextResult, String> {
    let base = seg.phdr.p_vaddr;
    let bytes = &seg.bytes;
    if bytes.len() % 2 != 0 {
        return Err(format!(
            "text segment at {base:#x} has odd length {}",
            bytes.len()
        ));
    }
    let mut slots: Vec<Slot> = Vec::with_capacity(bytes.len() / 2);
    let mut off = 0usize;
    while off < bytes.len() {
        let hw = rd_u16(bytes, off);
        let old_pc = base + off as u64;
        let w = if hw & 3 == 3 {
            if off + 4 > bytes.len() {
                return Err(format!(
                    "pc {old_pc:#x}: truncated 32-bit instruction at segment end"
                ));
            }
            let w32 = rd_u32(bytes, off);
            validate_rv64i(w32).map_err(|e| format!("pc {old_pc:#x} word {w32:#010x}: {e}"))?;
            off += 4;
            w32
        } else {
            // rust-lld pads inter-instruction gaps with 0x0000 halfwords
            // (R_RISCV_ALIGN); they are never executed. Expand to a NOP.
            let w32 = if hw == 0 {
                0x0000_0013 // addi x0, x0, 0
            } else {
                expand_c(hw).map_err(|e| format!("pc {old_pc:#x} halfword {hw:#06x}: {e}"))?
            };
            off += 2;
            w32
        };
        let idx = slots.len();
        slots.push(Slot {
            old_pc,
            new_pc: base + 4 * idx as u64,
            old_word: w,
            new_word: w,
        });
    }

    // Fuse compiler-emitted AUIPC pairs before relocation:
    //   (a) `call` sequence  AUIPC X,hi ; JALR Y,lo(X)  ->  JAL Y, target ; NOP
    //       (target = auipc_pc + hi<<12 + lo). When Y==X or Y==0 the X value is
    //       dead or written as the return address, which JAL reproduces
    //       (return lands on the NOP, which is semantically invisible).
    //   (b) `lla` sequence   AUIPC X,hi ; ADDI X,X,lo   ->  LUI X,hi' ; ADDI X,X,lo'
    //       with hi'/lo' the absolute medlow %hi/%lo split of the same target
    //       (data segments do not move, so absolute addressing is exact).
    // Any other AUIPC survives to the relocation pass, which demands exact
    // re-expression and rejects loudly otherwise.
    const NOP: u32 = 0x0000_0013;
    let mut i = 0usize;
    while i + 1 < slots.len() {
        let a = slots[i].old_word;
        let b = slots[i + 1].old_word;
        if opcode(a) == OP_AUIPC {
            let xd = rd(a);
            let page = (slots[i].old_pc as i64) + (imm_u20(a) as i64);
            if opcode(b) == OP_JALR && funct3(b) == 0 && rs1(b) == xd {
                let y = rd(b);
                if y == xd || y == 0 {
                    let target = page + imm_i(b) as i64;
                    let disp = target - slots[i].old_pc as i64;
                    slots[i].old_word = enc_j(OP_JAL, y, disp as i32);
                    slots[i + 1].old_word = NOP;
                }
            } else if opcode(b) == OP_IMM && funct3(b) == 0 && rs1(b) == xd && rd(b) == xd {
                let s = page + imm_i(b) as i64;
                if s >= 0 && s < 0x8000_0000 {
                    let hi = ((s + 0x800) >> 12) as i32;
                    let lo = (s - ((hi as i64) << 12)) as i32;
                    slots[i].old_word = enc_u(OP_LUI, xd, hi);
                    slots[i + 1].old_word = enc_i(OP_IMM, xd, 0, xd, lo);
                }
            }
        }
        i += 1;
    }

    let map_addr = |old: u64| -> Option<u64> {
        let mut lo = 0usize;
        let mut hi = slots.len();
        while lo < hi {
            let mid = (lo + hi) / 2;
            if slots[mid].old_pc < old {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        if lo < slots.len() && slots[lo].old_pc == old {
            Some(base + 4 * lo as u64)
        } else {
            None
        }
    };

    // Relocate pc-relative immediates so absolute targets are preserved.
    // First pass (immutable): compute all new words; second pass: apply.
    let mut new_words: Vec<u32> = Vec::with_capacity(slots.len());
    for i in 0..slots.len() {
        let old_pc = slots[i].old_pc;
        let new_pc = slots[i].new_pc;
        let w = slots[i].old_word;
        let nw = match opcode(w) {
            OP_BRANCH => {
                let old_t = (old_pc as i64 + imm_b(w) as i64) as u64;
                let new_t = map_addr(old_t).ok_or_else(|| {
                    format!(
                        "branch at pc {old_pc:#x} targets {old_t:#x}, not an instruction boundary"
                    )
                })?;
                let ni = new_t as i64 - new_pc as i64;
                if !(-(1 << 12)..(1 << 12)).contains(&ni) {
                    return Err(format!(
                        "branch at old pc {old_pc:#x}: relocated displacement {ni} exceeds immB range"
                    ));
                }
                enc_b(OP_BRANCH, funct3(w), rs1(w), rs2(w), ni as i32)
            }
            OP_JAL => {
                let old_t = (old_pc as i64 + imm_j(w) as i64) as u64;
                let new_t = map_addr(old_t).ok_or_else(|| {
                    format!(
                        "jal at pc {old_pc:#x} targets {old_t:#x}, not an instruction boundary"
                    )
                })?;
                let ni = new_t as i64 - new_pc as i64;
                if !(-(1 << 20)..(1 << 20)).contains(&ni) {
                    return Err(format!(
                        "jal at old pc {old_pc:#x}: relocated displacement {ni} exceeds immJ range"
                    ));
                }
                enc_j(OP_JAL, rd(w), ni as i32)
            }
            OP_AUIPC => {
                let old_t = old_pc as i64 + imm_u20(w) as i64;
                let delta = old_t - new_pc as i64;
                if delta % 4096 != 0 {
                    return Err(format!(
                        "AUIPC at pc {old_pc:#x} (imm {:#x}) cannot be re-expressed after expansion (delta {delta:#x} not a multiple of 4096); rustc should not emit AUIPC under the small/medlow static code model",
                        imm_u20(w)
                    ));
                }
                let q = delta >> 12;
                if !(-(1 << 19)..(1 << 19)).contains(&q) {
                    return Err(format!("AUIPC at pc {old_pc:#x}: re-expressed imm20 out of range"));
                }
                enc_u(OP_AUIPC, rd(w), q as i32)
            }
            // JALR targets rs1+imm (register-relative): unchanged.
            _ => w,
        };
        new_words.push(nw);
    }
    for (i, nw) in new_words.into_iter().enumerate() {
        slots[i].new_word = nw;
    }

    let mut out = Vec::with_capacity(slots.len() * 4);
    for s in &slots {
        out.extend_from_slice(&s.new_word.to_le_bytes());
    }
    Ok(TextResult {
        slots,
        base,
        bytes: out,
    })
}

/// Full pipeline: normalize an input ELF image.
pub fn normalize(input: &[u8]) -> Result<Vec<u8>, String> {
    let elf = elf::parse(input)?;

    let mut loads: Vec<&Segment> = elf.loads.iter().collect();
    loads.sort_by_key(|s| s.phdr.p_vaddr);

    let mut texts: Vec<TextResult> = Vec::new();
    let mut segs_out: Vec<Segment> = Vec::new();

    for (i, seg) in loads.iter().enumerate() {
        if seg.phdr.p_flags & PF_X != 0 {
            let tr = expand_text(seg)?;
            let new_end = tr.base + tr.bytes.len() as u64;
            for later in loads.iter().skip(i + 1) {
                if new_end > later.phdr.p_vaddr {
                    return Err(format!(
                        "expanded text [{:#x},{:#x}) would overlap next segment at {:#x}: linker script must leave expansion headroom",
                        tr.base, new_end, later.phdr.p_vaddr
                    ));
                }
            }
            let mut ph = seg.phdr.clone();
            ph.p_filesz = tr.bytes.len() as u64;
            ph.p_memsz = tr.bytes.len() as u64;
            segs_out.push(Segment {
                phdr: ph,
                bytes: tr.bytes.clone(),
            });
            texts.push(tr);
        } else {
            segs_out.push((*seg).clone());
        }
    }

    // Remap the entry point through the expansion map.
    let mut entry = None;
    for tr in &texts {
        if let Some(s) = tr.slots.iter().find(|s| s.old_pc == elf.entry) {
            entry = Some(s.new_pc);
        }
    }
    let entry = entry.ok_or_else(|| {
        format!(
            "entry {:#x} is not an instruction boundary of an executable segment",
            elf.entry
        )
    })?;

    let out = elf::build(entry, &segs_out);
    verify(&out, &elf)?;
    Ok(out)
}

/// Re-disassemble an output image and check every property the ABI demands:
/// 100% uncompressed valid RV64I with the same absolute branch/jal targets.
pub fn verify(out_bytes: &[u8], orig: &Elf) -> Result<(), String> {
    let out = elf::parse(out_bytes)?;
    if out.e_flags != 0 {
        return Err(format!("output e_flags={:#x}, want 0", out.e_flags));
    }
    for seg in &out.loads {
        if seg.phdr.p_flags & PF_X == 0 {
            continue;
        }
        let base = seg.phdr.p_vaddr;
        let bytes = &seg.bytes;
        if bytes.len() % 4 != 0 {
            return Err(format!(
                "X segment at {base:#x} length {} not a multiple of 4",
                bytes.len()
            ));
        }
        let orig_seg = orig
            .loads
            .iter()
            .find(|s| s.phdr.p_vaddr == base && s.phdr.p_flags & PF_X != 0)
            .ok_or_else(|| format!("no original X segment at {base:#x}"))?;
        let tr = expand_text(orig_seg)?;

        let mut off = 0usize;
        let mut idx = 0usize;
        while off < bytes.len() {
            let w = rd_u32(bytes, off);
            if w & 3 != 3 {
                return Err(format!(
                    "output pc {:#x}: word {w:#010x} is not an uncompressed instruction",
                    base + off as u64
                ));
            }
            validate_rv64i(w).map_err(|e| {
                format!(
                    "output pc {:#x}: word {w:#010x} failed RV64I validation: {e}",
                    base + off as u64
                )
            })?;
            let slot = tr.slots[idx];
            let new_pc = base + off as u64;
            match opcode(w) {
                OP_BRANCH => {
                    let t_out = new_pc as i64 + imm_b(w) as i64;
                    let t_ref = new_pc as i64 + imm_b(slot.new_word) as i64;
                    if t_out != t_ref {
                        return Err(format!(
                            "output branch at {:#x}: target {t_out:#x} != expected {t_ref:#x}",
                            new_pc
                        ));
                    }
                }
                OP_JAL => {
                    let t_out = new_pc as i64 + imm_j(w) as i64;
                    let t_ref = new_pc as i64 + imm_j(slot.new_word) as i64;
                    if t_out != t_ref {
                        return Err(format!(
                            "output jal at {:#x}: target {t_out:#x} != expected {t_ref:#x}",
                            new_pc
                        ));
                    }
                }
                OP_AUIPC => {
                    if w != slot.new_word {
                        return Err(format!("output auipc at {:#x} mismatch", new_pc));
                    }
                }
                _ => {
                    if w != slot.old_word {
                        return Err(format!(
                            "output word at {:#x} ({w:#010x}) != expanded original ({:#010x})",
                            new_pc, slot.old_word
                        ));
                    }
                }
            }
            off += 4;
            idx += 1;
        }
        if idx != tr.slots.len() {
            return Err("instruction count mismatch in verify".into());
        }
    }
    Ok(())
}
