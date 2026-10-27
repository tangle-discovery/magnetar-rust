// Minimal ELF64 little-endian RISC-V reader/writer for the guest ABI.
// Output files are "clean": Ehdr + Phdrs + segment bytes, no sections.

pub const ET_EXEC: u16 = 2;
pub const EM_RISCV: u16 = 243;
pub const PT_LOAD: u32 = 1;
pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;

pub const PAGE: u64 = 4096;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Phdr {
    pub p_type: u32,
    pub p_flags: u32,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
}

impl Phdr {
    pub fn p_paddr(&self) -> u64 {
        self.p_vaddr
    }
    pub fn p_align(&self) -> u64 {
        PAGE
    }
}

#[derive(Clone, Debug)]
pub struct Segment {
    pub phdr: Phdr,
    /// File-image bytes of the segment ([p_offset, p_offset+p_filesz)).
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct Elf {
    pub entry: u64,
    pub e_flags: u32,
    pub loads: Vec<Segment>,
}

fn u16at(b: &[u8], off: usize) -> Result<u16, String> {
    if off + 2 > b.len() {
        return Err(format!("truncated read at offset {off:#x}"));
    }
    Ok(u16::from_le_bytes([b[off], b[off + 1]]))
}

fn u32at(b: &[u8], off: usize) -> Result<u32, String> {
    if off + 4 > b.len() {
        return Err(format!("truncated read at offset {off:#x}"));
    }
    Ok(u32::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
    ]))
}

fn u64at(b: &[u8], off: usize) -> Result<u64, String> {
    if off + 8 > b.len() {
        return Err(format!("truncated read at offset {off:#x}"));
    }
    Ok(u64::from_le_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
        b[off + 4],
        b[off + 5],
        b[off + 6],
        b[off + 7],
    ]))
}

/// Parse strictly per the guest execution ABI (ELF64 LE, ET_EXEC, e_machine=243,
/// 56-byte phdrs). Section headers and non-PT_LOAD segments are ignored.
pub fn parse(b: &[u8]) -> Result<Elf, String> {
    if b.len() < 64 {
        return Err("file shorter than ELF header".into());
    }
    if &b[0..4] != b"\x7fELF" {
        return Err("bad magic".into());
    }
    if b[4] != 2 {
        return Err("not ELF64 (class != 2)".into());
    }
    if b[5] != 1 {
        return Err("not little-endian (data != 1)".into());
    }
    if b[6] != 1 {
        return Err("bad ELF version".into());
    }
    let e_type = u16at(b, 16)?;
    if e_type != ET_EXEC {
        return Err(format!("e_type {e_type} != ET_EXEC"));
    }
    let e_machine = u16at(b, 18)?;
    if e_machine != EM_RISCV {
        return Err(format!("e_machine {e_machine} != 243 (RISC-V)"));
    }
    let e_entry = u64at(b, 24)?;
    let e_phoff = u64at(b, 32)?;
    let e_flags = u32at(b, 48)?;
    let e_phentsize = u16at(b, 54)?;
    let e_phnum = u16at(b, 56)?;
    if e_phoff != 64 {
        return Err(format!("e_phoff {e_phoff:#x} != 64"));
    }
    if e_phentsize != 56 {
        return Err(format!("e_phentsize {e_phentsize} != 56"));
    }
    let mut loads = Vec::new();
    for i in 0..e_phnum as usize {
        let off = 64 + i * 56;
        let p_type = u32at(b, off)?;
        let p_flags = u32at(b, off + 4)?;
        let p_offset = u64at(b, off + 8)?;
        let p_vaddr = u64at(b, off + 16)?;
        let p_filesz = u64at(b, off + 32)?;
        let p_memsz = u64at(b, off + 40)?;
        if p_type != PT_LOAD {
            continue;
        }
        let end = p_offset
            .checked_add(p_filesz)
            .ok_or("p_offset+p_filesz overflow")?;
        if end > b.len() as u64 {
            return Err(format!(
                "segment {i} file range [{p_offset:#x},{end:#x}) exceeds file size {:#x}",
                b.len()
            ));
        }
        if p_filesz > p_memsz {
            return Err(format!("segment {i}: p_filesz > p_memsz"));
        }
        if p_memsz > 64 << 20 {
            return Err(format!("segment {i}: p_memsz {p_memsz} > 64 MiB"));
        }
        if p_vaddr >= 1 << 32
            || p_vaddr
                .checked_add(p_memsz)
                .map(|e| e > 1 << 32)
                .unwrap_or(true)
        {
            return Err(format!("segment {i} not below 2^32"));
        }
        let bytes = b[p_offset as usize..end as usize].to_vec();
        loads.push(Segment {
            phdr: Phdr {
                p_type,
                p_flags,
                p_offset,
                p_vaddr,
                p_filesz,
                p_memsz,
            },
            bytes,
        });
    }
    if loads.is_empty() {
        return Err("no PT_LOAD segments".into());
    }
    // Nonoverlap check on virtual ranges (including BSS).
    let mut ranges: Vec<(u64, u64)> = loads
        .iter()
        .map(|s| (s.phdr.p_vaddr, s.phdr.p_vaddr + s.phdr.p_memsz))
        .collect();
    ranges.sort();
    for w in ranges.windows(2) {
        if w[0].1 > w[1].0 {
            return Err(format!("overlapping PT_LOAD at {:#x}", w[1].0));
        }
    }
    Ok(Elf {
        entry: e_entry,
        e_flags,
        loads,
    })
}

/// Build a clean minimal ELF: Ehdr + Phdrs + segment bytes, e_flags=0,
/// no section headers. File offsets are congruent to p_vaddr mod 4096 and
/// inter-segment gaps are zero-filled.
pub fn build(entry: u64, segs: &[Segment]) -> Vec<u8> {
    let mut sorted: Vec<&Segment> = segs.iter().collect();
    sorted.sort_by_key(|s| s.phdr.p_vaddr);
    let phnum = sorted.len();

    // Compute file offsets.
    let mut offsets = Vec::with_capacity(phnum);
    let mut cursor = 64u64 + 56 * phnum as u64;
    for s in &sorted {
        let mut off = (cursor + PAGE - 1) & !(PAGE - 1);
        let want = s.phdr.p_vaddr % PAGE;
        let have = off % PAGE;
        if have != want {
            off += (want + PAGE - have) % PAGE;
        }
        offsets.push(off);
        cursor = off + s.bytes.len() as u64;
    }
    let total = cursor;

    let mut out = vec![0u8; total as usize];
    // ELF header
    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = 2; // ELF64
    out[5] = 1; // LE
    out[6] = 1; // version
    out[7] = 0; // OSABI
    out[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
    out[18..20].copy_from_slice(&EM_RISCV.to_le_bytes());
    out[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
    out[24..32].copy_from_slice(&entry.to_le_bytes());
    out[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    out[48..52].copy_from_slice(&0u32.to_le_bytes()); // e_flags = 0
    out[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    out[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    out[56..58].copy_from_slice(&(phnum as u16).to_le_bytes()); // e_phnum
                                                                // e_shoff=0, e_shentsize=0, e_shnum=0, e_shstrndx=0 already zero.

    for (i, s) in sorted.iter().enumerate() {
        let off = 64 + i * 56;
        let p = &s.phdr;
        out[off..off + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        out[off + 4..off + 8].copy_from_slice(&p.p_flags.to_le_bytes());
        out[off + 8..off + 16].copy_from_slice(&offsets[i].to_le_bytes());
        out[off + 16..off + 24].copy_from_slice(&p.p_vaddr.to_le_bytes());
        out[off + 24..off + 32].copy_from_slice(&p.p_paddr().to_le_bytes());
        out[off + 32..off + 40].copy_from_slice(&(s.bytes.len() as u64).to_le_bytes());
        out[off + 40..off + 48].copy_from_slice(&p.p_memsz.to_le_bytes());
        out[off + 48..off + 56].copy_from_slice(&p.p_align().to_le_bytes());
        let fo = offsets[i] as usize;
        out[fo..fo + s.bytes.len()].copy_from_slice(&s.bytes);
    }
    out
}
