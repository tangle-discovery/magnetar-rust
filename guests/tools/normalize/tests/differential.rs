// Differential fuzz: generate random mixed RV64I/RV64C programs, normalize
// them, and require my reference interpreter and mvm's interpreter to agree
// exactly (halted outputs + cycle counts, or both faulting).

use normalize::elf;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
use normalize::rewrite;
use normalize::rvc::{enc_b, enc_i, enc_j, enc_r, enc_s, enc_u, expand_c};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

const BASE: u64 = 0x10000;
const DATA: u64 = 0x20000;

/// One generated slot: either a 16-bit or 32-bit instruction.
enum SlotKind {
    H(u16),
    W(u32),
}

fn gen_program(rng: &mut Rng) -> Vec<SlotKind> {
    let n = 12 + rng.below(150) as usize;
    let mut slots: Vec<SlotKind> = Vec::with_capacity(n + 8);
    // prologue: load a plausible stack-ish pointer and some data pointers
    slots.push(SlotKind::W(enc_u(0x37, 5, 0x20))); // lui a5, 0x20000 (data)
    slots.push(SlotKind::H(0x4505)); // c.li a0, 1
    for _ in 0..n {
        match rng.below(10) {
            0..=2 => {
                // random valid compressed instruction
                loop {
                    let h = (rng.next() as u16) & !3;
                    if expand_c(h).is_ok() {
                        slots.push(SlotKind::H(h));
                        break;
                    }
                }
            }
            3 => {
                // OP register
                let f3 = rng.below(8) as u32;
                let f7 = match f3 {
                    0 => {
                        if rng.below(2) == 0 {
                            0
                        } else {
                            0x20
                        }
                    }
                    5 => {
                        if rng.below(2) == 0 {
                            0
                        } else {
                            0x20
                        }
                    }
                    _ => 0,
                };
                slots.push(SlotKind::W(enc_r(
                    0x33,
                    rng.below(32) as u32,
                    f3,
                    rng.below(32) as u32,
                    rng.below(32) as u32,
                    f7,
                )));
            }
            4 => {
                // OP-IMM (shifts built with legal funct6)
                let f3 = rng.below(8) as u32;
                let imm = if f3 == 1 {
                    rng.below(64) as i32
                } else if f3 == 5 {
                    let sh = rng.below(64) as i32;
                    if rng.below(2) == 0 {
                        sh
                    } else {
                        sh | 0x400
                    }
                } else {
                    (rng.next() as i32) >> 20
                };
                slots.push(SlotKind::W(enc_i(
                    0x13,
                    rng.below(32) as u32,
                    f3,
                    rng.below(32) as u32,
                    imm,
                )));
            }
            5 => {
                // load or store
                let is_load = rng.below(2) == 0;
                let f3 = *[1u32, 2, 3, 0, 5, 6, 4].get(rng.below(7) as usize).unwrap();
                let imm = (rng.next() as i32) >> 24;
                if is_load {
                    slots.push(SlotKind::W(enc_i(
                        0x03,
                        rng.below(32) as u32,
                        f3,
                        rng.below(32) as u32,
                        imm,
                    )));
                } else {
                    let sf3 = match f3 {
                        3 => 3,
                        2 => 2,
                        1 => 1,
                        _ => 0,
                    };
                    slots.push(SlotKind::W(enc_s(
                        0x23,
                        sf3,
                        rng.below(32) as u32,
                        rng.below(32) as u32,
                        imm,
                    )));
                }
            }
            6 => {
                // branch to a random slot boundary (filled later) — placeholder
                slots.push(SlotKind::W(0xdead_0000 | 0x63));
            }
            7 => {
                // jal to a random slot boundary — placeholder
                slots.push(SlotKind::W(0xdead_0000 | 0x6f));
            }
            8 => {
                // ecall / fence / lui / w-ops
                match rng.below(5) {
                    0 => slots.push(SlotKind::W(0x0000_0073)), // ecall
                    1 => slots.push(SlotKind::W(0x0000_000f)), // fence
                    2 => slots.push(SlotKind::W(enc_u(
                        0x37,
                        rng.below(32) as u32,
                        rng.next() as i32,
                    ))), // lui
                    3 => slots.push(SlotKind::W(enc_r(
                        0x3b,
                        rng.below(32) as u32,
                        0,
                        rng.below(32) as u32,
                        rng.below(32) as u32,
                        0,
                    ))), // addw
                    _ => slots.push(SlotKind::W(enc_i(
                        0x1b,
                        rng.below(32) as u32,
                        0,
                        rng.below(32) as u32,
                        (rng.next() as i32) >> 20,
                    ))), // addiw
                }
            }
            _ => {
                // OP-IMM-32 shifts
                let f3 = if rng.below(2) == 0 { 1 } else { 5 };
                let sh = rng.below(32) as i32;
                let imm = if f3 == 5 && rng.below(2) == 0 {
                    sh | 0x400
                } else {
                    sh
                };
                slots.push(SlotKind::W(enc_i(
                    0x1b,
                    rng.below(32) as u32,
                    f3,
                    rng.below(32) as u32,
                    imm,
                )));
            }
        }
    }
    // occasional clean-halt terminator
    if rng.below(3) == 0 {
        slots.push(SlotKind::H(0x4501)); // c.li a0, 0
        slots.push(SlotKind::W(enc_i(0x13, 17, 0, 0, 93))); // addi a7, zero, 93
        slots.push(SlotKind::W(0x0000_0073)); // ecall
    }
    slots
}

fn assemble(slots: &[SlotKind], rng: &mut Rng) -> Vec<u8> {
    // sizes and boundaries
    let mut sizes = Vec::with_capacity(slots.len());
    for s in slots {
        sizes.push(match s {
            SlotKind::H(_) => 2usize,
            SlotKind::W(_) => 4,
        });
    }
    let mut pcs = Vec::with_capacity(slots.len());
    let mut pc = BASE;
    for sz in &sizes {
        pcs.push(pc);
        pc += *sz as u64;
    }
    let total = pc - BASE;
    let mut buf = vec![0u8; total as usize];
    let mut off = 0usize;
    for (i, s) in slots.iter().enumerate() {
        match s {
            SlotKind::H(h) => {
                if h & 3 != 3 {
                    buf[off..off + 2].copy_from_slice(&h.to_le_bytes());
                } else {
                    buf[off..off + 2].copy_from_slice(&0x0001u16.to_le_bytes());
                    // c.nop
                }
            }
            SlotKind::W(w) => {
                let w = if w & 0x7f == 0x63 || w & 0x7f == 0x6f {
                    // branch/jal placeholder: retarget a random slot boundary
                    let target = pcs[rng.below(pcs.len() as u64) as usize];
                    let disp = (target as i64 - pcs[i] as i64) as i32;
                    if w & 0x7f == 0x63 {
                        let bf3 = [0u32, 1, 4, 5, 6, 7][rng.below(6) as usize];
                        enc_b(0x63, bf3, rng.below(32) as u32, rng.below(32) as u32, disp)
                    } else {
                        enc_j(0x6f, rng.below(32) as u32, disp)
                    }
                } else {
                    *w
                };
                buf[off..off + 4].copy_from_slice(&w.to_le_bytes());
            }
        }
        off += sizes[i];
    }
    buf
}

fn build_raw_elf(text: Vec<u8>, data: Vec<u8>) -> Vec<u8> {
    let mut out = vec![0u8; 0x2000 + data.len()];
    // minimal ELF64 header + 2 phdrs, e_flags = 1 (RVC)
    out[0..4].copy_from_slice(b"\x7fELF");
    out[4] = 2;
    out[5] = 1;
    out[6] = 1;
    out[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    out[18..20].copy_from_slice(&243u16.to_le_bytes()); // EM_RISCV
    out[20..24].copy_from_slice(&1u32.to_le_bytes());
    out[24..32].copy_from_slice(&BASE.to_le_bytes()); // entry
    out[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
    out[48..52].copy_from_slice(&1u32.to_le_bytes()); // e_flags = RVC
    out[52..54].copy_from_slice(&64u16.to_le_bytes());
    out[54..56].copy_from_slice(&56u16.to_le_bytes());
    out[56..58].copy_from_slice(&2u16.to_le_bytes()); // phnum
                                                      // phdr 0: RX text
    let mut ph = |off: usize, ty: u32, fl: u32, fo: u64, va: u64, fsz: u64, msz: u64| {
        out[off..off + 4].copy_from_slice(&ty.to_le_bytes());
        out[off + 4..off + 8].copy_from_slice(&fl.to_le_bytes());
        out[off + 8..off + 16].copy_from_slice(&fo.to_le_bytes());
        out[off + 16..off + 24].copy_from_slice(&va.to_le_bytes());
        out[off + 32..off + 40].copy_from_slice(&fsz.to_le_bytes());
        out[off + 40..off + 48].copy_from_slice(&msz.to_le_bytes());
    };
    ph(64, 1, 5, 0x1000, BASE, text.len() as u64, text.len() as u64);
    ph(
        120,
        1,
        6,
        0x2000,
        DATA,
        data.len() as u64,
        data.len() as u64 + 256,
    );
    out[0x1000..0x1000 + text.len()].copy_from_slice(&text);
    out[0x2000..0x2000 + data.len()].copy_from_slice(&data);
    out
}

fn normalize_raw(raw: &[u8]) -> Result<Vec<u8>, String> {
    let img = elf::parse(raw)?;
    let norm = rewrite::normalize(raw)?;
    let _ = img;
    Ok(norm)
}

#[test]
fn differential_vs_mvm() {
    let mut accepted = 0usize;
    let mut rejected = 0usize;
    for case in 0..400u64 {
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15 ^ case.wrapping_mul(0x1000_0001b));
        let slots = gen_program(&mut rng);
        let text = assemble(&slots, &mut rng);
        let data: Vec<u8> = (0..512).map(|_| rng.next() as u8).collect();
        let raw = build_raw_elf(text, data);
        let norm = match normalize_raw(&raw) {
            Ok(n) => n,
            Err(e) => {
                // rejections must be for the documented reasons
                assert!(
                    e.contains("boundary") || e.contains("range") || e.contains("AUIPC"),
                    "case {case}: unexpected rejection: {e}"
                );
                rejected += 1;
                continue;
            }
        };
        accepted += 1;
        let input = [0x5au8; 32];
        let mine = normalize::interp::run(&norm, &input, 20000);
        let prog = mvm::elf::load(&norm).expect("mvm loads normalized elf");
        let theirs = mvm::interp::run(&prog, input, 20000);
        let mine = mine.map(|o| (o.output, o.cycles, o.halted));
        // mvm NotHalted mirrors my halted=false
        let theirs = theirs.map(|e| {
            let halted = matches!(e, mvm::interp::RunEnd::Halted { .. });
            (e.output().to_vec(), e.cycles(), halted)
        });
        match (&mine, &theirs) {
            (Ok((ao, ac, ah)), Ok((bo, bc, bh))) => {
                assert_eq!(ao, bo, "case {case}: output mismatch");
                assert_eq!(ac, bc, "case {case}: cycle mismatch");
                assert_eq!(ah, bh, "case {case}: halted-flag mismatch");
            }
            (Err(_), Err(_)) => {}
            _ => {
                let mine_desc = match &mine {
                    Ok((o, c, h)) => format!("ok halted={h} out={} cycles={c}", hex(o)),
                    Err(f) => format!("fault: {f}"),
                };
                let theirs_desc = match &theirs {
                    Ok((o, c, h)) => format!("ok halted={h} out={} cycles={c}", hex(o)),
                    Err(f) => format!("fault: {f}"),
                };
                panic!("case {case}: disagreement\n  mine : {mine_desc}\n  mvm  : {theirs_desc}");
            }
        }
    }
    eprintln!("differential: {accepted} normalized+run, {rejected} rejected");
    assert!(accepted > 100, "too few programs accepted: {accepted}");
}
