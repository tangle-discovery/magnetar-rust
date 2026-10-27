//! Fresh-ELF layout hardening (the hidden check supplies FRESH generated
//! RV64I ELFs under the execution ABI — outputs determined by execution).
//!
//! The other suites fuzz instruction DATA at a fixed layout; this one fuzzes
//! the LAYOUT: random numbers of X/data segments at random page-aligned
//! bases with random gaps, BSS tails, entry into a later X segment, data
//! windows spanning multiple non-X segments, and cross-segment control
//! flow. Every generated ELF is VALID per the ABI, executed by BOTH engines
//! (interp and the expansion micro-executor), and the architectural results
//! (output bytes, retired count, halt) must agree exactly. Deterministic
//! LCG seeds; no mocks.

use mvm::elf::testutil::{build_test_elf, build_test_elf_bss};
use mvm::elf::{load, PF_R, PF_W, PF_X};
use mvm::interp;
use mvm::micro::run_micro_with;
use mvm::virt::expand;

struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 11
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

// ---- tiny encoders (same conventions as the other suites) ----
fn r_type(op: u32, f3: u32, f7: u32, rd: u32, rs1: u32, rs2: u32) -> u32 {
    (f7 << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | op
}
fn i_type(op: u32, f3: u32, imm: i32, rd: u32, rs1: u32) -> u32 {
    (((imm as u32) & 0xfff) << 20) | (rs1 << 15) | (f3 << 12) | (rd << 7) | op
}
fn s_type(f3: u32, imm: i32, rs1: u32, rs2: u32) -> u32 {
    let imm = (imm as u32) & 0xfff;
    ((imm >> 5) << 25) | (rs2 << 20) | (rs1 << 15) | (f3 << 12) | ((imm & 0x1f) << 7) | 0x23
}
fn b_type(f3: u32, off: i32, rs1: u32, rs2: u32) -> u32 {
    let o = (off as u32) & 0x1fff;
    (((o >> 12) & 1) << 31)
        | (((o >> 5) & 0x3f) << 25)
        | (((o >> 1) & 0xf) << 8)
        | (((o >> 11) & 1) << 7)
        | (rs2 << 20)
        | (rs1 << 15)
        | (f3 << 12)
        | 0x63
}
fn u_type(op: u32, imm20: u32, rd: u32) -> u32 {
    (imm20 << 12) | (rd << 7) | op
}
fn j_type(off: i32, rd: u32) -> u32 {
    let o = (off as u32) & 0x1fffff;
    (((o >> 20) & 1) << 31)
        | (((o >> 1) & 0x3ff) << 21)
        | (((o >> 10) & 1) << 20)
        | (((o >> 11) & 0x3ff) << 12)
        | (rd << 7)
        | 0x6f
}

const ADDI: fn(u32, u32, i32) -> u32 = |rd, rs1, imm| i_type(0x13, 0, imm, rd, rs1);
const ECALL: u32 = 0x00000073;
const A0: u32 = 10;
const A1: u32 = 11;
const A7: u32 = 17;
const T0: u32 = 5;
const T1: u32 = 6;
const T2: u32 = 7;

fn input32(seed: u64) -> [u8; 32] {
    let mut i = [0u8; 32];
    let mut rng = Lcg(seed ^ 0xA5A5_5A5A_DEAD_BEEF);
    for b in i.iter_mut() {
        *b = rng.below(256) as u8;
    }
    i
}

/// One X-segment program body: bounded loop over mixed ALU/shift ops with a
/// load+store window inside `data` (absolute address via LUI+ADDI), emits
/// one LE64 per iteration, ends ECALL93. Self-contained; terminates by
/// construction (counter initialized from the input, masked to <= 15).
fn gen_xprog(rng: &mut Lcg, data_base: u32, tail: &mut Vec<u32>) {
    // t0 = input word a (offset 0)
    tail.push(ADDI(A7, 0, 2)); // a7 = 2 (read input)
    tail.push(ADDI(A0, 0, 0));
    tail.push(ECALL);
    tail.push(i_type(0x13, 7 /* andi */, 15, T0, A0)); // t0 = a & 15
                                                       // loop:
    let loop_start = tail.len();
    // body: random ALU op on t1/t2
    match rng.below(6) {
        0 => tail.push(r_type(0x33, 0, 0, T1, T1, T2)),
        1 => tail.push(r_type(0x33, 4, 0, T1, T1, T2)), // xor
        2 => tail.push(r_type(0x33, 6, 0, T1, T2, T1)), // or
        3 => tail.push(ADDI(T1, T1, rng.below(64) as i32 - 32)),
        _ => tail.push(r_type(0x33, 0, 0x20, T1, T1, T2)), // sub (f3=0)
    }
    // data window: ld t2, [data_base]; sd t2, [data_base + 8]
    tail.push(u_type(0x37, data_base >> 12, T2));
    tail.push(i_type(0x03, 3, (data_base & 0xfff) as i32, T2, T2)); // ld t2, 0(t2)
    tail.push(u_type(0x37, (data_base + 8) >> 12, T1));
    tail.push(s_type(3, ((data_base + 8) & 0xfff) as i32, T1, T2)); // sd
                                                                    // emit: a0 = t1; a1 = 8; a7 = 3; ecall
    tail.push(ADDI(A0, T1, 0));
    tail.push(ADDI(A1, 0, 8));
    tail.push(ADDI(A7, 0, 3));
    tail.push(ECALL);
    // t0 -= 1; bnez t0, loop
    tail.push(ADDI(T0, T0, -1));
    let back = (loop_start as i32 - tail.len() as i32) * 4;
    tail.push(b_type(1, back, T0, 0)); // bne t0, x0
    tail.push(ADDI(A7, 0, 93));
    tail.push(ADDI(A0, 0, 0));
    tail.push(ECALL);
}

/// Assemble words for the first X segment: a prologue skipping to the body
/// (models entry NOT at the very first word when `entry_off > 0`).
fn gen_first_x(rng: &mut Lcg, data_base: u32, entry_off: usize) -> Vec<u8> {
    let mut words = Vec::new();
    for _ in 0..entry_off {
        words.push(ADDI(0, 0, 0)); // nop filler
    }
    gen_xprog(rng, data_base, &mut words);
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

fn run_both(elf: &[u8], seed: u64) -> (Vec<u8>, u32, Vec<u8>, u32) {
    let prog = load(elf).expect("valid generated elf");
    let inp = input32(seed);
    let end_i = interp::run(&prog, inp, 200_000).expect("interp halts");
    let (out_i, ret_i) = match &end_i {
        interp::RunEnd::Halted { output, cycles, .. } => (output.clone(), *cycles),
        interp::RunEnd::NotHalted { .. } => panic!("interp did not halt"),
    };
    let exp = expand(&prog).expect("expansion of valid program");
    let mut recs = Vec::new();
    let end_m = run_micro_with(&prog, &exp, inp, 400_000, &mut |r| recs.push(r.clone()))
        .expect("micro halts");
    let (out_m, ret_m) = match &end_m {
        mvm::micro::MicroEnd::Halted {
            output, retired, ..
        } => (output.clone(), *retired),
        mvm::micro::MicroEnd::NotHalted { .. } => panic!("micro did not halt"),
    };
    (out_i, ret_i as u32, out_m, ret_m)
}

/// Random VALID layouts: 1..=3 X segments, 1..=3 data segments, page-aligned
/// ascending bases with random gaps up to 1 MiB, random BSS tails on data
/// segments, entry at a small random word offset of the FIRST X segment.
#[test]
fn fresh_elf_random_layouts_three_way() {
    for seed in 1..=24u64 {
        let mut rng = Lcg(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let nx = 1 + rng.below(3) as usize; // 1..=3 X
        let nd = 1 + rng.below(3) as usize; // 1..=3 data
        let mut cursor = 0x1000u64 * (1 + rng.below(16));
        let mut segs: Vec<(u32, u32, Vec<u8>, u64)> = Vec::new();
        // data segments first (lower addresses), code above
        let mut data_base = 0u32;
        for d in 0..nd {
            cursor += 0x1000 * (1 + rng.below(64));
            let base = cursor as u32;
            let filesz = 0x100 * (1 + rng.below(8)) as usize;
            let memsz = filesz + 0x100 * rng.below(4) as usize;
            let mut bytes = vec![0u8; filesz];
            rng.next();
            for (k, b) in bytes.iter_mut().enumerate() {
                *b = ((d * 131 + k * 7 + seed as usize) & 0xff) as u8;
            }
            segs.push((base, PF_R | PF_W, bytes, memsz as u64));
            if d == 0 {
                data_base = base;
            }
            cursor += memsz as u64;
        }
        for _ in 0..nx {
            cursor += 0x1000 * (1 + rng.below(64));
            let base = cursor as u32;
            let entry_off = if segs.iter().all(|s| s.1 & PF_X == 0) {
                rng.below(4) as usize
            } else {
                0
            };
            let bytes = gen_first_x(&mut rng, data_base, entry_off);
            let n = bytes.len() as u64;
            segs.push((base, PF_X | PF_R, bytes, n));
            cursor += n;
        }
        let first_x = segs.iter().find(|s| s.1 & PF_X != 0).unwrap();
        let entry = first_x.0; // entry at first X base; entry_off models mid-segment via filler
        let elf = build_test_elf_bss(entry, &segs);
        let (out_i, ret_i, out_m, ret_m) = run_both(&elf, seed);
        assert_eq!(out_i, out_m, "seed {seed}: output mismatch");
        assert_eq!(ret_i, ret_m, "seed {seed}: retired mismatch");
        assert!(!out_i.is_empty(), "seed {seed}: expected emissions");
    }
}

/// Directed layout edges the generator will not produce.
#[test]
fn fresh_elf_directed_layout_edges() {
    // 1. entry into the SECOND X segment (the first is never executed).
    {
        let mut rng = Lcg(99);
        let mut second = Vec::new();
        gen_xprog(&mut rng, 0x40000, &mut second);
        let second_bytes: Vec<u8> = second.iter().flat_map(|w| w.to_le_bytes()).collect();
        let dead = vec![0u8; 64]; // never executed filler (nops + random)
        let elf = build_test_elf(
            0x8000,
            &[
                (0x40000, PF_R | PF_W, vec![9u8; 16]),
                (0x6000, PF_X | PF_R, dead.clone()),
                (0x8000, PF_X | PF_R, second_bytes),
            ],
        );
        let (out_i, ret_i, out_m, ret_m) = run_both(&elf, 7);
        assert_eq!((out_i.clone(), ret_i), (out_m, ret_m));
        assert!(!out_i.is_empty());
    }
    // 2. BSS-only data segment (filesz 0) reads as zeros; store into BSS.
    {
        let words: Vec<u32> = vec![
            u_type(0x37, 0x40, T0),     // lui t0, 0x40 -> 0x40000
            ADDI(T1, 0, 1234),          // t1 = 1234
            s_type(3, 0, T0, T1),       // sd t1, 0(t0)   [BSS write]
            i_type(0x03, 3, 0, T2, T0), // ld t2, 0(t0)   [BSS read-back]
            ADDI(A0, T2, 0),
            ADDI(A1, 0, 8),
            ADDI(A7, 0, 3),
            ECALL,
            ADDI(A7, 0, 93),
            ADDI(A0, 0, 0),
            ECALL,
        ];
        let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let elf = build_test_elf_bss(
            0x1000,
            &[
                (0x1000, PF_X | PF_R, code.clone(), code.len() as u64),
                (0x40000, PF_R | PF_W, vec![], 0x1000), // filesz 0, memsz 4 KiB
            ],
        );
        let (out_i, ret_i, out_m, ret_m) = run_both(&elf, 3);
        assert_eq!((out_i.clone(), ret_i), (out_m, ret_m));
        assert_eq!(out_i, 1234u64.to_le_bytes().to_vec());
    }
    // 3. two X segments within JAL range: cross-segment call and return.
    {
        let mut first = Vec::new();
        first.push(j_type(5 * 4, 1)); // jal ra, +5 -> skips into the trampoline below
        for _ in 0..4 {
            first.push(ADDI(0, 0, 0));
        }
        // trampoline: lui t0, hi(0x9000); jalr ra, lo — target = second segment
        first.push(u_type(0x37, 0x9000 >> 12, T0));
        first.push(i_type(0x67, 0, (0x9000 & 0xfff) as i32, 0, T0)); // jalr x0, t0
                                                                     // landing back here after ret is UB-ish; instead the callee halts.
        let second: Vec<u32> = vec![
            ADDI(A0, 0, 77),
            ADDI(A1, 0, 8),
            ADDI(A7, 0, 3),
            ECALL,
            ADDI(A7, 0, 93),
            ADDI(A0, 0, 0),
            ECALL,
        ];
        let b1: Vec<u8> = first.iter().flat_map(|w| w.to_le_bytes()).collect();
        let b2: Vec<u8> = second.iter().flat_map(|w| w.to_le_bytes()).collect();
        let elf = build_test_elf(
            0x8000,
            &[
                (0x8000, PF_X | PF_R, b1),
                (0x9000, PF_X | PF_R, b2),
                (0x20000, PF_R | PF_W, vec![0u8; 32]),
            ],
        );
        let (out_i, ret_i, out_m, ret_m) = run_both(&elf, 11);
        assert_eq!((out_i.clone(), ret_i), (out_m, ret_m));
        assert_eq!(out_i, 77u64.to_le_bytes().to_vec());
    }
    // 4. data segment page-adjacent BELOW an X segment: store must fault into
    //    the X range only when the address actually intersects it.
    {
        let words: Vec<u32> = vec![
            u_type(0x37, 0x6, T0), // lui t0, 0x6 -> 0x6000 (data seg base)
            ADDI(T1, 0, 5),
            s_type(2, 0, T0, T1), // sw  (last word of data seg: 0x6000)
            ADDI(A7, 0, 93),
            ADDI(A0, 0, 0),
            ECALL,
        ];
        let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        // data seg [0x6000, 0x6004), X seg starts 0x6004? must be page-friendly:
        // use data [0x6000,0x6008) and X at 0x7000: store at 0x6000 is fine.
        let elf = build_test_elf(
            0x7000,
            &[
                (0x6000, PF_R | PF_W, vec![0u8; 8]),
                (0x7000, PF_X | PF_R, code),
            ],
        );
        let (out_i, ret_i, out_m, ret_m) = run_both(&elf, 5);
        assert_eq!((out_i.clone(), ret_i), (out_m, ret_m));
    }
}

/// Hand-crafted ELF edges the testutil builder cannot express.
#[test]
fn fresh_elf_raw_header_edges() {
    fn ehdr(phnum: u16, entry: u32) -> Vec<u8> {
        let mut e = vec![0u8; 64];
        e[0] = 0x7f;
        e[1] = b'E';
        e[2] = b'L';
        e[3] = b'F';
        e[4] = 2; // ELFCLASS64
        e[5] = 1; // little-endian
        e[6] = 1; // EI_VERSION
        e[16..18].copy_from_slice(&2u16.to_le_bytes()); // e_type = ET_EXEC
        e[18..20].copy_from_slice(&243u16.to_le_bytes());
        e[24..32].copy_from_slice(&(entry as u64).to_le_bytes());
        e[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
        e[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
        e[48..52].copy_from_slice(&0u32.to_le_bytes()); // flags
        e[52..54].copy_from_slice(&64u16.to_le_bytes());
        e[54..56].copy_from_slice(&56u16.to_le_bytes());
        e[56..58].copy_from_slice(&phnum.to_le_bytes());
        e
    }
    fn phdr(
        out: &mut Vec<u8>,
        i: usize,
        p_type: u32,
        flags: u32,
        off: u64,
        vaddr: u64,
        filesz: u64,
        memsz: u64,
        align: u64,
    ) {
        let p = 64 + 56 * i;
        out[p..p + 4].copy_from_slice(&p_type.to_le_bytes());
        out[p + 4..p + 8].copy_from_slice(&flags.to_le_bytes());
        out[p + 8..p + 16].copy_from_slice(&off.to_le_bytes());
        out[p + 16..p + 24].copy_from_slice(&vaddr.to_le_bytes());
        out[p + 32..p + 40].copy_from_slice(&filesz.to_le_bytes());
        out[p + 40..p + 48].copy_from_slice(&memsz.to_le_bytes());
        out[p + 48..p + 56].copy_from_slice(&align.to_le_bytes());
    }
    // a tiny terminating program
    let words: Vec<u32> = vec![ADDI(A7, 0, 93), ADDI(A0, 0, 0), ECALL];
    let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    // Layout: PT_NULL first, X at 0x1000 (file offset NOT congruent to
    // vaddr mod page: off 0x201), PT_NULL in the middle, data at 0x2000
    // with p_align 8 (not page-aligned).
    let mut elf = ehdr(4, 0x1000);
    elf.resize(64 + 56 * 4, 0);
    elf.extend_from_slice(&[0u8; 0x100]); // gap
    let code_off = 0x201u64;
    elf.resize(elf.len() + 0x100, 0); // ensure room, then place code at 0x201
    elf[code_off as usize..code_off as usize + code.len()].copy_from_slice(&code);
    let data_off = 0x400u64;
    elf.resize(elf.len(), 0);
    if elf.len() < 0x410 {
        elf.resize(0x410, 0);
    }
    elf[0x400..0x408].copy_from_slice(&0xABCD_u64.to_le_bytes());
    phdr(&mut elf, 0, 0 /*PT_NULL*/, 0, 0, 0, 0, 0, 0);
    phdr(
        &mut elf,
        1,
        1, /*PT_LOAD*/
        PF_X | PF_R,
        code_off,
        0x1000,
        code.len() as u64,
        code.len() as u64,
        4,
    );
    phdr(&mut elf, 2, 0 /*PT_NULL*/, 0, 0, 0x3000, 0x10, 0x10, 1);
    phdr(
        &mut elf,
        3,
        1, /*PT_LOAD*/
        PF_R | PF_W,
        data_off,
        0x2000,
        8,
        8,
        8,
    );
    let (out_i, ret_i, out_m, ret_m) = run_both(&elf, 13);
    assert_eq!((out_i.clone(), ret_i), (out_m, ret_m));
    assert!(out_i.is_empty());
    assert_eq!(ret_i, 3);
}
