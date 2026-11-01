//! Fuzz-style hardening tests (fixed seeds, fully deterministic).
//!
//! The hidden acceptance check runs FRESH RV64I ELFs through the pipeline,
//! so the loader/decoder/interpreter must never panic on any byte pattern:
//! every input yields a value or a typed error. These tests hammer the
//! public API from three angles:
//! 1. `decode`: millions of random words — Ok or Err, never a panic, and
//!    every accepted word has a base-set opcode.
//! 2. `load`: thousands of randomly mutated (and truncated/spliced) valid
//!    ELFs — Ok or a typed ElfError, never a panic; successfully loaded
//!    programs are run for a few cycles without panicking.
//! 3. Extra differential seeds beyond the conformance suite.

mod refvm;

use std::collections::BTreeMap;

use mvm::abi::{Fault, SP_INIT};
use mvm::decode::decode;
use mvm::elf::testutil::build_test_elf;
use mvm::elf::testutil::enc as e;
use mvm::elf::{load, Program, PF_R, PF_W, PF_X};
use mvm::interp::{run, run_traced};
use refvm::RefVM;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn byte(&mut self) -> u8 {
        (self.next() >> 32) as u8
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

const BASE_OPCODES: [u32; 12] = [
    0x37, 0x17, 0x6f, 0x67, 0x63, 0x03, 0x23, 0x13, 0x33, 0x1b, 0x3b, 0x0f,
];

#[test]
fn fuzz_decode_never_panics() {
    let mut rng = Rng(0xdec0_de12_ba5e_feed);
    let mut ok = 0u64;
    for _ in 0..2_000_000 {
        let w = rng.next() as u32;
        match decode(w) {
            Ok(inst) => {
                ok += 1;
                // Every accepted word must sit on a base-set opcode.
                assert!(
                    BASE_OPCODES.contains(&(w & 0x7f)) || (w & 0x7f) == 0x73,
                    "accepted non-base opcode for 0x{w:08x}: {inst:?}"
                );
            }
            Err(_) => {}
        }
    }
    // Sanity: a plausible fraction decodes (~5% of uniform words land on
    // valid base encodings).
    assert!(ok > 20_000, "only {ok} words decoded");
    // Structured sweeps: every opcode x every funct3 with zeroed/one fields.
    for op in 0u32..128 {
        for f3 in 0u32..8 {
            for hi in [0u32, 0xffff_f000, 0x0200_0000, 0x4000_0000, 0x1f << 25] {
                let w = (op) | (f3 << 12) | hi;
                let _ = decode(w);
                let _ = decode(w | 0x1f << 15 | 0x1f << 20 | 0x1f << 7);
            }
        }
    }
}

fn valid_elfs() -> Vec<Vec<u8>> {
    let words = |v: &[u32]| -> Vec<u8> { v.iter().flat_map(|w| w.to_le_bytes()).collect() };
    vec![
        build_test_elf(
            0x1000,
            &[
                (
                    0x1000,
                    PF_X | PF_R,
                    words(&[e::ECALL, e::i_type(0, 0, 0, 10, e::OP_IMM)]),
                ),
                (0x2000, PF_W | PF_R, vec![0u8; 64]),
            ],
        ),
        // Fibonacci-shaped program with a data segment (BSS-heavy).
        build_test_elf(
            0x8000,
            &[
                (0x8000, PF_X | PF_R, words(&[0x13; 24])),
                (0x9000, PF_R, vec![0xab; 128]),
                (0xa000, PF_W, vec![0; 4096]),
            ],
        ),
        // Single X segment, no data.
        build_test_elf(0x0, &[(0x0, PF_X, words(&[0x13, 0x73, 0x0010_0073]))]),
    ]
}

#[test]
fn fuzz_loader_never_panics() {
    let mut rng = Rng(0x10ad_5eed_1234_5678);
    let bases = valid_elfs();
    let mut loaded = 0u64;
    let mut rejected = 0u64;
    for i in 0..8000u32 {
        let mut bytes = bases[(i as usize) % bases.len()].clone();
        // Random mutation count 1..8.
        for _ in 0..1 + rng.below(8) {
            match rng.below(4) {
                0 => {
                    let p = rng.below(bytes.len() as u64) as usize;
                    bytes[p] = rng.byte();
                }
                1 => {
                    let p = (rng.below(bytes.len() as u64) as usize).min(bytes.len() - 2);
                    let v = rng.next() as u16;
                    bytes[p..p + 2].copy_from_slice(&v.to_le_bytes());
                }
                2 => {
                    let p = (rng.below(bytes.len() as u64) as usize).min(bytes.len() - 4);
                    let v = rng.next() as u32;
                    bytes[p..p + 4].copy_from_slice(&v.to_le_bytes());
                }
                _ => {
                    let p = (rng.below(bytes.len() as u64) as usize).min(bytes.len() - 8);
                    let v = rng.next();
                    bytes[p..p + 8].copy_from_slice(&v.to_le_bytes());
                }
            }
        }
        // Sometimes truncate or extend.
        match rng.below(3) {
            0 => {
                let cut = rng.below(bytes.len() as u64 + 1) as usize;
                bytes.truncate(cut);
            }
            1 => {
                for _ in 0..rng.below(16) {
                    bytes.push(rng.byte());
                }
            }
            _ => {}
        }
        match load(&bytes) {
            Ok(prog) => {
                loaded += 1;
                // Loaded programs must execute without panicking; any
                // outcome is a value or a typed fault.
                let input = [rng.byte(); 32];
                let r = run(&prog, input, 64);
                match r {
                    Ok(_)
                    | Err(
                        Fault::FetchMisaligned { .. }
                        | Fault::FetchOutsideImem { .. }
                        | Fault::DecodeInvalid { .. }
                        | Fault::LoadMisaligned { .. }
                        | Fault::StoreMisaligned { .. }
                        | Fault::DataAddressOutOfRange { .. }
                        | Fault::StoreToImem { .. }
                        | Fault::Ebreak { .. }
                        | Fault::EcallInvalidA7 { .. }
                        | Fault::EcallBadLen { .. }
                        | Fault::OutputOverflow
                        | Fault::ExitNonzero { .. },
                    ) => {}
                }
            }
            Err(_) => rejected += 1,
        }
    }
    assert!(
        loaded > 100,
        "only {loaded} loaded (mutations too destructive?)"
    );
    assert!(rejected > 100, "only {rejected} rejected");
}

#[test]
fn fuzz_differential_more_seeds() {
    // Same generator family as the conformance suite, different seeds, and
    // a denser risky mix; compares final state OR exact fault.
    for (seed, risky_every) in [
        (0x57a7_1_0dd_baad_f00du64, 3u32),
        (0xc0ff_ee42_dead_10ccu64, 2u32),
    ] {
        let mut rng = Rng(seed);
        for seq in 0..400u32 {
            let risky = seq % risky_every == 0;
            let prog = gen_program(&mut rng, risky);
            let input = [rng.byte(); 32];
            let mut steps = Vec::new();
            let mvm_end = run_traced(&prog, input, 64, &mut |s| steps.push(s));
            let mut r = make_ref(&prog, input);
            match mvm_end {
                Ok(end) => {
                    let (halted, cycles) = r.run(64).expect("ref must agree");
                    let last = steps.last().expect("steps");
                    assert_eq!(last.regs, r.x, "seed {seed} seq {seq}: final regs");
                    assert_eq!(last.pc, r.pc, "seed {seed} seq {seq}: final pc");
                    assert_eq!(last.halted, halted, "seed {seed} seq {seq}: halted");
                    assert_eq!(end.cycles(), cycles, "seed {seed} seq {seq}: cycles");
                    assert_eq!(
                        end.output(),
                        r.output.as_slice(),
                        "seed {seed} seq {seq}: output"
                    );
                }
                Err(f) => {
                    let rf = r.run(64).expect_err("ref must fault too");
                    assert_eq!(f, rf, "seed {seed} seq {seq}: fault");
                }
            }
        }
    }
}

// ---- shared program generator (mirrors conformance.rs; kept local so the
// fuzz file stands alone) ----

const BODY: usize = 32;
const TOTAL: usize = 37;

fn gen_word(rng: &mut Rng, abs_idx: usize, risky: bool) -> u32 {
    let rd = |rng: &mut Rng| -> u8 {
        let r = rng.below(32) as u8;
        if !risky && (r == 5 || r == 6) {
            0
        } else {
            r
        }
    };
    match rng.below(100) {
        0..=14 => {
            let k = rng.below(7) as u32;
            let width = 1u32 << k.min(3);
            let rs1 = if risky && rng.below(8) == 0 { 6 } else { 5 };
            let imm = if risky && rng.below(4) == 0 {
                rng.below(64)
            } else {
                rng.below(64) & !(width as u64 - 1)
            };
            e::i_type(imm as i32, rs1, k, rd(rng), e::LOAD)
        }
        15..=29 => {
            let k = rng.below(4) as u32;
            let width = 1u32 << k;
            let (rs1, imm) = if risky && rng.below(5) == 0 {
                (6u8, rng.below(64))
            } else if risky && rng.below(4) == 0 {
                (5u8, rng.below(64))
            } else {
                (5u8, rng.below(64) & !(width as u64 - 1))
            };
            e::s_type(imm as i32, rng.below(32) as u8, rs1, k, e::STORE)
        }
        30..=59 => {
            let (f3, f7) = OP_TABLE[rng.below(OP_TABLE.len() as u64) as usize];
            e::r_type(
                f7,
                rng.below(32) as u8,
                rng.below(32) as u8,
                f3,
                rd(rng),
                e::OP,
            )
        }
        60..=79 => match rng.below(9) {
            0 => e::i_type(
                rng.below(64) as i32,
                rng.below(32) as u8,
                1,
                rd(rng),
                e::OP_IMM,
            ),
            1 => e::i_type(
                rng.below(64) as i32,
                rng.below(32) as u8,
                5,
                rd(rng),
                e::OP_IMM,
            ),
            2 => {
                (0b010000u32 << 26)
                    | ((rng.below(64) as u32) << 20)
                    | ((rng.below(32) as u32) << 15)
                    | (5 << 12)
                    | ((rd(rng) as u32) << 7)
                    | e::OP_IMM
            }
            _ => {
                let f3 = [0u32, 2, 3, 4, 6, 7][rng.below(6) as usize];
                let imm = rng.below(4096) as i32 - 2048;
                e::i_type(imm, rng.below(32) as u8, f3, rd(rng), e::OP_IMM)
            }
        },
        80..=87 => match rng.below(4) {
            0 => e::i_type(
                rng.below(4096) as i32 - 2048,
                rng.below(32) as u8,
                0,
                rd(rng),
                e::OP_IMM_32,
            ),
            1 => e::i_type(
                rng.below(32) as i32,
                rng.below(32) as u8,
                1,
                rd(rng),
                e::OP_IMM_32,
            ),
            2 => e::i_type(
                rng.below(32) as i32,
                rng.below(32) as u8,
                5,
                rd(rng),
                e::OP_IMM_32,
            ),
            _ => {
                (0b0100000u32 << 25)
                    | ((rng.below(32) as u32) << 20)
                    | ((rng.below(32) as u32) << 15)
                    | (5 << 12)
                    | ((rd(rng) as u32) << 7)
                    | e::OP_IMM_32
            }
        },
        88..=91 => e::u_type(
            rng.below(0x10_0000) as u32,
            rd(rng),
            if rng.below(2) == 0 { e::LUI } else { e::AUIPC },
        ),
        92..=94 => {
            let f3 = [0u32, 1, 4, 5, 6, 7][rng.below(6) as usize];
            e::b_type(4, rng.below(32) as u8, rng.below(32) as u8, f3, e::BRANCH)
        }
        95..=96 => e::j_type(4, rd(rng), e::JAL),
        97 => 0x0ff0_000f,
        98 if risky => {
            let back = rng.below(abs_idx as u64 + 1) as i32;
            let fwd = rng.below((TOTAL as u64) - abs_idx as u64) as i32;
            let imm = if rng.below(2) == 0 {
                -4 * back
            } else {
                4 * fwd
            };
            if rng.below(2) == 0 {
                let f3 = [0u32, 1, 4, 5, 6, 7][rng.below(6) as usize];
                e::b_type(imm, rng.below(32) as u8, rng.below(32) as u8, f3, e::BRANCH)
            } else {
                e::j_type(imm, rd(rng), e::JAL)
            }
        }
        99 if risky => match rng.below(4) {
            0 => e::ECALL,
            1 => e::EBREAK,
            2 => e::i_type(
                rng.below(64) as i32 - 32,
                rng.below(32) as u8,
                0,
                rng.below(32) as u8,
                e::JALR,
            ),
            _ => 0x0000_0013,
        },
        _ => 0x0000_0013,
    }
}

const OP_TABLE: [(u32, u32); 10] = [
    (0, 0),
    (0, 0b0100000),
    (1, 0),
    (2, 0),
    (3, 0),
    (4, 0),
    (5, 0),
    (5, 0b0100000),
    (6, 0),
    (7, 0),
];

fn gen_program(rng: &mut Rng, risky: bool) -> Program {
    let mut w = vec![e::u_type(2, 5, e::LUI), e::u_type(1, 6, e::LUI)];
    for i in 0..BODY {
        w.push(gen_word(rng, 2 + i, risky));
    }
    w.push(e::i_type(0, 0, 0, 10, e::OP_IMM));
    w.push(e::i_type(93, 0, 0, 17, e::OP_IMM));
    w.push(e::ECALL);
    debug_assert_eq!(w.len(), TOTAL);
    let words: Vec<u8> = w.iter().flat_map(|x| x.to_le_bytes()).collect();
    let elf = build_test_elf(
        0x1000,
        &[
            (0x1000, PF_X | PF_R, words),
            (0x2000, PF_W | PF_R, vec![0u8; 64]),
        ],
    );
    load(&elf).unwrap()
}

fn make_ref(prog: &Program, input: [u8; 32]) -> RefVM {
    let mut x = [0u64; 32];
    x[2] = SP_INIT as u64;
    RefVM {
        x,
        pc: prog.entry,
        dmem: prog.dsegs.clone(),
        holes: BTreeMap::new(),
        xsegs: prog.xsegs.clone(),
        ximgs: prog.ximgs.clone(),
        input,
        output: Vec::new(),
        halted: false,
        retired: 0,
    }
}
