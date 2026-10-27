//! mvmbench — plain-time benchmark of the mvm interpreter on the fibonacci
//! inner loop (docs/WORKLOADS.md), release build.
//!
//! Usage: `mvmbench [iterations]` (default 10,000,000). Prints the sustained
//! retired-instruction rate. The expected output is cross-checked against an
//! independent u64 loop so the bench doubles as a smoke test.

use std::time::Instant;

use mvm::abi::INPUT_LEN;
use mvm::elf::{load, testutil::build_test_elf, testutil::enc as e, PF_R, PF_X};
use mvm::interp::{self, RunEnd};

const ZERO: u8 = 0;
const T1: u8 = 6;
const T2: u8 = 7;
const T3: u8 = 28;
const T4: u8 = 29;
const A0: u8 = 10;
const A1: u8 = 11;
const A7: u8 = 17;

fn li(rd: u8, v: u32, out: &mut Vec<u32>) {
    let lo = v & 0xfff;
    let hi = (v.wrapping_add(0x800) >> 12) & 0xfffff;
    out.push(e::u_type(hi, rd, e::LUI));
    if lo != 0 || hi == 0 {
        let imm = ((lo << 20) as i32) >> 20;
        out.push(e::i_type(imm, rd, 0, rd, e::OP_IMM));
    }
}

/// Fibonacci workload: (x,y) starts at (b,c); repeat (x,y)=(y,x+y) `n`
/// times; emit LE64(x) via ECALL 3. `n` is baked in as a constant (the real
/// workload derives n = 16 + (a & 31) from the input; the conformance suite
/// tests that form — here we only need a long inner loop).
fn fib_program(n: u32) -> Vec<u8> {
    let mut w = Vec::new();
    li(T1, n, &mut w); // t1 = n
    w.push(e::i_type(2, ZERO, 0, A7, e::OP_IMM)); // a7 = 2 (read input)
                                                  // x = b (input word 1), y = c (input word 2)
    w.push(e::i_type(8, ZERO, 0, A0, e::OP_IMM)); // a0 = 8
    w.push(e::ECALL); // a0 = b
    w.push(e::i_type(0, A0, 0, T2, e::OP_IMM)); // t2 = b
    w.push(e::i_type(16, ZERO, 0, A0, e::OP_IMM)); // a0 = 16
    w.push(e::ECALL); // a0 = c
    w.push(e::i_type(0, A0, 0, T3, e::OP_IMM)); // t3 = c
    let loop_start = w.len();
    // loop: while t1 != 0 { t4 = x + y; x = y; y = t4; t1 -= 1 }
    w.push(e::b_type(0, ZERO, T1, 0, e::BRANCH)); // beq t1, zero, done (patched)
    w.push(e::r_type(0, T3, T2, 0, T4, e::OP)); // add t4, t2, t3
    w.push(e::i_type(0, T3, 0, T2, e::OP_IMM)); // t2 = t3
    w.push(e::i_type(0, T4, 0, T3, e::OP_IMM)); // t3 = t4
    w.push(e::i_type(-1, T1, 0, T1, e::OP_IMM)); // t1 -= 1
    w.push(e::j_type(-20, ZERO, e::JAL)); // jal zero, loop
    let done = w.len() as i32;
    w[loop_start] = e::b_type((done - loop_start as i32) * 4, ZERO, T1, 0, e::BRANCH);
    // emit LE64(x)
    w.push(e::i_type(0, T2, 0, A0, e::OP_IMM));
    w.push(e::i_type(8, ZERO, 0, A1, e::OP_IMM));
    w.push(e::i_type(3, ZERO, 0, A7, e::OP_IMM));
    w.push(e::ECALL);
    w.push(e::i_type(0, ZERO, 0, A0, e::OP_IMM));
    w.push(e::i_type(93, ZERO, 0, A7, e::OP_IMM));
    w.push(e::ECALL);
    let code: Vec<u8> = w.iter().flat_map(|x| x.to_le_bytes()).collect();
    build_test_elf(0x1000, &[(0x1000, PF_X | PF_R, code)])
}

fn expected_fib(seed: &[u8; INPUT_LEN], n: u32) -> u64 {
    let word = |i: usize| {
        let mut b = [0u8; 8];
        b.copy_from_slice(&seed[i..i + 8]);
        u64::from_le_bytes(b)
    };
    let (mut x, mut y) = (word(8), word(16));
    for _ in 0..n {
        let t = x.wrapping_add(y);
        x = y;
        y = t;
    }
    x
}

fn main() {
    let n: u32 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(10_000_000);

    // Deterministic seed; (b, c) = (1, 1) so the loop is pure adds.
    let mut input = [0u8; INPUT_LEN];
    input[8..16].copy_from_slice(&1u64.to_le_bytes());
    input[16..24].copy_from_slice(&1u64.to_le_bytes());

    let elf = fib_program(n);
    let prog = load(&elf).expect("bench ELF loads");
    let want = expected_fib(&input, n);

    // Warmup (short) to touch the decode cache path.
    {
        let warm = load(&fib_program(1000)).unwrap();
        let _ = interp::run(&warm, input, u64::MAX).unwrap();
    }

    let t0 = Instant::now();
    let end = interp::run(&prog, input, u64::MAX).expect("bench run halts");
    let dt = t0.elapsed();

    match end {
        RunEnd::Halted { cycles, output } => {
            assert_eq!(output, want.to_le_bytes(), "fib result mismatch");
            let secs = dt.as_secs_f64();
            let rate = cycles as f64 / secs;
            println!(
                "fibonacci: n={n} cycles={cycles} time={secs:.4}s rate={:.1}M instr/s",
                rate / 1e6
            );
        }
        RunEnd::NotHalted { .. } => panic!("bench did not halt"),
    }
}
