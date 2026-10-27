//! mkguest — assemble the committed workload guests (RV64I ELF64) and
//! self-check them against docs/WORKLOADS.md with the real interpreter.
//!
//! Usage: mkguest <name> <out.elf>   (names: fibonacci, hot-cell-increment)
//!
//! Every guest is emitted only after, for several fixed seeds, the
//! interpreter's output matches an INDEPENDENT recomputation of the workload
//! table row (no mocked semantics anywhere).

use mvm::elf::testutil::build_test_elf;
use mvm::elf::{PF_R, PF_X};

const OP_IMM: u32 = 0x13;
const OP: u32 = 0x33;
const STORE: u32 = 0x23;
const LOAD: u32 = 0x03;
const BRANCH: u32 = 0x63;
const JAL: u32 = 0x6f;
const LUI: u32 = 0x37;
const ECALL: u32 = 0x0000_0073;

const X0: u8 = 0;
const T0: u8 = 5; // x
const T1: u8 = 6; // y / cell
const T2: u8 = 7; // loop counter n
const T3: u8 = 28; // temp
const T4: u8 = 29; // cell address
const A0: u8 = 10;
const A1: u8 = 11;
const A7: u8 = 17;

fn r(f7: u32, rs2: u8, rs1: u8, f3: u32, rd: u8, op: u32) -> u32 {
    (f7 << 25) | ((rs2 as u32) << 20) | ((rs1 as u32) << 15) | (f3 << 12) | ((rd as u32) << 7) | op
}
fn i(imm: i32, rs1: u8, f3: u32, rd: u8, op: u32) -> u32 {
    (((imm as u32) & 0xfff) << 20) | ((rs1 as u32) << 15) | (f3 << 12) | ((rd as u32) << 7) | op
}
fn s(imm: i32, rs2: u8, rs1: u8, f3: u32, op: u32) -> u32 {
    let v = imm as u32;
    ((v >> 5) << 25)
        | ((rs2 as u32) << 20)
        | ((rs1 as u32) << 15)
        | (f3 << 12)
        | ((v & 0x1f) << 7)
        | op
}
fn b(imm: i32, rs2: u8, rs1: u8, f3: u32, op: u32) -> u32 {
    let v = imm as u32;
    (((v >> 12) & 1) << 31)
        | (((v >> 5) & 0x3f) << 25)
        | ((rs2 as u32) << 20)
        | ((rs1 as u32) << 15)
        | (f3 << 12)
        | (((v >> 1) & 0xf) << 8)
        | (((v >> 11) & 1) << 7)
        | op
}
fn j(imm: i32, rd: u8, op: u32) -> u32 {
    let v = imm as u32;
    (((v >> 20) & 1) << 31)
        | (((v >> 1) & 0x3ff) << 21)
        | (((v >> 11) & 1) << 20)
        | (((v >> 12) & 0xff) << 12)
        | ((rd as u32) << 7)
        | op
}
fn u(imm20: u32, rd: u8, op: u32) -> u32 {
    (imm20 << 12) | ((rd as u32) << 7) | op
}

fn addi(imm: i32, rs1: u8, rd: u8) -> u32 {
    i(imm, rs1, 0, rd, OP_IMM)
}
fn andi(imm: i32, rs1: u8, rd: u8) -> u32 {
    i(imm, rs1, 7, rd, OP_IMM)
}

/// fibonacci: (x,y)=(b,c); repeat (x,y)=(y,x+y) exactly 16+(a&31) times;
/// emit LE64(x).
fn fibonacci() -> Vec<u32> {
    let mut w = Vec::new();
    let start = |w: &mut Vec<u32>| w.len();
    // read word a -> n = 16 + (a & 31)
    w.push(addi(2, X0, A7));
    w.push(addi(0, X0, A0));
    w.push(ECALL);
    w.push(andi(31, A0, T2));
    w.push(addi(16, T2, T2));
    // x = b, y = c
    w.push(addi(8, X0, A0));
    w.push(ECALL);
    w.push(addi(0, A0, T0));
    w.push(addi(16, X0, A0));
    w.push(ECALL);
    w.push(addi(0, A0, T1));
    let loop_at = start(&mut w);
    w.push(b(24, X0, T2, 0, BRANCH)); // beq n, x0 -> emit
    w.push(addi(0, T1, T3)); // tmp = y
    w.push(r(0, T0, T1, 0, T1, OP)); // y = y + x
    w.push(addi(0, T3, T0)); // x = tmp
    w.push(addi(-1, T2, T2)); // n -= 1
    let jal_at = start(&mut w);
    w.push(j(-((jal_at - loop_at) as i32) * 4, X0, JAL));
    let emit_at = start(&mut w);
    debug_assert_eq!(emit_at as i32 - loop_at as i32, 6);
    w.push(addi(3, X0, A7));
    w.push(addi(0, T0, A0));
    w.push(addi(8, X0, A1));
    w.push(ECALL);
    w.push(addi(93, X0, A7));
    w.push(addi(0, X0, A0));
    w.push(ECALL);
    w
}

/// hot-cell-increment: cell = b at 0x3000, increment 16+(a&31) times,
/// emit LE64(cell).
fn hot_cell() -> Vec<u32> {
    let mut w = Vec::new();
    let start = |w: &mut Vec<u32>| w.len();
    w.push(u(3, T4, LUI)); // t4 = 0x3000
    w.push(addi(2, X0, A7));
    w.push(addi(0, X0, A0));
    w.push(ECALL);
    w.push(andi(31, A0, T2));
    w.push(addi(16, T2, T2));
    w.push(addi(8, X0, A0));
    w.push(ECALL); // a0 = b
    w.push(s(0, A0, T4, 3, STORE)); // sd b, 0(t4)
    let loop_at = start(&mut w);
    w.push(b(24, X0, T2, 0, BRANCH)); // beq n, x0 -> emit
    w.push(i(0, T4, 3, A0, LOAD)); // ld a0, 0(t4)
    w.push(addi(1, A0, A0));
    w.push(s(0, A0, T4, 3, STORE)); // sd a0+1, 0(t4)
    w.push(addi(-1, T2, T2));
    let jal_at = start(&mut w);
    w.push(j(-((jal_at - loop_at) as i32) * 4, X0, JAL));
    w.push(i(0, T4, 3, A0, LOAD)); // emit: ld a0, 0(t4)
    w.push(addi(3, X0, A7));
    w.push(addi(8, X0, A1));
    w.push(ECALL);
    w.push(addi(93, X0, A7));
    w.push(addi(0, X0, A0));
    w.push(ECALL);
    w
}

fn entry(name: &str) -> u32 {
    0x1000
        + match name {
            "fibonacci" => fibonacci().len() as u32 * 4,
            "hot-cell-increment" => hot_cell().len() as u32 * 4,
            _ => 0,
        }
}

fn words_for(name: &str) -> Result<Vec<u32>, String> {
    match name {
        "fibonacci" => Ok(fibonacci()),
        "hot-cell-increment" => Ok(hot_cell()),
        other => Err(format!(
            "unknown workload {other:?} (known: fibonacci, hot-cell-increment)"
        )),
    }
}

/// Independent expected output per the WORKLOADS table (recomputed here with
/// plain arithmetic; the guest must agree through the real interpreter).
fn expected_output(name: &str, seed: &[u8; 32]) -> Option<Vec<u8>> {
    let w = |i: usize| u64::from_le_bytes(seed[i..i + 8].try_into().unwrap());
    let (a, b, c) = (w(0), w(8), w(16));
    match name {
        "fibonacci" => {
            let (mut x, mut y) = (b, c);
            for _ in 0..(16 + (a & 31)) {
                let t = y;
                y = x.wrapping_add(y);
                x = t;
            }
            Some(x.to_le_bytes().to_vec())
        }
        "hot-cell-increment" => {
            let mut cell = b;
            for _ in 0..(16 + (a & 31)) {
                cell = cell.wrapping_add(1);
            }
            Some(cell.to_le_bytes().to_vec())
        }
        _ => None,
    }
}

fn build_elf(name: &str) -> Result<Vec<u8>, String> {
    let words = words_for(name)?;
    let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    Ok(build_test_elf(0x1000, &[(0x1000, PF_X | PF_R, code)]))
}

fn xorshift(seed: u128) -> impl FnMut() -> u8 {
    let mut s = seed;
    move || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        s as u8
    }
}

/// Self-check: interpreter output equals the independent recomputation for
/// several seeds; also reject before writing if the guest does not halt
/// quickly (all committed guests halt well within 2^10 cycles).
fn selfcheck(name: &str, elf: &[u8]) -> Result<(), String> {
    let prog = mvm::elf::load(elf).map_err(|e| format!("{name}: load: {e}"))?;
    let mut next = xorshift(0x5EED_9E57 as u128);
    let mut seed = [0u8; 32];
    for case in 0..8u64 {
        for b in seed.iter_mut() {
            *b = next();
        }
        if case == 0 {
            seed = [0u8; 32]; // all-zero seed exercises n = 16
        }
        let end =
            mvm::interp::run(&prog, seed, 1 << 10).map_err(|f| format!("{name}: fault: {f}"))?;
        match end {
            mvm::interp::RunEnd::Halted { cycles, output } => {
                let want = expected_output(name, &seed)
                    .ok_or_else(|| format!("{name}: no expected output"))?;
                if output != want {
                    return Err(format!(
                        "{name}: seed {case}: output {} != expected {}",
                        output
                            .iter()
                            .map(|b| format!("{b:02x}"))
                            .collect::<String>(),
                        want.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                    ));
                }
                if cycles > 512 {
                    return Err(format!("{name}: guest used {cycles} cycles (>512)"));
                }
            }
            mvm::interp::RunEnd::NotHalted { .. } => {
                return Err(format!("{name}: guest did not halt within 1024 cycles"))
            }
        }
    }
    Ok(())
}

fn main() {
    let mut args = std::env::args().skip(1);
    let (Some(name), Some(out)) = (args.next(), args.next()) else {
        eprintln!("usage: mkguest <fibonacci|hot-cell-increment> <out.elf>");
        std::process::exit(2);
    };
    match (|| -> Result<(), String> {
        let elf = build_elf(&name)?;
        selfcheck(&name, &elf)?;
        std::fs::write(&out, &elf).map_err(|e| format!("write {out}: {e}"))?;
        println!(
            "{name}: {out} ({} B, entry {:#x}, self-checked)",
            elf.len(),
            entry(&name)
        );
        Ok(())
    })() {
        Ok(()) => {}
        Err(e) => {
            eprintln!("mkguest: {e}");
            std::process::exit(1);
        }
    }
}
