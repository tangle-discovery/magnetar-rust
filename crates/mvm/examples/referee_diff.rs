//! REFEREE differential harness: hand-encoded RV64I edge vectors run against
//! the interpreter, expectations computed independently from the RISC-V
//! unprivileged spec (plus documented Magnetar director rulings: full-64-bit
//! AUIPC/JAL/JALR arithmetic, u32-wrapping effective addresses, Harvard
//! memory). Prints one PASS/FAIL line per vector; exit code 1 on any FAIL.

use mvm::elf::{self, testutil, PF_R, PF_W, PF_X};
use mvm::interp::{self, Machine};

fn enc_r(f7: u32, rs2: u8, rs1: u8, f3: u32, rd: u8, op: u32) -> u32 {
    (f7 << 25) | ((rs2 as u32) << 20) | ((rs1 as u32) << 15) | (f3 << 12) | ((rd as u32) << 7) | op
}
fn enc_i(imm: i32, rs1: u8, f3: u32, rd: u8, op: u32) -> u32 {
    (((imm as u32) & 0xfff) << 20) | ((rs1 as u32) << 15) | (f3 << 12) | ((rd as u32) << 7) | op
}
fn enc_s(imm: i32, rs2: u8, rs1: u8, f3: u32, op: u32) -> u32 {
    let i = imm as u32;
    (((i >> 5) & 0x7f) << 25)
        | ((rs2 as u32) << 20)
        | ((rs1 as u32) << 15)
        | (f3 << 12)
        | ((i & 0x1f) << 7)
        | op
}
fn enc_u(imm20: u32, rd: u8, op: u32) -> u32 {
    (imm20 << 12) | ((rd as u32) << 7) | op
}
fn enc_b(imm: i32, rs2: u8, rs1: u8, f3: u32) -> u32 {
    let i = imm as u32;
    (((i >> 12) & 1) << 31)
        | (((i >> 5) & 0x3f) << 25)
        | ((rs2 as u32) << 20)
        | ((rs1 as u32) << 15)
        | (f3 << 12)
        | (((i >> 1) & 0xf) << 8)
        | (((i >> 11) & 1) << 7)
        | 0x63
}
fn enc_j(imm: i32, rd: u8) -> u32 {
    let i = imm as u32;
    (((i >> 20) & 1) << 31)
        | (((i >> 1) & 0x3ff) << 21)
        | (((i >> 11) & 1) << 20)
        | (((i >> 12) & 0xff) << 12)
        | ((rd as u32) << 7)
        | 0x6f
}

const OP_IMM: u32 = 0x13;
const OP: u32 = 0x33;
const OP_IMM32: u32 = 0x1b;
const OP32: u32 = 0x3b;
const LOAD: u32 = 0x03;
const STORE: u32 = 0x23;
const LUI: u32 = 0x37;
const AUIPC: u32 = 0x17;
const JALR_OP: u32 = 0x67;
const SYS: u32 = 0x73;
const ECALL: u32 = 0x73;

struct Ctx {
    input: [u8; 32],
}

fn machine_with(word: u32, regs: &[(u8, u64)], data: Option<(u32, Vec<u8>)>, c: &Ctx) -> Machine {
    let entry = 0x1000u32;
    let mut segs = vec![(entry, PF_X | PF_R, word.to_le_bytes().to_vec())];
    if let Some((addr, bytes)) = data {
        segs.push((addr, PF_R | PF_W, bytes));
    }
    let elf_bytes = testutil::build_test_elf(entry, &segs);
    let prog = elf::load(&elf_bytes).expect("synthetic elf");
    let mut m = Machine::new(&prog, c.input);
    for &(r, v) in regs {
        m.x[r as usize] = v;
    }
    m
}

fn expect_reg(name: &str, word: u32, regs: &[(u8, u64)], rd: u8, want: u64, c: &Ctx) -> bool {
    let mut m = machine_with(word, regs, None, c);
    let res = interp::run_machine(&mut m, 1);
    match res {
        Ok(_) if m.x[rd as usize] == want => {
            println!("PASS {name}: x{rd} = {want:#018x}");
            true
        }
        Ok(_) => {
            println!("FAIL {name}: x{rd} = {:#018x}, want {want:#018x}", m.x[rd as usize]);
            false
        }
        Err(f) => {
            println!("FAIL {name}: unexpected fault {f:?}");
            false
        }
    }
}

fn expect_pc(name: &str, word: u32, regs: &[(u8, u64)], want_pc: u32, c: &Ctx) -> bool {
    let mut m = machine_with(word, regs, None, c);
    let res = interp::run_machine(&mut m, 1);
    match res {
        Ok(_) if m.pc == want_pc && m.retired == 1 => {
            println!("PASS {name}: pc -> {want_pc:#x}");
            true
        }
        Ok(_) => {
            println!("FAIL {name}: pc = {:#x} retired {}", m.pc, m.retired);
            false
        }
        Err(f) => {
            println!("FAIL {name}: unexpected fault {f:?}");
            false
        }
    }
}

fn expect_fault(name: &str, word: u32, regs: &[(u8, u64)], want_frag: &str, c: &Ctx) -> bool {
    let mut m = machine_with(word, regs, None, c);
    let res = interp::run_machine(&mut m, 1);
    match res {
        Err(f) if format!("{f:?}").contains(want_frag) => {
            println!("PASS {name}: fault {want_frag}");
            true
        }
        Err(f) => {
            println!("FAIL {name}: fault {f:?}, want fragment {want_frag}");
            false
        }
        Ok(_) => {
            println!("FAIL {name}: no fault (want {want_frag})");
            false
        }
    }
}

fn expect_load(name: &str, word: u32, regs: &[(u8, u64)], data: (u32, Vec<u8>), rd: u8, want: u64, c: &Ctx) -> bool {
    let entry = 0x1000u32;
    let segs = vec![
        (entry, PF_X | PF_R, word.to_le_bytes().to_vec()),
        (data.0, PF_R | PF_W, data.1),
    ];
    let elf_bytes = testutil::build_test_elf(entry, &segs);
    let prog = elf::load(&elf_bytes).expect("synthetic elf");
    let mut m = Machine::new(&prog, c.input);
    for &(r, v) in regs {
        m.x[r as usize] = v;
    }
    match interp::run_machine(&mut m, 1) {
        Ok(_) if m.x[rd as usize] == want => {
            println!("PASS {name}: x{rd} = {want:#018x}");
            true
        }
        Ok(_) => {
            println!("FAIL {name}: x{rd} = {:#018x}, want {want:#018x}", m.x[rd as usize]);
            false
        }
        Err(f) => {
            println!("FAIL {name}: unexpected fault {f:?}");
            false
        }
    }
}

fn main() {
    let c = Ctx { input: {
        let mut i = [0u8; 32];
        for (j, b) in i.iter_mut().enumerate() {
            *b = (0xA0 + j) as u8; // 0xa0..0xbf
        }
        i
    }};
    let mut ok = true;

    // 1. AUIPC imm 0x80000 at pc 0x1000: sext(0x80000<<12) = 0xffffffff80000000.
    ok &= expect_reg(
        "auipc-neg-imm",
        enc_u(0x80000, 1, AUIPC),
        &[],
        1,
        0xffff_ffff_8000_1000u64,
        &c,
    );
    // 2. AUIPC high carry: pc 0xfffffff0 + imm 0x7ffff -> 0x1_7fff_ef0 (full 64-bit, no truncation).
    {
        let segs = vec![(0xffff_fff0u32, PF_X | PF_R, enc_u(0x7ffff, 1, AUIPC).to_le_bytes().to_vec())];
        let prog = elf::load(&testutil::build_test_elf(0xffff_fff0, &segs)).unwrap();
        let mut m = Machine::new(&prog, c.input);
        match interp::run_machine(&mut m, 1) {
            Ok(_) if m.x[1] == 0x1_7fff_eff0u64 => println!("PASS auipc-carry: x1 = 0x17fffeff0"),
            r => { println!("FAIL auipc-carry: {r:?} x1={:#018x}", m.x[1]); ok = false; }
        }
    }
    // 3. LUI 0x80000 -> sign-extended.
    ok &= expect_reg("lui-neg", enc_u(0x80000, 1, LUI), &[], 1, 0xffff_ffff_8000_0000u64, &c);
    // 4. W-form REGISTER shift uses rs2[4:0]: sllw x1, x2, x3 with x3=37 (0b100101) -> shamt 5.
    ok &= expect_reg(
        "sllw-shamt-lo5",
        enc_r(0, 3, 2, 1, 1, OP32),
        &[(2, 0xffff_ffff_ffff_ffff), (3, 37)],
        1,
        0xffff_ffff_ffff_ffe0u64, // (u32)-1 << 5, sext
        &c,
    );
    // 5. 64-bit REGISTER shift uses rs2[5:0]: sll x1, x2, x3 with x3=37 -> shamt 37.
    ok &= expect_reg(
        "sll-shamt-6bit",
        enc_r(0, 3, 2, 1, 1, OP),
        &[(2, 1), (3, 37)],
        1,
        1u64 << 37,
        &c,
    );
    // 6. srlw with x3=33 -> shamt 1 on the u32 view.
    ok &= expect_reg(
        "srlw-shamt-lo5",
        enc_r(0, 3, 2, 5, 1, OP32),
        &[(2, 0x0000_0000_8000_0000), (3, 33)],
        1,
        0x4000_0000u64,
        &c,
    );
    // 7. sraw sign fill: x2 = 0x8000000000000000, x3 = 63 -> all ones.
    ok &= expect_reg(
        "sra-63",
        enc_r(0x20, 3, 2, 5, 1, OP),
        &[(2, 0x8000_0000_0000_0000), (3, 63)],
        1,
        0xffff_ffff_ffff_ffffu64,
        &c,
    );
    // 8. sraiw: -1 >> 4 -> -1.
    ok &= expect_reg(
        "sraiw-neg",
        enc_i(0x410, 2, 5, 1, OP_IMM32), // funct6=010000, shamt=0x10 encoded in imm
        &[(2, 0xffff_ffff_ffff_ffff)],
        1,
        0xffff_ffff_ffff_ffffu64,
        &c,
    );
    // 9. SRAI shamt 63.
    ok &= expect_reg(
        "srai-63",
        enc_i((0x20 << 5) | 63, 2, 5, 1, OP_IMM),
        &[(2, 0x8000_0000_0000_0000)],
        1,
        0xffff_ffff_ffff_ffffu64,
        &c,
    );
    // 10. srli shamt 63 -> 1.
    ok &= expect_reg(
        "srli-63",
        enc_i(63, 2, 5, 1, OP_IMM),
        &[(2, 0x8000_0000_0000_0000)],
        1,
        1,
        &c,
    );
    // 11. slli x1, x0, 0 -> 0 (shamt 0 legal).
    ok &= expect_reg("slli-0", enc_i(0, 2, 1, 1, OP_IMM), &[(2, 0x1234)], 1, 0x1234, &c);
    // 12. W-imm shift with shamt bit 6 set is REJECTED at decode.
    ok &= expect_fault(
        "slliw-bit6-rejected",
        enc_i(0x420, 2, 1, 1, OP_IMM32),
        &[],
        "DecodeInvalid",
        &c,
    );
    // 13. JALR rs1==rd: read target before writing link.
    //     jalr x1, x1, 8; x1 = 0x2000 -> pc 0x2008, x1 = 0x1004.
    {
        let entry = 0x1000u32;
        let segs = vec![
            (entry, PF_X | PF_R, enc_i(8, 1, 0, 1, JALR_OP).to_le_bytes().to_vec()),
            (0x2008, PF_X | PF_R, ECALL.to_le_bytes().to_vec()),
        ];
        let prog = elf::load(&testutil::build_test_elf(entry, &segs)).unwrap();
        let mut m = Machine::new(&prog, c.input);
        m.x[1] = 0x2000;
        match interp::run_machine(&mut m, 1) {
            Ok(_) if m.pc == 0x2008 && m.x[1] == 0x1004 && m.retired == 1 => {
                println!("PASS jalr-rs1-rd: pc -> 0x2008, x1 = 0x1004");
            }
            r => {
                println!("FAIL jalr-rs1-rd: {r:?} pc={:#x} x1={:#x}", m.pc, m.x[1]);
                ok = false;
            }
        }
    }
    // 14. JALR odd target & !1: x1 = 0x2001 -> 0x2000.
    {
        let segs = vec![
            (0x1000, PF_X | PF_R, enc_i(0, 1, 0, 0, JALR_OP).to_le_bytes().to_vec()),
            (0x2000, PF_X | PF_R, ECALL.to_le_bytes().to_vec()),
        ];
        let prog = elf::load(&testutil::build_test_elf(0x1000, &segs)).unwrap();
        let mut m = Machine::new(&prog, c.input);
        m.x[1] = 0x2001;
        match interp::run_machine(&mut m, 1) {
            Ok(_) if m.pc == 0x2000 => println!("PASS jalr-odd-target: pc -> 0x2000"),
            r => {
                println!("FAIL jalr-odd-target: {r:?} pc={:#x}", m.pc);
                ok = false;
            }
        }
    }
    // 15. JAL backward negative offset from low pc faults (outside imem).
    ok &= expect_fault("jal-negative-oob", enc_j(-0x2000, 0), &[], "FetchOutsideImem", &c);
    // 16. Load alignment: lh at odd address.
    ok &= expect_fault(
        "lh-misaligned",
        enc_i(1, 1, 1, 2, LOAD),
        &[(1, 0x3000)],
        "LoadMisaligned",
        &c,
    );
    ok &= expect_fault(
        "lw-misaligned",
        enc_i(2, 1, 2, 2, LOAD),
        &[(1, 0x3000)],
        "LoadMisaligned",
        &c,
    );
    ok &= expect_fault(
        "ld-misaligned",
        enc_i(4, 1, 3, 2, LOAD),
        &[(1, 0x3000)],
        "LoadMisaligned",
        &c,
    );
    // 17. Sign/zero extension: data 0x80 0x80 ... at 0x3000.
    let d8 = (0x3000u32, vec![0x80u8; 16]);
    ok &= expect_load("lb-sext", enc_i(0, 1, 0, 2, LOAD), &[(1, 0x3000)], d8.clone(), 2, 0xffff_ffff_ffff_ff80u64, &c);
    ok &= expect_load("lbu-zext", enc_i(0, 1, 4, 2, LOAD), &[(1, 0x3000)], d8.clone(), 2, 0x80, &c);
    ok &= expect_load("lh-sext", enc_i(0, 1, 1, 2, LOAD), &[(1, 0x3000)], d8.clone(), 2, 0xffff_ffff_ffff_8080u64, &c);
    ok &= expect_load("lhu-zext", enc_i(0, 1, 5, 2, LOAD), &[(1, 0x3000)], d8.clone(), 2, 0x8080, &c);
    ok &= expect_load("lw-sext", enc_i(0, 1, 2, 2, LOAD), &[(1, 0x3000)], d8.clone(), 2, 0xffff_ffff_8080_8080u64, &c);
    ok &= expect_load("lwu-zext", enc_i(0, 1, 6, 2, LOAD), &[(1, 0x3000)], d8.clone(), 2, 0x8080_8080u64, &c);
    ok &= expect_load("ld-full", enc_i(0, 1, 3, 2, LOAD), &[(1, 0x3000)], d8.clone(), 2, 0x8080_8080_8080_8080u64, &c);
    // 18. LB at odd address is FINE (width 1).
    ok &= expect_load("lb-unaligned-ok", enc_i(3, 1, 0, 2, LOAD), &[(1, 0x3000)], d8.clone(), 2, 0xffff_ffff_ffff_ff80u64, &c);
    // 19. Effective address wraps mod 2^32: rs1 = 0xffffffff, imm = 3 -> 0x2.
    // (0xffffffff + 3) mod 2^32 = 2 -> not in any dseg -> zero fill -> 0.
    ok &= expect_load("ea-wrap-u32-zero", enc_i(3, 1, 4, 2, LOAD), &[(1, 0xffff_ffff)], d8.clone(), 2, 0, &c);
    // 20. Store into PF_X faults (any byte intersecting).
    ok &= expect_fault(
        "store-to-imem",
        enc_s(0, 2, 1, 2, STORE),
        &[(1, 0x1000), (2, 0xdeadbeef)],
        "StoreToImem",
        &c,
    );
    // 21. Store straddling INTO an X segment: X = [0x1004, 0x1008), sd at 0x1000.
    {
        let segs = vec![
            (0x1004u32, PF_X | PF_R, enc_s(0, 2, 1, 3, STORE).to_le_bytes().to_vec()),
            (0x8000u32, PF_R | PF_W, vec![0u8; 8]),
        ];
        let prog = elf::load(&testutil::build_test_elf(0x1004, &segs)).unwrap();
        let mut m = Machine::new(&prog, c.input);
        m.x[1] = 0x1000;
        m.x[2] = 0xdead_beef;
        match interp::run_machine(&mut m, 1) {
            Err(f) if format!("{f:?}").contains("StoreToImem") => println!("PASS store-straddle-imem"),
            r => { println!("FAIL store-straddle-imem: {r:?}"); ok = false; }
        }
    }
    // 22. Store misalignment checked BEFORE imem: sh at odd addr inside imem -> StoreMisaligned.
    ok &= expect_fault(
        "sh-misaligned-in-imem",
        enc_s(1, 2, 1, 1, STORE),
        &[(1, 0x1000), (2, 0xdeadbeef)],
        "StoreMisaligned",
        &c,
    );
    // 23. x0 write discard: addi x0, x1, 5.
    ok &= expect_reg("x0-discard", enc_i(5, 1, 0, 0, OP_IMM), &[(1, 7)], 0, 0, &c);
    // 24. sltiu with imm -1 (0xffffffff sign-extended unsigned max).
    ok &= expect_reg(
        "sltiu-neg1",
        enc_i(-1, 1, 3, 2, OP_IMM),
        &[(1, 0xffff_ffff_ffff_fffe)],
        2,
        1,
        &c,
    );
    // 25. addiw sign-extension: 0x7fffffff + 1 -> 0xffffffff80000000.
    ok &= expect_reg(
        "addiw-sext",
        enc_i(1, 1, 0, 2, OP_IMM32),
        &[(1, 0x7fff_ffff)],
        2,
        0xffff_ffff_8000_0000u64,
        &c,
    );
    // 26. sp init 0xfffff000 at entry.
    {
        let prog = elf::load(&testutil::build_test_elf(
            0x1000,
            &[(0x1000, PF_X | PF_R, ECALL.to_le_bytes().to_vec())],
        ))
        .unwrap();
        let m = Machine::new(&prog, c.input);
        if m.x[2] == 0xffff_f000 {
            println!("PASS sp-init: x2 = 0xfffff000");
        } else {
            println!("FAIL sp-init: x2 = {:#x}", m.x[2]);
            ok = false;
        }
    }
    // 27. ECALL 2 zero-pad edges: input bytes 0xa0.. (off 24 -> 8 bytes 0xb8..0xbf; off 28 -> 4 bytes + 4 zero; off 31 -> 1 byte + 7 zero; off 32 -> 0).
    {
        let checks: Vec<(u64, u64, &str)> = vec![
            (24, 0xbfbe_bdbc_bbba_b9b8u64, "ecall2-off24"),
            (28, 0x0000_0000_bfbe_bdbcu64, "ecall2-off28"),
            (31, 0x0000_0000_0000_00bfu64, "ecall2-off31"),
            (32, 0, "ecall2-off32"),
            (0xffff_ffff, 0, "ecall2-off-huge"),
        ];
        for (off, want, name) in checks {
            let mut m = machine_with(
                ECALL,
                &[(17, 2), (10, off)],
                None,
                &c,
            );
            // a7=2, a0=off: ecall encodes as I-type imm=0 f3=0 rd=0
            match interp::run_machine(&mut m, 1) {
                Ok(_) if m.x[10] == want => println!("PASS {name}: a0 = {want:#018x}"),
                r => {
                    println!("FAIL {name}: {r:?} a0={:#018x} want {want:#018x}", m.x[10]);
                    ok = false;
                }
            }
        }
    }
    // 28. ECALL 3 length edges: a1=0 fault, a1=9 fault, a1=1 and a1=8 append.
    ok &= expect_fault("ecall3-len0", ECALL, &[(17, 3), (10, 0x1122334455667788), (11, 0)], "EcallBadLen", &c);
    ok &= expect_fault("ecall3-len9", ECALL, &[(17, 3), (10, 1), (11, 9)], "EcallBadLen", &c);
    {
        let mut m = machine_with(ECALL, &[(17, 3), (10, 0x1122334455667788), (11, 8)], None, &c);
        match interp::run_machine(&mut m, 1) {
            Ok(_) if m.output == vec![0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11] => {
                println!("PASS ecall3-len8-le");
            }
            r => {
                println!("FAIL ecall3-len8-le: {r:?} out={:?}", m.output);
                ok = false;
            }
        }
        let mut m = machine_with(ECALL, &[(17, 3), (10, 0xff), (11, 1)], None, &c);
        match interp::run_machine(&mut m, 1) {
            Ok(_) if m.output == vec![0xff] => println!("PASS ecall3-len1-le"),
            r => {
                println!("FAIL ecall3-len1-le: {r:?} out={:?}", m.output);
                ok = false;
            }
        }
    }
    // 29. ECALL a7 unknown (4, 92, 94, 0) faults.
    for a7 in [0u64, 4, 92, 94, 0xffff] {
        ok &= expect_fault(
            &format!("ecall-a7-{a7}"),
            ECALL,
            &[(17, a7)],
            "EcallInvalidA7",
            &c,
        );
    }
    // 30. ECALL 93 with a0 != 0 faults ExitNonzero; a0 == 0 halts.
    ok &= expect_fault("ecall93-nonzero", ECALL, &[(17, 93), (10, 1)], "ExitNonzero", &c);
    {
        let mut m = machine_with(ECALL, &[(17, 93), (10, 0)], None, &c);
        match interp::run_machine(&mut m, 1) {
            Ok(_) if m.halted => println!("PASS ecall93-halt"),
            r => {
                println!("FAIL ecall93-halt: {r:?}");
                ok = false;
            }
        }
    }
    // 31. Branch taken backward out of the X segment: retires, then the next
    // fetch faults (commit_target validates range/alignment only).
    {
        let mut m = machine_with(enc_b(-8, 0, 1, 4), &[(1, 1)], None, &c);
        match interp::run_machine(&mut m, 2) {
            Err(f) if format!("{f:?}").contains("FetchOutsideImem") && m.retired == 1 => {
                println!("PASS blt-negative-oob")
            }
            r => { println!("FAIL blt-negative-oob: {r:?} retired={}", m.retired); ok = false; }
        }
    }
    // 32. pc = 0xfffffffc fallthrough faults.
    {
        let segs = vec![(0xffff_fffc, PF_X | PF_R, enc_i(1, 0, 0, 1, OP_IMM).to_le_bytes().to_vec())];
        let prog = elf::load(&testutil::build_test_elf(0xffff_fffc, &segs)).unwrap();
        let mut m = Machine::new(&prog, c.input);
        match interp::run_machine(&mut m, 1) {
            Err(f) if format!("{f:?}").contains("FetchOutsideImem") => {
                println!("PASS pc-overflow-fallthrough");
            }
            r => {
                println!("FAIL pc-overflow-fallthrough: {r:?}");
                ok = false;
            }
        }
    }
    // 33. Loads never see IMEM (Harvard): ld at X-range address reads zero-fill.
    ok &= expect_load(
        "load-imem-reads-zero",
        enc_i(0, 1, 3, 2, LOAD),
        &[(1, 0x1000)],
        (0x8000, vec![0u8; 8]),
        2,
        0,
        &c,
    );

    println!("{}", if ok { "ALL PASS" } else { "FAILURES PRESENT" });
    std::process::exit(if ok { 0 } else { 1 });
}
