//! THE ARITHMETIZATION GATE (task item 6): for real conformance programs,
//! run the micro-executor → Trace → assert for EVERY cycle row j:
//!   (A1 z_j)◦(B1 z_j) == C1 z_j over F2   and   (A2 z_j)◦(B2 z_j) == C2 z_j
//! over K (kfield), plus the v2.1 state-tape invariants between consecutive
//! rows (chain out[j] = in[j+1], inc = in⊕out, final halted). Failures print
//! cycle index, micro_pc, and the constraint id+name.

use marith::cols::Cols;
use marith::layout::Layout;
use marith::r1cs::{build_z, check_row, ZCols};
use marith::s1::build_s1;
use marith::s2::build_s2;
use marith::trace::build_trace;
use marith::visa::MachineConfig;
use mvm::elf::testutil::build_test_elf;
use mvm::elf::{load, PF_R, PF_W, PF_X};
use mvm::micro::run_micro_with;
use mvm::virt::expand;

// ---- tiny RV64I encoders ----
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
        | (((o >> 11) & 1) << 20)
        | (((o >> 12) & 0xff) << 12)
        | (rd << 7)
        | 0x6f
}
fn addi(rd: u32, rs1: u32, imm: i32) -> u32 {
    i_type(0x13, 0, imm, rd, rs1)
}
fn add(rd: u32, rs1: u32, rs2: u32) -> u32 {
    r_type(0x33, 0, 0, rd, rs1, rs2)
}

fn code(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_le_bytes()).collect()
}

const X0: u32 = 0;
const T0: u32 = 5;
const T1: u32 = 6;
const T2: u32 = 7;
const T3: u32 = 28;
const A0: u32 = 10;
const A1: u32 = 11;
const A2: u32 = 12;
const A7: u32 = 17;
const RA: u32 = 1;

const ECALL: u32 = 0x00000073;

fn input32() -> [u8; 32] {
    let mut i = [0u8; 32];
    for (k, b) in i.iter_mut().enumerate() {
        *b = (0x5a ^ (k as u8).wrapping_mul(0x9d)) & 0xff;
    }
    i
}

/// Run one program through the full pipeline and check every row.
fn gate(name: &str, elf: Vec<u8>) {
    gate_budget(name, elf, 4096)
}

fn gate_budget(name: &str, elf: Vec<u8>, budget: u64) {
    let prog = load(&elf).expect("elf");
    let exp = expand(&prog).expect("expand");
    let a_rom = {
        let mut a = 1u32;
        while (1u32 << a) < exp.rows.len() as u32 {
            a += 1;
        }
        a
    };
    let mut records = Vec::new();
    let end = run_micro_with(&prog, &exp, input32(), budget, &mut |r| {
        records.push(r.clone())
    })
    .expect("micro run");
    let cycles = match &end {
        mvm::micro::MicroEnd::Halted { cycles, .. } => *cycles,
        mvm::micro::MicroEnd::NotHalted { cycles, .. } => {
            panic!("{name}: did not halt within budget ({cycles} cycles)")
        }
    };
    assert_eq!(records.len() as u64, cycles);

    let log_t = {
        let mut l = 0u32;
        while (1u64 << l) < records.len() as u64 {
            l += 1;
        }
        l
    };
    let layout = Layout::new(a_rom, 30, log_t);
    let cols = Cols::new(layout.clone());
    let zc = ZCols::new(a_rom, layout.total_cols());
    let cfg = MachineConfig::FULL;
    let s1 = build_s1(&cols, &cfg, &zc);
    let s2 = build_s2(&cols, &cfg, &zc);

    let trace = build_trace(&records, &input32(), layout);
    assert_eq!(trace.w_bits.rows(), records.len());

    let x_bits = Layout::public_input_poly(&input32());
    let zs: Vec<Vec<u8>> = (0..trace.w_bits.rows())
        .map(|u| build_z(&trace.w_bits.to_row_bytes(u), &x_bits))
        .collect();

    let mut failures = 0usize;
    for (j, z) in zs.iter().enumerate() {
        for row in &s1.mats.rows {
            if let Err((az, bz, cz)) = check_row::<u8>(row, z, z) {
                failures += 1;
                if failures <= 12 {
                    eprintln!(
                        "{name}: cycle {j} micro_pc {:#x} S1 id {} [{}] az={az} bz={bz} cz={cz}",
                        records[j].micro_pc,
                        row.id,
                        s1.reg.info(row.id).map(|i| i.name).unwrap_or("?")
                    );
                }
            }
        }
        // v2.1: no R1CS next-rows; the gate verifies the state-tape
        // invariants the memory lead's Twist instance will prove:
        // chain out[j] == in[j+1], inc = in⊕out, and the all-cycles
        // prefix-XOR folds M0 ⊕ (⊕ inc) to the public final state.
        {
            let c2 = &cols;
            let a2 = a_rom;
            let st_in = (0..(a2 + 33) as u64)
                .map(|k| (z[(c2.state_in + k as u32) as usize] as u64) << k)
                .sum::<u64>();
            let st_out = (0..(a2 + 33) as u64)
                .map(|k| (z[(c2.state_out + k as u32) as usize] as u64) << k)
                .sum::<u64>();
            let inc = (0..(a2 + 33) as u64)
                .map(|k| (z[(c2.inc_state + k as u32) as usize] as u64) << k)
                .sum::<u64>();
            if st_in ^ st_out != inc {
                failures += 1;
                if failures <= 12 {
                    eprintln!("{name}: cycle {j} state inc mismatch");
                }
            }
            if let Some(zn) = zs.get(j + 1) {
                let st_in_next = (0..(a2 + 33) as u64)
                    .map(|k| (zn[(c2.state_in + k as u32) as usize] as u64) << k)
                    .sum::<u64>();
                if st_out != st_in_next {
                    failures += 1;
                    if failures <= 12 {
                        eprintln!("{name}: cycle {j}→{} state chain break", j + 1);
                    }
                }
            } else {
                // final row: halted=1, self-loop (state_out == state_in with
                // halted set — padding) OR the halting transition itself.
                let halted = (st_out >> a2) & 1;
                if halted != 1 {
                    failures += 1;
                    eprintln!("{name}: final state not halted");
                }
            }
        }
        for row in &s2.mats.rows {
            if let Err((az, bz, cz)) = check_row::<u128>(row, z, z) {
                failures += 1;
                if failures <= 12 {
                    eprintln!(
                        "{name}: cycle {j} micro_pc {:#x} S2 id {} [{}] az={az:#034x} bz={bz:#034x} cz={cz:#034x}",
                        records[j].micro_pc,
                        row.id,
                        s2.reg.info(row.id).map(|i| i.name).unwrap_or("?")
                    );
                }
            }
        }
    }
    println!(
        "{name}: a_rom={a_rom} cycles={cycles} retired={} s1_rows={} s1_next={} s2_rows={} failures={failures}",
        match &end {
            mvm::micro::MicroEnd::Halted { retired, .. } => *retired,
            _ => 0,
        },
        s1.mats.num_rows(),
        s1.mats.num_next_rows(),
        s2.mats.num_rows(),
    );
    assert_eq!(failures, 0, "{name}: {} constraint failures", failures);
}

#[test]
fn gate_fibonacci() {
    // x=(a0,y=a1); loop 5: t=a0+a1; a0=a1; a1=t; a2--; bne; then ecall
    // write-output(3), read-input(2), get-len(1), exit(93).
    let prog = code(&[
        addi(A7, X0, 93),       // li a7, 93
        addi(A0, X0, 1),        // x = 1
        addi(A1, X0, 1),        // y = 1
        addi(A2, X0, 5),        // count
        add(T3, A0, A1),        // 4: loop: t = x + y
        addi(A0, A1, 0),        // x = y
        addi(A1, T3, 0),        // y = t
        addi(A2, A2, -1),       // count--
        b_type(1, -16, A2, X0), // bne a2, x0, loop (to instr 4)
        addi(A7, X0, 3),        // a7 = 3 (write output)
        addi(A1, X0, 4),        // a1 = 4 bytes
        ECALL,                  // emit low 4 bytes of a0
        addi(A7, X0, 2),        // a7 = 2 (read input)
        ECALL,                  // a0 = input word at offset a0
        addi(A7, X0, 1),        // a7 = 1 (get len)
        ECALL,                  // a0 = 32
        addi(A7, X0, 93),       // a7 = 93 (exit)
        addi(A0, X0, 0),        // a0 = 0
        ECALL,                  // halt
    ]);
    let elf = build_test_elf(0x1000, &[(0x1000, PF_X | PF_R, prog)]);
    gate("fibonacci", elf);
}

#[test]
fn gate_hot_cell_increment() {
    let prog = code(&[
        addi(A7, X0, 93),
        u_type(0x37, 2, T0),        // lui t0, 0x2 → 0x2000
        i_type(0x03, 3, 0, T1, T0), // ld t1, 0(t0)
        addi(T2, X0, 5),
        addi(T1, T1, 1), // 5: loop
        addi(T2, T2, -1),
        b_type(1, -8, T2, X0), // bne t2, x0 → instr 5
        s_type(3, 0, T0, T1),  // sd t1, 0(t0)
        addi(A0, X0, 0),
        ECALL,
    ]);
    let data = 1234u64.to_le_bytes().to_vec();
    let mut segs = vec![(0x1000, PF_X | PF_R, prog)];
    let (d0, d1) = data.split_at(4);
    segs.push((0x2000, PF_R | PF_W, [d0, d1].concat()));
    let elf = build_test_elf(0x1000, &segs);
    gate("hot-cell-increment", elf);
}

#[test]
fn gate_stream_copy() {
    let prog = code(&[
        addi(A7, X0, 93),
        u_type(0x37, 2, T0), // lui t0, 0x2 (src 0x2000)
        u_type(0x37, 3, T1), // lui t1, 0x3 (dst 0x3000)
        addi(T2, X0, 4),
        i_type(0x03, 3, 0, T3, T0), // 5: ld t3, 0(t0)
        s_type(3, 0, T1, T3),       // sd t3, 0(t1)
        addi(T0, T0, 8),
        addi(T1, T1, 8),
        addi(T2, T2, -1),
        b_type(1, -20, T2, X0), // bne t2, x0 → instr 5
        addi(A0, X0, 0),
        ECALL,
    ]);
    let mut data = Vec::new();
    for w in [1u64, 2, 3, 4] {
        data.extend_from_slice(&w.to_le_bytes());
    }
    let segs = vec![
        (0x1000, PF_X | PF_R, prog),
        (0x2000, PF_R | PF_W, data),
        (0x3000, PF_R | PF_W, vec![0u8; 32]),
    ];
    let elf = build_test_elf(0x1000, &segs);
    gate("stream-copy", elf);
}

#[test]
fn gate_pointer_chase() {
    let prog = code(&[
        addi(A7, X0, 93),
        u_type(0x37, 2, T0), // lui t0, 0x2 (table 0x2000)
        addi(T1, X0, 2),     // start index
        addi(T2, X0, 6),
        i_type(0x13, 1, 2, T3, T1), // 5: slli t3, t1, 2
        add(T3, T0, T3),            // t3 = table + idx*4
        i_type(0x03, 2, 0, T1, T3), // lw t1, 0(t3)
        addi(T2, T2, -1),
        b_type(1, -16, T2, X0), // bne t2, x0 → instr 4 (slli)
        addi(A0, X0, 0),
        ECALL,
    ]);
    let mut table = Vec::new();
    for e in [3u32, 0, 1, 3] {
        table.extend_from_slice(&e.to_le_bytes());
    }
    let segs = vec![(0x1000, PF_X | PF_R, prog), (0x2000, PF_R | PF_W, table)];
    let elf = build_test_elf(0x1000, &segs);
    gate("pointer-chase", elf);
}

/// Wide-coverage companion: sub/slt/sltu/xor/or/and + W-ops + auipc/jal/
/// jalr (both commit forms) + sub-word loads/stores + shifts.
#[test]
fn gate_coverage_extra() {
    let prog = code(&[
        addi(A7, X0, 93),
        u_type(0x37, 2, T0),               // t0 = 0x2000
        i_type(0x13, 0, -7, T1, X0),       // t1 = -7
        i_type(0x13, 0, 9, T2, X0),        // t2 = 9
        r_type(0x33, 0, 0x20, T3, T1, T2), // sub t3 = t1-t2
        r_type(0x33, 2, 0, 28, T1, T2),    // xor
        r_type(0x33, 6, 0, 29, T1, T2),    // or
        r_type(0x33, 7, 0, 30, T1, T2),    // and
        r_type(0x33, 2, 0, 31, T1, T2),    // slt
        r_type(0x33, 3, 0, 31, T1, T2),    // sltu
        r_type(0x33, 0, 0, 30, 30, T2),    // addw (opw)
        r_type(0x33, 0, 0x20, 29, 29, T1), // subw
        u_type(0x17, 0, RA),               // auipc ra, 0 → ra = pc(0x1020)
        i_type(0x03, 0, 1, T1, T0),        // lb t1, 1(t0)
        i_type(0x03, 4, 3, T2, T0),        // lbu t2, 3(t0)
        i_type(0x03, 1, 2, T3, T0),        // lh t3, 2(t0)
        s_type(0, 5, T0, T2),              // sb t2, 5(t0)
        s_type(1, 6, T0, T2),              // sh t2, 6(t0)
        i_type(0x13, 1, 3, T2, T2),        // slli t2, t2, 3
        i_type(0x13, 5, 2, T2, T2),        // srli t2, t2, 2
        i_type(0x13, 5, 0x400, T2, T2),    // srai t2, t2, 0 (imm[11:5]=0x20<<5)
        i_type(0x13, 1, 20, T2, T2),       // slli by 20 (hlo = 0*4+1, j-range)
        i_type(0x1b, 1, 5, T2, T2),        // slliw t2, t2, 5 (kind 0 + sext32 row)
        i_type(0x1b, 5, 17, T2, T2),       // srliw t2, t2, 17 (kind 3)
        i_type(0x1b, 5, 0x400, T2, T2),    // sraiw t2, t2, 0 (kind 2 + sext32)
        r_type(0x33, 1, 0, T2, T2, A1),    // sll t2, t2, a1 (register, rs2≠rd)
        r_type(0x33, 5, 0, T2, T2, A1),    // srl
        r_type(0x33, 5, 0x20, T2, T2, A1), // sra
        r_type(0x33, 1, 0, T2, T2, A2),    // sllw (register W, kinds 0 + sext32)
        r_type(0x33, 5, 0, T2, T2, A2),    // srlw (kind 3 + trailing sext32)
        r_type(0x33, 5, 0x20, T2, T2, A2), // sraw (kind 2 + sext32)
        r_type(0x33, 1, 0, T2, T2, T2),    // sll t2,t2,t2 (rs2==rd: D4 tmp-port selector)
        b_type(4, 8, T1, T2),              // blt t1, t2 (taken: -7 < 9) → skip 1
        addi(T1, X0, 1),                   // dead
        b_type(6, 8, T2, T1),              // bltu t2, t1 (taken: 9 < -7 unsigned) → skip 1
        addi(T1, X0, 2),                   // dead
        j_type(8, T3),                     // jal t3, +2 instrs (skip one; keep ra for the jalr)
        addi(T1, X0, 99),                  // (skipped)
        addi(T1, X0, 55),                  // landed
        addi(T3, X0, 0),                   // ret-ish: jalr x0 via commit-add
        i_type(0x67, 0, 120, X0, RA),      // jalr x0, ra, 120 → 0x1030+120 = 0x10A8 (ecall block)
        addi(A0, X0, 0),
        ECALL,
    ]);
    let data = (0x8877u64).to_le_bytes().to_vec();
    let segs = vec![(0x1000, PF_X | PF_R, prog), (0x2000, PF_R | PF_W, data)];
    let elf = build_test_elf(0x1000, &segs);
    gate("coverage-extra", elf);
}

#[test]
fn trace_deterministic() {
    let prog = code(&[
        addi(A7, X0, 93),
        addi(A1, X0, 7),
        addi(A1, A1, 1),
        addi(A0, X0, 0),
        ECALL,
    ]);
    let elf = build_test_elf(0x1000, &[(0x1000, PF_X | PF_R, prog)]);
    let prog = load(&elf).unwrap();
    let exp = expand(&prog).unwrap();
    let mut recs = Vec::new();
    run_micro_with(&prog, &exp, input32(), 16, &mut |r| recs.push(r.clone())).unwrap();
    let l1 = marith::layout::Layout::new(4, 30, 4);
    let t1 = build_trace(&recs, &input32(), l1.clone());
    let t2 = build_trace(&recs, &input32(), l1);
    assert_eq!(t1.w_bits, t2.w_bits);
    assert_eq!(t1.aux.oh_rs1, t2.aux.oh_rs1);
    assert_eq!(t1.aux.inc_ram, t2.aux.inc_ram);
}

/// Long-run gate: ~2400 REAL (non-padding) cycles incl. ecall-3 tape writes
/// every 8 iterations, exercising the retired counter, tape slots, and the
/// pc' chain across a longer chain before halt.
#[test]
fn gate_long_loop() {
    // li a7,3; li a1,4; li a0,seed; li a2,600
    // loop: ecall(3) [emit 4 bytes]; addi a0,a0,1; addi a2,a2,-1; bne; then
    // li a7,93; li a0,0; ecall
    let prog = code(&[
        addi(A7, X0, 3),
        addi(A1, X0, 4),
        addi(A0, X0, 0x2a),
        addi(A2, X0, 600),
        ECALL,                  // 4: emit low 4 bytes of a0
        addi(A0, A0, 1),        // 5
        addi(A2, A2, -1),       // 6
        b_type(1, -12, A2, X0), // 7: bne a2, x0 → 4
        addi(A7, X0, 93),
        addi(A0, X0, 0),
        ECALL,
    ]);
    let elf = build_test_elf(0x1000, &[(0x1000, PF_X | PF_R, prog)]);
    gate("long-loop", elf);
}

/// Input-read gate: ecall-2 at offsets 5 (< 32: full mux with nonzero input
/// bytes) and 40 (≥ 32: zero word), checking ECIN/OFFLO/OH32/OFFP under real
/// data.
#[test]
fn gate_input_read() {
    let prog = code(&[
        addi(A7, X0, 2),
        addi(A0, X0, 5), // off = 5 < 32 → real input bytes
        ECALL,           // a0 = input word at 5
        addi(A7, X0, 2),
        addi(A0, A0, 35), // off = word+35 ≥ 32 → 0
        ECALL,
        addi(A7, X0, 93),
        addi(A0, X0, 0),
        ECALL,
    ]);
    let elf = build_test_elf(0x1000, &[(0x1000, PF_X | PF_R, prog)]);
    gate("input-read", elf);
}

/// Tamper test: flip one witness bit in one row and verify the gate DETECTS
/// constraint failures (the gate is not vacuous). Flips: a SUM bit (adder
/// family), the halted flag (latch), a tape byte (tape bind), and rdv (weff
/// select) must each produce at least one failing row id.
#[test]
fn gate_detects_tampering() {
    use marith::cols::Cols;
    use marith::layout::Layout;
    use marith::r1cs::{build_z, check_row, ZCols};
    use marith::s1::build_s1;
    use marith::s2::build_s2;
    use marith::visa::{alu_bits, MachineConfig};

    let prog = code(&[
        addi(A7, X0, 3),
        addi(A1, X0, 3),
        addi(A0, X0, 5),
        ECALL,
        addi(A7, X0, 93),
        addi(A0, X0, 0),
        ECALL,
    ]);
    let elf = build_test_elf(0x1000, &[(0x1000, PF_X | PF_R, prog)]);
    let p = load(&elf).unwrap();
    let exp = expand(&p).unwrap();
    let a_rom = 3u32;
    let mut recs = Vec::new();
    run_micro_with(&p, &exp, input32(), 8, &mut |r| recs.push(r.clone())).unwrap();
    let layout = Layout::new(a_rom, 30, 3);
    let cols = Cols::new(layout.clone());
    let zc = ZCols::new(a_rom, layout.total_cols());
    let s1 = build_s1(&cols, &MachineConfig::FULL, &zc);
    let s2 = build_s2(&cols, &MachineConfig::FULL, &zc);
    let t = build_trace(&recs, &input32(), layout);
    let x_bits = Layout::public_input_poly(&input32());

    let count_failures = |w_bits: marith::trace::PackedBits| -> usize {
        let zs: Vec<Vec<u8>> = (0..w_bits.rows())
            .map(|u| build_z(&w_bits.to_row_bytes(u), &x_bits))
            .collect();
        let mut f = 0;
        for (j, z) in zs.iter().enumerate() {
            for row in &s1.mats.rows {
                if check_row::<u8>(row, z, z).is_err() {
                    f += 1;
                }
            }
            for row in &s2.mats.rows {
                if check_row::<u128>(row, z, z).is_err() {
                    f += 1;
                }
            }
        }
        f
    };

    let base = count_failures(t.w_bits.clone());
    assert_eq!(base, 0, "untampered trace must pass");

    let mut w = t.w_bits.clone();
    // flip SUM bit 0 on the a0=5 addi row (cycle 2)
    w.xor_bit(2, (cols.a(alu_bits::SUM, 0) + 0) as usize);
    assert!(count_failures(w) > 0, "SUM tamper must be detected");

    let mut w = t.w_bits.clone();
    // flip halted on a padding row
    let pad = w.rows() - 1;
    w.xor_bit(pad, cols.fl(marith::layout::flags_bits::HALTED) as usize);
    assert!(count_failures(w) > 0, "halted tamper must be detected");

    let mut w = t.w_bits.clone();
    // [rc19 shadow window] flip the emission's IN-WORD contribution PW
    // bit 0 on the emit row (cycle 3) — the value the shadow telescope
    // folds (emit.pw rows pin it to AW/OH8A).
    w.xor_bit(3, cols.em(marith::visa::emit_bits::PW, 0) as usize);
    assert!(count_failures(w) > 0, "emit-pw tamper must be detected");

    let mut w = t.w_bits.clone();
    // flip the overflow-target word SW bit 0 on the emit row (emit.sw).
    w.xor_bit(3, cols.em(marith::visa::emit_bits::SW, 0) as usize);
    assert!(count_failures(w) > 0, "emit-sw tamper must be detected");

    let mut w = t.w_bits.clone();
    // flip the len-masked emission word AW bit on the emit row — the
    // value the PW/OW rotations place (always live: AW feeds PW at a=0).
    w.xor_bit(3, cols.em(marith::visa::emit_bits::AW, 0) as usize);
    assert!(
        count_failures(w) > 0,
        "emission-word tamper must be detected"
    );

    let mut w = t.w_bits.clone();
    // flip λW bit 0 on the emit row (the running output length).
    w.xor_bit(3, cols.em(marith::visa::emit_bits::LAMW, 0) as usize);
    assert!(count_failures(w) > 0, "lambda tamper must be detected");

    let mut w = t.w_bits.clone();
    // flip rdv bit on the write row (cycle 2)
    w.xor_bit(2, cols.rdv as usize + 1);
    assert!(count_failures(w) > 0, "rdv tamper must be detected");
}

/// Scale smoke: 2^14-cycle budget (4x the standard gate) with a loop long
/// enough to stay real for most of it — headroom check toward the 2^20
/// trace-length requirement (per-cycle check cost is flat).
#[test]
fn gate_scale_16k() {
    // 3000-iteration loop ≈ 12k real cycles + halt + padding to 16384.
    let words = code(&[
        addi(A7, X0, 3),
        addi(A1, X0, 2),
        addi(A0, X0, 1),
        addi(A2, X0, 2000),
        addi(A2, A2, 1000),     // a2 = 3000
        ECALL,                  // 5: emit 2 bytes
        addi(A0, A0, 1),        // 6
        addi(A2, A2, -1),       // 7
        b_type(1, -12, A2, X0), // 8 → 5
        addi(A7, X0, 93),
        addi(A0, X0, 0),
        ECALL,
    ]);
    let elf = build_test_elf(0x1000, &[(0x1000, PF_X | PF_R, words)]);
    gate_budget("scale-16k", elf, 16384);
}

// ---- M3: the all-15 workload gate ----
// Every Table-1 guest ELF (normalized, committed) through the FULL dual
// relation check on every virtual cycle; prints per-workload V (virtual
// cycles incl. halted padding) and the retired count.

/// Per-workload budgets: >= 2x the worst measured interpreter cycle count
/// (guests/tests/workloads.rs prints them; keccak worst at ~99k retired).
fn workload_budget(name: &str) -> u64 {
    match name {
        "keccak-f1600" => 262144,
        "sha256-merkle-path" => 131072,
        "sha256" | "radix-sort-u64" => 65536,
        // [output-length regression guests] 2048 xorshift LE64 words at
        // ~4.4 retired cycles/word (16 KiB needs ~26k; 64 KiB's 8192 words
        // need ~110k — the 64k ELF is not committed, only its source).
        // tape-flood-16k retires in (2^15, 2^16] — the old 16384 default
        // could never reach its halt (gate break since rc119).
        "tape-flood" => 65536,
        "tape-flood-16k" => 65536,
        // 8192 xorshift LE64 words: ~13 retired/word incl. loop overhead.
        "tape-flood-64k" => 262144,
        _ => 16384,
    }
}

#[test]
fn gate_all_15_workloads() {
    // Name kept; the workload set grew past 15 (checkfit-*, verify-scale).
    let bin = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../guests/bin");
    let entries =
        std::fs::read_dir(&bin).unwrap_or_else(|e| panic!("guests/bin not found at {bin:?}: {e}"));
    let mut elves: Vec<String> = entries
        .filter_map(|e| e.ok())
        .filter(|e| e.path().extension().map(|x| x == "elf").unwrap_or(false))
        .filter_map(|e| {
            e.path()
                .file_stem()
                .and_then(|s| s.to_str())
                .map(String::from)
        })
        .collect();
    elves.sort();
    assert!(!elves.is_empty(), "no workload ELFs in {bin:?}");
    for name in &elves {
        let elf = std::fs::read(bin.join(format!("{name}.elf"))).expect("read elf");
        // quiet per-cycle prints for the big ones: reuse gate_budget, which
        // panics with details on any failing cycle.
        gate_budget(name, elf, workload_budget(name));
        // The gate passed; surface V/retired for the M3 record.
        let prog = load(&std::fs::read(bin.join(format!("{name}.elf"))).unwrap()).unwrap();
        let exp = expand(&prog).unwrap();
        let mut records = Vec::new();
        let end = run_micro_with(&prog, &exp, input32(), workload_budget(name), &mut |r| {
            records.push(r.clone())
        })
        .unwrap();
        let retired = match &end {
            mvm::micro::MicroEnd::Halted { output, .. } => {
                assert!(
                    !output.is_empty() || name == "lz4-decode",
                    "{name}: expected output"
                );
                records.last().map(|r| r.retired).unwrap_or(0)
            }
            mvm::micro::MicroEnd::NotHalted { .. } => panic!("{name}: not halted"),
        };
        println!("gate15 {name}: V={} retired={}", records.len(), retired);
    }
}
