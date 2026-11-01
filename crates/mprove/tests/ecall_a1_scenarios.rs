//! Source-discharge and real RV64I scenarios for the third register port.
use marith::layout::{Layout, SegId};
use mfield::tower256::F256 as F;
use mhash::Transcript;
use mmem::twist::TwistTrace;
use mprove::{
    ecall_a1,
    memwire256::{self, StageClaim, TwistStageParams},
};

fn params(n: usize) -> TwistStageParams {
    TwistStageParams {
        a: 6,
        d: 2,
        n,
        p: 2,
        log_words: 0,
        regs: true,
        inc_code: memwire256::AUX_INC_REGS,
        prior_row_low: false,
    }
}

fn source_eval(c: &StageClaim, layout: &Layout, a1: &[u64], aux: &[(u32, msumcheck::BitTab)]) -> F {
    if c.code & ecall_a1::EXACT_COMPONENT != 0 {
        // Independent dense table in the EXISTING Alu subcube coordinate.
        let cube = layout.seg_subcubes()[(c.code & !ecall_a1::EXACT_COMPONENT) as usize].clone();
        assert_eq!(cube.id, Some(SegId::Alu));
        assert_eq!(cube.log_len as usize + layout.log_t as usize, c.point.len());
        let width = 1usize << cube.log_len;
        let first = layout.col_base(SegId::Alu) + marith::visa::alu_bits::EC_A1 as u64;
        let mut table = vec![F::ZERO; width * a1.len()];
        for (j, &word) in a1.iter().enumerate() {
            for b in 0..64 {
                let col = first + b;
                if col >= cube.start && col < cube.start + width as u64 {
                    table[(j << cube.log_len) | (col - cube.start) as usize] =
                        if word >> b & 1 == 1 { F::ONE } else { F::ZERO };
                }
            }
        }
        mpoly::fold_table256(&table, &c.point)
    } else {
        let bits = &aux.iter().find(|(id, _)| *id == c.code).unwrap().1;
        let table: Vec<_> = (0..bits.bits)
            .map(|i| if bits.bit(i) { F::ONE } else { F::ZERO })
            .collect();
        mpoly::fold_table256(&table, &c.point)
    }
}

fn check_claims(claims: &[StageClaim], layout: &Layout, a1: &[u64], regs: &TwistTrace) -> bool {
    let aux = memwire256::build_twist_aux(regs, &params(regs.n));
    claims
        .iter()
        .all(|c| c.value == source_eval(c, layout, a1, &aux))
}

fn run(layout: &Layout, a1: &[u64], regs: &TwistTrace) -> ecall_a1::A1Proof {
    let mut tp = Transcript::new("a1-source-contract");
    let (p, pc) = ecall_a1::prove(&mut tp, layout, a1, regs).unwrap();
    let bytes = p.to_bytes();
    assert_eq!(bytes.len(), 176 + 32 * p.source_values.len() + 160 * regs.n);
    let p = ecall_a1::A1Proof::from_bytes(&bytes, layout).unwrap();
    let mut tv = Transcript::new("a1-source-contract");
    let vc = ecall_a1::verify(&mut tv, layout, &p).unwrap();
    assert_eq!(pc.len(), vc.len());
    for (a, b) in pc.iter().zip(&vc) {
        assert_eq!((a.code, &a.point, a.value), (b.code, &b.point, b.value));
    }
    assert_eq!(tp.challenge_field256(77), tv.challenge_field256(77));
    assert!(check_claims(&vc, layout, a1, regs));
    let original = memwire256::twist_stage_prove(
        &mut Transcript::new("a1-register-frame"),
        regs,
        &params(regs.n),
        &[],
        vec![2, 3, 4],
    );
    let frame = ecall_a1::register_section(&original.proof, &p);
    assert_eq!(
        frame.len(),
        memwire256::twist_stage_to_bytes(&original.proof).len() + bytes.len() + 16
    );
    let (regs_bytes, a1_part) = ecall_a1::split_register_section(&frame, layout).unwrap();
    assert_eq!(
        regs_bytes,
        memwire256::twist_stage_to_bytes(&original.proof)
    );
    assert_eq!(a1_part.to_bytes(), bytes);
    for cut in [0, 7, 11, frame.len() - 1] {
        assert!(ecall_a1::split_register_section(&frame[..cut], layout).is_err());
    }
    let mut trailing_frame = frame;
    trailing_frame.push(0);
    assert!(ecall_a1::split_register_section(&trailing_frame, layout).is_err());
    // Every serialized message is consumed, including F256 high limbs and
    // source/terminal fields. A modified reduction must fail either its own
    // verifier or the required source discharge; local SC alone is not PCS.
    for i in (0..bytes.len()).step_by(16) {
        let mut bad = bytes.clone();
        bad[i] ^= 1;
        if let Ok(bad) = ecall_a1::A1Proof::from_bytes(&bad, layout) {
            if let Ok(cs) =
                ecall_a1::verify(&mut Transcript::new("a1-source-contract"), layout, &bad)
            {
                assert!(
                    !check_claims(&cs, layout, a1, regs),
                    "modified byte {i} accepted"
                );
            }
        }
    }
    for len in [0, 7, 15, bytes.len() - 1] {
        assert!(ecall_a1::A1Proof::from_bytes(&bytes[..len], layout).is_err());
    }
    let mut trailing = bytes;
    trailing.push(0);
    assert!(ecall_a1::A1Proof::from_bytes(&trailing, layout).is_err());
    p
}

#[test]
fn a1_full64_prefix_reads_before_write_and_all_source_claims_discharge() {
    for n in [0, 1, 3, 5] {
        let t = 1 << n;
        let mut regs = TwistTrace {
            n,
            a: 6,
            read_addrs: vec![vec![0; t]; 2],
            write_addrs: vec![0; t],
            incs: vec![0; t],
            m0: vec![0; 64],
        };
        let mut a1 = vec![0; t];
        let mut cur = 0u64;
        for j in 0..t {
            a1[j] = cur;
            regs.write_addrs[j] = if j % 3 == 1 { 10 } else { 11 };
            regs.incs[j] = 0x8000_0000_0000_0081u64.rotate_left(j as u32);
            if regs.write_addrs[j] == 11 {
                cur ^= regs.incs[j];
            }
        }
        let layout = Layout::new(6, 30, n as u32);
        let p = run(&layout, &a1, &regs);
        if t > 1 {
            // Full64: change every bit in turn, including bit63. The proof
            // cannot discharge its Alu claims against the changed source.
            let cs =
                ecall_a1::verify(&mut Transcript::new("a1-source-contract"), &layout, &p).unwrap();
            for bit in 0..64 {
                let mut bad = a1.clone();
                bad[1] ^= 1u64 << bit;
                assert!(
                    !check_claims(&cs, &layout, &bad, &regs),
                    "unbound A1 bit {bit}"
                );
            }
            for alias in [10, 43] {
                let mut wrong = TwistTrace {
                    n: regs.n,
                    a: regs.a,
                    read_addrs: regs.read_addrs.clone(),
                    write_addrs: regs.write_addrs.clone(),
                    incs: regs.incs.clone(),
                    m0: regs.m0.clone(),
                };
                wrong.write_addrs[0] = alias;
                assert!(
                    !check_claims(&cs, &layout, &a1, &wrong),
                    "write selector alias {alias}"
                );
            }
        }
        eprintln!(
            "A1 n={n} bytes={} source_claims={}",
            p.to_bytes().len(),
            p.source_values.len()
        );
    }
}

fn addi(rd: u32, rs: u32, imm: u32) -> u32 {
    (imm << 20) | (rs << 15) | (rd << 7) | 0x13
}

#[test]
fn a1_real_rv64i_all_eight_output_lengths_and_overwriting_x11() {
    let mut words = vec![addi(17, 0, 3), addi(10, 0, 0x5a)];
    let mut expected = Vec::new();
    for len in 1..=8 {
        words.extend([addi(11, 0, len), 0x73]);
        expected.extend_from_slice(&0x5au64.to_le_bytes()[..len as usize]);
    }
    words.extend([addi(10, 0, 0), addi(17, 0, 93), 0x73]);
    let code: Vec<_> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let elf = mvm::elf::testutil::build_test_elf(
        0x1000,
        &[(0x1000, mvm::elf::PF_R | mvm::elf::PF_X, code)],
    );
    let program = mvm::elf::load(&elf).unwrap();
    let exp = mvm::virt::expand(&program).unwrap();
    let records = mprove::protocol3::run_guest(&program, &exp, [0; 32], 128).unwrap();
    let dual = mprove::protocol3::build_dual_with_records(&exp, &records, [0; 32], 30).unwrap();
    let regs = memwire256::build_mem_witness(&records, dual.log_t).regs;
    let base = dual.layout.col_base(SegId::Alu) as usize + marith::visa::alu_bits::EC_A1 as usize;
    let a1: Vec<u64> = (0..records.len())
        .map(|j| (0..64).fold(0, |v, b| v | ((dual.w_bits.bit(j, base + b) as u64) << b)))
        .collect();
    let actual: Vec<_> = records
        .iter()
        .filter(|r| r.tape_len > 0)
        .flat_map(|r| r.tape_val.to_le_bytes()[..r.tape_len as usize].to_vec())
        .collect();
    assert_eq!(actual, expected);
    let p = run(&dual.layout, &a1, &regs);
    assert!(p.rounds.iter().flatten().any(|x| x.hi != mfield::K::ZERO));
}

#[test]
fn a1_output_range_contract_all_low_bytes_and_all_high_bit_aliases() {
    use marith::{
        cols::Cols,
        r1cs::{build_z, check_row, ZCols},
        visa::{alu_bits as ab, ecall_kind},
    };
    let layout = Layout::new(6, 30, 0);
    let cols = Cols::new(layout.clone());
    let zc = ZCols::new(6, layout.total_cols());
    let mut s1 = marith::s1::build_s1(&cols, &marith::visa::MachineConfig::FULL, &zc);
    let extra = marith::ecall_output::length_rows(&cols, zc.one, &mut s1.reg);
    assert_eq!(extra.len(), 61);
    let relevant: Vec<_> = s1
        .mats
        .rows
        .iter()
        .filter(|r| {
            let name = s1.reg.info(r.id).unwrap().name;
            name == "tape.len" || name.starts_with("tapeoh.")
        })
        .chain(extra.iter())
        .collect();
    let accepts = |word: u64, emit: bool| {
        let mut w = vec![0; layout.total_cols() as usize];
        w[cols.fl(marith::layout::flags_bits::ECALL_OH + ecall_kind::WRITE_OUTPUT) as usize] =
            emit as u8;
        for b in 0..64 {
            w[cols.a(ab::EC_A1, b) as usize] = ((word >> b) & 1) as u8;
        }
        let len = if emit { word & 15 } else { 0 };
        for b in 0..4 {
            w[cols.tape_len(b) as usize] = ((len >> b) & 1) as u8;
        }
        for k in 1..=8u32 {
            let slot = k - 1;
            let eq = |b: usize| ((len >> b) & 1u64 == ((k as u64 >> b) & 1u64)) as u8;
            let t0 = eq(0) & eq(1);
            let t1 = t0 & eq(2);
            let t2 = t1 & eq(3);
            for (b, v) in [t0, t1, t2].into_iter().enumerate() {
                w[cols.a(ab::TAPEOH_TREE, slot * 3 + b as u32) as usize] = v;
            }
            w[cols.a(ab::TAPEOH, slot) as usize] = (emit as u8) & t2;
        }
        let z = build_z(&w, &[0; 256]);
        relevant.iter().all(|r| check_row(r, &z, &z).is_ok())
    };
    for word in 0..=255 {
        assert_eq!(
            accepts(word, true),
            (1..=8).contains(&word),
            "length {word}"
        );
    }
    for bit in 4..64 {
        for low in 1..=8 {
            assert!(!accepts((1 << bit) | low, true));
        }
    }
    for word in [0, 9, 255, u64::MAX] {
        assert!(accepts(word, false));
    }
}
