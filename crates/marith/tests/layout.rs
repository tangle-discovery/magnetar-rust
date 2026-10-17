//! Conformance-first harness for the layout registry (task item 3):
//! invariants — alignment, power-of-two subcubes, documented totals,
//! serialization round-trip; plus the boundary/public-input contracts.

use marith::layout::{flags_bits, AuxId, BoundaryRow, BoundarySpec, Layout, SegId};

fn assert_layout_invariants(l: &Layout) {
    // Registry order preserved and complete.
    assert_eq!(l.segs.len(), SegId::ORDER.len());
    for (i, s) in l.segs.iter().enumerate() {
        assert_eq!(s.id, SegId::ORDER[i], "segment order");
    }
    assert_eq!(l.aux.len(), AuxId::ORDER.len());
    for (i, a) in l.aux.iter().enumerate() {
        assert_eq!(a.id, AuxId::ORDER[i], "aux order");
    }

    // Subcube sizes are powers of two and cover the exact width.
    for s in &l.segs {
        assert!(s.alloc.is_power_of_two(), "{} alloc pow2", s.id.name());
        assert!(s.alloc >= s.width, "{} alloc covers width", s.id.name());
        assert!(s.alloc < 2 * s.width.max(1), "{} alloc tight", s.id.name());
        // Alignment: base is a multiple of the subcube width.
        assert_eq!(s.base % s.alloc as u64, 0, "{} aligned", s.id.name());
    }
    for a in &l.aux {
        assert!(a.alloc.is_power_of_two());
        assert!(a.alloc >= a.width);
        assert_eq!(a.base % a.alloc as u64, 0, "{} aligned", a.id.name());
    }

    // Registry-order bases are non-decreasing and disjoint.
    for w in l.segs.windows(2) {
        assert!(w[0].base + w[0].alloc as u64 <= w[1].base);
    }
    for w in l.aux.windows(2) {
        assert!(w[0].base + w[0].alloc as u64 <= w[1].base);
    }

    // Total is a power of two covering the last segment's end.
    assert!(l.total_cols().is_power_of_two());
    let end = l.segs.last().unwrap().base + l.segs.last().unwrap().alloc as u64;
    assert!(l.total_cols() >= end);
    assert!(l.total_cols() < 2 * end.max(1), "total tight");
    assert_eq!(l.aux_total_cols().is_power_of_two(), true);

    // Contract widths.
    assert_eq!(l.a_ram, 30);
    assert_eq!(l.width(SegId::RamWa), 30);
    for s in [SegId::Rs1v, SegId::Rs2v, SegId::Rdv, SegId::RamR, SegId::RamWv, SegId::ShiftOut] {
        assert_eq!(l.width(s), 64);
    }
    assert_eq!(l.width(SegId::Pc), l.a_rom);
    assert_eq!(l.width(SegId::StoreCopy), 128);
    assert_eq!(l.width(SegId::LowBits), 5);
    assert_eq!(l.aux_width(AuxId::OhRs1), 6);
    assert_eq!(l.aux_width(AuxId::OhRamR), 30);
    assert_eq!(l.aux_width(AuxId::IncRam), 64);
}

#[test]
fn invariants_across_shapes() {
    for a_rom in [8u32, 10, 12, 16] {
        for log_t in [6u32, 10, 12] {
            let l = Layout::new(a_rom, 30, log_t);
            assert_layout_invariants(&l);
        }
    }
}

#[test]
fn a_ram_is_pinned_to_30() {
    assert!(std::panic::catch_unwind(|| Layout::new(12, 29, 10)).is_err());
}

#[test]
fn documented_total_for_reference_shape() {
    // Reference shape a_rom=12 (D4+D5+v2.1 state tape): fetch = 178+2a = 202,
    // state_in/out = a+33 = 45 (alloc 64) at 960/1024, alu = 6257, flags = 48,
    // inc.state = 45 at 16896. Bases: pc 0, fetch 256, rs1v 512, rs2v 576,
    // rdv 640, ram_r 704, ram_wa 768, ram_wv 832, shift_out 896, state_in 960,
    // state_out 1024, alu 8192 (alloc 8192), flags 16384, store_copy 16512,
    // lowbits 16640, tape 16768, inc.state 16896 -> end 16960, total 32768.
    let l = Layout::new(12, 30, 10);
    let mut end = 0;
    for t in &l.segs {
        end = end.max(t.base + t.alloc as u64);
    }
    assert_eq!(l.width(SegId::Fetch), 202);
    assert_eq!(l.width(SegId::StateIn), 45);
    assert_eq!(l.width(SegId::StateOut), 45);
    assert_eq!(l.width(SegId::IncState), 45);
    assert_eq!(l.col_base(SegId::Fetch), 256);
    assert_eq!(l.col_base(SegId::StateIn), 960);
    assert_eq!(l.col_base(SegId::StateOut), 1024);
    assert_eq!(l.col_base(SegId::Rs1v), 512);
    assert_eq!(l.col_base(SegId::Alu), 8192);
    assert_eq!(l.alloc_width(SegId::Alu), 8192);
    assert_eq!(l.col_base(SegId::Flags), 16384);
    assert_eq!(l.col_base(SegId::StoreCopy), 16512);
    assert_eq!(l.col_base(SegId::LowBits), 16640);
    assert_eq!(l.col_base(SegId::Tape), 16768);
    assert_eq!(l.col_base(SegId::IncState), 16896);
    assert_eq!(end, 16960);
    assert_eq!(l.total_cols(), 32768);
}

#[test]
fn serialization_round_trip() {
    for l in [Layout::new(8, 30, 6), Layout::new(12, 30, 10), Layout::new(16, 30, 20)] {
        let s = l.to_string();
        assert!(s.starts_with("{\"version\":1"));
        let back = Layout::parse(&s).expect("round trip");
        assert_eq!(back, l);
        // whitespace-tolerant
        let padded = s.replace(',', ", ");
        assert_eq!(Layout::parse(&padded).unwrap(), l);
        // tampering is detected
        let tampered = s.replace("\"a_rom\":12", "\"a_rom\":13");
        if tampered != s {
            assert!(Layout::parse(&tampered).is_err());
        }
    }
}

#[test]
fn parse_rejects_garbage() {
    assert!(Layout::parse("").is_err());
    assert!(Layout::parse("{").is_err());
    assert!(Layout::parse("[1,2,3]").is_err());
    assert!(Layout::parse("{\"version\":1}").is_err());
}

#[test]
fn public_input_poly_layout() {
    let mut input = [0u8; 32];
    input[0] = 0xa5;
    input[31] = 0x5a;
    let x = Layout::public_input_poly(&input);
    assert_eq!(x.len(), 256);
    assert_eq!(&x[0..8], &[1, 0, 1, 0, 0, 1, 0, 1]); // 0xa5 LE bits
    assert_eq!(&x[248..256], &[0, 1, 0, 1, 1, 0, 1, 0]); // 0x5a
    // zero input → all-zero
    assert!(Layout::public_input_poly(&[0u8; 32]).iter().all(|&b| b == 0));
}

#[test]
fn boundary_forms() {
    let l = Layout::new(12, 30, 10);
    let spec = BoundarySpec { entry_micro_pc: 0x123, final_retired: 77 };
    let init = l.initial_bounds(&spec);
    assert_eq!(init.len(), 12);
    for (i, b) in init.iter().enumerate() {
        assert_eq!(b.seg, SegId::Pc);
        assert_eq!(b.bit as usize, i);
        assert_eq!(b.value as u32, (0x123 >> i) & 1);
        assert_eq!(b.which, BoundaryRow::First);
    }
    let fin = l.final_bounds(&spec);
    assert_eq!(fin.len(), 33); // halted + 32 retired bits
    assert_eq!(fin[0].bit, flags_bits::HALTED);
    assert_eq!(fin[0].value, 1);
    assert_eq!(fin[1].bit, flags_bits::RETIRED);
    assert!(fin.iter().all(|b| b.which == BoundaryRow::Last));
    // sp constant re-export matches the guest ABI.
    assert_eq!(Layout::SP_INIT, 0xffff_f000);
}

#[test]
fn s1_s2_registries_dense_and_documented() {
    use marith::cols::Cols;
    use marith::r1cs::ZCols;
    use marith::s1::build_s1;
    use marith::s2::build_s2;
    use marith::visa::MachineConfig;
    let l = Layout::new(12, 30, 10);
    let cols = Cols::new(l);
    let zc = ZCols::new(12, cols.layout.total_cols());
    let cfg = MachineConfig::FULL;
    let s1 = build_s1(&cols, &cfg, &zc);
    let s2 = build_s2(&cols, &cfg, &zc);
    // every row id resolves to info with the right base and a nonempty identity
    let check = |ids: std::vec::Vec<u32>, reg: &marith::constraints::ConstraintRegistry, base: u32| {
        let mut seen = std::collections::HashSet::new();
        for id in ids {
            assert!(id >= base);
            assert!(seen.insert(id), "duplicate constraint id {id}");
            let info = reg.info(id).expect("registry entry");
            assert_eq!(info.id, id);
            assert!(!info.name.is_empty());
            assert!(!info.identity.is_empty());
        }
    };
    check(s1.mats.rows.iter().map(|r| r.id).collect(), &s1.reg, 1_000_000);
    check(s1.mats.next_rows.iter().map(|r| r.id).collect(), &s1.reg, 1_000_000);
    check(s2.mats.rows.iter().map(|r| r.id).collect(), &s2.reg, 2_000_000);
    assert!(!s1.reg.table().is_empty());
    assert!(s1.reg.table().lines().count() >= s1.mats.num_rows());
}

#[test]
fn s1_s2_matrices_deterministic() {
    use marith::cols::Cols;
    use marith::r1cs::ZCols;
    use marith::s1::build_s1;
    use marith::s2::build_s2;
    use marith::visa::MachineConfig;
    for a_rom in [6u32, 12] {
        let build = || {
            let l = Layout::new(a_rom, 30, 10);
            let cols = Cols::new(l);
            let zc = ZCols::new(a_rom, cols.layout.total_cols());
            (build_s1(&cols, &MachineConfig::FULL, &zc), build_s2(&cols, &MachineConfig::FULL, &zc))
        };
        let (m1a, m2a) = build();
        let (m1b, m2b) = build();
        assert_eq!(m1a.mats.rows.len(), m1b.mats.rows.len());
        assert_eq!(m1a.mats.next_rows.len(), m1b.mats.next_rows.len());
        assert_eq!(m2a.mats.rows.len(), m2b.mats.rows.len());
        for (x, y) in m1a.mats.rows.iter().zip(&m1b.mats.rows) {
            assert_eq!(x.id, y.id);
            assert_eq!(x.a, y.a);
            assert_eq!(x.b, y.b);
            assert_eq!(x.c, y.c);
        }
        for (x, y) in m2a.mats.rows.iter().zip(&m2b.mats.rows) {
            assert_eq!(x, y);
        }
    }
}

#[test]
fn segid_auxid_codes_round_trip() {
    for (i, s) in marith::layout::SegId::ORDER.iter().enumerate() {
        assert_eq!(s.code(), i as u32);
        assert_eq!(marith::layout::SegId::from_code(i as u32), Some(*s));
    }
    for (i, a) in marith::layout::AuxId::ORDER.iter().enumerate() {
        assert_eq!(a.code(), i as u32);
        assert_eq!(marith::layout::AuxId::from_code(i as u32), Some(*a));
    }
    assert_eq!(marith::layout::SegId::from_code(99), None);
}
