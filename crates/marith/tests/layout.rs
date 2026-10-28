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

    let total = l.total_cols();
    assert!(total.is_power_of_two());
    // v2 packing: pinned segments own one aligned alloc subcube; unpinned
    // own exactly [base, base+width); interior gaps + tail are zero padding.
    let mut cover = vec![false; total as usize];
    for s in &l.segs {
        assert!(s.alloc.is_power_of_two(), "{} alloc pow2", s.id.name());
        assert!(s.alloc >= s.width, "{} alloc covers width", s.id.name());
        assert!(s.alloc < 2 * s.width.max(1), "{} alloc tight", s.id.name());
        let (start, end) = if marith::layout::is_pinned(s.id) {
            assert_eq!(s.base % s.alloc as u64, 0, "{} pinned aligned", s.id.name());
            (s.base, s.base + s.alloc as u64)
        } else {
            (s.base, s.base + s.width as u64)
        };
        assert!(end <= total, "{} within total", s.id.name());
        for c in start..end {
            assert!(!cover[c as usize], "{} column overlap at {c}", s.id.name());
            cover[c as usize] = true;
        }
    }
    // Registry-order bases are non-decreasing and disjoint.
    for w in l.segs.windows(2) {
        assert!(w[0].base < w[1].base, "base order");
    }

    // The subcube decomposition partitions [0, total) EXACTLY on aligned,
    // start-respecting subcubes inside the owning range (or a gap/tail).
    let mut sub_cover = vec![false; total as usize];
    for sc in l.subcubes() {
        assert_eq!(sc.start % (1u64 << sc.log_len), 0, "subcube aligned");
        assert!(sc.start + (1u64 << sc.log_len) <= total, "subcube inside");
        let inside = sc
            .id
            .map(|id| {
                let spec = l.segs.iter().find(|t| t.id == id).unwrap();
                let (a, b) = if marith::layout::is_pinned(id) {
                    (spec.base, spec.base + spec.alloc as u64)
                } else {
                    (spec.base, spec.base + spec.width as u64)
                };
                sc.start >= a && sc.start + (1u64 << sc.log_len) <= b
            })
            .unwrap_or(true);
        assert!(inside, "subcube crosses its owner's range");
        for c in sc.start..sc.start + (1u64 << sc.log_len) {
            assert!(!sub_cover[c as usize], "subcube overlap at {c}");
            sub_cover[c as usize] = true;
        }
    }
    assert!(sub_cover.iter().all(|&b| b), "subcube partition exact");
    // Non-padding subcubes cover exactly the segments' owned ranges.
    assert_eq!(
        l.seg_subcubes()
            .iter()
            .map(|sc| 1u64 << sc.log_len)
            .sum::<u64>(),
        l.segs
            .iter()
            .map(|s| if marith::layout::is_pinned(s.id) {
                s.alloc as u64
            } else {
                s.width as u64
            })
            .sum::<u64>(),
        "segment subcube coverage"
    );

    // Aux keeps the v1 treatment (own space, pow2 subcubes).
    for a in &l.aux {
        assert!(a.alloc.is_power_of_two());
        assert!(a.alloc >= a.width);
        assert_eq!(a.base % a.alloc as u64, 0, "{} aligned", a.id.name());
    }
    for w in l.aux.windows(2) {
        assert!(w[0].base + w[0].alloc as u64 <= w[1].base);
    }
    assert_eq!(l.aux_total_cols().is_power_of_two(), true);

    // Contract widths.
    assert_eq!(l.a_ram, 30);
    assert_eq!(l.width(SegId::RamWa), 30);
    for s in [
        SegId::Rs1v,
        SegId::Rs2v,
        SegId::Rdv,
        SegId::RamR,
        SegId::RamWv,
        SegId::ShiftOut,
    ] {
        assert_eq!(l.width(s), 64);
    }
    assert_eq!(l.width(SegId::Pc), l.a_rom);
    assert_eq!(l.width(SegId::StoreCopy), 128);
    assert_eq!(l.width(SegId::LowBits), 6); // [repr stage 2] w-1 in 3 bits
    assert_eq!(l.aux_width(AuxId::OhRs1), 6);
    assert_eq!(l.aux_width(AuxId::OhRamR), 30);
    assert_eq!(l.aux_width(AuxId::IncRam), 64);
}

#[test]
fn invariants_across_shapes() {
    for a_rom in [8u32, 10, 12, 16, 20, 30] {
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
    // Reference shape a_rom=12 (D4+D5+v2.1 state tape), registry v2 packed
    // placement: fetch = 214+2a = 238 ([DIET#2] +36 pre-decoded one-hots,
    // public ROM row fields), state_in/out = a+33 = 45, alu = 1743
    // ([DIET#1] the five select-product blocks left the witness;
    // [DIET#1b] the small product temps too, +RSELG; [DIET#2] the
    // instruction-derived one-hot decodes moved to the ROM row), flags =
    // 48, inc.state = 45. Pinned segments keep whole pow2 subcubes;
    // unpinned wide segments (alu, flags, lowbits, store_copy) pack at
    // exact width with granularity min(alloc, 128).
    let l = Layout::new(12, 30, 10);
    for s in &l.segs {
        eprintln!(
            "{:10} base={:5} width={:5} alloc={:5} pinned={}",
            s.id.name(),
            s.base,
            s.width,
            s.alloc,
            marith::layout::is_pinned(s.id)
        );
    }
    eprintln!(
        "packed_end={} total={} subcubes={}",
        l.packed_end(),
        l.total_cols(),
        l.subcubes().len()
    );
    assert_eq!(l.width(SegId::Fetch), 238);
    // [repr stage 2] the state family is UNCHANGED (λ/H ride the alu aux
    // as row-local witness — the OWT's position-exact fold subsumes both
    // chains, so no state-channel growth and the 4,096 column cube holds).
    assert_eq!(l.width(SegId::StateIn), 45);
    assert_eq!(l.width(SegId::StateOut), 45);
    assert_eq!(l.width(SegId::IncState), 45);
    // [DIET#1] documented total (see pages/magnetar-rust/work/prove-rate/
    // witness-diet/00-audit.md): packed_end 3,904 -> total 4,096.
    // [DIET#2] fetch grows inside its pinned 256-subcube (238 <= 256), so
    // only the ALU's -120 moves packed_end.
    // [repr stage 2] the tape segment's pinned 128 columns leave, the
    // state family's pinned alloc grows 64 -> 256 x3, the alu gains the
    // emit aux (+267), lowbits +1: packed_end stays under the 4,096 cube.
    assert!(l.packed_end() <= 4096, "packed_end {}", l.packed_end());
}

#[test]
fn serialization_round_trip() {
    for l in [
        Layout::new(8, 30, 6),
        Layout::new(12, 30, 10),
        Layout::new(16, 30, 20),
    ] {
        let s = l.to_string();
        assert!(s.starts_with("{\"version\":2"));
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
    assert!(Layout::public_input_poly(&[0u8; 32])
        .iter()
        .all(|&b| b == 0));
}

#[test]
fn boundary_forms() {
    let l = Layout::new(12, 30, 10);
    let spec = BoundarySpec {
        entry_micro_pc: 0x123,
        final_retired: 77,
    };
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
    let check =
        |ids: std::vec::Vec<u32>, reg: &marith::constraints::ConstraintRegistry, base: u32| {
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
    check(
        s1.mats.rows.iter().map(|r| r.id).collect(),
        &s1.reg,
        1_000_000,
    );
    check(
        s1.mats.next_rows.iter().map(|r| r.id).collect(),
        &s1.reg,
        1_000_000,
    );
    check(
        s2.mats.rows.iter().map(|r| r.id).collect(),
        &s2.reg,
        2_000_000,
    );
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
            (
                build_s1(&cols, &MachineConfig::FULL, &zc),
                build_s2(&cols, &MachineConfig::FULL, &zc),
            )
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
