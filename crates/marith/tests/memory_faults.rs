//! Fault constraints must reject otherwise internally consistent rows,
//! including all-zero memory where window extraction would hide a fault.
use marith::{
    cols::Cols,
    layout::Layout,
    r1cs::{build_z, check_row, ZCols},
    s1::build_s1,
    s2::build_s2,
    trace::build_trace,
    visa::MachineConfig,
};
use mvm::{
    elf::{load, testutil::build_test_elf, PF_R, PF_X},
    micro::{run_micro_with, StepRecord},
    virt::expand,
};

fn fixture(store: bool, kind: u32) -> (Vec<StepRecord>, usize, u32) {
    let access = if store {
        (kind << 12) | 0x23
    } else {
        (kind << 12) | (5 << 7) | 3
    };
    let words = [access, 0x05d0_0893, 0x0000_0513, 0x0000_0073];
    let code: Vec<u8> = words.into_iter().flat_map(u32::to_le_bytes).collect();
    let program = load(&build_test_elf(0x1000, &[(0x1000, PF_R | PF_X, code)])).unwrap();
    let expanded = expand(&program).unwrap();
    let a = expanded
        .rows
        .len()
        .next_power_of_two()
        .trailing_zeros()
        .max(1);
    let mut records = Vec::new();
    run_micro_with(&program, &expanded, [0; 32], 128, &mut |r| {
        records.push(r.clone())
    })
    .unwrap();
    let cls = if store {
        mvm::rom::class_lane::STORE
    } else {
        mvm::rom::class_lane::LOAD
    };
    let i = records.iter().position(|r| r.row.class == cls).unwrap();
    (records, i, a)
}

fn violations(records: &[StepRecord], index: usize, a: u32) -> Vec<String> {
    let l = Layout::new(a, 30, records.len().next_power_of_two().trailing_zeros());
    let c = Cols::new(l.clone());
    let zc = ZCols::new(a, l.total_cols());
    let s1 = build_s1(&c, &MachineConfig::FULL, &zc);
    let s2 = build_s2(&c, &MachineConfig::FULL, &zc);
    let t = build_trace(records, &[0; 32], l);
    let z = build_z(
        &t.w_bits.to_row_bytes(index),
        &Layout::public_input_poly(&[0; 32]),
    );
    let mut out = Vec::new();
    for r in &s1.mats.rows {
        if check_row::<u8>(r, &z, &z).is_err() {
            out.push(s1.reg.info(r.id).unwrap().name.to_string());
        }
    }
    for r in &s2.mats.rows {
        if check_row::<u128>(r, &z, &z).is_err() {
            out.push(s2.reg.info(r.id).unwrap().name.to_string());
        }
    }
    out
}

#[test]
fn zero_data_cannot_hide_misalignment_or_upper_address_bits() {
    let mut faults = 0;
    for store in [false, true] {
        for kind in 0..if store { 4 } else { 7 } {
            let (records, index, a) = fixture(store, kind);
            assert!(violations(&records, index, a).is_empty());
            let width = if store {
                1 << kind
            } else {
                [1, 2, 4, 8, 1, 2, 4][kind as usize]
            };
            for low in 0..8 {
                let mut changed = records.clone();
                changed[index].rs1v = low;
                let bad = violations(&changed, index, a);
                if low % width == 0 {
                    assert!(bad.is_empty(), "{store}/{kind}/{low}: {bad:?}");
                } else {
                    assert!(!bad.is_empty());
                    assert!(
                        bad.iter().all(|s| s
                            == if store {
                                "store.aligned"
                            } else {
                                "load.aligned"
                            }),
                        "{bad:?}"
                    );
                    faults += 1;
                }
            }
            for high in 32..64 {
                let mut changed = records.clone();
                changed[index].rs1v = 1 << high;
                assert_eq!(
                    violations(&changed, index, a),
                    ["memory.address_range"],
                    "{store}/{kind}/{high}"
                );
                faults += 1;
            }
        }
    }
    println!("MEMORY_FAULT_CONSTRAINTS rejected={faults} upper_bits=32..63 widths=1,2,4,8 zero_data=BOUND");
}

#[test]
fn both_executors_reject_full_width_out_of_range_effective_addresses() {
    for store in [false, true] {
        // t0=1; slli t0,t0,32; load/store zero at (t0).
        let access = if store {
            (5 << 15) | 0x23
        } else {
            (5 << 15) | (6 << 7) | 3
        };
        let words = [
            0x0010_0293u32,
            0x0202_9293,
            access,
            0x05d0_0893,
            0x0000_0513,
            0x0000_0073,
        ];
        let bytes: Vec<u8> = words.into_iter().flat_map(u32::to_le_bytes).collect();
        let program = load(&build_test_elf(0x1000, &[(0x1000, PF_R | PF_X, bytes)])).unwrap();
        assert!(matches!(
            mvm::interp::run(&program, [0; 32], 128),
            Err(mvm::abi::Fault::DataAddressOutOfRange {
                addr: 0x1_0000_0000
            })
        ));
        assert!(matches!(
            run_micro_with(
                &program,
                &expand(&program).unwrap(),
                [0; 32],
                128,
                &mut |_| {}
            ),
            Err(mvm::abi::Fault::DataAddressOutOfRange {
                addr: 0x1_0000_0000
            })
        ));
    }
}
