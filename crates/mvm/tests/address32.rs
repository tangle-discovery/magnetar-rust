//! Boundary programs under the unchanged below2^32 byte-address ABI.
use mvm::{
    abi::Fault,
    elf::{
        load,
        testutil::{build_test_elf, enc as e},
        PF_R, PF_W, PF_X,
    },
    interp, micro, virt,
};
fn program(body: &[u32], data: Option<(u32, Vec<u8>)>) -> mvm::elf::Program {
    let mut words = body.to_vec();
    words.extend([
        e::i_type(0, 0, 0, 10, e::OP_IMM),
        e::i_type(93, 0, 0, 17, e::OP_IMM),
        e::ECALL,
    ]);
    let mut segs = vec![(
        0x1000,
        PF_R | PF_X,
        words.into_iter().flat_map(u32::to_le_bytes).collect(),
    )];
    if let Some((base, bits)) = data {
        segs.push((base, PF_R | PF_W, bits));
    }
    load(&build_test_elf(0x1000, &segs)).unwrap()
}
#[test]
fn outside32_data_addresses_fault_in_both_native_engines() {
    for op in [
        e::i_type(0, 5, 3, 10, e::LOAD),
        e::s_type(0, 0, 5, 3, e::STORE),
    ] {
        let p = program(
            &[
                e::i_type(1, 0, 0, 5, e::OP_IMM),
                e::i_type(32, 5, 1, 5, e::OP_IMM),
                op,
            ],
            None,
        );
        let expected = Fault::DataAddressOutside { addr: 1u64 << 32 };
        assert_eq!(interp::run(&p, [0; 32], 32), Err(expected));
        assert_eq!(
            micro::run_micro(&p, &virt::expand(&p).unwrap(), [0; 32], 64).unwrap_err(),
            expected
        );
    }
}
#[test]
fn top_word_and_last_byte_remain_usable() {
    let p = program(
        &[
            e::i_type(-1, 0, 0, 5, e::OP_IMM),
            e::i_type(32, 5, 5, 5, e::OP_IMM),
            e::i_type(-7, 5, 3, 6, e::LOAD),
            e::i_type(0, 5, 4, 6, e::LOAD),
            e::s_type(0, 6, 5, 0, e::STORE),
        ],
        Some((0xfffffff8, vec![0x81; 8])),
    );
    assert!(matches!(
        interp::run(&p, [0; 32], 32).unwrap(),
        interp::RunEnd::Halted { .. }
    ));
    assert!(matches!(
        micro::run_micro(&p, &virt::expand(&p).unwrap(), [0; 32], 64).unwrap(),
        micro::MicroEnd::Halted { .. }
    ));
}
#[test]
fn executable_range_ending_at_two32_does_not_wrap() {
    let p = mvm::elf::Program {
        entry: 0xfffffff8,
        sha256: [0; 32],
        ximgs: vec![],
        xsegs: vec![(0xfffffff8, 8)],
        dsegs: vec![],
    };
    assert!(p.in_xseg(0xfffffff8));
    assert!(p.in_xseg(0xffffffff));
    assert!(!p.in_xseg(0));
}

#[test]
fn instruction_fetch_below_a_segment_cannot_wrap_into_it() {
    let p = mvm::elf::Program {
        entry: 4,
        sha256: [0; 32],
        ximgs: vec![(4, vec![0x73, 0, 0, 0])],
        xsegs: vec![(4, 4)],
        dsegs: vec![],
    };
    assert_eq!(p.instruction_word(0), None);
    assert_eq!(p.instruction_word(4), Some(0x73));
}
