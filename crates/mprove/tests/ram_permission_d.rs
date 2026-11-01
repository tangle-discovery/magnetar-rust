//! Source and exact-range checks; every returned polynomial residual is
//! independently recomputed. No arbitrary invalid execution proof is built.
use marith::{
    cols::Cols,
    layout::Layout,
    visa::{alu_bits, class},
};
use mfield::{tower256::F256 as F, K};
use mhash::Transcript;
use mprove::ram_permission::*;
use mvm::elf::Program;
fn program(xsegs: Vec<(u32, u32)>) -> Program {
    Program {
        xsegs,
        dsegs: vec![],
        entry: 0x1000,
        sha256: [3; 32],
        ximgs: vec![],
    }
}
fn model(p: &Program, address: u32, w: u32) -> bool {
    let end = address as u64 + (1u64 << w);
    address as u64 % (1u64 << w) == 0
        && end <= 1u64 << 32
        && !p
            .xsegs
            .iter()
            .any(|&(s, n)| n != 0 && (address as u64) < s as u64 + n as u64 && (s as u64) < end)
}
#[test]
fn dyadic_cover_matches_byte_range_model_at_partial_and_high_boundaries() {
    for p in [
        program(vec![]),
        program(vec![(0, 1), (0x1003, 13), (0xfffffff9, 7)]),
        program(vec![(0, 64 << 20), (0x80000001, 1), (0xfffffff8, 8)]),
        program(vec![(0xffffffff, 1)]),
        program((0..64).map(|i| (i * (64 << 20), 64 << 20)).collect()),
    ] {
        let table = PermissionTable::from_program(&p).unwrap();
        let mut addresses: Vec<_> = (0..0x1040).collect();
        addresses.extend([
            0x3fffffff, 0x40000000, 0x7fffffff, 0x80000000, 0x80000001, 0xfffffff0, 0xfffffff7,
            0xfffffff8, 0xfffffff9, 0xfffffffe, 0xffffffff,
        ]);
        for &(s, n) in &p.xsegs {
            for boundary in [s as u64, s as u64 + n as u64] {
                for d in -9..=9i64 {
                    let a = boundary as i64 + d;
                    if (0..1i64 << 32).contains(&a) {
                        addresses.push(a as u32);
                    }
                }
            }
        }
        for a in addresses {
            for w in 0..4 {
                assert_eq!(
                    table.allows(a, w),
                    model(&p, a, w),
                    "segments={:?} a={a:#x} w={w}",
                    p.xsegs
                );
            }
        }
        let mut end = 0u64;
        for b in &table.blocks {
            assert!(b.base as u64 >= end);
            assert_eq!(b.base & !b.mask(), 0);
            end = b.base as u64 + (1u64 << b.free_bits);
            assert!(end <= 1u64 << 32);
        }
        let packed = table.packed_table();
        assert_eq!(packed.len(), 1 << table.log_rows);
        assert!(packed[table.blocks.len()..].iter().all(|v| *v == K::ZERO));
    }
}
fn fixture() -> (Layout, PermissionTable, Vec<Vec<u8>>, Vec<usize>) {
    let layout = Layout::new(6, 32, 3);
    let c = Cols::new(layout.clone());
    let table = PermissionTable::from_program(&program(vec![
        (0x1000, 27),
        (0x7fff0003, 13),
        (0xfffffff9, 7),
    ]))
    .unwrap();
    let mut rows = vec![vec![0u8; layout.total_cols() as usize]; 8];
    for (j, (address, w)) in [
        (0u32, 3u32),
        (0x101b, 0),
        (0x1020, 3),
        (0xfffffff8, 0),
        (0x80000000, 2),
        (0xfffffff0, 3),
        (0x7fff0000, 1),
        (0x1000, 0),
    ]
    .into_iter()
    .enumerate()
    {
        rows[j][c.fclass(class::STORE) as usize] = (j != 7) as u8;
        for b in 0..32 {
            rows[j][c.a(alu_bits::SUM, b) as usize] = ((address >> b) & 1) as u8;
        }
        rows[j][c.fwidth(0) as usize] = (w & 1) as u8;
        rows[j][c.fwidth(1) as usize] = ((w >> 1) & 1) as u8;
    }
    let indices = table.indices(&layout, |j, c| rows[j][c]).unwrap();
    (layout, table, rows, indices)
}
#[test]
fn permission_reduction_residuals_match_actual_trace_and_static_mles() {
    let (layout, table, rows, indices) = fixture();
    let n = layout.log_t as usize;
    let ell = table.log_rows;
    let (p, pc) = prove(
        &mut Transcript::new("permission-test-d"),
        &layout,
        &table,
        &indices,
        |j, c| rows[j][c],
    )
    .unwrap();
    let bytes = to_bytes(&p);
    assert_eq!(bytes.len(), 12 + 32 * (5 * ell + (ell + 5) * n + 100));
    let p = from_bytes(&bytes, n, ell).unwrap();
    let vc = verify(&mut Transcript::new("permission-test-d"), &layout, ell, &p).unwrap();
    assert_eq!(vc.trace.len(), 35 + ell);
    assert_eq!(vc.table.len(), 65);
    let cols = source_columns(&layout);
    for (i, (v, w)) in vc.trace.iter().zip(&pc.trace).enumerate() {
        assert_eq!(v.code, w.code);
        assert_eq!(v.point, w.point);
        assert_eq!(v.value, w.value);
        let weights = mpoly::eq_table256(&v.point[v.point.len() - n..]);
        let actual = (0..1usize << n)
            .filter(|&j| {
                if i < 35 {
                    rows[j][cols[i] as usize] == 1
                } else {
                    (indices[j] >> (i - 35)) & 1 == 1
                }
            })
            .fold(F::ZERO, |a, j| a.add(weights[j]));
        assert_eq!(v.value, actual, "source residual {i}");
    }
    for (b, ((point, value), expected)) in vc.table.iter().zip(&pc.table).enumerate() {
        assert_eq!(point, &expected.0);
        assert_eq!(*value, expected.1);
        let weights = mpoly::eq_table256(&point[7..]);
        let actual = (0..1usize << ell)
            .filter(|&j| (table.row(j) >> b) & 1 == 1)
            .fold(F::ZERO, |a, j| a.add(weights[j]));
        assert_eq!(*value, actual, "static residual {b}");
    }
    let mut changed = p.clone();
    changed.table_rounds[0][0] = changed.table_rounds[0][0].add(F::ONE);
    assert!(verify(
        &mut Transcript::new("permission-test-d"),
        &layout,
        ell,
        &changed
    )
    .is_err());
    let mut changed = p.clone();
    changed.cycle_rounds[0][0] = changed.cycle_rounds[0][0].add(F::ONE);
    assert!(verify(
        &mut Transcript::new("permission-test-d"),
        &layout,
        ell,
        &changed
    )
    .is_err());
    let mut changed = p;
    changed.source[0] = changed.source[0].add(F::ONE);
    assert!(verify(
        &mut Transcript::new("permission-test-d"),
        &layout,
        ell,
        &changed
    )
    .is_err());
    let mut tail = bytes.clone();
    tail.push(0);
    assert!(from_bytes(&tail, n, ell).is_err());
    assert!(from_bytes(&bytes, n + 1, ell).is_err());
    assert!(from_bytes(&bytes, n, ell + 1).is_err());
}
#[test]
fn invalid_relation_data_is_rejected_for_executable_bytes_and_padding_rows() {
    let (layout, table, mut rows, mut indices) = fixture();
    let c = Cols::new(layout.clone());
    indices[0] = table.blocks.len();
    assert!(prove(
        &mut Transcript::new("invalid-source-data"),
        &layout,
        &table,
        &indices,
        |j, c| rows[j][c]
    )
    .is_err());
    for (a, w) in [
        (0x1000u32, 0u32),
        (0x101a, 1),
        (0xfffffff8, 3),
        (0xfffffffc, 2),
        (0xffffffff, 0),
    ] {
        for b in 0..32 {
            rows[0][c.a(alu_bits::SUM, b) as usize] = ((a >> b) & 1) as u8;
        }
        rows[0][c.fwidth(0) as usize] = (w & 1) as u8;
        rows[0][c.fwidth(1) as usize] = ((w >> 1) & 1) as u8;
        assert!(
            table.indices(&layout, |j, c| rows[j][c]).is_err(),
            "a={a:#x} width_log={w}"
        );
        indices[0] = 0;
        assert!(prove(
            &mut Transcript::new("invalid-source-data"),
            &layout,
            &table,
            &indices,
            |j, c| rows[j][c]
        )
        .is_err());
    }
}
