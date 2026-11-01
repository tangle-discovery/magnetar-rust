//! Honest address-port reductions and source-residual checks. These tests
//! do not construct a false execution proof or assume PCS authentication.
use marith::{
    cols::Cols,
    layout::Layout,
    visa::{alu_bits, class},
};
use mfield::tower256::F256 as F;
use mhash::Transcript;
use mprove::ram_address::*;

#[test]
fn full_address_and_inactive_ports_match_source_mles() {
    let layout = Layout::new(6, 32, 3);
    let cols = Cols::new(layout.clone());
    let words = [
        0u32,
        1,
        (1 << 27) - 1,
        1 << 27,
        1 << 28,
        (1 << 29) - 1,
        0,
        0,
    ];
    let mut rows = vec![vec![0u8; layout.total_cols() as usize]; 8];
    for j in 0..8 {
        if j < 6 {
            rows[j][cols.fclass(if j & 1 == 0 {
                class::LOAD
            } else {
                class::STORE
            }) as usize] = 1;
        }
        rows[j][(cols.flags + mprove::memwire256::FLAGS_STORE_EN) as usize] =
            if j < 6 && j & 1 == 1 { 1 } else { 0 };
        for b in 0..29 {
            rows[j][cols.a(alu_bits::SUM, b + 3) as usize] = ((words[j] >> b) & 1) as u8;
        }
    }
    for write in [false, true] {
        let rho: Vec<_> = [2u128, 3, 4]
            .into_iter()
            .map(|v| F::from_k(mfield::K(v)))
            .collect();
        let weights = mpoly::eq_table256(&rho);
        let bits = (0..32)
            .map(|b| {
                (0..8)
                    .filter(|&j| {
                        let active = j < 6 && (!write || j & 1 == 1);
                        let word = if active { words[j] as usize } else { 1 << 29 };
                        (word >> b) & 1 == 1
                    })
                    .fold(F::ZERO, |a, j| a.add(weights[j]))
            })
            .collect();
        let request = PortRequest { cycle: rho, bits };
        let mut tp = Transcript::new("ram-address-test-d");
        let (proof, claims) = prove(&mut tp, &layout, &request, write, |j, c| rows[j][c]).unwrap();
        let bytes = to_bytes(&proof);
        let proof = from_bytes(&bytes, 3, write).unwrap();
        let mut tv = Transcript::new("ram-address-test-d");
        let got = verify(&mut tv, &layout, &request, write, &proof).unwrap();
        assert_eq!(claims.len(), if write { 30 } else { 31 });
        let mut expected_columns: Vec<_> = (3..32).map(|b| cols.a(alu_bits::SUM, b)).collect();
        if write {
            expected_columns.push(cols.flags + mprove::memwire256::FLAGS_STORE_EN);
        } else {
            expected_columns.extend([cols.fclass(class::LOAD), cols.fclass(class::STORE)]);
        }
        for ((g, w), &column) in got.iter().zip(&claims).zip(&expected_columns) {
            assert_eq!(g.code, w.code);
            assert_eq!(g.point, w.point);
            assert_eq!(g.value, w.value);
            let alloc = g.point.len() - 3;
            let weights = mpoly::eq_table256(&g.point[alloc..]);
            let v = (0..8)
                .filter(|&j| rows[j][column as usize] == 1)
                .fold(F::ZERO, |a, j| a.add(weights[j]));
            assert_eq!(v, g.value);
        }
        let mut changed = proof.clone();
        changed.rounds[0][0] = changed.rounds[0][0].add(F::ONE);
        assert!(verify(
            &mut Transcript::new("ram-address-test-d"),
            &layout,
            &request,
            write,
            &changed
        )
        .is_err());
        let mut changed = request.clone();
        changed.bits[31] = changed.bits[31].add(F::ONE);
        assert!(verify(
            &mut Transcript::new("ram-address-test-d"),
            &layout,
            &changed,
            write,
            &proof
        )
        .is_err());
        assert!(prove(
            &mut Transcript::new("ram-address-test-d"),
            &layout,
            &changed,
            write,
            |j, c| rows[j][c]
        )
        .is_err());
        assert!(from_bytes(&bytes, 4, write).is_err());
        let mut tail = bytes;
        tail.push(0);
        assert!(from_bytes(&tail, 3, write).is_err());
    }
}
