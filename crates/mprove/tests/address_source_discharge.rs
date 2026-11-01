//! Architectural addresses and every returned source claim are independent
//! oracles here. Local sumcheck acceptance alone cannot discharge a PCS claim.
use marith::{cols::Cols, layout::{flags_bits, Layout, SegId}, trace::PackedBits,
    visa::{alu_bits, class}};
use mfield::{tower256::F256 as F, K};
use mhash::Transcript;
use mprove::{address_bind::{self, AddressQuery, Port}, ecall_a1::EXACT_COMPONENT};

fn point(seed: u128, n: usize) -> Vec<F> {
    (0..n).map(|i| F { lo: K(seed + 31 * i as u128),
        hi: K(seed * 71 + 19 * i as u128) }).collect()
}
fn set(row: &mut [u8], base: u32, bits: usize, value: u64) {
    for i in 0..bits { row[base as usize + i] = ((value >> i) & 1) as u8; }
}
fn source_ok(layout: &Layout, rows: &PackedBits, claims: &[(u32, Vec<F>, F)]) -> bool {
    claims.iter().all(|(code, point, value)| {
        assert_ne!(code & EXACT_COMPONENT, 0, "segment/width aliases are not exact source identities");
        let cube = &layout.seg_subcubes()[(code & !EXACT_COMPONENT) as usize];
        assert_eq!(point.len(), cube.log_len as usize + layout.log_t as usize);
        let width = 1usize << cube.log_len;
        let table: Vec<_> = (0..width * rows.rows()).map(|i| {
            if rows.bit(i / width, cube.start as usize + i % width) == 1 { F::ONE } else { F::ZERO }
        }).collect();
        mpoly::fold_table256(&table, point) == *value
    })
}

#[test]
fn architectural_port_bits_and_exact_existing_columns_are_both_bound() {
    let n = 3;
    let t = 1 << n;
    let layout = Layout::new(6, 30, n);
    let cols = Cols::new(layout.clone());
    let mut rows = PackedBits::new(t, layout.total_cols() as usize);
    let mut addresses = vec![vec![0u64; t]; 5];
    let words = [0, 1 << 27, 1 << 28, (1 << 29) - 1, 7, 13, 29, 31];
    for j in 0..t {
        let mut row = vec![0; layout.total_cols() as usize];
        // Different values in adjacent equal-width Alu cubes expose a
        // first-(segment,width) adapter selecting the wrong source.
        let base = layout.col_base(SegId::Alu) as usize;
        let len = layout.segs.iter().find(|s| s.id == SegId::Alu).unwrap().width as usize;
        for c in base..base + len { row[c] = ((c * 17 + j * 23 + c / 97) % 7 < 3) as u8; }
        let ecall = j == 6;
        let load = j < 4;
        let store = j == 4 || j == 5;
        let enabled = j != 7;
        row[cols.fclass(class::ECALL) as usize] = ecall as u8;
        row[cols.fclass(class::LOAD) as usize] = load as u8;
        row[cols.fclass(class::STORE) as usize] = store as u8;
        row[cols.fl(flags_bits::WEFF) as usize] = enabled as u8;
        row[cols.fl(flags_bits::STORE_EN) as usize] = store as u8;
        let rs1 = (j * 3 + 1) as u64;
        let rs2 = (j * 5 + 2) as u64;
        let rd = if j == 1 { 0 } else { (j + 3) as u64 };
        set(&mut row, cols.frs1(0), 6, rs1);
        set(&mut row, cols.frs2(0), 6, rs2);
        set(&mut row, cols.frd(0), 6, rd);
        set(&mut row, cols.a(alu_bits::SUM, 0), 64, words[j] << 3);
        set(&mut row, cols.ram_wa, 32, words[j] << 3);
        addresses[0][j] = if ecall { 17 } else { rs1 };
        addresses[1][j] = if ecall { 10 } else { rs2 };
        addresses[2][j] = if !enabled { 0 } else if ecall { 10 } else if rd == 0 { 32 } else { rd };
        addresses[3][j] = if load || store { words[j] } else { 1 << 29 };
        addresses[4][j] = if store { words[j] } else { 1 << 29 };
        rows.pack_row(j, &row);
    }
    let ports = [Port::RegisterRead(0), Port::RegisterRead(1), Port::RegisterWrite,
        Port::RamRead, Port::RamWrite];
    for (which, port) in ports.into_iter().enumerate() {
        let width = if which < 3 { 6 } else { 30 };
        let cycle = point(11 + which as u128, n as usize);
        let eq = mpoly::eq_table256(&cycle);
        let bits = (0..width).map(|b| addresses[which].iter().zip(&eq)
            .filter(|(address, _)| *address >> b & 1 != 0)
            .fold(F::ZERO, |v, (_, &w)| v.add(w))).collect();
        let query = AddressQuery { port, point: cycle, bits, gamma: point(97, width) };
        let (proof, pclaims) = address_bind::prove(&layout, &rows, &query,
            &mut Transcript::new("architectural-source-discharge")).unwrap();
        let verify = |q: &AddressQuery, p: &address_bind::AddressProof| {
            address_bind::verify(&layout, q, p, &mut Transcript::new("architectural-source-discharge"))
        };
        let claims = verify(&query, &proof).unwrap();
        assert_eq!(pclaims, claims);
        assert!(source_ok(&layout, &rows, &claims));
        for bit in 0..width {
            let mut wrong = query.clone();
            wrong.bits[bit] = wrong.bits[bit].add(F { lo: K::ZERO, hi: K::ONE });
            assert!(address_bind::prove(&layout, &rows, &wrong,
                &mut Transcript::new("architectural-source-discharge")).is_err());
            assert!(verify(&wrong, &proof).map(|cs| !source_ok(&layout, &rows, &cs)).unwrap_or(true),
                "unbound architectural address bit {bit}");
        }
        for i in 0..proof.columns.len() {
            let mut wrong = proof.clone(); wrong.columns[i] = wrong.columns[i].add(F::ONE);
            assert!(verify(&query, &wrong).map(|cs| !source_ok(&layout, &rows, &cs)).unwrap_or(true),
                "unbound trace column {i}");
        }
    }
}
