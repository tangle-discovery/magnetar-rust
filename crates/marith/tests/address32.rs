//! The fixed byte-address boundary is an arithmetic constraint as well as
//! an interpreter guard. No dishonest proof is constructed by this test.
use marith::{
    cols::Cols,
    layout::Layout,
    r1cs::ZCols,
    visa::{alu_bits, class, MachineConfig},
};
#[test]
fn memory_upper_sum_bits_are_constrained_without_touching_real32_bits() {
    let layout = Layout::new(6, 32, 0);
    let c = Cols::new(layout.clone());
    let zc = ZCols::new(6, layout.total_cols());
    let s2 = marith::s2::build_s2(&c, &MachineConfig::FULL, &zc);
    let row = s2
        .mats
        .rows
        .iter()
        .find(|r| s2.reg.info(r.id).map(|x| x.name) == Some("memory.addr32"))
        .unwrap();
    for port in [class::LOAD, class::STORE] {
        for bit in 0..64 {
            let mut z = vec![0u128; zc.len as usize];
            z[c.fclass(port) as usize] = 1;
            z[c.a(alu_bits::SUM, bit) as usize] = 1;
            let dot = |terms: &[(u32, u128)]| {
                terms
                    .iter()
                    .filter(|&&(col, _)| z[col as usize] != 0)
                    .fold(0u128, |a, &(_, k)| a ^ k)
            };
            assert_eq!(
                <u128 as marith::r1cs::Scalar>::mul(dot(&row.a), dot(&row.b)) == dot(&row.c),
                bit < 32,
                "port={port} sum bit={bit}"
            );
        }
    }
}
