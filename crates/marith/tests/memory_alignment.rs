//! Evaluate the actual emitted CPU rows on every width/lane combination.
//! This is a direct invalid-relation check, not a proof-generation harness.
use marith::{
    cols::Cols,
    layout::Layout,
    r1cs::{check_row, ZCols},
    visa::{alu_bits as ab, class, MachineConfig},
};

#[test]
fn cpu_alignment_exactly_matches_all_load_and_store_widths() {
    let layout = Layout::new(6, 32, 0);
    let c = Cols::new(layout.clone());
    let zc = ZCols::new(6, layout.total_cols());
    let s1 = marith::s1::build_s1(&c, &MachineConfig::FULL, &zc);
    let alignment: Vec<_> = s1
        .mats
        .rows
        .iter()
        .filter(|r| {
            matches!(
                s1.reg.info(r.id).unwrap().name,
                "load.align" | "store.align" | "store.dword"
            )
        })
        .collect();
    assert_eq!(alignment.len(), 8);
    // Every address quarter, including the last word. High bits are free.
    for base in [0u32, 0x4000_0000, 0x8000_0000, 0xffff_fff8] {
        for store in [false, true] {
            for (kind, width) in if store {
                vec![(0, 1), (1, 2), (2, 4), (3, 8)]
            } else {
                vec![(0, 1), (1, 2), (2, 4), (3, 8), (4, 1), (5, 2), (6, 4)]
            } {
                for lane in 0..8 {
                    let mut z = vec![0u8; zc.len as usize];
                    z[zc.one as usize] = 1;
                    z[c.fclass(if store { class::STORE } else { class::LOAD }) as usize] = 1;
                    let address = base + lane;
                    for bit in 0..32 {
                        z[c.a(ab::SUM, bit) as usize] = ((address >> bit) & 1) as u8;
                    }
                    if store {
                        z[c.fwidth(0) as usize] = (kind & 1) as u8;
                        z[c.fwidth(1) as usize] = ((kind >> 1) & 1) as u8;
                        z[c.a(ab::STORE_DWORD, 0) as usize] = (kind == 3) as u8;
                    } else {
                        z[c.fldkoh(kind) as usize] = 1;
                    }
                    let accepted = alignment.iter().all(|r| check_row(r, &z, &z).is_ok());
                    assert_eq!(
                        accepted,
                        address % width == 0,
                        "store={store} kind={kind} addr={address:#x}"
                    );
                    if store {
                        // The width decoder itself is constrained, not a host fact.
                        z[c.a(ab::STORE_DWORD, 0) as usize] ^= 1;
                        assert!(alignment.iter().any(|r| check_row(r, &z, &z).is_err()));
                    }
                }
            }
        }
    }
}
