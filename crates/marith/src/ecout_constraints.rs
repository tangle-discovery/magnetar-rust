//! ECOUT's full-width length constraints over the existing shared CPU witness.
//!
//! Root integration calls `extend_s1` after the ordinary s1 builder, before
//! preprocessing/Virtual Spartan. Register-11 authentication is supplied by
//! mprove's fixed third-read reduction; this module never trusts trace filling.
//! The existing tape.byte/tape.zero rows still bind every emitted low a0 byte.

use crate::cols::Cols;
use crate::constraints::S1_ID_BASE;
use crate::layout::flags_bits;
use crate::r1cs::{R1csRow, ZCols};
use crate::s1::S1;
use crate::visa::{alu_bits, ecall_kind};

/// Append sixty high-bit zero constraints and one exact range constraint.
///
/// Existing s1 rows already enforce LEN_i = emit3 * EC_A1_i (i<4) and
/// TAPEOH[k-1] = emit3 * eq4(LEN,k) for k=1..8. Those eight indicators are
/// mutually exclusive because they are defined by distinct Boolean constants.
/// Their sum equals emit3 iff a writing row's low nibble is in 1..8. Requiring
/// EC_A1[4..64] to vanish on that row upgrades this to the full u64 ABI range.
/// No new columns, virtual instructions, memory writes or retirements arise.
pub fn extend_s1(s1: &mut S1, cols: &Cols, z: &ZCols) -> Result<(), String> {
    for (name, count) in [
        ("tape.len", 4),
        ("tapeoh.root", 8),
        ("tape.byte", 64),
        ("tape.zero", 64),
        ("tape.valid", 1),
    ] {
        if s1.reg.entries().iter().filter(|e| e.name == name).count() != count {
            return Err(format!("ECOUT requires canonical {name} base constraints"));
        }
    }
    if z.w as u64 != cols.layout.total_cols() {
        return Err("ECOUT column layout mismatch".into());
    }
    if s1
        .reg
        .entries()
        .iter()
        .any(|e| e.name.starts_with("ecout.full"))
    {
        return Err("ECOUT constraints already installed".into());
    }
    let emit = cols.fl(flags_bits::ECALL_OH + ecall_kind::WRITE_OUTPUT);
    for bit in 4..64 {
        let id = s1.reg.register(
            S1_ID_BASE,
            "ecout.full.high_zero",
            "emit3 * EC_A1[bit>=4] = 0",
        );
        s1.mats.rows.push(R1csRow {
            id,
            a: vec![(emit, 1)],
            b: vec![(cols.a(alu_bits::EC_A1, bit), 1)],
            c: vec![],
        });
    }
    let id = s1.reg.register(
        S1_ID_BASE,
        "ecout.full.range_1_8",
        "sum(TAPEOH[1..8]) = emit3; defined indicators are mutually exclusive",
    );
    let mut a = vec![(emit, 1)];
    a.extend((0..8).map(|i| (cols.a(alu_bits::TAPEOH, i), 1)));
    s1.mats.rows.push(R1csRow {
        id,
        a,
        b: vec![(z.one, 1)],
        c: vec![],
    });
    Ok(())
}
