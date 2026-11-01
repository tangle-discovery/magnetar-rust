//! ECALL-3's full-width length range, supplementary to s1's LEN and TAPEOH
//! decode rows. Call from build_s1; authenticating EC_A1 as x11 is a separate
//! register-memory obligation. These rows add no witness columns.

use crate::cols::Cols;
use crate::constraints::{ConstraintRegistry, S1_ID_BASE};
use crate::layout::flags_bits;
use crate::r1cs::R1csRow;
use crate::visa::{alu_bits, ecall_kind};

/// Together with existing LEN/TAPEOH rows and a bit-valued witness, enforce
/// emit3 => 1 <= EC_A1 <= 8. On all other instructions a1 is unrestricted.
pub fn length_rows(c: &Cols, one: u32, reg: &mut ConstraintRegistry) -> Vec<R1csRow<u8>> {
    let emit = c.fl(flags_bits::ECALL_OH + ecall_kind::WRITE_OUTPUT);
    let mut rows = Vec::with_capacity(61);
    for bit in 4..64 {
        rows.push(R1csRow {
            id: reg.register(S1_ID_BASE, "tape.a1_high_zero", "emit3 * EC_A1[i>=4] = 0"),
            a: vec![(emit, 1)],
            b: vec![(c.a(alu_bits::EC_A1, bit), 1)],
            c: vec![],
        });
    }
    let mut member = vec![(emit, 1)];
    member.extend((0..8).map(|slot| (c.a(alu_bits::TAPEOH, slot), 1)));
    rows.push(R1csRow {
        id: reg.register(S1_ID_BASE, "tape.a1_range", "sum TAPEOH[1..=8] = emit3"),
        a: member,
        b: vec![(one, 1)],
        c: vec![],
    });
    rows
}
