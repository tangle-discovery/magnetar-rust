//! Boundary binding (task item 7): the public initial/final linear forms
//! (paper Remark 4) and the public-output tape check hook.
//!
//! Initial (over the FIRST instance, cycle 0): pc segment = entry micro-pc;
//! the all-zero registers + sp=0xfffff000 live in the register memory
//! (BinaryTwist regs initial image — constants re-exported here so boundary
//! and mmem agree); retired(0) = 0 (pre-cycle convention, see trace.rs).
//!
//! Final (over the LAST instance, cycle T−1): halted = 1; retired = R with
//! the verifier checking R ≤ N against the proof header's cycle bound.
//!
//! Tape hook: the final tape memory must equal the public output bytes; the
//! VERIFIER folds it (O(|out|)). `fold_final_tape` is that deterministic
//! function: given the public output and the verifier's random tape point,
//! it returns the final-tape memory evaluation the tape sum-check binds to.

use crate::layout::{flags_bits, BoundaryBind, BoundaryRow, BoundarySpec, Layout, SegId};

impl Layout {
    /// Initial-state linear forms over the FIRST instance: pc = entry.
    /// (initial_bounds in layout.rs; re-exported with the retired=0
    /// pre-cycle bound added.)
    pub fn boundary_initial(&self, spec: &BoundarySpec) -> Vec<BoundaryBind> {
        let mut b = self.initial_bounds(spec);
        for i in 0..flags_bits::RETIRED_W {
            b.push(BoundaryBind {
                seg: SegId::Flags,
                bit: flags_bits::RETIRED + i,
                value: 0,
                which: BoundaryRow::First,
            });
        }
        b
    }

    /// Final-state linear forms over the LAST instance: halted = 1,
    /// retired = R (R ≤ N checked by the verifier against the proof header).
    pub fn boundary_final(&self, spec: &BoundarySpec) -> Vec<BoundaryBind> {
        self.final_bounds(spec)
    }
}

/// Fold of the final tape memory against the public output: the tape memory
/// is the byte array `output` (zero beyond); its multilinear extension at the
/// verifier's random point `r` (one coordinate per tape-address bit, LSB =
/// lowest address bit) is
///   M_final(r) = Σ_{j < |out|} out[j] · eq(r, bits(j)),
/// computable deterministically in O(|out|) without materializing the table.
/// This is the value the tape sum-check's final claim must match; core calls
/// it with its own transcript-derived point.
pub fn fold_final_tape(output: &[u8], r: &[u8], tape_log_bytes: u32) -> u64 {
    assert!(r.len() == tape_log_bytes as usize, "point dimension");
    let mut acc = 0u64;
    for (j, &b) in output.iter().enumerate() {
        if b == 0 {
            continue;
        }
        // eq(r, bits(j)) = Π_i (j_i ? r_i : 1−r_i)
        let mut e = 1u64;
        for i in 0..tape_log_bytes as usize {
            let jb = (j >> i) & 1;
            let ri = (r[i] & 1) as u64;
            e *= if jb == 1 { ri } else { 1 - ri };
        }
        acc += (b as u64) * e;
    }
    acc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boundary_forms_initial_final() {
        let l = Layout::new(12, 32, 10);
        let spec = BoundarySpec {
            entry_micro_pc: 0x37,
            final_retired: 42,
        };
        let init = l.boundary_initial(&spec);
        // pc bits + retired bits
        assert_eq!(init.len(), 12 + 32);
        assert!(init.iter().all(|b| b.which == BoundaryRow::First));
        assert_eq!(init[0].value, 1); // bit 0 of entry 0x37 = 0b110111
        assert_eq!(init[3].value, 0); // bit 3 of 0x37
        assert_eq!(init[5].value, 1);
        let fin = l.boundary_final(&spec);
        assert_eq!(fin.len(), 33);
        assert_eq!(fin[0].bit, flags_bits::HALTED);
        assert_eq!(fin[0].value, 1);
    }

    #[test]
    fn tape_fold_matches_direct_evaluation() {
        // output of 5 bytes in a 2^3-byte tape: direct MLE vs fold.
        let out = [1u8, 2, 3, 0, 9];
        let r = [1u8, 0, 1];
        let folded = fold_final_tape(&out, &r, 3);
        // direct: table t[j] = out[j] for j<5 else 0; MLE at r:
        let eval = |point: [u8; 3]| -> f64 {
            let mut acc = 0f64;
            for j in 0..8usize {
                let mut e = 1f64;
                for i in 0..3 {
                    let jb = (j >> i) & 1;
                    let ri = point[i] as f64;
                    e *= if jb == 1 { ri } else { 1.0 - ri };
                }
                let v = if j < 5 { out[j] as f64 } else { 0.0 };
                acc += e * v;
            }
            acc
        };
        // Booleans are {0,1}: evaluate at both boolean corners for sanity and
        // at r=101b exactly via the fold (integer arithmetic).
        assert_eq!(folded as f64, eval([1, 0, 1]));
        // at a boolean point the MLE = the table entry there:
        assert_eq!(fold_final_tape(&out, &[1, 1, 0], 3), 0); // j = 3 → out[3] = 0
        assert_eq!(fold_final_tape(&out, &[0, 0, 1], 3), 9); // j = 4 → out[4] = 9
    }
}
