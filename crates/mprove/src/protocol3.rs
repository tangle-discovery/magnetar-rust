//! Construction 3 protocol assembly (STEP B).
//!
//! Pipeline: ELF → micro-execution records → marith trace → dual SIMD R1CS →
//! Virtual Spartan → per-segment claims in the ledger → (stages C/D land in
//! memstages.rs) → MosaicPCS + ONE PCS eval argument.
//!
//! v2.1/v2.2 soundness gate: marith's relations must carry NO Remark-4
//! next_rows (cross-cycle structure belongs to the memory-argument stages:
//! state tape, register/RAM arguments) and NO boundary-constant column
//! references (z = w | 1 | x exactly; boundary constants bind through the
//! public boundary forms). The revision landed (marith state-tape
//! conversion): s1 and s2 are gate-clean, and `convert_marith` accepts both.
//! The rejection below is retained verbatim — it is the soundness gate for
//! any future relation regression.

use marith::layout::Layout;
use mfield::tower256::F256;
use mfield::K;

/// Run the guest's VIRTUAL (micro) execution, collecting per-cycle records
/// up to and including the halting cycle (padding to T happens in the trace
/// builder; we must not feed post-halt padding as real instances beyond the
/// halting one).
///
/// `budget` limits retired RV64I instructions, including the exit ECALL.
/// Virtual expansion and halted padding may require more trace rows; only
/// that internal row allocation grows, up to the supported 2^24-row cap.
pub fn run_guest(
    prog: &mvm::elf::Program,
    exp: &mvm::virt::Expansion,
    input: [u8; 32],
    budget: u64,
) -> Result<Vec<mvm::micro::StepRecord>, String> {
    let (records, _) = run_guest_with_end(prog, exp, input, budget)?;
    Ok(records)
}

/// `run_guest` plus the guest's public output (the halting ECALL payload).
/// Shared by `run_guest` and the C3 prover with the same instruction ceiling.
pub fn run_guest_with_end(
    prog: &mvm::elf::Program,
    exp: &mvm::virt::Expansion,
    input: [u8; 32],
    budget: u64,
) -> Result<(Vec<mvm::micro::StepRecord>, Vec<u8>), String> {
    run_guest_inner(prog, exp, input, budget, exp.entry_micro_pc)
}

/// `run_guest_with_end` from an explicit start micro-pc — the forged-entry
/// regression test's engine hook (see `run_micro_trace_from`). Same ceiling /
/// padding semantics; the records are a LEGAL execution of the committed
/// ROM starting at `start_micro_pc` (registers at the M0 image).
pub fn run_guest_from_pc(
    prog: &mvm::elf::Program,
    exp: &mvm::virt::Expansion,
    input: [u8; 32],
    budget: u64,
    start_micro_pc: u32,
) -> Result<(Vec<mvm::micro::StepRecord>, Vec<u8>), String> {
    run_guest_inner(prog, exp, input, budget, start_micro_pc)
}

fn run_guest_inner(
    prog: &mvm::elf::Program,
    exp: &mvm::virt::Expansion,
    input: [u8; 32],
    budget: u64,
    start_micro_pc: u32,
) -> Result<(Vec<mvm::micro::StepRecord>, Vec<u8>), String> {
    let cap: u64 = 1 << 24;
    if budget == 0 {
        return Err("cycle budget must be positive".into());
    }
    let retired_limit = budget;
    let mut budget = budget.min(cap);
    loop {
        let mut records = Vec::new();
        let end =
            mvm::micro::run_micro_with_from(prog, exp, input, budget, start_micro_pc, &mut |r| {
                records.push(r.clone())
            })
            .map_err(|f| format!("guest fault: {f:?}"))?;
        match end {
            mvm::micro::MicroEnd::Halted { output, retired, .. } => {
                if retired as u64 > retired_limit {
                    return Err(format!("guest exceeded instruction budget {retired_limit}: retired {retired}"));
                }
                // Fresh-ELF battery edge: a guest whose halting ECALL
                // consumes the FINAL budget cycle returns Halted without
                // ever emitting a padded halted record (and a trace whose
                // halted record lands at index == budget needs a larger
                // pow2 tail, e.g. retiring exactly 4096 at --cycles 4096).
                // Both re-run at a doubled budget instead of erroring.
                let first_halt = match records.iter().position(|r| r.halted) {
                    Some(p) => p,
                    None => {
                        if budget >= cap {
                            return Err("halted end without a halted record".into());
                        }
                        budget = (budget * 2).min(cap);
                        continue;
                    }
                };
                let v_real = first_halt as u64 + 1;
                // Tiny-program floor: pad T to at least 8 cycles. Degenerate
                // traces (T=1/2/4) trip minimum-size assumptions downstream
                // (tape cells, sumcheck cubes); 8 is the smallest uniform
                // shape the whole pipeline accepts, and padding rows repeat
                // the halted state, so semantics are unchanged.
                let t = v_real.next_power_of_two().max(8);
                if (records.len() as u64) < t {
                    if budget >= cap {
                        return Err(format!(
                            "cycle budget {budget} below the padded trace length {t}"
                        ));
                    }
                    budget = t.max(budget * 2).min(cap);
                    continue;
                }
                records.truncate(t as usize);
                return Ok((records, output));
            }
            mvm::micro::MicroEnd::NotHalted { retired, .. } => {
                if retired as u64 >= retired_limit {
                    return Err(format!("guest did not halt within instruction budget {retired_limit}"));
                }
                if budget >= cap {
                    return Err("guest did not halt within the cycle budget".into());
                }
                budget = (budget * 2).min(cap);
            }
        }
    }
}

/// Everything needed to run Virtual Spartan once the converter unblocks:
/// the marith trace (W bit rows) and both sparse relations.
pub struct DualSystem {
    pub layout: Layout,
    pub s1: marith::s1::S1,
    pub s2: marith::s2::S2,
    /// [scale-memory DIET#6] packed at emission (marith::trace::PackedBits):
    /// the byte-per-bit form (t rows x total_cols bytes — 16 GiB at 2^21,
    /// never returned by the allocator) no longer exists anywhere.
    pub w_bits: marith::trace::PackedBits,
    pub log_t: u32,
}

pub fn build_dual(
    prog: &mvm::elf::Program,
    input: [u8; 32],
    cycles: u64,
    a_ram: u32,
) -> Result<DualSystem, String> {
    let exp = mvm::virt::expand(prog).map_err(|e| format!("expand: {e}"))?;
    let records = run_guest(prog, &exp, input, cycles)?;
    build_dual_with_records(&exp, &records, input, a_ram)
}

/// `build_dual` over caller-supplied records (the forged-entry regression
/// test injects the records of a legal execution started at a decoy
/// micro-pc; the honest path passes `run_guest` output).
pub fn build_dual_with_records(
    exp: &mvm::virt::Expansion,
    records: &[mvm::micro::StepRecord],
    input: [u8; 32],
    a_ram: u32,
) -> Result<DualSystem, String> {
    if records.is_empty() {
        return Err("guest retired no instructions".into());
    }
    let log_t = (records.len() as u64).next_power_of_two().trailing_zeros();
    let layout = Layout::new(exp.a_rom, a_ram, log_t);
    let trace = marith::trace::build_trace(records, &input, layout.clone());
    let cols = marith::cols::Cols::new(layout.clone());
    let zc = marith::r1cs::ZCols::new(exp.a_rom, layout.total_cols());
    let cfg = marith::visa::MachineConfig::FULL;
    let s1 = marith::s1::build_s1(&cols, &cfg, &zc);
    let s2 = marith::s2::build_s2(&cols, &cfg, &zc);
    Ok(DualSystem {
        layout,
        s1,
        s2,
        w_bits: trace.w_bits,
        log_t,
    })
}

/// v2.1/v2.2 soundness gate over a marith relation: refuses Remark-4
/// next_rows and boundary-constant column references. Returns the count of
/// offending items (0 = clean) so callers can report precisely.
pub fn v22_violations(
    mats: &marith::r1cs::SparseR1cs<u128>,
    zc: &marith::r1cs::ZCols,
) -> (usize, usize) {
    let x_end = zc.x0 + marith::layout::Layout::PUBLIC_INPUT_BITS;
    let mut bc_refs = 0usize;
    for row in &mats.rows {
        for entries in [&row.a, &row.b, &row.c] {
            for &(c, _) in entries {
                if c >= x_end {
                    bc_refs += 1;
                }
            }
        }
    }
    (mats.next_rows.len(), bc_refs)
}

/// Widen an s1 (F2-coefficient) relation to K coefficients.
pub fn widen_s1(mats: &marith::r1cs::SparseR1cs<u8>) -> marith::r1cs::SparseR1cs<u128> {
    let map_row = |row: &marith::r1cs::R1csRow<u8>| marith::r1cs::R1csRow {
        id: row.id,
        a: row.a.iter().map(|&(c, v)| (c, (v & 1) as u128)).collect(),
        b: row.b.iter().map(|&(c, v)| (c, (v & 1) as u128)).collect(),
        c: row.c.iter().map(|&(c, v)| (c, (v & 1) as u128)).collect(),
    };
    marith::r1cs::SparseR1cs {
        rows: mats.rows.iter().map(map_row).collect(),
        next_rows: mats.next_rows.iter().map(map_row).collect(),
    }
}

/// Column remap: marith contiguous z = w | 1 | x(256) → mspartan interleaved
/// z with x zero-padded to |w|-1 entries:
///   marith col c in [0, w)       -> mspartan 2c            (w[j])
///   marith col w (the one)       -> mspartan 1             ((1,x)[0])
///   marith col c in [x0, x0+256) -> mspartan 2((c-x0)+1)+1 ((1,x)[k], k>=1)
fn remap_col(c: u32, w_cols: u32, one: u32, x0: u32) -> u32 {
    if c < w_cols {
        2 * c
    } else if c == one {
        1
    } else {
        2 * ((c - x0) + 1) + 1
    }
}

/// Convert a clean marith relation to the mspartan shape. Requires zero
/// v2.1/v2.2 violations (see [`v22_violations`]); the remap is exact because
/// marith's x occupies columns [x0, x0+256) and every other (1,x) slot is
/// zero padding in the mspartan convention.
pub fn convert_marith(
    mats: &marith::r1cs::SparseR1cs<u128>,
    zc: &marith::r1cs::ZCols,
) -> Result<mspartan::r1cs::R1cs, String> {
    let (next, bc) = v22_violations(mats, zc);
    if next > 0 {
        return Err(format!(
            "{next} Remark-4 next_rows present (v2.1: state chains via the state-tape Twist; Q2)"
        ));
    }
    if bc > 0 {
        return Err(format!(
            "{bc} boundary-constant column references (v2.2: bc columns must vanish; Q3)"
        ));
    }
    let w_cols = zc.w;
    let rows = mats.rows.len();
    // mspartan paper shape: w_vars = |w| = w_cols, x_vars = w_cols-1,
    // m = 2*w_vars. Constraint rows are PADDED to m with empty (0=0·0)
    // rows — trivially satisfied, soundness-neutral.
    let w_vars = w_cols as usize;
    let m = 2 * w_vars;
    if !m.is_power_of_two() {
        return Err(format!(
            "m = {m} not a power of two (layout total_cols not pow2)"
        ));
    }
    // The 256 public-input bits must fit the (1,x) half: |x| <= w_vars-1.
    if (marith::layout::Layout::PUBLIC_INPUT_BITS as usize) > w_vars - 1 {
        return Err(format!(
            "256 input bits exceed (1,x) half of width {w_vars}"
        ));
    }
    if rows > m {
        return Err(format!("row count {rows} exceeds m = {m}"));
    }
    let conv = |pick: fn(&marith::r1cs::R1csRow<u128>) -> &Vec<(u32, u128)>| {
        let mut mat = mspartan::r1cs::SparseMat::zero(m, m);
        for (r, row) in mats.rows.iter().enumerate() {
            for &(c, v) in pick(row) {
                mat.add(r as u32, remap_col(c, w_cols, zc.one, zc.x0), K(v));
            }
        }
        mat
    };
    let a = conv(|r| &r.a);
    let b = conv(|r| &r.b);
    let c = conv(|r| &r.c);
    mspartan::r1cs::R1cs::new(a, b, c, w_vars, w_vars - 1)
        .map_err(|e| format!("mspartan shape: {e:?}"))
}

// K is used by the stage functions that land with memstages.rs.
#[allow(dead_code)]
fn _k_marker(_: K) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instruction_ceiling_counts_retirement_not_virtual_padding() {
        use mvm::elf::{testutil, PF_R, PF_X};
        use testutil::enc;
        for nops in 0..9 {
            let mut code = Vec::new();
            for _ in 0..nops {
                code.extend_from_slice(&enc::i_type(0, 0, 0, 0, enc::OP_IMM).to_le_bytes());
            }
            code.extend_from_slice(&enc::i_type(0, 0, 0, 10, enc::OP_IMM).to_le_bytes());
            code.extend_from_slice(&enc::i_type(93, 0, 0, 17, enc::OP_IMM).to_le_bytes());
            code.extend_from_slice(&0x00000073u32.to_le_bytes());
            let prog = mvm::elf::load(&testutil::build_test_elf(
                0x1000, &[(0x1000, PF_X | PF_R, code)],
            )).unwrap();
            let exp = mvm::virt::expand(&prog).unwrap();
            let retired = nops + 3;
            let reference = mvm::interp::run(&prog, [0; 32], retired).unwrap();
            assert!(matches!(reference, mvm::interp::RunEnd::Halted { cycles, .. } if cycles == retired));
            assert!(run_guest(&prog, &exp, [0; 32], retired - 1).is_err());
            let exact = run_guest(&prog, &exp, [0; 32], retired).unwrap();
            assert!(exact.len().is_power_of_two());
            assert!(exact.last().unwrap().halted);
            assert_eq!(exact.last().unwrap().retired as u64, retired);
            let slack = run_guest(&prog, &exp, [0; 32], retired + 20).unwrap();
            assert_eq!(exact.len(), slack.len());
            assert_eq!(slack.last().unwrap().retired as u64, retired);
        }
    }

    fn load_fibonacci() -> mvm::elf::Program {
        let bytes = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../guests/committed/fibonacci.elf"),
        )
        .expect("committed fibonacci.elf");
        mvm::elf::load(&bytes).expect("load")
    }

    #[test]
    fn real_guest_micro_pipeline_smoke() {
        let prog = load_fibonacci();
        let exp = mvm::virt::expand(&prog).unwrap();
        let records = run_guest(&prog, &exp, [0u8; 32], 1 << 13).expect("run");
        assert!(!records.is_empty());
        let log_t = (records.len() as u64).next_power_of_two().trailing_zeros();
        assert!(log_t <= 13);
        let layout = Layout::new(exp.a_rom, 30, log_t);
        let trace = marith::trace::build_trace(&records, &[0u8; 32], layout.clone());
        assert_eq!(trace.w_bits.rows() as u64, 1 << log_t);
        assert!(trace.w_bits.w_vars() > 0);
    }

    #[test]
    fn v22_gate_reports_current_marith_state() {
        // ENFORCING since the vm team landed the v2.1/v2.2 revision:
        // both s1 and s2 must be gate-clean AND convert; build_dual_relation
        // must succeed with the FULL dual (bin = s1, fld = s2).
        let prog = load_fibonacci();
        let dual = build_dual(&prog, [0u8; 32], 1 << 13, 30).expect("dual");
        let zc = marith::r1cs::ZCols::new(dual.layout.a_rom, dual.layout.total_cols());
        let s1w = widen_s1(&dual.s1.mats);
        let v1 = v22_violations(&s1w, &zc);
        let v2 = v22_violations(&dual.s2.mats, &zc);
        assert_eq!(v1, (0, 0), "s1 must be v2.1/v2.2-clean");
        assert_eq!(v2, (0, 0), "s2 must be v2.1/v2.2-clean");
        assert!(
            dual.s1.mats.next_rows.is_empty(),
            "raw s1 must carry no next_rows"
        );
        assert!(convert_marith(&s1w, &zc).is_ok(), "s1 must convert");
        assert!(
            convert_marith(&dual.s2.mats, &zc).is_ok(),
            "s2 must convert"
        );
        let (_, seg, w) = build_dual_relation(dual.layout.a_rom, dual.log_t).expect("full dual");
        assert!(w > 0);
        assert!(seg.log_cols() > 0);
    }

    #[test]
    fn gate_rejects_next_rows_and_bc_refs() {
        // The REJECTION side of the soundness gate: a relation carrying a
        // Remark-4 next_row or a boundary-constant column reference must be
        // counted by v22_violations and REFUSED by convert_marith — never
        // silently dropped or padded away.
        use marith::r1cs::{R1csRow, SparseR1cs, ZCols};
        let w_cols = 512u32;
        let zc = ZCols::new(6, w_cols as u64);
        let x_end = zc.x0 + marith::layout::Layout::PUBLIC_INPUT_BITS;
        // Dirty 1: one next_row (Remark-4 chaining row).
        let nexty = SparseR1cs {
            rows: vec![R1csRow {
                id: 1,
                a: vec![(0, 1u128)],
                b: vec![(zc.one, 1)],
                c: vec![(1, 1)],
            }],
            next_rows: vec![R1csRow {
                id: 2,
                a: vec![(0, 1u128)],
                b: vec![(zc.one, 1)],
                c: vec![(1, 1)],
            }],
        };
        assert_eq!(v22_violations(&nexty, &zc), (1, 0));
        let err = convert_marith(&nexty, &zc).expect_err("next_rows must be refused");
        assert!(err.contains("next_rows"), "error names next_rows: {err}");
        // Dirty 2: a bc-column reference (column at/after x_end).
        let bcy = SparseR1cs {
            rows: vec![R1csRow {
                id: 1,
                a: vec![(0, 1u128)],
                b: vec![(x_end, 1)],
                c: vec![(1, 1)],
            }],
            next_rows: vec![],
        };
        assert_eq!(v22_violations(&bcy, &zc), (0, 1));
        let err = convert_marith(&bcy, &zc).expect_err("bc refs must be refused");
        assert!(err.contains("boundary-constant"), "error names bc: {err}");
        // And build_dual_relation could never have returned them: it errs on
        // any nonzero count (same check, public-parameter path).
    }

    #[test]
    fn bin_relation_is_full_s1() {
        // The Construction-3 bin relation must be the CONVERTED s1 — every
        // s1 constraint row present (nothing dropped), never the empty 0=0
        // padding relation. Compare distinct nonzero rows per matrix.
        let prog = load_fibonacci();
        let dual = build_dual(&prog, [0u8; 32], 1 << 13, 30).expect("dual");
        let zc = marith::r1cs::ZCols::new(dual.layout.a_rom, dual.layout.total_cols());
        let bin = convert_marith(&widen_s1(&dual.s1.mats), &zc).expect("s1 converts");
        let nz_rows = |r: &mspartan::r1cs::R1cs| {
            let mut s = std::collections::BTreeSet::new();
            for m in [
                r.mat(mspartan::r1cs::Mat::A),
                r.mat(mspartan::r1cs::Mat::B),
                r.mat(mspartan::r1cs::Mat::C),
            ] {
                s.extend(m.entries.iter().map(|&(row, _, _)| row));
            }
            s.len()
        };
        let s1_rows = dual.s1.mats.rows.len();
        assert!(s1_rows > 0, "s1 has constraint rows");
        assert!(nz_rows(&bin) > 0, "bin relation is non-empty");
        // Every s1 row survives conversion (nothing dropped; every row has a
        // non-empty A side by construction, so union(a,b,c) covers all rows).
        assert_eq!(nz_rows(&bin), s1_rows, "all s1 rows converted into bin");
        // The assembled dual keeps it: bin non-empty, same shape as fld.
        let (dd, _, _) = build_dual_relation(dual.layout.a_rom, dual.log_t).expect("dual rel");
        assert_eq!(nz_rows(&dd.bin.base), s1_rows, "VS bin carries all s1 rows");
        assert_eq!(
            nz_rows(&dd.fld.base),
            dual.s2.mats.rows.len(),
            "VS fld carries all s2 rows"
        );
        eprintln!(
            "dual relation: a_rom={} log_t={} total_cols={} | s1 rows={} (next={}) -> bin nnz_rows={} m={} | s2 rows={} -> fld m={}",
            dual.layout.a_rom,
            dual.log_t,
            dual.layout.total_cols(),
            s1_rows,
            dual.s1.mats.next_rows.len(),
            nz_rows(&dd.bin.base),
            dd.bin.base.m(),
            dual.s2.mats.rows.len(),
            dd.fld.base.m()
        );
    }

    #[test]
    fn converter_remap_preserves_satisfaction() {
        // Synthetic CLEAN relation in marith's contiguous convention:
        // w = 512 cols (so the 256 x bits fit the (1,x) half), x = 256 bits.
        // Row: (w0 + 1 + x0bit) * (w1) = w2  (arbitrary but satisfiable).
        use marith::r1cs::{R1csRow, SparseR1cs, ZCols};
        let w_cols = 512u32;
        let zc = ZCols::new(6, w_cols as u64); // a_rom irrelevant, no bc refs
        let row = R1csRow {
            id: 1,
            a: vec![(0, 1u128), (zc.one, 1), (zc.x0, 1)],
            b: vec![(1, 1)],
            c: vec![(2, 1)],
        };
        let mats = SparseR1cs {
            rows: vec![row],
            next_rows: vec![],
        };
        let r1cs = convert_marith(&mats, &zc).expect("clean relation converts");
        // Witness: w = [1, 1, 2? no — bits only in real life, but K-valued
        // works for the dense check] pick w0=1, w1=x0bit+2, w2=w0*w1.
        let xbit = K(3);
        let w0 = K(5);
        let w1 = w0 + xbit + K(1); // a-side = w0 + 1 + xbit (XOR addition)
        let w2 = (w0 + K::ONE + xbit) * w1; // constraint: az*bz = cz
        let mut w = vec![K::ZERO; w_cols as usize];
        w[0] = w0;
        w[1] = w1;
        w[2] = w2;
        let x_full = {
            let mut v = vec![K::ZERO; w_cols as usize - 1];
            v[0] = xbit; // marith x bit 0
            v
        };
        let _ = &x_full;
        assert!(r1cs.sat(&w, &x_full), "remapped relation satisfied");
        // And the un-satisfied twin rejects.
        let mut w_bad = w.clone();
        w_bad[2] = w_bad[2] + K::ONE;
        assert!(!r1cs.sat(&w_bad, &x_full));
    }
}

// ===========================================================================
// STEP B: Virtual Spartan assembly over the FULL dual system. Since the
// marith v2.1/v2.2 revision landed, bin = converted s1 (the GF(2)-side
// relation — no next_rows, no bc refs; gate-checked in build_dual_relation)
// and fld = converted s2. build_dual_relation ERRS on any violation rather
// than degrading to a subset, so the bin relation can never silently become
// an empty 0=0 again (pinned by tests: gate_rejects_* and
// bin_relation_is_full_s1).
// ===========================================================================

use crate::ledger::{ClaimLedger, Stage};
use crate::wire::{put_field256, put_fields256, put_u32, SectionReader};
use mhash::dom;
use mhash::transcript::Transcript;
use mspartan::virtual_spartan::{virtual_spartan_prove, virtual_spartan_verify};
use mspartan::{DualRelations, Segment, SegmentLayout, VirtualClaim, VirtualProof};

/// SegId code -> the stage that consumes the claim on that witness segment
/// (protocol.rs stage map). Direct segments with no reduction consumer pay
/// into Mosaic directly.
pub fn consumer_for_seg(id: &marith::layout::SegId) -> Stage {
    use marith::layout::SegId::*;
    match id {
        Rs1v | Rs2v | Rdv => Stage::TwistRegs,
        RamR | RamWa | RamWv => Stage::TwistRam,
        Tape => Stage::TwistTape,
        ShiftOut => Stage::RouterShift,
        Pc | Fetch => Stage::Shout,
        Alu | Flags | StoreCopy | LowBits => Stage::Mosaic,
        _ => Stage::Mosaic,
    }
}

/// marith Layout -> mspartan SegmentLayout. The packed registry v2 column
/// space decomposes EXACTLY into aligned subcubes: each segment's owned
/// range (single `alloc` subcube when pinned, greedy exact decomposition
/// otherwise), then the zero tail as padding subcubes. The partition is
/// exact by construction (marith::layout::Layout::subcubes).
pub fn segment_layout_from(layout: &Layout) -> Result<SegmentLayout, String> {
    let mut segs: Vec<Segment> = Vec::new();
    for sc in layout.subcubes() {
        let code = sc.id.map(|s| s.code()).unwrap_or(u32::MAX);
        segs.push(Segment {
            id: mpoly::PolyId::Segment(code),
            log_len: sc.log_len as usize,
            suffix: sc.start >> sc.log_len,
            padding: sc.id.is_none(),
        });
    }
    SegmentLayout::new(segs).map_err(|e| format!("segment layout: {e:?}"))
}

/// Trace bits -> K-valued witness rows (one per instance, padded to w_vars).
/// The public x row: 256 input bits, zero-padded to x_vars (= w_vars - 1).
fn x_row(input32: &[u8; 32], x_vars: usize) -> Vec<K> {
    let mut x = vec![K::ZERO; x_vars];
    let bits = Layout::public_input_poly(input32);
    for (j, &b) in bits.iter().enumerate().take(x_vars.min(256)) {
        x[j] = K((b & 1) as u128);
    }
    x
}

/// Build the dual relation (bin, fld) from public parameters ONLY — used by
/// both the prover and the jailed verifier (matrices are a pure function of
/// (a_rom, log_t); vk.machine_config_hash pins the marith revision).
pub fn build_dual_relation(
    a_rom: u32,
    log_t: u32,
) -> Result<(DualRelations, SegmentLayout, u32), String> {
    let layout = Layout::new(a_rom, 30, log_t);
    let cols = marith::cols::Cols::new(layout.clone());
    let zc = marith::r1cs::ZCols::new(a_rom, layout.total_cols());
    let cfg = marith::visa::MachineConfig::FULL;
    let s1 = marith::s1::build_s1(&cols, &cfg, &zc);
    let s2 = marith::s2::build_s2(&cols, &cfg, &zc);
    // v2.1/v2.2 gate: both relations must be clean (no Remark-4 next_rows,
    // no bc-column refs). The gate ERRS rather than dropping constraints.
    let (n1, b1) = v22_violations(&widen_s1(&s1.mats), &zc);
    if n1 + b1 > 0 {
        return Err(format!(
            "s1 not v2.1/v2.2-clean: {n1} next_rows, {b1} bc refs"
        ));
    }
    let (n2, b2) = v22_violations(&s2.mats, &zc);
    if n2 + b2 > 0 {
        return Err(format!(
            "s2 not v2.1/v2.2-clean: {n2} next_rows, {b2} bc refs"
        ));
    }
    let bin = convert_marith(&widen_s1(&s1.mats), &zc)?;
    let fld = convert_marith(&s2.mats, &zc)?;
    let w_vars = fld.w_vars as u32;
    let dual = DualRelations::new(
        mspartan::SimdR1cs::new(bin, log_t as usize).map_err(|e| format!("simd bin: {e:?}"))?,
        mspartan::SimdR1cs::new(fld, log_t as usize).map_err(|e| format!("simd fld: {e:?}"))?,
    )
    .map_err(|e| format!("dual: {e:?}"))?;
    let seg = segment_layout_from(&layout)?;
    Ok((dual, seg, w_vars))
}

/// Everything the prover needs for the VS stage over a real execution.
// [vs-ztables note] w_rows changed type Vec<Vec<K>> -> mspartan::WitnessBits
// (bit-packed, 1 bit/column; the K-per-bit rows were 4-8 GiB at T=2^16) and
// x_rows (q copies of ONE row) -> the single public row `x`. The field
// NAME `w_rows` is kept: downstream consumers (c3/memstages/pcs/stage-bench)
// use `sys.w_rows.iter().map(|r| r.iter().map(|k| (k.0 & 1) as u8))`, which
// WitnessBits's row/entry iterators reproduce (K 0/1 per entry).
pub struct VsSystem {
    pub dual: DualRelations,
    pub seg: SegmentLayout,
    pub w_rows: mspartan::WitnessBits,
    pub x: Vec<K>,
    pub log_t: u32,
    pub a_rom: u32,
    /// Honest stub markers carried into the ledger page: what this subset
    /// does NOT yet prove.
    pub stubs: Vec<&'static str>,
}

pub const VS_STUBS: &[&str] = &[
    "memory arguments (Twists/Routers/Shout over aux tables) not wired: mmem FS absorb hooks pending (Q1) — load/store values and fetch one-hot binding unproven",
    "segment claims are bound to cm_G (step D landed); ROM/RAM0 openings ride preprocess commitments once Shout lands",
];

pub fn build_vs(
    prog: &mvm::elf::Program,
    input: &[u8; 32],
    cycles: u64,
) -> Result<VsSystem, String> {
    let dual_sys = build_dual(prog, *input, cycles, 30)?;
    build_vs_from_dual(dual_sys, input)
}

/// `build_vs` over caller-supplied records (see `build_dual_with_records`).
pub fn build_vs_with_records(
    prog: &mvm::elf::Program,
    records: &[mvm::micro::StepRecord],
    input: &[u8; 32],
) -> Result<VsSystem, String> {
    let exp = mvm::virt::expand(prog).map_err(|e| format!("expand: {e}"))?;
    let dual_sys = build_dual_with_records(&exp, records, *input, 30)?;
    build_vs_from_dual(dual_sys, input)
}

fn build_vs_from_dual(mut dual_sys: DualSystem, input: &[u8; 32]) -> Result<VsSystem, String> {
    let log_t = dual_sys.log_t;
    let a_rom = dual_sys.layout.a_rom;
    let (dual, seg, w_vars) = build_dual_relation(a_rom, log_t)?;
    // Pack the trace bits once (u8/bit -> 1 bit) and drop the DualSystem:
    // peak here was w_bits + K-valued w_rows + q copies of x (~8.7 GiB at
    // T=2^16, m=8192); now it is the packed bits + one x row.
    // [scale-memory DIET#6] the trace arrives ALREADY packed — the words move
    // into WitnessBits with zero repacking (identical layout, pinned by
    // from_packed_matches_from_bits).
    let (words, row_words, rows, pv) = std::mem::take(&mut dual_sys.w_bits).into_parts();
    debug_assert_eq!(pv, w_vars as usize);
    let w_rows = mspartan::WitnessBits::from_packed(words, row_words, rows, pv);
    drop(dual_sys);
    let x = x_row(input, w_vars as usize - 1);
    Ok(VsSystem {
        dual,
        seg,
        w_rows,
        x,
        log_t,
        a_rom,
        stubs: VS_STUBS.iter().copied().collect(),
    })
}

/// Absorb the VS statement into the transcript before any challenge draw
/// (both sides do this identically).
fn absorb_vs_statement(ts: &mut Transcript, a_rom: u32, log_t: u32, input32: &[u8; 32]) {
    ts.absorb_u32(dom::VSO, a_rom);
    ts.absorb_u32(dom::VSO, log_t);
    ts.absorb_bytes(dom::VSO, input32);
}

/// Prover: run Virtual Spartan, return the proof + per-segment claims.
pub fn prove_vs(
    sys: &VsSystem,
    input32: &[u8; 32],
    ts: &mut Transcript,
) -> Result<(VirtualProof, Vec<VirtualClaim>), String> {
    absorb_vs_statement(ts, sys.a_rom, sys.log_t, input32);
    let proof = virtual_spartan_prove(&sys.dual, &sys.seg, ts, &sys.w_rows, &sys.x)
        .map_err(|e| format!("vs prove: {e:?}"))?;
    let claims = sys_claims(&sys.seg, &proof);
    Ok((proof, claims))
}

/// Recompute the per-segment claims from a proof (layout order, padding
/// segments skipped — mirrors virtual_spartan_verify's output).
fn sys_claims(seg: &SegmentLayout, proof: &VirtualProof) -> Vec<VirtualClaim> {
    seg.segments
        .iter()
        .zip(proof.v_seg.iter())
        .filter(|(s, _)| !s.padding)
        .map(|(s, &v)| VirtualClaim {
            poly: s.id,
            point: Vec::new(), // filled by verify (rinst||r_i); prover-side ledger rows use the verify output
            value: v,
        })
        .collect()
}

/// Jailed verifier: rebuild the dual from public params, replay the
/// transcript, check every round message; returns the per-segment claims.
pub fn verify_vs(
    a_rom: u32,
    log_t: u32,
    input32: &[u8; 32],
    proof: &VirtualProof,
    ts: &mut Transcript,
) -> Result<Vec<VirtualClaim>, String> {
    let (dual, seg, w_vars) = build_dual_relation(a_rom, log_t)?;
    let x = x_row(input32, w_vars as usize - 1);
    // x is uniform across instances: the verifier holds ONE row (the old
    // per-instance x_rows table was O(T·m) — 549 GiB at T=2^20).
    absorb_vs_statement(ts, a_rom, log_t, input32);
    virtual_spartan_verify(&dual, &seg, ts, &x, proof).map_err(|e| format!("vs verify: {e:?}"))
}

/// Record the VS claims in the ledger with their consuming stages.
pub fn ledger_vs_claims(ledger: &mut ClaimLedger, claims: &[VirtualClaim]) {
    for c in claims {
        let consumer = match c.poly {
            mpoly::PolyId::Segment(code) => marith::layout::SegId::from_code(code)
                .map(|id| consumer_for_seg(&id))
                .unwrap_or(Stage::Mosaic),
            _ => Stage::Mosaic,
        };
        ledger.record(c.clone(), Stage::VirtualSpartan, consumer);
    }
}

// ---- wire codec for the SECTION_VS payload ----

pub fn vs_proof_to_bytes(p: &VirtualProof) -> Vec<u8> {
    let mut b = Vec::new();
    for rel in 0..2 {
        put_u32(&mut b, p.outer[rel].len() as u32);
        for round in &p.outer[rel] {
            put_u32(&mut b, round.len() as u32);
            put_fields256(&mut b, round);
        }
    }
    for rel in 0..2 {
        put_fields256(&mut b, &p.v[rel]);
    }
    put_u32(&mut b, p.inner.len() as u32);
    for round in &p.inner {
        put_u32(&mut b, round.len() as u32);
        put_fields256(&mut b, round);
    }
    put_field256(&mut b, p.v_w);
    put_u32(&mut b, p.v_seg.len() as u32);
    put_fields256(&mut b, &p.v_seg);
    b
}

pub fn vs_proof_from_bytes(bytes: &[u8]) -> Result<VirtualProof, String> {
    let mut sr = SectionReader::new(bytes);
    let mut outer: [Vec<Vec<F256>>; 2] = [Vec::new(), Vec::new()];
    for rel in 0..2 {
        let n = sr.u32().map_err(|e| e.to_string())? as usize;
        outer[rel] = Vec::with_capacity(n);
        for _ in 0..n {
            let m = sr.u32().map_err(|e| e.to_string())? as usize;
            outer[rel].push(sr.fields256(m).map_err(|e| e.to_string())?);
        }
    }
    let mut v = [[F256::ZERO; 3]; 2];
    for rel in 0..2 {
        v[rel] = sr
            .fields256(3)
            .map_err(|e| e.to_string())?
            .try_into()
            .unwrap();
    }
    let n = sr.u32().map_err(|e| e.to_string())? as usize;
    let mut inner = Vec::with_capacity(n);
    for _ in 0..n {
        let m = sr.u32().map_err(|e| e.to_string())? as usize;
        inner.push(sr.fields256(m).map_err(|e| e.to_string())?);
    }
    let v_w = sr.field256().map_err(|e| e.to_string())?;
    let nseg = sr.u32().map_err(|e| e.to_string())? as usize;
    let v_seg = sr.fields256(nseg).map_err(|e| e.to_string())?;
    if !sr.done() {
        return Err("trailing bytes in VS section".into());
    }
    Ok(VirtualProof {
        outer,
        v,
        inner,
        v_w,
        v_seg,
    })
}

#[cfg(test)]
mod vs_tests {
    use super::*;

    fn load_fib() -> mvm::elf::Program {
        let bytes = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../guests/committed/fibonacci.elf"),
        )
        .expect("committed fibonacci.elf");
        mvm::elf::load(&bytes).expect("load")
    }

    fn load_hot_cell() -> mvm::elf::Program {
        let bytes = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../guests/committed/hot-cell-increment.elf"),
        )
        .expect("committed hot-cell-increment.elf");
        mvm::elf::load(&bytes).expect("load")
    }

    #[test]
    fn dual_sats_over_real_witness() {
        let prog = load_fib();
        let dual = build_dual(&prog, [0u8; 32], 1 << 13, 30).expect("dual");
        let zc = marith::r1cs::ZCols::new(dual.layout.a_rom, dual.layout.total_cols());
        let r1 = convert_marith(&widen_s1(&dual.s1.mats), &zc).expect("s1 converts");
        let r1cs = convert_marith(&dual.s2.mats, &zc).expect("s2 converts");
        let w_vars = zc.w as usize;
        let t = dual.w_bits.rows();
        let x = x_row(&[0u8; 32], w_vars - 1);
        for row in 0..t {
            let mut w = vec![K::ZERO; w_vars];
            for j in 0..w_vars {
                w[j] = K((dual.w_bits.bit(row, j) & 1) as u128);
            }
            assert!(r1cs.sat(&w, &x), "s2 violated at trace row {row}");
            assert!(r1.sat(&w, &x), "s1 violated at trace row {row}");
        }
    }

    #[test]
    fn dual_sats_over_real_witness_hot_cell() {
        // Second committed guest: both converted relations satisfied by the
        // real witness on a load/store-heavy trace (not just fibonacci's
        // ALU/branch profile).
        let prog = load_hot_cell();
        let dual = build_dual(&prog, [0u8; 32], 1 << 13, 30).expect("dual");
        let zc = marith::r1cs::ZCols::new(dual.layout.a_rom, dual.layout.total_cols());
        let r1 = convert_marith(&widen_s1(&dual.s1.mats), &zc).expect("s1 converts");
        let r1cs = convert_marith(&dual.s2.mats, &zc).expect("s2 converts");
        let w_vars = zc.w as usize;
        let x = x_row(&[0u8; 32], w_vars - 1);
        for row in 0..dual.w_bits.rows() {
            let mut w = vec![K::ZERO; w_vars];
            for j in 0..w_vars {
                w[j] = K((dual.w_bits.bit(row, j) & 1) as u128);
            }
            assert!(r1cs.sat(&w, &x), "s2 violated at trace row {row}");
            assert!(r1.sat(&w, &x), "s1 violated at trace row {row}");
        }
    }

    #[test]
    fn dual_relation_is_log_t_independent() {
        // The jailed verifier rebuilds the relation from (a_rom, log_t); the
        // row set itself must not depend on log_t (vk binding is by a_rom).
        let (_, seg9, w9) = build_dual_relation(8, 9).expect("log_t=9");
        let (_, seg13, w13) = build_dual_relation(8, 13).expect("log_t=13");
        assert_eq!(w9, w13, "w_vars must not depend on log_t");
        assert_eq!(
            seg9.segments
                .iter()
                .map(|s| (s.id, s.log_len, s.suffix, s.padding))
                .collect::<Vec<_>>(),
            seg13
                .segments
                .iter()
                .map(|s| (s.id, s.log_len, s.suffix, s.padding))
                .collect::<Vec<_>>(),
        );
    }

    #[test]
    fn fibonacci_vs_roundtrip_and_tamper() {
        let prog = load_fib();
        let input = [0u8; 32];
        let t0 = std::time::Instant::now();
        let sys = build_vs(&prog, &input, 1 << 13).expect("build_vs");
        let t_build = t0.elapsed();
        let mut ts_p = Transcript::new("magnetar-m3-vs");
        let t1 = std::time::Instant::now();
        let (proof, _claims_p) = prove_vs(&sys, &input, &mut ts_p).expect("prove_vs");
        let t_prove = t1.elapsed();
        let bytes = vs_proof_to_bytes(&proof);
        let proof2 = vs_proof_from_bytes(&bytes).expect("codec roundtrip");
        assert_eq!(vs_proof_to_bytes(&proof2), bytes);
        let mut ts_v = Transcript::new("magnetar-m3-vs");
        let t2 = std::time::Instant::now();
        let claims =
            verify_vs(sys.a_rom, sys.log_t, &input, &proof2, &mut ts_v).expect("verify_vs");
        let t_verify = t2.elapsed();
        assert_eq!(
            claims.iter().map(|c| (c.poly, c.value)).collect::<Vec<_>>(),
            _claims_p
                .iter()
                .map(|c| (c.poly, c.value))
                .collect::<Vec<_>>(),
            "prover/verifier claim values must agree"
        );
        // Ledger wiring: every claim recorded and discharged at its consumer.
        let mut ledger = ClaimLedger::new();
        ledger_vs_claims(&mut ledger, &claims);
        for i in 0..ledger.entries().len() {
            ledger.discharge(i);
        }
        assert!(ledger.replay_check().is_empty());
        eprintln!(
            "fibonacci VS: log_t={}, segs={}, vs_bytes={}B, build={:?}, prove={:?}, verify={:?}",
            sys.log_t,
            claims.len(),
            bytes.len(),
            t_build,
            t_prove,
            t_verify
        );
        // Tamper: any single field flip in the outer rounds must reject.
        let mut bad = bytes.clone();
        let off = 4 + 4; // inside first outer round's field bytes
        bad[off] ^= 1;
        let bad_proof = vs_proof_from_bytes(&bad).expect("codec");
        let mut ts_v2 = Transcript::new("magnetar-m3-vs");
        assert!(
            verify_vs(sys.a_rom, sys.log_t, &input, &bad_proof, &mut ts_v2).is_err(),
            "tampered outer round accepted"
        );
        // Tamper: wrong claimed segment value.
        let mut proof3 = proof.clone();
        let last = proof3.v_seg.len() - 1;
        proof3.v_seg[last] = proof3.v_seg[last] + F256::ONE;
        let mut ts_v3 = Transcript::new("magnetar-m3-vs");
        assert!(
            verify_vs(sys.a_rom, sys.log_t, &input, &proof3, &mut ts_v3).is_err(),
            "tampered segment value accepted"
        );
    }
}

/// Deterministic serialization of a sparse relation (row-major, id + sorted
/// entries, LE u128 coefficients). Used for the machine-config hash: the
/// jailed verifier rebuilds the same bytes from (a_rom, log_t).
pub fn serialize_sparse<T: Copy + Into<u128>>(mats: &marith::r1cs::SparseR1cs<T>) -> Vec<u8> {
    let mut b = Vec::new();
    put_u32(&mut b, mats.rows.len() as u32);
    put_u32(&mut b, mats.next_rows.len() as u32);
    let mut entry = |c: u32, v: T, b: &mut Vec<u8>| {
        put_u32(b, c);
        b.extend_from_slice(&Into::<u128>::into(v).to_le_bytes());
    };
    for row in mats.rows.iter().chain(mats.next_rows.iter()) {
        put_u32(&mut b, row.id);
        for entries in [&row.a, &row.b, &row.c] {
            let mut e: Vec<(u32, T)> = entries.to_vec();
            e.sort_unstable_by_key(|&(c, _)| c);
            put_u32(&mut b, e.len() as u32);
            for &(c, v) in &e {
                entry(c, v, &mut b);
            }
        }
    }
    b
}

/// Hash of the machine constraint system actually proven: SHA-256 over
/// ("magnetar-m3-constraints" || a_rom || ser(s1) || ser(s2)), built at the
/// canonical log_t = 0 (row sets are log_t-independent — pinned by test).
/// Both preprocess (vk) and the jailed verifier (rebuild) call this.
pub fn machine_constraint_hash(a_rom: u32) -> [u8; 32] {
    let layout = Layout::new(a_rom, 30, 0);
    let cols = marith::cols::Cols::new(layout.clone());
    let zc = marith::r1cs::ZCols::new(a_rom, layout.total_cols());
    let cfg = marith::visa::MachineConfig::FULL;
    let s1 = marith::s1::build_s1(&cols, &cfg, &zc);
    let s2 = marith::s2::build_s2(&cols, &cfg, &zc);
    let mut buf = Vec::new();
    buf.extend_from_slice(b"magnetar-m3-constraints");
    buf.extend_from_slice(&a_rom.to_le_bytes());
    buf.extend_from_slice(&serialize_sparse(&s1.mats));
    buf.extend_from_slice(&serialize_sparse(&s2.mats));
    mhash::sha2::sha256(&buf)
}

#[cfg(test)]
mod hash_tests {
    use super::*;

    #[test]
    fn machine_constraint_hash_is_log_t_independent_and_a_rom_sensitive() {
        // The verifier rebuilds at any log_t; the hash must not see log_t.
        let h0 = machine_constraint_hash(6);
        let layout = Layout::new(6, 30, 9);
        let cols = marith::cols::Cols::new(layout.clone());
        let zc = marith::r1cs::ZCols::new(6, layout.total_cols());
        let cfg = marith::visa::MachineConfig::FULL;
        let s1_9 = marith::s1::build_s1(&cols, &cfg, &zc);
        let s2_9 = marith::s2::build_s2(&cols, &cfg, &zc);
        let mut buf = Vec::new();
        buf.extend_from_slice(b"magnetar-m3-constraints");
        buf.extend_from_slice(&6u32.to_le_bytes());
        buf.extend_from_slice(&serialize_sparse(&s1_9.mats));
        buf.extend_from_slice(&serialize_sparse(&s2_9.mats));
        assert_eq!(
            h0,
            mhash::sha2::sha256(&buf),
            "s1/s2 rows must not depend on log_t"
        );
        // Different machine (a_rom) hashes differently.
        assert_ne!(h0, machine_constraint_hash(8));
    }
}
