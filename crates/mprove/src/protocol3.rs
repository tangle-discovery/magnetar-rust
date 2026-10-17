//! Construction 3 protocol assembly (STEP B skeleton).
//!
//! Pipeline: ELF → micro-execution records → marith trace → dual SIMD R1CS →
//! Virtual Spartan → per-segment claims in the ledger → (stages C/D land in
//! memstages.rs) → MosaicPCS + ONE PCS eval argument.
//!
//! BLOCKED PIECES (pages/magnetar-rust/core/questions.md Q2/Q3): marith's
//! SparseR1cs still emits Remark-4 next_rows and pre-v2.2 contiguous z with
//! boundary-constant columns. Until the vm team lands the v2.1/v2.2 revision,
//! `convert_marith` REJECTS such relations rather than silently dropping
//! constraints — that rejection is the soundness gate for the whole engine.

use mfield::K;
use marith::layout::Layout;

/// Run the guest's VIRTUAL (micro) execution, collecting per-cycle records.
pub fn run_guest(
    prog: &mvm::elf::Program,
    exp: &mvm::virt::Expansion,
    input: [u8; 32],
    budget: u64,
) -> Result<Vec<mvm::micro::StepRecord>, String> {
    let mut records = Vec::new();
    mvm::micro::run_micro_with(prog, exp, input, budget, &mut |r| {
        records.push(r.clone());
    })
    .map_err(|f| format!("guest fault: {f:?}"))?;
    Ok(records)
}

/// Everything needed to run Virtual Spartan once the converter unblocks:
/// the marith trace (W bit rows) and both sparse relations.
pub struct DualSystem {
    pub layout: Layout,
    pub s1: marith::s1::S1,
    pub s2: marith::s2::S2,
    pub w_bits: Vec<Vec<u8>>,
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
    if records.is_empty() {
        return Err("guest retired no instructions".into());
    }
    let log_t = (records.len() as u64).next_power_of_two().trailing_zeros();
    let layout = Layout::new(exp.a_rom, a_ram, log_t);
    let trace = marith::trace::build_trace(&records, &input, layout.clone());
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
pub fn v22_violations(mats: &marith::r1cs::SparseR1cs<u128>, zc: &marith::r1cs::ZCols) -> (usize, usize) {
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

/// Convert a clean marith relation to the mspartan shape. The column remap
/// (w|1|x contiguous → interleaved halves z[2j]=w[j], z[2j+1]=(1,x)[j])
/// activates when marith lands the v2.2 z shape; until then this returns an
/// error naming the blocking violations.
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
    Err("marith z-shape pre-v2.2: interleave remap pending Q3".into())
}

// K is used by the stage functions that land with memstages.rs.
#[allow(dead_code)]
fn _k_marker(_: K) {}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(trace.w_bits.len() as u64, 1 << log_t);
        assert!(trace.w_bits.iter().all(|r| r.iter().all(|&b| b <= 1)));
    }

    #[test]
    fn v22_gate_reports_current_marith_state() {
        // Documents TODAY'S state: building the real dual system and running
        // the gate. This test is informational until the vm team lands the
        // revision; when it does, flip this to demand (0, 0).
        let prog = load_fibonacci();
        let dual = build_dual(&prog, [0u8; 32], 1 << 13, 30).expect("dual");
        let zc = marith::r1cs::ZCols::new(dual.layout.a_rom, dual.layout.total_cols());
        let s1w = widen_s1(&dual.s1.mats);
        let v1 = v22_violations(&s1w, &zc);
        let v2 = v22_violations(&dual.s2.mats, &zc);
        eprintln!("s1 violations (next_rows, bc_refs) = {v1:?}; s2 = {v2:?}");
        assert!(convert_marith(&s1w, &zc).is_err());
        assert!(convert_marith(&dual.s2.mats, &zc).is_err());
    }
}
