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
        return Err(format!("m = {m} not a power of two (layout total_cols not pow2)"));
    }
    // The 256 public-input bits must fit the (1,x) half: |x| <= w_vars-1.
    if (marith::layout::Layout::PUBLIC_INPUT_BITS as usize) > w_vars - 1 {
        return Err(format!("256 input bits exceed (1,x) half of width {w_vars}"));
    }
    if rows > m {
        return Err(format!("row count {rows} exceeds m = {m}"));
    }
    let mut conv = |pick: fn(&marith::r1cs::R1csRow<u128>) -> &Vec<(u32, u128)>| {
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
        // Since marith's v2.1 conversion landed, BOTH relations must be
        // gate-clean and convert. This is the M3 wiring's standing invariant.
        assert_eq!(v1, (0, 0), "s1 must be v2.1/v2.2 clean");
        assert_eq!(v2, (0, 0), "s2 must be v2.1/v2.2 clean");
        assert!(convert_marith(&s1w, &zc).is_ok());
        assert!(convert_marith(&dual.s2.mats, &zc).is_ok());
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
        let mats = SparseR1cs { rows: vec![row], next_rows: vec![] };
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

// ---------------------------------------------------------------------------
// STEP B: real-engine Virtual Spartan (Construction 2) on a marith dual system.
// ---------------------------------------------------------------------------


use mspartan::{DualRelations, Segment, SegmentLayout, SimdR1cs};

/// Build the mspartan SegmentLayout from the marith registry: each SegSpec is
/// an aligned pow2 block (base aligned to alloc); a final padding segment
/// covers any zero tail up to total_cols.
pub fn segment_layout_from_marith(
    layout: &marith::layout::Layout,
) -> Result<SegmentLayout, String> {
    let mut segments = Vec::new();
    let emit_aligned_padding = |segments: &mut Vec<Segment>, from: u64, to: u64| {
        let mut p = from;
        while p < to {
            let size_log = p.trailing_zeros().min((to - p).ilog2());
            segments.push(Segment {
                id: mpoly::PolyId::Segment(u32::MAX),
                log_len: size_log as usize,
                suffix: p >> size_log,
                padding: true,
            });
            p += 1u64 << size_log;
        }
    };
    let mut cursor: u64 = 0;
    for spec in &layout.segs {
        let log_len = spec.alloc.trailing_zeros() as usize;
        let suffix = spec.base >> log_len;
        segments.push(Segment {
            id: mpoly::PolyId::Segment(spec.id.code()),
            log_len,
            suffix,
            padding: false,
        });
        let seg_end = spec.base + spec.alloc as u64;
        // Cover any alignment gap before the next segment with padding blocks.
        emit_aligned_padding(&mut segments, cursor, spec.base);
        cursor = seg_end;
    }
    emit_aligned_padding(&mut segments, cursor, layout.total);
    SegmentLayout::new(segments).map_err(|e| format!("segment layout: {e:?}"))
}

/// Assemble the dual SIMD relations (bin = s1 widened, fld = s2) for T cycles.
pub fn dual_relations(
    system: &DualSystem,
) -> Result<DualRelations, String> {
    let zc = marith::r1cs::ZCols::new(system.layout.a_rom, system.layout.total);
    let s1w = widen_s1(&system.s1.mats);
    let base_bin = convert_marith(&s1w, &zc)?;
    let base_fld = convert_marith(&system.s2.mats, &zc)?;
    let bin = SimdR1cs::new(base_bin, system.log_t as usize).map_err(|e| format!("simd s1: {e:?}"))?;
    let fld = SimdR1cs::new(base_fld, system.log_t as usize).map_err(|e| format!("simd s2: {e:?}"))?;
    DualRelations::new(bin, fld).map_err(|e| format!("dual: {e:?}"))
}

/// Witness rows (bits -> K) and public-input rows for VS.
pub fn witness_rows(system: &DualSystem, input: &[u8; 32]) -> (Vec<Vec<K>>, Vec<Vec<K>>) {
    let q = 1usize << system.log_t;
    let w_vars = system.layout.total as usize;
    let w_rows: Vec<Vec<K>> = system
        .w_bits
        .iter()
        .map(|r| {
            let mut v: Vec<K> = r.iter().map(|&b| K((b & 1) as u128)).collect();
            v.resize(w_vars, K::ZERO);
            v
        })
        .collect();
    let x_bits = marith::layout::Layout::public_input_poly(input);
    let mut x_row: Vec<K> = x_bits.iter().map(|&b| K((b & 1) as u128)).collect();
    x_row.resize(w_vars - 1, K::ZERO);
    (w_rows, vec![x_row; q])
}

/// Run Virtual Spartan prove + verify on the real guest (round-trip check).
pub fn prove_virtual_spartan(
    system: &DualSystem,
    input: &[u8; 32],
) -> Result<Vec<mpoly::VirtualClaim>, String> {
    use mhash::Transcript;
    use mspartan::virtual_spartan::{virtual_spartan_prove, virtual_spartan_verify};

    let dr = dual_relations(system)?;
    let seg_layout = segment_layout_from_marith(&system.layout)?;
    let (w_rows, x_rows) = witness_rows(system, input);
    if !dr.sat(&w_rows, &x_rows) {
        return Err("dual relation NOT satisfied by the trace witness".into());
    }
    let mut ts = Transcript::new("magnetar-c3-vs");
    let proof = virtual_spartan_prove(&dr, &seg_layout, &mut ts, &w_rows, &x_rows)
        .map_err(|e| format!("vs prove: {e:?}"))?;
    let mut ts2 = Transcript::new("magnetar-c3-vs");
    let claims = virtual_spartan_verify(&dr, &seg_layout, &mut ts2, &x_rows, &proof)
        .map_err(|e| format!("vs verify: {e:?}"))?;
    Ok(claims)
}

#[cfg(test)]
mod vs_tests {
    use super::*;

    #[test]
    fn tiny_program_virtual_spartan_roundtrip() {
        // Tiny REAL program: li a7,93 ; ecall -> halts in 2 cycles, then
        // halted-state padding. Full marith layout (m = 2*32768), small T so
        // the VS prover tables stay in memory. Full-scale V=2^14 guests need
        // the M4 streaming prover (outer cube 2^27 tables today).
        let addi_a7_93: u32 = (93u32 << 20) | (0 << 15) | (0 << 12) | (17 << 7) | 0x13;
        let ecall: u32 = 0x0000_0073;
        let mut code = Vec::new();
        for w in [addi_a7_93, ecall] {
            code.extend_from_slice(&w.to_le_bytes());
        }
        let bytes = mvm::elf::testutil::build_test_elf(0x1000, &[(0x1000, 1 | 4, code)]);
        let prog = mvm::elf::load(&bytes).expect("tiny elf loads");
        let system = build_dual(&prog, [0u8; 32], 16, 30)
            .unwrap_or_else(|e| panic!("dual system: {e}"));
        let claims = prove_virtual_spartan(&system, &[0u8; 32])
            .expect("virtual spartan round trip on a real (tiny) program");
        assert!(!claims.is_empty());
        eprintln!(
            "tiny VS: {} segment claims, log_t = {}, log_m = {}",
            claims.len(),
            system.log_t,
            system.layout.total.trailing_zeros() + 1
        );
    }
}
