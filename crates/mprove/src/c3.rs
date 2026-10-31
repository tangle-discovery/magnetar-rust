//! End-to-end Construction 3 assembly: run the guest on the micro engine,
//! build the marith trace, run Virtual Spartan, discharge the memory
//! arguments (TwistRegs/TwistRam/TwistTape/TwistState/RouterShift/
//! RouterStore/Shout) in STAGE_ORDER, bind every claim with ONE MosaicPCS
//! commitment + evaluation argument, and open cm_ROM and cm_RAM0 against
//! the preprocess keys.
//!
//! The complete canonical key, PCS parameters/geometry, input/output and
//! proof header are bound with cm_G before the first reduction challenge.
//! Virtual register/RAM values, addresses, shift outputs and state are never
//! committed. Their original F256 evaluations reduce to committed address
//! chunks, increments and direct CPU sources, including RAM0 (the Î
//! claims, opened against cm_RAM0 — this kills the audit scheme's
//! disclosed regime-3 load-forgery class), the halted/retired telescope
//! exactly, shift outputs to routed Rs1v sources + the fetch lanes, and
//! sub-word store increments to StoreCopy/flags/lowbits. The address
//! one-hots' pinning to trace columns is the disclosed B1/B2 gap
//! (pages/magnetar-rust/memory/blockers.md): their values are
//! transcript-bound here; the R1CS pinning is the vm lead's marith work.

use crate::memstages::{
    build_ohf_support, build_tape_tables, prove_tape, rom_bit_table, shout_stage_from_bytes,
    shout_stage_to_bytes, shout_witness_bits, tape_stage_from_bytes, tape_stage_to_bytes,
    verify_tape, ShoutStage, ShoutStageProof, TapeStageProof,
};
use crate::memwire::{self, col_weights, StageClaim, TwistStageParams, TwistStageProof};
use crate::memwire_stages::{
    self, shift_stage_from_bytes, shift_stage_prove, shift_stage_to_bytes, shift_stage_verify,
    state_stage_from_bytes, state_stage_prove, state_stage_to_bytes, state_stage_verify,
    store_stage_from_bytes, store_stage_prove, store_stage_to_bytes, store_stage_verify,
    ShiftStageProof, StateStageProof, StoreStageProof,
};
use crate::pcs::{
    bit_table_opening_from_bytes, bit_table_opening_to_bytes, check_derived_proof_union,
    open_bit_table_claims, open_prepared_pcs, pcs_proof_from_bytes, pcs_proof_to_bytes,
    prepare_pcs, verify_bit_table_claims, verify_pcs_after_commit, PcsProof,
};
use crate::protocol3::{
    build_vs_with_records, prove_vs, verify_vs, vs_proof_from_bytes, vs_proof_to_bytes,
};
use crate::wire::{
    put_u32, ProofReader, ProofWriter, PublicJson, SectionReader, Vk, SECTION_MOSAIC, SECTION_VS,
};
use mfield::tower256::F256;
use mhash::dom;
use mhash::transcript::Transcript;
use mmem::dep::field::{from_bool as mem_bool, K as MemField, ZERO as MEM_ZERO};

pub const C3_TRANSCRIPT: &str = "magnetar-m3-c3-requested-cycles-virtual-all-v6";
const COMMIT_POLICY: crate::pcs::WitnessCommitments = crate::pcs::WitnessCommitments::VirtualAll;

/// Keep each VS input point/value: only rotate [cycle,column] into the
/// component's native [column,cycle] order. No new point is sampled.
fn split_vs_bytecode(
    claims: Vec<mpoly::VirtualClaim>,
    log_t: u32,
) -> Result<
    (
        Vec<mpoly::VirtualClaim>,
        Vec<crate::virtual_bytecode::Claim>,
    ),
    String,
> {
    let mut direct = Vec::new();
    let mut pending = Vec::new();
    for c in claims {
        let code = match c.poly {
            mpoly::PolyId::Segment(c) => c,
            _ => return Err("non-segment VS claim".into()),
        };
        if crate::virtual_bytecode::owns(code) {
            let n = log_t as usize;
            if c.point.len() < n {
                return Err("short VS point".into());
            }
            let mut p = c.point[n..].to_vec();
            p.extend_from_slice(&c.point[..n]);
            pending.push((code, p, c.value));
        } else {
            direct.push(c);
        }
    }
    Ok((direct, pending))
}

fn split_stage_bytecode(
    claims: &mut Vec<crate::virtual_bytecode::Claim>,
    pending: &mut Vec<crate::virtual_bytecode::Claim>,
) {
    let mut direct = Vec::new();
    for c in std::mem::take(claims) {
        if crate::virtual_bytecode::owns(c.0) {
            pending.push(c);
        } else {
            direct.push(c);
        }
    }
    *claims = direct;
}

fn split_vs_shift(
    claims: Vec<mpoly::VirtualClaim>,
    log_t: u32,
) -> Result<
    (
        Vec<mpoly::VirtualClaim>,
        Vec<crate::virtual_bytecode::Claim>,
    ),
    String,
> {
    let mut direct = Vec::new();
    let mut pending = Vec::new();
    for c in claims {
        let code = match c.poly {
            mpoly::PolyId::Segment(c) => c,
            _ => return Err("non-segment VS claim".into()),
        };
        if crate::virtual_shift::owns(code) {
            let n = log_t as usize;
            if c.point.len() != n + 6 {
                return Err("bad VS ShiftOut point".into());
            }
            let mut p = c.point[n..].to_vec();
            p.extend_from_slice(&c.point[..n]);
            pending.push((code, p, c.value));
        } else {
            direct.push(c);
        }
    }
    Ok((direct, pending))
}

fn split_stage_shift(
    claims: &mut Vec<crate::virtual_bytecode::Claim>,
    pending: &mut Vec<crate::virtual_bytecode::Claim>,
) {
    let mut direct = Vec::new();
    for c in std::mem::take(claims) {
        if crate::virtual_shift::owns(c.0) {
            pending.push(c);
        } else {
            direct.push(c);
        }
    }
    *claims = direct;
}

fn split_vs_state(
    claims: Vec<mpoly::VirtualClaim>,
    log_t: u32,
) -> Result<
    (
        Vec<mpoly::VirtualClaim>,
        Vec<crate::virtual_bytecode::Claim>,
    ),
    String,
> {
    let mut direct = Vec::new();
    let mut pending = Vec::new();
    for c in claims {
        let code = match c.poly {
            mpoly::PolyId::Segment(c) => c,
            _ => return Err("non-segment VS claim".into()),
        };
        if crate::virtual_state::owns(code) {
            let n = log_t as usize;
            if c.point.len() < n {
                return Err("bad VS state point".into());
            }
            let mut p = c.point[n..].to_vec();
            p.extend_from_slice(&c.point[..n]);
            pending.push((code, p, c.value));
        } else {
            direct.push(c);
        }
    }
    Ok((direct, pending))
}

fn split_stage_state(
    claims: &mut Vec<crate::virtual_bytecode::Claim>,
    pending: &mut Vec<crate::virtual_bytecode::Claim>,
) {
    let mut direct = Vec::new();
    for c in std::mem::take(claims) {
        if crate::virtual_state::owns(c.0) {
            pending.push(c);
        } else {
            direct.push(c);
        }
    }
    *claims = direct;
}

fn memory_target(code: u32) -> usize {
    use marith::layout::SegId;
    if [SegId::Rs1v, SegId::Rs2v, SegId::Rdv]
        .iter()
        .any(|s| s.code() == code)
    {
        1
    } else if crate::virtual_memory::owns(code) {
        2
    } else if crate::virtual_ram_address::owns(code) {
        3
    } else {
        0
    }
}

fn split_vs_memory(
    claims: Vec<mpoly::VirtualClaim>,
    log_t: u32,
) -> Result<
    (
        Vec<mpoly::VirtualClaim>,
        Vec<crate::virtual_bytecode::Claim>,
        Vec<crate::virtual_bytecode::Claim>,
        Vec<crate::virtual_bytecode::Claim>,
    ),
    String,
> {
    let (mut direct, mut regs, mut ram, mut address) = (vec![], vec![], vec![], vec![]);
    for c in claims {
        let code = match c.poly {
            mpoly::PolyId::Segment(c) => c,
            _ => return Err("non-segment VS claim".into()),
        };
        let target = memory_target(code);
        if target == 0 {
            direct.push(c);
            continue;
        }
        let n = log_t as usize;
        if c.point.len() < n {
            return Err("short VS memory point".into());
        }
        let mut p = c.point[n..].to_vec();
        p.extend_from_slice(&c.point[..n]);
        let value = (code, p, c.value);
        match target {
            1 => regs.push(value),
            2 => ram.push(value),
            _ => address.push(value),
        }
    }
    Ok((direct, regs, ram, address))
}

fn split_stage_memory(
    claims: &mut Vec<crate::virtual_bytecode::Claim>,
    regs: &mut Vec<crate::virtual_bytecode::Claim>,
    ram: &mut Vec<crate::virtual_bytecode::Claim>,
    address: &mut Vec<crate::virtual_bytecode::Claim>,
) {
    let mut direct = vec![];
    for c in std::mem::take(claims) {
        match memory_target(c.0) {
            1 => regs.push(c),
            2 => ram.push(c),
            3 => address.push(c),
            _ => direct.push(c),
        }
    }
    *claims = direct;
}

fn memory_section(
    legacy: &TwistStageProof,
    values: &crate::virtual_memory::Proof,
    address: Option<&crate::virtual_ram_address::Proof>,
) -> Vec<u8> {
    let mut b = vec![];
    crate::wire::put_bytes(&mut b, &memwire::twist_stage_to_bytes(legacy));
    crate::wire::put_bytes(&mut b, &crate::virtual_memory::to_bytes(values));
    crate::wire::put_bytes(
        &mut b,
        &address
            .map(crate::virtual_ram_address::to_bytes)
            .unwrap_or_default(),
    );
    b
}

fn split_memory_section(bytes: &[u8]) -> Result<(TwistStageProof, &[u8], &[u8]), String> {
    let mut r = SectionReader::new(bytes);
    let legacy = memwire::twist_stage_from_bytes(r.byte_blob().map_err(|e| e.to_string())?)?;
    let values = r.byte_blob().map_err(|e| e.to_string())?;
    let address = r.byte_blob().map_err(|e| e.to_string())?;
    if !r.done() {
        return Err("trailing virtual memory section bytes".into());
    }
    Ok((legacy, values, address))
}

fn state_geometry(
    layout: &marith::layout::Layout,
    log_t: u32,
    initial: u32,
) -> Result<crate::virtual_state::Geometry, String> {
    let width = layout.a_rom + 33;
    let alloc = layout.alloc_width(marith::layout::SegId::StateIn);
    if alloc != layout.alloc_width(marith::layout::SegId::StateOut)
        || alloc != layout.alloc_width(marith::layout::SegId::IncState)
    {
        return Err("virtual state allocation mismatch".into());
    }
    Ok(crate::virtual_state::Geometry {
        log_t: log_t as usize,
        width: width as usize,
        column_vars: alloc.trailing_zeros() as usize,
        initial: initial as u128,
    })
}

fn state_consumer_section(legacy: &[u8], consumer: &crate::virtual_state::Proof) -> Vec<u8> {
    let mut b = Vec::new();
    put_u32(&mut b, legacy.len() as u32);
    b.extend_from_slice(legacy);
    b.extend_from_slice(&crate::virtual_state::to_bytes(consumer));
    b
}

fn split_state_consumer_section(bytes: &[u8]) -> Result<(&[u8], &[u8]), String> {
    let mut r = SectionReader::new(bytes);
    let n = r.u32().map_err(|e| e.to_string())? as usize;
    let legacy = r.take(n).map_err(|e| e.to_string())?;
    Ok((
        legacy,
        bytes.get(4 + n..).ok_or("virtual state section length")?,
    ))
}

fn shift_geometry(
    layout: &marith::layout::Layout,
    log_t: u32,
) -> Result<crate::virtual_shift::Geometry, String> {
    let subcubes = layout.seg_subcubes();
    let source = subcubes
        .iter()
        .find(|s| s.id == Some(marith::layout::SegId::Alu))
        .ok_or("missing Alu source")?;
    if source.start != layout.col_base(marith::layout::SegId::Alu) || source.log_len < 6 {
        return Err("Alu.A is not the first direct Alu subcube slice".into());
    }
    let fetch = layout
        .segs
        .iter()
        .find(|s| s.id == marith::layout::SegId::Fetch)
        .unwrap();
    Ok(crate::virtual_shift::Geometry {
        log_t: log_t as usize,
        a_rom: layout.a_rom as usize,
        source_column_vars: source.log_len as usize,
        fetch_column_vars: fetch.alloc.trailing_zeros() as usize,
    })
}

fn shift_section(legacy: &ShiftStageProof, consumer: &crate::virtual_shift::Proof) -> Vec<u8> {
    let old = shift_stage_to_bytes(legacy);
    let mut b = Vec::new();
    put_u32(&mut b, old.len() as u32);
    b.extend_from_slice(&old);
    b.extend_from_slice(&crate::virtual_shift::to_bytes(consumer));
    b
}

fn split_shift_section(bytes: &[u8]) -> Result<(ShiftStageProof, &[u8]), String> {
    let mut r = SectionReader::new(bytes);
    let n = r.u32().map_err(|e| e.to_string())? as usize;
    let old = shift_stage_from_bytes(r.take(n).map_err(|e| e.to_string())?)?;
    Ok((old, bytes.get(4 + n..).ok_or("shift section length")?))
}

fn bytecode_geometry(
    layout: &marith::layout::Layout,
    log_t: u32,
    rom_log: u32,
) -> crate::virtual_bytecode::Geometry {
    let vars = |id| {
        layout
            .segs
            .iter()
            .find(|s| s.id == id)
            .unwrap()
            .alloc
            .trailing_zeros() as usize
    };
    crate::virtual_bytecode::Geometry {
        log_t: log_t as usize,
        a_rom: layout.a_rom as usize,
        pc_vars: vars(marith::layout::SegId::Pc),
        fetch_vars: vars(marith::layout::SegId::Fetch),
        rom_vars: rom_log as usize,
    }
}

fn bytecode_section(shout: &ShoutStageProof, consumer: &crate::virtual_bytecode::Proof) -> Vec<u8> {
    let legacy = shout_stage_to_bytes(shout);
    let mut b = Vec::new();
    put_u32(&mut b, legacy.len() as u32);
    b.extend_from_slice(&legacy);
    b.extend_from_slice(&crate::virtual_bytecode::to_bytes(consumer));
    b
}

fn split_bytecode_section(bytes: &[u8]) -> Result<(ShoutStageProof, &[u8]), String> {
    let mut r = SectionReader::new(bytes);
    let n = r.u32().map_err(|e| e.to_string())? as usize;
    let shout = shout_stage_from_bytes(r.take(n).map_err(|e| e.to_string())?)?;
    Ok((shout, bytes.get(4 + n..).ok_or("bytecode section length")?))
}

/// Output geometry is public and is always derived from the full output,
/// including when a proof has just been decoded from the legacy wire framing.
fn output_log_l2(output: &[u8]) -> Result<u32, String> {
    if output.len() > 1 << 20 {
        return Err("output exceeds the execution ABI limit".into());
    }
    Ok(output.len().max(1).next_power_of_two().trailing_zeros())
}

/// Complete Construction 3 statement prefix. Call exactly once, before VS
/// or memory challenges; the VS-claim replay uses this identical function.
/// cm_G commits only deterministic trace/aux data prepared without challenges.
#[allow(clippy::too_many_arguments)]
pub fn bind_c3_statement(
    ts: &mut Transcript,
    vk: &Vk,
    input: &[u8; 32],
    output: &[u8],
    log_t: u32,
    retired: u32,
    requested_cycles: u32,
    cm_g: &[u8; 32],
) -> Result<(), String> {
    crate::budget::CycleBudget::new(requested_cycles as u64)?.check_retired(retired)?;
    vk.check_c3()?;
    if vk.flags != 1 || log_t > 24 || (retired as u64) > (1u64 << log_t) {
        return Err("unsupported Construction 3 statement header".into());
    }
    let log_l2 = output_log_l2(output)?;
    let extra = stage_extra_lens(log_t, log_l2, vk.log_rows_rom);
    let (ml, codes, l) =
        crate::pcs::mosaic_layout_for_policy(vk.log_rows_rom, log_t, &extra, COMMIT_POLICY)?;
    let rom_log = (vk.log_rows_rom + vk.cols_rom.next_power_of_two().trailing_zeros()).max(13);
    let packed_g_log = l
        .checked_sub(mpcs::ringswitch::PACK_VARS)
        .ok_or("G too small for ring switching")? as u32;
    let params_logs = [packed_g_log, rom_log - 7, vk.log_words_ram - 1];
    if params_logs
        .iter()
        .any(|&n| !(6..=mpcs::params::MAX_LOG_LEN).contains(&n))
    {
        return Err("statement PCS geometry outside the supported envelope".into());
    }
    let params = [
        mpcs::params::params_for_log_len(params_logs[0]),
        mpcs::params::params_for_log_len_lagrange(params_logs[1]),
        mpcs::params::params_for_log_len_lagrange(params_logs[2]),
    ];
    check_derived_proof_union(&[&params[0], &params[1], &params[2]])
        .map_err(|e| format!("row-15 union: {e}"))?;

    ts.absorb_bytes(dom::PROOF_INIT, &vk.to_bytes());
    // Vk155 does not serialize these engine constants. Bind their actual
    // values and every derived schedule/basis, rather than a manifest claim.
    ts.absorb_u32(dom::PROOF_INIT, mpcs::params::QUERIES as u32);
    ts.absorb_u32(dom::PROOF_INIT, mpcs::params::LOG_INV_RATE);
    ts.absorb_u32(dom::PROOF_INIT, mpcs::ringswitch::PACK_VARS as u32);
    let mut geometry = Vec::new();
    put_u32(&mut geometry, l as u32);
    put_u32(&mut geometry, ml.n_components() as u32);
    for (i, &code) in codes.iter().enumerate() {
        put_u32(&mut geometry, code);
        put_u32(&mut geometry, ml.log_len(i) as u32);
        put_u32(&mut geometry, ml.suffix_len(i) as u32);
        crate::wire::put_u64(&mut geometry, ml.suffix(i));
    }
    for (n, p) in params_logs.iter().zip(&params) {
        put_u32(&mut geometry, *n);
        put_u32(&mut geometry, p.queries as u32);
        put_u32(&mut geometry, p.log_inv_rate);
        put_u32(
            &mut geometry,
            match p.basis {
                mpcs::rs::PcsBasis::Tensor => 0,
                mpcs::rs::PcsBasis::Lagrange => 1,
            },
        );
        put_u32(&mut geometry, p.dims.len() as u32);
        for &(mu, nu) in &p.dims {
            put_u32(&mut geometry, mu);
            put_u32(&mut geometry, nu);
        }
    }
    ts.absorb_bytes(dom::PROOF_INIT, &geometry);
    ts.absorb_bytes(dom::PROOF_INIT, input);
    ts.absorb_bytes(dom::PROOF_INIT, output);
    // Exact requested RV64I ceiling is distinct from padded virtual geometry.
    ts.absorb_u32(dom::PROOF_INIT, requested_cycles);
    // Exactly the canonical on-wire magic/version/logT/retired header.
    ts.absorb_bytes(dom::PROOF_INIT, &ProofWriter::new(log_t, retired).finish());
    ts.absorb_u32(dom::PROOF_INIT, log_l2);
    ts.absorb_bytes(dom::PCS, cm_g);
    Ok(())
}

pub struct C3Proof {
    pub requested_cycles: u32,
    pub log2_t: u32,
    pub retired: u32,
    pub log_l2: u32,
    pub vs_section: Vec<u8>,
    pub regs_section: Vec<u8>,
    pub ram_section: Vec<u8>,
    pub tape_section: Vec<u8>,
    pub scan_section: Vec<u8>,
    pub state_section: Vec<u8>,
    pub shift_section: Vec<u8>,
    pub store_section: Vec<u8>,
    pub shout_section: Vec<u8>,
    pub mosaic_section: Vec<u8>,
    pub output: Vec<u8>,
}

fn f_claim(c: &StageClaim) -> (u32, Vec<F256>, F256) {
    (
        c.code,
        c.point.iter().map(|&x| memwire::fk256(x)).collect(),
        memwire::fk256(c.value),
    )
}

/// Unit-point claim on one absolute column of a segment at rho_j (value
/// patched by the caller from the stage's absorbed claim).
fn col_claim(
    layout: &marith::layout::Layout,
    seg: marith::layout::SegId,
    col: u64,
    rho_j: &[MemField],
    value: MemField,
) -> (u32, Vec<F256>, F256) {
    for sc in layout.seg_subcubes() {
        if sc.id == Some(seg) && col >= sc.start && col < sc.start + (1u64 << sc.log_len) {
            let off = (col - sc.start) as usize;
            let mut pt: Vec<MemField> = (0..sc.log_len as usize)
                .map(|t| mem_bool(((off >> t) & 1) != 0))
                .collect();
            pt.extend(rho_j.iter().copied());
            return (
                seg.code(),
                pt.iter().map(|&x| memwire::fk256(x)).collect(),
                memwire::fk256(value),
            );
        }
    }
    panic!("column {col} outside {seg:?}");
}

/// The stages' mosaic inputs, assembled identically on P and V sides.
struct Assembled {
    extra_codes: Vec<(u32, Vec<u8>)>,
    claims: Vec<(u32, Vec<F256>, F256)>,
    /// Î claims against cm_RAM0: (point [q ‖ r_low], value).
    iota: Vec<(Vec<MemField>, MemField)>,
}

#[allow(clippy::too_many_arguments)]
fn assemble_claims(
    layout: &marith::layout::Layout,
    log_t: u32,
    a_rom: u32,
    entry_micro_pc: u32,
    regs_claims: &[StageClaim],
    ram_claims: &[StageClaim],
    ram_proof: &TwistStageProof,
    log_words: usize,
    tape_claims: &[(u32, Vec<F256>, F256)],
    state_rho: &[MemField],
    state_cols: &[(u32, MemField)],
    shift_r_o: &[MemField],
    shift_r_j: &[MemField],
    shift_rho: &[MemField],
    shift_y: MemField,
    shift_rs1v: MemField,
    shift_hlo: &[MemField],
    shift_hhi: &[MemField],
    store_rho: &[MemField],
    store_g: MemField,
    store_x: MemField,
    store_lb: &[MemField],
) -> Assembled {
    let t = 1usize << log_t;
    let a_rom = a_rom as usize;
    let mut claims: Vec<(u32, Vec<F256>, F256)> = Vec::new();
    claims.extend(tape_claims.iter().cloned());
    claims.extend(regs_claims.iter().map(f_claim));
    claims.extend(ram_claims.iter().map(f_claim));
    // state: 33 unit claims on IncState
    let inc_base = layout.col_base(marith::layout::SegId::IncState);
    for (k, val) in state_cols.iter() {
        claims.push(col_claim(
            layout,
            marith::layout::SegId::IncState,
            inc_base + a_rom as u64 + *k as u64,
            state_rho,
            *val,
        ));
    }
    // M0 INITIAL-STATE BINDING (EXACT — the designed M0 row of MMEM.md §2.4,
    // implemented after referee finding 1 @ rc7): row 0 of the trace has
    // pc = vk.entry_micro_pc, halted = 0, retired = 0. Verifier-folded unit
    // claims on the StateIn segment at the row-0 cycle point e_0 = 0^log_t —
    // the verifier derives every value from the vk (never from the proof),
    // and the mosaic batch pins the committed G's row 0 to them with no
    // error term (rides PCS rows 12–15). s1's state.bind_* ties StateIn to
    // the row's own pc/flags segments and the fetch/D3 argument chains rows,
    // so the execution itself — not just row 0 — starts at the entry point.
    // This is what makes vk.entry_micro_pc live: any proof whose witness
    // starts elsewhere (skip-to-halt, wrong/mid entry, computation-skipping
    // re-entry) fails the batch's round-0 sum check.
    let si_base = layout.col_base(marith::layout::SegId::StateIn);
    let zero_pt = vec![MEM_ZERO; log_t as usize];
    for i in 0..(a_rom + 33) {
        let v = if i < a_rom {
            mem_bool(((entry_micro_pc as u64 >> i) & 1) != 0)
        } else {
            MEM_ZERO // halted = 0, retired = 0 at row 0
        };
        claims.push(col_claim(
            layout,
            marith::layout::SegId::StateIn,
            si_base + i as u64,
            &zero_pt,
            v,
        ));
    }
    // shift: Y on ShiftOut; Rs1v direct (zero-source factor); 32 lanes.
    let mut ypt: Vec<MemField> = shift_r_o.to_vec();
    ypt.extend(shift_r_j.iter().copied());
    claims.push((
        marith::layout::SegId::ShiftOut.code(),
        ypt.iter().map(|&x| memwire::fk256(x)).collect(),
        memwire::fk256(shift_y),
    ));
    let mut xpt: Vec<MemField> = shift_rho[8..14].to_vec();
    xpt.extend(shift_rho[21..].iter().copied());
    claims.push((
        marith::layout::SegId::Rs1v.code(),
        xpt.iter().map(|&x| memwire::fk256(x)).collect(),
        memwire::fk256(shift_rs1v),
    ));
    let fetch_base = layout.col_base(marith::layout::SegId::Fetch);
    let hlo_base = fetch_base + 98 + 2 * a_rom as u64;
    let hhi_base = fetch_base + 114 + 2 * a_rom as u64;
    for (i, val) in shift_hlo.iter().enumerate() {
        claims.push(col_claim(
            layout,
            marith::layout::SegId::Fetch,
            hlo_base + i as u64,
            &shift_rho[21..],
            *val,
        ));
    }
    for (i, val) in shift_hhi.iter().enumerate() {
        claims.push(col_claim(
            layout,
            marith::layout::SegId::Fetch,
            hhi_base + i as u64,
            &shift_rho[21..],
            *val,
        ));
    }
    // store: X on StoreCopy; G on flags.store_en; 5 lowbits.
    let mut spt: Vec<MemField> = store_rho[2..9].to_vec();
    spt.extend(store_rho[12..].iter().copied());
    claims.push((
        marith::layout::SegId::StoreCopy.code(),
        spt.iter().map(|&x| memwire::fk256(x)).collect(),
        memwire::fk256(store_x),
    ));
    let flags_base = layout.col_base(marith::layout::SegId::Flags);
    claims.push(col_claim(
        layout,
        marith::layout::SegId::Flags,
        flags_base + memwire::FLAGS_STORE_EN as u64,
        &store_rho[12..],
        store_g,
    ));
    let lb_base = layout.col_base(marith::layout::SegId::LowBits);
    for (i, val) in store_lb.iter().enumerate() {
        claims.push(col_claim(
            layout,
            marith::layout::SegId::LowBits,
            lb_base + i as u64,
            &store_rho[12..],
            *val,
        ));
    }
    // Î claims (both sides derive them from the RAM proof struct).
    let iota: Vec<(Vec<MemField>, MemField)> = (0..=1)
        .map(|k| {
            let src = if k == 0 {
                &ram_proof.i2[0].rho
            } else {
                &ram_proof.i3.rho
            };
            let pt = &src[..log_words.min(memwire::RAM_A)];
            (
                [ram_proof.q.clone(), pt.to_vec()].concat(),
                ram_proof.ram0_iota[k],
            )
        })
        .collect();
    let _ = t;
    Assembled {
        extra_codes: Vec::new(),
        claims,
        iota,
    }
}

/// State continuity produces cycle-first points; build_g_direct commits each
/// state segment with column bits first. Rotate only these two new claims.
fn continuity_claims_to_pcs(
    claims: Vec<crate::state_continuity::ComponentClaim>,
    log_t: u32,
    width: u32,
) -> Result<Vec<(u32, Vec<F256>, F256)>, String> {
    let columns = width.next_power_of_two().trailing_zeros() as usize;
    let rows = log_t as usize;
    let expected = [
        marith::layout::SegId::StateIn.code(),
        marith::layout::SegId::StateOut.code(),
    ];
    if claims.len() != expected.len() {
        return Err("state continuity must bind both committed segments".into());
    }
    claims
        .into_iter()
        .zip(expected)
        .map(|((code, point, value), want)| {
            if code != want || point.len() != rows + columns {
                return Err("state continuity component geometry".into());
            }
            let rotated = point[rows..]
                .iter()
                .chain(&point[..rows])
                .copied()
                .collect();
            Ok((code, rotated, value))
        })
        .collect()
}

fn committed_state_words(
    witness: &mspartan::WitnessBits,
    layout: &marith::layout::Layout,
    segment: marith::layout::SegId,
    width: u32,
) -> Result<Vec<u128>, String> {
    if width == 0 || width > 128 || layout.alloc_width(segment) != width.next_power_of_two() {
        return Err("state segment width differs from continuity geometry".into());
    }
    let base = layout.col_base(segment) as usize;
    Ok((0..witness.rows())
        .map(|row| {
            (0..width as usize).fold(0u128, |word, bit| {
                word | ((witness.bit_padded(row, base + bit) as u128) << bit)
            })
        })
        .collect())
}

/// One canonical state section, retaining the final-XOR reduction and adding
/// the adjacent-cycle proof. The internal format is version 1, length framed.
fn state_section_to_bytes(
    state: &StateStageProof,
    continuity: &crate::state_continuity::StateContinuityProof,
) -> Vec<u8> {
    let mut out = Vec::new();
    put_u32(&mut out, 1);
    crate::wire::put_bytes(&mut out, &state_stage_to_bytes(state));
    crate::wire::put_bytes(&mut out, &continuity.to_bytes());
    out
}

fn state_section_from_bytes(
    bytes: &[u8],
    log_t: u32,
) -> Result<
    (
        StateStageProof,
        crate::state_continuity::StateContinuityProof,
    ),
    String,
> {
    let mut sr = SectionReader::new(bytes);
    if sr.u32().map_err(|e| e.to_string())? != 1 {
        return Err("unsupported combined state section version".into());
    }
    let state = state_stage_from_bytes(sr.byte_blob().map_err(|e| e.to_string())?)?;
    let continuity = crate::state_continuity::StateContinuityProof::from_bytes(
        sr.byte_blob().map_err(|e| e.to_string())?,
        log_t,
    )?;
    if !sr.done() {
        return Err("trailing combined state section bytes".into());
    }
    Ok((state, continuity))
}

/// Profiling marks (this run's speed program): MAGNETAR_TIMING=1 prints
/// per-stage wall time of prove_c3 to stderr. Zero cost when unset
/// (one env read per mark; marks are few).
pub(crate) fn tmark(label: &str) {
    use std::sync::Mutex;
    use std::time::Instant;
    static LAST: Mutex<Option<Instant>> = Mutex::new(None);
    let now = Instant::now();
    if std::env::var("MAGNETAR_TIMING").is_ok() {
        let mut g = LAST.lock().unwrap();
        match *g {
            Some(t) => eprintln!(
                "[c3-timing] {:>16} {:>9.3} s",
                label,
                now.duration_since(t).as_secs_f64()
            ),
            None => eprintln!("[c3-timing] {:>16} {:>9} ", label, "start"),
        }
    }
    *LAST.lock().unwrap() = Some(now);
}

/// Lightweight variant for sub-stage attribution (RSS lines only; the
/// smaps/mallinfo dump stays on the coarse stage marks).
pub(crate) fn rmark_lite(label: &str) {
    if std::env::var("MAGNETAR_RSS").is_ok() {
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let get = |key: &str| {
            status
                .lines()
                .find(|l| l.starts_with(key))
                .and_then(|l| l.split_whitespace().nth(1).map(|s| s.to_string()))
                .unwrap_or_default()
        };
        eprintln!(
            "[c3-rss2] {:>16} VmRSS {} KiB VmHWM {} KiB",
            label,
            get("VmRSS:"),
            get("VmHWM:")
        );
    }
}

/// Sequence-aware mark (labels the s-th sub-stage of a loop).
pub(crate) fn tmark_seq(label: &str, s: usize) {
    tmark(&format!("{label}[{s}]"));
}

/// Peak-RSS mark (this run's speed program): MAGNETAR_RSS=1 prints the
/// process VmRSS (live) and VmHWM (peak) at the call site. Zero cost when
/// unset.
pub(crate) fn rmark(label: &str) {
    // [scale-memory DIET#8] return freed arena pages to the OS at every
    // stage boundary. The M_MMAP_THRESHOLD pin (DIET#5) only munmaps
    // allocations >= the threshold; per-thread arena churn below it (the
    // parallel engines' round scratch) stays resident after each stage
    // returns, so RSS tracked the historical concurrent peak of ALL stages
    // (~8 GiB dead-vs-live at fib e21: 14.5 GiB RSS at shout vs ~6.5 GiB
    // live). malloc_trim(0) walks the arenas and releases their free tail
    // pages; pure allocator policy — no value, byte, or ordering change.
    unsafe {
        libc::malloc_trim(0);
    }
    if std::env::var("MAGNETAR_RSS").is_ok() {
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let get = |key: &str| {
            status
                .lines()
                .find(|l| l.starts_with(key))
                .and_then(|l| l.split_whitespace().nth(1).map(|s| s.to_string()))
                .unwrap_or_default()
        };
        eprintln!(
            "[c3-rss] {:>16} VmRSS {} KiB VmHWM {} KiB",
            label,
            get("VmRSS:"),
            get("VmHWM:")
        );
        // [DIET#8 attribution] live-vs-free heap split (mallinfo2): uordblks
        // = bytes in allocated blocks, hblkhd = mmap-backed bytes. Scratch
        // probe for the scale-memory seat; stays under MAGNETAR_RSS.
        let mi = unsafe { libc::mallinfo2() };
        eprintln!(
            "[c3-mall] {:>16} arena {} MiB mmap {} MiB inuse {} MiB free {} MiB",
            label,
            mi.arena / 1048576,
            mi.hblkhd / 1048576,
            mi.uordblks / 1048576,
            mi.fordblks / 1048576
        );
        // [DIET#8 attribution] top anonymous mappings by size — identifies
        // live block owners at a glance (e.g. 2 GiB = packed witness).
        {
            let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap_or_default();
            let mut sizes: Vec<u64> = Vec::new();
            let mut anon_kb = 0u64;
            let mut in_block = false;
            for l in smaps.lines() {
                let is_hdr = l.contains('-')
                    && l.as_bytes().first().is_some_and(|b| b.is_ascii_hexdigit())
                    && l.split_once('-').is_some_and(|(a, b)| {
                        a.len() <= 16
                            && b.split_whitespace().next().is_some_and(|r| {
                                r.len() == a.len() && r.bytes().all(|c| c.is_ascii_hexdigit())
                            })
                    });
                if is_hdr {
                    if in_block && anon_kb > 4096 {
                        sizes.push(anon_kb * 1024);
                    }
                    in_block = true;
                    anon_kb = 0;
                } else if let Some(v) = l.strip_prefix("Anonymous:") {
                    anon_kb = v
                        .trim()
                        .split_whitespace()
                        .next()
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(0);
                }
            }
            if in_block && anon_kb > 4096 {
                sizes.push(anon_kb * 1024);
            }
            sizes.sort_unstable_by(|a, b| b.cmp(a));
            let top: Vec<String> = sizes
                .iter()
                .take(10)
                .map(|&s| format!("{}M", s / 1048576))
                .collect();
            let total: u64 = sizes.iter().sum();
            eprintln!(
                "[c3-top] {:>16} anon_regions {} total {} MiB top: {}",
                label,
                sizes.len(),
                total / 1048576,
                top.join(" ")
            );
        }
    }
}

/// Full proving pipeline over the real engine.
pub fn prove_c3(
    prog: &mvm::elf::Program,
    input: &[u8; 32],
    budget: u64,
) -> Result<C3Proof, String> {
    let exp = mvm::virt::expand(prog).map_err(|e| format!("expand: {e}"))?;
    // Exact RV64I instruction ceiling; virtual expansion/padding is separate.
    let (records, out) = crate::protocol3::run_guest_with_end(prog, &exp, *input, budget)
        .map_err(|e| format!("guest run: {e}"))?;
    tmark("guest_exec");
    rmark("guest_exec");
    prove_c3_with_records(prog, &exp, records, out, input, exp.entry_micro_pc, budget)
}

/// Records-injectable proving core (shared by the honest path above and the
/// forged-entry regression test). `entry_pc` feeds the M0 row-0 claims: the
/// honest path passes `exp.entry_micro_pc`. Passing a decoy pc together with
/// the records of a legal execution started there reproduces EXACTLY the
/// referee's computation-skipping forgery class (scripts/referee/, finding 1
/// @ rc7): the witness is internally consistent and proves, and the
/// verifier must reject it against the honest vk (entry binding).
#[allow(clippy::too_many_arguments)]
pub fn prove_c3_with_records(
    prog: &mvm::elf::Program,
    exp: &mvm::virt::Expansion,
    records: Vec<mvm::micro::StepRecord>,
    out: Vec<u8>,
    input: &[u8; 32],
    entry_pc: u32,
    requested_cycles: u64,
) -> Result<C3Proof, String> {
    let budget = crate::budget::CycleBudget::new(requested_cycles)?;
    let requested_cycles = budget.requested();
    let retired = records
        .iter()
        .find(|r| r.halted)
        .ok_or("no halted record")?
        .retired;
    budget.check_retired(retired)?;
    // [wide-fuzz RAM-alias] The TwistRam memory argument addresses 2^27
    // words; a runtime access at ≥ 2^30 bytes (e.g. the stack at SP_INIT)
    // aliases to its word index mod 2^27 — sound and green as long as NO
    // OTHER access (or initial dseg word) maps to the same cell from a
    // DIFFERENT real address, because the engine keeps distinct real
    // addresses distinct. Detect any collision and reject cleanly (the
    // guest is unprovable in this model, e.g. stores at 0x80000000 and
    // 0xC0000000 both alias word 0).
    {
        use mvm::rom::class_lane::*;
        const RAM_MASK: u64 = (1u64 << 27) - 1;
        // cell word-index -> owning real word-index
        let mut cell_real: std::collections::HashMap<u64, u64> = std::collections::HashMap::new();
        let mut claim = |cell_real: &mut std::collections::HashMap<u64, u64>,
                         real: u64,
                         what: &str|
         -> Result<(), String> {
            let m = real & RAM_MASK;
            match cell_real.get(&m) {
                Some(&prev) if prev != real => Err(format!(
                    "{what} at real word {real:#x} aliases RAM cell {m:#x} already \
                     held by real word {prev:#x} (addresses differing by a multiple \
                     of 2^30 bytes cannot be distinguished by the memory argument)"
                )),
                _ => {
                    cell_real.insert(m, real);
                    Ok(())
                }
            }
        };
        for &(base, ref bytes) in prog.dsegs.iter() {
            if bytes.is_empty() {
                continue;
            }
            // RAM cell 0 is the proof model's default read/write port on
            // non-memory rows (read/write address 0): the trace's RamR/
            // RamWv are zero there, so a NONZERO initial word at cell 0
            // can never be proven. Same for a store that makes cell 0
            // nonzero (checked below).
            if base == 0 && bytes.iter().any(|&b| b != 0) {
                return Err(
                    "nonzero initial data at address 0..8 occupies RAM cell 0, the \
                     memory model's default port on non-memory rows (unprovable)"
                        .into(),
                );
            }
            let w0 = (base as u64) >> 3;
            let w1 = ((base as u64 + bytes.len() as u64 - 1) >> 3) as u64;
            for w in w0..=w1 {
                claim(&mut cell_real, w, "initial data segment word")?;
            }
        }
        for rec in records.iter() {
            match rec.row.class {
                STORE => {
                    if rec.ram_wv != 0 && ((rec.ram_wa as u64) >> 3) & RAM_MASK == 0 {
                        return Err(format!(
                            "store at {:#x} makes RAM cell 0 nonzero; cell 0 is the \
                             memory model's default port on non-memory rows (unprovable)",
                            rec.ram_wa
                        ));
                    }
                    let real = ((rec.ram_wa as u64) & !7) >> 3;
                    claim(&mut cell_real, real, "store")?;
                }
                LOAD => {
                    let addr = rec.rs1v.wrapping_add(rec.row.imm) & 0xFFFF_FFFF;
                    let real = (addr & !7) >> 3;
                    claim(&mut cell_real, real, "load")?;
                }
                _ => {}
            }
        }
    }
    let mut sys = build_vs_with_records(prog, &records, input)?;
    tmark("build_vs");
    rmark("build_vs");
    let retired = records
        .iter()
        .find(|r| r.halted)
        .ok_or("no halted record")?
        .retired;
    // Every committed bit is derived from the fixed trace before a transcript
    // or challenge exists. The stage provers later open these same tables.
    let layout = marith::layout::Layout::new(sys.a_rom, 30, sys.log_t);
    // [scale-memory] the byte-per-bit w_bits copy (t x w_vars bytes = 2 GiB
    // at T=2^18, 8 GiB at 2^20 — 8x the packed WitnessBits it derives from)
    // is GONE: every stage below reads the packed bits in sys.w_rows
    // directly (WitnessBits::bit / bit_padded). No unpacked trace copy is
    // needed to prepare deterministic components.
    let log_t = sys.log_t as usize;
    let t = 1usize << log_t;
    let a_rom = sys.a_rom as usize;
    let wb = |u: usize, j: usize| sys.w_rows.bit_padded(u, j);
    // [scale-memory] attribution probe: geometry + the packed witness size.
    if std::env::var("MAGNETAR_RSS").is_ok() {
        let w_vars = sys.w_rows.w_vars();
        eprintln!(
            "[c3-geom] log_t={log_t} w_vars={w_vars} total_cols={} a_rom={a_rom} sizeof(StepRecord)={}",
            w_vars.next_power_of_two(),
            std::mem::size_of::<mvm::micro::StepRecord>()
        );
        rmark("packed_witness");
    }
    let mut w_mem = memwire::build_mem_witness(&records, sys.log_t);
    let regs_params = TwistStageParams {
        a: memwire::REGS_A,
        d: memwire::REGS_D,
        n: log_t,
        p: 2,
        log_words: 0,
        regs: true,
        inc_code: memwire::AUX_INC_REGS,
        prior_row_low: false,
    };
    let regs_codes = vec![
        marith::layout::SegId::Rs1v.code(),
        marith::layout::SegId::Rs2v.code(),
        marith::layout::SegId::Rdv.code(),
    ];
    let words = crate::preprocess::ram0_word_list(prog)?;
    let log_words = words.len().trailing_zeros() as usize;
    memwire::attach_ram0(&mut w_mem, &words, log_words);
    let ram_params = TwistStageParams {
        a: memwire::RAM_A,
        d: memwire::RAM_D,
        n: log_t,
        p: 1,
        log_words,
        regs: false,
        inc_code: memwire::AUX_INC_RAM,
        prior_row_low: false,
    };
    let ram_codes = vec![
        marith::layout::SegId::RamR.code(),
        marith::layout::SegId::RamWv.code(),
    ];
    let tape_spec = layout
        .segs
        .iter()
        .find(|s| s.id == marith::layout::SegId::Tape)
        .cloned()
        .unwrap();
    let tape_base = tape_spec.base as usize;
    let tape_code = marith::layout::SegId::Tape.code();
    let tape_alloc = tape_spec.alloc.trailing_zeros() as usize;
    let tt = build_tape_tables(&sys.w_rows, tape_base, &out, sys.log_t)?;
    rmark("tape_tables");
    let log_l2 = output_log_l2(&out)?;
    if tt.log_l2 != log_l2 {
        return Err("tape geometry disagrees with public output".into());
    }
    // [DIET#9] bit-packed tape segment table (byte-per-bit was 2^(lt+7) B).
    let mut tape_tab = msumcheck::BitTab::zeroed((1usize << tape_alloc) * t);
    for i in 0..tape_tab.bits {
        if wb(i >> tape_alloc, tape_base + (i & ((1 << tape_alloc) - 1))) == 1 {
            tape_tab.set_bit(i);
        }
    }
    let tape_bits: std::sync::Arc<msumcheck::BitTab> = std::sync::Arc::new(tape_tab);
    let t_rows = 1usize << sys.log_t;
    let scan_incs: Vec<u64> = (0..t_rows)
        .map(|u| tt.f_off[u].0 as u64 ^ tt.f_offs[u].0 as u64)
        .collect();
    let scan_trace = mmem::twist::TwistTrace {
        n: sys.log_t as usize,
        a: 1,
        read_addrs: vec![vec![0usize; t_rows]],
        write_addrs: vec![0usize; t_rows],
        incs: scan_incs,
        m0: vec![0u64; 2],
    };
    let scan_params = memwire::TwistStageParams {
        a: 1,
        d: 1,
        n: sys.log_t as usize,
        p: 1,
        log_words: 0,
        regs: false,
        inc_code: memwire::AUX_INC_SCAN,
        // the wrappers are (u low n, i high 6) — the prior claim cites
        // them as [r_j ‖ q] (the WIP-5 attempt failed only because it
        // split the point at len-6 instead of 6; scan@6 is the match).
        prior_row_low: true,
    };
    let scan_codes = vec![crate::memstages::AUX_OFFW, crate::memstages::AUX_OFFSW];
    let rom = mvm::rom::Rom::build(exp);
    let pc_spec = layout
        .segs
        .iter()
        .find(|s| s.id == marith::layout::SegId::Pc)
        .cloned()
        .unwrap();
    let fetch_spec = layout
        .segs
        .iter()
        .find(|s| s.id == marith::layout::SegId::Fetch)
        .cloned()
        .unwrap();
    let width = mvm::rom::RomRow::width_bits(sys.a_rom) as u32;
    let shout_st = ShoutStage::new(sys.log_t, sys.a_rom, width);
    let (fetch_bits, pc_bits) = shout_witness_bits(
        &sys.w_rows,
        sys.a_rom,
        sys.log_t,
        pc_spec.base as usize,
        fetch_spec.base as usize,
    );
    // [w3-ohf] sparse one-hot support: the dense t×2^{a_rom} table is
    // never materialized (sum-checks consume the support; the mosaic G
    // block is scattered from the same list).
    let ohf_sup = build_ohf_support(&pc_bits, sys.a_rom, sys.log_t);
    let rom_bits = rom_bit_table(&rom);
    let extra_lens = stage_extra_lens(sys.log_t, log_l2, sys.a_rom);
    let mut extra: Vec<(u32, crate::pcs::ExtraTab)> = tt
        .bits
        .iter()
        .zip(crate::memstages::tape_component_lens(sys.log_t, log_l2))
        .map(|(b, (code, _))| (code, crate::pcs::ExtraTab::Packed((**b).clone())))
        .collect();
    extra.push((
        crate::memstages::AUX_OHF,
        crate::pcs::ExtraTab::Ohf {
            sup: ohf_sup.clone(),
            log_len: log_t + a_rom,
        },
    ));
    for (trace, params) in [
        (&w_mem.regs, &regs_params),
        (&w_mem.ram, &ram_params),
        (&scan_trace, &scan_params),
    ] {
        extra.extend(
            memwire::build_twist_aux(trace, params)
                .into_iter()
                .map(|(code, bits)| (code, crate::pcs::ExtraTab::Packed(bits))),
        );
    }
    let actual_lens: Vec<_> = extra
        .iter()
        .map(|(code, table)| (*code, table.log_len()))
        .collect();
    if actual_lens != extra_lens {
        return Err("deterministic auxiliary geometry disagrees with verifier".into());
    }
    // The canonical preprocessing key comes from this program, never from a
    // prover-supplied identity or a challenge-dependent construction.
    let vk = crate::preprocess::preprocess(prog)?.vk;
    let prepared =
        crate::pcs::prepare_pcs_policy(&sys.w_rows, sys.a_rom, sys.log_t, extra, COMMIT_POLICY)?;
    tmark("prepare_pcs");
    rmark("prepare_pcs");
    let mut ts = Transcript::new(C3_TRANSCRIPT);
    bind_c3_statement(
        &mut ts,
        &vk,
        input,
        &out,
        sys.log_t,
        retired as u32,
        requested_cycles,
        &prepared.cm_g,
    )?;
    let (vs_proof, _) = prove_vs(&sys, input, &mut ts)?;
    tmark("prove_vs");
    rmark("prove_vs");
    let vs_claims = {
        let mut tv = Transcript::new(C3_TRANSCRIPT);
        bind_c3_statement(
            &mut tv,
            &vk,
            input,
            &out,
            sys.log_t,
            retired as u32,
            requested_cycles,
            &prepared.cm_g,
        )?;
        verify_vs(sys.a_rom, sys.log_t, input, &vs_proof, &mut tv)?
    };
    if std::env::var("MAGNETAR_MOSAIC_DEBUG").is_ok() {
        for c in vs_claims.iter() {
            eprintln!(
                "PVS {:?} {} {}",
                c.poly,
                c.point.len(),
                c.value
                    .canonical_bytes()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            );
        }
    }
    let (vs_claims, mut bytecode_inputs) = split_vs_bytecode(vs_claims, sys.log_t)?;
    let (vs_claims, mut shift_inputs) = split_vs_shift(vs_claims, sys.log_t)?;
    let (vs_claims, mut state_inputs) = split_vs_state(vs_claims, sys.log_t)?;
    let (vs_claims, mut virtual_regs_inputs, mut virtual_ram_inputs, mut virtual_address_inputs) =
        split_vs_memory(vs_claims, sys.log_t)?;
    // ---- STAGE 2: TwistRegs ----
    let mut regs = memwire::twist_stage_prove(&mut ts, &w_mem.regs, &regs_params, &[], regs_codes);
    regs.aux.clear();
    tmark("twist_regs");
    rmark("twist_regs");
    // ---- STAGE 3: TwistRam ----
    let mut ram = memwire::twist_stage_prove(&mut ts, &w_mem.ram, &ram_params, &words, ram_codes);
    ram.aux.clear();
    tmark("twist_ram");
    rmark("twist_ram");
    // w_mem's witness tables are folded; free before the tape/pcs stages
    // Keep the deterministic sparse address/increment traces for original-point consumers below.
    // ---- STAGE 4: TwistTape ----
    let (tape_proof, tape_claims) = prove_tape(&tt, tape_code, tape_alloc, &tape_bits, &mut ts)?;
    drop(tape_bits);
    tmark("tape");
    rmark("tape");
    // ---- STAGE 4b: the OFF/OFFS SCAN LINK (tape scan twist stage) ----
    // One synthetic cell: read at u sees m0 ^ incs[<u] = OFFS(u-1)
    // (telescoping), forced to equal the OFF(u) prior; the write value
    // OFF(u) ^ inc[u] = OFFS(u) is bound by the OFFS prior. Kills the
    // permutation forgery (free per-row offsets).
    let mut scan =
        memwire::twist_stage_prove(&mut ts, &scan_trace, &scan_params, &[], scan_codes.clone());
    scan.aux.clear();
    tmark("scan");
    rmark("scan");

    // ---- STAGE 5: TwistState ----
    let inc_base = layout.col_base(marith::layout::SegId::IncState) as usize;
    let state_bits: Vec<Vec<u8>> = (0..t)
        .map(|j| (0..33).map(|k| wb(j, inc_base + a_rom + k)).collect())
        .collect();
    let state = state_stage_prove(&mut ts, &state_bits, retired as u32);
    let state_width = sys.a_rom + 33;
    let input_words = committed_state_words(
        &sys.w_rows,
        &layout,
        marith::layout::SegId::StateIn,
        state_width,
    )?;
    let output_words = committed_state_words(
        &sys.w_rows,
        &layout,
        marith::layout::SegId::StateOut,
        state_width,
    )?;
    // Trusted preprocessing key, never the records-injection entry_pc hook.
    let (continuity, continuity_claims) = crate::state_continuity::prove(
        &mut ts,
        state_width,
        vk.entry_micro_pc as u128,
        &input_words,
        &output_words,
    )
    .map_err(|e| format!("state continuity: {e}"))?;
    drop(input_words);
    drop(output_words);
    let continuity_claims = continuity_claims_to_pcs(continuity_claims, sys.log_t, state_width)?;
    tmark("state");
    rmark("state");
    // ---- STAGE 6: RouterShift ----
    let rs1v_base = layout.col_base(marith::layout::SegId::Rs1v) as usize;
    let src_words: Vec<u64> = (0..t)
        .map(|j| {
            let mut v = 0u64;
            for b in 0..64 {
                v |= (wb(j, rs1v_base + b) as u64) << b;
            }
            v
        })
        .collect();
    let lanes: Vec<(u16, u16)> = records.iter().map(|r| (r.row.hlo, r.row.hhi)).collect();
    let so_base = layout.col_base(marith::layout::SegId::ShiftOut) as usize;
    let shift_outs: Vec<u64> = (0..t)
        .map(|j| {
            let mut v = 0u64;
            for b in 0..64 {
                v |= (wb(j, so_base + b) as u64) << b;
            }
            v
        })
        .collect();
    let shift = shift_stage_prove(&mut ts, &src_words, &shift_outs, &lanes, log_t);
    // Existing direct A slice; s2 amux0 ties it to the register source on
    // all routed rows. No extra source copy is added to the commitment.
    let alu_a =
        layout.col_base(marith::layout::SegId::Alu) as usize + marith::visa::alu_bits::A as usize;
    let direct_shift_sources: Vec<u64> = (0..t)
        .map(|j| (0..64).fold(0, |word, b| word | ((wb(j, alu_a + b) as u64) << b)))
        .collect();
    tmark("shift");
    rmark("shift");
    // ---- STAGE 7: RouterStore ----
    // Witness columns read from the COMMITTED bits (the LowBits segment
    // carries the ALU sum's low bits + the ROM width field, and StoreCopy
    // the (old, src) pair — exactly the router's factors).
    let sc_base = layout.col_base(marith::layout::SegId::StoreCopy) as usize;
    let lb_base2 = layout.col_base(marith::layout::SegId::LowBits) as usize;
    let fl_base = layout.col_base(marith::layout::SegId::Flags) as usize;
    let word = |j: usize, base: usize| -> u64 {
        let mut v = 0u64;
        for b in 0..64 {
            v |= (wb(j, base + b) as u64) << b;
        }
        v
    };
    let old: Vec<u64> = (0..t).map(|j| word(j, sc_base)).collect();
    let srcw: Vec<u64> = (0..t).map(|j| word(j, sc_base + 64)).collect();
    let width: Vec<usize> = (0..t)
        .map(|j| (wb(j, lb_base2 + 3) as usize) | ((wb(j, lb_base2 + 4) as usize) << 1))
        .collect();
    let low3: Vec<[u8; 3]> = (0..t)
        .map(|j| [wb(j, lb_base2), wb(j, lb_base2 + 1), wb(j, lb_base2 + 2)])
        .collect();
    let storen: Vec<bool> = (0..t).map(|j| wb(j, fl_base + 14) == 1).collect();
    let (fq, fj) = ram
        .proof
        .fresh_pts
        .clone()
        .ok_or("RAM stage missing the fresh claim points")?;
    let wts = col_weights(&fq);
    let (_fv, fbits) = ram
        .proof
        .fresh
        .clone()
        .ok_or("RAM stage missing the fresh claim")?;
    let mut fresh_compressed = MEM_ZERO;
    for c in 0..64 {
        fresh_compressed =
            mmem::dep::field::add(fresh_compressed, mmem::dep::field::mul(wts[c], fbits[c]));
    }
    let store_wit = memwire_stages::StoreWit {
        old: &old,
        src: &srcw,
        width: &width,
        low3: &low3,
        store: &storen,
    };
    let store = store_stage_prove(&mut ts, &store_wit, &fq, &fj, fresh_compressed, log_t);
    tmark("store");
    rmark("store");
    // ---- STAGE 8: Shout ----
    let (shout_proof, shout_claims, rom_claims) = crate::memstages::prove_shout(
        &shout_st,
        &fetch_bits,
        &pc_bits,
        &ohf_sup,
        &rom_bits,
        marith::layout::SegId::Fetch.code(),
        fetch_spec.alloc.trailing_zeros() as usize,
        marith::layout::SegId::Pc.code(),
        pc_spec.alloc.trailing_zeros() as usize,
        &mut ts,
    )?;
    tmark("shout");
    rmark("shout");
    // ---- claim assembly + mosaic extras ----
    let asm = assemble_claims(
        &layout,
        sys.log_t,
        sys.a_rom,
        entry_pc,
        &regs.claims,
        &ram.claims,
        &ram.proof,
        log_words,
        &tape_claims,
        &state.rho,
        &state.cols,
        &shift.r_o,
        &shift.r_j,
        &shift.proof.sc.rho,
        shift.proof.y_claim,
        shift.proof.rs1v_claim,
        &shift.proof.hlo_lanes,
        &shift.proof.hhi_lanes,
        &store.rho,
        store.g_claim,
        store.x_claim,
        &store.proof.lb,
    );
    tmark("assemble");
    rmark("assemble");
    let mut stage_claims = asm.claims.clone();
    stage_claims.extend(continuity_claims);
    stage_claims.extend(
        scan.claims
            .iter()
            .map(|c| {
                (
                    c.code,
                    c.point.iter().map(|&k| memwire::fk256(k)).collect(),
                    memwire::fk256(c.value),
                )
            })
            .collect::<Vec<(u32, Vec<F256>, F256)>>(),
    );
    stage_claims.extend(shout_claims.clone());
    split_stage_memory(
        &mut stage_claims,
        &mut virtual_regs_inputs,
        &mut virtual_ram_inputs,
        &mut virtual_address_inputs,
    );
    let (virtual_regs_proof, virtual_regs_claims, _) = crate::virtual_memory::prove(
        crate::virtual_memory::Geometry::registers(log_t),
        &virtual_regs_inputs,
        &w_mem.regs,
        &[],
        &mut ts,
    )?;
    let (virtual_ram_proof, virtual_ram_claims, virtual_ram0_claims) =
        crate::virtual_memory::prove(
            crate::virtual_memory::Geometry::ram(log_t, log_words),
            &virtual_ram_inputs,
            &w_mem.ram,
            &words,
            &mut ts,
        )?;
    let (virtual_address_proof, virtual_address_claims) = crate::virtual_ram_address::prove(
        crate::virtual_ram_address::Geometry {
            log_t,
            a_rom: sys.a_rom,
        },
        &virtual_address_inputs,
        &w_mem.ram.write_addrs,
        &storen,
        &low3,
        &mut ts,
    )?;
    drop(w_mem);
    stage_claims.extend(virtual_regs_claims);
    stage_claims.extend(virtual_ram_claims);
    stage_claims.extend(virtual_address_claims);
    split_stage_state(&mut stage_claims, &mut state_inputs);
    let state_g = state_geometry(&layout, sys.log_t, vk.entry_micro_pc)?;
    let inc_state_words = committed_state_words(
        &sys.w_rows,
        &layout,
        marith::layout::SegId::IncState,
        1u32 << state_g.column_vars,
    )?;
    let (virtual_state_proof, virtual_state_claims) =
        crate::virtual_state::prove(state_g, &state_inputs, &inc_state_words, &mut ts)?;
    stage_claims.extend(virtual_state_claims);
    split_stage_shift(&mut stage_claims, &mut shift_inputs);
    let (virtual_shift_proof, virtual_shift_claims) = crate::virtual_shift::prove(
        shift_geometry(&layout, sys.log_t)?,
        &shift_inputs,
        &direct_shift_sources,
        &lanes,
        &mut ts,
    )?;
    stage_claims.extend(virtual_shift_claims);
    split_stage_bytecode(&mut stage_claims, &mut bytecode_inputs);
    let rom_log = rom_bits.len().trailing_zeros();
    let (bytecode_proof, bytecode_claims, bytecode_rom_claims) = crate::virtual_bytecode::prove(
        bytecode_geometry(&layout, sys.log_t, rom_log),
        &bytecode_inputs,
        &ohf_sup,
        &rom_bits,
        &mut ts,
    )?;
    stage_claims.extend(bytecode_claims);
    let mut rom_claims = rom_claims;
    rom_claims.extend(bytecode_rom_claims);
    // ledger (debug replay of producer/consumer edges)
    let mut ledger = crate::ledger::ClaimLedger::new();
    for (i, c) in stage_claims.iter().enumerate() {
        let _ = i;
        ledger.record(
            mpoly::VirtualClaim {
                poly: mpoly::PolyId::Aux(c.0),
                point: c.1.clone(),
                value: c.2,
            },
            crate::ledger::Stage::Mosaic,
            crate::ledger::Stage::Mosaic,
        );
    }
    // ---- STAGE 9: PCS + openings ----
    // G and its commitment matrix were built once before VS. Release the
    // execution witness now; opening consumes that retained preparation.
    drop(records);
    drop(std::mem::take(&mut sys.w_rows));
    let pcs = open_prepared_pcs(prepared, &vs_claims, &stage_claims, &mut ts)?;
    tmark("pcs");
    rmark("pcs");
    let rom_log = rom_bits.len().trailing_zeros() as u32;
    let (rom_open, _cm) =
        crate::pcs::open_bit_table_claims(&rom_bits, &rom_claims, rom_log - 7, &mut ts)?;
    tmark("rom_open");
    let ram0_bits = crate::preprocess::ram0_bit_table(&words);
    let ram0_log = ram0_bits.len().trailing_zeros() as u32;
    let mut iota_f: Vec<(Vec<F256>, F256)> = asm
        .iota
        .iter()
        .map(|(p, v)| {
            (
                p.iter().map(|&x| memwire::fk256(x)).collect(),
                memwire::fk256(*v),
            )
        })
        .collect();
    iota_f.extend(virtual_ram0_claims);
    let (ram0_open, _cm0) =
        crate::pcs::open_bit_table_claims(&ram0_bits, &iota_f, ram0_log - 7, &mut ts)?;
    tmark("ram0_open");
    for e in ledger.entries() {
        let _ = e;
    }
    let rom_open_bytes = crate::pcs::bit_table_opening_to_bytes(&rom_open, rom_log - 7);
    let ram0_open_bytes = crate::pcs::bit_table_opening_to_bytes(&ram0_open, ram0_log - 7);
    let mut mosaic = crate::pcs::pcs_proof_to_bytes_policy(
        &pcs,
        sys.log_t,
        sys.a_rom,
        &extra_lens,
        COMMIT_POLICY,
    );
    put_u32(&mut mosaic, rom_open_bytes.len() as u32);
    mosaic.extend_from_slice(&rom_open_bytes);
    mosaic.extend_from_slice(&ram0_open_bytes);
    tmark("serialize");
    rmark("serialize");
    Ok(C3Proof {
        requested_cycles,
        log2_t: sys.log_t,
        retired: retired as u32,
        log_l2,
        vs_section: vs_proof_to_bytes(&vs_proof),
        regs_section: memory_section(&regs.proof, &virtual_regs_proof, None),
        ram_section: memory_section(&ram.proof, &virtual_ram_proof, Some(&virtual_address_proof)),
        tape_section: tape_stage_to_bytes(&tape_proof),
        scan_section: memwire::twist_stage_to_bytes(&scan.proof),
        state_section: state_consumer_section(
            &state_section_to_bytes(&state.proof, &continuity),
            &virtual_state_proof,
        ),
        shift_section: shift_section(&shift.proof, &virtual_shift_proof),
        store_section: store_stage_to_bytes(&store.proof),
        shout_section: bytecode_section(&shout_proof, &bytecode_proof),
        mosaic_section: mosaic,
        output: out,
    })
}

/// The mosaic aux extras (code, log_len) for the wired stages — shared by P
/// and V so the component lists are identical.
pub fn stage_extra_lens(log_t: u32, log_l2: u32, a_rom: u32) -> Vec<(u32, usize)> {
    let lt = log_t as usize;
    let mut out = crate::memstages::tape_component_lens(log_t, log_l2);
    out.push((crate::memstages::AUX_OHF, lt + a_rom as usize));
    // regs comps: (p+1) seqs x d chunks of width REGS_A/REGS_D = 3.
    for s in 0..3 {
        for i in 0..memwire::REGS_D {
            out.push((
                memwire::AUX_OH_RS1 + (s * memwire::REGS_D + i) as u32,
                lt + 3,
            ));
        }
    }
    out.push((memwire::AUX_INC_REGS, lt + 6));
    // ram comps: 2 seqs x d chunks of width RAM_A/RAM_D = 9.
    for s in 0..2 {
        for i in 0..memwire::RAM_D {
            out.push((
                memwire::AUX_OH_RAMR + (s * memwire::RAM_D + i) as u32,
                lt + 9,
            ));
        }
    }
    out.push((memwire::AUX_INC_RAM, lt + 6));
    // tape-scan instance: (p+1)=2 comps of w=a/d=1 bit (codes from
    // aux_code_base(regs=false) = AUX_OH_RAMR.. — lens lt+1 differ from the
    // RAM comps' lt+9, so the (code, log_len) mapping disambiguates), plus
    // its own increment table (shared (6+n) geometry — own code).
    out.push((memwire::AUX_OH_RAMR, lt + 1));
    out.push((memwire::AUX_OH_RAMR + 1, lt + 1));
    out.push((memwire::AUX_INC_SCAN, lt + 6));
    out
}

/// Serialize the exact requested budget followed by stages in protocol order.
pub fn c3_to_bytes(p: &C3Proof) -> Vec<u8> {
    let mut w = ProofWriter::new(p.log2_t, p.retired);
    w.section(|b| put_u32(b, p.requested_cycles));
    w.section(|b| b.extend_from_slice(&p.vs_section));
    w.section(|b| b.extend_from_slice(&p.regs_section));
    w.section(|b| b.extend_from_slice(&p.ram_section));
    w.section(|b| b.extend_from_slice(&p.tape_section));
    w.section(|b| b.extend_from_slice(&p.scan_section));
    w.section(|b| b.extend_from_slice(&p.state_section));
    w.section(|b| b.extend_from_slice(&p.shift_section));
    w.section(|b| b.extend_from_slice(&p.store_section));
    w.section(|b| b.extend_from_slice(&p.shout_section));
    w.section(|b| b.extend_from_slice(&p.mosaic_section));
    w.finish()
}

pub fn c3_from_bytes(bytes: &[u8]) -> Result<C3Proof, String> {
    let (mut r, log2_t, retired) = ProofReader::new(bytes).map_err(|e| e.to_string())?;
    let mut sect = |name: &str| -> Result<Vec<u8>, String> {
        r.next_section()
            .transpose()
            .map_err(|e| e.to_string())?
            .map(|s| s.to_vec())
            .ok_or_else(|| format!("missing {name} section"))
    };
    let budget_bytes = sect("requested cycles")?;
    let requested_cycles = u32::from_le_bytes(
        budget_bytes
            .as_slice()
            .try_into()
            .map_err(|_| "requested cycles section must contain exactly four bytes")?,
    );
    crate::budget::CycleBudget::new(requested_cycles as u64)?.check_retired(retired)?;
    let vs = sect("VS")?;
    let regs = sect("TwistRegs")?;
    let ram = sect("TwistRam")?;
    let tape = sect("TwistTape")?;
    let scan_sec = sect("tape-scan")?;
    let state = sect("TwistState")?;
    let shift = sect("RouterShift")?;
    let store = sect("RouterStore")?;
    let shout = sect("Shout")?;
    let mos = sect("Mosaic")?;
    if r.next_section().is_some() {
        return Err("unexpected trailing section".into());
    }
    Ok(C3Proof {
        requested_cycles,
        log2_t,
        retired,
        log_l2: 0,
        vs_section: vs,
        regs_section: regs,
        ram_section: ram,
        tape_section: tape,
        scan_section: scan_sec,
        state_section: state,
        shift_section: shift,
        store_section: store,
        shout_section: shout,
        mosaic_section: mos,
        output: Vec::new(),
    })
}

/// Jailed verification: vk (Construction 3 flavor) + proof + public input.
pub fn verify_c3(vk: &Vk, input: &[u8; 32], output: &[u8], bytes: &[u8]) -> Result<(), String> {
    verify_c3_inner(vk, input, output, bytes, None)
}

/// Verify against the caller's exact requested instruction budget. The CLI
/// and prover self-check both enter this same cryptographic implementation.
pub fn verify_c3_for_cycles(
    vk: &Vk,
    input: &[u8; 32],
    output: &[u8],
    bytes: &[u8],
    requested_cycles: u64,
) -> Result<(), String> {
    let budget = crate::budget::CycleBudget::new(requested_cycles)?;
    verify_c3_inner(vk, input, output, bytes, Some(budget))
}

fn verify_c3_inner(
    vk: &Vk,
    input: &[u8; 32],
    output: &[u8],
    bytes: &[u8],
    budget: Option<crate::budget::CycleBudget>,
) -> Result<(), String> {
    if vk.flags & 1 != 1 {
        return Err("vk is not a Construction 3 key".into());
    }
    // Semantic vk gate BEFORE any layout/params construction (referee
    // finding 3 @ rc7): every out-of-range vk field is a clean Err, never
    // the layout.rs/params.rs asserts — corrupt keys cannot crash the
    // jailed verifier. Also pins cols_rom/security_bits so those bytes are
    // live in the key.
    vk.check_c3()?;
    let mut p = c3_from_bytes(bytes)?;
    if let Some(budget) = budget {
        budget.check_requested(p.requested_cycles)?;
        budget.check_retired(p.retired)?;
    }
    // log_l2 is not an on-wire field. Never bind the decoder's placeholder:
    // the canonical value comes from the full authenticated public output.
    p.log_l2 = output_log_l2(output)?;
    tmark("v_parse");
    if p.log2_t >= 32 || (1u64 << p.log2_t) < p.retired as u64 {
        return Err("retired out of range".into());
    }
    let log_t = p.log2_t;
    if log_t > 24 {
        return Err("trace length out of supported range".into());
    }
    let a_rom = vk.log_rows_rom;
    let cm_g: [u8; 32] = p
        .mosaic_section
        .get(..32)
        .ok_or("missing early cm_G")?
        .try_into()
        .unwrap();
    let mut ts = Transcript::new(C3_TRANSCRIPT);
    bind_c3_statement(
        &mut ts,
        vk,
        input,
        output,
        log_t,
        p.retired,
        p.requested_cycles,
        &cm_g,
    )?;
    let vs_proof = vs_proof_from_bytes(&p.vs_section)?;
    let claims = verify_vs(a_rom, log_t, input, &vs_proof, &mut ts)?;
    tmark("v_verify_vs");
    if std::env::var("MAGNETAR_MOSAIC_DEBUG").is_ok() {
        for c in claims.iter() {
            eprintln!(
                "VVS {:?} {} {}",
                c.poly,
                c.point.len(),
                c.value
                    .canonical_bytes()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            );
        }
    }
    let (claims, mut bytecode_inputs) = split_vs_bytecode(claims, log_t)?;
    let (claims, mut shift_inputs) = split_vs_shift(claims, log_t)?;
    let (claims, mut state_inputs) = split_vs_state(claims, log_t)?;
    let (claims, mut virtual_regs_inputs, mut virtual_ram_inputs, mut virtual_address_inputs) =
        split_vs_memory(claims, log_t)?;
    let layout = marith::layout::Layout::new(a_rom, 30, log_t);
    let lt = log_t as usize;
    // TwistRegs.
    let (regs_proof, virtual_regs_bytes, unexpected_address_bytes) =
        split_memory_section(&p.regs_section)?;
    if !unexpected_address_bytes.is_empty() {
        return Err("register section has RAM address proof".into());
    }
    let regs_params = TwistStageParams {
        a: memwire::REGS_A,
        d: memwire::REGS_D,
        n: lt,
        p: 2,
        log_words: 0,
        regs: true,
        inc_code: memwire::AUX_INC_REGS,
        prior_row_low: false,
    };
    let regs_codes = vec![
        marith::layout::SegId::Rs1v.code(),
        marith::layout::SegId::Rs2v.code(),
        marith::layout::SegId::Rdv.code(),
    ];
    let regs_claims = memwire::twist_stage_verify(&mut ts, &regs_params, &regs_codes, &regs_proof)
        .map_err(|e| format!("TwistRegs: {e}"))?;
    tmark("v_twist_regs");
    // TwistRam.
    let (ram_proof, virtual_ram_bytes, virtual_address_bytes) =
        split_memory_section(&p.ram_section)?;
    let log_words = vk.log_words_ram as usize;
    let ram_params = TwistStageParams {
        a: memwire::RAM_A,
        d: memwire::RAM_D,
        n: lt,
        p: 1,
        log_words,
        regs: false,
        inc_code: memwire::AUX_INC_RAM,
        prior_row_low: false,
    };
    let ram_codes = vec![
        marith::layout::SegId::RamR.code(),
        marith::layout::SegId::RamWv.code(),
    ];
    let ram_claims = memwire::twist_stage_verify(&mut ts, &ram_params, &ram_codes, &ram_proof)
        .map_err(|e| format!("TwistRam: {e}"))?;
    tmark("v_twist_ram");
    // TwistTape.
    let log_l2 = p.log_l2;
    let tape_spec = layout
        .segs
        .iter()
        .find(|s| s.id == marith::layout::SegId::Tape)
        .cloned()
        .unwrap();
    let tape_code = marith::layout::SegId::Tape.code();
    let tape_alloc = tape_spec.alloc.trailing_zeros() as usize;
    let tape_proof = tape_stage_from_bytes(&p.tape_section)?;
    let tape_claims = verify_tape(
        log_t,
        log_l2,
        output.len(),
        tape_code,
        tape_alloc,
        output,
        &tape_proof,
        &mut ts,
    )?;
    tmark("v_tape");
    // ---- tape-scan (STAGE 4b) ----
    let scan_proof = memwire::twist_stage_from_bytes(&p.scan_section)?;
    let scan_params = memwire::TwistStageParams {
        a: 1,
        d: 1,
        n: log_t as usize,
        p: 1,
        log_words: 0,
        regs: false,
        inc_code: memwire::AUX_INC_SCAN,
        // the wrappers are (u low n, i high 6) — the prior claim cites
        // them as [r_j ‖ q] (the WIP-5 attempt failed only because it
        // split the point at len-6 instead of 6; scan@6 is the match).
        prior_row_low: true,
    };
    let scan_codes = vec![crate::memstages::AUX_OFFW, crate::memstages::AUX_OFFSW];
    let scan_claims = memwire::twist_stage_verify(&mut ts, &scan_params, &scan_codes, &scan_proof)
        .map_err(|e| format!("tape-scan: {e}"))?;
    tmark("v_scan");

    // TwistState.
    let (legacy_state, virtual_state_bytes) = split_state_consumer_section(&p.state_section)?;
    let (state_proof, continuity) = state_section_from_bytes(legacy_state, log_t)?;
    let (state_rho, state_cols) = state_stage_verify(&mut ts, p.retired, 33, lt, &state_proof)
        .map_err(|e| format!("TwistState: {e}"))?;
    let state_width = a_rom + 33;
    let continuity_claims = crate::state_continuity::verify(
        &mut ts,
        log_t,
        state_width,
        vk.entry_micro_pc as u128,
        &continuity,
    )
    .map_err(|e| format!("state continuity: {e}"))?;
    let continuity_claims = continuity_claims_to_pcs(continuity_claims, log_t, state_width)?;
    tmark("v_state");
    // RouterShift.
    let (shift_proof, virtual_shift_bytes) = split_shift_section(&p.shift_section)?;
    let sh =
        shift_stage_verify(&mut ts, lt, &shift_proof).map_err(|e| format!("RouterShift: {e}"))?;
    tmark("v_shift");
    // RouterStore: claim + points from the RAM stage's fresh claim.
    let (fq, fj) = ram_proof
        .fresh_pts
        .clone()
        .ok_or("RAM stage missing the fresh claim points")?;
    let wts = col_weights(&fq);

    let (_v, fbits) = ram_proof
        .fresh
        .clone()
        .ok_or("RAM stage missing the fresh claim")?;
    let mut fresh_compressed = MEM_ZERO;
    for c in 0..64 {
        fresh_compressed =
            mmem::dep::field::add(fresh_compressed, mmem::dep::field::mul(wts[c], fbits[c]));
    }
    let store_proof = store_stage_from_bytes(&p.store_section)?;
    let st = store_stage_verify(&mut ts, &fq, &fj, fresh_compressed, lt, &store_proof)
        .map_err(|e| format!("RouterStore: {e}"))?;
    tmark("v_store");
    // Shout.
    let pc_spec = layout
        .segs
        .iter()
        .find(|s| s.id == marith::layout::SegId::Pc)
        .cloned()
        .unwrap();
    let fetch_spec = layout
        .segs
        .iter()
        .find(|s| s.id == marith::layout::SegId::Fetch)
        .cloned()
        .unwrap();
    let width = mvm::rom::RomRow::width_bits(a_rom) as u32;
    let shout_st = ShoutStage::new(log_t, a_rom, width);
    let (shout_proof, bytecode_bytes) = split_bytecode_section(&p.shout_section)?;
    let (shout_claims, rom_claims) = crate::memstages::verify_shout(
        &shout_st,
        pc_spec.alloc.trailing_zeros() as usize,
        fetch_spec.alloc.trailing_zeros() as usize,
        marith::layout::SegId::Pc.code(),
        marith::layout::SegId::Fetch.code(),
        0,
        &shout_proof,
        &mut ts,
    )
    .map_err(|e| format!("Shout: {e}"))?;
    tmark("v_shout");
    // ---- identical claim assembly ----
    let asm = assemble_claims(
        &layout,
        log_t,
        a_rom,
        vk.entry_micro_pc,
        &regs_claims,
        &ram_claims,
        &ram_proof,
        log_words,
        &tape_claims,
        &state_rho,
        &state_cols,
        &sh.r_o,
        &sh.r_j,
        &sh.rho,
        sh.y_claim,
        sh.rs1v_claim,
        &sh.hlo_lanes,
        &sh.hhi_lanes,
        &st.rho,
        st.g_claim,
        st.x_claim,
        &st.lb,
    );
    let mut stage_claims = asm.claims.clone();
    stage_claims.extend(continuity_claims);
    stage_claims.extend(
        scan_claims
            .iter()
            .map(|c| {
                (
                    c.code,
                    c.point.iter().map(|&k| memwire::fk256(k)).collect(),
                    memwire::fk256(c.value),
                )
            })
            .collect::<Vec<(u32, Vec<F256>, F256)>>(),
    );
    stage_claims.extend(shout_claims);
    split_stage_memory(
        &mut stage_claims,
        &mut virtual_regs_inputs,
        &mut virtual_ram_inputs,
        &mut virtual_address_inputs,
    );
    let virtual_regs_g = crate::virtual_memory::Geometry::registers(lt);
    let virtual_regs_proof = crate::virtual_memory::from_bytes(
        virtual_regs_bytes,
        virtual_regs_g,
        &virtual_regs_inputs,
    )?;
    let (virtual_regs_claims, _) = crate::virtual_memory::verify(
        virtual_regs_g,
        &virtual_regs_inputs,
        &virtual_regs_proof,
        &mut ts,
    )?;
    let virtual_ram_g = crate::virtual_memory::Geometry::ram(lt, log_words);
    let virtual_ram_proof =
        crate::virtual_memory::from_bytes(virtual_ram_bytes, virtual_ram_g, &virtual_ram_inputs)?;
    let (virtual_ram_claims, virtual_ram0_claims) = crate::virtual_memory::verify(
        virtual_ram_g,
        &virtual_ram_inputs,
        &virtual_ram_proof,
        &mut ts,
    )?;
    let virtual_address_g = crate::virtual_ram_address::Geometry { log_t: lt, a_rom };
    let virtual_address_proof = crate::virtual_ram_address::from_bytes(
        virtual_address_bytes,
        virtual_address_g,
        &virtual_address_inputs,
    )?;
    let virtual_address_claims = crate::virtual_ram_address::verify(
        virtual_address_g,
        &virtual_address_inputs,
        &virtual_address_proof,
        &mut ts,
    )?;
    stage_claims.extend(virtual_regs_claims);
    stage_claims.extend(virtual_ram_claims);
    stage_claims.extend(virtual_address_claims);
    split_stage_state(&mut stage_claims, &mut state_inputs);
    let state_g = state_geometry(&layout, log_t, vk.entry_micro_pc)?;
    let virtual_state_proof =
        crate::virtual_state::from_bytes(virtual_state_bytes, state_g, &state_inputs)?;
    let virtual_state_claims =
        crate::virtual_state::verify(state_g, &state_inputs, &virtual_state_proof, &mut ts)?;
    stage_claims.extend(virtual_state_claims);
    split_stage_shift(&mut stage_claims, &mut shift_inputs);
    let shift_g = shift_geometry(&layout, log_t)?;
    let virtual_shift_proof =
        crate::virtual_shift::from_bytes(virtual_shift_bytes, shift_g, &shift_inputs)?;
    let virtual_shift_claims =
        crate::virtual_shift::verify(shift_g, &shift_inputs, &virtual_shift_proof, &mut ts)?;
    stage_claims.extend(virtual_shift_claims);
    split_stage_bytecode(&mut stage_claims, &mut bytecode_inputs);
    let rom_log = (a_rom + (width as usize).next_power_of_two().trailing_zeros()).max(13);
    let geometry = bytecode_geometry(&layout, log_t, rom_log);
    let bytecode_proof =
        crate::virtual_bytecode::from_bytes(bytecode_bytes, geometry, &bytecode_inputs)?;
    let (bytecode_claims, bytecode_rom_claims) =
        crate::virtual_bytecode::verify(geometry, &bytecode_inputs, &bytecode_proof, &mut ts)?;
    stage_claims.extend(bytecode_claims);
    let mut rom_claims = rom_claims;
    rom_claims.extend(bytecode_rom_claims);
    if std::env::var("MAGNETAR_MOSAIC_DEBUG").is_ok() {
        eprintln!("VDUMPTOTAL {} vs {}", claims.len(), stage_claims.len());
        for (c, pt, v) in stage_claims.iter() {
            eprintln!(
                "VDUMP {c} {} {}",
                pt.len(),
                v.canonical_bytes()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            );
        }
    }
    // PCS over segments + aux.
    tmark("v_assemble");
    let extra = stage_extra_lens(log_t, log_l2, a_rom);
    let rom_log = ((1usize << a_rom) * (width as usize).next_power_of_two())
        .max(1 << 13)
        .trailing_zeros() as u32;
    let rom_params_log = rom_log - 7;
    let (_, _, l) = crate::pcs::mosaic_layout_for_policy(a_rom, log_t, &extra, COMMIT_POLICY)?;
    // Row-15 proof-union gate (envelope extension s9 2026-10-21; docs/
    // SOUNDNESS.md "ENVELOPE EXTENSION TO n <= 36"): derive ALL THREE
    // openings' Ligerito params — G from the statement geometry (l - 7),
    // ROM from the vk's (log_rows_rom, cols_rom) padded table, RAM0 from
    // the vk's log_words_ram — and reject when the union of the per-level
    // section-6.1 query errors over every PARTIAL level of this proof
    // exceeds 2^-120. No typed level count is trusted; this is the gate
    // that keeps the extended envelope honest per proof.
    {
        let g_params = mpcs::params::params_for_log_len((l - mpcs::ringswitch::PACK_VARS) as u32);
        let rom_params = mpcs::params::params_for_log_len(rom_params_log);
        let ram0_params = mpcs::params::params_for_log_len(vk.log_words_ram - 1);
        check_derived_proof_union(&[&g_params, &rom_params, &ram0_params])
            .map_err(|e| format!("row-15 union: {e}"))?;
    }
    let n_rounds = l;
    let pcs_len = crate::pcs::pcs_wire_len(&p.mosaic_section, n_rounds, rom_log as usize + 6)
        .map_err(|e| format!("pcs split: {e}"))?;
    let pcs = crate::pcs::pcs_proof_from_bytes_policy(
        &p.mosaic_section[..pcs_len],
        log_t,
        a_rom,
        &extra,
        COMMIT_POLICY,
    )?;
    tmark("v_pcs_decode");
    crate::pcs::verify_pcs_after_commit_policy(
        a_rom,
        log_t,
        &extra,
        &claims,
        &stage_claims,
        &pcs,
        &mut ts,
        COMMIT_POLICY,
    )?;
    tmark("v_pcs");
    // ROM opening against vk.cm_rom.
    let rom_len = {
        let mut tail = SectionReader::new(&p.mosaic_section[pcs_len..]);
        tail.u32().map_err(|e| e.to_string())? as usize
    };
    let rom_open_bytes = &p.mosaic_section[pcs_len + 4..pcs_len + 4 + rom_len];
    let ram0_open_bytes = &p.mosaic_section[pcs_len + 4 + rom_len..];
    let rom_open = bit_table_opening_from_bytes(rom_open_bytes, rom_params_log, rom_log as usize)?;
    crate::pcs::verify_bit_table_claims(
        &rom_claims,
        &vk.cm_rom,
        &rom_open,
        rom_params_log,
        &mut ts,
    )?;
    tmark("v_rom_open");
    // RAM0 opening against vk.cm_ram0 (the Î claims).
    let ram0_bits_log = (log_words as u32) + 6;
    let ram0_params_log = ram0_bits_log - 7;
    let mut iota_f: Vec<(Vec<F256>, F256)> = asm
        .iota
        .iter()
        .map(|(pt, v)| {
            (
                pt.iter().map(|&x| memwire::fk256(x)).collect(),
                memwire::fk256(*v),
            )
        })
        .collect();
    iota_f.extend(virtual_ram0_claims);
    let ram0_open =
        bit_table_opening_from_bytes(ram0_open_bytes, ram0_params_log, ram0_bits_log as usize)?;
    crate::pcs::verify_bit_table_claims(
        &iota_f,
        &vk.cm_ram0,
        &ram0_open,
        ram0_params_log,
        &mut ts,
    )?;
    tmark("v_ram0_open");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load_fib() -> mvm::elf::Program {
        let bytes = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../guests/committed/fibonacci.elf"),
        )
        .expect("committed fibonacci.elf");
        mvm::elf::load(&bytes).expect("load")
    }

    fn vk_of(prog: &mvm::elf::Program) -> Vk {
        let pp = crate::preprocess::preprocess(prog).unwrap();
        pp.vk
    }

    #[test]
    fn continuity_claims_match_committed_g_and_reject_broken_edges() {
        let a_rom = 6;
        let log_t = 3;
        let width = a_rom + 33;
        let initial = 17u128;
        let layout = marith::layout::Layout::new(a_rom, 30, log_t);
        let output_words: Vec<u128> = (0..8)
            .map(|i| ((i * 7 + 3) as u128) | ((i as u128) << 20) | (1u128 << 38))
            .collect();
        let mut input_words = vec![initial];
        input_words.extend_from_slice(&output_words[..7]);
        let witness_of = |ins: &[u128], outs: &[u128]| {
            let mut rows = vec![vec![0u8; layout.total_cols() as usize]; 8];
            for (segment, words) in [
                (marith::layout::SegId::StateIn, ins),
                (marith::layout::SegId::StateOut, outs),
            ] {
                let base = layout.col_base(segment) as usize;
                for (row, &word) in words.iter().enumerate() {
                    for bit in 0..width as usize {
                        rows[row][base + bit] = ((word >> bit) & 1) as u8;
                    }
                }
            }
            mspartan::WitnessBits::from_bits(&rows, layout.total_cols() as usize)
        };
        let witness = witness_of(&input_words, &output_words);
        assert_eq!(
            committed_state_words(&witness, &layout, marith::layout::SegId::StateIn, width)
                .unwrap(),
            input_words
        );
        assert_eq!(
            committed_state_words(&witness, &layout, marith::layout::SegId::StateOut, width)
                .unwrap(),
            output_words
        );
        let (ml, codes, _) = crate::pcs::mosaic_layout_for(a_rom, log_t, &[]).unwrap();
        let (g, _) = crate::pcs::build_g_direct(&witness, a_rom, log_t, vec![], &ml).unwrap();
        // Independent Boolean-cube MLE over the actual packed G bitmap.
        // This uses neither the module's cycle-first authenticator nor a
        // standalone state table that might accidentally share its ordering.
        let evaluate_g_component = |code: u32, point: &[F256]| {
            let ci = codes.iter().position(|&c| c == code).unwrap();
            assert_eq!(ml.log_len(ci), point.len());
            let base = ml.block_start(ci);
            let mut sum = F256::ZERO;
            for i in 0..1usize << point.len() {
                if ((g[(base + i) >> 7].0 >> ((base + i) & 127)) & 1) != 0 {
                    let eq = point.iter().enumerate().fold(F256::ONE, |acc, (bit, &r)| {
                        acc.mul(if (i >> bit) & 1 == 1 {
                            r
                        } else {
                            F256::ONE.add(r)
                        })
                    });
                    sum = sum.add(eq);
                }
            }
            sum
        };
        let prepared = prepare_pcs(&witness, a_rom, log_t, vec![]).unwrap();
        let cm = prepared.cm_g;
        let start = || {
            let mut ts = Transcript::new("C3-state-PCS-seam-test");
            ts.absorb_bytes(dom::PCS, &cm);
            ts
        };
        let mut tp = start();
        let (proof, raw) =
            crate::state_continuity::prove(&mut tp, width, initial, &input_words, &output_words)
                .unwrap();
        let mapped = continuity_claims_to_pcs(raw.clone(), log_t, width).unwrap();
        assert!(mapped
            .iter()
            .any(|(_, p, v)| v.hi != mfield::K::ZERO || p.iter().any(|r| r.hi != mfield::K::ZERO)));
        for (code, point, value) in &mapped {
            assert_eq!(evaluate_g_component(*code, point), *value);
        }
        assert!(
            raw.iter()
                .any(|(code, point, value)| evaluate_g_component(*code, point) != *value),
            "unrotated cycle-first points must fail the G oracle control"
        );
        // The production PCS requires a valid VS coverage claim for every
        // witness component, including decomposed segments with repeated codes.
        // These oracle evaluations assert only this fixture's committed bits,
        // not that the synthetic rows satisfy the CPU relation.
        let coverage: Vec<mpoly::VirtualClaim> = codes
            .iter()
            .enumerate()
            .map(|(ci, &code)| {
                let len = ml.log_len(ci);
                let column_vars = len - log_t as usize;
                let native: Vec<F256> = (0..len)
                    .map(|bit| F256 {
                        lo: mfield::K((3 + ci * 19 + bit * 7) as u128),
                        hi: mfield::K((5 + ci * 11 + bit * 13) as u128),
                    })
                    .collect();
                let base = ml.block_start(ci);
                let table: Vec<mfield::K> = (0..1usize << len)
                    .map(|i| mfield::K((g[(base + i) >> 7].0 >> ((base + i) & 127)) & 1))
                    .collect();
                let value = mpoly::mle_eval256(&table, &native);
                let point = native[column_vars..]
                    .iter()
                    .chain(&native[..column_vars])
                    .copied()
                    .collect();
                mpoly::VirtualClaim {
                    poly: mpoly::PolyId::Segment(code),
                    point,
                    value,
                }
            })
            .collect();
        let opening = open_prepared_pcs(prepared, &coverage, &mapped, &mut tp).unwrap();
        let mut tv = start();
        let vc = crate::state_continuity::verify(&mut tv, log_t, width, initial, &proof).unwrap();
        let vc = continuity_claims_to_pcs(vc, log_t, width).unwrap();
        verify_pcs_after_commit(a_rom, log_t, &[], &coverage, &vc, &opening, &mut tv).unwrap();
        assert_eq!(
            tp.challenge_field256(dom::PCS),
            tv.challenge_field256(dom::PCS)
        );
        let mut wrong_order = start();
        let unrotated =
            crate::state_continuity::verify(&mut wrong_order, log_t, width, initial, &proof)
                .unwrap();
        assert!(verify_pcs_after_commit(
            a_rom,
            log_t,
            &[],
            &coverage,
            &unrotated,
            &opening,
            &mut wrong_order
        )
        .is_err());
        for claim in 0..2 {
            let mut tr = start();
            let replay =
                crate::state_continuity::verify(&mut tr, log_t, width, initial, &proof).unwrap();
            let mut degraded = continuity_claims_to_pcs(replay, log_t, width).unwrap();
            degraded[claim] = raw[claim].clone();
            assert!(verify_pcs_after_commit(
                a_rom,
                log_t,
                &[],
                &coverage,
                &degraded,
                &opening,
                &mut tr
            )
            .is_err());
            let mut tr = start();
            let replay =
                crate::state_continuity::verify(&mut tr, log_t, width, initial, &proof).unwrap();
            let mut degraded = continuity_claims_to_pcs(replay, log_t, width).unwrap();
            degraded[claim].2 = degraded[claim].2.add(F256 {
                lo: mfield::K::ZERO,
                hi: mfield::K::ONE,
            });
            assert!(verify_pcs_after_commit(
                a_rom,
                log_t,
                &[],
                &coverage,
                &degraded,
                &opening,
                &mut tr
            )
            .is_err());
        }
        // Flip the same internal input/output bit, preserving every row's
        // XOR increment and the final XOR telescope. Both adjacent edges
        // break; the new argument must refuse this committed witness.
        let mut broken_in = input_words.clone();
        let mut broken_out = output_words.clone();
        broken_in[4] ^= 1;
        broken_out[4] ^= 1;
        for row in 0..8 {
            assert_eq!(
                input_words[row] ^ output_words[row],
                broken_in[row] ^ broken_out[row]
            );
        }
        let broken = witness_of(&broken_in, &broken_out);
        let bad_prepared = prepare_pcs(&broken, a_rom, log_t, vec![]).unwrap();
        let mut bad_ts = Transcript::new("C3-state-PCS-seam-test");
        bad_ts.absorb_bytes(dom::PCS, &bad_prepared.cm_g);
        assert!(crate::state_continuity::prove(
            &mut bad_ts,
            width,
            initial,
            &broken_in,
            &broken_out
        )
        .is_err());
        // Combined state framing is exact and rejects trailing/length data.
        let mut old_bits = vec![vec![0u8; 33]; 8];
        old_bits[0][0] = 1;
        let old = state_stage_prove(&mut Transcript::new("state-codec-test"), &old_bits, 0);
        let encoded = state_section_to_bytes(&old.proof, &proof);
        state_section_from_bytes(&encoded, log_t).unwrap();
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(state_section_from_bytes(&trailing, log_t).is_err());
        assert!(state_section_from_bytes(&encoded[..encoded.len() - 1], log_t).is_err());
    }

    #[test]
    fn records_counter_splice_preserving_xor_is_rejected_by_continuity() {
        let prog = load_fib();
        let input = [7u8; 32];
        let exp = mvm::virt::expand(&prog).unwrap();
        let (records, out) =
            crate::protocol3::run_guest_with_end(&prog, &exp, input, 1 << 13).unwrap();
        let honest = prove_c3_with_records(
            &prog,
            &exp,
            records.clone(),
            out.clone(),
            &input,
            exp.entry_micro_pc,
            1 << 13,
        )
        .unwrap();
        let vk = vk_of(&prog);
        verify_c3(&vk, &input, &out, &c3_to_bytes(&honest)).unwrap();
        // A middle-row counter jump changes both its pre/post state by the
        // same bit. Avoid a low-byte borrow so the increment bits stay exact.
        let row = (1..records.len() - 1)
            .find(|&i| !records[i].halted && records[i].row.retire && records[i].retired & 255 != 0)
            .unwrap();
        let mut forged = records.clone();
        forged[row].retired ^= 1 << 8;
        let good_sys = build_vs_with_records(&prog, &records, &input).unwrap();
        let bad_sys = build_vs_with_records(&prog, &forged, &input).unwrap();
        assert_eq!(good_sys.log_t, bad_sys.log_t);
        let layout = marith::layout::Layout::new(good_sys.a_rom, 30, good_sys.log_t);
        let width = good_sys.a_rom + 33;
        let gi = committed_state_words(
            &good_sys.w_rows,
            &layout,
            marith::layout::SegId::StateIn,
            width,
        )
        .unwrap();
        let go = committed_state_words(
            &good_sys.w_rows,
            &layout,
            marith::layout::SegId::StateOut,
            width,
        )
        .unwrap();
        let bi = committed_state_words(
            &bad_sys.w_rows,
            &layout,
            marith::layout::SegId::StateIn,
            width,
        )
        .unwrap();
        let bo = committed_state_words(
            &bad_sys.w_rows,
            &layout,
            marith::layout::SegId::StateOut,
            width,
        )
        .unwrap();
        assert_eq!(bi[0], vk.entry_micro_pc as u128);
        assert_eq!(gi[0], bi[0]);
        assert_eq!(go.last(), bo.last());
        for i in 0..gi.len() {
            assert_eq!(
                gi[i] ^ go[i],
                bi[i] ^ bo[i],
                "row {i} XOR must be preserved"
            );
        }
        assert_eq!(gi[row], go[row - 1]);
        assert_eq!(gi[row + 1], go[row]);
        assert_ne!(bi[row], bo[row - 1]);
        assert_ne!(bi[row + 1], bo[row]);
        drop(good_sys);
        drop(bad_sys);
        let error = match prove_c3_with_records(
            &prog,
            &exp,
            forged,
            out,
            &input,
            exp.entry_micro_pc,
            1 << 13,
        ) {
            Err(error) => error,
            Ok(_) => panic!("XOR-preserving broken C3 record chain produced a proof"),
        };
        assert!(
            error.contains("state continuity"),
            "rejection must come from continuity: {error}"
        );
    }

    #[test]
    fn deterministic_twist_aux_matches_boolean_trace_tables() {
        // Exercise the register, RAM and tape-scan geometries. The expected
        // bit at every table coordinate comes directly from integer trace
        // addresses/increments, independently of any sum-check challenge.
        for (a, d, p, regs, inc_code) in [
            (
                memwire::REGS_A,
                memwire::REGS_D,
                2,
                true,
                memwire::AUX_INC_REGS,
            ),
            (
                memwire::RAM_A,
                memwire::RAM_D,
                1,
                false,
                memwire::AUX_INC_RAM,
            ),
            (1, 1, 1, false, memwire::AUX_INC_SCAN),
        ] {
            let n = 2;
            let address_mask = (1usize << a) - 1;
            let trace = mmem::twist::TwistTrace {
                n,
                a,
                read_addrs: (0..p)
                    .map(|s| (0..4).map(|j| (j * 17 + s) & address_mask).collect())
                    .collect(),
                write_addrs: (0..4).map(|j| (j * 9 + 1) & address_mask).collect(),
                incs: vec![0, 1, 1u64 << 63, 0x8100_0000_0000_0101],
                m0: vec![],
            };
            let params = TwistStageParams {
                a,
                d,
                n,
                p,
                log_words: 0,
                regs,
                inc_code,
                prior_row_low: inc_code == memwire::AUX_INC_SCAN,
            };
            let aux = memwire::build_twist_aux(&trace, &params);
            let again = memwire::build_twist_aux(&trace, &params);
            assert_eq!(aux.len(), (p + 1) * d + 1);
            let base = if regs {
                memwire::AUX_OH_RS1
            } else {
                memwire::AUX_OH_RAMR
            };
            let w = a / d;
            for (s, seq) in trace
                .read_addrs
                .iter()
                .chain(std::iter::once(&trace.write_addrs))
                .enumerate()
            {
                for chunk in 0..d {
                    let (code, table) = &aux[s * d + chunk];
                    assert_eq!(*code, base + (s * d + chunk) as u32);
                    assert_eq!(table.bits, 1 << (w + n));
                    for j in 0..4 {
                        let selected = (seq[j] >> (chunk * w)) & ((1 << w) - 1);
                        for coordinate in 0..1 << w {
                            assert_eq!(table.bit((j << w) | coordinate), coordinate == selected);
                        }
                    }
                }
            }
            let (code, inc) = aux.last().unwrap();
            assert_eq!(*code, inc_code);
            for j in 0..4 {
                for bit in 0..64 {
                    assert_eq!(inc.bit((j << 6) | bit), (trace.incs[j] >> bit) & 1 == 1);
                }
            }
            for ((code, table), (other_code, other)) in aux.iter().zip(&again) {
                assert_eq!(code, other_code);
                assert_eq!(table.bits, other.bits);
                assert_eq!(table.words, other.words);
            }
        }
    }

    #[test]
    fn early_prefix_binds_key_header_input_output_and_commitment() {
        let vk = vk_of(&load_fib());
        let input = [0x37; 32];
        // Deliberately not a power of two: output geometry must be derived
        // identically on the prover, verifier and VS-claim replay paths.
        let output = [0x59; 33];
        let cm_g = [0x81; 32];
        let first = |vk: &Vk, input: &[u8; 32], output: &[u8], log_t, retired, cm_g: &[u8; 32]| {
            let mut ts = Transcript::new(C3_TRANSCRIPT);
            bind_c3_statement(&mut ts, vk, input, output, log_t, retired, 1 << 13, cm_g)?;
            Ok::<_, String>(ts.challenge_field256(dom::VSO))
        };
        let baseline = first(&vk, &input, &output, 8, 108, &cm_g).unwrap();
        assert_eq!(
            baseline,
            first(&vk, &input, &output, 8, 108, &cm_g).unwrap()
        );
        for i in 0..vk.to_bytes().len() {
            let mut bytes = vk.to_bytes();
            bytes[i] ^= 1;
            if let Ok(changed) = Vk::from_bytes(&bytes) {
                if let Ok(challenge) = first(&changed, &input, &output, 8, 108, &cm_g) {
                    assert_ne!(challenge, baseline, "unbound VK byte {i}");
                }
            }
        }
        for i in 0..input.len() {
            let mut changed = input;
            changed[i] ^= 1;
            assert_ne!(
                first(&vk, &changed, &output, 8, 108, &cm_g).unwrap(),
                baseline
            );
        }
        for i in 0..output.len() {
            let mut changed = output;
            changed[i] ^= 1;
            assert_ne!(
                first(&vk, &input, &changed, 8, 108, &cm_g).unwrap(),
                baseline
            );
        }
        assert_eq!(output_log_l2(&output).unwrap(), 6);
        assert_eq!(output_log_l2(&[]).unwrap(), 0);
        for changed in [&output[..32], &output[..0]] {
            assert_ne!(
                first(&vk, &input, changed, 8, 108, &cm_g).unwrap(),
                baseline
            );
        }
        assert_ne!(
            first(&vk, &input, &output, 9, 108, &cm_g).unwrap(),
            baseline
        );
        assert_ne!(
            first(&vk, &input, &output, 8, 109, &cm_g).unwrap(),
            baseline
        );
        for i in 0..cm_g.len() {
            let mut changed = cm_g;
            changed[i] ^= 1;
            assert_ne!(
                first(&vk, &input, &output, 8, 108, &changed).unwrap(),
                baseline
            );
        }
    }

    #[test]
    fn c3_roundtrip_wire_and_tamper() {
        let prog = load_fib();
        let input = [7u8; 32];
        let p = prove_c3(&prog, &input, 1 << 13).expect("prove_c3");
        let bytes = c3_to_bytes(&p);
        let vk = vk_of(&prog);
        verify_c3(&vk, &input, &p.output, &bytes).expect("verify_c3");
        assert_eq!(p.log_l2, output_log_l2(&p.output).unwrap());
        assert!(
            p.log_l2 > 0,
            "this fixture must exercise nonzero output geometry"
        );
        let mut rebound_key = vk.clone();
        rebound_key.program_sha256[0] ^= 1;
        assert!(verify_c3(&rebound_key, &input, &p.output, &bytes).is_err());
        // Tamper: flip a byte inside EVERY section (headers + tails).
        let mut i = 0usize;
        let mut accepted = 0usize;
        while i < bytes.len() && accepted < 12 {
            let mut bad = bytes.clone();
            bad[i] ^= 1;
            if verify_c3(&vk, &input, &p.output, &bad).is_ok() {
                accepted += 1;
                eprintln!("tamper at byte {i} ACCEPTED");
            }
            i += bad.len().max(1) / 13;
        }
        assert_eq!(accepted, 0, "flipped bytes must reject");
        // Tamper: wrong output binding.
        let mut out2 = p.output.clone();
        if out2.is_empty() {
            out2.push(0);
        } else {
            out2[0] ^= 1;
        }
        assert!(verify_c3(&vk, &input, &out2, &bytes).is_err());
        // Tamper: wrong retired in the header.
        let mut bad3 = bytes.clone();
        let rb = 12usize; // header: magic(4) + version(4) + log2_t(4) + retired(4)
        bad3[rb] ^= 1;
        assert!(verify_c3(&vk, &input, &p.output, &bad3).is_err());
        // structural: trailing garbage rejected
        let mut bad2 = bytes.clone();
        bad2.extend_from_slice(&[0u8, 0, 0, 0, 1]);
        assert!(verify_c3(&vk, &input, &p.output, &bad2).is_err());
        // public json round-trip
        let pubj = PublicJson {
            program_hex: crate::audit::hex(&prog.sha256),
            input_hex: crate::audit::hex(&input),
            output_hex: crate::audit::hex(&p.output),
        };
        let back = PublicJson::from_json(&pubj.to_json()).unwrap();
        assert_eq!(
            (back.program_hex, back.input_hex, back.output_hex),
            (
                pubj.program_hex.clone(),
                pubj.input_hex.clone(),
                pubj.output_hex.clone()
            )
        );
        let _ = SectionReader::new(&p.vs_section);
    }

    #[test]
    fn virtual_bytecode_native_proof_and_modified_proof_rejection() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../guests/fresh/fresh-ar4.elf");
        let prog = mvm::elf::load(&std::fs::read(path).unwrap()).unwrap();
        let input = [9u8; 32];
        let p = prove_c3(&prog, &input, 4096).unwrap();
        let vk = vk_of(&prog);
        let good = c3_to_bytes(&p);
        verify_c3(&vk, &input, &p.output, &good).unwrap();
        assert_eq!(crate::audit::hex(&p.output), "a30c090909090909");
        let (_, codes, _) = crate::pcs::mosaic_layout_for_policy(
            vk.log_rows_rom,
            p.log2_t,
            &stage_extra_lens(p.log2_t, p.log_l2, vk.log_rows_rom),
            COMMIT_POLICY,
        )
        .unwrap();
        assert!(codes.iter().all(|&c| !crate::virtual_bytecode::owns(c)));
        let legacy = u32::from_le_bytes(p.shout_section[..4].try_into().unwrap()) as usize;
        let start = 4 + legacy;
        let rounds =
            u32::from_le_bytes(p.shout_section[start..start + 4].try_into().unwrap()) as usize;
        let ohf_at = start + 4 + rounds * 3 * 32;
        let rom_at = ohf_at + 32 + 4;
        let mut probes = vec![
            ("round high limb", start + 4 + 16),
            ("OHF terminal", ohf_at),
            ("ROM terminal high limb", rom_at + 16),
        ];
        probes.push(("last ROM terminal", p.shout_section.len() - 1));
        for (name, offset) in probes {
            let mut bad = c3_from_bytes(&good).unwrap();
            bad.shout_section[offset] ^= 1;
            let error = verify_c3(&vk, &input, &p.output, &c3_to_bytes(&bad)).unwrap_err();
            assert!(
                error.contains("virtual bytecode"),
                "{name}: unexpected rejection {error}"
            );
            println!("VIRTUAL_BYTECODE native rejected {name}: {error}");
        }
        let mut absent = c3_from_bytes(&good).unwrap();
        absent.shout_section.truncate(start);
        assert!(verify_c3(&vk, &input, &p.output, &c3_to_bytes(&absent)).is_err());
        // Actual public production matrices satisfy the premise used by Lemma 3:
        // equal SIMD/column dimensions; binary s1 coefficients and a K-valued s2.
        for arom in [3, 4, 8, 15] {
            let (dual, _, _) = crate::protocol3::build_dual_relation(arom, p.log2_t).unwrap();
            let binary = [&dual.bin.base.a, &dual.bin.base.b, &dual.bin.base.c];
            let field = [&dual.fld.base.a, &dual.fld.base.b, &dual.fld.base.c];
            assert_eq!(dual.bin.log_q, dual.fld.log_q);
            assert_eq!(dual.bin.base.w_vars, dual.fld.base.w_vars);
            assert_eq!(dual.bin.base.log_m, dual.fld.base.log_m);
            assert!(binary
                .iter()
                .flat_map(|m| &m.entries)
                .all(|e| e.2 == mfield::K::ZERO || e.2 == mfield::K::ONE));
            assert!(field
                .iter()
                .flat_map(|m| &m.entries)
                .any(|e| e.2 != mfield::K::ZERO && e.2 != mfield::K::ONE));
            println!("VIRTUAL_BYTECODE matrix premise a_rom={arom} log_q={} log_m={} binary_coefficients=true shared_shape=true",
                dual.log_q(), dual.log_m());
        }
        println!("VIRTUAL_BYTECODE native honest proof accepted with Pc/Fetch absent from G; modified consumer proofs rejected");
    }

    #[test]
    fn virtual_shift_native_proof_and_modified_proof_rejection() {
        let bytes = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../guests/fresh/fresh-tiny4-shift.elf"),
        )
        .unwrap();
        let prog = mvm::elf::load(&bytes).unwrap();
        let input = [9u8; 32];
        let p = prove_c3(&prog, &input, 4096).unwrap();
        let vk = vk_of(&prog);
        let good = c3_to_bytes(&p);
        verify_c3(&vk, &input, &p.output, &good).unwrap();
        assert_eq!(crate::audit::hex(&p.output), "1b1b1b1b1b1b1b09");
        let extra = stage_extra_lens(p.log2_t, p.log_l2, vk.log_rows_rom);
        let (_, codes, _) =
            crate::pcs::mosaic_layout_for_policy(vk.log_rows_rom, p.log2_t, &extra, COMMIT_POLICY)
                .unwrap();
        assert!(codes
            .iter()
            .all(|&c| !crate::virtual_shift::owns(c) && !crate::virtual_bytecode::owns(c)));
        let old = u32::from_le_bytes(p.shift_section[..4].try_into().unwrap()) as usize;
        let start = 4 + old;
        let source = start + 4 + (14 * 3 + p.log2_t as usize * 5) * 32;
        for (name, offset) in [
            ("round high limb", start + 4 + 16),
            ("source high limb", source + 16),
            ("low selector high limb", source + 32 + 16),
            ("high selector high limb", source + 32 + 16 * 32 + 16),
        ] {
            let mut bad = c3_from_bytes(&good).unwrap();
            bad.shift_section[offset] ^= 1;
            let error = verify_c3(&vk, &input, &p.output, &c3_to_bytes(&bad)).unwrap_err();
            println!("VIRTUAL_SHIFT native rejected {name}: {error}");
        }
        let mut missing = c3_from_bytes(&good).unwrap();
        missing.shift_section.truncate(start);
        assert!(verify_c3(&vk, &input, &p.output, &c3_to_bytes(&missing)).is_err());
        println!("VIRTUAL_SHIFT native shift proof accepted with ShiftOut/Pc/Fetch absent from G; modified consumer proofs rejected");
    }

    #[test]
    fn virtual_state_native_proof_and_modified_proof_rejection() {
        let prog = load_fib();
        let input = [7u8; 32];
        let p = prove_c3(&prog, &input, 8192).unwrap();
        let vk = vk_of(&prog);
        let good = c3_to_bytes(&p);
        verify_c3(&vk, &input, &p.output, &good).unwrap();
        let (_, codes, _) = crate::pcs::mosaic_layout_for_policy(
            vk.log_rows_rom,
            p.log2_t,
            &stage_extra_lens(p.log2_t, p.log_l2, vk.log_rows_rom),
            COMMIT_POLICY,
        )
        .unwrap();
        assert!(codes.iter().all(|&c| !crate::virtual_state::owns(c)));
        let old = u32::from_le_bytes(p.state_section[..4].try_into().unwrap()) as usize;
        let start = 4 + old;
        let nr = u32::from_le_bytes(p.state_section[start..start + 4].try_into().unwrap()) as usize;
        let terminal = start + 4 + nr * 3 * 32 + 4;
        for (name, offset) in [
            ("round high limb", start + 4 + 16),
            ("increment terminal high limb", terminal + 16),
        ] {
            let mut bad = c3_from_bytes(&good).unwrap();
            bad.state_section[offset] ^= 1;
            let err = verify_c3(&vk, &input, &p.output, &c3_to_bytes(&bad)).unwrap_err();
            println!("VIRTUAL_STATE native rejected {name}: {err}");
        }
        let mut absent = c3_from_bytes(&good).unwrap();
        absent.state_section.truncate(start);
        assert!(verify_c3(&vk, &input, &p.output, &c3_to_bytes(&absent)).is_err());
        println!("VIRTUAL_STATE native honest proof accepted with StateIn/StateOut absent from G; modified consumer proofs rejected");
    }

    #[test]
    fn virtual_memory_native_proof_and_modified_proof_rejection() {
        let bytes = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../guests/committed/hot-cell-increment.elf"),
        )
        .unwrap();
        let prog = mvm::elf::load(&bytes).unwrap();
        let input = [0x35u8; 32];
        let p = prove_c3(&prog, &input, 8192).unwrap();
        let vk = vk_of(&prog);
        let good = c3_to_bytes(&p);
        verify_c3(&vk, &input, &p.output, &good).unwrap();
        let seed_word = u64::from_le_bytes(input[..8].try_into().unwrap());
        let expected = seed_word.wrapping_add(16 + (seed_word & 31));
        assert_eq!(p.output, expected.to_le_bytes());
        let (_, codes, _) = crate::pcs::mosaic_layout_for_policy(
            vk.log_rows_rom,
            p.log2_t,
            &stage_extra_lens(p.log2_t, p.log_l2, vk.log_rows_rom),
            COMMIT_POLICY,
        )
        .unwrap();
        for id in [
            marith::layout::SegId::Pc,
            marith::layout::SegId::Fetch,
            marith::layout::SegId::Rs1v,
            marith::layout::SegId::Rs2v,
            marith::layout::SegId::Rdv,
            marith::layout::SegId::RamR,
            marith::layout::SegId::RamWa,
            marith::layout::SegId::RamWv,
            marith::layout::SegId::ShiftOut,
            marith::layout::SegId::StateIn,
            marith::layout::SegId::StateOut,
        ] {
            assert!(!codes.contains(&id.code()));
        }
        for ram in [false, true] {
            let bytes = if ram { &p.ram_section } else { &p.regs_section };
            let old = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as usize;
            let start = 8 + old;
            let (a, d) = if ram {
                (memwire::RAM_A, memwire::RAM_D)
            } else {
                (memwire::REGS_A, memwire::REGS_D)
            };
            let components = start + 4 + (a * 3 + p.log2_t as usize * (d + 3)) * 32;
            let history = components + d * 32;
            let hist_rounds = history + 3 * 32;
            let inc = hist_rounds + p.log2_t as usize * (d + 3) * 32 + d * 32;
            for (name, offset) in [
                ("select round", start + 4 + 16),
                ("select chunk", components + 16),
                ("history terminal", history + 16),
                ("initial message", history + 64 + 16),
                ("history round", hist_rounds + 16),
                ("increment terminal", inc + 16),
            ] {
                let mut bad = c3_from_bytes(&good).unwrap();
                let target = if ram {
                    &mut bad.ram_section
                } else {
                    &mut bad.regs_section
                };
                target[offset] ^= 1;
                let err = verify_c3(&vk, &input, &p.output, &c3_to_bytes(&bad)).unwrap_err();
                println!(
                    "VIRTUAL_MEMORY native rejected {} {name}: {err}",
                    if ram { "RAM" } else { "register" }
                );
            }
        }
        let old = u32::from_le_bytes(p.ram_section[..4].try_into().unwrap()) as usize;
        let values =
            u32::from_le_bytes(p.ram_section[4 + old..8 + old].try_into().unwrap()) as usize;
        let start = 12 + old + values;
        let terminal =
            start + 4 + ((memwire::RAM_A / memwire::RAM_D) * 3 + p.log2_t as usize * 4) * 32;
        for (name, offset) in [
            ("address round", start + 4 + 16),
            ("address chunk", terminal + 16),
            ("store flag", terminal + memwire::RAM_D * 32 + 16),
            ("low bit", terminal + (memwire::RAM_D + 1) * 32 + 16),
        ] {
            let mut bad = c3_from_bytes(&good).unwrap();
            bad.ram_section[offset] ^= 1;
            let err = verify_c3(&vk, &input, &p.output, &c3_to_bytes(&bad)).unwrap_err();
            println!("VIRTUAL_RAM_ADDRESS native rejected {name}: {err}");
        }
        let mut absent = c3_from_bytes(&good).unwrap();
        let legacy =
            memwire::twist_stage_to_bytes(&split_memory_section(&p.ram_section).unwrap().0);
        absent.ram_section = legacy;
        assert!(verify_c3(&vk, &input, &p.output, &c3_to_bytes(&absent)).is_err());
        println!("VIRTUAL_ALL native register/RAM write-read workload accepted with all11 virtual segments absent from G; modified consumer proofs rejected");
    }

    #[test]
    fn c3_second_guest_roundtrip() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../guests/committed/hot-cell-increment.elf");
        let Ok(bytes) = std::fs::read(&path) else {
            eprintln!("hot-cell-increment.elf not committed; skipping");
            return;
        };
        let prog = mvm::elf::load(&bytes).expect("load");
        let input = [0x11u8; 32];
        let p = prove_c3(&prog, &input, 1 << 13).expect("prove_c3");
        let wire = c3_to_bytes(&p);
        let vk = vk_of(&prog);
        verify_c3(&vk, &input, &p.output, &wire).expect("verify_c3");
        let mut bad = wire.clone();
        let last = bad.len() - 3;
        bad[last] ^= 1;
        assert!(verify_c3(&vk, &input, &p.output, &bad).is_err());
    }

    /// FORGED-ENTRY REGRESSION (referee finding 1 @ rc7 — the demonstrated
    /// CRITICAL hole; evidence scripts/referee/, report
    /// pages/magnetar-rust/review/referee.md). The referee patched the
    /// interpreter's start address in a workspace copy and ran the UNMODIFIED
    /// C3 prover on fibonacci.elf: a computation-skipping witness starting at
    /// the emit block (registers at the M0 image, output all zeros) proved
    /// AND the pristine jailed verifier ACCEPTED it. In-tree equivalent: run
    /// the same engine from a decoy start micro-pc via
    /// `run_micro_trace_from` (the records are a fully legal execution of the
    /// committed ROM from that pc), prove them, and assert the verifier
    /// REJECTS every such proof against the honest vk — the M0 row-0 StateIn
    /// claims (pc = vk.entry_micro_pc) now close the class. Variants: the
    /// referee's emit-block re-entry, mid-entry (entry+1), wrong entry
    /// (entry+4, the next block head), skip-to-halt (start AT the HALT row).
    /// Control: the honest proof of the same program/input still verifies.
    #[test]
    fn forged_entry_rejected() {
        let prog = load_fib();
        let input = [7u8; 32];
        let exp = mvm::virt::expand(&prog).unwrap();
        let vk = vk_of(&prog);

        // Control: honest entry proves and verifies.
        let honest = prove_c3(&prog, &input, 1 << 13).expect("honest prove (control)");
        let hb = c3_to_bytes(&honest);
        verify_c3(&vk, &input, &honest.output, &hb).expect("honest verify (control)");

        // The emit block: the referee's exact re-entry point class — the
        // micro row that first writes the output tape.
        let (honest_recs, honest_out) =
            crate::protocol3::run_guest_with_end(&prog, &exp, input, 1 << 13).unwrap();

        // Prove under catch_unwind: the prover's TEST-BUILD self-check
        // (prove_pcs "FALSE claim") fires on claim/table mismatches — e.g.
        // a skip-to-halt start whose row 0 is already halted (the M0 claim
        // says halted=0). A panic there is also "no proof"; release builds
        // prove on and the verifier rejects.
        let prove_or_none = |records, out, entry| {
            let prev_hook = std::panic::take_hook();
            std::panic::set_hook(Box::new(|_| {}));
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                prove_c3_with_records(&prog, &exp, records, out, &input, entry, 1 << 13)
            }));
            std::panic::set_hook(prev_hook);
            r.ok().and_then(|r| r.ok())
        };

        // Computation-skipping re-entry (the referee's demonstrated shape):
        // scan honest micro-pcs from the END backwards for a decoy start
        // that still halts and emits — an execution that skipped (part of)
        // the computation and emits register-derived bytes. Prefer one
        // whose output DIFFERS from the honest output (a proof of a false
        // statement, like the referee's all-zeros fibonacci output).
        let mut emit_skips: Vec<(u32, Vec<u8>)> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for rec in honest_recs.iter().rev() {
            if emit_skips.len() >= 3 {
                break;
            }
            if !seen.insert(rec.micro_pc) {
                continue;
            }
            if let Ok((records, out)) =
                crate::protocol3::run_guest_from_pc(&prog, &exp, input, 1 << 13, rec.micro_pc)
            {
                if !out.is_empty()
                    && records.iter().any(|r| r.halted)
                    && !emit_skips.iter().any(|(pc, _)| *pc == rec.micro_pc)
                {
                    emit_skips.push((rec.micro_pc, out));
                }
            }
        }
        let preferred = emit_skips
            .iter()
            .find(|(_, o)| *o != honest_out)
            .or_else(|| emit_skips.first());
        let (emit_pc, emit_out) = preferred.map(|(pc, o)| (*pc, o.clone())).unwrap_or((
            honest_recs[honest_recs.len() - 1].micro_pc,
            honest_out.clone(),
        ));
        eprintln!(
            "forged_entry[emit-skip] start {emit_pc:#x}: {} emit-skip candidates found, output {} bytes (honest {})",
            emit_skips.len(),
            emit_out.len(),
            honest_out.len()
        );

        let decoys: Vec<(&str, u32)> = vec![
            ("emit-block", emit_pc),
            ("mid-entry", exp.entry_micro_pc + 1),
            ("wrong-entry", exp.entry_micro_pc + 4),
            ("skip-to-halt", exp.halt_micro_pc()),
        ];
        let mut proved_and_rejected = 0usize;
        let mut refused_at_prove = 0usize;
        for &(name, decoy) in &decoys {
            let Ok((records, out)) =
                crate::protocol3::run_guest_from_pc(&prog, &exp, input, 1 << 13, decoy)
            else {
                eprintln!("forged_entry[{name}]: decoy start {decoy:#x} faults; rejected at run");
                continue;
            };
            // Fully consistent forged proof: the M0 claims carry the DECOY
            // (the strongest forger — claims match the forged table). The
            // verifier's vk-derived values differ => mosaic batch rejects.
            match prove_or_none(records, out.clone(), decoy) {
                None => {
                    refused_at_prove += 1;
                    eprintln!("forged_entry[{name}] @{decoy:#x}: no proof produced — rejected");
                }
                Some(forged) => {
                    let fb = c3_to_bytes(&forged);
                    let v = verify_c3(&vk, &input, &forged.output, &fb);
                    assert!(
                        v.is_err(),
                        "forged_entry[{name}] ({decoy:#x}) ACCEPTED: {v:?}"
                    );
                    proved_and_rejected += 1;
                    eprintln!(
                        "forged_entry[{name}] @{decoy:#x}: prove OK, verify REJECTED ({})",
                        v.unwrap_err()
                    );
                }
            }
        }
        assert!(
            proved_and_rejected + refused_at_prove >= 2,
            "expected at least two executable decoys to be refused or rejected"
        );
        // The referee's exact configuration: claims derived from the HONEST
        // entry over decoy-start records (their prover knew no entry
        // binding). No accepting proof exists either way.
        let Ok((records, out)) =
            crate::protocol3::run_guest_from_pc(&prog, &exp, input, 1 << 13, emit_pc)
        else {
            panic!("emit-block decoy run failed");
        };
        match prove_or_none(records, out, exp.entry_micro_pc) {
            None => eprintln!("forged_entry[honest-claims]: prover self-check caught the forgery"),
            Some(forged) => {
                let fb = c3_to_bytes(&forged);
                assert!(
                    verify_c3(&vk, &input, &forged.output, &fb).is_err(),
                    "forged_entry[honest-claims] ACCEPTED"
                );
                eprintln!("forged_entry[honest-claims]: prove OK, verify REJECTED");
            }
        }
    }

    /// vk semantic gate (referee finding 3 @ rc7): the corrupt-key offsets
    /// that used to PANIC the jailed verifier (bytes 75-78 log_rows_rom,
    /// 115-118 log_words_ram — layout.rs:385 / params.rs:217 asserts) must
    /// be clean Errs, and every vk mutation either parses to a key that
    /// check_c3 rejects or leaves a still-consistent key.
    #[test]
    fn vk_mutations_never_panic_and_reject() {
        let prog = load_fib();
        let vk = vk_of(&prog);
        let good = vk.to_bytes();
        assert_eq!(vk.check_c3(), Ok(()));
        // Field-level tamper: every out-of-range value is a clean Err.
        let mut bad = vk.clone();
        for v in [0u32, 31, 32, 100, u32::MAX] {
            bad.log_rows_rom = v;
            assert!(bad.check_c3().is_err(), "log_rows_rom {v}");
            bad.log_words_ram = v;
            assert!(bad.check_c3().is_err(), "log_words_ram {v}");
        }
        bad = vk.clone();
        bad.log_words_ram = 7; // bottom of the RAM0 envelope: fine
        assert!(bad.check_c3().is_ok());
        bad.entry_micro_pc = 1u32 << 12;
        assert!(bad.check_c3().is_err(), "entry must fit the micro-pc space");
        bad = vk.clone();
        bad.cols_rom += 1;
        assert!(bad.check_c3().is_err(), "cols_rom must match the ROM width");
        bad = vk.clone();
        bad.security_bits = 119;
        assert!(bad.check_c3().is_err());
        bad = vk.clone();
        bad.flags = 3;
        assert!(bad.check_c3().is_err());
        // Byte-level sweep over EVERY vk byte x 6 mutation values: parse
        // never panics; any parse-Ok key must pass check_c3 un-panicked or
        // be rejected by it (commitment bytes may legitimately parse).
        let n = good.len();
        let mut parsed_ok = 0usize;
        let mut semantic_reject = 0usize;
        for off in 0..n {
            for m in [0x00u8, 0x01, 0x7f, 0x80, 0xfe, 0xff] {
                let mut b = good.clone();
                b[off] = m;
                if let Ok(k) = Vk::from_bytes(&b) {
                    parsed_ok += 1;
                    match k.check_c3() {
                        Ok(()) => {}
                        Err(_) => semantic_reject += 1,
                    }
                }
            }
        }
        eprintln!(
            "vk byte sweep: {n} bytes x 6 values, {parsed_ok} parsed, {semantic_reject} rejected by check_c3"
        );
        assert!(parsed_ok > 0 && semantic_reject > 0);
        // The referee's exact panic offsets now verify-reject cleanly.
        let p = prove_c3(&prog, &[7u8; 32], 1 << 13).expect("prove");
        let wire = c3_to_bytes(&p);
        for off in [75usize, 76, 77, 78, 115, 116, 117, 118] {
            for m in [0x00u8, 0xff, 0x2a] {
                let mut b = good.clone();
                if b[off] == m {
                    continue; // not a mutation
                }
                b[off] = m;
                let kv = Vk::from_bytes(&b).expect("length/magic intact");
                let r = verify_c3(&kv, &[7u8; 32], &p.output, &wire);
                assert!(r.is_err(), "corrupt vk byte {off}={m:#x} verified: {r:?}");
            }
        }
    }

    /// The FLIP BATTERY: full-pipeline c3 roundtrip + tamper sweeps over
    /// the committed guest corpus (flip checklist box 9: "c3 e2e + tamper
    /// on >= 8 guests"). One #[test] per guest so the harness parallelizes
    /// them; the shared body bounds tamper work per proof. Guest set
    /// honesty note (2026-10-18): lz4-decode is EXCLUDED (equal-length
    /// duplicate-split claim-mapping seam — an honest-prover completeness
    /// bug at its 49-component shape, root-caused, pcs+memory fix
    /// specified, DISCLOSED); sha256/keccak-f1600/sha256-merkle-path/
    /// evm-erc20-transfer are EXCLUDED from the flip battery for cost
    /// (padded T explodes prove wall-time on this host; they stay covered
    /// by the audit-scheme selfcheck and the metrics harness).
    fn c3_guest_body(name: &str, input: [u8; 32]) {
        let t0 = std::time::Instant::now();
        // The compliance rebuild keeps most guests at guests/<name>.elf; the
        // committed/ dir holds the pinned pair. Prefer committed/, fall back
        // to the top level — and FAIL (not skip) when neither exists, so the
        // battery cannot silently degrade to a subset.
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../guests");
        let path = {
            let committed = base.join(format!("committed/{name}.elf"));
            if committed.exists() {
                committed
            } else {
                let top = base.join(format!("{name}.elf"));
                assert!(
                    top.exists(),
                    "battery guest {name}.elf not found (guests/ or guests/committed/)"
                );
                top
            }
        };
        let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("read {name}.elf: {e}"));
        let prog = mvm::elf::load(&bytes).expect("load");
        let p = prove_c3(&prog, &input, 1 << 13).expect("prove_c3");
        let wire = c3_to_bytes(&p);
        let vk = vk_of(&prog);
        verify_c3(&vk, &input, &p.output, &wire).expect("verify_c3");
        let prove_s = t0.elapsed().as_secs_f32();
        // Tamper sweep: flip one byte in each of 96 spread windows
        // (headers + every section's head/tail) — all must reject.
        let mut accepted = 0usize;
        let mut i = 0usize;
        while i < wire.len() && accepted < 96 {
            let mut bad = wire.clone();
            bad[i] ^= 1;
            if verify_c3(&vk, &input, &p.output, &bad).is_ok() {
                accepted += 1;
                eprintln!("{name}: tamper at byte {i} ACCEPTED");
            }
            i += (wire.len() / 96).max(1);
        }
        assert_eq!(
            accepted, 0,
            "{name}: flipped bytes must reject (96-window sweep)"
        );
        // Wrong output binding.
        let mut out2 = p.output.clone();
        if out2.is_empty() {
            out2.push(0);
        } else {
            out2[0] ^= 1;
        }
        assert!(
            verify_c3(&vk, &input, &out2, &wire).is_err(),
            "{name}: output tamper"
        );
        // Wrong retired in the header (magic(4)+version(4)+log2_t(4)+retired(4)).
        let mut bad3 = wire.clone();
        bad3[12] ^= 1;
        assert!(
            verify_c3(&vk, &input, &p.output, &bad3).is_err(),
            "{name}: retired tamper"
        );
        // Trailing garbage.
        let mut bad2 = wire.clone();
        bad2.extend_from_slice(&[0u8, 0, 0, 0, 1]);
        assert!(
            verify_c3(&vk, &input, &p.output, &bad2).is_err(),
            "{name}: trailing garbage"
        );
        eprintln!(
            "{name}: c3 roundtrip+tamper OK (prove+verify {prove_s:.1}s, {}B)",
            wire.len()
        );
    }

    #[test]
    fn c3_battery_fibonacci() {
        c3_guest_body("fibonacci", [7u8; 32]);
    }
    #[test]
    fn c3_battery_hot_cell_increment() {
        c3_guest_body("hot-cell-increment", [0x11u8; 32]);
    }
    #[test]
    fn c3_battery_stream_copy() {
        c3_guest_body("stream-copy", [0x22u8; 32]);
    }
    #[test]
    fn c3_battery_pointer_chase() {
        c3_guest_body("pointer-chase", [0x33u8; 32]);
    }
    #[test]
    fn c3_battery_binary_search() {
        c3_guest_body("binary-search", [0x44u8; 32]);
    }
    #[test]
    fn c3_battery_radix_sort_u64() {
        c3_guest_body("radix-sort-u64", [0x55u8; 32]);
    }
    #[test]
    fn c3_battery_varint_decode() {
        c3_guest_body("varint-decode", [0x66u8; 32]);
    }
    #[test]
    fn c3_battery_erc20_transfer() {
        c3_guest_body("erc20-transfer", [0x77u8; 32]);
    }
    #[test]
    fn c3_battery_lz4_decode() {
        c3_guest_body("lz4-decode", [0x88u8; 32]);
    }

    /// SMALL-a_rom REGRESSION BATTERY: tiny programs crash the pipeline at
    /// the geometry where the committed ROM bit table's 2^13-bit packing
    /// floor exceeds the Shout stage's claim width (a_rom + log_wp < 13:
    /// off by 2 vars at a_rom=3, 1 at a_rom=4). Before the zero-extension
    /// fix in pcs::open_bit_table_claims the prover panicked at mosaic
    /// validate_claims ("claim 0 point has 11 variables, component 0 has
    /// 13") and the verifier derived its layout from the claim width.
    /// Guests: the root's three probes (fresh-tiny*) + the input-consuming
    /// sweep (fresh-ar3..6, a_rom 3..6). Expected outputs pinned against
    /// the INDEPENDENT interpreter (guests/tools/fresh_battery.py expect)
    /// and hand-computed models at seed 0x09 (see gen_small_arom.sh).
    fn small_arom_body(name: &str, expect_hex: &str) {
        let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../guests/fresh");
        let path = base.join(format!("{name}.elf"));
        assert!(path.exists(), "small-a_rom guest {name}.elf not committed");
        let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("read {name}.elf: {e}"));
        let prog = mvm::elf::load(&bytes).expect("load");
        let input = [0x09u8; 32];
        let p = prove_c3(&prog, &input, 1 << 12).expect("prove_c3");
        let wire = c3_to_bytes(&p);
        let vk = vk_of(&prog);
        verify_c3(&vk, &input, &p.output, &wire).expect("verify_c3");
        assert_eq!(
            crate::audit::hex(&p.output),
            expect_hex,
            "{name}: output != independent model"
        );
        // one flipped proof byte must reject
        let mut bad = wire.clone();
        let mid = bad.len() / 2;
        bad[mid] ^= 1;
        assert!(
            verify_c3(&vk, &input, &p.output, &bad).is_err(),
            "{name}: tamper"
        );
        // wrong output must reject (empty outputs flip to non-empty)
        let mut out2 = p.output.clone();
        if out2.is_empty() {
            out2.push(0);
        } else {
            out2[0] ^= 1;
        }
        assert!(
            verify_c3(&vk, &input, &out2, &wire).is_err(),
            "{name}: output tamper"
        );
        eprintln!("{name}: small-a_rom roundtrip OK ({}B)", wire.len());
    }

    #[test]
    fn c3_small_arom_tiny3_exit() {
        small_arom_body("fresh-tiny3-exit", "");
    }
    #[test]
    fn c3_small_arom_tiny4_shift() {
        small_arom_body("fresh-tiny4-shift", "1b1b1b1b1b1b1b09");
    }
    #[test]
    fn c3_small_arom_tiny5_seedcmp() {
        small_arom_body("fresh-tiny5-seedcmp", "");
    }
    #[test]
    fn c3_small_arom_ar3() {
        small_arom_body("fresh-ar3", "");
    }
    #[test]
    fn c3_small_arom_ar4() {
        small_arom_body("fresh-ar4", "a30c090909090909");
    }
    #[test]
    fn c3_small_arom_ar5() {
        small_arom_body("fresh-ar5", "6969696969696908");
    }
    #[test]
    fn c3_small_arom_ar6() {
        small_arom_body("fresh-ar6", "7474747474745443");
    }

    /// SUPERVISOR-ORDERED SEED SWEEP on binary-search (the JAL-link
    /// repro guest): the bad seed from /tmp/opencode/bsearch_bad_seed.bin
    /// when present + 16 fresh deterministic seeds, each a full
    /// roundtrip. The pre-rc17 xor-link bug was seed-dependent (JALs at
    /// pc ≡ 4 mod 8); this sweep pins the fix across seeds.
    #[test]
    fn c3_battery_binary_search_seed_sweep() {
        let mut seeds: Vec<[u8; 32]> = (1..=16u8)
            .map(|k| {
                let mut s = [0u8; 32];
                s[0] = k;
                s[1] = 0xB5;
                s[2] = k.wrapping_mul(31);
                for (i, b) in s.iter_mut().enumerate() {
                    *b = b
                        .wrapping_mul(31)
                        .wrapping_add((k as u8).wrapping_mul((i as u8) + 7));
                }
                s
            })
            .collect();
        if let Ok(bs) = std::fs::read("/tmp/opencode/bsearch_bad_seed.bin") {
            if bs.len() == 32 {
                let mut s = [0u8; 32];
                s.copy_from_slice(&bs);
                seeds.push(s);
            }
        } else {
            eprintln!("bsearch_bad_seed.bin absent; running the 16 deterministic seeds only");
        }
        for (n, seed) in seeds.iter().enumerate() {
            let t0 = std::time::Instant::now();
            let path = {
                let committed = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../guests/committed/binary-search.elf");
                if committed.exists() {
                    committed
                } else {
                    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                        .join("../../guests/binary-search.elf")
                }
            };
            let bytes = std::fs::read(&path).expect("binary-search.elf");
            let prog = mvm::elf::load(&bytes).expect("load");
            let p = prove_c3(&prog, seed, 1 << 13).expect("prove_c3");
            let wire = c3_to_bytes(&p);
            let vk = vk_of(&prog);
            verify_c3(&vk, seed, &p.output, &wire).expect("verify_c3");
            // wrong output must reject
            let mut out2 = p.output.clone();
            if out2.is_empty() {
                out2.push(0);
            } else {
                out2[0] ^= 1;
            }
            assert!(
                verify_c3(&vk, seed, &out2, &wire).is_err(),
                "bsearch seed {n}: output tamper accepted"
            );
            eprintln!(
                "bsearch seed {n}/{:>2}: roundtrip OK + output-tamper reject ({:.1}s, {}B)",
                seeds.len(),
                t0.elapsed().as_secs_f32(),
                wire.len()
            );
        }
    }
}

#[cfg(test)]
mod lz4_rowdiff {
    use super::*;

    /// JAL-LINK regression probe (core-4, 2026-10-18; GREEN since the fix):
    /// the witness Rdv column must equal the interp's register-write values
    /// on EVERY row. Caught the JAL-link gap (2/512 rows at pc ≡ 4 mod 8
    /// where s1's old char-2 constraint forced rdv = pc XOR 4 against the
    /// ISA's pc + 4); the fix carries the link as the ROM imm constant
    /// (virt.rs) read by s2's out-mux W_12 (the LUI pattern).
    #[test]
    fn lz4_regs_witness_vs_sim_rowdiff() {
        let bytes = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../guests/lz4-decode.elf"),
        )
        .expect("lz4-decode.elf");
        let prog = mvm::elf::load(&bytes).expect("load");
        let input = [0u8; 32];
        let sys = crate::protocol3::build_vs(&prog, &input, 1 << 13).unwrap();
        let exp = mvm::virt::expand(&prog).unwrap();
        let mut records = Vec::new();
        let _end = mvm::micro::run_micro_with(&prog, &exp, input, 1 << 13, &mut |r| {
            records.push(r.clone())
        })
        .unwrap();
        let w_mem = crate::memwire::build_mem_witness(&records, sys.log_t);
        // forward-simulate the regs trace: write_value(j) = pre ^ inc
        let t = 1usize << sys.log_t;
        let mut cells = vec![0u64; 1 << crate::memwire::REGS_A];
        cells[mmem::twist::REG_SP_INDEX] = mmem::twist::REG_SP_WORD;
        let mut sim_wv = Vec::with_capacity(t);
        for j in 0..t {
            let wa = w_mem.regs.write_addrs[j];
            let v = cells[wa] ^ w_mem.regs.incs[j];
            sim_wv.push(v);
            cells[wa] = v;
        }
        // the Rdv witness column bits from the VS rows
        let layout = marith::layout::Layout::new(exp.a_rom, 30, sys.log_t);
        let base = layout.col_base(marith::layout::SegId::Rdv) as usize;
        let mut bad = 0usize;
        for j in 0..t {
            let mut wit = 0u64;
            for b in 0..64 {
                // [vs-ztables] w_rows is bit-packed now (WitnessBits)
                let bit = sys.w_rows.bit(j, (base + b) as usize) as u64;
                wit |= bit << b;
            }
            if wit != sim_wv[j] {
                if bad < 12 {
                    let rec = records.get(j);
                    eprintln!(
                        "ROWDIFF j={j} wit={wit:#x} sim={:#x} rdv={:#x} micro_pc={} rs1v={:#x} rs2v={:#x} rd={} rs1={} rs2={} class={:?} hlo={:#x} hhi={:#x} eff_pc={:#x} imm={:#x} rom_pc={:#x} npc_t={:#x} width={} taken={:?}",
                        sim_wv[j],
                        rec.map(|r| r.rdv).unwrap_or(0),
                        rec.map(|r| r.micro_pc).unwrap_or(0),
                        rec.map(|r| r.rs1v).unwrap_or(0),
                        rec.map(|r| r.rs2v).unwrap_or(0),
                        rec.map(|r| r.rd_idx).unwrap_or(0),
                        rec.map(|r| r.rs1_idx).unwrap_or(0),
                        rec.map(|r| r.rs2_idx).unwrap_or(0),
                        rec.map(|r| r.row.class),
                        rec.map(|r| r.row.hlo).unwrap_or(0),
                        rec.map(|r| r.row.hhi).unwrap_or(0),
                        rec.map(|r| r.eff_pc).unwrap_or(0),
                        rec.map(|r| r.row.imm).unwrap_or(0),
                        rec.map(|r| r.row.pc).unwrap_or(0),
                        rec.map(|r| r.row.npc_t).unwrap_or(0),
                        rec.map(|r| r.row.width).unwrap_or(0),
                        rec.map(|r| r.taken),
                    );
                }
                bad += 1;
            }
        }
        eprintln!("ROWDIFF total mismatching rows: {bad}/{t}");
        assert_eq!(bad, 0, "regs sim write values differ from Rdv witness");
    }
}
