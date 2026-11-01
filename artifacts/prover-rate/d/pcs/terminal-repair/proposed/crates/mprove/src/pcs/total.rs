//! Construction-3 seam: reduce witness/ROM/RAM0 claims without independent
//! terminal openings, then prove them jointly using canonical mpcs::evalarg.
//! C3 call sites/section integration are deliberately owned by the root.

use super::*;
use mpcs::evalarg::total::{self as joint, ProverInput, Statement, TotalProof};

// Optional exact lifted-claim inventory. It changes no transcript bytes.
pub(super) fn trace_claims(label: u32, layout: &MosaicLayout, codes: &[u32],
    claims: &[(usize, Vec<F256>, F256)]) {
    if std::env::var("MAGNETAR_PCS_INVENTORY").as_deref() != Ok("1") { return; }
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    for (index, (component, point, value)) in claims.iter().enumerate() {
        let mut lifted = point.clone();
        for j in 0..layout.suffix_len(*component) {
            lifted.push(F256::from_k(K(((layout.suffix(*component) >> j) & 1) as u128)));
        }
        let bytes: Vec<u8> = lifted.iter().flat_map(|x| x.canonical_bytes()).collect();
        eprintln!("PCS_CLAIM oracle={} index={} component={} code={} local_vars={} lifted_vars={} point={} value={}",
            label, index, component, codes[*component], point.len(), lifted.len(), hex(&bytes), hex(&value.canonical_bytes()));
    }
}

pub const WITNESS: u32 = 0;
pub const ROM: u32 = 1;
pub const RAM0: u32 = 2;

pub struct WitnessReduction {
    pub cm_g: [u8; 32],
    pub batch: BatchOutput,
    pub rs: RingSwitchProof,
}
pub struct BitTableReduction {
    pub batch: BatchOutput,
    pub rs: RingSwitchProof,
}
pub struct TotalPcsProof {
    pub witness: WitnessReduction,
    pub rom: BitTableReduction,
    pub ram0: BitTableReduction,
    pub evaluation: TotalProof,
}

/// Static table roots come from input-free preprocessing's compact VK.
/// Packed bits/shape must match those roots. No program bytes enter verification.
pub struct ProgramTable<'a> {
    pub bits: &'a [u8],
    pub claims: &'a [(Vec<F256>, F256)],
    pub params_log_len: u32,
    pub root: [u8; 32],
}
pub struct ProgramClaims<'a> {
    pub claims: &'a [(Vec<F256>, F256)],
    pub params_log_len: u32,
    pub root: [u8; 32],
}

pub fn open(
    prepared: PreparedPcs,
    vs_claims: &[mpoly::VirtualClaim],
    stage_claims: &[(u32, Vec<F256>, F256)],
    rom: ProgramTable<'_>,
    ram0: ProgramTable<'_>,
    tr: &mut Transcript,
) -> Result<TotalPcsProof, String> {
    let (witness, wi) = reduce_prepared_pcs(prepared, vs_claims, stage_claims, tr)?;
    let (rom_reduction, ri) =
        reduce_bit_table_claims(ROM, rom.bits, rom.claims, rom.params_log_len, tr)?;
    if ri.statement.root != rom.root {
        return Err("total PCS: ROM table differs from VK".into());
    }
    let (ram_reduction, ai) =
        reduce_bit_table_claims(RAM0, ram0.bits, ram0.claims, ram0.params_log_len, tr)?;
    if ai.statement.root != ram0.root {
        return Err("total PCS: RAM0 table differs from VK".into());
    }
    if std::env::var("MAGNETAR_PCS_INVENTORY").as_deref() == Ok("1") {
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        for input in [&wi, &ri, &ai] {
            let s = &input.statement;
            let dims = s.params.dims.iter().map(|(m,n)| format!("{m}:{n}")).collect::<Vec<_>>().join(",");
            let point: Vec<_> = s.point.iter().flat_map(|x| x.canonical_bytes()).collect();
            eprintln!("PCS_REDUCED oracle={} root={} queries={} log_inv_rate={} basis={:?} dims={} point={} value={}",
                s.label, hex(&s.root), s.params.queries, s.params.log_inv_rate,
                s.params.basis, dims, hex(&point), hex(&s.value.canonical_bytes()));
        }
    }
    let evaluation = joint::open(vec![wi, ri, ai], tr)?;
    Ok(TotalPcsProof {
        witness,
        rom: rom_reduction,
        ram0: ram_reduction,
        evaluation,
    })
}

/// Shared terminal schedule for binding the complete C3 prefix before draws.
pub fn terminal_parameters(
    a_rom: u32,
    log_t: u32,
    extra: &[(u32, usize)],
    rom_n: u32,
    ram_n: u32,
) -> Result<mpcs::commit::LigeritoParams, String> {
    joint::terminal_params(&shapes(a_rom, log_t, extra, rom_n, ram_n)?)
}

/// Conditional unique-decoding query gate for the ACTUAL joint construction:
/// one top level per original oracle, plus the shared terminal's levels.
/// All field, extraction, hash and FS losses remain separate obligations.
pub fn check_query_budget(
    a_rom: u32,
    log_t: u32,
    extra: &[(u32, usize)],
    rom_n: u32,
    ram_n: u32,
) -> Result<usize, String> {
    let ss = shapes(a_rom, log_t, extra, rom_n, ram_n)?;
    let terminal = joint::terminal_params(&ss)?;
    let mut levels = mpcs::params::partial_levels(&terminal);
    for s in &ss {
        let (mu, _) = s.params.dims[0];
        if (s.params.queries as u64) < (1u64 << (mu + s.params.log_inv_rate)) {
            levels += 1;
        }
        if s.params.queries != terminal.queries || s.params.log_inv_rate != terminal.log_inv_rate {
            return Err("total PCS: inconsistent query regime".into());
        }
    }
    let units = mpcs::params::rs_proximity_units(levels, terminal.queries, terminal.log_inv_rate);
    if units > 256.0 {
        return Err(format!(
            "total PCS: conditional query union {levels} levels exceeds 2^-120"
        ));
    }
    Ok(levels)
}

pub fn verify(
    a_rom: u32,
    log_t: u32,
    extra: &[(u32, usize)],
    vs_claims: &[mpoly::VirtualClaim],
    stage_claims: &[(u32, Vec<F256>, F256)],
    rom: ProgramClaims<'_>,
    ram0: ProgramClaims<'_>,
    proof: &TotalPcsProof,
    tr: &mut Transcript,
) -> Result<(), String> {
    check_query_budget(a_rom, log_t, extra, rom.params_log_len, ram0.params_log_len)?;
    let w = verify_witness_reduction(
        a_rom,
        log_t,
        extra,
        vs_claims,
        stage_claims,
        &proof.witness.cm_g,
        &proof.witness.batch,
        &proof.witness.rs,
        tr,
    )?;
    let r = verify_bit_table_reduction(
        ROM,
        rom.claims,
        &rom.root,
        &proof.rom,
        rom.params_log_len,
        tr,
    )?;
    let a = verify_bit_table_reduction(
        RAM0,
        ram0.claims,
        &ram0.root,
        &proof.ram0,
        ram0.params_log_len,
        tr,
    )?;
    // The exact complete list is constructed by the verifier, never a proof list.
    if !joint::verify(&[w, r, a], &proof.evaluation, tr) {
        return Err("total PCS joint evaluation argument rejected".into());
    }
    Ok(())
}

/// Public lower seam for the virtual-discharge owner: it can supply its own
/// direct-only witness reduction; ROM/RAM0 reduction and the joint engine stay
/// canonical. The caller must bind the early witness root before challenges.
pub fn reduce_witness(
    prepared: PreparedPcs,
    vs: &[mpoly::VirtualClaim],
    stages: &[(u32, Vec<F256>, F256)],
    tr: &mut Transcript,
) -> Result<(WitnessReduction, ProverInput), String> {
    reduce_prepared_pcs(prepared, vs, stages, tr)
}

pub fn reduce_program_table(
    label: u32,
    table: ProgramTable<'_>,
    tr: &mut Transcript,
) -> Result<(BitTableReduction, ProverInput), String> {
    if label != ROM && label != RAM0 {
        return Err("total PCS: invalid static table label".into());
    }
    let result =
        reduce_bit_table_claims(label, table.bits, table.claims, table.params_log_len, tr)?;
    if result.1.statement.root != table.root {
        return Err("total PCS: preprocessed table differs from VK".into());
    }
    Ok(result)
}

pub fn verify_program_table(
    label: u32,
    table: ProgramClaims<'_>,
    proof: &BitTableReduction,
    tr: &mut Transcript,
) -> Result<Statement, String> {
    if label != ROM && label != RAM0 {
        return Err("total PCS: invalid static table label".into());
    }
    verify_bit_table_reduction(
        label,
        table.claims,
        &table.root,
        proof,
        table.params_log_len,
        tr,
    )
}

const SECTION_VERSION: &[u8; 8] = b"MPC3T002";

fn shapes(
    a_rom: u32,
    log_t: u32,
    extra: &[(u32, usize)],
    rom_n: u32,
    ram_n: u32,
) -> Result<Vec<Statement>, String> {
    if !(6..=mpcs::params::MAX_LOG_LEN).contains(&rom_n)
        || !(6..=mpcs::params::MAX_LOG_LEN).contains(&ram_n)
    {
        return Err("total PCS: static parameters outside canonical envelope".into());
    }
    let (_, _, l) = mosaic_layout_for(a_rom, log_t, extra)?;
    if l < PACK_VARS + 6 || l > PACK_VARS + mpcs::params::MAX_LOG_LEN as usize {
        return Err("total PCS: witness parameters outside canonical envelope".into());
    }
    Ok([
        params_for_log_len((l - PACK_VARS) as u32),
        params_for_log_len_lagrange(rom_n),
        params_for_log_len_lagrange(ram_n),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, params)| {
        let n = (params.dims[0].0 + params.dims[0].1) as usize;
        Statement {
            label: i as u32,
            params,
            root: [0; 32],
            point: vec![F256::ZERO; n],
            value: F256::ZERO,
        }
    })
    .collect())
}

fn write_reduction(
    b: &mut Vec<u8>,
    batch: &BatchOutput,
    rs: &RingSwitchProof,
    log_bits: usize,
) -> Result<(), String> {
    if batch.r_G.len() != log_bits
        || batch.round_msgs.len() != log_bits
        || rs.s.len() != 256
        || rs.rounds.len() != log_bits - 8
    {
        return Err("total PCS: malformed reduction shape".into());
    }
    put_fields256(b, &batch.r_G);
    put_field256(b, batch.v_G);
    for rp in &batch.round_msgs {
        put_fields256(b, rp);
    }
    let bytes = rs.to_bytes();
    b.extend_from_slice(&bytes);
    Ok(())
}
fn read_reduction(
    sr: &mut SectionReader<'_>,
    log_bits: usize,
) -> Result<BitTableReduction, String> {
    let r_G = sr.fields256(log_bits).map_err(|e| e.to_string())?;
    let v_G = sr.field256().map_err(|e| e.to_string())?;
    let mut round_msgs = Vec::new();
    for _ in 0..log_bits {
        round_msgs.push(
            sr.fields256(3)
                .map_err(|e| e.to_string())?
                .try_into()
                .unwrap(),
        );
    }
    // Canonical RingSwitchProof has no counts: 256 fields, lp triples,
    // final field. Its exact size is fixed by the public bit-table geometry.
    let len = 256 * 32 + (log_bits - 8) * 96 + 32;
    let bytes = sr.take(len).map_err(|e| e.to_string())?;
    let rs = RingSwitchProof::from_bytes(bytes).ok_or("total PCS: ring decode")?;
    Ok(BitTableReduction {
        batch: BatchOutput {
            r_G,
            v_G,
            round_msgs,
        },
        rs,
    })
}

/// cm_G remains the first 32 bytes, so C3 can bind it before all challenges.
/// The following version marker distinguishes the new joint format. No legacy
/// independent Ligerito opening is present in any of the three reductions.
pub fn to_bytes(
    p: &TotalPcsProof,
    a_rom: u32,
    log_t: u32,
    extra: &[(u32, usize)],
    rom_n: u32,
    ram_n: u32,
) -> Result<Vec<u8>, String> {
    let ss = shapes(a_rom, log_t, extra, rom_n, ram_n)?;
    let mut b = p.witness.cm_g.to_vec();
    b.extend_from_slice(SECTION_VERSION);
    write_reduction(
        &mut b,
        &p.witness.batch,
        &p.witness.rs,
        ss[0].point.len() + PACK_VARS,
    )?;
    write_reduction(&mut b, &p.rom.batch, &p.rom.rs, rom_n as usize + PACK_VARS)?;
    write_reduction(
        &mut b,
        &p.ram0.batch,
        &p.ram0.rs,
        ram_n as usize + PACK_VARS,
    )?;
    let e = p
        .evaluation
        .to_bytes(&ss)
        .ok_or("total PCS: joint encode")?;
    b.extend_from_slice(&e);
    Ok(b)
}

pub fn from_bytes(
    bytes: &[u8],
    a_rom: u32,
    log_t: u32,
    extra: &[(u32, usize)],
    rom_n: u32,
    ram_n: u32,
) -> Result<TotalPcsProof, String> {
    let ss = shapes(a_rom, log_t, extra, rom_n, ram_n)?;
    let mut sr = SectionReader::new(bytes);
    let cm_g = sr.take(32).map_err(|e| e.to_string())?.try_into().unwrap();
    if sr.take(8).map_err(|e| e.to_string())? != SECTION_VERSION {
        return Err("total PCS: section version".into());
    }
    let w = read_reduction(&mut sr, ss[0].point.len() + PACK_VARS)?;
    let rom = read_reduction(&mut sr, rom_n as usize + PACK_VARS)?;
    let ram0 = read_reduction(&mut sr, ram_n as usize + PACK_VARS)?;
    let tail = &sr.buf[sr.pos..];
    let evaluation = TotalProof::from_bytes(tail, &ss).ok_or("total PCS: joint decode")?;
    Ok(TotalPcsProof {
        witness: WitnessReduction {
            cm_g,
            batch: w.batch,
            rs: w.rs,
        },
        rom,
        ram0,
        evaluation,
    })
}

#[cfg(test)]
mod tests;
