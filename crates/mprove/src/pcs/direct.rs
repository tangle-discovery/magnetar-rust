//! Direct witness commitment with verifier-owned full-registry identities.
//!
//! This seam is for the C3 consumer integrator. Virtual evaluations must first
//! be discharged by their owners; this module checks only the resulting direct
//! evaluations. No virtual segment is committed here. In particular A1's
//! EXACT_COMPONENT selectors always name the ORIGINAL full seg_subcubes list,
//! and are translated by a public map before the shared Mosaic reduction.

use super::*;
use marith::layout::{Layout, SegId};
use mpcs::evalarg::total::{ProverInput, Statement};

/// These six segments are direct in the witness registry. The exhaustive match
/// intentionally refuses a future segment until its commitment policy is set.
pub fn is_direct(id: SegId) -> Result<bool, String> {
    use SegId::*;
    match id {
        Alu | Flags | StoreCopy | LowBits | Tape | IncState => Ok(true),
        Pc | Fetch | Rs1v | Rs2v | Rdv | RamR | RamWa | RamWv | ShiftOut | StateIn | StateOut => {
            Ok(false)
        }
        _ => Err("direct PCS: unknown segment commitment policy".into()),
    }
}

/// Constructed from program/trace geometry and the verifier's auxiliary list.
/// There is no constructor taking a prover-selected map or component list.
#[derive(Clone)]
pub struct Geometry {
    log_t: u32,
    selected: Vec<usize>,
    full_to_direct: Vec<Option<usize>>,
    layout: MosaicLayout,
    codes: Vec<u32>,
}

impl Geometry {
    pub fn new(a_rom: u32, log_t: u32, extra: &[(u32, usize)]) -> Result<Self, String> {
        if !(1..=30).contains(&a_rom) || log_t > 24 {
            return Err("direct PCS: machine/trace geometry".into());
        }
        let full = Layout::new(a_rom, 30, log_t).seg_subcubes();
        let mut selected = Vec::new();
        let mut full_to_direct = vec![None; full.len()];
        let mut lens = Vec::new();
        let mut codes = Vec::new();
        for (i, cube) in full.iter().enumerate() {
            let id = cube
                .id
                .ok_or("direct PCS: padding in real subcube registry")?;
            if is_direct(id)? {
                full_to_direct[i] = Some(selected.len());
                selected.push(i);
                lens.push(log_t as usize + cube.log_len as usize);
                codes.push(id.code());
            }
        }
        for &(code, len) in extra {
            if code < 100
                || code & crate::ecall_a1::EXACT_COMPONENT != 0
                || codes.contains(&code)
                || len < 1
                || len > 43
            {
                return Err("direct PCS: auxiliary identity/dimension".into());
            }
            codes.push(code);
            lens.push(len);
        }
        // The canonical packed PCS supports 6..=36 variables after packing.
        let mut l = lens.iter().copied().max().unwrap().max(PACK_VARS + 6);
        let layout = loop {
            if l > PACK_VARS + mpcs::params::MAX_LOG_LEN as usize {
                return Err("direct PCS: packed layout outside canonical envelope".into());
            }
            match MosaicLayout::with_log_len(&lens, l) {
                Ok(layout) => break layout,
                Err(_) => l += 1,
            }
        };
        Ok(Self {
            log_t,
            selected,
            full_to_direct,
            layout,
            codes,
        })
    }

    pub fn layout(&self) -> &MosaicLayout {
        &self.layout
    }
    pub fn codes(&self) -> &[u32] {
        &self.codes
    }
    pub fn full_to_direct(&self, full_index: usize) -> Option<usize> {
        self.full_to_direct.get(full_index).copied().flatten()
    }
    pub fn params(&self) -> LigeritoParams {
        params_for_log_len((self.layout.l() - PACK_VARS) as u32)
    }

    fn shapes(&self, rom_n: u32, ram_n: u32) -> Result<Vec<Statement>, String> {
        if !(6..=mpcs::params::MAX_LOG_LEN).contains(&rom_n)
            || !(6..=mpcs::params::MAX_LOG_LEN).contains(&ram_n)
        {
            return Err("direct PCS: static table parameters".into());
        }
        Ok([
            self.params(),
            params_for_log_len_lagrange(rom_n),
            params_for_log_len_lagrange(ram_n),
        ]
        .into_iter()
        .enumerate()
        .map(|(label, params)| Statement {
            label: label as u32,
            root: [0; 32],
            point: vec![F256::ZERO; (params.dims[0].0 + params.dims[0].1) as usize],
            value: F256::ZERO,
            params,
        })
        .collect())
    }

    /// The actual direct-witness plus ROM/RAM0 top levels and shared terminal.
    /// Conditional row-query budget only; extraction/compiler remain separate.
    pub fn check_query_budget(&self, rom_n: u32, ram_n: u32) -> Result<usize, String> {
        total::check_query_budget_for_shapes(&self.shapes(rom_n, ram_n)?)
    }

    pub fn terminal_parameters(&self, rom_n: u32, ram_n: u32) -> Result<LigeritoParams, String> {
        mpcs::evalarg::total::terminal_params(&self.shapes(rom_n, ram_n)?)
    }

    fn check_vs(&self, vs: &[mpoly::VirtualClaim]) -> Result<(), String> {
        if vs.len() != self.selected.len() {
            return Err("direct PCS: incomplete direct VS subcube list".into());
        }
        for (i, c) in vs.iter().enumerate() {
            if c.poly != PolyId::Segment(self.codes[i]) || c.point.len() != self.layout.log_len(i) {
                return Err("direct PCS: direct VS order/identity/dimension".into());
            }
        }
        Ok(())
    }

    /// Convert caller-owned source identities exactly once. Ordinary codes
    /// must have one matching cube; repeated Alu widths require exact indices.
    pub fn route_stages(
        &self,
        stages: &[(u32, Vec<F256>, F256)],
    ) -> Result<Vec<(u32, Vec<F256>, F256)>, String> {
        let mut out = Vec::with_capacity(stages.len());
        for (code, point, value) in stages {
            let index = if code & crate::ecall_a1::EXACT_COMPONENT != 0 {
                let full = (code & !crate::ecall_a1::EXACT_COMPONENT) as usize;
                self.full_to_direct(full)
                    .ok_or("direct PCS: exact selector is virtual or outside full registry")?
            } else {
                let mut matches = self
                    .codes
                    .iter()
                    .enumerate()
                    .filter(|(i, c)| **c == *code && self.layout.log_len(*i) == point.len());
                let first = matches
                    .next()
                    .ok_or("direct PCS: stage source is absent or has wrong dimension")?
                    .0;
                if matches.next().is_some() {
                    return Err(
                        "direct PCS: ambiguous stage source requires exact full index".into(),
                    );
                }
                first
            };
            if self.layout.log_len(index) != point.len() {
                return Err("direct PCS: exact source dimension mismatch".into());
            }
            out.push((
                crate::ecall_a1::EXACT_COMPONENT | index as u32,
                point.clone(),
                *value,
            ));
        }
        Ok(out)
    }
}

pub struct Prepared {
    pcs: PreparedPcs,
    geometry: Geometry,
}

impl Prepared {
    pub fn commitment(&self) -> [u8; 32] {
        self.pcs.cm_g
    }
    pub fn geometry(&self) -> &Geometry {
        &self.geometry
    }
}

/// Challenge-free: no transcript, claims or routing map can affect preparation.
pub fn prepare(
    w: &mspartan::WitnessBits,
    a_rom: u32,
    log_t: u32,
    extra: Vec<(u32, ExtraTab)>,
) -> Result<Prepared, String> {
    let lens: Vec<_> = extra
        .iter()
        .map(|(code, tab)| (*code, tab.log_len()))
        .collect();
    let geometry = Geometry::new(a_rom, log_t, &lens)?;
    let (g, codes) =
        build_g_selected(w, a_rom, log_t, extra, &geometry.layout, &geometry.selected)?;
    if codes != geometry.codes {
        return Err("direct PCS: source registry mismatch".into());
    }
    let params = geometry.params();
    let (cm_g, matrix) = mpcs::commit::commit(&g, &params);
    let pcs = PreparedPcs {
        cm_g,
        g,
        matrix,
        ml: geometry.layout.clone(),
        codes,
        comp_lens: (0..geometry.layout.n_components())
            .map(|i| geometry.layout.log_len(i))
            .collect(),
        params,
        log_t,
    };
    Ok(Prepared { pcs, geometry })
}

/// Outputs a residual input for the ONE total evaluation argument. The caller
/// must already have bound commitment() before any consumer challenge.
pub fn reduce(
    prepared: Prepared,
    vs: &[mpoly::VirtualClaim],
    stages: &[(u32, Vec<F256>, F256)],
    tr: &mut Transcript,
) -> Result<(total::WitnessReduction, ProverInput), String> {
    prepared.geometry.check_vs(vs)?;
    let stages = prepared.geometry.route_stages(stages)?;
    reduce_prepared_pcs(prepared.pcs, vs, &stages, tr)
}

/// Rebuild Geometry from verifier-owned a_rom/log_t/auxiliary dimensions.
/// Verify this residual together with ROM/RAM0 using mpcs::evalarg::total.
pub fn verify_reduction(
    geometry: &Geometry,
    vs: &[mpoly::VirtualClaim],
    stages: &[(u32, Vec<F256>, F256)],
    proof: &total::WitnessReduction,
    tr: &mut Transcript,
) -> Result<Statement, String> {
    geometry.check_vs(vs)?;
    let stages = geometry.route_stages(stages)?;
    verify_witness_reduction_in_layout(
        geometry.layout.clone(),
        geometry.codes.clone(),
        geometry.log_t,
        vs,
        &stages,
        &proof.cm_g,
        &proof.batch,
        &proof.rs,
        tr,
    )
}

/// Direct witness and existing preprocessed ROM/RAM0 reductions feed the same
/// joint evaluation engine. No independent terminal PCS proofs are introduced.
pub fn open_total(
    prepared: Prepared,
    vs: &[mpoly::VirtualClaim],
    stages: &[(u32, Vec<F256>, F256)],
    rom: total::ProgramTable<'_>,
    ram0: total::ProgramTable<'_>,
    tr: &mut Transcript,
) -> Result<total::TotalPcsProof, String> {
    prepared
        .geometry
        .check_query_budget(rom.params_log_len, ram0.params_log_len)?;
    let (witness, wi) = reduce(prepared, vs, stages, tr)?;
    let (rom, ri) = total::reduce_program_table(total::ROM, rom, tr)?;
    let (ram0, ai) = total::reduce_program_table(total::RAM0, ram0, tr)?;
    let evaluation = mpcs::evalarg::total::open(vec![wi, ri, ai], tr)?;
    Ok(total::TotalPcsProof {
        witness,
        rom,
        ram0,
        evaluation,
    })
}

pub fn verify_total(
    geometry: &Geometry,
    vs: &[mpoly::VirtualClaim],
    stages: &[(u32, Vec<F256>, F256)],
    rom: total::ProgramClaims<'_>,
    ram0: total::ProgramClaims<'_>,
    proof: &total::TotalPcsProof,
    tr: &mut Transcript,
) -> Result<(), String> {
    geometry.check_query_budget(rom.params_log_len, ram0.params_log_len)?;
    let wi = verify_reduction(geometry, vs, stages, &proof.witness, tr)?;
    let ri = total::verify_program_table(total::ROM, rom, &proof.rom, tr)?;
    let ai = total::verify_program_table(total::RAM0, ram0, &proof.ram0, tr)?;
    if !mpcs::evalarg::total::verify(&[wi, ri, ai], &proof.evaluation, tr) {
        return Err("direct PCS: joint evaluation rejected".into());
    }
    Ok(())
}

const VERSION: &[u8; 8] = b"MPC3D001";

/// Distinct version; a full-registry proof cannot be decoded as a direct proof.
/// Root's C3 mode must choose the expected version and public geometry.
pub fn to_bytes(
    proof: &total::TotalPcsProof,
    geometry: &Geometry,
    rom_n: u32,
    ram_n: u32,
) -> Result<Vec<u8>, String> {
    total::encode_with_shapes(proof, &geometry.shapes(rom_n, ram_n)?, VERSION)
}

pub fn from_bytes(
    bytes: &[u8],
    geometry: &Geometry,
    rom_n: u32,
    ram_n: u32,
) -> Result<total::TotalPcsProof, String> {
    total::decode_with_shapes(bytes, &geometry.shapes(rom_n, ram_n)?, VERSION)
}

#[cfg(test)]
mod tests;
