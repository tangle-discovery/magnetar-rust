//! Isolated C3 static-consumer seam. No production call site is activated here.
//!
//! The verifier derives a fixed ROM/RAM0 plan from its VK and trace geometry.
//! Fully revealed codewords are checked once before challenges, then every later
//! claim is evaluated exactly from immutable prepared data. Partial static
//! oracles remain in the ONE joint evaluation argument with G. All disclosures,
//! retained parameters and the complete ordered late inventory are bound.

use super::{geometry, open, prepare, DirectStaticOpening, PreparedDirectOracle};
use crate::wire::Vk;
use mfield::{tower256::F256, K};
use mhash::{dom, Transcript};
use std::borrow::Cow;
use mpcs::{
    commit::LigeritoParams,
    evalarg::total::{self, ProverInput, Statement},
    params::{params_for_log_len, params_for_log_len_lagrange, MAX_LOG_LEN},
};

pub const ROM: u32 = 1;
pub const RAM0: u32 = 2;
pub const C3_DOMAIN: &str = "magnetar-m3-c3-prepared-static-totalpcs-v1-a1full64-v1";
const DISCLOSURE_MAGIC: &[u8; 8] = b"MSTCS001";
const PREFIX: &[u8] = b"C3-STATIC-PREPARED-PREFIX-v1";
const CLAIMS: &[u8] = b"C3-STATIC-COMPLETE-CONSUMERS-v1";

#[derive(Clone, Debug)]
struct Spec {
    label: u32,
    log: u32,
    root: [u8; 32],
    direct: bool,
}

#[derive(Clone, Debug)]
pub struct StaticPlan {
    witness_log: u32,
    specs: [Spec; 2],
}

impl StaticPlan {
    /// The only production constructor: modes and packed lengths come from the
    /// key and deterministic C3 layout, never proof-selected flags or labels.
    pub fn from_vk(vk: &Vk, log_t: u32, output_len: usize) -> Result<Self, String> {
        vk.check_c3()?;
        if vk.flags != 1 || log_t > 24 || output_len > 1 << 20 {
            return Err("static plan: unsupported C3 statement".into());
        }
        let log_l2 = output_len.max(1).next_power_of_two().trailing_zeros();
        let extra = crate::c3::stage_extra_lens(log_t, log_l2, vk.log_rows_rom);
        let (_, _, l) = crate::pcs::mosaic_layout_for(vk.log_rows_rom, log_t, &extra)?;
        let witness_log = l.checked_sub(7).ok_or("static plan: witness geometry")? as u32;
        let rom_log =
            (vk.log_rows_rom + vk.cols_rom.next_power_of_two().trailing_zeros()).max(13) - 7;
        Self::new(
            witness_log,
            [
                (ROM, rom_log, vk.cm_rom),
                (RAM0, vk.log_words_ram - 1, vk.cm_ram0),
            ],
        )
    }

    fn new(witness_log: u32, statics: [(u32, u32, [u8; 32]); 2]) -> Result<Self, String> {
        if !(6..=MAX_LOG_LEN).contains(&witness_log)
            || statics[0].0 != ROM
            || statics[1].0 != RAM0
            || statics
                .iter()
                .any(|(_, n, _)| !(6..=MAX_LOG_LEN).contains(n))
        {
            return Err("static plan: noncanonical ordered geometry".into());
        }
        let specs = statics.map(|(label, log, root)| Spec {
            label,
            log,
            root,
            direct: geometry(log).is_some(),
        });
        let plan = Self { witness_log, specs };
        // Reuse the shared canonical terminal geometry for the FILTERED list.
        total::terminal_params(&plan.shapes([0; 32]))?;
        Ok(plan)
    }

    pub fn is_direct(&self, label: u32) -> Result<bool, String> {
        self.specs
            .iter()
            .find(|s| s.label == label)
            .map(|s| s.direct)
            .ok_or_else(|| "static plan: unknown label".into())
    }

    pub fn shapes(&self, cm_g: [u8; 32]) -> Vec<Statement> {
        let mut out = vec![shape(0, self.witness_log, cm_g, false)];
        out.extend(
            self.specs
                .iter()
                .filter(|s| !s.direct)
                .map(|s| shape(s.label, s.log, s.root, true)),
        );
        out
    }

    pub fn terminal_parameters(&self) -> Result<LigeritoParams, String> {
        total::terminal_params(&self.shapes([0; 32]))
    }

    /// This is conditional query accounting only; the root owns the full error
    /// union and activation gate. No query, rate or challenge support changes.
    pub fn partial_levels(&self) -> Result<usize, String> {
        let mut levels = mpcs::params::partial_levels(&self.terminal_parameters()?);
        for s in self.shapes([0; 32]) {
            if s.params.queries < 1usize << (s.params.dims[0].0 + s.params.log_inv_rate) {
                levels += 1;
            }
        }
        Ok(levels)
    }

    pub fn disclosure_len(&self) -> Result<usize, String> {
        self.specs
            .iter()
            .filter(|s| s.direct)
            .try_fold(12usize, |n, s| {
                let (_, rows, width) = geometry(s.log)?;
                n.checked_add(16)?.checked_add(rows.checked_mul(width)?)
            })
            .ok_or_else(|| "static disclosure: length overflow".into())
    }

    /// Prover convenience. Every full codeword is still carried in the wire.
    /// Validation below checks these tables against the verifier-derived roots.
    pub fn disclose(&self, tables: [&[K]; 2]) -> Result<Vec<u8>, String> {
        let mut wire = DISCLOSURE_MAGIC.to_vec();
        let mask = self
            .specs
            .iter()
            .enumerate()
            .fold(0u32, |m, (i, s)| m | ((s.direct as u32) << i));
        wire.extend_from_slice(&mask.to_le_bytes());
        for (s, table) in self.specs.iter().zip(tables) {
            if !s.direct {
                continue;
            }
            wire.extend_from_slice(&s.label.to_le_bytes());
            wire.extend_from_slice(&s.log.to_le_bytes());
            wire.extend_from_slice(
                &open(table, s.log)
                    .ok_or("static disclosure: table shape")?
                    .to_bytes(s.log)
                    .ok_or("static disclosure: encoding")?,
            );
        }
        Ok(wire)
    }

    /// Verify the complete full-codeword disclosures ONCE, before any challenge.
    /// Counts and lengths are fixed by the plan before slicing or allocation.
    pub fn prepare(self, wire: &[u8]) -> Result<PreparedStatics, String> {
        let expected_mask = self
            .specs
            .iter()
            .enumerate()
            .fold(0u32, |m, (i, s)| m | ((s.direct as u32) << i));
        let expected_len = self.disclosure_len()?;
        if wire.len() != expected_len || wire.get(..8) != Some(DISCLOSURE_MAGIC.as_slice()) {
            return Err("static disclosure: exact framing".into());
        }
        if u32::from_le_bytes(wire[8..12].try_into().unwrap()) != expected_mask {
            return Err("static disclosure: mode differs from VK geometry".into());
        }
        let mut pos = 12;
        let mut oracles: [Option<PreparedDirectOracle>; 2] = [None, None];
        for (i, s) in self.specs.iter().enumerate() {
            if !s.direct {
                continue;
            }
            let label = u32::from_le_bytes(wire[pos..pos + 4].try_into().unwrap());
            let log = u32::from_le_bytes(wire[pos + 4..pos + 8].try_into().unwrap());
            pos += 8;
            if label != s.label || log != s.log {
                return Err("static disclosure: order/shape".into());
            }
            let (_, rows, width) = geometry(s.log).unwrap();
            let end = pos + 8 + rows * width;
            let opening = DirectStaticOpening::from_bytes(&wire[pos..end], s.log)
                .ok_or("static disclosure: codeword codec")?;
            oracles[i] = Some(
                prepare(&s.root, s.log, &opening)
                    .ok_or("static disclosure: codeword/root rejected")?,
            );
            pos = end;
        }
        if pos != wire.len() {
            return Err("static disclosure: trailing data".into());
        }
        Ok(PreparedStatics {
            plan: self,
            wire: wire.to_vec(),
            oracles,
        })
    }
}

fn shape(label: u32, n: u32, root: [u8; 32], lagrange: bool) -> Statement {
    Statement {
        label,
        params: if lagrange {
            params_for_log_len_lagrange(n)
        } else {
            params_for_log_len(n)
        },
        root,
        point: vec![F256::ZERO; n as usize],
        value: F256::ZERO,
    }
}

fn absorb_params(tr: &mut Transcript, p: &LigeritoParams) {
    tr.absorb_u32(dom::PROOF_INIT, p.queries as u32);
    tr.absorb_u32(dom::PROOF_INIT, p.log_inv_rate);
    tr.absorb_u32(
        dom::PROOF_INIT,
        if matches!(p.basis, mpcs::rs::PcsBasis::Lagrange) {
            1
        } else {
            0
        },
    );
    tr.absorb_u32(dom::PROOF_INIT, p.dims.len() as u32);
    for &(mu, nu) in &p.dims {
        tr.absorb_u32(dom::PROOF_INIT, mu);
        tr.absorb_u32(dom::PROOF_INIT, nu);
    }
}

pub struct PreparedStatics {
    plan: StaticPlan,
    wire: Vec<u8>,
    oracles: [Option<PreparedDirectOracle>; 2],
}

impl PreparedStatics {
    pub fn disclosure_bytes(&self) -> &[u8] {
        &self.wire
    }

    /// Call after binding the complete C3 public statement and before its first
    /// challenge, on EVERY prover/verifier/VS-replay transcript. The parent C3
    /// patch owns that call order and uses C3_DOMAIN. No claim is known yet.
    pub fn bind_prefix(
        &self,
        tr: &mut Transcript,
        cm_g: [u8; 32],
    ) -> Result<BoundStatics<'_>, String> {
        tr.absorb_bytes(dom::PROOF_INIT, PREFIX);
        tr.absorb_bytes(dom::PROOF_INIT, C3_DOMAIN.as_bytes());
        tr.absorb_u32(dom::PROOF_INIT, self.plan.witness_log);
        for s in &self.plan.specs {
            tr.absorb_u32(dom::PROOF_INIT, s.label);
            tr.absorb_u32(dom::PROOF_INIT, s.log);
            tr.absorb_u32(dom::PROOF_INIT, s.direct as u32);
            tr.absorb_bytes(dom::PROOF_INIT, &s.root);
            absorb_params(tr, &params_for_log_len_lagrange(s.log));
        }
        let retained = self.plan.shapes(cm_g);
        tr.absorb_u32(dom::PROOF_INIT, retained.len() as u32);
        for s in &retained {
            tr.absorb_u32(dom::PROOF_INIT, s.label);
            tr.absorb_bytes(dom::PROOF_INIT, &s.root);
            absorb_params(tr, &s.params);
        }
        absorb_params(tr, &self.plan.terminal_parameters()?);
        tr.absorb_bytes(dom::PROOF_INIT, &self.wire);
        Ok(BoundStatics {
            prepared: self,
            cm_g,
        })
    }
}

pub struct BoundStatics<'p> {
    prepared: &'p PreparedStatics,
    cm_g: [u8; 32],
}

/// Only the verifier's complete canonical stage outputs belong here. This is
/// not decoded from a proof-supplied list. Binding this list catches omission or
/// reordering between the two parties when the remaining joint proof is checked.
pub struct VerifierClaims<'a> {
    ordered: [Cow<'a, [(Vec<F256>, F256)]>; 2],
}

impl<'a> VerifierClaims<'a> {
    pub fn new(rom: &'a [(Vec<F256>, F256)], ram0: &'a [(Vec<F256>, F256)]) -> Self {
        let ordered = [Cow::Borrowed(rom), Cow::Borrowed(ram0)];
        #[cfg(test)]
        let ordered = native_tests::probe(rom, ram0)
            .map(|lists| lists.map(Cow::Owned))
            .unwrap_or(ordered);
        Self {
            ordered,
        }
    }
}

pub struct DischargedStatics<'a> {
    plan: StaticPlan,
    cm_g: [u8; 32],
    claims: VerifierClaims<'a>,
}

impl BoundStatics<'_> {
    /// Bind every ordered claim, exactly check all direct claims, and retain
    /// partial claims. This consumes the bound token and never re-encodes data.
    /// Immutable preparation can also bind a VS replay without another encode.
    pub fn discharge_all<'a>(
        self,
        claims: VerifierClaims<'a>,
        tr: &mut Transcript,
    ) -> Result<DischargedStatics<'a>, String> {
        if std::env::var("MAGNETAR_STATIC_INVENTORY").as_deref() == Ok("1") {
            let hex = |bytes: &[u8]| bytes.iter().map(|x| format!("{x:02x}")).collect::<String>();
            for (spec, list) in self.prepared.plan.specs.iter().zip(&claims.ordered) {
                for (index, (point, value)) in list.iter().enumerate() {
                    let bytes: Vec<u8> = point.iter().flat_map(|x| x.canonical_bytes()).collect();
                    eprintln!("STATIC_CLAIM label={} index={} vars={} point={} value={}",
                        spec.label, index, point.len(), hex(&bytes), hex(&value.canonical_bytes()));
                }
            }
        }
        for (i, s) in self.prepared.plan.specs.iter().enumerate() {
            let list = &claims.ordered[i];
            if list.is_empty()
                || list.len() > u32::MAX as usize
                || list.iter().any(|(p, _)| p.len() > s.log as usize + 7)
            {
                return Err("static consumers: empty/oversized complete inventory".into());
            }
            if let Some(oracle) = &self.prepared.oracles[i] {
                if !oracle.verify_claims(list) {
                    return Err("static consumers: exact direct claim rejected".into());
                }
            }
        }
        tr.absorb_bytes(dom::PCS, CLAIMS);
        for (s, list) in self.prepared.plan.specs.iter().zip(&claims.ordered) {
            tr.absorb_u32(dom::PCS, s.label);
            tr.absorb_u32(dom::PCS, list.len() as u32);
            for (index, (point, value)) in list.iter().enumerate() {
                tr.absorb_u32(dom::PCS, index as u32);
                tr.absorb_u32(dom::PCS, point.len() as u32);
                for x in point {
                    tr.absorb_field256(dom::PCS, *x);
                }
                tr.absorb_field256(dom::PCS, *value);
            }
        }
        Ok(DischargedStatics {
            plan: self.prepared.plan.clone(),
            cm_g: self.cm_g,
            claims,
        })
    }
}

impl<'a> DischargedStatics<'a> {
    pub fn partial_claims(
        &self,
        label: u32,
    ) -> Result<Option<crate::pcs::total::ProgramClaims<'_>>, String> {
        let (i, s) = self
            .plan
            .specs
            .iter()
            .enumerate()
            .find(|(_, s)| s.label == label)
            .ok_or("static consumers: unknown label")?;
        Ok((!s.direct).then_some(crate::pcs::total::ProgramClaims {
            claims: &self.claims.ordered[i],
            params_log_len: s.log,
            root: s.root,
        }))
    }

    fn validate(
        &self,
        witness: &Statement,
        partial: [Option<&Statement>; 2],
    ) -> Result<(), String> {
        let expected = self.plan.shapes(self.cm_g);
        let same = |actual: &Statement, wanted: &Statement| {
            actual.label == wanted.label
                && actual.root == wanted.root
                && actual.params.dims == wanted.params.dims
                && actual.params.queries == wanted.params.queries
                && actual.params.log_inv_rate == wanted.params.log_inv_rate
                && matches!(
                    (actual.params.basis, wanted.params.basis),
                    (mpcs::rs::PcsBasis::Tensor, mpcs::rs::PcsBasis::Tensor)
                        | (mpcs::rs::PcsBasis::Lagrange, mpcs::rs::PcsBasis::Lagrange)
                )
                && actual.point.len() == wanted.point.len()
        };
        if !same(witness, &expected[0]) {
            return Err("static consumers: witness statement mismatch".into());
        }
        for (i, s) in self.plan.specs.iter().enumerate() {
            match (s.direct, partial[i]) {
                (true, None) => (),
                (false, Some(actual)) if same(actual, &shape(s.label, s.log, s.root, true)) => (),
                _ => return Err("static consumers: omitted/extra/mismatched partial oracle".into()),
            }
        }
        Ok(())
    }

    /// Every retained static reduction comes from the existing core lower seam.
    /// Explicit slots make omitting a partial oracle or retaining a direct one
    /// an error. The caller invokes joint::open exactly once on this vector.
    pub fn join_inputs(
        &self,
        witness: ProverInput,
        partial: [Option<ProverInput>; 2],
    ) -> Result<Vec<ProverInput>, String> {
        self.validate(
            &witness.statement,
            [
                partial[0].as_ref().map(|p| &p.statement),
                partial[1].as_ref().map(|p| &p.statement),
            ],
        )?;
        let mut out = vec![witness];
        out.extend(partial.into_iter().flatten());
        Ok(out)
    }

    pub fn join_statements(
        &self,
        witness: Statement,
        partial: [Option<Statement>; 2],
    ) -> Result<Vec<Statement>, String> {
        self.validate(&witness, [partial[0].as_ref(), partial[1].as_ref()])?;
        let mut out = vec![witness];
        out.extend(partial.into_iter().flatten());
        Ok(out)
    }
}

#[cfg(test)]
#[path = "static_consumer_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "static_native_tests.rs"]
mod native_tests;
