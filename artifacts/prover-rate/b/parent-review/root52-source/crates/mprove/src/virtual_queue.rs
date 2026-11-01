//! Deterministic discharge of virtual evaluations into located terminal claims.
//! This module never commits/opens a polynomial. The caller binds direct-only
//! geometry and cmG before VS, then authenticates every returned terminal with
//! the canonical PCS (including ROM/RAM0 against their preprocessing keys).
use crate::{memstages as ms, memwire256 as tw, memwire_stages256 as sh};
use crate::{virtual_discharge as vd, virtual_pullback as vp};
use marith::layout::{Layout, SegId};
use mhash::{dom, Transcript};
use mpoly::{PolyId, VirtualClaim};
use std::collections::VecDeque;

const MAX_STEPS: usize = 32768;
const MAX_STEP_BYTES: usize = 1 << 20;
const MAX_BYTES: usize = 256 << 20;

pub struct Parameters<'a> {
    pub layout: &'a Layout,
    pub entry: u32,
    pub log_words: usize,
}
impl Parameters<'_> {
    fn twist(&self, regs: bool) -> tw::TwistStageParams {
        tw::TwistStageParams {
            a: if regs { 6 } else { 27 }, d: if regs { 2 } else { 3 },
            n: self.layout.log_t as usize, p: if regs { 2 } else { 1 },
            log_words: if regs { 0 } else { self.log_words }, regs,
            inc_code: if regs { tw::AUX_INC_REGS } else { tw::AUX_INC_RAM },
            prior_row_low: false,
        }
    }
    fn check(&self) -> Result<(), String> {
        if self.layout.log_t > 24 || !(1..=24).contains(&self.layout.a_rom)
            || self.layout.a_ram != 30 || self.log_words > 27
            || self.entry as u64 >= 1u64 << self.layout.a_rom {
            return Err("virtual queue public parameters".into());
        }
        Ok(())
    }
}

/// Deterministic, challenge-free source data already used by C3. The queue's
/// verifier receives none of it. Aux tables must be the same ones in early G.
pub struct Sources<'a> {
    pub witness: &'a mspartan::WitnessBits,
    pub regs: &'a mmem::twist::TwistTrace,
    pub ram: &'a mmem::twist::TwistTrace,
    pub ram_words: &'a [u64],
    pub fetch_addresses: &'a [usize],
    pub fetch_support: &'a [u64],
    pub rom: &'a [u8],
    pub inc_state: &'a [u8],
    pub write_address_components: &'a [msumcheck::BitTab],
    pub shift_source: &'a [u64],
    pub shift_output: &'a [u64],
    pub shift_lanes: &'a [(u16, u16)],
}

#[derive(Clone)]
pub struct Step {
    pub segment: u32,
    /// primary proof, then one CPU-address-link proof per Twist sequence.
    pub parts: Vec<Vec<u8>>,
}
#[derive(Clone)]
pub struct QueueProof {
    pub shout_exact_one: Vec<u8>,
    pub steps: Vec<Step>,
}
pub struct Discharged {
    pub terminal: Vec<vd::LocatedClaim>,
    pub steps: usize,
    /// Public-coin sumcheck accounting is separate from PCS/NI obligations.
    pub address_links: usize,
}

/// Attach a location only when unique. Ambiguous direct callers must carry
/// their public source location explicitly, as partition_vs_claims does.
pub fn locate_component(layout: &Layout, claim: VirtualClaim) -> Result<vd::LocatedClaim, String> {
    let location = if let PolyId::Segment(code) = claim.poly {
        let matches: Vec<_> = layout.seg_subcubes().into_iter().filter(|s| {
            s.id.map(SegId::code) == Some(code)
                && claim.point.len() == layout.log_t as usize + s.log_len as usize
        }).collect();
        if matches.len() != 1 { return Err("component requires exact public source location".into()); }
        Some(vd::WitnessLocation { start: matches[0].start, log_columns: matches[0].log_len })
    } else { None };
    Ok(vd::LocatedClaim { claim, witness_subcube: location })
}

pub fn inputs_from_vs(layout: &Layout, claims: &[VirtualClaim]) -> Result<Vec<vd::LocatedClaim>, String> {
    let (mut direct, virtual_) = vd::partition_vs_claims(layout, claims)?;
    for c in virtual_ {
        let mut point = c.point[layout.log_t as usize..].to_vec();
        point.extend_from_slice(&c.point[..layout.log_t as usize]);
        direct.push(locate_component(layout, VirtualClaim { point, ..c })?);
    }
    Ok(direct)
}

fn prefix(tr: &mut Transcript, p: &Parameters<'_>) -> Result<(), String> {
    p.check()?;
    tr.absorb_bytes(dom::VSO, b"Magnetar/uncommitted-virtual-queue/v1");
    for x in [p.layout.a_rom, p.layout.a_ram, p.layout.log_t, p.entry, p.log_words as u32] {
        tr.absorb_u32(dom::VSO, x);
    }
    Ok(())
}

fn id(c: &VirtualClaim) -> Result<SegId, String> {
    match c.poly {
        PolyId::Segment(code) => SegId::from_code(code).ok_or("unknown virtual queue segment".into()),
        _ => Err("virtual queue expected segment".into()),
    }
}
fn is_virtual(c: &VirtualClaim) -> Result<bool, String> {
    if let PolyId::Segment(_) = c.poly { Ok(!vd::is_direct_segment(id(c)?)) } else { Ok(false) }
}
fn primary<'a>(step: &'a Step, count: usize) -> Result<&'a [u8], String> {
    if step.parts.len() != count { return Err("virtual queue proof part count".into()); }
    Ok(&step.parts[0])
}
fn lift(layout: &Layout, claims: Vec<VirtualClaim>) -> Result<Vec<vd::LocatedClaim>, String> {
    claims.into_iter().map(|c| locate_component(layout, c)).collect()
}

/// Verify one incoming request and derive ALL obligations from the verifier's
/// own reduction. Proof bytes cannot choose their consumer, point or inventory.
fn verify_step(tr: &mut Transcript, p: &Parameters<'_>, c: &VirtualClaim, step: &Step)
    -> Result<(Vec<vd::LocatedClaim>, usize), String> {
    let seg = id(c)?;
    if step.segment != seg.code() { return Err("virtual queue consumer substitution".into()); }
    let vs = vd::component_to_vs(c, p.layout.log_t as usize)?;
    let mut links = 0;
    let out = match seg {
        SegId::Rs1v | SegId::Rs2v | SegId::Rdv | SegId::RamR | SegId::RamWv => {
            let regs = matches!(seg, SegId::Rs1v | SegId::Rs2v | SegId::Rdv);
            let params = p.twist(regs);
            let pf = tw::twist_stage_from_bytes(primary(step, params.p + 2)?)?;
            let residual = vd::verify_twist_values(tr, &params, &[vs], &pf)?;
            let mut out = lift(p.layout, residual.pcs)?;
            out.extend(lift(p.layout, residual.ram0)?);
            if residual.addresses.len() != params.p + 1 { return Err("missing CPU address obligations".into()); }
            for (i, addr) in residual.addresses.iter().enumerate() {
                let sc = bounded_sc(&step.parts[i + 1])?;
                out.extend(vp::verify_twist_address_link(tr, p.layout, &params, addr, &sc)?);
                links += 1;
            }
            out
        }
        SegId::ShiftOut => {
            let pf = sh::shift_stage_from_bytes(primary(step, 1)?)?;
            lift(p.layout, vd::verify_shift_output(tr, p.layout, &vs, &pf)?)?
        }
        SegId::Pc | SegId::Fetch => {
            let sc = bounded_sc(primary(step, 1)?)?;
            lift(p.layout, vp::verify_shout_claim(tr, p.layout, &vs, &sc)?)?
        }
        SegId::RamWa => {
            let sc = bounded_sc(primary(step, 1)?)?;
            lift(p.layout, vp::verify_ram_address_claim(tr, p.layout, &vs, &sc)?)?
        }
        SegId::StateIn | SegId::StateOut => {
            let sc = bounded_sc(primary(step, 1)?)?;
            lift(p.layout, vp::verify_state_claim(tr, p.layout, &vs, p.entry, &sc)?)?
        }
        _ => return Err("direct segment routed to virtual consumer".into()),
    };
    Ok((out, links))
}

fn prove_step(seed: &[u8;32], p: &Parameters<'_>, s: &Sources<'_>, c: &VirtualClaim) -> Result<Step, String> {
    let seg = id(c)?;
    let mut tp = child(seed);
    let vs = vd::component_to_vs(c, p.layout.log_t as usize)?;
    let n = p.layout.log_t as usize;
    let mut parts = Vec::new();
    match seg {
        SegId::Rs1v | SegId::Rs2v | SegId::Rdv | SegId::RamR | SegId::RamWv => {
            let regs = matches!(seg, SegId::Rs1v | SegId::Rs2v | SegId::Rdv);
            let params = p.twist(regs);
            let codes = vd::value_codes(&params)?;
            let proof = tw::twist_stage_prove_at(&mut tp, if regs { s.regs } else { s.ram },
                &params, if regs { &[] } else { s.ram_words }, codes,
                &vs.point[n..], &vs.point[..n])?.proof;
            let mut tv = child(seed);
            let residual = vd::verify_twist_values(&mut tv, &params, &[vs], &proof)?;
            parts.push(tw::twist_stage_to_bytes(&proof));
            for addr in &residual.addresses {
                parts.push(ms::sc_to_bytes(&vp::prove_twist_address_link(
                    &mut tp, p.layout, &params, addr, s.witness)?));
            }
        }
        SegId::ShiftOut => parts.push(sh::shift_stage_to_bytes(&sh::shift_stage_prove_at(
            &mut tp, s.shift_source, s.shift_output, s.shift_lanes, n,
            &vs.point[n..], &vs.point[..n])?.proof)),
        SegId::Pc | SegId::Fetch => parts.push(ms::sc_to_bytes(&vp::prove_shout_claim(
            &mut tp, p.layout, &vs, s.fetch_support, s.rom)?)),
        SegId::RamWa => parts.push(ms::sc_to_bytes(&vp::prove_ram_address_claim(
            &mut tp, p.layout, &vs, s.write_address_components)?)),
        SegId::StateIn | SegId::StateOut => parts.push(ms::sc_to_bytes(&vp::prove_state_claim(
            &mut tp, p.layout, &vs, p.entry, s.inc_state)?)),
        _ => return Err("unsupported virtual queue source".into()),
    }
    Ok(Step { segment: seg.code(), parts })
}

// A child transcript uses the canonical SHA-256 implementation and full F256
// parent seed. Every request is bound before the seed; every child proof is
// absorbed into the parent before its next challenge. No transcript clone or
// alternate framing/field implementation is introduced.
fn child(seed: &[u8;32]) -> Transcript {
    let mut tr = Transcript::new("Magnetar/virtual-queue-child/v1");
    tr.absorb_bytes(dom::VSO, seed);
    tr
}
fn step_seed(tr: &mut Transcript, c: &VirtualClaim) -> Result<[u8;32], String> {
    tr.absorb_u32(dom::VSO, id(c)?.code());
    tr.absorb_u32(dom::VSO, c.point.len() as u32);
    for &r in &c.point { tr.absorb_field256(dom::VSO, r); }
    tr.absorb_field256(dom::VSO, c.value);
    Ok(tr.challenge_field256(dom::VSO).canonical_bytes())
}
fn step_bytes(step: &Step) -> Vec<u8> {
    let mut out = Vec::new();
    crate::wire::put_u32(&mut out, step.segment);
    crate::wire::put_u32(&mut out, step.parts.len() as u32);
    for part in &step.parts { blob(&mut out, part); }
    out
}
fn exact_verified(tr: &mut Transcript, seed: &[u8;32], p: &Parameters<'_>, exact: &[u8])
    -> Result<Vec<vd::LocatedClaim>, String> {
    let proof = vp::ShoutAddressProof::from_bytes(exact, p.layout)?;
    let claims = vp::verify_shout_address(&mut child(seed), p.layout, &proof)?;
    tr.absorb_bytes(dom::VSO, exact);
    lift(p.layout, claims)
}
fn drain(tr: &mut Transcript, p: &Parameters<'_>, inputs: Vec<vd::LocatedClaim>,
    mut terminal: Vec<vd::LocatedClaim>,
    mut next: impl FnMut(&[u8;32], &VirtualClaim, usize) -> Result<Step, String>)
    -> Result<Discharged, String> {
    let mut queue: VecDeque<_> = inputs.into();
    let mut steps = 0;
    let mut address_links = 0;
    while let Some(c) = queue.pop_front() {
        if queue.len() + terminal.len() > MAX_STEPS * 256 { return Err("virtual queue obligation bound".into()); }
        if !is_virtual(&c.claim)? { terminal.push(c); continue; }
        if steps >= MAX_STEPS { return Err("virtual queue step bound".into()); }
        let seed = step_seed(tr, &c.claim)?;
        let step = next(&seed, &c.claim, steps)?;
        let (out, links) = verify_step(&mut child(&seed), p, &c.claim, &step)?;
        tr.absorb_bytes(dom::VSO, &step_bytes(&step));
        queue.extend(out);
        steps += 1;
        address_links += links;
    }
    Ok(Discharged { terminal, steps, address_links })
}

pub fn prove(tr: &mut Transcript, p: &Parameters<'_>, sources: &Sources<'_>,
    inputs: Vec<vd::LocatedClaim>) -> Result<(QueueProof, Discharged), String> {
    prefix(tr, p)?;
    let seed = tr.challenge_field256(dom::VSO).canonical_bytes();
    let exact = vp::prove_shout_address(&mut child(&seed), p.layout, sources.fetch_addresses)?.to_bytes();
    let terminal = exact_verified(tr, &seed, p, &exact)?;
    let mut proof = QueueProof { shout_exact_one: exact, steps: Vec::new() };
    let out = drain(tr, p, inputs, terminal, |seed, c, _| {
        let step = prove_step(seed, p, sources, c)?;
        proof.steps.push(step.clone());
        Ok(step)
    })?;
    Ok((proof, out))
}
pub fn verify(tr: &mut Transcript, p: &Parameters<'_>, inputs: Vec<vd::LocatedClaim>,
    proof: &QueueProof) -> Result<Discharged, String> {
    if proof.steps.len() > MAX_STEPS { return Err("virtual queue proof count".into()); }
    prefix(tr, p)?;
    let seed = tr.challenge_field256(dom::VSO).canonical_bytes();
    let terminal = exact_verified(tr, &seed, p, &proof.shout_exact_one)?;
    let out = drain(tr, p, inputs, terminal, |_, _, index| {
        proof.steps.get(index).cloned().ok_or("missing virtual consumer proof".into())
    })?;
    if out.steps != proof.steps.len() { return Err("unused virtual consumer proof".into()); }
    Ok(out)
}

fn blob(out: &mut Vec<u8>, bytes: &[u8]) {
    crate::wire::put_u32(out, bytes.len() as u32);
    out.extend_from_slice(bytes);
}
impl QueueProof {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = b"VQD1".to_vec();
        blob(&mut out, &self.shout_exact_one);
        crate::wire::put_u32(&mut out, self.steps.len() as u32);
        for step in &self.steps {
            crate::wire::put_u32(&mut out, step.segment);
            crate::wire::put_u32(&mut out, step.parts.len() as u32);
            for part in &step.parts { blob(&mut out, part); }
        }
        out
    }
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > MAX_BYTES || !bytes.starts_with(b"VQD1") { return Err("virtual queue codec version/size".into()); }
        let mut r = crate::wire::SectionReader::new(&bytes[4..]);
        let exact = r.byte_blob().map_err(|e| e.to_string())?;
        if exact.len() > MAX_STEP_BYTES { return Err("virtual queue exact-one size".into()); }
        let count = r.u32().map_err(|e| e.to_string())? as usize;
        if count > MAX_STEPS || count > bytes.len()/12 { return Err("virtual queue codec count".into()); }
        let mut steps = Vec::with_capacity(count);
        for _ in 0..count {
            let segment = r.u32().map_err(|e| e.to_string())?;
            if !SegId::from_code(segment).is_some_and(|s| !vd::is_direct_segment(s)) {
                return Err("virtual queue codec consumer".into());
            }
            let count = r.u32().map_err(|e| e.to_string())? as usize;
            if count == 0 || count > 4 { return Err("virtual queue codec part count".into()); }
            let mut parts = Vec::with_capacity(count);
            for _ in 0..count {
                let part = r.byte_blob().map_err(|e| e.to_string())?;
                if part.len() > MAX_STEP_BYTES { return Err("virtual queue codec part size".into()); }
                parts.push(part.to_vec());
            }
            steps.push(Step { segment, parts });
        }
        if !r.done() { return Err("virtual queue trailing bytes".into()); }
        Ok(Self { shout_exact_one: exact.to_vec(), steps })
    }
}

/// Preflight the legacy ScProof codec before it allocates from wire counts.
fn bounded_sc(bytes: &[u8]) -> Result<ms::ScProof, String> {
    let mut r = crate::wire::SectionReader::new(bytes);
    let rounds = r.u32().map_err(|e| e.to_string())? as usize;
    if rounds > 64 { return Err("virtual sumcheck round bound".into()); }
    for _ in 0..rounds {
        let n = r.u32().map_err(|e| e.to_string())? as usize;
        if n == 0 || n > 8 { return Err("virtual sumcheck degree bound".into()); }
        r.fields256(n).map_err(|e| e.to_string())?;
    }
    let n = r.u32().map_err(|e| e.to_string())? as usize;
    if n > 2048 { return Err("virtual sumcheck final bound".into()); }
    r.fields256(n).map_err(|e| e.to_string())?;
    if !r.done() { return Err("virtual sumcheck trailing bytes".into()); }
    ms::sc_from_bytes(bytes)
}
