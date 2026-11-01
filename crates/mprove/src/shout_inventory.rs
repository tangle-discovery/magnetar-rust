//! Verifier-owned, lossless routing of the complete pre-Shout claim inventory.
//! This companion does not select C3's protocol or remove any commitment.
//! Owner outputs must come from successful reductions, never proof manifests.

use super::{ShoutFoldedProof, ShoutStage, ShoutVirtualClaim, ShoutVirtualClaims};
use marith::layout::{Layout, SegId};
use mfield::tower256::F256 as F;
use mhash::{dom, Transcript};
use mpoly::{PolyId, VirtualClaim};

pub type NativeClaim = (u32, Vec<F>, F);
pub type ComponentClaim = (usize, Vec<F>, F);

/// An index is meaningful only in this complete verifier-derived catalog.
/// Include the actual placement, not just a repeated segment code/length.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComponentIdentity {
    pub index: usize,
    pub code: u32,
    pub column_start: Option<u64>,
    pub segment_base: Option<u64>,
    pub column_vars: Option<usize>,
    pub local_vars: usize,
    pub suffix: u64,
    pub suffix_vars: usize,
}

pub struct Catalog {
    layout: Layout,
    components: Vec<ComponentIdentity>,
    segment_count: usize,
    cm_g: [u8; 32],
    cm_rom: [u8; 32],
}

impl Catalog {
    /// `extra` is the owner's complete early common-commitment schedule.
    /// A future direct-only layout needs its own owner-reviewed constructor.
    pub fn current(a_rom: u32, log_t: u32, extra: &[(u32, usize)],
        cm_g: [u8; 32], cm_rom: [u8; 32]) -> Result<Self, String>
    {
        if !(1..=30).contains(&a_rom) || log_t > 24 {
            return Err("Shout inventory machine dimensions".into());
        }
        let layout = Layout::new(a_rom, 30, log_t);
        let scs = layout.seg_subcubes();
        let (ml, codes, _) = crate::pcs::mosaic_layout_for(a_rom, log_t, extra)?;
        let components = codes.into_iter().enumerate().map(|(index, code)| {
            ComponentIdentity {
                index, code,
                column_start: scs.get(index).map(|s| s.start),
                segment_base: scs.get(index).map(|s| layout.col_base(s.id.unwrap())),
                column_vars: scs.get(index).map(|s| s.log_len as usize),
                local_vars: ml.log_len(index), suffix: ml.suffix(index),
                suffix_vars: ml.suffix_len(index),
            }
        }).collect();
        Ok(Self { layout, components, segment_count: scs.len(), cm_g, cm_rom })
    }

    pub fn layout(&self) -> &Layout { &self.layout }
    pub fn components(&self) -> &[ComponentIdentity] { &self.components }

    pub fn column(&self, segment: SegId, relative: u32, cycle: &[F], value: F)
        -> Result<NativeClaim, String>
    {
        if relative >= self.layout.alloc_width(segment) || cycle.len() != self.layout.log_t as usize {
            return Err("Shout inventory column/cycle dimensions".into());
        }
        let absolute = self.layout.col_base(segment) + relative as u64;
        let c = self.components.iter().find(|c| c.code == segment.code()
            && c.column_start.is_some_and(|s| absolute >= s && absolute < s + (1 << c.column_vars.unwrap())))
            .ok_or("Shout inventory column outside actual component")?;
        let offset = absolute - c.column_start.unwrap();
        let mut point: Vec<_> = (0..c.column_vars.unwrap())
            .map(|b| if offset >> b & 1 == 0 { F::ZERO } else { F::ONE }).collect();
        point.extend_from_slice(cycle);
        Ok((crate::ecall_a1::EXACT_COMPONENT | c.index as u32, point, value))
    }

    fn resolve(&self, code: u32, point: &[F]) -> Result<&ComponentIdentity, String> {
        if code & crate::ecall_a1::EXACT_COMPONENT != 0 {
            let i = (code & !crate::ecall_a1::EXACT_COMPONENT) as usize;
            let c = self.components.get(i).ok_or("Shout inventory actual component index")?;
            if point.len() != c.local_vars { return Err("Shout inventory actual component dimensions".into()); }
            return Ok(c);
        }
        let mut candidates = self.components.iter().filter(|c| c.code == code && c.local_vars == point.len());
        let c = candidates.next().ok_or("Shout inventory unknown source component")?;
        if candidates.next().is_some() { return Err("Shout inventory ambiguous split component: exact identity required".into()); }
        Ok(c)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Owner {
    VirtualSpartan, Registers, Ram, Tape, Scan, State, A1, Continuity,
    RouterShift, RouterStore, IndexBridge,
    C3Assembly,
}

/// All fields are mandatory: empty means that the verified owner returned no
/// claims. A proof cannot supply a shorter owner list or choose the owners.
pub struct OwnerInputs<'a> {
    pub vs: &'a [VirtualClaim],
    pub registers: &'a [NativeClaim],
    pub ram: &'a [NativeClaim],
    pub tape: &'a [NativeClaim],
    pub scan: &'a [NativeClaim],
    pub state: &'a [NativeClaim],
    pub a1: &'a [NativeClaim],
    pub continuity: &'a [NativeClaim],
    pub router_shift: &'a [NativeClaim],
    pub router_store: &'a [NativeClaim],
    pub index_bridge: &'a [NativeClaim],
    pub assembly: &'a [NativeClaim],
}

/// Exactly the complete vectors at the current C3 assembly seam. Assembly
/// includes registers/RAM/tape/state/router/boundary claims, without Shout.
pub struct C3OwnerInputs<'a> {
    pub vs: &'a [VirtualClaim],
    pub assembly: &'a [NativeClaim],
    pub a1: &'a [NativeClaim],
    pub continuity: &'a [NativeClaim],
    pub scan: &'a [NativeClaim],
    pub index_bridge: &'a [NativeClaim],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Route { Pc(usize), Fetch(usize), CommonPcs(usize) }

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub owner: Owner,
    pub ordinal: usize,
    pub component: ComponentIdentity,
    /// The component's OWN bit-before-cycle point, without Mosaic suffix.
    pub point: Vec<F>,
    pub value: F,
    pub route: Route,
}

pub struct Inventory {
    entries: Vec<Entry>,
    virtuals: ShoutVirtualClaims,
    retained: Vec<ComponentClaim>,
    a_rom: usize,
    lt: usize,
    pc_vars: usize,
    fetch_vars: usize,
    cm_g: [u8; 32],
    cm_rom: [u8; 32],
    ohf: ComponentIdentity,
}

/// Every retained direct claim plus EVERY returned OHF claim uses cm_g.
/// The single ROM final uses cm_rom in the SAME total evaluation argument.
pub struct FinalDischarge {
    common: Vec<ComponentClaim>,
    rom: Vec<(Vec<F>, F)>,
    cm_g: [u8; 32],
    cm_rom: [u8; 32],
}

impl FinalDischarge {
    pub fn common(&self) -> &[ComponentClaim] { &self.common }
    pub fn rom(&self) -> &[(Vec<F>, F)] { &self.rom }
    pub fn roots(&self) -> ([u8;32], [u8;32]) { (self.cm_g, self.cm_rom) }
    pub fn exact_common(&self) -> Vec<NativeClaim> {
        self.common.iter().map(|(i,p,v)|
            (crate::ecall_a1::EXACT_COMPONENT | *i as u32, p.clone(), *v)).collect()
    }
}

impl Inventory {
    pub fn derive_c3(catalog: &Catalog, owners: C3OwnerInputs<'_>) -> Result<Self, String> {
        Self::derive(catalog, OwnerInputs { vs: owners.vs, assembly: owners.assembly,
            a1: owners.a1, continuity: owners.continuity, scan: owners.scan, index_bridge: owners.index_bridge,
            registers: &[], ram: &[], tape: &[], state: &[], router_shift: &[], router_store: &[] })
    }

    pub fn derive(catalog: &Catalog, owners: OwnerInputs<'_>) -> Result<Self, String> {
        if owners.vs.len() != catalog.segment_count {
            return Err("Shout inventory VS must contain EVERY non-padding component".into());
        }
        let mut out = Self { entries: vec![], virtuals: ShoutVirtualClaims { pc: vec![], fetch: vec![] },
            retained: vec![], a_rom: catalog.layout.a_rom as usize, lt: catalog.layout.log_t as usize,
            pc_vars: catalog.layout.alloc_width(SegId::Pc).trailing_zeros() as usize,
            fetch_vars: catalog.layout.alloc_width(SegId::Fetch).trailing_zeros() as usize,
            cm_g: catalog.cm_g, cm_rom: catalog.cm_rom,
            ohf: catalog.resolve(super::AUX_OHF, &vec![F::ZERO; catalog.layout.log_t as usize + catalog.layout.a_rom as usize])?.clone() };
        if out.ohf.column_start.is_some() { return Err("Shout OHF must be the actual early auxiliary component".into()); }
        // VS emits in exact registry order, instance coordinates first. Never
        // search a repeated (code,length) group and never skip a missing slot.
        for (ordinal, (claim, component)) in owners.vs.iter().zip(&catalog.components).enumerate() {
            if claim.poly != PolyId::Segment(component.code) || claim.point.len() != component.local_vars {
                return Err("Shout inventory VS component identity/order/dimensions".into());
            }
            let mut point = claim.point[out.lt..].to_vec();
            point.extend_from_slice(&claim.point[..out.lt]);
            out.push(Owner::VirtualSpartan, ordinal, component, point, claim.value)?;
        }
        for (owner, claims) in [
            (Owner::Registers, owners.registers), (Owner::Ram, owners.ram),
            (Owner::Tape, owners.tape), (Owner::Scan, owners.scan), (Owner::State, owners.state),
            (Owner::A1, owners.a1), (Owner::Continuity, owners.continuity),
            (Owner::RouterShift, owners.router_shift), (Owner::RouterStore, owners.router_store),
            (Owner::IndexBridge, owners.index_bridge),
            (Owner::C3Assembly, owners.assembly),
        ] {
            for (ordinal, (code, point, value)) in claims.iter().enumerate() {
                let component = catalog.resolve(*code, point)?;
                out.push(owner, ordinal, component, point.clone(), *value)?;
            }
        }
        if out.virtuals.pc.len() + out.virtuals.fetch.len() > 4096 {
            return Err("Shout inventory consumer bound".into());
        }
        Ok(out)
    }

    fn push(&mut self, owner: Owner, ordinal: usize, component: &ComponentIdentity,
        point: Vec<F>, value: F) -> Result<(), String>
    {
        let target = if component.code == SegId::Pc.code() { Some((true, self.pc_vars)) }
            else if component.code == SegId::Fetch.code() { Some((false, self.fetch_vars)) } else { None };
        let route = if let Some((pc, target_vars)) = target {
            let k = component.column_vars.ok_or("Shout inventory virtual auxiliary alias")?;
            if point.len() != k + self.lt || k > target_vars {
                return Err("Shout inventory virtual source dimensions".into());
            }
            // Pinned today; explicit subcube lifting also covers a future
            // split. Fixed high column bits go BEFORE the cycle coordinates.
            let offset = component.column_start.unwrap() - component.segment_base.unwrap();
            if offset >> target_vars != 0 { return Err("Shout inventory virtual subcube offset".into()); }
            let mut lifted = point[..k].to_vec();
            for b in k..target_vars { lifted.push(if offset >> b & 1 == 0 { F::ZERO } else { F::ONE }); }
            lifted.extend_from_slice(&point[k..]);
            let claims = if pc { &mut self.virtuals.pc } else { &mut self.virtuals.fetch };
            let index = claims.len(); claims.push(ShoutVirtualClaim { point: lifted, value });
            if pc { Route::Pc(index) } else { Route::Fetch(index) }
        } else {
            let index = self.retained.len();
            self.retained.push((component.index, point.clone(), value));
            Route::CommonPcs(index)
        };
        self.entries.push(Entry { owner, ordinal, component: component.clone(), point, value, route });
        Ok(())
    }

    pub fn entries(&self) -> &[Entry] { &self.entries }
    pub fn virtuals(&self) -> &ShoutVirtualClaims { &self.virtuals }
    pub fn retained(&self) -> &[ComponentClaim] { &self.retained }

    fn discharge(&self, ohf: &[NativeClaim], rom: &[(Vec<F>, F)]) -> Result<FinalDischarge, String> {
        // The cubic collision factor appears THREE times; retain all four
        // collision occurrences, plus the exact-one occurrence. No dedup.
        if ohf.len() != 5 + self.virtuals.pc.len() + self.virtuals.fetch.len() || rom.len() != 1 {
            return Err("Shout inventory ALL returned OHF and single ROM final required".into());
        }
        let mut common = self.retained.clone();
        for (code, point, value) in ohf {
            if *code != super::AUX_OHF || point.len() != self.ohf.local_vars {
                return Err("Shout inventory returned early OHF identity/dimensions".into());
            }
            common.push((self.ohf.index, point.clone(), *value));
        }
        let rom = rom.iter().map(|(p,v)| lift_rom_final(self.a_rom, self.fetch_vars,
            (self.a_rom + self.fetch_vars).max(13), p, *v)).collect::<Result<_,_>>()?;
        Ok(FinalDischarge { common, rom, cm_g: self.cm_g, cm_rom: self.cm_rom })
    }

    /// Optional audit manifest is compared to the complete derived list. It
    /// never selects which claims the verifier consumes.
    pub fn check_manifest(&self, manifest: &[Entry]) -> Result<(), String> {
        if manifest != self.entries { return Err("Shout inventory omitted/changed/reordered/duplicated source".into()); }
        Ok(())
    }

    fn bind(&self, st: &ShoutStage, tr: &mut Transcript) -> Result<(), String> {
        if st.lt != self.lt || st.la != self.a_rom || st.lw != self.fetch_vars {
            return Err("Shout inventory folded target geometry".into());
        }
        let mut frame = b"SHOUT-OWNER-INVENTORY-V1".to_vec();
        frame.extend_from_slice(&self.cm_g); frame.extend_from_slice(&self.cm_rom);
        let put = |f: &mut Vec<u8>, v: usize| f.extend_from_slice(&(v as u64).to_le_bytes());
        for n in [self.lt, self.a_rom, self.pc_vars, self.fetch_vars, self.entries.len()] { put(&mut frame, n); }
        for e in &self.entries {
            for n in [e.owner as usize, e.ordinal, e.component.index, e.component.code as usize,
                e.component.column_start.unwrap_or(u64::MAX) as usize,
                e.component.segment_base.unwrap_or(u64::MAX) as usize,
                e.component.column_vars.unwrap_or(usize::MAX), e.component.local_vars,
                e.component.suffix as usize, e.component.suffix_vars, e.point.len()] { put(&mut frame, n); }
            for r in &e.point { frame.extend_from_slice(&r.canonical_bytes()); }
            frame.extend_from_slice(&e.value.canonical_bytes());
            let (tag, i) = match e.route { Route::Pc(i) => (0, i), Route::Fetch(i) => (1, i), Route::CommonPcs(i) => (2, i) };
            put(&mut frame, tag); put(&mut frame, i);
        }
        tr.absorb_bytes(dom::SHOUT, &frame);
        Ok(())
    }

    fn prove(&self, st: &ShoutStage, support: &[u64], rom: &[u8], tr: &mut Transcript)
        -> Result<(ShoutFoldedProof, Vec<NativeClaim>, Vec<(Vec<F>, F)>), String>
    {
        self.bind(st, tr)?;
        super::prove_shout_virtual_folded(st, self.pc_vars, &self.virtuals, support, rom, tr)
    }

    fn verify(&self, st: &ShoutStage, proof: &ShoutFoldedProof, tr: &mut Transcript)
        -> Result<(Vec<NativeClaim>, Vec<(Vec<F>, F)>), String>
    {
        self.bind(st, tr)?;
        super::verify_shout_virtual_folded(st, self.pc_vars, &self.virtuals, proof, tr)
    }

    pub fn prove_complete(&self, st: &ShoutStage, support: &[u64], rom: &[u8], tr: &mut Transcript)
        -> Result<(ShoutFoldedProof, FinalDischarge), String>
    {
        let (proof, ohf, rom) = self.prove(st, support, rom, tr)?;
        Ok((proof, self.discharge(&ohf, &rom)?))
    }

    pub fn verify_complete(&self, st: &ShoutStage, proof: &ShoutFoldedProof, tr: &mut Transcript)
        -> Result<FinalDischarge, String>
    {
        let (ohf, rom) = self.verify(st, proof, tr)?;
        self.discharge(&ohf, &rom)
    }
}

/// Exact HIGH-zero lift into the preprocessed ROM's packing-minimum cube.
/// This is restriction at zero, not arbitrary replication or division.
pub fn lift_rom_final(a_rom: usize, fetch_vars: usize, table_vars: usize,
    point: &[F], value: F) -> Result<(Vec<F>, F), String>
{
    if point.len() != a_rom + fetch_vars || table_vars < point.len() || table_vars > 62 {
        return Err("Shout ROM final logical/padded dimensions".into());
    }
    let mut lifted = point.to_vec(); lifted.resize(table_vars, F::ZERO);
    Ok((lifted, value))
}

/// Whole vectors returned by the current native C3 producers. This adapter
/// inserts the complete index-bridge output itself; the caller cannot trim it.
pub struct PriorOwners<'a> {
    pub vs: &'a [VirtualClaim],
    pub assembly: &'a [NativeClaim],
    pub a1: &'a [NativeClaim],
    pub continuity: &'a [NativeClaim],
    pub scan: &'a [NativeClaim],
}

impl<'a> PriorOwners<'a> {
    fn with_indices(self, indices: &'a [NativeClaim]) -> C3OwnerInputs<'a> {
        C3OwnerInputs { vs: self.vs, assembly: self.assembly, a1: self.a1,
            continuity: self.continuity, scan: self.scan, index_bridge: indices }
    }
}

#[derive(Clone)]
pub struct OwnerProof {
    pub indices: super::ScProof,
    pub folded: ShoutFoldedProof,
}

pub fn prove_owned(catalog: &Catalog, st: &ShoutStage, owners: PriorOwners<'_>,
    captures: &indices::IndexInputs, witness: &mspartan::WitnessBits, support: &[u64],
    rom: &[u8], tr: &mut Transcript) -> Result<(OwnerProof, FinalDischarge), String>
{
    let (indices, claims) = indices::prove(catalog, captures, witness, tr)?;
    let inventory = Inventory::derive_c3(catalog, owners.with_indices(&claims))?;
    let (folded, discharge) = inventory.prove_complete(st, support, rom, tr)?;
    Ok((OwnerProof { indices, folded }, discharge))
}

pub fn verify_owned(catalog: &Catalog, st: &ShoutStage, owners: PriorOwners<'_>,
    captures: &indices::IndexInputs, proof: &OwnerProof, tr: &mut Transcript)
    -> Result<FinalDischarge, String>
{
    let claims = indices::verify(catalog, captures, &proof.indices, tr)?;
    let inventory = Inventory::derive_c3(catalog, owners.with_indices(&claims))?;
    inventory.verify_complete(st, &proof.folded, tr)
}

/// All index round messages/finals, all folded messages/finals, both lengths
/// and the mandatory version are transmitted. No inventory comes from wire.
pub fn owner_to_bytes(proof: &OwnerProof) -> Vec<u8> {
    let mut out = b"SHO1".to_vec();
    for section in [super::sc_to_bytes(&proof.indices), super::shout_folded_to_bytes(&proof.folded)] {
        out.extend_from_slice(&(section.len() as u32).to_le_bytes()); out.extend(section);
    }
    out
}

pub fn owner_from_bytes(bytes: &[u8], log_t: usize) -> Result<OwnerProof, String> {
    use crate::wire::SectionReader;
    let err = |e: crate::wire::WireError| e.to_string();
    let mut r = SectionReader::new(bytes);
    if log_t > 24 || r.take(4).map_err(err)? != b"SHO1" { return Err("Shout owner version/geometry".into()); }
    let size = r.u32().map_err(err)? as usize;
    let mut index = SectionReader::new(r.take(size).map_err(err)?);
    let nr = index.u32().map_err(err)? as usize;
    if nr != log_t { return Err("Shout index bridge exact round count".into()); }
    let mut rounds = Vec::with_capacity(nr);
    for _ in 0..nr {
        let nc = index.u32().map_err(err)? as usize;
        if nc != 10 { return Err("Shout index bridge degree-nine schedule".into()); }
        rounds.push(index.fields256(nc).map_err(err)?);
    }
    // Fixed grammar of the18-bit ECALL/D4 bridge; checked against its actual
    // constructed factor count in the composition scenario.
    if index.u32().map_err(err)? != 185 { return Err("Shout index bridge ALL185 terminals".into()); }
    let finals = index.fields256(185).map_err(err)?;
    if !index.done() { return Err("Shout index bridge trailing bytes".into()); }
    let size = r.u32().map_err(err)? as usize;
    let folded = super::shout_folded_from_bytes(r.take(size).map_err(err)?)?;
    if !r.done() { return Err("Shout owner trailing bytes".into()); }
    Ok(OwnerProof { indices: super::ScProof { rounds, finals }, folded })
}

#[path = "shout_index_bridge.rs"]
pub mod indices;
#[cfg(test)]
#[path = "shout_inventory_tests.rs"]
mod tests;
