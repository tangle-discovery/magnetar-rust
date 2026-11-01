//! Consume the COMPLETE verifier-owned Pc/Fetch inventory with the shared
//! folded BinaryShout. No source label or subset supplied in the proof is
//! accepted. Keyed ROM claims remain outstanding for the ONE total PCS.
use crate::{
    memstages::{self, ShoutFoldedProof, ShoutStage, ShoutVirtualClaim, ShoutVirtualClaims},
    virtual_consumer::{Inventory, Owner},
};
use marith::layout::{Layout, SegId};
use mfield::tower256::F256 as F;
use mhash::Transcript;
use mpoly::PolyId;

fn requests(layout: &Layout, inventory: &mut Inventory) -> Result<ShoutVirtualClaims, String> {
    let (_, requests) = inventory.take(Owner::Bytecode)?;
    let n = layout.log_t as usize;
    let mut out = ShoutVirtualClaims {
        pc: Vec::new(),
        fetch: Vec::new(),
    };
    for r in requests {
        let segment = match r.poly {
            PolyId::Segment(c) => SegId::from_code(c).ok_or("bytecode owner component")?,
            _ => return Err("bytecode owner identity".into()),
        };
        if !matches!(segment, SegId::Pc | SegId::Fetch)
            || r.point.len() != n + layout.alloc_width(segment).trailing_zeros() as usize
        {
            return Err("bytecode owner request dimensions".into());
        }
        let claim = ShoutVirtualClaim {
            point: [&r.point[n..], &r.point[..n]].concat(),
            value: r.value,
        };
        match segment {
            SegId::Pc => out.pc.push(claim),
            SegId::Fetch => out.fetch.push(claim),
            _ => unreachable!(),
        }
    }
    if out.pc.is_empty() || out.fetch.is_empty() {
        return Err("bytecode owner VS inventory incomplete".into());
    }
    Ok(out)
}
fn geometry(layout: &Layout) -> (ShoutStage, usize) {
    (
        ShoutStage::new(
            layout.log_t,
            layout.a_rom,
            mvm::rom::RomRow::width_bits(layout.a_rom) as u32,
        ),
        layout.alloc_width(SegId::Pc).trailing_zeros() as usize,
    )
}
pub fn prove(
    ts: &mut Transcript,
    layout: &Layout,
    inventory: &mut Inventory,
    support: &[u64],
    rom: &[u8],
) -> Result<(ShoutFoldedProof, Vec<(Vec<F>, F)>), String> {
    let claims = requests(layout, inventory)?;
    let (stage, pc_alloc) = geometry(layout);
    let (proof, direct, rom) =
        memstages::prove_shout_virtual_folded(&stage, pc_alloc, &claims, support, rom, ts)?;
    for claim in direct {
        inventory.add_stage(claim)?;
    }
    Ok((proof, rom))
}
pub fn verify(
    ts: &mut Transcript,
    layout: &Layout,
    inventory: &mut Inventory,
    proof: &ShoutFoldedProof,
) -> Result<Vec<(Vec<F>, F)>, String> {
    let claims = requests(layout, inventory)?;
    let (stage, pc_alloc) = geometry(layout);
    let (direct, rom) =
        memstages::verify_shout_virtual_folded(&stage, pc_alloc, &claims, proof, ts)?;
    for claim in direct {
        inventory.add_stage(claim)?;
    }
    Ok(rom)
}
