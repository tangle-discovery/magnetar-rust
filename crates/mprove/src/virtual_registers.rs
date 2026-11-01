//! Inventory activation of the shared RAM owner's register consumer.
//! The algebra lives in virtual_memory, shared with full-width RAM. This
//! adapter takes the COMPLETE group and returns every residual to its owner.
use crate::{
    memwire256 as tw,
    virtual_consumer::{Inventory, Owner},
    virtual_memory,
};
use marith::layout::{Layout, SegId};
use mhash::Transcript;
use mpoly::PolyId;

pub type RegisterProof = virtual_memory::MemoryProof;

pub fn params(layout: &Layout) -> tw::TwistStageParams {
    tw::TwistStageParams {
        a: 6,
        d: 2,
        n: layout.log_t as usize,
        p: 2,
        log_words: 0,
        regs: true,
        inc_code: tw::AUX_INC_REGS,
        prior_row_low: false,
    }
}

/// Bytecode values have already been normalized to [cycle,column] by the
/// shared consumer. Inventory's stage entry accepts [column,cycle].
pub fn route(
    layout: &Layout,
    inventory: &mut Inventory,
    residual: virtual_memory::Residual,
) -> Result<Vec<crate::ram_init::InitClaim>, String> {
    for c in residual.direct {
        inventory.add_stage((c.code, c.point, c.value))?;
    }
    let n = layout.log_t as usize;
    for c in residual.bytecode {
        let PolyId::Segment(code) = c.poly else {
            return Err("memory bytecode residual identity".into());
        };
        let segment = SegId::from_code(code).ok_or("memory bytecode segment")?;
        if !matches!(segment, SegId::Pc | SegId::Fetch) || c.point.len() < n {
            return Err("memory bytecode residual geometry".into());
        }
        inventory.add_stage((code, [&c.point[n..], &c.point[..n]].concat(), c.value))?;
    }
    Ok(residual.initial)
}

pub fn prove(
    ts: &mut Transcript,
    layout: &Layout,
    inventory: &mut Inventory,
    witness: &mspartan::WitnessBits,
    trace: &mmem::twist::TwistTrace,
) -> Result<RegisterProof, String> {
    let (_, requests) = inventory.take(Owner::Registers)?;
    let (proof, residual) =
        virtual_memory::prove(ts, layout, &params(layout), trace, None, witness, &requests)?;
    if !route(layout, inventory, residual)?.is_empty() {
        return Err("register consumer emitted RAM0 claims".into());
    }
    Ok(proof)
}

pub fn verify(
    ts: &mut Transcript,
    layout: &Layout,
    inventory: &mut Inventory,
    proof: &RegisterProof,
) -> Result<(), String> {
    let (_, requests) = inventory.take(Owner::Registers)?;
    let residual = virtual_memory::verify(ts, layout, &params(layout), &requests, proof)?;
    if !route(layout, inventory, residual)?.is_empty() {
        return Err("register consumer emitted RAM0 claims".into());
    }
    Ok(())
}
