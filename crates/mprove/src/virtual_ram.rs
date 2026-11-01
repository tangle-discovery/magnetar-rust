//! Complete RAM inventory activation through the shared memory consumer.
use crate::{
    memwire256 as tw,
    ram_init::{InitClaim, SparseRam0},
    virtual_consumer::{Inventory, Owner},
    virtual_memory, virtual_registers,
};
use marith::layout::Layout;
use mhash::Transcript;

pub fn params(layout: &Layout, log_slots: usize) -> tw::TwistStageParams {
    tw::TwistStageParams {
        a: 30,
        d: 3,
        n: layout.log_t as usize,
        p: 1,
        log_words: log_slots,
        regs: false,
        inc_code: tw::AUX_INC_RAM,
        prior_row_low: false,
    }
}
pub fn prove(
    ts: &mut Transcript,
    layout: &Layout,
    inventory: &mut Inventory,
    witness: &mspartan::WitnessBits,
    trace: &mmem::twist::TwistTrace,
    initial: &SparseRam0,
) -> Result<(virtual_memory::MemoryProof, Vec<InitClaim>), String> {
    let (_, requests) = inventory.take(Owner::Ram)?;
    let (proof, residual) = virtual_memory::prove(
        ts,
        layout,
        &params(layout, initial.log_slots()),
        trace,
        Some(initial),
        witness,
        &requests,
    )?;
    let initial = virtual_registers::route(layout, inventory, residual)?;
    Ok((proof, initial))
}
pub fn verify(
    ts: &mut Transcript,
    layout: &Layout,
    inventory: &mut Inventory,
    log_slots: usize,
    proof: &virtual_memory::MemoryProof,
) -> Result<Vec<InitClaim>, String> {
    let (_, requests) = inventory.take(Owner::Ram)?;
    let residual =
        virtual_memory::verify(ts, layout, &params(layout, log_slots), &requests, proof)?;
    virtual_registers::route(layout, inventory, residual)
}
