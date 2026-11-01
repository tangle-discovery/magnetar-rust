//! Activated source graph for ALL uncommitted VS segments.
//! VS verification precedes this graph; every remaining obligation names a
//! direct witness component, the keyed ROM, or sparse RAM0. C3 owns their
//! one early commitment and one terminal PCS, and its separate A1 argument.
use crate::{
    memstages::ShoutFoldedProof,
    ram_init::SparseRam0,
    virtual_bytecode,
    virtual_consumer::{Inventory, StageClaim},
    virtual_memory, virtual_ram, virtual_registers, virtual_shift, virtual_state,
};
use marith::layout::Layout;
use mfield::tower256::F256 as F;
use mhash::Transcript;
use mpoly::VirtualClaim;

#[derive(Clone, Copy)]
pub struct Params {
    pub a_rom: u32,
    pub log_t: u32,
    pub log_slots: usize,
    pub entry_micro_pc: u32,
}
impl Params {
    pub fn layout(&self) -> Result<Layout, String> {
        if !(1..=30).contains(&self.a_rom)
            || self.log_t > 24
            || !(6..=29).contains(&self.log_slots)
            || self.entry_micro_pc as u64 >= 1u64 << self.a_rom
        {
            return Err("virtual owner public geometry".into());
        }
        Ok(Layout::new(self.a_rom, 30, self.log_t))
    }
}
pub struct Witness<'a> {
    pub bits: &'a mspartan::WitnessBits,
    pub regs: &'a mmem::twist::TwistTrace,
    pub ram: &'a mmem::twist::TwistTrace,
    pub initial: &'a SparseRam0,
    pub ohf: &'a [u64],
    pub rom: &'a [u8],
}
#[derive(Clone)]
pub struct Proof {
    pub shift: virtual_shift::ShiftProof,
    pub registers: virtual_memory::MemoryProof,
    pub ram: virtual_memory::MemoryProof,
    pub bytecode: ShoutFoldedProof,
    pub state: Vec<virtual_state::StateEvaluationProof>,
}
pub struct Claims {
    /// Complete direct VS subsequence, still in row-first VS coordinates.
    /// The shared PCS owns its conversion into committed coordinates.
    pub direct_vs: Vec<VirtualClaim>,
    /// Owner residuals retain ORIGINAL full-layout exact indices. Pass them
    /// unchanged to pcs::direct; never remap them before that shared seam.
    pub direct: Vec<StageClaim>,
    pub rom: Vec<(Vec<F>, F)>,
    pub initial: Vec<(Vec<F>, F)>,
}
pub fn prove(
    ts: &mut Transcript,
    params: Params,
    vs: &[VirtualClaim],
    w: Witness<'_>,
) -> Result<(Proof, Claims), String> {
    let layout = params.layout()?;
    if w.initial.log_slots() != params.log_slots {
        return Err("virtual owner sparse image geometry".into());
    }
    let mut inventory = Inventory::from_vs(params.a_rom, params.log_t, vs)?;
    let shift = virtual_shift::prove(ts, &layout, &mut inventory, w.bits)?;
    let registers = virtual_registers::prove(ts, &layout, &mut inventory, w.bits, w.regs)?;
    let (ram, initial) = virtual_ram::prove(ts, &layout, &mut inventory, w.bits, w.ram, w.initial)?;
    let (bytecode, rom) = virtual_bytecode::prove(ts, &layout, &mut inventory, w.ohf, w.rom)?;
    let state =
        virtual_state::prove_inventory(ts, &layout, params.entry_micro_pc, &mut inventory, w.bits)?;
    let (direct_vs, direct) = inventory.finish()?;
    Ok((
        Proof {
            shift,
            registers,
            ram,
            bytecode,
            state,
        },
        Claims {
            direct_vs,
            direct,
            rom,
            initial,
        },
    ))
}
pub fn verify(
    ts: &mut Transcript,
    params: Params,
    vs: &[VirtualClaim],
    proof: &Proof,
) -> Result<Claims, String> {
    let layout = params.layout()?;
    let mut inventory = Inventory::from_vs(params.a_rom, params.log_t, vs)?;
    virtual_shift::verify(ts, &layout, &mut inventory, &proof.shift)?;
    virtual_registers::verify(ts, &layout, &mut inventory, &proof.registers)?;
    let initial = virtual_ram::verify(ts, &layout, &mut inventory, params.log_slots, &proof.ram)?;
    let rom = virtual_bytecode::verify(ts, &layout, &mut inventory, &proof.bytecode)?;
    virtual_state::verify_inventory(
        ts,
        &layout,
        params.entry_micro_pc,
        &mut inventory,
        &proof.state,
    )?;
    let (direct_vs, direct) = inventory.finish()?;
    Ok(Claims {
        direct_vs,
        direct,
        rom,
        initial,
    })
}
