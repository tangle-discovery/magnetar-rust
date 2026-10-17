//! mprove — protocol assembly, preprocess/prove/verify CLIs, wire formats, keys,
//! claim ledger, selfcheck glue for the Magnetar zkVM.
//!
//! Wire formats are binding per docs/ARCHITECTURE.md §Wire formats: little-endian,
//! canonical, versioned. See wire.rs for byte layouts.

pub mod audit;
pub mod wire;

pub use wire::{
    ProofReader, ProofWriter, PublicJson, Vk, PROOF_MAGIC, PROOF_VERSION, SECTION_MOSAIC,
    SECTION_ROUTER_SHIFT, SECTION_ROUTER_STORE, SECTION_SHOUT, SECTION_TWIST_RAM,
    SECTION_TWIST_REGS, SECTION_TWIST_TAPE, SECTION_VS, VK_MAGIC, VK_VERSION, VK_SERIALIZED_LEN,
};
