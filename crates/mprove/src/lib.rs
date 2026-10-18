//! mprove — protocol assembly, preprocess/prove/verify CLIs, wire formats, keys,
//! claim ledger, selfcheck glue for the Magnetar zkVM.
//!
//! Wire formats are binding per docs/ARCHITECTURE.md §Wire formats: little-endian,
//! canonical, versioned. See wire.rs for byte layouts, protocol.rs for the
//! binding stage order, ledger.rs for the claim graph.

pub mod audit;
pub mod c3;
pub mod engine;
pub mod pcs;
pub mod preprocess;
pub mod protocol3;
pub mod memstages;
pub mod memstages_stages;
pub mod memwire;
pub mod memwire_stages;
pub mod regs;
pub mod ledger;
pub mod protocol;
pub mod wire;

pub use ledger::{ClaimLedger, LedgerEntry, Stage};
pub use protocol::STAGE_ORDER;
pub use wire::{
    ProofReader, ProofWriter, PublicJson, Vk, PROOF_MAGIC, PROOF_VERSION, SECTION_MOSAIC,
    SECTION_ROUTER_SHIFT, SECTION_ROUTER_STORE, SECTION_SHOUT, SECTION_TWIST_RAM,
    SECTION_TWIST_REGS, SECTION_TWIST_STATE, SECTION_TWIST_TAPE, SECTION_VS, VK_MAGIC,
    VK_VERSION, VK_SERIALIZED_LEN,
};
