//! mprove — protocol assembly, preprocess/prove/verify CLIs, wire formats, keys,
//! claim ledger, selfcheck glue for the Magnetar zkVM.
//!
//! Wire formats are binding per docs/ARCHITECTURE.md §Wire formats: little-endian,
//! canonical, versioned. See wire.rs for byte layouts, protocol.rs for the
//! binding stage order, ledger.rs for the claim graph.

pub mod audit;
pub mod address_bind;
pub mod budget;
pub mod c3;
pub mod engine;
pub mod ecall_a1;
pub mod ledger;
pub mod memshape256;
pub mod memstages;
pub mod memstages_stages;
pub mod memwire;
pub mod memwire256;
pub mod memwire_stages;
pub mod memwire_stages256;
pub mod memory_construction;
pub mod pcs;
pub mod preprocess;
pub mod protocol;
pub mod protocol3;
pub mod ram_init;
mod public_json;
pub mod regs;
pub mod state_continuity;
mod tape_construction;
pub mod wire;

pub use ledger::{ClaimLedger, LedgerEntry, Stage};
pub use protocol::STAGE_ORDER;
pub use wire::{
    ProofReader, ProofWriter, PublicJson, Vk, PROOF_MAGIC, PROOF_VERSION, SECTION_MOSAIC,
    SECTION_ROUTER_SHIFT, SECTION_ROUTER_STORE, SECTION_SHOUT, SECTION_TWIST_RAM,
    SECTION_TWIST_REGS, SECTION_TWIST_STATE, SECTION_TWIST_TAPE, SECTION_VS, VK_MAGIC,
    VK_SERIALIZED_LEN, VK_VERSION,
};

/// Worker count for deterministic parallel table fills (this run's speed
/// program): MAGNETAR_THREADS if set, else available parallelism. All
/// fillers that consult this write fixed chunk boundaries as pure slot
/// functions, so outputs are bit-identical for any thread count.
pub(crate) fn fill_threads() -> usize {
    match std::env::var("MAGNETAR_THREADS") {
        Ok(v) => v.parse().unwrap_or(1).max(1),
        Err(_) => std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1),
    }
}

/// [rc103 perf] One-time rayon pool for the sparse sum-check provers:
/// same thread policy as the table fills, capped at the cgroup CPU quota
/// (over-subscription past the quota only adds scheduler throttling).
/// Called lazily by the twist stage; byte-identity across thread counts is
/// pinned by the roundtrip tests + the A/B sha256 discipline in CHANGELOG.
pub(crate) fn rayon_pool_init() {
    static DONE: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    DONE.get_or_init(|| {
        let n = fill_threads().min(16);
        let _ = rayon::ThreadPoolBuilder::new()
            .num_threads(n)
            .build_global();
    });
}

pub mod virtual_batch;

pub mod virtual_consumer;
pub mod virtual_layout;
pub mod virtual_registers;
pub mod virtual_shift;

pub mod virtual_state;

pub mod address_bind;

pub mod memory_construction;

pub mod ram_init;

pub mod virtual_memory;
pub mod virtual_ram;
pub mod virtual_bytecode;
pub mod virtual_owners;
mod virtual_owner_codec;
