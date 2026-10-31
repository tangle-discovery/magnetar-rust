#[path = "../../../../crates/mprove/src/protocol3.rs"]
pub mod protocol3;
// Isolated integration harness: uses the exact owned source files and shared dependencies.
#[path = "../../../../crates/mprove/src/ledger.rs"]
pub mod ledger;
#[path = "../../../../crates/mprove/src/memstages_stages.rs"]
pub mod memstages_stages;
#[path = "../../../../crates/mprove/src/memwire.rs"]
pub mod memwire;
#[path = "../../../../crates/mprove/src/memwire_stages.rs"]
pub mod memwire_stages;
#[path = "../../../../crates/mprove/src/protocol.rs"]
pub mod protocol;
#[path = "../../../../crates/mprove/src/wire.rs"]
pub mod wire;
pub mod c3 {
    pub fn rmark(_: &str) {}
    pub fn rmark_lite(_: &str) {}
    pub fn tmark(_: &str) {}
    pub fn tmark_seq(_: &str, _: usize) {}
}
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

pub use ledger::Stage;
pub use protocol::STAGE_ORDER;

#[path = "../../../../crates/mprove/src/pcs.rs"]
pub mod pcs;
#[path = "../../../../crates/mprove/src/preprocess.rs"]
pub mod preprocess;
pub mod memstages {
    include!(concat!(env!("OUT_DIR"), "/rom_bit_table.rs"));
}
