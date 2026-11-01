//! Exact-source composition experiment, using the existing common PCS.
//! Owner modules are compiled unchanged from immutable git objects by build.rs.
//! This does not activate a production protocol or add a commitment wrapper.
pub use mprove::{memshape256, memstages, wire};
include!(concat!(env!("OUT_DIR"), "/owners.rs"));

// Only timing hooks are absent from this standalone diagnostic. No transcript
// or arithmetic operation is replaced; all cryptographic modules are reused.
pub(crate) mod c3 {
    pub fn tmark(_: &str) {}
    pub fn rmark_lite(_: &str) {}
    pub fn tmark_seq(_: &str, _: usize) {}
}
pub(crate) fn rayon_pool_init() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| { let _ = rayon::ThreadPoolBuilder::new().num_threads(4).build_global(); });
}
pub(crate) fn fill_threads() -> usize { 4 }

#[cfg(test)]
mod tests;
#[cfg(test)]
mod accounting;
#[cfg(all(test, feature = "virtual-memory-owner"))]
mod virtual_tests;
