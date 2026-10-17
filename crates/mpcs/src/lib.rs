//! mpcs — MosaicPCS / Ligerito polynomial commitment layer.
//!
//! Modules (design docs/pcs-design.md):
//! - [`tower`]: Artin–Schreier tower basis for the RS domains (§1).
//! - [`rs`]: additive FFT, rate-1/4 extension, Lagrange rows (§2).
//! - [`commit`]: Ligerito matrix commitment (§3).
//! - [`evalarg`]: the evaluation argument prover/verifier (§4).
//! - [`bench`]: commit/open/verify timing helpers (bin `ligbench`).
//! - [`mosaic`], [`ringswitch`], [`params`]: mosaic layer, ring switching and
//!   the soundness-modeled parameter schedule (owned by worker 3).

pub mod bench;
pub mod commit;
pub mod evalarg;
pub mod mosaic;
pub mod params;
pub mod ringswitch;
pub mod preprocess;
pub mod rs;
pub mod tower;
