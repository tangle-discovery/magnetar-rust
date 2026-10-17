//! mvm — ELF64 loader/validator and the RV64I execution ABI ground truth.
//!
//! Modules:
//! - [`abi`]: binding constants, [`abi::Fault`], [`abi::Outcome`].
//! - [`sha256`]: local SHA-256 for the program digest (see module docs).

pub mod abi;
pub mod decode;
pub mod elf;
pub mod interp;
mod sha256;
