//! mvm — ELF64 loader/validator and the RV64I execution ABI ground truth.
//!
//! Modules:
//! - [`abi`]: binding constants, [`abi::Fault`], [`abi::Outcome`].
//! - [`sha256`]: local SHA-256 for the program digest (see module docs).
//! - [`elf`]: ELF64 loader/validator, [`elf::Program`] read model,
//!   [`elf::testutil`] test-ELF builder.
//! - [`decode`]: RV64I decoder (frozen `Inst` API).
//! - [`interp`]: the plain RV64I interpreter (run / run_traced).
//! - [`virt`]: RV64I → virtual-instruction expansion (docs/VIRTUAL-ISA.md).
//! - [`rom`]: ROM row layout, padded bytecode table, column accessors.
//! - [`micro`]: the micro-executor emitting per-virtual-cycle StepRecords.

pub mod abi;
pub mod decode;
pub mod elf;
pub mod interp;
pub mod micro;
pub mod rom;
mod sha256;
pub mod virt;
