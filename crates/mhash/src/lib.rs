//! mhash: hashing and Fiat-Shamir transcript for Magnetar.
//!
//! - [`sha2`]: FIPS 180-4 SHA-256, portable + SHA-NI (runtime detected)
//! - [`keccak`]: Keccak-f[1600], SHA3-256, incremental SHAKE256
//! - [`merkle`]: SHA-256 Merkle tree with domain-separated leaf/node framing
//! - [`transcript`]: SHA-256 chain transcript per docs/core-contracts.md §mhash
//! - [`dom`]: domain tag registry
//!
//! std-only, zero external crates; the only `unsafe` lives in
//! [`sha2::sha_ni`] behind runtime CPU detection with the portable path
//! always available.

pub mod dom;
pub mod keccak;
pub mod merkle;
pub mod sha2;
pub mod transcript;

pub use keccak::{keccak_f1600, sha3_256, Shake256};
pub use merkle::{merkle_leaf, merkle_node, merkle_open, merkle_root, merkle_verify, Merkle};
pub use sha2::{sha256, Sha256};
pub use transcript::Transcript;
