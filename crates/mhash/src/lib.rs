//! mhash: hashing and Fiat-Shamir transcript for Magnetar.
//!
//! - [`sha2`]: FIPS 180-4 SHA-256 — delegated to the vendored `sha2` crate
//!   (0.11.1, RustCrypto; SHA-NI backend, runtime detected)
//! - [`keccak`]: Keccak-f[1600], SHA3-256/384/512, incremental SHAKE256 (ours; the
//!   `keccak` crate measured 1.26x on the permutation but Keccak is not on
//!   the host hot path — see docs/library-choices.md)
//! - [`merkle`]: SHA-256 Merkle tree with domain-separated leaf/node framing
//! - [`transcript`]: SHA-256 chain transcript per docs/core-contracts.md §mhash
//! - [`dom`]: domain tag registry
//!
//! std-only otherwise; the vendored sha2 tree (sha2, digest, crypto-common,
//! block-buffer, hybrid-array, typenum, cfg-if, cpufeatures, libc for the
//! runtime CPU-detection path) lives in vendor/ with sources pinned to
//! upstream commits in docs/library-choices.md.

pub mod dom;
pub mod keccak;
pub mod merkle;
pub mod sha2;
pub mod shani;
pub mod transcript;

pub use keccak::{keccak_f1600, sha3_256, sha3_384, sha3_512, Shake256};
pub use merkle::{
    merkle_leaf, merkle_leaf_x4, merkle_node, merkle_node_x4, merkle_open, merkle_root,
    merkle_verify, Merkle,
};
pub use sha2::{sha256, LeafMidstate, Sha256};
pub use shani::{compress256_x2, compress256_x4};
pub use transcript::Transcript;
