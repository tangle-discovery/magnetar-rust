//! marith — witness-layout registry, trace builder, and the two SIMD R1CS
//! relations s1 (over GF(2)) / s2 (over GF(2^128)) arithmetizing one virtual
//! cycle of the RV64I machine over one shared bit-witness (paper §5.1).
//!
//! Dependency DAG: `marith` depends ONLY on `mvm`.

pub mod cols;
pub mod boundary;
pub mod constraints;
pub mod kfield;
pub mod visa;
pub mod layout;
pub mod r1cs;
pub mod s1;
pub mod s2;
pub mod trace;
