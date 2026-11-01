//! marith — witness-layout registry, trace builder, and the two SIMD R1CS
//! relations s1 (over GF(2)) / s2 (over GF(2^128)) arithmetizing one virtual
//! cycle of the RV64I machine over one shared bit-witness (paper §5.1).
//!
//! Dependency DAG: `marith` depends ONLY on `mvm`.
//!
//! # Consumer guide (core/mspartan, memory)
//! - `layout`: SegId/AuxId (+ `.code()`/`from_code` for mpoly's
//!   `PolyId::Segment(u32)`), Layout (widths, aligned subcube bases,
//!   serialization), boundary forms, `public_input_poly`.
//! - `r1cs`: SparseR1cs<u8|u128> with `rows` (intra-instance) and
//!   `next_rows` (Remark-4 seam — MUST stay empty per v2.1: cross-cycle
//!   structure belongs to the memory-argument stages; the v22 gate in
//!   mprove rejects any relation that fills it). ZCols/build_z fix
//!   z = (w, 1, x) exactly (v2.2: no boundary-constant columns — the
//!   entry micro-pc and cycle bound bind through the public boundary
//!   forms in `boundary`/`layout`).
//! - `s1`/`s2`: builders (Layout, MachineConfig, &ZCols) -> matrices +
//!   ConstraintRegistry (stable u32 ids; `table()` renders the registry).
//! - `trace`: build_trace(records, input, layout) -> W rows + aux vectors.
//! - `boundary`: initial/final linear forms; `fold_final_tape` is the
//!   verifier-side O(|out|) final-tape-memory fold.

pub mod boundary;
pub mod cols;
pub mod constraints;
pub mod ecall_output;
pub mod kfield;
pub mod layout;
pub mod r1cs;
pub mod s1;
pub mod s2;
pub mod trace;
pub mod visa;
