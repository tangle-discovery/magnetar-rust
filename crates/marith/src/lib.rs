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
//!   `next_rows` (Remark 4: A,B evaluate on the current instance, C on the
//!   NEXT; chaining rows linear). ZCols/build_z fix z = (w,1,x,bc),
//!   bc = entry_micro_pc || N.
//! - `s1`/`s2`: builders (Layout, MachineConfig, &ZCols) -> matrices +
//!   ConstraintRegistry (stable u32 ids; `table()` renders the registry).
//! - `trace`: build_trace(records, input, layout) -> W rows + aux vectors.
//! - `boundary`: initial/final linear forms; `fold_final_tape` is the
//!   verifier-side O(|out|) final-tape-memory fold.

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
