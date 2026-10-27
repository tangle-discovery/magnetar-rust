// mmem — BinaryTwist / BinaryShout / BinaryRouter (Magnetar memory & routing arguments).
//
// Owner: memory lead. Paper refs: docs/sources/magnetar-2026-2423.txt §4.4 (Twist/Shout,
// one-hotness ∆⋆, address virtualization) and §5.4 (BinaryRouter). Design doc: docs/MMEM.md.
//
// Until the core lead's mfield/mpoly/msumcheck land on main (sync), this crate develops
// against thin local stubs in `dep` that carry the ARCHITECTURE.md names. The swap at
// sync replaces `crate::dep::...` with the real crates; do NOT extend the stubs beyond
// what the reductions need.

#![deny(unsafe_op_in_unsafe_fn)]

pub mod addr;
pub mod claims;
pub mod dep;
pub mod onehot;
pub mod router;
pub mod shout;
pub mod tape;
pub mod twist;

pub use claims::{PolyId, VirtualClaim};

/// Integration surface (M3): claim mapping onto mpoly::VirtualClaim.
pub mod integration {
    pub use crate::claims::{to_virtual_claim, wrap, PolyIdShape};
}
