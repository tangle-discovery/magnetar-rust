// Claim types (STUB mirror of mpoly's contract; swap at sync).
//
// ARCHITECTURE.md §"Shared claim types (mpoly)": every evaluation claim that flows
// between reductions carries a PolyId, a point, and a value; mprove's ledger wires
// producer → consumer. This local mirror keeps mmem self-contained until mpoly
// lands; the shape must stay compatible.

use crate::dep::field::K;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PolyId {
    /// One-hot address component (aux): index of the component within its sequence.
    OhComponent { seq: u16, comp: u16 },
    /// Packed increment column (aux), e.g. inc.ram / inc.tape.
    IncPacked { seq: u16 },
    /// Committed ROM column (preprocess commitment cm_ROM).
    Rom { col: u16 },
    /// Committed initial RAM0 column (preprocess commitment cm_RAM0).
    Ram0,
    /// Direct witness segment (store_copy / lowbits / tape / …).
    Segment(&'static str),
    /// Virtual polynomial discharged downstream (only inside a reduction chain).
    Virtual(&'static str),
}

#[derive(Clone, Debug)]
pub struct VirtualClaim {
    pub poly: PolyId,
    pub point: Vec<K>,
    pub value: K,
}
