//! Protocol skeleton — Construction 3 stage sequencing for Magnetar.
//!
//! Transcript order is binding (paper §5.5 + amendment v2.1):
//!   0. cm_G commitment absorbed (arrives with mpcs).
//!   1. Virtual Spartan      -> one claim per witness segment (mspartan).
//!   2. BinaryTwist registers -> one-hot + increment claims (+ index claims).
//!   3. BinaryTwist RAM       -> one-hot + increment claims + fresh Inc claim
//!      (the fresh claim doubles as BinaryRouter-store input).
//!   4. BinaryTwist tape      -> output-tape consistency vs public output.
//!   4b. BinaryTwist state (v2.1): degenerate single-cell instance; final
//!      state bound by the all-cycles prefix-XOR sum-check on inc.state.
//!   5. BinaryRouter shifts; BinaryRouter stores (on the fresh Inc claim).
//!   6. BinaryShout bytecode  -> one-hot fetch claims + ROM openings.
//!   7. MosaicPCS: lift to G, alpha-batch, ring-switch, ONE PCS evaluation
//!      argument against cm_G; ROM/RAM0 openings against preprocess keys.
//!
//! Per amendment v2.1 there is NO next-multilinear-extension or boundary
//! sum-check: SIMD instances are fully uniform, x = 32 input bytes only,
//! initial state enters as Twist-state M0 constants.

use crate::ledger::Stage;

/// The binding order of stages in the transcript and in proof.bin sections.
/// `wire::SECTION_*` values are indexes into this table (minus one).
pub const STAGE_ORDER: [Stage; 9] = [
    Stage::VirtualSpartan,
    Stage::TwistRegs,
    Stage::TwistRam,
    Stage::TwistTape,
    Stage::TwistState,
    Stage::RouterShift,
    Stage::RouterStore,
    Stage::Shout,
    Stage::Mosaic,
];

/// Sanity: section ids in wire.rs are exactly STAGE_ORDER indexes + 1.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire;

    #[test]
    fn sections_match_stage_order() {
        assert_eq!(wire::SECTION_VS, 1);
        assert_eq!(wire::SECTION_TWIST_REGS, 2);
        assert_eq!(wire::SECTION_TWIST_RAM, 3);
        assert_eq!(wire::SECTION_TWIST_TAPE, 4);
        assert_eq!(wire::SECTION_TWIST_STATE, 5);
        assert_eq!(wire::SECTION_ROUTER_SHIFT, 6);
        assert_eq!(wire::SECTION_ROUTER_STORE, 7);
        assert_eq!(wire::SECTION_SHOUT, 8);
        assert_eq!(wire::SECTION_MOSAIC, 9);
        // Rom and Ram0 openings are not protocol-order sections; they ride
        // inside the Mosaic section alongside the PCS argument.
        assert!(wire::SECTION_MOSAIC < 10);
    }
}
