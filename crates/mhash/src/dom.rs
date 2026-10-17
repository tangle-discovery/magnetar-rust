//! Domain-separation tag registry (4-byte constants, big-endian on the wire).
//!
//! Registry table — assignments in use; new tags are added by the director
//! only (docs/core-contracts.md §mhash). All values are pairwise distinct;
//! keep this table in sync when adding a tag (Amendment v2.2 ruling 4:
//! mhash::dom is the single domain-tag registry, including the mspartan
//! 0x0051-0x0053 range lifted in from mspartan's local `dom` module).
//!
//! | constant             | value       | purpose                                        |
//! |----------------------|-------------|------------------------------------------------|
//! | DOM_TRANSCRIPT_INIT  | 0x5453_4900 | transcript genesis / init framing              |
//! | PROOF_INIT           | 0x5052_4900 | proof initialization ("PRI")                   |
//! | VSO                  | 0x5653_4F00 | transcript-level VS outer challenge ("VSO")    |
//! | VSI                  | 0x5653_4900 | transcript-level VS inner challenge ("VSI")    |
//! | TWIST                | 0x5457_5400 | twist register/ram/tape stage ("TWT")          |
//! | ROUTER               | 0x5254_5200 | router shift/store stage ("RTR")               |
//! | SHOUT                | 0x5348_5400 | shout stage ("SHT")                            |
//! | MOSAIC               | 0x4D4F_5300 | mosaic stage ("MOS")                           |
//! | PCS                  | 0x5043_5300 | polynomial commitment layer ("PCS")            |
//! | ROM                  | 0x524F_4D00 | rom segment ("ROM")                            |
//! | RAM0                 | 0x5241_4D00 | ram0 segment ("RAM")                           |
//! | SPARTAN_TAU          | 0x0051_0001 | Construction 1 tau challenge                   |
//! | SPARTAN_OUTER        | 0x0051_0002 | Construction 1 outer sumcheck round            |
//! | SPARTAN_R            | 0x0051_0003 | Construction 1 batching challenge r            |
//! | SPARTAN_INNER        | 0x0051_0004 | Construction 1 inner sumcheck round            |
//! | SIMD_TAU             | 0x0052_0001 | SIMD extension (§4.2) tau challenge            |
//! | SIMD_OUTER           | 0x0052_0002 | SIMD extension outer sumcheck round            |
//! | SIMD_R               | 0x0052_0003 | SIMD extension batching challenge r           |
//! | SIMD_INNER           | 0x0052_0004 | SIMD extension inner sumcheck round            |
//! | VS_TAU_BIN           | 0x0053_0001 | Virtual Spartan bin-relation tau challenge     |
//! | VS_TAU_FLD           | 0x0053_0002 | Virtual Spartan fld-relation tau challenge     |
//! | VS_RINST             | 0x0053_0003 | Virtual Spartan instance-round challenge       |
//! | VS_RROW_BIN          | 0x0053_0004 | Virtual Spartan bin row-round challenge        |
//! | VS_RROW_FLD          | 0x0053_0005 | Virtual Spartan fld row-round challenge        |
//! | VS_ALPHA             | 0x0053_0006 | Virtual Spartan terminal batching alpha       |
//! | VS_INNER             | 0x0053_0007 | Virtual Spartan inner sumcheck round           |
//!
//! [DIV-note] the pre-VS_* registry names `VS_OUTER`/`VS_INNER`
//! (0x5653_4F00 / 0x5653_4900, "VSO"/"VSI") were renamed to `VSO`/`VSI`
//! when mspartan's wire-relevant `VS_INNER` (0x0053_0007) lifted into this
//! registry; values are unchanged and the old names had no protocol
//! (wire-relevant) users — logged in pages/magnetar-rust/core/questions.md.

pub const DOM_TRANSCRIPT_INIT: u32 = 0x5453_4900;
pub const PROOF_INIT: u32 = 0x5052_4900;
pub const VSO: u32 = 0x5653_4F00;
pub const VSI: u32 = 0x5653_4900;
pub const TWIST: u32 = 0x5457_5400;
pub const ROUTER: u32 = 0x5254_5200;
pub const SHOUT: u32 = 0x5348_5400;
pub const MOSAIC: u32 = 0x4D4F_5300;
pub const PCS: u32 = 0x5043_5300;
pub const ROM: u32 = 0x524F_4D00;
pub const RAM0: u32 = 0x5241_4D00;

// Construction 1 (base Spartan), lifted from mspartan::dom (Amendment v2.2
// ruling 4); values are wire-relevant and frozen.
pub const SPARTAN_TAU: u32 = 0x0051_0001;
pub const SPARTAN_OUTER: u32 = 0x0051_0002;
pub const SPARTAN_R: u32 = 0x0051_0003;
pub const SPARTAN_INNER: u32 = 0x0051_0004;
// SIMD extension (§4.2).
pub const SIMD_TAU: u32 = 0x0052_0001;
pub const SIMD_OUTER: u32 = 0x0052_0002;
pub const SIMD_R: u32 = 0x0052_0003;
pub const SIMD_INNER: u32 = 0x0052_0004;
// Virtual Spartan (§5.3, Construction 2).
pub const VS_TAU_BIN: u32 = 0x0053_0001;
pub const VS_TAU_FLD: u32 = 0x0053_0002;
pub const VS_RINST: u32 = 0x0053_0003;
pub const VS_RROW_BIN: u32 = 0x0053_0004;
pub const VS_RROW_FLD: u32 = 0x0053_0005;
pub const VS_ALPHA: u32 = 0x0053_0006;
// R3-M3 message tags: every prover message is absorbed (with these tags)
// before any challenge that depends on it. Registered by core lead (D6/R3-M3).
pub const VS_OUTER_POLY: u32 = 0x0053_0010; // lockstep outer round polys (bin then fld)
pub const VS_TERMINALS: u32 = 0x0053_0011; // the six terminal values v_{t,M}
pub const VS_INNER_POLY: u32 = 0x0053_0012; // inner sumcheck round polys
pub const VS_VW: u32 = 0x0053_0013; // the W-fold value v_w
pub const VS_VSEG: u32 = 0x0053_0014; // per-segment values v_i (prove->verify message)
pub const VS_INNER: u32 = 0x0053_0007;

#[cfg(test)]
mod tests {
    use super::*;

    /// Ruling 4: no two registry entries may share a value.
    #[test]
    fn registry_values_are_pairwise_distinct() {
        let tags = [
            DOM_TRANSCRIPT_INIT,
            PROOF_INIT,
            VSO,
            VSI,
            TWIST,
            ROUTER,
            SHOUT,
            MOSAIC,
            PCS,
            ROM,
            RAM0,
            SPARTAN_TAU,
            SPARTAN_OUTER,
            SPARTAN_R,
            SPARTAN_INNER,
            SIMD_TAU,
            SIMD_OUTER,
            SIMD_R,
            SIMD_INNER,
            VS_TAU_BIN,
            VS_TAU_FLD,
            VS_RINST,
            VS_RROW_BIN,
            VS_RROW_FLD,
            VS_ALPHA,
            VS_INNER,
        ];
        for i in 0..tags.len() {
            for j in (i + 1)..tags.len() {
                assert_ne!(tags[i], tags[j], "value collision at {i}/{j}");
            }
        }
    }
}
