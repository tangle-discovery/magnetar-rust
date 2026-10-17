//! Domain-separation tag registry (4-byte constants, big-endian on the wire).
//!
//! Registry table — assignments in use by mhash; new tags are added by the
//! director only (docs/core-contracts.md §mhash):
//!
//! | constant             | value       | purpose                                 |
//! |----------------------|-------------|-----------------------------------------|
//! | DOM_TRANSCRIPT_INIT  | 0x5453_4900 | transcript genesis / init framing       |
//! | PROOF_INIT           | 0x5052_4900 | proof initialization ("PRI")            |
//! | VS_OUTER             | 0x5653_4F00 | Virtual Spartan outer sumcheck ("VSO")  |
//! | VS_INNER             | 0x5653_4900 | Virtual Spartan inner sumcheck ("VSI")  |
//! | TWIST                | 0x5457_5400 | twist register/ram/tape stage ("TWT")   |
//! | ROUTER               | 0x5254_5200 | router shift/store stage ("RTR")        |
//! | SHOUT                 | 0x5348_5400 | shout stage ("SHT")                     |
//! | MOSAIC               | 0x4D4F_5300 | mosaic stage ("MOS")                    |
//! | PCS                  | 0x5043_5300 | polynomial commitment layer ("PCS")     |
//! | ROM                  | 0x524F_4D00 | rom segment ("ROM")                     |
//! | RAM0                 | 0x5241_4D00 | ram0 segment ("RAM")                    |

pub const DOM_TRANSCRIPT_INIT: u32 = 0x5453_4900;
pub const PROOF_INIT: u32 = 0x5052_4900;
pub const VS_OUTER: u32 = 0x5653_4F00;
pub const VS_INNER: u32 = 0x5653_4900;
pub const TWIST: u32 = 0x5457_5400;
pub const ROUTER: u32 = 0x5254_5200;
pub const SHOUT: u32 = 0x5348_5400;
pub const MOSAIC: u32 = 0x4D4F_5300;
pub const PCS: u32 = 0x5043_5300;
pub const ROM: u32 = 0x524F_4D00;
pub const RAM0: u32 = 0x5241_4D00;
