//! Engine gate: which proof scheme the CLIs run. The wire surface is
//! binding and unchanged; this is the INTERNAL selector only (mission rule:
//! gate via an enum, not a flag change).
//!
//! - Audit: the M1 staged execution argument (audit.rs). Still the shipped
//!   path while Construction 3 does not yet dominate it.
//! - Construction3: preprocess::preprocess (Ligerito cm_ROM/cm_RAM0 in the
//!   same 155-byte Vk, flags bit 0 set) + the stage pipeline of
//!   protocol::STAGE_ORDER.
//!
//! FLIP RULE (recorded in pages/magnetar-rust/core/m3-engine.md): flip
//! C3_PROVE_READY to true only when the C3 pipeline binds MORE than the
//! audit argument does — i.e. when the VS segment claims are bound to cm_G
//! by the Mosaic+ringswitch+evalarg argument (step D) AND the fetch/ROM
//! binding (Shout) covers instruction authentication. Until then the audit
//! path ships and every landed C3 stage runs as library code + tests.

use crate::wire::Vk;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    /// M1 staged execution audit (Merkle + 8 FS replay cycles).
    Audit,
    /// Construction 3 (Virtual Spartan -> Twists -> Routers -> Shout ->
    /// MosaicPCS), vk.flags bit 0 set.
    Construction3,
}

/// Whether the CLIs ship Construction 3 today. See the flip rule above.
pub const C3_PROVE_READY: bool = false;

impl Scheme {
    /// The scheme a given vk was produced under.
    pub fn for_vk(vk: &Vk) -> Scheme {
        if vk.flags & 1 == 1 {
            Scheme::Construction3
        } else {
            Scheme::Audit
        }
    }

    /// The scheme the preprocess/prove CLIs actively emit.
    pub fn active() -> Scheme {
        if C3_PROVE_READY {
            Scheme::Construction3
        } else {
            Scheme::Audit
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gate_selects_by_flags() {
        let mut vk = crate::wire::Vk {
            security_bits: 120,
            flags: 0,
            program_sha256: [0; 32],
            cm_rom: [1; 32],
            log_rows_rom: 8,
            cols_rom: 194,
            cm_ram0: [2; 32],
            log_words_ram: 6,
            entry_micro_pc: 0,
            machine_config_hash: [3; 32],
        };
        assert_eq!(Scheme::for_vk(&vk), Scheme::Audit);
        vk.flags = 1;
        assert_eq!(Scheme::for_vk(&vk), Scheme::Construction3);
        assert_eq!(Scheme::active(), Scheme::Audit);
    }
}
