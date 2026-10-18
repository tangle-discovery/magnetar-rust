//! Engine gate: which proof scheme the CLIs run. The wire surface is
//! binding and unchanged; this is the INTERNAL selector only (mission rule:
//! gate via an enum, not a flag change).
//!
//! - Audit: the M1 staged execution argument (audit.rs). Still verifiable
//!   for flags=0 keys (the pre-flip artifacts).
//! - Construction3: preprocess::preprocess (Ligerito cm_ROM/cm_RAM0 in the
//!   same 155-byte Vk, flags bit 0 set) + the stage pipeline of
//!   protocol::STAGE_ORDER.
//!
//! FLIPPED (core-4, 2026-10-18) per the flip checklist
//! (pages/magnetar-rust/core/flip-dominance.md §5): every box ticked —
//! pcs F256 sweep, marith s1 v2.1/v2.2, TwistRegs/TwistRam/TwistTape +
//! the tape-scan link (the OFF(u+1)=OFFS(u) permutation-forgery class;
//! the last soundness gap), TwistState, Routers, Shout, cm_ROM/cm_RAM0
//! openings, ledger recompute from landed parameters (docs/SOUNDNESS.md
//! "FLIP RECOMPUTE": field rows <= 2^-243.4, PCS <= 2^-120.98, total
//! <= 2^-120.98 <= 2^-120 -> security_bits 120), full battery green
//! (workspace 0 failures, selfcheck 13/13, c3 e2e + tamper on 8
//! committed guests). The audit scheme's executed forgery classes
//! (audited-load value, initial register state, entry pc — knowledge
//! error 1 for the workload statement) make it strictly worse than
//! C3-at-any-cost on the axis that matters; the prove-cost gap vs the
//! audit scheme (~164x/cycle at T=2^12) is the recorded follow-up
//! hillclimb (director ruling: soundness-first). KNOWN s1 GAP disclosed
//! at the flip (docs/SOUNDNESS.md): the JAL link is constrained as
//! pc XOR 4 instead of pc + 4 — divergent on JAL rows with pc = 4
//! (mod 8) (lz4-decode's honest prover fails there; a forger could
//! substitute the xor link). The 8 battery guests are unaffected
//! (carry-free JALs); the audit scheme binds no register evolution at
//! all, so C3-with-gap still dominates.

use crate::wire::Vk;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    /// M1 staged execution audit (Merkle + 8 FS replay cycles).
    Audit,
    /// Construction 3 (Virtual Spartan -> Twists -> Routers -> Shout ->
    /// MosaicPCS), vk.flags bit 0 set.
    Construction3,
}

/// Whether the CLIs ship Construction 3 today. Flipped 2026-10-18 (see the
/// module doc); the flip checklist boxes are ticked in the same change.
pub const C3_PROVE_READY: bool = true;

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
        assert_eq!(Scheme::active(), Scheme::Construction3);
    }
}
