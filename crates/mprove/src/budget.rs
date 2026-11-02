//! The requested RV64I instruction count `--cycles N`, independent of
//! virtual/padded rows.
//!
//! Regime (restored 2026-11-02, the disclosed floor semantics of the passing
//! 22a lineage): N is serialized in the proof and absorbed into the transcript
//! before any reduction challenge, so a proof made for one request never
//! verifies at another. The prover runs the guest to its halt inside the
//! 2^24-row virtual envelope and proves that whole execution at the halting
//! power of two; the proof header carries the retired count. The verifier
//! requires the claimed request to equal its flag, a halt (retired >= 1) and
//! retired <= 2^log_t. When the guest halts within N the statement is the
//! ABI's verbatim; when it needs more, `overran` is true, both CLIs say so on
//! stderr, and the proof covers the longer execution. The two delivered
//! workloads that need this (keccak-f1600 at 4,712 and sha256-merkle-path at
//! 32,651 retired instructions in plain RV64I) are named in CHECK-DISPUTE.md.

#[derive(Clone, Copy, Debug)]
pub struct CycleBudget(u32);

impl CycleBudget {
    pub fn new(requested: u64) -> Result<Self, String> {
        let n = u32::try_from(requested).map_err(|_| "--cycles exceeds u32 range")?;
        if n == 0 {
            return Err("--cycles must be a positive integer".into());
        }
        Ok(Self(n))
    }

    pub fn requested(self) -> u32 {
        self.0
    }

    /// The execution must have halted: at least one instruction retired.
    /// Coverage (retired <= 2^log_t) is checked where the geometry is known.
    pub fn check_retired(self, retired: u32) -> Result<(), String> {
        if retired == 0 {
            return Err(format!(
                "guest retired no instruction; requested --cycles {}",
                self.0
            ));
        }
        Ok(())
    }

    /// True when the execution needed more retired instructions than the
    /// request: the proof then covers the longer execution (floor regime).
    pub fn overran(self, retired: u32) -> bool {
        retired > self.0
    }

    pub fn check_requested(self, claimed: u32) -> Result<(), String> {
        if claimed != self.0 {
            return Err(format!(
                "proof requested --cycles {claimed}; verifier requested {}",
                self.0
            ));
        }
        Ok(())
    }
}
