//! Adapter to the EXISTING verifier-driven nine tape arguments and scan.
//! It neither changes their framing nor labels their residuals authenticated.
use super::*;
use crate::{memstages, memwire256 as memwire};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProducerEndpoints {
    pub tape: Vec<ComponentClaim>,
    /// Exact AUX roots/points from the original nine arguments and D1-D4.
    pub tape_auxiliary: Vec<ComponentClaim>,
    /// Exact scan priors and internal auxiliary claims, preserving native order.
    pub scan: Vec<ComponentClaim>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemainingClaims {
    pub producer: Vec<ComponentClaim>,
    /// Full source identities retained, never coerced to legacy stage tuples.
    pub sources: Vec<SourceClaim>,
}

pub fn scan_params(log_t: u32) -> memwire::TwistStageParams {
    memwire::TwistStageParams {
        a: 1,
        d: 1,
        n: log_t as usize,
        p: 1,
        log_words: 0,
        regs: false,
        inc_code: memwire::AUX_INC_SCAN,
        prior_row_low: true,
    }
}

pub fn scan_codes() -> Vec<u32> {
    vec![memstages::AUX_OFFW, memstages::AUX_OFFSW]
}

/// Start at the ROOT's authenticated C3 tape-stage transcript prefix. The
/// existing arguments retain all9 reduction degrees and both routed supports.
/// All returned roots must enter the common PCS/source consumer; omitting the
/// scan residuals leaves sequential order unauthenticated.
pub fn verify(
    log_t: u32,
    output: &[u8],
    tape: &memstages::TapeStageProof,
    scan: &memwire::TwistStageProof,
    ts: &mut Transcript,
) -> Result<ProducerEndpoints, String> {
    if log_t > 24 || output.len() > (1 << 20) || output.len() > (1usize << log_t) * 8 {
        return Err("Tape producer public geometry".into());
    }
    let log_output = output.len().max(1).next_power_of_two().trailing_zeros();
    let claims = memstages::verify_tape(
        log_t,
        log_output,
        output.len(),
        SegId::Tape.code(),
        7,
        output,
        tape,
        ts,
    )?;
    let mut out = ProducerEndpoints {
        tape: Vec::new(),
        tape_auxiliary: Vec::new(),
        scan: Vec::new(),
    };
    for claim in claims {
        if claim.0 == SegId::Tape.code() {
            if claim.1.len() != log_t as usize + 7 {
                return Err("producer Tape128 point shape".into());
            }
            out.tape.push(claim);
        } else {
            out.tape_auxiliary.push(claim);
        }
    }
    if out.tape.is_empty() {
        return Err("producer omitted Tape128 roots".into());
    }
    out.scan = memwire::twist_stage_verify(ts, &scan_params(log_t), &scan_codes(), scan)?
        .into_iter()
        .map(|c| (c.code, c.point, c.value))
        .collect();
    Ok(out)
}

impl ProducerEndpoints {
    /// Forward every non-Tape producer endpoint, plus every lower consumer
    /// endpoint. A caller must additionally authenticate all source premises.
    pub fn remaining_claims(
        &self,
        lowered: &[ConditionalReduction],
    ) -> Result<RemainingClaims, String> {
        if lowered.len() != self.tape.len() {
            return Err("omitted Tape consumer reduction".into());
        }
        if lowered
            .iter()
            .zip(&self.tape)
            .any(|(r, c)| r.consumed() != c)
        {
            return Err("Tape consumer source claim identity/point differs from producer".into());
        }
        let mut out = self.tape_auxiliary.clone();
        out.extend(self.scan.iter().cloned());
        let sources = lowered
            .iter()
            .flat_map(|r| r.claims.iter().cloned())
            .collect();
        Ok(RemainingClaims {
            producer: out,
            sources,
        })
    }
}
