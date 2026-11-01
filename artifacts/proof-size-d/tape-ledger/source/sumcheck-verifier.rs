        &mut self,
        ts: &mut impl ChallengeSource,
        dom: u32,
        round_poly: &[F256],
        max_deg: usize,
    ) -> Result<F256, SumcheckError> {
        self.round_with(ts, dom, round_poly, max_deg)
    }

    /// Generic-challenges variant of [`SumcheckVerifier::round`] (Amendment
    /// v2.2 ruling 6): check the round polynomial, sample `r` (F256) from
    /// `ts` under `dom`, fold the running claim with `r`, return `r`.
    pub fn round_with<S: ChallengeSource>(
        &mut self,
        ts: &mut S,
        dom: u32,
        round_poly: &[F256],
        max_deg: usize,
    ) -> Result<F256, SumcheckError> {
        self.verify_sum(round_poly, max_deg)?;
        absorb_round(
            ts,
            dom,
            self.rounds_left + self.challenges.len(),
            self.challenges.len(),
            max_deg,
            round_poly,
        );
        let r = ts.challenge_field256(dom);
        self.fold(round_poly, r);
        Ok(r)
    }

    /// Check one round polynomial WITHOUT sampling: it must have exactly
    /// `max_deg + 1` monomial coefficients and satisfy the sum-check
    /// identity `p(0) + p(1) == running claim` (in coefficients,
    /// `SUM_{j >= 1} c_j == claimed`; c_0 cancels in characteristic 2).
    /// Split out for lockstep verifiers that sample one challenge for
    /// several relations (ruling 6).
    pub fn verify_sum(&self, round_poly: &[F256], max_deg: usize) -> Result<(), SumcheckError> {
        if round_poly.len() != max_deg + 1 {
            return Err(SumcheckError::DegreeTooHigh);
        }
        let mut s = F256::ZERO;
        for &c in round_poly.iter().skip(1) {
            s = s.add(c);
        }
        if s != self.running {
            return Err(SumcheckError::RoundSumMismatch);
        }
        Ok(())
    }

    /// Fold the running claim with an externally supplied challenge:
    /// `running <- p(r) = SUM_j c_j r^j`; `r` is recorded in
    /// [`SumcheckVerifier::challenges`]. Companion of [`Self::verify_sum`].
    pub fn fold(&mut self, round_poly: &[F256], r: F256) {
        let mut acc = F256::ZERO;
        let mut xp = F256::ONE;
        for &c in round_poly {
            acc = acc.add(xp.mul(c));
            xp = xp.mul(r);
        }
        self.running = acc;
        self.challenges.push(r);
        self.rounds_left = self.rounds_left.saturating_sub(1);
    }

    /// The current running claim (the value the next round polynomial must
    /// sum to); starts at `claimed_sum` and becomes `p(r)` after each round.
    pub fn running_claim(&self) -> F256 {
        self.running
    }

    /// Closing check: the final claim rebuilt from the terminal factor
    /// evaluations must equal the last round polynomial evaluated at the last
    /// challenge.
pub fn verify_sched(
    claimed_sum: F256,
    round_polys: &[Vec<F256>],
    rdegs: &[usize],
    rebuilt_final: F256,
    ts: &mut impl ChallengeSource,
    dom: u32,
) -> Result<Vec<F256>, SumcheckError> {
    if round_polys.len() != rdegs.len() {
        return Err(SumcheckError::BadShape);
    }
    let mut v = SumcheckVerifier::new(claimed_sum, round_polys.len());
    for (rp, &d) in round_polys.iter().zip(rdegs.iter()) {
        v.round(ts, dom, rp, d)?;
    }
    v.final_check(rebuilt_final)?;
    Ok(v.challenges)
}

/// Fused linear-time engine for the R1CS outer sum-check
/// `sum_x eq(tau, x) * (Az(x)*Bz(x) + Cz(x))` (characteristic 2: the
