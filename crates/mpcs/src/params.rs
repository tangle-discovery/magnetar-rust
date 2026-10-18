//! Ligerito / MosaicPCS parameter schedule (worker W3: parameter + soundness analyst).
//!
//! Derivation authority: `docs/SOUNDNESS.md` rows 12-16 and
//! `pages/magnetar-rust/pcs/params.md` (knowledge page). Every constant below
//! traces to an inequality shown there; nothing here rests on a proximity-gap
//! conjecture.
//!
//! # Schedule rules (mirroring `docs/sources/Ligerito.jl/src/configs.jl`)
//!
//! The table committed is `2^n` K-elements (`n = params_for_log_len` argument).
//! `dims[i] = (mu_i, nu_i)` chops the level-`i` vector (length `2^{mu_i + nu_i}`,
//! only level 0 uses the full table; deeper levels re-chop the folded vector of
//! length `2^{mu_{i-1}}`) into a `2^{mu_i} x 2^{nu_i}` matrix; each column is a
//! message of `k = 2^{mu_i}` K-elements RS-extended by 4x (rate 1/4,
//! `log_inv_rate = 2`) over the tower-subspace domain, so the Merkle tree has
//! `4 * 2^{mu_i}` leaves and path length `mu_i + 2`.
//!
//! * `mu_0 + nu_0 = n`, `nu_0 in 6..=8`, picked by minimizing
//!   [`modeled_bytes_per_opening`] over all admissible schedules.
//! * deeper levels: `mu_i + nu_i = mu_{i-1}`, `nu_i in 3..=5`, stopping at the
//!   first `mu_i <= 15` (the schedule "bottoms out").
//! * single level (`R = dims.len() - 1 = 0`) exactly when `n - nu_0 <= 12`.
//!
//! Julia analogues (`configs.jl`, `inv_rate = 4` throughout): their n=20
//! `(2^14,2^6)` top + one recursive `(2^10,2^4)` level and n=24
//! `(2^18,2^6)` top + `(2^14,2^4),(2^10,2^4)` levels have the same shape as
//! ours; they hardcode `(2^mu, 2^nu)` pairs and bottom out at mu in {10,11},
//! we store logs and stop at the first `mu <= 15` chosen by the size model.
//!
//! # Query count S = 64
//!
//! Rows 12-15 of `docs/SOUNDNESS.md` at the worst deployed size (n = 17, so
//! l = 24, l' = 17, mu_0 = 11, R = 0) sum to (units of 2^-128):
//!
//! ```text
//! row 12  2l + 1                      = 49   (sharp linear-form S-Z; conservative 48 + Nc)
//! row 13  2l' + 2                     = 36
//! row 14  2*mu0 + S*(R+1) + R + 2     = 24 + S
//! row 15  4^{-S} + S*(R+1)            = 2^{128-2S} + S
//! ```
//!
//! Total `f(S) = 109 + 2S + 2^{128-2S} <= 256` (i.e. <= 2^-120) holds iff
//! `2S + 2^{128-2S} <= 147`: S = 61 gives 186 (fails), S = 62 gives 140 (first
//! success), S = 73 gives 146.0001 (last success), so the feasible window is
//! `S in [62, 73]` and its unique minimizer is S = 64 with
//! `f(64) = 238 <= 256` (18 units = 7% margin). S = 64 is also the unique
//! feasible value under the conservative row-12 form with Nc = 19 components
//! (`2S + 2^{128-2S} <= 129`). The Ligerito authors ship S = 148
//! (`Ligerito.jl`); we need less because our opened rows are rate-1/4 RS
//! codeword rows over a 128-bit field.
//!
//! # Modeled bytes per opening (S = 64, D6 F256 composition)
//!
//! `B(n) = S*2^{nu_0}*16 + sum_{i>=1} S*2^{nu_i+1}*16 + S*sum_i (mu_i+2)*32
//! + 3*32*mu0 + 32*R + 32` (rows — level 0 F128, deeper levels the component
//! split — + Merkle paths + F256 round messages + roots + the F256 final w;
//! pcs-design §4/§9).
//!
//! ```text
//! n   dims                    B(n) bytes   ~KiB
//! 12  [(6,6)]                   82528      80.6
//! 13  [(7,6)]                   84672      82.7
//! 14  [(8,6)]                   86816      84.8
//! 15  [(9,6)]                   88960      86.9
//! 16  [(10,6)]                  91104      89.0
//! 17  [(11,6)]                  93248      91.1
//! 18  [(12,6)]                  95392      93.2
//! 19  [(13,6),(10,3)]          138528     135.3
//! 20  [(14,6),(11,3)]          142720     139.4
//! 21  [(15,6),(12,3)]          146912     143.5
//! 22  [(16,6),(13,3)]          151104     147.6
//! 23  [(17,6),(14,3)]          155296     151.7
//! 24  [(18,6),(15,3)]          159488     155.8
//! ```
//!
//! Growth 2^12 -> 2^14 table entries: 86816 / 82528 = 1.052 < 1.5.

/// Number of query positions opened per committed level: S = 64.
/// Minimum feasible value is 62 (see module docs); 64 is the unique minimizer
/// of the PCS-stack error at the worst size.
pub const QUERIES: usize = 64;

/// Minimum S satisfying rows 12-15 total <= 2^-120 at n = 17, l = 24 (sharp
/// row-12 bound): `2S + 2^{128-2S} <= 147` first holds at S = 62.
pub const MIN_QUERIES: usize = 62;

/// log2 of the inverse rate: 2 means rate 1/4 (codeword length 4 * 2^{mu_i}).
pub const LOG_INV_RATE: u32 = 2;

/// Ligerito commitment parameters for a table of `2^n` K-elements.
///
/// `dims[i] = (mu_i, nu_i)`; `R = dims.len() - 1` deeper commitments beyond
/// the top level; `queries` = S positions opened per level; `log_inv_rate` = 2.
pub use crate::commit::LigeritoParams;

impl LigeritoParams {
    /// Number of levels minus one (deeper commitments after the top level).
    pub fn r(&self) -> usize {
        self.dims.len() - 1
    }
}

/// Modeled proof bytes per opening (pcs-design §4 size model under the D6
/// F256 composition, §9): level-0 opened rows are F128 (2^{nu_0} K-elements,
/// 16 B each); levels i >= 1 open the component split (2^{nu_i + 1} K per
/// row); Merkle paths of length log2(4*2^{mu_i}) = mu_i + 2 per query; round
/// messages are 3 F256 (32 B) per round; deeper roots 32 B each; final w is
/// one F256 (32 B).
pub fn modeled_bytes_per_opening(p: &LigeritoParams) -> u64 {
    let s = p.queries as u64;
    let mut bytes: u64 = 0;
    for (i, &(mu, nu)) in p.dims.iter().enumerate() {
        let cols = if i == 0 { 1u64 << nu } else { 1u64 << (nu + 1) };
        bytes += s * cols * 16; // opened rows
        bytes += s * (mu as u64 + 2) * 32; // Merkle paths of length log2(4*2^{mu_i}) = mu_i + 2
    }
    let mu0 = p.dims[0].0 as u64;
    let r = p.r() as u64;
    bytes += 3 * 32 * mu0; // round messages: 3 F256 coefficients x mu0 rounds
    bytes += 32 * r; // deeper-level roots absorbed during open
    bytes += 32; // final w (F256)
    bytes
}

/// All admissible `(mu, nu)` schedules for a table of `2^n` K-elements.
///
/// Admissible: `mu_0 + nu_0 = n`, `nu_0 in 6..=8`; if `mu_0 <= 12` the
/// schedule stops (R = 0), otherwise deeper levels `(mu_i, nu_i)` with
/// `mu_i + nu_i = mu_{i-1}`, `nu_i in 3..=5`, stopping at the first
/// `mu_i <= 15`.
fn admissible_schedules(n: u32) -> Vec<Vec<(u32, u32)>> {
    let mut out = Vec::new();
    for nu0 in 6..=8u32 {
        if nu0 > n {
            continue;
        }
        let mu0 = n - nu0;
        let mut sched = vec![(mu0, nu0)];
        if mu0 <= 12 {
            out.push(sched);
            continue;
        }
        extend_schedule(&mut sched, &mut out);
    }
    out
}

/// Append deeper levels to `sched` (whose last mu exceeds 15 is handled by the
/// caller stopping earlier): every continuation with `nu in 3..=5` that stops
/// at the first `mu <= 15` is emitted.
fn extend_schedule(sched: &mut Vec<(u32, u32)>, out: &mut Vec<Vec<(u32, u32)>>) {
    let prev_mu = sched.last().map(|&(mu, _)| mu).unwrap_or(0);
    for nu in 3..=5u32 {
        let mu = prev_mu - nu;
        sched.push((mu, nu));
        if mu <= 15 {
            out.push(sched.clone());
        } else {
            extend_schedule(sched, out);
        }
        sched.pop();
    }
}

/// Parameters for a table of `2^n` K-elements (`n >= 6`): among all
/// admissible schedules, the lexicographically first one minimizing
/// [`modeled_bytes_per_opening`] at `queries = QUERIES`.
pub fn params_for_log_len(n: u32) -> LigeritoParams {
    assert!(n >= 6, "tables shorter than 2^6 K-elements are not supported");
    let schedules = admissible_schedules(n);
    let mut best: Option<(Vec<(u32, u32)>, u64)> = None;
    for dims in schedules {
        let candidate = LigeritoParams {
            dims: dims.clone(),
            queries: QUERIES,
            log_inv_rate: LOG_INV_RATE,
        };
        let bytes = modeled_bytes_per_opening(&candidate);
        let better = match &best {
            None => true,
            Some((b, bbytes)) => bytes < *bbytes || (bytes == *bbytes && dims < *b),
        };
        if better {
            best = Some((dims, bytes));
        }
    }
    let (dims, _) = best.expect("at least one admissible schedule exists for n >= 6");
    LigeritoParams {
        dims,
        queries: QUERIES,
        log_inv_rate: LOG_INV_RATE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Rows 12-15 stack at the worst size (n = 17, l = 24, l' = 17, mu0 = 11,
    /// R = 0), in units of 2^-128, as a function of S (sharp row-12 bound):
    /// f(S) = (2l + 1) + (2l' + 2) + (2*mu0 + S + 2) + (2^{128-2S} + S).
    fn pcs_stack_units(s: u64) -> u128 {
        let l: u128 = 24;
        let lp: u128 = 17;
        let mu0: u128 = 11;
        let field_terms = (2 * l + 1) + (2 * lp + 2) + (2 * mu0 + s as u128 + 2) + s as u128;
        // 2^{128-2S}, ceiled at 1 when the exponent is negative (S > 64).
        let shift = 128u64.saturating_sub(2 * s) as u32;
        let query_term = 1u128.checked_shl(shift).unwrap_or(u128::MAX);
        field_terms.saturating_add(query_term)
    }

    #[test]
    fn queries_meet_derived_minimum() {
        // Solve 2S + 2^{128-2S} <= 147 over the integers: S = 61 fails (186),
        // S = 62 is the first success (140), S = 73 the last (146.0001).
        for s in 0..=61 {
            assert!(
                pcs_stack_units(s) > 256,
                "S = {} must not yet achieve 2^-120",
                s
            );
        }
        for s in MIN_QUERIES as u64..=73 {
            assert!(
                pcs_stack_units(s) <= 256,
                "S = {} must achieve 2^-120",
                s
            );
        }
        assert!(QUERIES >= MIN_QUERIES);
        // S = 64 is the unique minimizer and has margin: 238 <= 256.
        assert_eq!(pcs_stack_units(QUERIES as u64), 238);
        for s in MIN_QUERIES as u64..=73 {
            if s != QUERIES as u64 {
                assert!(pcs_stack_units(s) > pcs_stack_units(QUERIES as u64));
            }
        }
    }

    #[test]
    fn schedule_constraints_hold_for_8_to_24() {
        for n in 8..=24u32 {
            let p = params_for_log_len(n);
            assert_eq!(p.log_inv_rate, 2, "rate 1/4 everywhere (n = {})", n);
            assert_eq!(p.queries, QUERIES, "n = {}", n);
            assert!(!p.dims.is_empty(), "n = {}", n);
            let (mu0, nu0) = p.dims[0];
            assert_eq!(mu0 + nu0, n, "top chop covers the table (n = {})", n);
            assert!((6..=8).contains(&nu0), "nu0 in 6..=8 (n = {})", n);
            // single level iff n - nu0 <= 12
            if p.dims.len() == 1 {
                assert!(n - nu0 <= 12, "n = {}", n);
            } else {
                assert!(n - nu0 > 12, "n = {}", n);
            }
            for i in 1..p.dims.len() {
                let (mu_i, nu_i) = p.dims[i];
                let (mu_prev, _) = p.dims[i - 1];
                assert_eq!(
                    mu_i + nu_i,
                    mu_prev,
                    "level {} re-chops the folded vector (n = {})",
                    i,
                    n
                );
                assert!((3..=5).contains(&nu_i), "nu_i in 3..=5 (n = {})", n);
            }
            let (last_mu, _) = *p.dims.last().unwrap();
            assert!(last_mu <= 15, "bottoms out with mu <= 15 (n = {})", n);
        }
    }

    #[test]
    fn chosen_schedule_minimizes_modeled_bytes() {
        for n in 8..=24u32 {
            let p = params_for_log_len(n);
            let chosen = modeled_bytes_per_opening(&p);
            for dims in admissible_schedules(n) {
                let other = LigeritoParams {
                    dims,
                    queries: QUERIES,
                    log_inv_rate: LOG_INV_RATE,
                };
                let b = modeled_bytes_per_opening(&other);
                assert!(
                    chosen <= b,
                    "chosen {} B not minimal vs {:?} {} B at n = {}",
                    chosen,
                    other.dims,
                    b,
                    n
                );
            }
        }
    }

    #[test]
    fn size_table_matches_doc_comment() {
        let expected: &[(u32, u64)] = &[
            (12, 82528),
            (13, 84672),
            (14, 86816),
            (15, 88960),
            (16, 91104),
            (17, 93248),
            (18, 95392),
            (19, 138528),
            (20, 142720),
            (21, 146912),
            (22, 151104),
            (23, 155296),
            (24, 159488),
        ];
        for &(n, bytes) in expected {
            assert_eq!(
                modeled_bytes_per_opening(&params_for_log_len(n)),
                bytes,
                "n = {}",
                n
            );
        }
    }

    #[test]
    fn growth_12_to_14_under_1_5x() {
        let b12 = modeled_bytes_per_opening(&params_for_log_len(12));
        let b14 = modeled_bytes_per_opening(&params_for_log_len(14));
        assert!(3 * b12 > 2 * b14, "b14/b12 = {} must stay under 1.5", b14 as f64 / b12 as f64);
    }

    #[test]
    fn worst_size_is_single_level() {
        // Worst deployed size: n = 17 (witness packing at T = 2^20 gives
        // l = 24, l' = 17; ROM/RAM0 at 2^24 words pack to 2^17 K-elements).
        let p = params_for_log_len(17);
        assert_eq!(p.dims, vec![(11, 6)]);
        assert_eq!(p.r(), 0);
    }
}
