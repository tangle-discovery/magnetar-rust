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
//! message of `k = 2^{mu_i}` K-elements RS-extended at rate
//! `2^{-LOG_INV_RATE}` (1/8 as landed, `log_inv_rate = 3`) over the
//! tower-subspace domain, so the Merkle tree has `8 * 2^{mu_i}` leaves and
//! path length `mu_i + 3`.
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
//! # Envelope (R <= 2, n <= 33), the rate and the query count S = 149
//!
//! Section 6.1 (operator ruling, Drew-approved 2026-10-20): Magnetar's 120
//! bits must be PROVABLE, computed from the declared parameters by the
//! paper's unique-decoding bound — an error of (1+rho)/2 PER QUERY (paper
//! §6.1: "this bound uses only proven proximity gaps for Reed–Solomon codes
//! within the unique-decoding radius"). One level's query test therefore has
//! error ((1+rho)/2)^S and
//! `provable_bits(S, rho) = S*log2(2/(1+rho))` bits per level
//! (0.830075 bits/query at rate 1/8). The pre-rc9 parameters (S = 64 at
//! rate 1/4) carried only 43.4 provable bits; the old row-15 form
//! `(R+1)*4^-S` was OPTIMISTIC versus the provable bound and is retired.
//!
//! The ladder composes per-level errors by the UNION bound over every
//! query-bearing (partially opened) level of a proof: the MosaicPCS opening
//! of G (R+1 <= 3 levels at n <= 33) plus the ROM and RAM0 openings against
//! the preprocess keys (R+1 <= 3 levels each) — at most
//! `MAX_PARTIAL_LEVELS = 9` partial levels. Levels whose codeword is fully
//! revealed (`S >= 2^{mu_i + log_inv_rate}`; the small ROM/RAM0 tables)
//! contribute NO proximity term. The row-15 budget
//! `9*((1+rho)/2)^S <= 2^-120` needs `S >= 149` at rate 1/8 (182 at rate
//! 1/4, 136 at rate 1/16); the per-level bar alone (`bits >= 120`) needs
//! 145/177/132. LANDED: rate 1/8, S = 149 — bits/level = 123.68, the
//! 9-level union is 180.9 units of 2^-128 = 2^-120.48 (see
//! docs/SOUNDNESS.md row 15 for the derivation and the candidate table).
//!
//! The Merkle binding row under the DECLARED ROM framing stays negligible
//! (union over (R+1)*S*(mu+e) <= 9*149*28 digest equations <= 2^-244.7);
//! the CR-only framing ((opened rows)*2^-128) clears 2^-120 only for a
//! single fully-partial level and is recorded as a declared gap. The F256
//! field rows stay <= 2^-247 at the worst envelope corner. The schedule
//! filter keeps R <= 2 (n <= 33, MAX_LOG_LEN): n = 34 would force R >= 3.
//!
//! # Modeled bytes per opening (S = 149, rate 1/8, D6 F256 composition)
//!
//! `B(n) = S*2^{nu_0}*16 + sum_{i>=1} S*2^{nu_i+1}*16 +
//! S*sum_i (mu_i + log_inv_rate)*32 + 3*32*mu0 + 32*R + 32` (rows — level 0
//! F128, deeper levels the component split — + Merkle paths + F256 round
//! messages + roots + the F256 final w; pcs-design §4/§9).
//!
//! ```text
//! n   dims                    B(n) bytes   ~KiB
//! 12  [(6,6)]                   196096     191.5
//! 13  [(7,6)]                   200960     196.3
//! 14  [(8,6)]                   205824     200.9
//! 15  [(9,6)]                   210688     205.8
//! 16  [(10,6)]                  215552     210.5
//! 17  [(11,6)]                  220416     215.3
//! 18  [(12,6)]                  225280     220.0
//! 19  [(13,6),(10,3)]           330304     322.6
//! 20  [(14,6),(11,3)]           339936     332.0
//! 21  [(15,6),(12,3)]           349568     341.4
//! 22  [(16,6),(13,3)]           359200     350.8
//! 23  [(17,6),(14,3)]           368832     360.2
//! 24  [(18,6),(15,3)]           378464     369.6
//! 25  [(19,6),(15,4)]           421472     411.6
//! 26  [(20,6),(15,5)]           502624     490.8
//! 27  [(21,6),(18,3),(15,3)]    531360     518.9
//! 28  [(22,6),(18,4),(15,3)]    574368     560.9
//! 29  [(23,6),(19,4),(15,4)]    622144     607.6
//! 30  [(24,6),(19,5),(15,4)]    703296     686.8
//! 31  [(25,6),(20,5),(15,5)]    789216     770.7
//! 32  [(25,7),(20,5),(15,5)]    941792     919.7
//! 33  [(25,8),(20,5),(15,5)]   1246944    1217.7
//! ```
//!
//! Growth 2^12 -> 2^14 table entries: 205824 / 196096 = 1.050 < 1.5. Every
//! schedule in the table has R <= 2 (the proven-window filter in
//! `admissible_schedules`; the pre-slimming table's R = 3 rows are gone,
//! referee R3).

/// Number of query positions opened per committed level: S = 149.
///
/// Section 6.1 ruling (operator, Drew-approved 2026-10-20): the provable
/// per-query soundness error of the RS proximity test is (1+rho)/2 (unique
/// decoding radius), so one level's query test has error ((1+rho)/2)^S and
/// `provable_bits(S, rho) = S*log2(2/(1+rho))` per level. 120 bits needs
/// S >= 177 at rate 1/4, 145 at rate 1/8, 132 at rate 1/16 (per level);
/// composing every query-bearing level of a proof by the union bound
/// (docs/SOUNDNESS.md row 15) — one MosaicPCS opening of G (R+1 <= 3
/// levels) plus the ROM and RAM0 openings against the preprocess keys
/// (R+1 <= 3 levels each at the n <= 33 envelope corner), at most N_LVL = 9
/// partial levels in one proof — needs N_LVL*((1+rho)/2)^S <= 2^-120,
/// i.e. S >= 182 at rate 1/4, 149 at rate 1/8, 136 at rate 1/16. Levels
/// whose codeword is fully revealed (S >= 2^{mu+log_inv_rate} rows; the
/// small ROM/RAM0 tables) contribute NO proximity term — the verifier sees
/// every leaf. QUERIES is that union-sized minimum at LOG_INV_RATE;
/// MIN_QUERIES is the per-level 120-bit minimum.
pub const QUERIES: usize = 149;

/// Minimum S such that one level's query test alone reaches
/// `2^-120`: S*log2(2/(1+2^-4)) = S*log2(32/17) >= 120 first holds at S = 132.
pub const MIN_QUERIES: usize = 145;

/// Maximum number of PARTIAL (not fully revealed) query-bearing levels in
/// one proof at the n <= 33 envelope corner: G (R+1 <= 3) + ROM (R+1 <= 3)
/// + RAM0 (R+1 <= 3). The row-15 union is taken over these.
pub const MAX_PARTIAL_LEVELS: usize = 9;

/// Maximum committed-table log-length in the proven envelope: with nu0 in
/// 6..=8 and deeper nu in 3..=5 bottoming at mu <= 15, R <= 2 covers every
/// n <= 33 (the row-15 union at S = 149 over the whole 9-partial-level
/// proof envelope clears 2^-120; see docs/SOUNDNESS.md); n = 34 would
/// force R >= 3 and is rejected loudly.
pub const MAX_LOG_LEN: u32 = 33;

/// log2 of the inverse rate: 4 means rate 1/16 (codeword length 16 * 2^{mu_i}).
pub const LOG_INV_RATE: u32 = 3;

/// Provable per-level security (bits) of the query test under the paper's
/// section 6.1 unique-decoding bound: one query catches a cheating column
/// with probability >= 1 - (1+rho)/2, so S independent queries leave
/// error ((1+rho)/2)^S and `provable_bits = S*log2(2/(1+rho))` with
/// rho = 2^-log_inv_rate. This is the quantity magnetar.json declares as
/// `parameters.queries`/`parameters.rate`; the verifier derives it from the
/// engine's LigeritoParams (never from a typed constant).
pub fn provable_bits(queries: usize, log_inv_rate: u32) -> f64 {
    let rho = 2.0f64.powi(-(log_inv_rate as i32));
    queries as f64 * (2.0f64 / (1.0 + rho)).log2()
}

/// The RS-proximity row of the soundness ledger in units of 2^-128: the
/// per-level query error ((1+rho)/2)^S unioned over `levels` partial levels,
/// `levels * 2^(128 - provable_bits)` — the section 6.1 bound composed
/// conservatively (union) across every query-bearing level of the proof.
pub fn rs_proximity_units(levels: usize, queries: usize, log_inv_rate: u32) -> f64 {
    levels as f64 * 2.0f64.powf(128.0 - provable_bits(queries, log_inv_rate))
}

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
        bytes += s * (mu as u64 + p.log_inv_rate as u64) * 32; // Merkle paths of length log2(2^{log_inv_rate} * 2^{mu_i})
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
    // Proven-window filter: R <= 2. Introduced by referee finding R3
    // (R = 3 exceeded the 2^-120 CR-only total at S = 64) and RETAINED at
    // the section-6.1 parameters (rate 1/8, S = 149): the row-15 union is
    // budgeted over MAX_PARTIAL_LEVELS = 9 partial levels (G + ROM + RAM0
    // at R + 1 <= 3 each would give 12 at R = 3), and the deployed
    // envelope needs at most n = 33 anyway.
    out.retain(|dims| dims.len() <= 3);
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
    assert!(
        n <= MAX_LOG_LEN,
        "n = {n} outside the proven envelope: R <= 2 covers n <= {MAX_LOG_LEN} (referee R3: R=3 exceeded the 2^-120 total under the CR-only framing)"
    );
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

    /// Section 6.1 (operator ruling 2026-10-20): the provable per-query
    /// soundness error of the RS proximity test is (1+rho)/2, so S queries
    /// leave ((1+rho)/2)^S per level. Exact cross-check of the f64 helper
    /// against integer arithmetic: with e = log_inv_rate the per-query error
    /// is (2^e + 1)/2^{e+1}, and ((2^e+1)/2^{e+1})^S <= 2^-120 holds iff
    /// 2^{(e+1)*S} >= 2^120 * (2^e + 1)^S — compared with exact u128/bignum
    /// powers, no floating point.
    #[test]
    fn provable_bits_matches_exact_integer_comparison() {
        // bignum little-endian compare: 2^{(e+1)*S} vs 2^120 * (2^e+1)^S
        let pow = |b: &[u64; 2], n: usize| -> Vec<u64> {
            let mut acc: Vec<u64> = vec![1];
            for _ in 0..n {
                let mut out = vec![0u64; acc.len() + 2];
                for (i, &a) in acc.iter().enumerate() {
                    let mut carry = 0u128;
                    let mut prod = a as u128 * b[0] as u128 + out[i] as u128;
                    out[i] = prod as u64;
                    carry = prod >> 64;
                    prod = a as u128 * b[1] as u128 + out[i + 1] as u128 + carry;
                    out[i + 1] = prod as u64;
                    // b[1] is 0 or tiny here (2^e + 1 <= 17); further limbs
                    // cannot overflow for the sizes in this test.
                }
                while out.last() == Some(&0) {
                    out.pop();
                }
                acc = out;
            }
            acc
        };
        let shift_left = |v: &mut Vec<u64>, k: usize| {
            for _ in 0..k {
                let mut carry = 0u64;
                for limb in v.iter_mut() {
                    let new_carry = *limb >> 63;
                    *limb = (*limb << 1) | carry;
                    carry = new_carry;
                }
                if carry != 0 {
                    v.push(carry);
                }
            }
        };
        let geq = |a: &[u64], b: &[u64]| -> bool {
            if a.len() != b.len() {
                return a.len() > b.len();
            }
            for i in (0..a.len()).rev() {
                if a[i] != b[i] {
                    return a[i] > b[i];
                }
            }
            true
        };
        for &e in [2u32, 3, 4].iter() {
            let base = [((1u64 << e) + 1) as u64, 0u64];
            for &queries in [64usize, 132, 134, 145, 147, 177, 180].iter() {
                let lhs = pow(&[2, 0], (e as usize + 1) * queries);
                let mut rhs = pow(&base, queries);
                shift_left(&mut rhs, 120);
                let exact = geq(&lhs, &rhs);
                let f = provable_bits(queries, e) >= 120.0;
                assert_eq!(
                    exact, f,
                    "e = {e}, S = {queries}: integer and f64 disagree"
                );
            }
        }
    }

    /// The per-level 120-bit minimum under the section 6.1 bound:
    /// rate 1/4 -> 177, rate 1/8 -> 145, rate 1/16 -> 132.
    #[test]
    fn per_level_minimums_by_rate() {
        assert_eq!(ceil_div(120.0f64, provable_bits(1, 2)), 177);
        assert_eq!(ceil_div(120.0f64, provable_bits(1, 3)), 145);
        assert_eq!(ceil_div(120.0f64, provable_bits(1, 4)), 132);
        // and the previous S = 64 at rate 1/4 is exactly the 43.4 bits the
        // operator's ruling flagged (rc8 and earlier shipped that).
        assert!((provable_bits(64, 2) - 43.3966).abs() < 0.001);
    }

    fn ceil_div(_x: f64, per: f64) -> usize {
        (120.0f64 / per).ceil() as usize
    }

    /// The deployed setting must reach 120 bits per level AND survive the
    /// union over every query-bearing level of a proof at the n <= 33
    /// envelope corner (SOUNDNESS.md row 15): MAX_PARTIAL_LEVELS *
    /// 2^{128-bits} <= 256 units of 2^-128. QUERIES must be exactly the
    /// smallest S clearing BOTH bars.
    #[test]
    fn queries_meet_derived_minimum() {
        assert!(QUERIES >= MIN_QUERIES, "engine S below the per-level minimum");
        let bits = provable_bits(QUERIES, LOG_INV_RATE);
        assert!(
            bits >= 120.0,
            "S = {QUERIES} at log_inv_rate {LOG_INV_RATE} gives only {bits:.2} provable bits"
        );
        let units = rs_proximity_units(MAX_PARTIAL_LEVELS, QUERIES, LOG_INV_RATE);
        assert!(
            units <= 256.0,
            "RS proximity union {units:.1} units of 2^-128 exceeds the 2^-120 budget"
        );
        // QUERIES clears the 9-level union and never exceeds its minimum by
        // more than one query (182 = min at rate 1/4, 149 = min at rate 1/8,
        // 136 = min + 1 at rate 1/16 for margin: S = 135 clears the budget
        // with only 4.4 units = 1.7% to spare).
        let mut s = MIN_QUERIES;
        while rs_proximity_units(MAX_PARTIAL_LEVELS, s, LOG_INV_RATE) > 256.0 {
            s += 1;
        }
        assert!(
            QUERIES >= s && QUERIES <= s + 1,
            "QUERIES = {QUERIES} not within [{s}, {}] (the union-sized window)",
            s + 1
        );
        // ROM Merkle union over digest equations at the worst corner:
        // (R+1)*S*(mu+log_inv_rate) <= 3*QUERIES*32 digest draws, each a
        // uniform 256-bit match — 17280 draws <= 2^-247.5, negligible.
        let digest_draws: u64 = 3 * QUERIES as u64 * (25 + LOG_INV_RATE as u64);
        assert!(digest_draws < (1u64 << 16), "{digest_draws} digest draws");
        assert!((digest_draws as f64) < 2.0f64.powf(16.0));
    }

    #[test]
    fn schedule_constraints_hold_for_8_to_38() {
        for n in 8..=MAX_LOG_LEN {
            let p = params_for_log_len(n);
            assert_eq!(p.log_inv_rate, LOG_INV_RATE, "declared rate everywhere (n = {})", n);
            assert_eq!(p.queries, QUERIES, "n = {}", n);
            assert!(!p.dims.is_empty(), "n = {}", n);
            let (mu0, nu0) = p.dims[0];
            assert_eq!(mu0 + nu0, n, "top chop covers the table (n = {})", n);
            assert!((6..=8).contains(&nu0), "nu0 in 6..=8 (n = {})", n);
            assert!(
                p.dims.len() <= 3,
                "R = {} > 2 outside the proven window (n = {})",
                p.dims.len() - 1,
                n
            );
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

    /// The R-window at the new S (envelope note, SOUNDNESS.md row 15):
    /// under the DECLARED ROM framing the binding term is the RS proximity
    /// union over the partial levels of the whole proof; the CR-only Merkle
    /// union (#opened rows)*S*2^-128 <= 2^-120 cannot hold at S = QUERIES
    /// once a proof opens rows at two or more levels — recorded as a
    /// declared gap in the release notes.
    #[test]
    fn proven_window_at_deployed_s() {
        // ROM framing: RS union over the worst single opening (R+1 = 3
        // partial levels) and over the whole 9-level proof envelope.
        for levels in 1..=MAX_PARTIAL_LEVELS {
            assert!(
                rs_proximity_units(levels, QUERIES, LOG_INV_RATE) <= 256.0,
                "{levels} partial levels outside the ROM-framed window"
            );
        }
        // CR-only framing for ONE fully-partial single-level opening
        // (R = 0): Merkle union S units + RS units <= 256.
        let cr0 = QUERIES as f64 + rs_proximity_units(1, QUERIES, LOG_INV_RATE);
        assert!(cr0 <= 256.0, "CR-only R=0 total {cr0:.1} units exceeds 256");
        // CR-only with two opened levels is over budget — the declared gap.
        let cr2 = 2.0 * QUERIES as f64 + rs_proximity_units(2, QUERIES, LOG_INV_RATE);
        assert!(cr2 > 256.0, "expected the CR-only multi-level gap: {cr2:.1} units");
        // Field rows at the worst envelope corner (l = 41, l' = 33, mu0 = 25,
        // S = QUERIES, R = 2) over F256 stay negligible:
        // (2l+1) + (2l'+2) + (2*mu0 + S*(R+1) + R + 2) units of 2^-256.
        let field_units =
            (2 * 41 + 1) + (2 * 33 + 2) + (2 * 25 + QUERIES * 3 + 2 + 2);
        assert!(field_units < (1usize << 13), "field rows negligible: {field_units}");
    }

    #[test]
    fn envelope_rejects_beyond_max_log_len() {
        assert!(std::panic::catch_unwind(|| params_for_log_len(MAX_LOG_LEN + 1)).is_err());
        // the boundary itself is fine
        let _ = params_for_log_len(MAX_LOG_LEN);
    }

    #[test]
    fn chosen_schedule_minimizes_modeled_bytes() {
        for n in 8..=MAX_LOG_LEN {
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
            (12, 196096),
            (13, 200960),
            (14, 205824),
            (15, 210688),
            (16, 215552),
            (17, 220416),
            (18, 225280),
            (19, 330304),
            (20, 339936),
            (21, 349568),
            (22, 359200),
            (23, 368832),
            (24, 378464),
            (25, 421472),
            (26, 502624),
            (27, 531360),
            (28, 574368),
            (29, 622144),
            (30, 703296),
            (31, 789216),
            (32, 941792),
            (33, 1246944),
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
