//! Exact geometry of the conditional unique-radius row-query argument.
//!
//! These quantities are NOT a whole-system security bound. The near case
//! assumes a fixed full row oracle within t common bad rows of a recovered
//! interleaved RS codeword, and a wrong successor fixed before uniform distinct
//! queries. The far case additionally needs theta fresh uniform E coordinates
//! after the oracle is fixed; an arbitrary supplied evaluation point does not
//! satisfy this premise. Merkle extraction and Fiat--Shamir are separate.
//!
//! For message length k and domain N, d=N-k+1, t=floor((d-1)/2).
//! A wrong successor disagrees on at least d-t rows, giving exact miss bound
//! (N-d+t)_S/(N)_S <= ((1+k/N)/2)^S. Splitting E into adjacent K components
//! counts a bad row once if either component differs. Per-column proximity
//! with unrelated bad-row sets is insufficient.

use crate::commit::LigeritoParams;

pub mod recovery;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RowGeometry {
    pub message_rows: u64,
    pub domain_rows: u64,
    pub minimum_distance: u64,
    pub unique_radius: u64,
    pub queries: u64,
    pub maximum_agreeing_rows: u64,
    /// Far branch: outside the closed radius-t ball, any codeword disagrees
    /// on at least t+1 rows. This may differ from d-t for odd N-k (k=1).
    pub far_maximum_agreeing_rows: u64,
}

impl RowGeometry {
    pub fn for_level(params: &LigeritoParams, level: usize) -> Result<Self, String> {
        params.validate()?;
        let &(mu, _) = params.dims.get(level).ok_or("proximity: missing level")?;
        let domain_log = mu.checked_add(params.log_inv_rate).ok_or("proximity: log overflow")?;
        let k = 1u64.checked_shl(mu).ok_or("proximity: message overflow")?;
        let n = 1u64.checked_shl(domain_log).ok_or("proximity: domain overflow")?;
        let d = n - k + 1;
        let t = (n - k) / 2;
        let s = u64::try_from(params.queries).map_err(|_| "proximity: query overflow")?.min(n);
        Ok(Self { message_rows: k, domain_rows: n, minimum_distance: d,
            unique_radius: t, queries: s, maximum_agreeing_rows: n - d + t,
            far_maximum_agreeing_rows: n - t - 1 })
    }

    /// Exact rational factors of the conditional distinct-query miss bound.
    /// A zero numerator makes the product zero, including fully opened oracles.
    /// No floating-point arithmetic is used to derive these factors.
    pub fn miss_factors(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        (0..self.queries).map(|j|
            (self.maximum_agreeing_rows.saturating_sub(j), self.domain_rows - j))
    }

    /// Conditional far-branch row-miss factors AFTER a fresh tensor fold is
    /// known still outside radius t. Do not reuse the sharper near-branch
    /// distance at the k=1 parity corner. This remains <=((1+k/N)/2)^S.
    pub fn far_miss_factors(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        (0..self.queries).map(|j|
            (self.far_maximum_agreeing_rows.saturating_sub(j), self.domain_rows - j))
    }

    /// Numerator of theta*N/|E| from unique-radius tensor proximity (CiC 1(4),
    /// Diamond--Gruen, Theorems 1--3). Only valid for a fixed full interleaved
    /// oracle and `theta` fresh independent uniform E coordinates. Remove the
    /// fixed ring-switch pair coordinate by its injective K^2 -> E map FIRST.
    /// This does not assert that any caller has supplied those premises.
    pub fn conditional_far_units(&self, theta: u32) -> Option<u128> {
        if theta == 0 { return None; }
        Some(self.domain_rows as u128 * theta as u128)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rs::PcsBasis;

    #[test]
    fn exact_miss_bound_matches_enumerated_query_sets() {
        for mu in 0..=2 {
            for s in 1..=4 {
                let p = LigeritoParams { dims: vec![(mu, 2)], queries: s,
                    log_inv_rate: 2, basis: PcsBasis::Tensor };
                let g = RowGeometry::for_level(&p, 0).unwrap();
                let (mut total, mut miss, mut far_miss) = (0u128, 0u128, 0u128);
                // Exhaustive unordered query sets; the first A positions are
                // the largest possible agreement set for an incorrect fold.
                for mask in 0u64..1u64 << g.domain_rows {
                    if mask.count_ones() as u64 != g.queries { continue; }
                    total += 1;
                    if mask >> g.maximum_agreeing_rows == 0 { miss += 1; }
                    if mask >> g.far_maximum_agreeing_rows == 0 { far_miss += 1; }
                }
                let (num, den) = g.miss_factors().fold((1u128, 1u128),
                    |(a,b),(x,y)| (a*x as u128,b*y as u128));
                assert_eq!(miss*den, total*num);
                let (num, den) = g.far_miss_factors().fold((1u128, 1u128),
                    |(a,b),(x,y)| (a*x as u128,b*y as u128));
                assert_eq!(far_miss*den, total*num);
                assert!(2*g.unique_radius < g.minimum_distance);
                assert_eq!(g.conditional_far_units(7), Some(7*g.domain_rows as u128));
                assert_eq!(g.conditional_far_units(0), None);
            }
        }
        println!("EXACT_DISTINCT_QUERY_BRANCH_GEOMETRIES=24");
    }

    #[test]
    fn full_disclosure_and_invalid_shapes() {
        let mut p = LigeritoParams { dims: vec![(2, 2)], queries: 149,
            log_inv_rate: 3, basis: PcsBasis::Lagrange };
        let g = RowGeometry::for_level(&p, 0).unwrap();
        assert_eq!(g.queries, g.domain_rows);
        assert!(g.miss_factors().any(|(n,_)| n == 0));
        assert!(RowGeometry::for_level(&p, 1).is_err());
        p.dims[0].0 = 64;
        assert!(RowGeometry::for_level(&p, 0).is_err());
    }
}
