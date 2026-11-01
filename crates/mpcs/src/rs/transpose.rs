//! Transposed tensor RS encoding for batched generator-row contractions.
//!
//! If A encodes tensor coefficients, this computes A^T w with sparse query
//! weights w, rather than materializing one dense generator row per query.
//! A repeats the message on each domain coset, then applies butterflies in
//! decreasing level order. Its transpose reverses that order and sums the
//! coset adjoints. All maps are K-linear, hence act componentwise on E=F256.

use mfield::tower256::F256;
use super::{cmul_kind, const_kind, gt_chain, gt_w, sks_consts};

/// Structural work counts, not CPU times or a soundness certificate.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ContractionWork {
    pub scratch_elements: usize,
    pub occupied_cosets: usize,
    pub visited_pairs: u64,
    pub active_pairs: u64,
}

/// Add sum_j weights[j] * tensor_row(point(mu+e, queries[j]), mu) to `out`.
/// Duplicate queries add their weights. Memory is one message-sized E vector,
/// independent of the number of queries and of the number of domain cosets.
/// The supported domain matches the native encoder's cached twiddle chains.
/// Invalid input returns before mutating `out`.
pub fn add_query_rows(
    out: &mut [F256],
    log_inv_rate: u32,
    queries: &[usize],
    weights: &[F256],
) -> Result<ContractionWork, &'static str> {
    if !out.len().is_power_of_two() || queries.len() != weights.len() {
        return Err("tensor transpose: invalid shape");
    }
    let mu = out.len().trailing_zeros();
    if mu > 32 || log_inv_rate > 4 || mu + log_inv_rate > 33 {
        return Err("tensor transpose: domain outside native twiddle envelope");
    }
    let domain = out.len().checked_shl(log_inv_rate)
        .ok_or("tensor transpose: domain overflow")?;
    if queries.iter().any(|&q| q >= domain) {
        return Err("tensor transpose: query outside domain");
    }
    let mut work = ContractionWork::default();
    if queries.is_empty() { return Ok(work); }
    let n = out.len();
    let mut scratch = vec![F256::ZERO; n];
    work.scratch_elements = n;
    for coset in 0..1usize << log_inv_rate {
        if !queries.iter().zip(weights).any(|(&q, &w)| q / n == coset && w != F256::ZERO) {
            continue;
        }
        work.occupied_cosets += 1;
        scratch.fill(F256::ZERO);
        for (&q, &w) in queries.iter().zip(weights) {
            if q / n == coset { scratch[q % n] = scratch[q % n].add(w); }
        }
        // Transpose of (x,y) -> (x+T*y, x+(T+s)*y) is
        // (a,b) -> (a+b, T*(a+b)+s*b). Reverse the encoder's levels.
        for level in 0..mu {
            let stride = 1usize << level;
            let two = stride * 2;
            let first_block = coset * (n / two);
            let chain = gt_chain(level);
            let sks = const_kind(sks_consts()[level as usize]);
            for (block, values) in scratch.chunks_exact_mut(two).enumerate() {
                let twiddle = const_kind(gt_w(first_block + block, chain));
                let (lo, hi) = values.split_at_mut(stride);
                work.visited_pairs += stride as u64;
                for (a, b) in lo.iter_mut().zip(hi) {
                    if *a == F256::ZERO && *b == F256::ZERO { continue; }
                    work.active_pairs += 1;
                    let sum = a.add(*b);
                    *b = F256 {
                        lo: cmul_kind(twiddle, sum.lo).add(cmul_kind(sks, b.lo)),
                        hi: cmul_kind(twiddle, sum.hi).add(cmul_kind(sks, b.hi)),
                    };
                    *a = sum;
                }
            }
        }
        for (v, &a) in out.iter_mut().zip(&scratch) { *v = v.add(a); }
    }
    Ok(work)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mfield::K;
    use crate::{rs::{tensor_row, tensor_butterfly_into}, tower};

    #[test]
    fn transpose_matches_independent_rows_and_encoder_inner_product() {
        let mut cases = 0;
        for mu in 0..=9 {
            for e in 0..=4 {
                let n = 1usize << mu;
                let domain = n << e;
                // Include zero and repeated query weights and all cosets.
                let queries: Vec<_> = (0..37).map(|j| (j * 101 + j*j) % domain).collect();
                let weights: Vec<_> = (0..queries.len()).map(|j| if j % 7 == 0 {
                    F256::ZERO
                } else { F256 { lo: K(19 + 101*j as u128), hi: K(37 + j as u128) } }).collect();
                let initial = F256 { lo: K(91), hi: K(73) };
                let mut actual = vec![initial; n];
                let work = add_query_rows(&mut actual, e, &queries, &weights).unwrap();
                let mut expected = vec![initial; n];
                for (&q, &w) in queries.iter().zip(&weights) {
                    let row = tensor_row(tower::point(mu + e, q as u64), mu);
                    for (a, &x) in expected.iter_mut().zip(&row) { *a = a.add(w.mul(F256::from_k(x))); }
                }
                assert_eq!(actual, expected, "mu={mu} e={e}");
                assert_eq!(work.scratch_elements, n);
                assert!(work.occupied_cosets <= 1 << e);
                let message: Vec<_> = (0..n).map(|j| K(5 + 97*j as u128)).collect();
                let mut encoded = vec![K::ZERO; domain];
                tensor_butterfly_into(&message, e, &mut encoded);
                let lhs = message.iter().zip(&actual).fold(F256::ZERO,
                    |s, (&m, &a)| s.add(F256::from_k(m).mul(a.add(initial))));
                let rhs = queries.iter().zip(&weights).fold(F256::ZERO,
                    |s, (&q, &w)| s.add(w.mul(F256::from_k(encoded[q]))));
                assert_eq!(lhs, rhs);
                cases += 1;
            }
        }
        println!("TENSOR_TRANSPOSE_NATIVE_CASES={cases}");
    }

    #[test]
    fn malformed_contractions_leave_destination_unchanged() {
        let mut out = vec![F256::ONE; 8];
        let before = out.clone();
        assert!(add_query_rows(&mut out, 3, &[64], &[F256::ONE]).is_err());
        assert!(add_query_rows(&mut out, 3, &[0], &[]).is_err());
        assert!(add_query_rows(&mut out, 33, &[], &[]).is_err());
        assert_eq!(out, before);
        assert!(add_query_rows(&mut [], 3, &[], &[]).is_err());
    }
}
