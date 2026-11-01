//! Native full-oracle recovery witnesses, with one common bad-row set.
//!
//! The immutable borrow fixes the supplied full oracle for this diagnostic.
//! Recomputing its root does NOT supply a prefix/Merkle extractor. The root of
//! a nearby codeword generally differs from the supplied oracle's root. Neither
//! a fresh tensor challenge nor a noninteractive knowledge theorem is inferred.

use super::extract_table;
use crate::{commit::encode_matrix_basis, evalarg::split_table, rs::PcsBasis};
use mfield::{tower256::F256, K};
use mhash::merkle::{merkle_leaf, merkle_node};

pub struct RecoveredOracle<'a> {
    oracle: &'a [Vec<K>],
    table: Vec<K>,
    bad_rows: Vec<usize>,
    oracle_root: [u8; 32],
    recovered_root: [u8; 32],
    mu: u32,
    rate_log: u32,
    basis: PcsBasis,
}

pub(super) fn root(rows: &[Vec<K>]) -> [u8; 32] {
    let mut leaves: Vec<_> = rows
        .iter()
        .enumerate()
        .map(|(q, row)| {
            let bytes: Vec<_> = row.iter().flat_map(|x| x.canonical_bytes()).collect();
            merkle_leaf(q as u64, &bytes)
        })
        .collect();
    // These are already leaf DIGESTS. merkle_root treats its arguments as
    // 32-byte leaf VALUES and would hash a second leaf layer here.
    while leaves.len() > 1 {
        leaves = leaves
            .chunks(2)
            .map(|p| merkle_node(&p[0], p.get(1).unwrap_or(&p[0])))
            .collect();
    }
    leaves[0]
}

/// Check a candidate message against the ACTUAL native encoder, independently
/// of Berlekamp--Welch's monomial-to-message conversion. No error locations or
/// counts are supplied by the caller. Both component limbs count as one row.
pub fn certify_table<'a>(
    rows: &'a [Vec<K>],
    table: Vec<K>,
    mu: u32,
    rate_log: u32,
    basis: PcsBasis,
    radius: usize,
) -> Option<RecoveredOracle<'a>> {
    if mu.checked_add(rate_log)? > 36 || mu + rate_log >= usize::BITS {
        return None;
    }
    let k = 1usize.checked_shl(mu)?;
    let n = k.checked_shl(rate_log)?;
    let width = rows.first()?.len();
    if !width.is_power_of_two()
        || rows.len() != n
        || rows.iter().any(|r| r.len() != width)
        || table.len() != k.checked_mul(width)?
        || radius > (n - k) / 2
        || mu.checked_add(width.trailing_zeros())? > 36
    {
        return None;
    }
    let matrix = encode_matrix_basis(&table, mu, width.trailing_zeros(), rate_log, basis);
    // open_rows works for both materialized and streaming native matrices.
    let queries: Vec<_> = (0..n).collect();
    let encoded = matrix.open_rows(&queries, &table);
    let bad_rows: Vec<_> = rows
        .iter()
        .zip(&encoded)
        .enumerate()
        .filter(|(_, (original, (codeword, _)))| *original != codeword)
        .map(|(q, _)| q)
        .collect();
    if bad_rows.len() > radius {
        return None;
    }
    Some(RecoveredOracle {
        oracle: rows,
        table,
        bad_rows,
        oracle_root: root(rows),
        recovered_root: matrix.root(),
        mu,
        rate_log,
        basis,
    })
}

pub fn recover<'a>(
    rows: &'a [Vec<K>],
    mu: u32,
    rate_log: u32,
    basis: PcsBasis,
    radius: usize,
) -> Option<RecoveredOracle<'a>> {
    let table = extract_table(rows, mu, rate_log, basis, radius)?;
    certify_table(rows, table, mu, rate_log, basis, radius)
}

impl RecoveredOracle<'_> {
    pub fn table(&self) -> &[K] {
        &self.table
    }
    pub fn bad_rows(&self) -> &[usize] {
        &self.bad_rows
    }
    pub fn oracle_root(&self) -> [u8; 32] {
        self.oracle_root
    }
    pub fn recovered_root(&self) -> [u8; 32] {
        self.recovered_root
    }

    /// Fixed near-oracle folding is valid for ANY supplied E weights. It does
    /// not require or certify the fresh uniform tensor weights of the FAR case.
    pub fn fold(&self, weights: &[F256]) -> Option<NearFold> {
        let width = self.oracle[0].len();
        if weights.len() != width {
            return None;
        }
        let dot = |row: &[K]| {
            row.iter()
                .zip(weights)
                .fold(F256::ZERO, |v, (&x, &w)| v.add(F256::from_k(x).mul(w)))
        };
        Some(NearFold {
            recovered_message: self.table.chunks_exact(width).map(dot).collect(),
            oracle: self.oracle.iter().map(|r| dot(r)).collect(),
            common_bad_rows: self.bad_rows.len(),
            mu: self.mu,
            rate_log: self.rate_log,
            basis: self.basis,
        })
    }
}

pub struct NearFold {
    recovered_message: Vec<F256>,
    oracle: Vec<F256>,
    common_bad_rows: usize,
    mu: u32,
    rate_log: u32,
    basis: PcsBasis,
}

#[derive(Debug, PartialEq, Eq)]
pub struct SuccessorDistance {
    pub wrong_message: bool,
    pub disagreeing_rows: usize,
    /// RS distance minus the ACTUAL common bad-row count (at least d-t).
    pub minimum_if_wrong: usize,
}

impl NearFold {
    pub fn recovered_message(&self) -> &[F256] {
        &self.recovered_message
    }

    /// Native row check of the near-branch distance certificate. Successor must
    /// still be fixed before queries in the interactive argument. Computing
    /// this report after seeing queries cannot establish that timing premise.
    pub fn check_successor(&self, successor: &[F256]) -> Option<SuccessorDistance> {
        if successor.len() != self.recovered_message.len() {
            return None;
        }
        let split = split_table(successor);
        let matrix = encode_matrix_basis(&split, self.mu, 1, self.rate_log, self.basis);
        let queries: Vec<_> = (0..self.oracle.len()).collect();
        let encoded = matrix.open_rows(&queries, &split);
        let disagreeing_rows = self
            .oracle
            .iter()
            .zip(encoded)
            .filter(|(v, (r, _))| **v != F256 { lo: r[0], hi: r[1] })
            .count();
        let minimum_if_wrong = self.oracle.len() - successor.len() + 1 - self.common_bad_rows;
        let wrong_message = successor != self.recovered_message;
        if (wrong_message && disagreeing_rows < minimum_if_wrong)
            || (!wrong_message && disagreeing_rows > self.common_bad_rows)
        {
            return None;
        }
        Some(SuccessorDistance {
            wrong_message,
            disagreeing_rows,
            minimum_if_wrong,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unrelated_column_supports_and_malformed_native_oracles_reject() {
        for basis in [PcsBasis::Lagrange, PcsBasis::Tensor] {
            let table = vec![K(7), K(11)];
            let matrix = encode_matrix_basis(&table, 0, 1, 3, basis);
            let mut rows: Vec<_> = matrix
                .open_rows(&(0..8).collect::<Vec<_>>(), &table)
                .into_iter()
                .map(|(r, _)| r)
                .collect();
            for q in 0..3 {
                rows[q][0] = rows[q][0].add(K::ONE);
            }
            for q in 3..6 {
                rows[q][1] = rows[q][1].add(K::ONE);
            }
            // Each column is t=3 close, while the row union has size 6.
            assert!(recover(&rows, 0, 3, basis, 3).is_none());
            assert!(certify_table(&rows, table.clone(), 0, 3, basis, 3).is_none());
            assert!(certify_table(&rows[..7], table.clone(), 0, 3, basis, 3).is_none());
            assert!(certify_table(&rows, table.clone(), 0, 3, basis, 4).is_none());
            let non_native = vec![vec![K::ZERO; 3]; 8];
            assert!(certify_table(&non_native, vec![K::ZERO; 3], 0, 3, basis, 3).is_none());
            rows[0].pop();
            assert!(recover(&rows, 0, 3, basis, 3).is_none());
        }
        println!("NATIVE_COMMON_ROW_NEGATIVE_CONTROLS=12");
    }

    #[test]
    fn native_certificates_count_common_rows_and_separate_roots() {
        let mut cases = 0;
        for basis in [PcsBasis::Lagrange, PcsBasis::Tensor] {
            for mu in 0..=3 {
                for rate_log in 1..=3 {
                    let k = 1 << mu;
                    let n = k << rate_log;
                    let radius = (n - k) / 2;
                    let table: Vec<_> = (0..k * 4).map(|j| K(73 + 31 * j as u128)).collect();
                    let matrix = encode_matrix_basis(&table, mu, 2, rate_log, basis);
                    let mut rows: Vec<_> = matrix
                        .open_rows(&(0..n).collect::<Vec<_>>(), &table)
                        .into_iter()
                        .map(|(r, _)| r)
                        .collect();
                    let honest =
                        certify_table(&rows, table.clone(), mu, rate_log, basis, radius).unwrap();
                    assert_eq!(honest.oracle_root(), honest.recovered_root());
                    assert!(honest.bad_rows().is_empty());
                    for (i, row) in rows.iter_mut().take(radius).enumerate() {
                        // Different adjacent K limbs share one row position.
                        row[i % 4] = row[i % 4].add(K::ONE);
                    }
                    let cert = recover(&rows, mu, rate_log, basis, radius).unwrap();
                    assert_eq!(cert.table(), table);
                    assert_eq!(cert.bad_rows(), (0..radius).collect::<Vec<_>>());
                    assert_eq!(cert.recovered_root(), matrix.root());
                    if radius != 0 {
                        assert_ne!(cert.oracle_root(), cert.recovered_root());
                    }
                    for point in [
                        vec![F256::ZERO; 2],
                        vec![F256::ONE; 2],
                        vec![
                            F256 {
                                lo: K(19),
                                hi: K(31),
                            },
                            F256 {
                                lo: K(43),
                                hi: K(59),
                            },
                        ],
                    ] {
                        let folded = cert.fold(&mpoly::eq_table256(&point)).unwrap();
                        let honest = folded.check_successor(folded.recovered_message()).unwrap();
                        assert!(!honest.wrong_message);
                        let mut wrong = folded.recovered_message().to_vec();
                        wrong[0].hi = wrong[0].hi.add(K::ONE);
                        let checked = folded.check_successor(&wrong).unwrap();
                        assert!(checked.wrong_message);
                        assert!(checked.disagreeing_rows >= n - k + 1 - radius);
                        assert!(checked.disagreeing_rows >= checked.minimum_if_wrong);
                        cases += 1;
                    }
                    assert!(cert.fold(&[]).is_none());
                    assert!(certify_table(
                        &rows,
                        vec![K::ZERO; table.len()],
                        mu,
                        rate_log,
                        basis,
                        radius
                    )
                    .is_none());
                }
            }
        }
        println!("NATIVE_COMMON_ROW_RECOVERY_CERTIFICATES={cases}");
    }
}
