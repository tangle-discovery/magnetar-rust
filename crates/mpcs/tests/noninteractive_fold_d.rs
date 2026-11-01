//! Native evidence for the conditional near-oracle successor lemma.
//! This does not establish far-oracle proximity or a Fiat-Shamir extractor.
#[path = "../../../artifacts/noninteractive-b/extractor.rs"]
mod extractor;

use mfield::{tower256::F256, K};
use mpcs::{commit::encode_matrix_basis, ringswitch::pair_fold_claim, rs::PcsBasis, tower};
use mpoly::eq_table256;

fn rows(t: &[K], mu: u32, nu: u32, e: u32, basis: PcsBasis) -> Vec<Vec<K>> {
    let matrix = encode_matrix_basis(t, mu, nu, e, basis);
    (0..matrix.rows_total()).map(|i| matrix.row(i)).collect()
}

fn fold(row: &[K], weights: &[F256]) -> F256 {
    assert_eq!(row.len(), weights.len());
    row.iter().zip(weights).fold(F256::ZERO, |s, (&x, &w)| s + F256::from_k(x) * w)
}

fn falling(n: usize, s: usize) -> u128 {
    if s > n { return 0; }
    (0..s).map(|j| (n - j) as u128).product()
}

#[test]
fn fixed_ring_switch_coordinate_is_an_injective_pair_view_before_random_fold() {
    let tail = [F256 { lo: K(17), hi: K(29) }, F256 { lo: K(31), hi: K(43) }];
    let (point, scale) = pair_fold_claim(&tail, F256::ONE);
    assert_eq!(&point[1..], &tail);
    assert_ne!(scale, F256::ZERO);
    assert_ne!(point[0].hi, K::ZERO);
    let all_weights = eq_table256(&point);
    let tail_weights = eq_table256(&tail);
    let mut cases = 0;
    for basis in [PcsBasis::Lagrange, PcsBasis::Tensor] {
        let table: Vec<K> = (0..32).map(|i| K(13 + i * 1009)).collect();
        let encoded = rows(&table, 2, 3, 2, basis);
        let mut changed = encoded.clone();
        for (i, row) in changed.iter_mut().enumerate().step_by(3) {
            row[i % 8] = row[i % 8] + K::ONE;
        }
        let pair = |row: &[K]| row.chunks_exact(2).map(|c| F256 { lo: c[0], hi: c[1] }).collect::<Vec<_>>();
        let raw_distance = encoded.iter().zip(&changed).filter(|(a, b)| a != b).count();
        let paired_distance = encoded.iter().zip(&changed).filter(|(a, b)| pair(a) != pair(b)).count();
        assert_eq!(raw_distance, paired_distance);
        for row in encoded.iter().chain(&changed) {
            let expected = pair(row).iter().zip(&tail_weights).fold(F256::ZERO, |s, (&a, &w)| s + a * w);
            assert_eq!(fold(row, &all_weights), scale * expected);
            cases += 1;
        }
    }
    assert_eq!(cases, 64);
    println!("FIXED_COORDINATE_PAIR_VIEW_CASES={cases}");
}

#[test]
fn native_near_oracle_wrong_successor_distance_and_distinct_query_bound() {
    let mut cases = 0;
    for basis in [PcsBasis::Lagrange, PcsBasis::Tensor] {
        for mu in 1..=3 {
            for e in 1..=2 {
                for nu in 1..=2 {
                    let k = 1usize << mu;
                    let n = k << e;
                    let width = 1usize << nu;
                    let radius = (n - k) / 2;
                    let table: Vec<K> = (0..k * width).map(|i| K(11 + 7 * i as u128)).collect();
                    let mut wrong = table.clone();
                    // In the Lagrange basis this difference has the minimum
                    // RS distance: its polynomial vanishes at k-1 domain points.
                    for j in 0..k {
                        let x = tower::point(mu, j as u64);
                        let p = (0..k-1).fold(K::ONE, |v, z| v * (x + tower::point(mu, z as u64)));
                        wrong[j * width] = wrong[j * width] + p;
                    }
                    let point: Vec<F256> = (0..nu).map(|i| F256 { lo: K(19 + i as u128), hi: K(41 + i as u128) }).collect();
                    let weights = eq_table256(&point);
                    let expected: Vec<_> = table.chunks_exact(width).map(|r| fold(r, &weights)).collect();
                    let successor: Vec<_> = wrong.chunks_exact(width).map(|r| fold(r, &weights)).collect();
                    assert_ne!(expected, successor);
                    let honest_rows = rows(&table, mu, nu, e, basis);
                    let wrong_rows = rows(&wrong, mu, nu, e, basis);
                    let differing: Vec<_> = (0..n).filter(|&q| fold(&honest_rows[q], &weights) != fold(&wrong_rows[q], &weights)).collect();
                    let distance = n - k + 1;
                    assert!(differing.len() >= distance);
                    let mut oracle = honest_rows.clone();
                    for &q in differing.iter().take(radius) { oracle[q] = wrong_rows[q].clone(); }
                    assert_eq!(extractor::extract_table(&oracle, mu, e, basis, radius), Some(table));
                    let bad = (0..n).filter(|&q| fold(&oracle[q], &weights) != fold(&wrong_rows[q], &weights)).count();
                    assert!(bad >= distance - radius);
                    if basis == PcsBasis::Lagrange { assert_eq!(bad, distance - radius); }
                    let s = 3usize.min(n);
                    // Exact probability that s distinct uniform rows miss all
                    // disagreements, compared without floating point to the
                    // with-replacement agreement bound.
                    assert!(falling(n-bad, s) * (n as u128).pow(s as u32)
                        <= falling(n, s) * ((n-distance+radius) as u128).pow(s as u32));
                    cases += 1;
                }
            }
        }
    }
    assert_eq!(cases, 24);
    println!("CONDITIONAL_SUCCESSOR_DISTANCE_CASES={cases}");
}
