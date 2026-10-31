// Multilinear-extension utilities (STUB -> mpoly at sync) plus the LT (less-than)
// closed form that stays memory-lead property (verifier-evaluable in O(n)).
//
// Convention (crate-wide): a table over m Boolean variables is LSB-first — entry
// index b has b_i = bit i of the index; variable 0 is bound first by eval_mle /
// bind_leading and by the sum-check engine's round 0.

use super::field::{add, mul, K};

/// eq(x, y) = Π_h (x_h·y_h + (1−x_h)(1−y_h)), multilinear in both arguments; equals
/// the Kronecker delta on Boolean pairs.
pub fn eq(x: &[K], y: &[K]) -> K {
    assert_eq!(x.len(), y.len());
    let mut acc: K = K::ONE;
    for h in 0..x.len() {
        let t = add(
            mul(x[h], y[h]),
            add(mul(add(K::ONE, x[h]), add(K::ONE, y[h])), K::ZERO),
        );
        // t = x*y + (1+x)(1+y) over char 2
        acc = mul(acc, t);
    }
    acc
}

/// eq(r, b) for all Boolean b ∈ {0,1}^m, as a table in MSB-first index order.
pub fn eq_table(r: &[K]) -> Vec<K> {
    let m = r.len();
    let mut t = vec![K::ONE; 1 << m];
    for idx in 0..(1usize << m) {
        let mut acc: K = K::ONE;
        for i in 0..m {
            let b = crate::dep::field::from_u128(((idx >> i) & 1) as u128);
            acc = mul(acc, add(add(K::ONE, r[i]), b)); // eq(r_i, b) = 1 + r_i + b over char 2
        }
        t[idx] = acc;
    }
    t
}

/// Evaluate the multilinear extension of `table` at `point` (MSB-first convention).
pub fn eval_mle(table: &[K], point: &[K]) -> K {
    let m = point.len();
    assert_eq!(table.len(), 1 << m, "table/point width mismatch");
    let mut cur = table.to_vec();
    for i in 0..m {
        let r = point[i];
        let half = cur.len() / 2;
        for j in 0..half {
            // variable i: children at 2j (bit 0), 2j+1 (bit 1)
            let lo = cur[2 * j];
            let hi = cur[2 * j + 1];
            cur[j] = add(lo, mul(r, add(hi, lo)));
        }
        cur.truncate(half);
    }
    cur[0]
}

/// Fold a table in place, binding the leading variable to r. MSB-first.
pub fn bind_leading(table: &mut Vec<K>, r: K) {
    let half = table.len() / 2;
    for j in 0..half {
        let lo = table[2 * j];
        let hi = table[2 * j + 1];
        table[j] = add(lo, mul(r, add(hi, lo)));
    }
    table.truncate(half);
}

/// LT̂(x, y): the multilinear extension of the less-than table
/// LT(u,v) = [u < v] (integers, x/y bit i has weight 2^i). Closed form, O(n):
///   LT̂(x, y) = Σ_i y_i·(1−x_i)·Π_{k>i} eq(y_k, x_k)
/// Derivation: u < v iff at the most significant differing position i, u_i = 0
/// and v_i = 1; folding the second argument with eq(y, ·) multilinearizes the
/// table (see docs/MMEM.md §LT). u's integer value = Σ u_i 2^i.
pub fn lt_mle(x: &[K], y: &[K]) -> K {
    assert_eq!(x.len(), y.len());
    let n = x.len();
    let mut total: K = K::ZERO;
    let mut prefix: K = K::ONE; // Π_{k>i} eq(y_k, x_k), built downward from the MSB
    for i in (0..n).rev() {
        let e = add(add(K::ONE, y[i]), x[i]); // eq(y_i, x_i), multilinear in both
        let term = mul(y[i], add(K::ONE, x[i]));
        total = add(total, mul(prefix, term));
        prefix = mul(prefix, e);
    }
    total
}

#[cfg(test)]
mod tests {
    use super::super::field::{add, mul};
    use super::*;

    fn k_of(u: u64) -> K {
        // pseudo-random field elements from small integers via a fixed pattern
        crate::dep::field::from_u128(((u as u128) * 0x9E37_79B9_7F4A_7C15) ^ ((u as u128) << 64))
    }

    #[test]
    fn eq_is_delta_on_booleans() {
        for m in 1..=6 {
            for a in 0..(1u32 << m) {
                for b in 0..(1u32 << m) {
                    let xa: Vec<K> = (0..m)
                        .map(|i| crate::dep::field::from_u128(((a >> (m - 1 - i)) & 1) as u128))
                        .collect();
                    let xb: Vec<K> = (0..m)
                        .map(|i| crate::dep::field::from_u128(((b >> (m - 1 - i)) & 1) as u128))
                        .collect();
                    let v = eq(&xa, &xb);
                    assert_eq!(v, crate::dep::field::from_u128(((a == b) as u8) as u128));
                }
            }
        }
    }

    #[test]
    fn eval_mle_matches_direct_sum() {
        let m = 5;
        let table: Vec<K> = (0..(1 << m)).map(|i| k_of(i as u64 * 7 + 3)).collect();
        let point: Vec<K> = (0..m).map(|i| k_of(100 + i as u64)).collect();
        // direct: Σ_b eq(point, b)·table[b]
        let mut want: K = K::ZERO;
        for idx in 0..(1usize << m) {
            let b: Vec<K> = (0..m)
                .map(|i| crate::dep::field::from_u128((((idx >> i) & 1) as u8) as u128))
                .collect();
            want = add(want, mul(eq(&point, &b), table[idx]));
        }
        assert_eq!(eval_mle(&table, &point), want);
    }

    #[test]
    fn eq_table_matches_eq() {
        let m = 4;
        let point: Vec<K> = (0..m).map(|i| k_of(31 + i as u64)).collect();
        let t = eq_table(&point);
        for idx in 0..(1usize << m) {
            let b: Vec<K> = (0..m)
                .map(|i| crate::dep::field::from_u128((((idx >> i) & 1) as u8) as u128))
                .collect();
            assert_eq!(t[idx], eq(&point, &b));
        }
    }

    #[test]
    fn lt_closed_form_matches_table_mle() {
        for n in 1..=5 {
            // LT table and its MLE via folding
            let mut table = vec![K::ZERO; 1 << (2 * n)];
            for u in 0..(1u32 << n) {
                for v in 0..(1u32 << n) {
                    let idx = ((v as usize) << n) | u as usize; // vars: u low block, v high block
                    table[idx] = crate::dep::field::from_u128(((u < v) as u8) as u128);
                }
            }
            let rx: Vec<K> = (0..n).map(|i| k_of(500 + i as u64)).collect();
            let ry: Vec<K> = (0..n).map(|i| k_of(600 + i as u64)).collect();
            // eval_mle over 2n vars: point = (rx, ry), LSB-first per block
            let mut point = rx.clone();
            point.extend(ry.iter().copied());
            assert_eq!(lt_mle(&rx, &ry), eval_mle(&table, &point));
            // boolean sanity
            for u in 0..(1u32 << n) {
                for v in 0..(1u32 << n) {
                    let bx: Vec<K> = (0..n)
                        .map(|i| crate::dep::field::from_u128((((u >> i) & 1) as u8) as u128))
                        .collect();
                    let by: Vec<K> = (0..n)
                        .map(|i| crate::dep::field::from_u128((((v >> i) & 1) as u8) as u128))
                        .collect();
                    assert_eq!(
                        lt_mle(&bx, &by),
                        crate::dep::field::from_u128(((u < v) as u8) as u128)
                    );
                }
            }
        }
    }
}
