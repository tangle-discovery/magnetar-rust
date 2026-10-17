//! mpoly — MLE utilities [STUB — pcs-lead temporary local implementation].
//! Signatures frozen to `docs/core-contracts.md` v1; replaced by core's crate at
//! the next sync.
//!
//! Convention (binding): an evaluation table `t: Vec<K>` of length `2^v` is a
//! multilinear polynomial in v variables; variable 0 is the LEAST significant bit
//! of the index. Binding variable 0: `t'[i] = t[2i]*(1-r) + t[2i+1]*r`.

use mfield::K;

/// eq(r, x) table over the Boolean cube: len 2^r.len(), x enumerates the cube,
/// var0 = LSB. eq(r,x) = prod_j (x_j ? r_j : 1 + r_j)   (char 2: (1 + r_j + x_j)).
pub fn eq_table(r: &[K]) -> Vec<K> {
    let mut t = vec![K::ONE];
    for &rj in r {
        let mut next = Vec::with_capacity(t.len() * 2);
        for &v in &t {
            next.push(v + v.mul(rj)); // (1 + rj) * v
        }
        for &v in &t {
            next.push(v.mul(rj)); // rj * v
        }
        t = next;
    }
    t
}

/// eq(r, x) for Boolean x packed in the low bits of a u64.
pub fn eq_eval(r: &[K], x: u64) -> K {
    let mut acc = K::ONE;
    for (j, &rj) in r.iter().enumerate() {
        if j >= 64 {
            break;
        }
        let xj = K::from_bool((x >> j) & 1 == 1);
        acc = acc.mul(xj.mul(rj) + (K::ONE + xj).mul(K::ONE + rj));
    }
    acc
}

/// In-place fold of the eq table's variable 0 at challenge r (treated as generic table).
pub fn eq_bind(table: &mut Vec<K>, r: K) {
    mle_bind(table, r);
}

/// Evaluate a multilinear table at an arbitrary point (LSB-first variables).
pub fn mle_eval(table: &[K], point: &[K]) -> K {
    let e = eq_table(point);
    let mut acc = K::ZERO;
    for (i, &v) in table.iter().enumerate() {
        if !v.is_zero() {
            acc = acc + v.mul(e[i]);
        }
    }
    acc
}

/// In-place fold variable 0: t'[i] = t[2i]*(1-r) + t[2i+1]*r; halves the length.
pub fn mle_bind(table: &mut Vec<K>, r: K) {
    assert!(table.len() % 2 == 0, "table length must be even");
    let half = table.len() / 2;
    for i in 0..half {
        let a = table[2 * i];
        let b = table[2 * i + 1];
        table[i] = a + (b + a).mul(r); // a*(1-r) + b*r in char 2: a + (a+b)*r
    }
    table.truncate(half);
}

pub fn mle_bind_all(table: &mut Vec<K>, point: &[K]) {
    for &r in point {
        mle_bind(table, r);
    }
}

pub fn fold_table(table: &[K], r: &[K]) -> K {
    let mut t = table.to_vec();
    mle_bind_all(&mut t, r);
    debug_assert_eq!(t.len(), 1);
    t[0]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn splitmix(s: &mut u64) -> u64 {
        *s = s.wrapping_add(0x9E3779B97F4A7C15);
        let z = *s;
        let z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB)
    }

    fn rand_k(s: &mut u64) -> K {
        let lo = splitmix(s) as u128;
        let hi = splitmix(s) as u128;
        K((hi << 64) | lo)
    }

    #[test]
    fn eq_table_matches_eval() {
        let mut s = 42u64;
        let r: Vec<K> = (0..7).map(|_| rand_k(&mut s)).collect();
        let t = eq_table(&r);
        for x in 0..(1u64 << 7) {
            assert_eq!(t[x as usize], eq_eval(&r, x), "x={x}");
        }
    }

    #[test]
    fn bind_is_eval() {
        // mle_bind must commute: fold_table(table, point) == mle_eval(table, point)
        let mut s = 7u64;
        let nv = 6;
        let table: Vec<K> = (0..(1usize << nv)).map(|_| rand_k(&mut s)).collect();
        let point: Vec<K> = (0..nv).map(|_| rand_k(&mut s)).collect();
        assert_eq!(fold_table(&table, &point), mle_eval(&table, &point));
    }

    #[test]
    fn eq_sum_is_one() {
        let mut s = 99u64;
        let r: Vec<K> = (0..5).map(|_| rand_k(&mut s)).collect();
        let t = eq_table(&r);
        assert_eq!(t.iter().fold(K::ZERO, |a, b| a + *b), K::ONE);
    }
}
