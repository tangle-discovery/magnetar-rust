//! Exact equality-weight sums on run intervals.
//!
//! A full Boolean subcube sums to one, including in characteristic two.
//! A dyadic prefix can therefore be evaluated from its high-bit path in
//! O(log T) field operations. Dense boundaries use the existing O(T)
//! equality table instead. This is a construction representation choice;
//! its work estimate is not a measured field-operation counter.
use mfield::tower256::F256;

pub(super) enum Intervals {
    Dense(Vec<F256>),
    Dyadic { point: Vec<F256>, len: usize },
    Parity(usize),
}

impl Intervals {
    pub(super) fn new(point: Option<&[F256]>, len: usize, boundaries: usize) -> Self {
        let Some(point) = point else {
            return Self::Parity(len);
        };
        assert_eq!(len, 1usize << point.len());
        // Each boundary can request two prefixes. Choose the sparse exact
        // formula only when its structural work bound beats a dense fill.
        let estimate = boundaries.saturating_mul(2 * point.len().max(1));
        if estimate < len {
            Self::Dyadic {
                point: point.to_vec(),
                len,
            }
        } else {
            let equality = mpoly::eq_table256(point);
            let mut prefix = Vec::with_capacity(len + 1);
            prefix.push(F256::ZERO);
            for value in equality {
                prefix.push(prefix.last().unwrap().add(value));
            }
            Self::Dense(prefix)
        }
    }
    pub(super) fn len(&self) -> usize {
        match self {
            Self::Dense(p) => p.len() - 1,
            Self::Dyadic { len, .. } | Self::Parity(len) => *len,
        }
    }
    fn dyadic_prefix(point: &[F256], count: usize) -> F256 {
        if count == 0 {
            return F256::ZERO;
        }
        if count == 1usize << point.len() {
            return F256::ONE;
        }
        let mut sum = F256::ZERO;
        let mut path = F256::ONE;
        for bit in (0..point.len()).rev() {
            let zero = F256::ONE.add(point[bit]);
            if count >> bit & 1 == 1 {
                // This zero branch permits every lower bit; their
                // equality weights sum to one rather than 2^bit.
                sum = sum.add(path.mul(zero));
                path = path.mul(point[bit]);
            } else {
                path = path.mul(zero);
            }
        }
        sum
    }
    pub(super) fn weight(&self, start: usize, end: usize) -> F256 {
        assert!(start <= end && end <= self.len());
        match self {
            Self::Dense(p) => p[start].add(p[end]),
            Self::Dyadic { point, .. } => {
                Self::dyadic_prefix(point, start).add(Self::dyadic_prefix(point, end))
            }
            Self::Parity(_) => {
                if (end - start) & 1 == 1 {
                    F256::ONE
                } else {
                    F256::ZERO
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mfield::K;
    #[test]
    fn dyadic_and_dense_intervals_match_full_field_boolean_cubes() {
        for n in 0..12 {
            for kind in 0..4 {
                let point: Vec<_> = (0..n)
                    .map(|i| match kind {
                        0 => F256::ZERO,
                        1 => F256::ONE,
                        2 => {
                            if i & 1 == 0 {
                                F256::ZERO
                            } else {
                                F256::ONE
                            }
                        }
                        _ => F256 {
                            lo: K((i as u128 + 17).rotate_left(71)),
                            hi: K((i as u128 + 29).rotate_left(97)),
                        },
                    })
                    .collect();
                let len = 1 << n;
                let dense = Intervals::new(Some(&point), len, usize::MAX);
                let sparse = Intervals::Dyadic {
                    point: point.clone(),
                    len,
                };
                let eq = mpoly::eq_table256(&point);
                let mut reference = F256::ZERO;
                for end in 0..=len {
                    assert_eq!(dense.weight(0, end), reference);
                    assert_eq!(
                        sparse.weight(0, end),
                        reference,
                        "n={n} kind={kind} end={end}"
                    );
                    let start = end / 3;
                    assert_eq!(sparse.weight(start, end), dense.weight(start, end));
                    if end < len {
                        reference = reference.add(eq[end]);
                    }
                }
                assert_eq!(sparse.weight(0, len), F256::ONE);
            }
        }
    }
    #[test]
    fn unweighted_intervals_retain_characteristic_two_parity() {
        let weights = Intervals::new(None, 1024, 0);
        for a in 0..32 {
            for b in a..32 {
                let expected = (a..b).fold(F256::ZERO, |x, _| x.add(F256::ONE));
                assert_eq!(weights.weight(a, b), expected);
            }
        }
    }
}
