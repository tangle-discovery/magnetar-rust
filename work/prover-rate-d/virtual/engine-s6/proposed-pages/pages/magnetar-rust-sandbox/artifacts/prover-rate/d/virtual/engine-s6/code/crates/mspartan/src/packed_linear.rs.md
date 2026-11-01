```rust
//! Source-derived K linear forms over a binary row, evaluated BEFORE the
//! F256 instance fold. Linearity makes this exactly the old matrix-on-folded
//! witness computation. Consecutive basis-bit coefficients consume one packed
//! word slice instead of multiplying one F256 value for every source bit.
use crate::r1cs::R1cs;
use crate::zbits::ZLazy;
use mfield::{tower256::F256, K};

struct WordRun {
    column: usize,
    width: usize,
    shift: usize,
}
#[derive(Default)]
pub(crate) struct KForm {
    constant: K,
    runs: Vec<WordRun>,
    terms: Vec<(usize, K)>,
}
impl KForm {
    fn compile(entries: &[(u32, u32, K)], suffix: &[K]) -> Self {
        let mut out = Self::default();
        let mut witness = Vec::new();
        for &(_, column, value) in entries {
            if column & 1 == 1 {
                if suffix[(column >> 1) as usize] == K::ONE {
                    out.constant = out.constant.add(value);
                }
            } else if value != K::ZERO {
                witness.push((column as usize / 2, value));
            }
        }
        let mut i = 0;
        while i < witness.len() {
            let (column, value) = witness[i];
            let mut width = 1;
            let shift = value.0.trailing_zeros() as usize;
            if value.0.is_power_of_two() {
                while i + width < witness.len()
                    && shift + width < 128
                    && witness[i + width] == (column + width, K(1u128 << (shift + width)))
                {
                    width += 1;
                }
            }
            if width >= 2 {
                out.runs.push(WordRun {
                    column,
                    width,
                    shift,
                });
            } else {
                out.terms.push((column, value));
            }
            i += width;
        }
        out
    }
    fn witness_value(&self, view: &ZLazy<'_>, instance: usize) -> K {
        let mut value = K::ZERO;
        for run in &self.runs {
            value = value.add(K(
                view.word_bits(instance, run.column, run.width) << run.shift
            ));
        }
        for &(column, coefficient) in &self.terms {
            if view.bit(instance, column) == 1 {
                value = value.add(coefficient);
            }
        }
        value
    }
    pub(crate) fn fold(&self, view: &ZLazy<'_>, first: usize, weights: &[F256]) -> F256 {
        let mut value = F256::from_k(self.constant);
        if self.runs.is_empty() && self.terms.is_empty() {
            return value;
        }
        for (offset, &weight) in weights.iter().enumerate() {
            let image = self.witness_value(view, first + offset);
            if image == K::ONE {
                value = value.add(weight);
            } else if image != K::ZERO {
                value = value.add(F256 {
                    lo: weight.lo.mul(image),
                    hi: weight.hi.mul(image),
                });
            }
        }
        value
    }
}

pub(crate) struct PackedLinearRows {
    pub(crate) rows: Vec<(usize, [KForm; 3])>,
    scalar_coefficients: usize,
    dynamic_field_forms: usize,
}
impl PackedLinearRows {
    pub(crate) fn compile(
        base: &R1cs,
        row_start: &[Vec<u32>; 3],
        union: &[u32],
        bool_mats: &[bool; 3],
        suffix: &[K],
    ) -> Option<Self> {
        if bool_mats.iter().all(|&b| b) || suffix.iter().any(|v| v.0 > 1) {
            return None;
        }
        let mats = [&base.a.entries, &base.b.entries, &base.c.entries];
        let mut scalar_coefficients = 0;
        let mut dynamic_field_forms = 0;
        let mut packed_runs = 0;
        let rows = union
            .iter()
            .map(|&r| {
                let row = r as usize;
                let forms = std::array::from_fn(|mi| {
                    let entries =
                        &mats[mi][row_start[mi][row] as usize..row_start[mi][row + 1] as usize];
                    let form = KForm::compile(entries, suffix);
                    packed_runs += form.runs.len();
                    if !bool_mats[mi] {
                        scalar_coefficients += entries.len();
                        dynamic_field_forms +=
                            usize::from(!form.runs.is_empty() || !form.terms.is_empty());
                    }
                    form
                });
                (row, forms)
            })
            .collect();
        if packed_runs == 0 {
            return None;
        }
        Some(Self {
            rows,
            scalar_coefficients,
            dynamic_field_forms,
        })
    }
    pub(crate) fn public_work_shape(&self) -> (usize, usize, usize) {
        (
            self.rows.len(),
            self.scalar_coefficients,
            self.dynamic_field_forms,
        )
    }

    /// Choose by the public source's field-operation bound, not a security
    /// parameter or a machine-tuned cutoff. Embedding one K image costs two
    /// K multiplications; the old path pays that per matrix coefficient.
    pub(crate) fn use_at_level(&self, level: usize) -> bool {
        level > 0
            && (1usize << level)
                .checked_mul(self.dynamic_field_forms)
                .is_some_and(|cost| cost < self.scalar_coefficients)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::WitnessBits;
    use mpoly::eq_table256;
    #[test]
    fn compiled_words_and_constants_equal_original_linear_form_at_full_field_points() {
        let rows: Vec<Vec<u8>> = (0..32)
            .map(|u| {
                (0..256)
                    .map(|b| (((u * 113 + b * 19 + (u ^ b) * 7) >> (b % 6)) & 1) as u8)
                    .collect()
            })
            .collect();
        let witness = WitnessBits::from_bits(&rows, 256);
        let suffix: Vec<_> = (0..256).map(|i| K((i % 3 == 0) as u128)).collect();
        let view = ZLazy::new(&witness, suffix.clone(), 5);
        for (first_column, width, shift) in [(0usize, 64usize, 0usize), (65, 64, 64), (96, 128, 0)]
        {
            let mut entries: Vec<_> = (0..width)
                .map(|b| (0, (2 * (first_column + b)) as u32, K(1u128 << (shift + b))))
                .collect();
            entries.extend([
                (0, 3, K(0xf00123456789abcdef)),
                (0, 481, K(1u128 << 127)),
                (0, 480, K(0x9876543210abcdef)),
            ]);
            entries.sort_by_key(|&(_, col, _)| col);
            let form = KForm::compile(&entries, &suffix);
            assert!(!form.runs.is_empty());
            for k in 0..=4 {
                let point: Vec<_> = (0..k)
                    .map(|i| F256 {
                        lo: K(17 + i as u128 * 7),
                        hi: K(109 + i as u128 * 31),
                    })
                    .collect();
                let weights = eq_table256(&point);
                let mut expected = F256::ZERO;
                for (u, &weight) in weights.iter().enumerate() {
                    let mut image = K::ZERO;
                    for &(_, col, coef) in &entries {
                        let bit = if col & 1 == 0 {
                            rows[u][col as usize / 2]
                        } else {
                            suffix[col as usize / 2].0 as u8
                        };
                        if bit == 1 {
                            image = image.add(coef);
                        }
                    }
                    expected = expected + weight * F256::from_k(image);
                }
                assert_eq!(form.fold(&view, 0, &weights), expected);
            }
        }
    }
}
```
