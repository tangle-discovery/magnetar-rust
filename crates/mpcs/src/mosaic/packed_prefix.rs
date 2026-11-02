//! Contract a native packed word before lifting the remaining table to E.
//!
//! For k <= 7, each aligned 2^k-bit source fiber fits in one K storage word.
//! Its partial MLE is XOR_{p:bit[p]=1} eq(challenges,p). A byte lookup stores
//! exactly that XOR for its eight positions, so evaluation needs <=16 lookups
//! and XORs, without materializing 2^k separate E-valued source entries.

use mfield::{tower256::F256, K};
use mpoly::eq_table256;

/// 128 packed Boolean coefficients per native K storage word. This is a
/// representation boundary, not a change of challenge field or degree.
pub(super) const WORD_VARIABLES: usize = 7;

pub(super) struct PackedPrefix {
    variables: usize,
    bytes: Vec<[F256; 256]>,
}

impl PackedPrefix {
    pub(super) fn new(point: &[F256]) -> Self {
        assert!(point.len() <= WORD_VARIABLES);
        let weights = eq_table256(point);
        let bytes = weights.chunks(8).map(|chunk| {
            let mut table = [F256::ZERO; 256];
            for pattern in 1..256usize {
                let bit = pattern.trailing_zeros() as usize;
                table[pattern] = table[pattern & (pattern-1)].add(
                    chunk.get(bit).copied().unwrap_or(F256::ZERO));
            }
            table
        }).collect();
        Self { variables: point.len(), bytes }
    }

    /// `start` names a power-of-two aligned source fiber, wholly contained in
    /// one 128-bit storage word. Mosaic component starts have this alignment.
    pub(super) fn evaluate(&self, packed: &[K], start: usize) -> F256 {
        debug_assert_eq!(start % (1usize << self.variables), 0);
        let word = packed[start >> 7].0 >> (start & 127);
        self.bytes.iter().enumerate().fold(F256::ZERO, |value, (byte, table)|
            value.add(table[((word >> (8*byte)) & 255) as usize]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_word_fibers_equal_independent_multilinear_evaluation() {
        let packed: Vec<K> = (0..19).map(|j| K(0x19f0aa01c3299987u128
            .wrapping_mul(0x1000000000000000000000031u128 + j*73))).collect();
        let mut cases = 0;
        for k in 0..=WORD_VARIABLES {
            let point: Vec<_> = (0..k).map(|j| F256 { lo: K(31+j as u128), hi: K(77+3*j as u128) }).collect();
            let contraction = PackedPrefix::new(&point);
            for start in (0..packed.len()*128).step_by(1 << k) {
                let table: Vec<_> = (start..start+(1 << k)).map(|i|
                    K((packed[i >> 7].0 >> (i & 127)) & 1)).collect();
                assert_eq!(contraction.evaluate(&packed, start), mpoly::mle_eval256(&table, &point));
                cases += 1;
            }
        }
        println!("PACKED_NATIVE_PREFIX_FIBERS={cases}");
    }
}
