//! LUT-based squaring (Frobenius) for GF(2^128) in the packing basis.
//!
//! Squaring is GF(2)-linear in the packing basis: (a + b)^2 = a^2 + b^2, and
//! squaring a single byte value v at byte position i depends only on (i, v).
//! So square(a) = XOR over the 16 bytes of LUT[i][byte_i(a)], where
//! LUT[i][v] = mul_portable((v as u128) << (8*i), itself). Tables are built
//! lazily with the portable multiplier (the semantic reference) and cached.

use std::sync::OnceLock;

type SquareTables = [[u128; 256]; 16];

static SQUARE_LUT: OnceLock<SquareTables> = OnceLock::new();

fn build_tables() -> SquareTables {
    let mut t = [[0u128; 256]; 16];
    for i in 0..16usize {
        for v in 0..256usize {
            let x = (v as u128) << (8 * i);
            t[i][v] = crate::mul_portable(x, x);
        }
    }
    t
}

#[inline]
fn tables() -> &'static SquareTables {
    SQUARE_LUT.get_or_init(build_tables)
}

/// LUT-based squaring; equals K(a).mul(K(a)) for every a.
#[inline]
pub fn square(a: u128) -> u128 {
    let t = tables();
    let mut r = 0u128;
    for i in 0..16usize {
        let byte = ((a >> (8 * i)) & 0xff) as usize;
        r ^= t[i][byte];
    }
    r
}

#[cfg(test)]
mod tests {
    use super::square;
    use crate::{mul_portable, K};

    fn rng(seed: u128) -> impl FnMut() -> u128 {
        let mut s = seed;
        move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        }
    }

    #[test]
    fn square_lut_matches_mul() {
        // Edges.
        let edges = [0u128, 1, 2, 3, 0x87, 1 << 63, 1 << 64, 1 << 127, !0u128];
        for &a in &edges {
            assert_eq!(square(a), mul_portable(a, a), "a={a:#x}");
            assert_eq!(K(a).square(), K(mul_portable(a, a)), "a={a:#x}");
        }
        let mut next = rng(0xA409_3822_299F_31D0);
        for _ in 0..2000 {
            let a = next();
            assert_eq!(square(a), mul_portable(a, a), "a={a:#x}");
        }
    }

    #[test]
    fn frob_matches_pow() {
        let mut next = rng(0x0821_FA98_D924_7F13);
        // frob(k) = x^(2^k) for k = 0..15 on random elements.
        for _ in 0..40 {
            let a = K(next());
            for k in 0..16u32 {
                assert_eq!(a.frob(k), a.pow_bits(1u128 << k), "k={k}");
            }
            // A few large k (frob is 128-periodic).
            for &k in &[31u32, 63, 64, 100, 127, 128, 129, 255, 1000, 1 << 20] {
                assert_eq!(a.frob(k), a.pow_bits(1u128 << (k % 128)), "k={k}");
                assert_eq!(a.frob(k), a.frob(k % 128), "k={k}");
            }
        }
    }
}
