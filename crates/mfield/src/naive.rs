//! Test-only independent slow reference implementation of GF(2^128).
//!
//! Deliberately shares NO code with the fast implementation in this crate:
//! elements are `[u64; 2]` limbs, multiplication is bit-by-bit shift-XOR of
//! the whole second operand with explicit one-bit-at-a-time reduction mod
//! x^128 + x^7 + x^2 + x + 1, and inversion is its own square-and-multiply
//! pow. Cross-checks mul/add/square/inv/frob against the public API.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct N([u64; 2]);

impl N {
    pub fn from_u128(v: u128) -> N {
        N([v as u64, (v >> 64) as u64])
    }

    pub fn to_u128(self) -> u128 {
        self.0[0] as u128 | ((self.0[1] as u128) << 64)
    }

    #[inline]
    fn bit(self, i: usize) -> bool {
        (self.0[i / 64] >> (i % 64)) & 1 == 1
    }

    pub fn add(self, o: N) -> N {
        N([self.0[0] ^ o.0[0], self.0[1] ^ o.0[1]])
    }

    /// Bit-by-bit carry-less multiply, then fold high bits one at a time.
    pub fn mul(self, o: N) -> N {
        // 256-bit accumulator: acc ^= (o << j) for every set bit j of self.
        let mut acc = [0u64; 4];
        let mut shifted = [o.0[0], o.0[1], 0u64, 0u64]; // o << 0
        for j in 0..128 {
            if self.bit(j) {
                for k in 0..4 {
                    acc[k] ^= shifted[k];
                }
            }
            // shifted <<= 1 (explicit one-bit carry chain).
            let mut carry = 0u64;
            for k in 0..4 {
                let new_carry = shifted[k] >> 63;
                shifted[k] = (shifted[k] << 1) | carry;
                carry = new_carry;
            }
        }
        // Explicit one-bit-at-a-time reduction: x^p = x^(p-128) * x^128 and
        // x^128 ≡ x^7 + x^2 + x + 1, so bit p >= 128 folds to bits
        // p-128+{0,1,2,7}, all strictly below p (p-128+7 = p-121 < p).
        for p in (128..256).rev() {
            if (acc[p / 64] >> (p % 64)) & 1 == 1 {
                acc[p / 64] ^= 1u64 << (p % 64); // clear bit p
                for t in [0usize, 1, 2, 7] {
                    let q = p - 128 + t;
                    acc[q / 64] ^= 1u64 << (q % 64);
                }
            }
        }
        N([acc[0], acc[1]])
    }

    pub fn square(self) -> N {
        self.mul(self)
    }

    /// Its own square-and-multiply pow (exponent bits, LSB first).
    pub fn pow(self, mut e: u128) -> N {
        let mut acc = N::from_u128(1);
        let mut base = self;
        while e != 0 {
            if e & 1 == 1 {
                acc = acc.mul(base);
            }
            base = base.square();
            e >>= 1;
        }
        acc
    }

    /// Its own inverse via its own pow: x^-1 = x^(2^128 - 2).
    pub fn inv(self) -> N {
        self.pow(!0u128 - 1)
    }
}

#[cfg(test)]
mod tests {
    use super::N;
    use crate::K;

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
    fn naive_cross_checks_public_api() {
        let mut edges = vec![0u128, 1, 2, 1 << 127, !0u128, 0x87, 1 << 64, 3];
        let mut next = rng(0xB7E1_5162_8AED_2A6B);
        for _ in 0..500 {
            edges.push(next());
        }
        let n = edges.len();
        for i in 0..n {
            let a = edges[i];
            let na = N::from_u128(a);
            for j in 0..n {
                let b = edges[j];
                let nb = N::from_u128(b);
                assert_eq!(
                    na.add(nb).to_u128(),
                    K(a).add(K(b)).0,
                    "add a={a:#x} b={b:#x}"
                );
                assert_eq!(
                    na.mul(nb).to_u128(),
                    K(a).mul(K(b)).0,
                    "mul a={a:#x} b={b:#x}"
                );
            }
            assert_eq!(na.square().to_u128(), K(a).square().0, "square a={a:#x}");
            assert_eq!(
                na.square().square().to_u128(),
                K(a).frob(2).0,
                "frob2 a={a:#x}"
            );
            if a != 0 {
                assert_eq!(
                    na.inv().to_u128(),
                    K(a).try_inv().expect("nonzero").0,
                    "inv a={a:#x}"
                );
            } else {
                assert_eq!(K(a).try_inv(), None);
            }
        }
    }

    #[test]
    fn naive_frob_matches_public() {
        let mut next = rng(0xE9B5_6DB5_5FF0_3C2A);
        for _ in 0..500 {
            let a = next();
            let na = N::from_u128(a);
            assert_eq!(na.square().to_u128(), K(a).frob(1).0, "frob1 a={a:#x}");
        }
    }

    #[test]
    fn naive_own_axioms() {
        // Sanity inside the naive implementation itself.
        assert_eq!(N::from_u128(1).mul(N::from_u128(1)), N::from_u128(1));
        assert_eq!(
            N::from_u128(1u128 << 127).mul(N::from_u128(2)),
            N::from_u128(0x87)
        );
        let mut next = rng(0x59F2_8114_733C_86B3);
        for _ in 0..50 {
            let a = N::from_u128(next());
            if a == N::from_u128(0) {
                continue;
            }
            assert_eq!(a.mul(a.inv()), N::from_u128(1));
        }
    }
}
