//! Test-only independent slow reference implementation of GF(2^256) as the
//! tower K[y]/(y^2 + y + mu) over [u64; 4] limbs.
//!
//! Deliberately shares NO code with the fast implementation in this crate:
//! GF(2^128) multiplication is bit-by-bit shift-XOR of the whole second
//! operand with explicit one-bit-at-a-time reduction mod
//! x^128 + x^7 + x^2 + x + 1, and the tower product is SCHOOLBOOK
//! (a0 b0, a0 b1, a1 b0, a1 b1 plus the mu fold) rather than Karatsuba.
//! Inversion is its own 256-bit square-and-multiply pow.

use crate::tower256::F256;
use crate::K;

/// mu = x^121 as [u64; 2]: 1 << 121 = word1 bit 57.
const MU_W: [u64; 2] = [0, 1u64 << 57];

/// Naive GF(2^128) word over [u64; 2] (low limb first).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct W128(pub [u64; 2]);

impl W128 {
    pub fn add(self, o: W128) -> W128 {
        W128([self.0[0] ^ o.0[0], self.0[1] ^ o.0[1]])
    }

    #[inline]
    fn bit(self, i: usize) -> bool {
        (self.0[i / 64] >> (i % 64)) & 1 == 1
    }

    /// Bit-by-bit carry-less multiply then fold bits >= 128 one at a time.
    pub fn gf128_mul(self, o: W128) -> W128 {
        let mut acc = [0u64; 4];
        let mut shifted = [o.0[0], o.0[1], 0u64, 0u64]; // o << 0
        for j in 0..128 {
            if self.bit(j) {
                for k in 0..4 {
                    acc[k] ^= shifted[k];
                }
            }
            let mut carry = 0u64;
            for k in 0..4 {
                let new_carry = shifted[k] >> 63;
                shifted[k] = (shifted[k] << 1) | carry;
                carry = new_carry;
            }
        }
        // x^p = x^(p-128) * x^128 with x^128 = x^7+x^2+x+1: bit p folds to
        // bits p-128+{0,1,2,7}, all strictly below p.
        for p in (128..256).rev() {
            if (acc[p / 64] >> (p % 64)) & 1 == 1 {
                acc[p / 64] ^= 1u64 << (p % 64);
                for t in [0usize, 1, 2, 7] {
                    let q = p - 128 + t;
                    acc[q / 64] ^= 1u64 << (q % 64);
                }
            }
        }
        W128([acc[0], acc[1]])
    }

    pub fn gf128_square(self) -> W128 {
        self.gf128_mul(self)
    }

    pub fn to_k_word(self) -> K {
        K(self.0[0] as u128 | ((self.0[1] as u128) << 64))
    }
}

/// Wrap a K element into the naive GF(2^128) word.
pub fn gf128_word(k: K) -> W128 {
    W128([k.0 as u64, (k.0 >> 64) as u64])
}

/// Naive GF(2^256) element: limbs 0,1 = lo (c0), limbs 2,3 = hi (c1).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct N256(pub [u64; 4]);

impl N256 {
    pub fn from_f256(v: F256) -> N256 {
        N256([
            v.lo.0 as u64,
            (v.lo.0 >> 64) as u64,
            v.hi.0 as u64,
            (v.hi.0 >> 64) as u64,
        ])
    }

    pub fn to_f256(self) -> F256 {
        let lo = self.0[0] as u128 | ((self.0[1] as u128) << 64);
        let hi = self.0[2] as u128 | ((self.0[3] as u128) << 64);
        F256 {
            lo: K(lo),
            hi: K(hi),
        }
    }

    fn lo(self) -> W128 {
        W128([self.0[0], self.0[1]])
    }

    fn hi(self) -> W128 {
        W128([self.0[2], self.0[3]])
    }

    pub fn add(self, o: N256) -> N256 {
        let mut r = [0u64; 4];
        for k in 0..4 {
            r[k] = self.0[k] ^ o.0[k];
        }
        N256(r)
    }

    /// Schoolbook tower multiply: (a0+a1 y)(b0+b1 y) = (a0 b0 + mu a1 b1)
    /// + (a0 b1 + a1 b0 + a1 b1) y with y^2 = y + mu (the trailing a1 b1 is
    /// the y-term of a1 b1 y^2). Five bit-by-bit K-muls total.
    pub fn mul(self, o: N256) -> N256 {
        let a0b0 = self.lo().gf128_mul(o.lo());
        let a1b1 = self.hi().gf128_mul(o.hi());
        let a0b1 = self.lo().gf128_mul(o.hi());
        let a1b0 = self.hi().gf128_mul(o.lo());
        let lo = a0b0.add(W128(MU_W).gf128_mul(a1b1));
        let hi = a0b1.add(a1b0).add(a1b1);
        N256([lo.0[0], lo.0[1], hi.0[0], hi.0[1]])
    }

    pub fn square(self) -> N256 {
        self.mul(self)
    }

    /// Its own square-and-multiply pow with a 256-bit exponent as
    /// (low, high) u128 limbs, bits LSB-first (counter shifts carry from
    /// the high limb into the low limb).
    pub fn pow(self, e: (u128, u128)) -> N256 {
        let mut acc = N256([1, 0, 0, 0]);
        let mut base = self;
        let (mut lo, mut hi) = e;
        while lo != 0 || hi != 0 {
            if lo & 1 == 1 {
                acc = acc.mul(base);
            }
            let carry = hi & 1;
            lo = (lo >> 1) | (carry << 127);
            hi >>= 1;
            base = base.square();
        }
        acc
    }

    /// Its own inverse: x^(2^256 - 2).
    pub fn inv(self) -> N256 {
        self.pow((!0u128 - 1, !0u128))
    }
}
