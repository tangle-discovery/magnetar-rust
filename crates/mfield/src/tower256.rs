//! GF(2^256) as the Artin–Schreier quadratic tower over K = GF(2^128).
//!
//! Construction (pinned in `tower256.md`, per Director decree D6 the canonical
//! challenge field): K' = K[y] / (y^2 + y + mu) with mu = x^121 (packing-basis
//! bit 121 of K). The polynomial y^2 + y + mu is irreducible over K iff it has
//! no root in K iff Tr(mu) = 1, where Tr is the absolute trace of K. The
//! half-trace/trace test in `tests` below re-verifies Tr(mu) = 1 (and that the
//! only trace-1 packing-basis coordinates are 121 and 127), plus a direct
//! GF(2)-linear-algebra proof that y^2 + y = mu has no solution.
//!
//! Elements are pairs `(lo, hi)` of K, c = lo + hi*y. K embeds as hi = 0;
//! the packing basis extends: witness bits 0..127 = lo, 128..255 = hi.

use crate::K;

/// The tower constant: y^2 + y + MU = 0, MU = x^121 in the packing basis.
/// Tr(MU) = 1 (asserted in tests), so the modulus is irreducible over K.
pub const MU: K = K(1u128 << 121);

/// Element of GF(2^256) = K[y]/(y^2 + y + MU): c = lo + hi*y.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct F256 {
    pub lo: K,
    pub hi: K,
}

impl core::fmt::Debug for F256 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "F256({:#034x}, {:#034x})", self.lo.0, self.hi.0)
    }
}

impl F256 {
    pub const ZERO: F256 = F256 {
        lo: K::ZERO,
        hi: K::ZERO,
    };
    pub const ONE: F256 = F256 {
        lo: K::ONE,
        hi: K::ZERO,
    };

    /// Canonical embedding of K (hi = 0).
    #[inline]
    pub const fn from_k(a: K) -> F256 {
        F256 { lo: a, hi: K::ZERO }
    }

    /// The K-component view: Some(lo) iff hi == 0, else None.
    #[inline]
    pub const fn to_k(self) -> Option<K> {
        if self.hi.0 == 0 {
            Some(self.lo)
        } else {
            None
        }
    }

    #[inline]
    pub fn add(self, o: F256) -> F256 {
        F256 {
            lo: self.lo.add(o.lo),
            hi: self.hi.add(o.hi),
        }
    }

    /// Multiply by x ∈ K (the element "2"): base-field multiplication acts
    /// coordinate-wise on the tower representation. Shift+reduce, no
    /// carry-less multiply — used by the round-polynomial hot loop.
    #[inline]
    pub fn mul_x(self) -> F256 {
        F256 {
            lo: self.lo.mul_x(),
            hi: self.hi.mul_x(),
        }
    }

    /// Multiply by a small integer t < 8 (a degree-≤3 polynomial in x) with
    /// at most two mul_x and adds. Falls back to a full multiply otherwise.
    #[inline]
    pub fn mul_small(self, t: u64) -> F256 {
        match t {
            0 => F256::ZERO,
            1 => self,
            2 => self.mul_x(),
            3 => self.mul_x().add(self),
            4 => self.mul_x().mul_x(),
            5 => self.mul_x().mul_x().add(self),
            6 => self.mul_x().mul_x().add(self.mul_x()),
            7 => self.mul_x().mul_x().add(self.mul_x()).add(self),
            _ => self.mul(F256::from_k(K::from_u64(t))),
        }
    }

    #[inline]
    pub fn sub(self, o: F256) -> F256 {
        self.add(o)
    }

    #[inline]
    pub fn is_zero(self) -> bool {
        self.lo.0 == 0 && self.hi.0 == 0
    }

    /// Karatsuba multiply: 3 K-muls + 1 K-mul by the constant MU.
    /// (a0 + a1 y)(b0 + b1 y) = (a0 b0 + mu a1 b1) + ((a0+a1)(b0+b1) +
    /// a0 b0) y, using y^2 = y + mu (the y-term of a1 b1 y^2 cancels one a1b1
    /// out of the Karatsuba middle: hi = a0b1 + a1b0 + a1b1).
    #[inline]
    pub fn mul(self, o: F256) -> F256 {
        let a0b0 = self.lo.mul(o.lo);
        let a1b1 = self.hi.mul(o.hi);
        let cross = K(self.lo.0 ^ self.hi.0).mul(K(o.lo.0 ^ o.hi.0));
        // [verify-time] MU = x^121 is single-bit: the MU-product is a
        // shift + one POLY fold (~6 ops) instead of a carry-less multiply.
        F256 {
            lo: a0b0.add(a1b1.mul_pow_x(121)),
            hi: cross.add(a0b0),
        }
    }

    /// (c0 + c1 y)^2 = c0^2 + mu c1^2 + c1^2 y (two K-squares, one K-mul).
    #[inline]
    pub fn square(self) -> F256 {
        let c1sq = self.hi.square();
        F256 {
            lo: self.lo.square().add(MU.mul(c1sq)),
            hi: c1sq,
        }
    }

    /// Conjugation over K: y -> y + 1, i.e. (c0, c1) -> (c0 + c1, c1).
    #[inline]
    pub fn conj(self) -> F256 {
        F256 {
            lo: self.lo.add(self.hi),
            hi: self.hi,
        }
    }

    /// Field norm N(c) = c * conj(c) = c0^2 + c0 c1 + mu c1^2 in K; zero iff
    /// c is zero.
    #[inline]
    pub fn norm(self) -> K {
        self.lo
            .square()
            .add(self.lo.mul(self.hi))
            .add(MU.mul(self.hi.square()))
    }

    /// Multiplicative inverse via c^-1 = conj(c) / N(c): one K-inversion
    /// (Itoh–Tsujii) + 2 K-muls. Panics on zero, mirroring K::inv.
    pub fn inv(self) -> F256 {
        self.try_inv().expect("F256::inv of zero")
    }

    pub fn try_inv(self) -> Option<F256> {
        if self.is_zero() {
            None
        } else {
            let ni = self.norm().inv();
            Some(F256 {
                lo: self.conj().lo.mul(ni),
                hi: self.hi.mul(ni),
            })
        }
    }

    /// Frobenius x -> x^(2^k) (256-periodic; k is taken mod 256). Note
    /// frob(128) is exactly the K-conjugation `conj`, tested below.
    pub fn frob(self, k: u32) -> F256 {
        let mut a = self;
        for _ in 0..(k % 256) {
            a = a.square();
        }
        a
    }

    /// Square-and-multiply with a 256-bit exponent given as (low, high)
    /// u128 limbs, bits LSB-first (the high limb's bit j is exponent bit
    /// 128 + j; the counter shift carries from `hi` into `lo`).
    pub fn pow_bits(self, e: (u128, u128)) -> F256 {
        let mut acc = F256::ONE;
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

    /// 32 LE bytes: lo.canonical_bytes() || hi.canonical_bytes().
    #[inline]
    pub fn canonical_bytes(self) -> [u8; 32] {
        let mut b = [0u8; 32];
        b[..16].copy_from_slice(&self.lo.canonical_bytes());
        b[16..].copy_from_slice(&self.hi.canonical_bytes());
        b
    }

    /// Inverse of `canonical_bytes` (total: every 32-byte string is an element).
    #[inline]
    pub fn from_canonical_bytes(b: [u8; 32]) -> F256 {
        let mut lo = [0u8; 16];
        let mut hi = [0u8; 16];
        lo.copy_from_slice(&b[..16]);
        hi.copy_from_slice(&b[16..]);
        F256 {
            lo: K::from_canonical_bytes(lo),
            hi: K::from_canonical_bytes(hi),
        }
    }
}

impl core::ops::Add for F256 {
    type Output = F256;
    #[inline]
    fn add(self, o: F256) -> F256 {
        F256::add(self, o)
    }
}
impl core::ops::Sub for F256 {
    type Output = F256;
    #[inline]
    fn sub(self, o: F256) -> F256 {
        F256::add(self, o)
    }
}
impl core::ops::Mul for F256 {
    type Output = F256;
    #[inline]
    fn mul(self, o: F256) -> F256 {
        F256::mul(self, o)
    }
}
impl core::ops::BitXor for F256 {
    type Output = F256;
    #[inline]
    fn bitxor(self, o: F256) -> F256 {
        F256::add(self, o)
    }
}

#[cfg(test)]
mod tests {
    use crate::naive256::{self, N256};
    use super::{F256, MU};
    use crate::K;

    /// 256-bit xorshift generator (two xorshift128 states mixed).
    struct XorShift256 {
        s0: u128,
        s1: u128,
    }

    impl XorShift256 {
        fn new(seed: u128) -> Self {
            // SplitMix-ish seeding so nearby seeds diverge immediately.
            let mut z = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
            let s0 = {
                z ^= z >> 30;
                z = z.wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z
            };
            let mut w = seed ^ 0xD1B5_4A32_D192_ED03;
            w ^= w >> 31;
            let s1 = w.wrapping_mul(0x9E37_79B9_7F4A_7C15);
            XorShift256 { s0, s1 }
        }

        fn next_u128(&mut self) -> u128 {
            // Two rounds of xorshift128 on each state, mixed.
            let mut x = self.s0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.s0 = x;
            let mut y = self.s1;
            y ^= y >> 13;
            y ^= y << 7;
            y ^= y >> 17;
            self.s1 = y;
            x ^ y.rotate_left(47)
        }

        fn next_f256(&mut self) -> F256 {
            F256 {
                lo: K(self.next_u128()),
                hi: K(self.next_u128()),
            }
        }
    }

    /// y = the generator itself: (0, 1).
    fn y_elem() -> F256 {
        F256 {
            lo: K::ZERO,
            hi: K::ONE,
        }
    }

    #[test]
    fn mu_irreducible_half_trace_trace_test() {
        // Irreducibility of y^2 + y + mu over K <=> no root of L(y) = y^2 + y
        // in K <=> Tr(mu) = 1. We check BOTH directions independently:
        // (1) the trace test via the naive (bit-by-bit) GF(2^128) reference,
        // (2) a GF(2)-linear-algebra proof that L(y) = mu is inconsistent.
        //
        // Note: a "half-trace" solver H with H(w)^2 + H(w) = w exists only in
        // odd degree; over K = GF(2^128) (even degree) the image of L is the
        // trace-0 subspace, checked directly by the linear system below.

        // (1) trace functional computed with the naive squarer.
        let trace = |m: K| -> K {
            let mut acc = naive256::gf128_word(m);
            let mut x = naive256::gf128_word(m);
            for _ in 1..128 {
                x = x.gf128_square();
                acc = acc.add(x);
            }
            acc.to_k_word()
        };
        assert_eq!(trace(MU), K::ONE, "Tr(mu) must be 1 for irreducibility");
        assert_eq!(trace(K::ONE), K::ZERO);
        let ones: Vec<usize> = (0..128)
            .filter(|&j| trace(K(1u128 << j)) == K::ONE)
            .collect();
        assert_eq!(ones, vec![121, 127], "trace-1 packing coordinates");

        // (2) L is GF(2)-linear in the packing basis: L(e_j) = e_j^2 + e_j.
        // Solve L(y) = mu by Gaussian elimination over GF(2)^128 and assert
        // the system is inconsistent (no root => irreducible), while elements
        // of the form L(t) (necessarily trace 0) DO yield a verified root.
        let solve = |w: K| -> Option<K> {
            // Unknowns t_j (packing coordinate j of the root y), equations
            // indexed by output coordinate i: sum_j t_j * bit_i(L(e_j))
            // = bit_i(w). Column j of the system is L(e_j); column 128 is
            // the augmentation w.
            let mut cols: [u128; 128] = [0; 128];
            for j in 0..128usize {
                let e = naive256::gf128_word(K(1u128 << j));
                cols[j] = e.gf128_square().add(e).to_k_word().0;
            }
            let mut rows: Vec<[bool; 129]> = Vec::with_capacity(128);
            for i in 0..128usize {
                let mut row = [false; 129];
                for j in 0..128usize {
                    row[j] = (cols[j] >> i) & 1 == 1;
                }
                row[128] = (w.0 >> i) & 1 == 1;
                rows.push(row);
            }
            // Full reduction over columns 0..128 (augmented column last).
            let mut pivot_row = 0usize;
            let mut pivot_cols = [usize::MAX; 128];
            for col in 0..128usize {
                let found = (pivot_row..128).find(|&r| rows[r][col]);
                if let Some(r) = found {
                    rows.swap(pivot_row, r);
                    for rr in 0..128 {
                        if rr != pivot_row && rows[rr][col] {
                            for c in 0..129 {
                                rows[rr][c] ^= rows[pivot_row][c];
                            }
                        }
                    }
                    pivot_cols[pivot_row] = col;
                    pivot_row += 1;
                }
            }
            // Inconsistent iff some row is all-zero in columns 0..128 but set
            // in the augmented column.
            if rows.iter().any(|r| r[128] && (0..128).all(|c| !r[c])) {
                return None;
            }
            // Unit solution (reduced row echelon, non-pivot vars = 0):
            // x_{pivot of row r} = aug_r.
            let mut sol = 0u128;
            for r in 0..pivot_row {
                if rows[r][128] {
                    sol |= 1u128 << pivot_cols[r];
                }
            }
            Some(K(sol))
        };

        assert_eq!(solve(MU), None, "L(y) = mu must have NO root in K");
        // Sanity of the solver: elements L(t) = t^2 + t are in the image and
        // are independently confirmed trace 0; the solver must find a root.
        let mut rng = XorShift256::new(0x7501_9E3A_28BF_CC71);
        let mut checked = 0;
        while checked < 5 {
            let t = K(rng.next_u128());
            let wt = naive256::gf128_word(t);
            let w = wt.gf128_square().add(wt).to_k_word();
            if w.0 == 0 {
                continue;
            }
            assert_eq!(trace(w), K::ZERO, "im(L) is trace-0");
            let r = solve(w).expect("L(t) must be in the image");
            let wr = naive256::gf128_word(r);
            assert_eq!(
                wr.gf128_square().add(wr),
                naive256::gf128_word(w),
                "reported root must satisfy r^2 + r = w"
            );
            checked += 1;
        }
    }

    #[test]
    fn field_axioms_random() {
        let mut rng = XorShift256::new(0x0B5D_1E2F_3A4B_5C6D);
        for _ in 0..200 {
            let a = rng.next_f256();
            let b = rng.next_f256();
            let c = rng.next_f256();
            assert_eq!(a.add(b), b.add(a));
            assert_eq!(a.add(b).add(c), a.add(b.add(c)));
            assert_eq!(a.add(F256::ZERO), a);
            assert_eq!(a.add(a), F256::ZERO, "characteristic 2");
            assert_eq!(a.sub(b), a.add(b));
            assert_eq!(a.mul(b), b.mul(a));
            assert_eq!(a.mul(b.mul(c)), a.mul(b).mul(c));
            assert_eq!(a.mul(F256::ONE), a);
            assert_eq!(a.mul(F256::ZERO), F256::ZERO);
            assert_eq!(a.mul(b.add(c)), a.mul(b).add(a.mul(c)));
        }
    }

    #[test]
    fn basics_and_y_relation() {
        assert!(F256::ZERO.is_zero());
        assert!(!F256::ONE.is_zero());
        assert!(F256::from_k(K(0x1234)).to_k() == Some(K(0x1234)));
        assert_eq!(y_elem().to_k(), None);
        // y^2 = y + mu
        assert_eq!(y_elem().square(), y_elem().add(F256::from_k(MU)));
        assert_eq!(y_elem().mul(y_elem()), y_elem().add(F256::from_k(MU)));
        // conjugation swaps the two roots y and y+1 of Y^2 + Y + mu
        assert_eq!(y_elem().conj(), y_elem().add(F256::ONE));
    }

    #[test]
    fn inv_roundtrip() {
        let mut rng = XorShift256::new(0x243F_6A88_85A3_08D3);
        for _ in 0..100 {
            let a = rng.next_f256();
            if a.is_zero() {
                continue;
            }
            assert_eq!(a.mul(a.inv()), F256::ONE);
            assert_eq!(a.inv().mul(a), F256::ONE);
        }
        assert_eq!(F256::ZERO.try_inv(), None);
        assert_eq!(F256::ONE.try_inv(), Some(F256::ONE));
        // y^-1: y * (y+1) = mu => y^-1 = (y+1)/mu
        let yinv = y_elem().inv();
        assert_eq!(
            yinv,
            y_elem().add(F256::ONE).mul(F256::from_k(MU.inv()))
        );
    }

    #[test]
    fn mul_square_inv_vs_naive() {
        let mut edges = vec![
            F256::ZERO,
            F256::ONE,
            y_elem(),
            F256::from_k(MU),
            F256::from_k(K(!0u128)),
            F256 {
                lo: K(0),
                hi: K(!0u128),
            },
            F256::from_canonical_bytes([0xAB; 32]),
        ];
        let mut rng = XorShift256::new(0x1319_8A2E_0370_7344);
        for _ in 0..60 {
            edges.push(rng.next_f256());
        }
        let n = edges.len();
        for i in 0..n {
            let a = edges[i];
            for j in 0..n {
                let b = edges[j];
                assert_eq!(
                    a.mul(b),
                    N256::from_f256(a).mul(N256::from_f256(b)).to_f256(),
                    "mul a={a:?} b={b:?}"
                );
            }
            assert_eq!(
                a.square(),
                N256::from_f256(a).square().to_f256(),
                "square a={a:?}"
            );
            if a.is_zero() {
                assert_eq!(a.try_inv(), None);
            } else {
                assert_eq!(
                    a.inv(),
                    N256::from_f256(a).inv().to_f256(),
                    "inv a={a:?}"
                );
            }
        }
    }

    #[test]
    fn embedding_homomorphism() {
        let mut rng = XorShift256::new(0xA409_3822_299F_31D0);
        for _ in 0..100 {
            let a = K(rng.next_u128());
            let b = K(rng.next_u128());
            assert_eq!(
                F256::from_k(a).mul(F256::from_k(b)),
                F256::from_k(a.mul(b))
            );
            assert_eq!(F256::from_k(a).add(F256::from_k(b)), F256::from_k(a.add(b)));
            assert_eq!(F256::from_k(a).square(), F256::from_k(a.square()));
            assert_eq!(F256::from_k(a).conj(), F256::from_k(a));
            assert_eq!(F256::from_k(a).norm(), a.mul(a));
            assert_eq!(F256::from_k(a).to_k(), Some(a));
            if a.0 != 0 {
                assert_eq!(F256::from_k(a).inv(), F256::from_k(a.inv()));
            }
        }
        assert_eq!(F256::from_k(K::ONE), F256::ONE);
    }

    #[test]
    fn frobenius_consistency() {
        let mut rng = XorShift256::new(0x0821_FA98_D924_7F13);
        for _ in 0..40 {
            let a = rng.next_f256();
            let b = rng.next_f256();
            // frob(k) == k repeated squarings
            for k in 0..10u32 {
                let mut want = a;
                for _ in 0..k {
                    want = want.square();
                }
                assert_eq!(a.frob(k), want, "k={k}");
            }
            for &k in &[127u32, 128, 129, 200, 255, 256, 257, 512] {
                assert_eq!(a.frob(k), a.frob(k % 256), "k={k}");
            }
            // frob(128) is conjugation over K
            assert_eq!(a.frob(128), a.conj(), "frob(128) == conj");
            assert_eq!(a.frob(256), a, "frob(256) == id");
            // Frobenius is a field homomorphism
            assert_eq!(a.add(b).frob(1), a.frob(1).add(b.frob(1)));
            assert_eq!(a.mul(b).frob(1), a.frob(1).mul(b.frob(1)));
            assert_eq!(a.add(b).frob(128), a.frob(128).add(b.frob(128)));
            assert_eq!(a.mul(b).frob(128), a.frob(128).mul(b.frob(128)));
            // frob(k) == pow_bits(2^k) with the 256-bit exponent as a pair
            for k in 0..8u32 {
                assert_eq!(a.frob(k), a.pow_bits((1u128 << k, 0)), "k={k}");
            }
            for k in [128u32, 129, 255] {
                assert_eq!(a.frob(k), a.pow_bits((0, 1u128 << (k - 128))), "k={k}");
            }
            // coefficients of K are fixed by frob(128)
            let ka = K(rng.next_u128());
            assert_eq!(F256::from_k(ka).frob(128), F256::from_k(ka));
        }
    }

    #[test]
    fn pow_bits_matches_naive_and_inv_identity() {
        let mut rng = XorShift256::new(0x4528_21E6_38D0_1357);
        for _ in 0..40 {
            let a = rng.next_f256();
            if a.is_zero() {
                continue;
            }
            let e = (rng.next_u128(), rng.next_u128());
            assert_eq!(
                a.pow_bits(e),
                N256::from_f256(a).pow(e).to_f256(),
                "pow a={a:?} e={e:?}"
            );
            // Regression: exponents whose low limb is zero (or short) must
            // pair the high-limb bits with base^(2^(128+j)).
            for e in [(0u128, rng.next_u128()), (0, 1), (1, 1), (0xF, 0xF)] {
                assert_eq!(
                    a.pow_bits(e),
                    N256::from_f256(a).pow(e).to_f256(),
                    "pow a={a:?} e={e:?}"
                );
            }
            // a^(2^256 - 2) == a^-1 (group order 2^256 - 1)
            assert_eq!(a.pow_bits((!0u128 - 1, !0u128)), a.inv());
        }
        // Small exponents by hand: a^3 = a*a*a.
        let a = F256::from_canonical_bytes([0x5A; 32]);
        assert_eq!(a.pow_bits((3, 0)), a.mul(a).mul(a));
        assert_eq!(a.pow_bits((0, 0)), F256::ONE);
        assert_eq!(F256::ZERO.pow_bits((0, 0)), F256::ONE);
    }

    #[test]
    fn serialization_roundtrip() {
        let mut rng = XorShift256::new(0x9E37_79B9_7F4A_7C15);
        let roundtrip = |a: F256| {
            let b = a.canonical_bytes();
            assert_eq!(F256::from_canonical_bytes(b), a, "a={a:?}");
            // layout: bytes 0..16 = lo LE, bytes 16..32 = hi LE
            assert_eq!(&b[..16], &a.lo.canonical_bytes());
            assert_eq!(&b[16..], &a.hi.canonical_bytes());
        };
        roundtrip(F256::ZERO);
        roundtrip(F256::ONE);
        roundtrip(y_elem());
        roundtrip(F256::from_k(MU));
        for _ in 0..100 {
            roundtrip(rng.next_f256());
        }
        // Total on arbitrary byte strings.
        let bytes = [0u8; 32];
        assert_eq!(
            F256::from_canonical_bytes(bytes),
            F256::from_k(K::from_canonical_bytes([0; 16]))
        );
        assert_eq!(
            F256::from_canonical_bytes([0xFF; 32]).canonical_bytes(),
            [0xFF; 32]
        );
    }
}
