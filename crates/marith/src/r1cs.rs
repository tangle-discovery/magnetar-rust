//! Sparse SIMD R1CS structures shared by s1 (over GF(2), coefficients u8)
//! and s2 (over K = GF(2^128), coefficients u128 in the packing basis).
//!
//! One SIMD instance = one virtual cycle (C=1). The extended witness of an
//! instance is the bit vector z = (w, 1, x) (paper §5.1, v2.1/v2.2 shape),
//! where
//!
//! * `w` — the instance's W row bits, in Layout column order (total_cols),
//! * `1` — the constant-one column,
//! * `x` — the uniform public input bits (32 input bytes + zero padding, 256).
//!
//! There are NO boundary-constant columns (v2.2): the entry micro-pc and the
//! cycle bound N bind through the public boundary forms (layout.rs
//! `BoundaryBind` / boundary.rs), never through z.
//!
//! A constraint row is (Az)·(Bz) = Cz with sparse entry lists. The
//! `next_rows` field is the Remark-4 seam for cross-cycle rows — it MUST be
//! EMPTY in v2.1-clean relations (cross-cycle structure — register/RAM/pc
//! continuity — is delegated to the memory-argument stages via the state
//! tape: state_in/state_out segments + inc.state). mprove's v22 gate rejects
//! any relation that fills it; the field remains so the gate has something
//! to count.

use crate::kfield;

/// Field-trait over the two coefficient domains. `u8` implements GF(2)
/// (add = xor, mul = and); `u128` implements K via `kfield`.
pub trait Scalar: Copy + PartialEq + std::fmt::Debug {
    const FIELD_NAME: &'static str;
    fn zero() -> Self;
    fn one() -> Self;
    fn add(a: Self, b: Self) -> Self;
    fn mul(a: Self, b: Self) -> Self;
    /// Coefficient from a single bit (0/1).
    fn bit(b: u8) -> Self;
    /// Coefficient from a packed 128-bit value (identity in the packing
    /// basis; for GF(2) only 0/1 are legal).
    fn from_u128(v: u128) -> Self;
}

impl Scalar for u8 {
    const FIELD_NAME: &'static str = "GF(2)";
    #[inline]
    fn zero() -> Self {
        0
    }
    #[inline]
    fn one() -> Self {
        1
    }
    #[inline]
    fn add(a: Self, b: Self) -> Self {
        a ^ b
    }
    #[inline]
    fn mul(a: Self, b: Self) -> Self {
        a & b
    }
    #[inline]
    fn bit(b: u8) -> Self {
        b & 1
    }
    #[inline]
    fn from_u128(v: u128) -> Self {
        debug_assert!(v <= 1, "GF(2) coefficient must be 0/1");
        v as u8
    }
}

impl Scalar for u128 {
    const FIELD_NAME: &'static str = "GF(2^128)";
    #[inline]
    fn zero() -> Self {
        0
    }
    #[inline]
    fn one() -> Self {
        1
    }
    #[inline]
    fn add(a: Self, b: Self) -> Self {
        a ^ b
    }
    #[inline]
    fn mul(a: Self, b: Self) -> Self {
        kfield::mul(a, b)
    }
    #[inline]
    fn bit(b: u8) -> Self {
        (b & 1) as u128
    }
    #[inline]
    fn from_u128(v: u128) -> Self {
        v
    }
}

/// One sparse constraint row: (A z)·(B z) = C z.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct R1csRow<T> {
    /// stable constraint id (constraints::S1_ID_BASE / S2_ID_BASE space).
    pub id: u32,
    /// A-side entries (column, coefficient).
    pub a: Vec<(u32, T)>,
    /// B-side entries.
    pub b: Vec<(u32, T)>,
    /// C-side entries.
    pub c: Vec<(u32, T)>,
}

/// A complete sparse SIMD R1CS relation for one instance, with cross-cycle
/// rows separated (paper Remark 4).
#[derive(Clone, Debug, Default)]
pub struct SparseR1cs<T> {
    /// intra-instance rows: columns index z of the SAME instance.
    pub rows: Vec<R1csRow<T>>,
    /// cross-cycle rows (Remark 4): columns index z of the NEXT instance
    /// (`Next(j)` in the Spartan wiring); the LAST instance checks them
    /// against the public final boundary.
    pub next_rows: Vec<R1csRow<T>>,
}

impl<T> SparseR1cs<T> {
    pub fn num_rows(&self) -> usize {
        self.rows.len()
    }
    pub fn num_next_rows(&self) -> usize {
        self.next_rows.len()
    }
}

/// Extended-witness column indices for z = (w, 1, x, bc), derived from the
/// layout. All bit-level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZCols {
    /// number of W columns (layout total_cols).
    pub w: u32,
    /// column of the constant-one.
    pub one: u32,
    /// first column of x (256 bits).
    pub x0: u32,
    /// total z length.
    pub len: u32,
}

impl ZCols {
    /// v2.1: NO boundary-constant columns — the entry micro-pc and the cycle
    /// bound N bind through the state-tape BinaryTwist (M0 constants and the
    /// final-state check), never through z. z = (w, ONE, x) exactly.
    pub fn new(_a_rom: u32, total_cols: u64) -> ZCols {
        let w = total_cols as u32;
        let one = w;
        let x0 = w + 1;
        let len = x0 + crate::layout::Layout::PUBLIC_INPUT_BITS;
        ZCols { w, one, x0, len }
    }
}

/// Build z (bits) from a W row and the public input bits: z = (w, ONE, x).
pub fn build_z(w_bits: &[u8], x_bits: &[u8]) -> Vec<u8> {
    let zc = ZCols::new(0, w_bits.len() as u64);
    let mut z = vec![0u8; zc.len as usize];
    z[..w_bits.len()].copy_from_slice(w_bits);
    z[zc.w as usize] = 1;
    let x_end = (zc.x0 as usize) + x_bits.len().min(256);
    z[zc.x0 as usize..x_end].copy_from_slice(&x_bits[..x_bits.len().min(256)]);
    z
}

/// Evaluate one row. CONTRACT: the A and B sides always evaluate against the
/// CURRENT instance's z (`z`); the C side evaluates against `z_next`, which
/// the caller sets equal to `z` for intra-instance rows and to the next
/// instance's z for `next_rows`. Products therefore never span instances:
/// chaining rows are linear (B = the one-column), all degree-2 terms are
/// current-instance (Remark-4 discipline).
pub fn eval_row<T: Scalar>(row: &R1csRow<T>, z: &[u8], z_next: &[u8]) -> (T, T, T) {
    let dot = |entries: &[(u32, T)], zz: &[u8]| -> T {
        let mut acc = T::zero();
        for &(col, coef) in entries {
            let bit = T::bit(zz[col as usize]);
            acc = T::add(acc, T::mul(coef, bit));
        }
        acc
    };
    (dot(&row.a, z), dot(&row.b, z), dot(&row.c, z_next))
}

/// Check one row: (Az)·(Bz) == Cz. Returns Ok(()) or Err((az, bz, cz)).
pub fn check_row<T: Scalar>(row: &R1csRow<T>, z: &[u8], z_next: &[u8]) -> Result<(), (T, T, T)> {
    let (az, bz, cz) = eval_row(row, z, z_next);
    if T::mul(az, bz) == cz {
        Ok(())
    } else {
        Err((az, bz, cz))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Toy relation over F2: z = (x, y, t, 1) with t = x·y.
    // columns: 0=x, 1=y, 2=t, 3=1. Row: A=(1 at x), B=(1 at y), C=(1 at t).
    #[test]
    fn toy_f2_row() {
        let row = R1csRow {
            id: 1,
            a: vec![(0, 1u8)],
            b: vec![(1, 1u8)],
            c: vec![(2, 1u8)],
        };
        let mut r = SparseR1cs {
            rows: vec![row],
            next_rows: vec![],
        };
        r.rows[0].id = 1;
        let z_ok = [1u8, 1, 1, 1];
        assert!(check_row(&r.rows[0], &z_ok, &z_ok).is_ok());
        let z_bad = [1, 1, 0, 1];
        assert!(check_row(&r.rows[0], &z_bad, &z_bad).is_err());
        let z_zero = [0, 1, 0, 1];
        assert!(check_row(&r.rows[0], &z_zero, &z_zero).is_ok());
    }

    // Toy select over K: y (128 bits, cols 128..256) = c·x (cols 0..128).
    // A row: β_i at x_i → Az = Σβx; B: 1 at col 256 (c); C: β_i at y_i.
    #[test]
    fn toy_k_select() {
        let beta = |i: u32| 1u128 << i;
        let mut a = Vec::new();
        let mut c = Vec::new();
        for i in 0..128 {
            a.push((i, beta(i)));
            c.push((128 + i, beta(i)));
        }
        let row = R1csRow {
            id: 2_000_000,
            a,
            b: vec![(256, 1u128)],
            c,
        };
        let mut z = vec![0u8; 257];
        for i in 0..128 {
            z[i] = (i % 3 == 0) as u8; // arbitrary x pattern
        }
        z[256] = 1; // c = 1 → y must equal x
        for i in 0..128 {
            z[128 + i] = z[i];
        }
        assert!(check_row(&row, &z, &z).is_ok());
        z[200] ^= 1; // flip one y bit
        assert!(check_row(&row, &z, &z).is_err());
        // c = 0 → y must be 0
        let mut z0 = vec![0u8; 257];
        z0[256] = 0;
        for i in 0..128 {
            z0[i] = 1;
        }
        assert!(check_row(&row, &z0, &z0).is_ok());
    }

    #[test]
    fn zcols_layout() {
        // v2.1: z = (w, ONE, x) — no boundary constants.
        let zc = ZCols::new(12, 2048);
        assert_eq!(zc.w, 2048);
        assert_eq!(zc.one, 2048);
        assert_eq!(zc.x0, 2049);
        assert_eq!(zc.len, 2049 + 256);
    }

    #[test]
    fn build_z_contents() {
        let w = vec![0u8; 100];
        let mut x = vec![0u8; 256];
        x[3] = 1;
        let z = build_z(&w, &x);
        assert_eq!(z.len(), 100 + 1 + 256);
        assert_eq!(z[100], 1);
        assert_eq!(z[101 + 3], 1);
    }
}
