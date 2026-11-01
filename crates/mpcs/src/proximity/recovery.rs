//! Straightline full-oracle extractor, conditional on unique-decoding proximity.
//! This is an IOP witness-recovery primitive, not a Merkle/QROM extractor.
//! Dense Berlekamp--Welch is polynomial time; it is deliberately not a prover
//! or verifier hot-path implementation. All arithmetic uses the native F128.
//! Recovery proves closeness to the encoded table, not equality between a
//! supplied Merkle root and the canonical commitment of the recovered table.

use mfield::K;
use crate::{rs::{self, PcsBasis}, tower};

pub mod certificate;
pub mod oracle;

fn evaluate(p: &[K], x: K) -> K {
    p.iter().rev().fold(K::ZERO, |a, &c| a * x + c)
}

// Consistent affine systems may have free variables; choose them to be zero.
fn solve(mut a: Vec<Vec<K>>, vars: usize) -> Option<Vec<K>> {
    let mut pivots = Vec::new();
    let mut rank = 0;
    for col in 0..vars {
        let Some(row) = (rank..a.len()).find(|&r| a[r][col] != K::ZERO) else { continue };
        a.swap(rank, row);
        let inverse = a[rank][col].try_inv()?;
        for j in col..=vars { a[rank][j] = a[rank][j] * inverse; }
        for r in 0..a.len() {
            if r == rank { continue; }
            let scale = a[r][col];
            for j in col..=vars { a[r][j] = a[r][j] + scale * a[rank][j]; }
        }
        pivots.push(col);
        rank += 1;
        if rank == a.len() { break; }
    }
    if a[rank..].iter().any(|r| r[..vars].iter().all(|&x| x == K::ZERO) && r[vars] != K::ZERO) {
        return None;
    }
    let mut answer = vec![K::ZERO; vars];
    for (r, col) in pivots.into_iter().enumerate() { answer[col] = a[r][vars]; }
    Some(answer)
}

/// Unique-decode one column at at most `radius` disagreements. For N distinct
/// points and degree bound k this requires 2*radius <= N-k. The result is the
/// monomial coefficient vector of length k; no oracle rewinding or randomness.
pub fn decode_column(xs: &[K], ys: &[K], k: usize, radius: usize) -> Option<Vec<K>> {
    if k == 0 || xs.len() != ys.len() || k > xs.len() || radius > (xs.len()-k)/2 {
        return None;
    }
    // Repeated evaluation points invalidate the distance and uniqueness proof.
    if xs.iter().enumerate().any(|(i, x)| xs[..i].contains(x)) { return None; }
    let vars = k.checked_add(2usize.checked_mul(radius)?)?;
    let mut a = Vec::with_capacity(xs.len());
    for (&x, &y) in xs.iter().zip(ys) {
        let mut powers = vec![K::ONE; k + radius];
        for j in 1..powers.len() { powers[j] = powers[j-1] * x; }
        let mut row = vec![K::ZERO; vars + 1];
        row[..k+radius].copy_from_slice(&powers);
        for j in 0..radius { row[k+radius+j] = y * powers[j]; }
        row[vars] = y * powers[radius];
        a.push(row);
    }
    let solution = solve(a, vars)?;
    let mut q = solution[..k+radius].to_vec();
    let mut e = solution[k+radius..].to_vec();
    e.push(K::ONE); // monic locator, even for fewer actual errors
    let mut p = vec![K::ZERO; k];
    for high in (radius..q.len()).rev() {
        let c = q[high];
        let shift = high - radius;
        p[shift] = c;
        for j in 0..=radius { q[shift+j] = q[shift+j] + c * e[j]; }
    }
    if q.iter().any(|&x| x != K::ZERO) { return None; }
    if xs.iter().zip(ys).filter(|(x,y)| evaluate(&p, **x) != **y).count() > radius {
        return None;
    }
    Some(p)
}

/// Recover the row-major table for EXACTLY the native matrix encoder's basis.
/// Full row-oracle input is required. All columns must share a union of at
/// most `radius` bad rows; separate column proximity alone is insufficient.
pub fn extract_table(rows: &[Vec<K>], mu: u32, rate_log: u32, basis: PcsBasis,
                     radius: usize) -> Option<Vec<K>> {
    if mu.checked_add(rate_log)? > 36 || mu + rate_log >= usize::BITS { return None; }
    let k = 1usize.checked_shl(mu)?;
    let n = k.checked_shl(rate_log)?;
    if rows.len() != n || rows.is_empty() || rows[0].is_empty() || radius > (n-k)/2 {
        return None;
    }
    let width = rows[0].len();
    if rows.iter().any(|r| r.len() != width) { return None; }
    let xs: Vec<K> = (0..n).map(|i| tower::point(mu+rate_log, i as u64)).collect();
    let mut columns = Vec::with_capacity(width);
    let mut bad = vec![false; n];
    for c in 0..width {
        let ys: Vec<K> = rows.iter().map(|r| r[c]).collect();
        let p = decode_column(&xs, &ys, k, radius)?;
        for i in 0..n { bad[i] |= evaluate(&p, xs[i]) != ys[i]; }
        // Convert monomial coefficients to the actual committed message basis.
        let message = if basis == PcsBasis::Lagrange {
            xs[..k].iter().map(|&x| evaluate(&p,x)).collect()
        } else {
            let a: Vec<Vec<K>> = xs[..k].iter().map(|&x| {
                let mut row = rs::tensor_row(x, mu);
                row.push(evaluate(&p,x)); row
            }).collect();
            solve(a,k)?
        };
        columns.push(message);
    }
    if bad.into_iter().filter(|&b| b).count() > radius { return None; }
    let length = k.checked_mul(width)?;
    Some((0..length).map(|i| columns[i%width][i/width]).collect())
}
