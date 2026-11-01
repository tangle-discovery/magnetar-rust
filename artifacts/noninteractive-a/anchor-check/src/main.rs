//! Conservative repair/extraction prototype, outside the shared PCS modules.
//! Uses the repository's field, code, domain, hash and commitment unchanged.
//! This is not integrated into LigeritoProof and supplies no QROM theorem.
use mfield::{tower256::F256 as F, K};
use mpcs::{commit::encode_matrix_basis, rs::{PcsBasis, tensor_row, lagrange_row}, tower};

fn dot(a: &[F], b: &[F]) -> F {
    assert_eq!(a.len(), b.len());
    a.iter().zip(b).fold(F::ZERO, |s, (&x, &y)| s.add(x.mul(y)))
}

/// Solve a rectangular system; choose zero for free variables. Reject inconsistent rows.
fn solve(mut a: Vec<Vec<F>>, variables: usize) -> Option<Vec<F>> {
    if a.iter().any(|r| r.len() != variables + 1) { return None; }
    let mut pivot_cols = Vec::new();
    let mut row = 0;
    for col in 0..variables {
        let Some(p) = (row..a.len()).find(|&i| !a[i][col].is_zero()) else { continue };
        a.swap(row, p);
        let inv = a[row][col].inv();
        for j in col..=variables { a[row][j] = a[row][j].mul(inv); }
        for i in 0..a.len() {
            if i == row { continue; }
            let mult = a[i][col];
            for j in col..=variables { a[i][j] = a[i][j].add(mult.mul(a[row][j])); }
        }
        pivot_cols.push(col);
        row += 1;
        if row == a.len() { break; }
    }
    if a.iter().any(|r| r[..variables].iter().all(|x| x.is_zero()) && !r[variables].is_zero()) {
        return None;
    }
    let mut out = vec![F::ZERO; variables];
    for (i, col) in pivot_cols.into_iter().enumerate() { out[col] = a[i][variables]; }
    Some(out)
}

fn peval(coeff: &[F], x: F) -> F {
    coeff.iter().rev().fold(F::ZERO, |s, &c| s.mul(x).add(c))
}

/// Berlekamp-Welch at the strict unique-decoding radius, over the ACTUAL F256.
/// Input is a complete oracle column, not a sparse set of Merkle openings.
fn decode_column(xs: &[K], ys: &[F], k: usize, radius: usize) -> Option<Vec<F>> {
    if xs.len() != ys.len() || k == 0 || k + 2 * radius > xs.len()
        || xs.iter().enumerate().any(|(i, x)| xs[..i].contains(x)) { return None; }
    let vars = k + 2 * radius;
    let a = xs.iter().zip(ys).map(|(&x, &y)| {
        let x = F::from_k(x);
        let mut pow = vec![F::ONE; k + radius + 1];
        for i in 1..pow.len() { pow[i] = pow[i-1].mul(x); }
        let mut r = pow[..k + radius].to_vec();
        r.extend((0..radius).map(|i| y.mul(pow[i])));
        r.push(y.mul(pow[radius]));
        r
    }).collect();
    let sol = solve(a, vars)?;
    let mut rem = sol[..k + radius].to_vec();
    let mut locator = sol[k + radius..].to_vec(); locator.push(F::ONE);
    let mut f = vec![F::ZERO; k];
    for d in (radius..rem.len()).rev() {
        let c = rem[d]; f[d-radius] = c;
        for j in 0..=radius { rem[d-radius+j] = rem[d-radius+j].add(c.mul(locator[j])); }
    }
    if rem.iter().any(|x| !x.is_zero()) { return None; }
    if xs.iter().zip(ys).filter(|(&x, &y)| peval(&f, F::from_k(x)) != y).count() > radius {
        return None;
    }
    Some(f)
}

/// Decode all columns, and CHECK THE UNION of error rows. Independent per-column
/// radii without this union check would not certify interleaved row distance.
fn decode_oracle(xs: &[K], rows: &[Vec<F>], mu: u32, basis: PcsBasis) -> Option<Vec<F>> {
    let k = 1usize.checked_shl(mu)?;
    if rows.len() != xs.len() || rows.is_empty() || rows[0].is_empty() || k > rows.len() { return None; }
    let cols = rows[0].len();
    if rows.iter().any(|r| r.len() != cols) { return None; }
    let radius = (xs.len() - k) / 2;
    let polys: Vec<_> = (0..cols).map(|c| {
        decode_column(xs, &rows.iter().map(|r| r[c]).collect::<Vec<_>>(), k, radius)
    }).collect::<Option<_>>()?;
    let errors = (0..rows.len()).filter(|&i| {
        (0..cols).any(|c| peval(&polys[c], F::from_k(xs[i])) != rows[i][c])
    }).count();
    if errors > radius { return None; }
    // Recover the source's message basis from polynomial evaluations.
    let generator: Vec<_> = (0..k).map(|i| match basis {
        PcsBasis::Tensor => tensor_row(xs[i], mu),
        PcsBasis::Lagrange => lagrange_row(xs[i], mu),
    }).collect();
    let mut table = vec![F::ZERO; k * cols];
    for c in 0..cols {
        let a = (0..k).map(|i| {
            let mut r = generator[i].iter().map(|&x| F::from_k(x)).collect::<Vec<_>>();
            r.push(peval(&polys[c], F::from_k(xs[i]))); r
        }).collect();
        let col = solve(a, k)?;
        for i in 0..k { table[i*cols+c] = col[i]; }
    }
    Some(table)
}

/// Conservative authenticated-table anchor: re-encode the supplied last table,
/// compare the EXISTING root, and evaluate locally. Root was bound before the
/// relevant challenges. Pair split is exactly lo,tau*hi from the source.
fn anchored_value(root: &[u8;32], table: &[K], mu: u32, nu: u32, split: bool,
                  rate: u32, basis: PcsBasis, point: &[F]) -> Option<F> {
    let log_len = mu.checked_add(nu)?.checked_add(u32::from(split))?;
    if log_len >= usize::BITS || table.len() != (1usize << log_len)
        || point.len() != (mu + nu) as usize { return None; }
    // Audit prototype limits allocation; not a new deployed envelope.
    if log_len > 21 { return None; }
    let matrix = encode_matrix_basis(table, mu, nu + u32::from(split), rate, basis);
    if &matrix.root() != root { return None; }
    let merged: Vec<F> = if split {
        table.chunks_exact(2).map(|p| F {lo:p[0], hi:p[1]}).collect()
    } else { table.iter().map(|&x| F::from_k(x)).collect() };
    Some(mpoly::fold_table256(&merged, point))
}

fn main() {
    let mut positive = 0; let mut negative = 0;
    let mu = 2; let nu = 2; let rate = 2;
    let xs: Vec<_> = (0..16).map(|i| tower::point(4, i)).collect();
    for basis in [PcsBasis::Tensor, PcsBasis::Lagrange] {
        for split in [false, true] {
            let values: Vec<_> = (0..16).map(|i| F {lo:K(i*17+1), hi:if split {K(i*31+7)} else {K::ZERO}}).collect();
            let table = if split { mpcs::evalarg::split_table(&values) }
                else { values.iter().map(|v| v.lo).collect() };
            let matrix = encode_matrix_basis(&table, mu, nu+u32::from(split), rate, basis);
            let point: Vec<_> = (0..4).map(|i| F{lo:K(i+2), hi:K(i+3)}).collect();
            let expected = mpoly::fold_table256(&values, &point);
            assert_eq!(anchored_value(&matrix.root(), &table, mu, nu, split, rate, basis, &point), Some(expected)); positive+=1;
            let mut changed = table.clone(); changed[0]=changed[0].add(K::ONE);
            assert!(anchored_value(&matrix.root(), &changed, mu, nu, split, rate, basis, &point).is_none()); negative+=1;
            assert!(anchored_value(&matrix.root(), &table[..table.len()-1], mu, nu, split, rate, basis, &point).is_none()); negative+=1;
            assert!(anchored_value(&matrix.root(), &table, mu, nu, split, rate, basis, &point[..3]).is_none()); negative+=1;
            let cols=4;
            let weights: Vec<Vec<_>> = xs.iter().map(|&x| match basis {PcsBasis::Tensor=>tensor_row(x,mu),PcsBasis::Lagrange=>lagrange_row(x,mu)}).collect();
            let reference: Vec<Vec<_>> = weights.iter().map(|w| (0..cols).map(|c| dot(&w.iter().map(|&v| F::from_k(v)).collect::<Vec<_>>(), &(0..4).map(|i| values[i*cols+c]).collect::<Vec<_>>())).collect()).collect();
            let opened=matrix.open_rows(&(0..16).collect::<Vec<_>>(), &table);
            let rows: Vec<Vec<F>>=opened.iter().map(|(row,_)| if split {
                row.chunks_exact(2).map(|p| F {lo:p[0],hi:p[1]}).collect()
            } else {row.iter().map(|&x|F::from_k(x)).collect()}).collect();
            assert_eq!(rows,reference);
            assert_eq!(decode_oracle(&xs,&rows,mu,basis), Some(values.clone()));positive+=1;
            let mut damaged=rows.clone();
            for i in 0..6 {for c in 0..cols {damaged[i][c]=damaged[i][c].add(F::ONE);}}
            assert_eq!(decode_oracle(&xs,&damaged,mu,basis), Some(values.clone()));positive+=1;
            // Seven ones, nine zeros: constants disagree on >=7 positions;
            // a nonconstant degree<=3 polynomial agrees at <=3+3 positions.
            let mut far = rows.clone();
            for i in 0..16 {far[i][0] = if i<7 {F::ONE} else {F::ZERO};}
            assert!(decode_oracle(&xs,&far,mu,basis).is_none());negative+=1;
            let mut disjoint=rows.clone();
            for i in 0..6 {disjoint[i][0]=disjoint[i][0].add(F::ONE);}
            for i in 6..12 {disjoint[i][1]=disjoint[i][1].add(F::ONE);}
            assert!(decode_oracle(&xs,&disjoint,mu,basis).is_none());negative+=1;
        }
    }
    let mut bad_xs = xs.clone(); bad_xs[1] = bad_xs[0];
    assert!(decode_column(&bad_xs,&vec![F::ZERO;16],4,6).is_none());negative+=1;
    // The G-opening's first coordinate is a fixed pair selector, not a fresh
    // random draw. On K-valued pairs it is an injective K-linear map. Check
    // the ACTUAL ringswitch constant and its inverse, including high limbs.
    let (selector, a) = mpcs::ringswitch::pair_fold_claim(&[], F::ONE);
    let c = selector[0];
    assert!(!a.is_zero());
    for i in 0..128 {
        let pair = F {lo:K((1u128<<i)^17), hi:K((1u128<<(127-i))^31)};
        let folded=F::ONE.add(c).mul(F::from_k(pair.lo)).add(c.mul(F::from_k(pair.hi)));
        assert_eq!(folded,a.mul(pair));
        assert_eq!(folded.mul(a.inv()),pair);
    }
    positive+=2;
    println!("ANCHOR_EXTRACTOR_PASS: positive={positive}; rejected={negative}; full_source_integration=false; QROM_bound=UNKNOWN");
    for n in 6..=36 {
        let p = mpcs::params::params_for_log_len(n);
        let (mu,nu)=*p.dims.last().unwrap();
        let split=u32::from(p.dims.len()>1);
        let anchor_bytes=16u64 << (mu+nu+split);
        let paper_delta=(32i64 << mu)-96*(mu as i64)-32;
        println!("COST n={n} mu={mu} nu={nu} levels={} current={} anchor_extra={anchor_bytes} paper_delta={paper_delta}",p.dims.len(),mpcs::params::modeled_bytes_per_opening(&p));
    }
}
