//! [verify-time] lagbench — gated micro-benchmark of the fused rational
//! eq-fold kernel's per-coset step (gamma Taylor-shift x3, V_local additive
//! eval x3, batch invert, eq dot), plus K::mul throughput references and
//! g_sparse term counts (the divide_g_into mul drivers). Run with
//! MAGNETAR_LAG_BENCH=1 cargo test --release -p mpcs lagbench -- --nocapture.

use crate::evalarg::invert_slice;
use crate::tower;
use mfield::tower256::F256;
use mfield::K;

fn lb_rand(s: &mut u64) -> K {
    let mut z = (*s).wrapping_add(0x9E3779B97F4A7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
    let lo = z ^ (z >> 31);
    let mut z2 = z.wrapping_add(0x9E3779B97F4A7C15);
    z2 = (z2 ^ (z2 >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
    z2 = (z2 ^ (z2 >> 27)).wrapping_mul(0x94D049BB133111EB);
    let hi = z2 ^ (z2 >> 31);
    *s = z2;
    K(((hi as u128) << 64) | lo as u128)
}

#[test]
fn lagbench_coset_step() {
    if std::env::var("MAGNETAR_LAG_BENCH").is_err() {
        return;
    }
    let mut seed = 0x1234_5678_9abc_def0u64;
    // mul throughput references
    {
        let n = 1 << 20;
        let a: Vec<K> = (0..n).map(|_| lb_rand(&mut seed)).collect();
        let b: Vec<K> = (0..n).map(|_| lb_rand(&mut seed)).collect();
        let t0 = std::time::Instant::now();
        let mut acc = K::ONE;
        for i in 0..n {
            acc = acc.mul(a[i]);
        }
        let d1 = t0.elapsed();
        let t0 = std::time::Instant::now();
        let mut sum = K::ZERO;
        for i in 0..n {
            sum = sum.add(a[i].mul(b[i]));
        }
        let d2 = t0.elapsed();
        eprintln!(
            "LAGBENCH mul chained {:.2} ns / independent {:.2} ns (sum {:016x})",
            d1.as_secs_f64() / n as f64 * 1e9,
            d2.as_secs_f64() / n as f64 * 1e9,
            sum.0 as u64
        );
    }
    for k in [1u32, 2, 3, 4, 5, 6, 7, 8] {
        eprintln!(
            "LAGBENCH g_sparse({k}) terms = {}",
            tower::g_sparse(k).len()
        );
    }
    let clen = 256usize;
    let d = 8usize;
    let gamma = tower::tau(20);
    let mut pl = vec![K::ZERO; clen];
    let mut ph = vec![K::ZERO; clen];
    let mut pg = vec![K::ZERO; clen];
    for arr in [&mut pl, &mut ph, &mut pg] {
        for c in arr.iter_mut() {
            *c = lb_rand(&mut seed);
        }
    }
    let mut stmp = vec![K::ZERO; clen];
    let reps = 4000usize;
    for local in [8usize, 10, 12, 14] {
        let olen = 1usize << local;
        let escr = (2 * (local - d) + 6) * 3 * clen;
        let mut scr = vec![K::ZERO; escr];
        let mut vl = vec![K::ZERO; olen];
        let mut vh = vec![K::ZERO; olen];
        let mut vg = vec![K::ZERO; olen];
        let mut ginv = vec![K::ZERO; olen];
        let mut iprods = vec![K::ZERO; olen];
        let eq_lo: Vec<F256> = (0..olen)
            .map(|_| F256 {
                lo: lb_rand(&mut seed),
                hi: lb_rand(&mut seed),
            })
            .collect();
        let r = reps >> (local - 8).min(4);
        // shift x3
        let t0 = std::time::Instant::now();
        for _ in 0..r {
            crate::rs::shift_inplace(&mut pl, gamma, &mut stmp);
            crate::rs::shift_inplace(&mut ph, gamma, &mut stmp);
            crate::rs::shift_inplace(&mut pg, gamma, &mut stmp);
        }
        let ts = t0.elapsed();
        // eval x3
        let t0 = std::time::Instant::now();
        for _ in 0..r {
            crate::rs::eval_into(&pl, local as u32, &mut vl, &mut scr);
            crate::rs::eval_into(&ph, local as u32, &mut vh, &mut scr);
            crate::rs::eval_into(&pg, local as u32, &mut vg, &mut scr);
        }
        let te = t0.elapsed();
        // FUSED triple kernel (coset-carrying): same values, no pre-shift
        let mut base = vec![K::ZERO; 3 * clen];
        base[..clen].copy_from_slice(&pl);
        base[clen..2 * clen].copy_from_slice(&ph);
        base[2 * clen..3 * clen].copy_from_slice(&pg);
        let mut scr3 = vec![K::ZERO; escr * 3];
        let t0 = std::time::Instant::now();
        for _ in 0..r {
            crate::rs::eval3_into(
                &base,
                local as u32,
                gamma,
                &mut vl,
                &mut vh,
                &mut vg,
                &mut scr3,
            );
        }
        let tf = t0.elapsed();
        // invert + eq dot
        let t0 = std::time::Instant::now();
        let mut acc = F256::ZERO;
        for _ in 0..r {
            ginv.copy_from_slice(&vg);
            invert_slice(&mut ginv, &mut iprods);
            let mut dot = F256::ZERO;
            for v in 0..olen {
                let t = F256 {
                    lo: vl[v].mul(ginv[v]),
                    hi: vh[v].mul(ginv[v]),
                };
                dot = dot.add(eq_lo[v].mul(t));
            }
            acc = acc.add(dot);
        }
        let tp = t0.elapsed();
        eprintln!(
            "LAGBENCH local={local:2} pts={olen:6}: shift3 {:7.2} us eval3 {:8.2} us post {:7.2} us -> {:6.2} ns/pt total | FUSED shift3+eval3 {:8.2} us ({:.0}% of seq)",
            ts.as_secs_f64() / r as f64 * 1e6,
            te.as_secs_f64() / r as f64 * 1e6,
            tp.as_secs_f64() / r as f64 * 1e6,
            (ts.as_secs_f64() + te.as_secs_f64() + tp.as_secs_f64()) / (r * olen) as f64 * 1e9,
            tf.as_secs_f64() / r as f64 * 1e6,
            100.0 * tf.as_secs_f64() / (ts.as_secs_f64() + te.as_secs_f64()).max(f64::EPSILON),
        );
        if !acc.is_zero() {
            eprintln!("LAGBENCH   (acc nonzero, ignore)");
        }
    }
}

#[test]
fn lagbench_constant_weights() {
    if std::env::var("MAGNETAR_LAG_BENCH").is_err() {
        return;
    }
    for k in [1u32, 2, 3, 4, 5, 6, 7, 8] {
        let terms = tower::g_sparse(k);
        let w: Vec<u32> = terms.iter().map(|&(_, g)| g.0.count_ones()).collect();
        eprintln!("LAGBENCH g_sparse({k}) gamma popcounts: {w:?}");
    }
    // gtau (gtv) constants used in eval_into's d==dom combine
    for k in [7u32, 8, 15] {
        let t = tower::tau(k - 1);
        let gv = tower::w_const(k).mul(tower::w_const(k - 1).inv());
        eprintln!(
            "LAGBENCH tau({}) popcount {}, w-ratio popcount {}",
            k - 1,
            t.0.count_ones(),
            gv.0.count_ones()
        );
    }
}

#[test]
fn lagbench_gtau_inverse_weights() {
    if std::env::var("MAGNETAR_LAG_BENCH").is_err() {
        return;
    }
    for k in [1u32, 2, 3, 4, 8, 15, 21] {
        let g = tower::w_const(k + 1).mul(tower::w_const(k).inv());
        let gi = g.inv();
        eprintln!(
            "LAGBENCH gtau({k}) popcount {} inverse popcount {}",
            g.0.count_ones(),
            gi.0.count_ones()
        );
    }
}

#[test]
fn lagbench_gamma_bit_positions() {
    if std::env::var("MAGNETAR_LAG_BENCH").is_err() {
        return;
    }
    for k in [1u32, 2, 3, 4, 5, 6, 7, 8, 15, 21] {
        let bits: Vec<u32> = tower::g_sparse(k)
            .iter()
            .map(|&(_, g)| if g.0 == 0 { 999 } else { g.0.trailing_zeros() })
            .collect();
        eprintln!("LAGBENCH g_sparse({k}) gamma bit positions: {bits:?}");
    }
}

#[test]
fn lagbench_square_vs_mul() {
    if std::env::var("MAGNETAR_LAG_BENCH").is_err() {
        return;
    }
    let mut seed = 0xfeedu64;
    let xs: Vec<K> = (0..1 << 18).map(|_| lb_rand(&mut seed)).collect();
    let t0 = std::time::Instant::now();
    let mut acc = K::ZERO;
    for &x in &xs {
        acc = acc.add(x.square());
    }
    let d1 = t0.elapsed();
    let t0 = std::time::Instant::now();
    let mut acc2 = K::ZERO;
    for &x in &xs {
        acc2 = acc2.add(x.mul(x));
    }
    let d2 = t0.elapsed();
    eprintln!(
        "LAGBENCH square {:.2} ns vs mul(x,x) {:.2} ns (acc {:016x}{:016x})",
        d1.as_secs_f64() / xs.len() as f64 * 1e9,
        d2.as_secs_f64() / xs.len() as f64 * 1e9,
        acc.0 as u64,
        acc2.0 as u64
    );
}

/// [verify-time] A/B of the fused-coset kernel vs the level-synchronous
/// SIMD sweep (`lag_simd`) at the production coefficient shape
/// (s = 149 poles -> clen = 256) across level sizes; asserts the exact
/// F256 equality once per size. Run with MAGNETAR_LAG_BENCH=1 cargo test
/// --release -p mpcs lagbench -- --nocapture.
#[test]
fn lagbench_sweep_ab() {
    if std::env::var("MAGNETAR_LAG_BENCH").is_err() {
        return;
    }
    use crate::evalarg::lag_rational_eq_fold_fused;
    use crate::lag_simd;
    let mut seed = 0x5EED_CAFE_F00Du64;
    for k in [15usize, 18, 20, 21] {
        let s = 149usize;
        let g_poly: Vec<K> = (0..=s).map(|_| lb_rand(&mut seed)).collect();
        let n_lo: Vec<K> = (0..s).map(|_| lb_rand(&mut seed)).collect();
        let n_hi: Vec<K> = (0..s).map(|_| lb_rand(&mut seed)).collect();
        let c: Vec<F256> = (0..k)
            .map(|_| F256 {
                lo: lb_rand(&mut seed),
                hi: lb_rand(&mut seed),
            })
            .collect();
        let t0 = std::time::Instant::now();
        let fused = lag_rational_eq_fold_fused(&g_poly, &n_lo, &n_hi, k, &c);
        let tf = t0.elapsed();
        let t0 = std::time::Instant::now();
        let simd = lag_simd::sweep(&g_poly, &n_lo, &n_hi, k, &c);
        let ts = t0.elapsed();
        assert_eq!(fused, simd, "LAGSWEEP value mismatch at k {k}");
        eprintln!(
            "LAGSWEEP k={k:2} pts={:7}: fused {:8.1} ms  simd {:8.1} ms  ({:.2}x)",
            1usize << k,
            tf.as_secs_f64() * 1e3,
            ts.as_secs_f64() * 1e3,
            tf.as_secs_f64() / ts.as_secs_f64().max(f64::EPSILON),
        );
    }
}
