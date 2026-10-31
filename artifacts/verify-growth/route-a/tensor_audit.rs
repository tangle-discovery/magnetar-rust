//! Independent root-product oracle: shares field arithmetic, not FFT/row algorithms.
use mfield::{K, tower256::F256};
use mpcs::{rs::{PcsBasis, rs_extend_rate_basis, tensor_row}, tower};

fn g(i: u32, x: K) -> K {
    // Definition of the vanishing polynomial, independent of g_eval recurrence.
    tower::points(i).iter().fold(K::ONE, |a, &v| a.mul(x.add(v)))
}
fn row(mu: u32, x: K) -> Vec<K> {
    (0..1usize << mu).map(|b| (0..mu).filter(|i| b >> i & 1 == 1)
        .fold(K::ONE, |a, i| a.mul(g(i, x)))).collect()
}
fn dot(a: &[K], b: &[K]) -> K {
    a.iter().zip(b).fold(K::ZERO, |s, (&a, &b)| s.add(a.mul(b)))
}
fn f(x: u128) -> F256 { F256 {lo: K(x), hi: K(x.rotate_left(57) ^ 0xdeadbeef)} }

fn root_product_encoder_and_coordinate_order() {
    let mut checks = 0;
    for mu in 0..=6 {
        let n = 1usize << mu;
        let v: Vec<K> = (0..n).map(|b| K((b as u128 + 3).wrapping_mul(
            0x9137_0010_0021_4000_8080_a1b2_c3d4_e5f7))).collect();
        for lir in 2..=4 {
            let cw = rs_extend_rate_basis(&v, lir, PcsBasis::Tensor);
            for (q, x) in tower::points(mu + lir).into_iter().enumerate() {
                let expected = row(mu, x);
                assert_eq!(tensor_row(x, mu), expected, "dual row mu={mu} q={q}");
                assert_eq!(cw[q], dot(&v, &expected), "encoder mu={mu} q={q}");
                checks += 1;
            }
            // Basis bridge uses values on D_mu, not the original coefficients.
            assert_eq!(cw, rs_extend_rate_basis(&cw[..n], lir, PcsBasis::Lagrange));
        }
        // Every Boolean coordinate: b bit i selects g_i, including the top bit.
        let x = K(0x6f00_0400_0080_0001_0000_0000_0123_4567);
        let expected = row(mu, x);
        for b in 0..n {
            let mut basis = vec![K::ZERO; n]; basis[b] = K::ONE;
            let cw = rs_extend_rate_basis(&basis, 2, PcsBasis::Tensor);
            for (q, xq) in tower::points(mu + 2).into_iter().enumerate() {
                assert_eq!(cw[q], row(mu, xq)[b]);
            }
            assert_eq!(dot(&basis, &tensor_row(x, mu)), expected[b]);
        }
    }
    println!("ROOT_PRODUCT_ENCODER_OK points={checks} mu=0..6 rates=1/4,1/8,1/16");
}

fn dense_eq_fold_equals_rank_one_product_and_reversal_canary() {
    let mut reversal_detected = 0;
    for mu in 0..=7u32 {
        for x in [K::ZERO, K::ONE, tower::tau(mu), K(0x9000_1000_1234_5678)] {
            let r = row(mu, x);
            let c: Vec<F256> = (0..mu).map(|i| f(11 + 19 * i as u128)).collect();
            let dense = r.iter().enumerate().fold(F256::ZERO, |a, (b, &v)| {
                let eq = c.iter().enumerate().fold(F256::ONE, |w, (i, &ci)|
                    w.mul(if b >> i & 1 == 1 {ci} else {F256::ONE.add(ci)}));
                a.add(eq.mul(F256::from_k(v)))
            });
            let factored = c.iter().enumerate().fold(F256::ONE, |a, (i, &ci)|
                a.mul(F256::ONE.add(ci).add(ci.mul(F256::from_k(g(i as u32, x))))));
            assert_eq!(dense, factored);
            let mut folded: Vec<F256> = r.iter().map(|&x| F256::from_k(x)).collect();
            for &ci in &c {
                folded = folded.chunks_exact(2).map(|p| p[0].add(p[0].add(p[1]).mul(ci))).collect();
            }
            assert_eq!(folded, vec![factored]);
            // Julia's partial_eval folds opposite halves (MSB first).
            // Its chronological challenges must reverse Rust's LSB point.
            let mut msb: Vec<F256> = r.iter().map(|&x| F256::from_k(x)).collect();
            for &ci in c.iter().rev() {
                let h = msb.len()/2;
                msb = (0..h).map(|j| msb[j].add(msb[j].add(msb[j+h]).mul(ci))).collect();
            }
            assert_eq!(msb, vec![factored], "Julia MSB to Rust LSB coordinate map");
            let reversed = c.iter().rev().enumerate().fold(F256::ONE, |a, (i, &ci)|
                a.mul(F256::ONE.add(ci).add(ci.mul(F256::from_k(g(i as u32, x))))));
            reversal_detected += usize::from(dense != reversed);
        }
    }
    assert!(reversal_detected > 0, "coordinate-order falsifier never fired");
    println!("FOLD_IDENTITY_OK mu=0..7 reversal_canary_detected={reversal_detected}");
}

fn main() {
    root_product_encoder_and_coordinate_order();
    dense_eq_fold_equals_rank_one_product_and_reversal_canary();
    println!("ROUTE_A_INDEPENDENT_TENSOR_OK");
}
