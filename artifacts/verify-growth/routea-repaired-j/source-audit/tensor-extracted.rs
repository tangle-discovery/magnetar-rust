use mfield::K;
use mfield::tower256::F256;
struct LagLevel { k: usize, xs: Vec<K>, alpha: F256, weight: F256 }
mod rs {
    pub fn sks_consts() -> &'static [mfield::K] {
        static V: std::sync::OnceLock<Vec<mfield::K>> = std::sync::OnceLock::new();
        V.get_or_init(|| (0..36).map(|i| mpcs::tower::g_eval(i, mpcs::tower::tau(i))).collect())
    }
}
fn lag_level_sum_tensor(lvl: &LagLevel, c: &[F256]) -> F256 {
    debug_assert_eq!(c.len(), lvl.k);
    let k = lvl.k;
    let sks = crate::rs::sks_consts();
    let one = F256::ONE;
    let mut apow = lvl.weight;
    let mut acc = F256::ZERO;
    for &x in &lvl.xs {
        // u-chain: u_i = g_i(x) for i = 0..k-1 (factor i consumes u_i
        // BEFORE the step to g_{i+1}).
        let mut u = x;
        let mut term = one;
        for i in 0..k {
            let t = F256::from_k(u);
            term = term.mul(one.add(c[i]).add(t.mul(c[i])));
            u = u.square().add(sks[i].mul(u));
        }
        acc = acc.add(apow.mul(term));
        apow = apow.mul(lvl.alpha);
    }
    acc
}

fn main() {
    let mut cells = 0;
    for k in 0..=12 {
        let c: Vec<_> = (0..k).map(|i| F256 {lo: K(0xabcdef01234567 + i as u128), hi: K(0x987654321 + i as u128)}).collect();
        let mut xs = vec![K::ZERO, K::ONE, K(0x123456789abcdef0)];
        for i in 0..k { xs.push(mpcs::tower::tau(i as u32)); }
        let lvl = LagLevel {k, xs, alpha: F256 {lo: K(99), hi: K(13)}, weight: F256 {lo: K(15), hi: K(7)}};
        let weights = mpoly::eq_table256(&c);
        let mut expected = F256::ZERO;
        let mut apow = lvl.weight;
        for &x in &lvl.xs {
            let row = mpcs::rs::tensor_row(x, k as u32);
            let mut term = F256::ZERO;
            for (&a, &b) in weights.iter().zip(row.iter()) { term = term.add(a.mul(F256::from_k(b))); }
            expected = expected.add(apow.mul(term));
            apow = apow.mul(lvl.alpha);
        }
        assert_eq!(lag_level_sum_tensor(&lvl, &c), expected, "k={k}");
        if k > 0 {
            let mut changed = c.clone();
            changed[k-1] = changed[k-1].add(F256::ONE);
            assert_ne!(lag_level_sum_tensor(&lvl, &changed), expected, "omitted coordinate canary k={k}");
        }
        println!("tensor k={k} query_points={} materialized_entries={} parity=PASS", lvl.xs.len(), 1usize<<k);
        cells += 1;
    }
    println!("SOURCE_EXTRACTED_TENSOR_PARITY_PASS cells={cells} changed_coordinate_rejects=12");
}
