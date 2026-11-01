pub fn audit_source_product(n:usize)->Vec<CFactor>{
    let t=1usize<<n;
    let mut factors: Vec<Vec<F256>> = vec![vec![F256::ZERO; t]; 4];
    let pos: Vec<_> = (0..n).collect();
    let product: Vec<_> = factors
        .into_iter()
        .map(|src| CFactor::Tab {
            src: Arc::new(src),
            pos: pos.clone(),
        })
        .collect();
    product
}
pub fn audit_source_caps(n:usize)->Vec<usize>{vec![4; n]}
