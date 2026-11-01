//! Native construction diagnostic, not a VM throughput benchmark. Compare a
//! literal generator-row contraction with the transposed encoder on the same
//! E weights, queries and destination. There is no change of security regime.
use mfield::{tower256::F256, K};
use mpcs::{rs::{tensor_row, transpose::add_query_rows}, tower};
use std::{hint::black_box, time::Instant};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mu: u32 = args.get(1).map(|x| x.parse().expect("log rows")).unwrap_or(16);
    let samples: usize = args.get(2).map(|x| x.parse().expect("query count")).unwrap_or(149);
    assert!((4..=22).contains(&mu));
    let n = 1usize << mu;
    let queries: Vec<_> = (0..samples).map(|j| (j*104729 + 19) % (n*8)).collect();
    let alpha = F256 { lo: K(0x1234567890abcdef), hi: K(0xfedcba9876543211) };
    let mut power = F256::ONE;
    let weights: Vec<_> = queries.iter().map(|_| {
        let w = power;
        power = power.mul(alpha);
        w
    }).collect();
    // Warm the shared tower/domain caches before either measurement.
    black_box(tensor_row(tower::point(mu+3, queries[0] as u64), mu));
    let mut warm = vec![F256::ZERO; n];
    black_box(add_query_rows(&mut warm, 3, &queries, &weights).unwrap());
    drop(warm);
    let start = Instant::now();
    let mut direct = vec![F256::ZERO; n];
    for (&q, &w) in queries.iter().zip(&weights) {
        let row = tensor_row(tower::point(mu+3, q as u64), mu);
        for (a, &r) in direct.iter_mut().zip(&row) { *a = a.add(w.mul(F256::from_k(r))); }
    }
    let direct_s = start.elapsed().as_secs_f64();
    let start = Instant::now();
    let mut transposed = vec![F256::ZERO; n];
    let work = add_query_rows(&mut transposed, 3, &queries, &weights).unwrap();
    let transposed_s = start.elapsed().as_secs_f64();
    assert_eq!(direct, transposed, "coefficient contraction mismatch");
    let bytes: Vec<u8> = transposed.iter().flat_map(|x| x.canonical_bytes()).collect();
    let digest: String = mhash::sha256(&bytes).iter().map(|b| format!("{b:02x}")).collect();
    println!("{{\"diagnostic\":\"tensor-row-contraction\",\"log_rows\":{mu},\"queries\":{samples},\"rate\":0.125,\"direct_s\":{direct_s:.9},\"transposed_s\":{transposed_s:.9},\"scratch_bytes\":{},\"old_group_bytes\":{},\"occupied_cosets\":{},\"visited_pairs\":{},\"active_pairs\":{},\"coefficients_sha256\":\"{digest}\",\"CPU_us_per_cycle\":\"UNKNOWN\",\"whole_budget_us\":1.6666667,\"security\":\"conditional\"}}",
        work.scratch_elements*32, ((128usize<<20)/(n*16)).clamp(1,samples)*n*16,
        work.occupied_cosets, work.visited_pairs, work.active_pairs);
    println!("PCS_CONTRACTION_IDENTICAL");
}
