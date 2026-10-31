//! Reproduce the query-domain narrowing hazard without allocating a table.
use mhash::{dom, Transcript};
fn main() {
    let n: u32 = std::env::args().nth(1).unwrap_or_else(|| "34".into()).parse().unwrap();
        let p = mpcs::params::params_for_log_len(n);
        let rows = 1usize << (p.dims[0].0 + p.log_inv_rate);
        let narrowed = rows as u32; // evalarg::sample_queries uses this cast
        let mut tr = Transcript::new("envelope-audit");
        eprintln!("n={n} rows={rows} sampler_n={narrowed}");
        let q = tr.challenge_u32(dom::PCS, narrowed);
        println!("SAMPLER_RETURNED {q}");
}

