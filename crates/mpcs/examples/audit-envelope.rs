//! Reproduce the query-domain narrowing hazard without allocating a table.
use mhash::{dom, Transcript};
fn main() {
    for n in [34, 35, 36] {
        let p = mpcs::params::params_for_log_len(n);
        let rows = 1usize << (p.dims[0].0 + p.log_inv_rate);
        let narrowed = rows as u32; // evalarg::sample_queries uses this cast
        let mut tr = Transcript::new("envelope-audit");
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            tr.challenge_u32(dom::PCS, narrowed)
        }));
        println!("n={n} rows={rows} sampler_n={narrowed} sampler_panics={}", result.is_err());
        assert_eq!(result.is_err(), n >= 35);
    }
    println!("ENVELOPE_U32_HAZARD_REPRODUCED");
}

