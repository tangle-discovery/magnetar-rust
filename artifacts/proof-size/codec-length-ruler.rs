//! Independent codec-length calibration against native serialization.
use mfield::{tower256::F256, K};
use mpcs::{evalarg::LigeritoProof, params::params_for_log_len};
fn main() {
    for n in 6..=36 {
        let p = params_for_log_len(n);
        let mut rows = Vec::new();
        let mut paths = Vec::new();
        for (i, &(mu, nu)) in p.dims.iter().enumerate() {
            let count = p.queries.min(1usize << (mu + p.log_inv_rate));
            let cols = 1usize << (nu + u32::from(i > 0));
            rows.push(vec![vec![K::ZERO; cols]; count]);
            paths.push(vec![vec![[0u8; 32]; (mu + p.log_inv_rate) as usize]; count]);
        }
        let proof = LigeritoProof {
            roots: vec![[0u8; 32]; p.dims.len() - 1], rows, paths,
            rounds: vec![[F256::ZERO; 3]; p.dims[0].0 as usize], w: F256::ZERO,
        };
        let wire = proof.to_bytes(&p);
        assert!(LigeritoProof::from_bytes(&wire, &p).is_some());
        println!("CODEC n={n} bytes={} dims={:?}", wire.len(), p.dims);
    }
}
