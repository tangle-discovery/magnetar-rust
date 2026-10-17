//! mpcs::bench — timing helpers for the Ligerito commit/open benchmark.
//!
//! `crates/mpcs/src/bin/ligbench.rs` drives these at N = 14 and N = 16 with
//! queries = 64 (run with --release). Reports wall time for commit and open,
//! plus the hashing throughput (total committed row bytes / encode time).

use std::time::Instant;

use mfield::K;

use crate::commit::{commit, LigeritoParams};
use crate::evalarg::{verify, LigeritoProver};
use mhash::{dom, Transcript};
use mpoly::mle_eval;

pub struct BenchResult {
    pub n: u32,
    pub commit_ms: f64,
    pub open_ms: f64,
    pub verify_ms: f64,
    pub row_bytes_hashed: usize,
    pub hash_mib_s: f64,
}

fn splitmix(s: &mut u64) -> u64 {
    *s = s.wrapping_add(0x9E3779B97F4A7C15);
    let z = *s;
    let z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
    (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB)
}

fn rand_k(s: &mut u64) -> K {
    K(((splitmix(s) as u128) << 64) | splitmix(s) as u128)
}

/// Bench one (N, dims, queries) instance: commit, open, verify.
pub fn bench_instance(n: u32, dims: Vec<(u32, u32)>, queries: usize, seed: u64) -> BenchResult {
    let params = LigeritoParams::new(dims, queries);
    let nvars = n as usize;
    let mut s = seed;
    let t: Vec<K> = (0..(1usize << nvars)).map(|_| rand_k(&mut s)).collect();
    let r: Vec<K> = (0..nvars).map(|_| rand_k(&mut s)).collect();
    let v = mle_eval(&t, &r);

    let t0 = Instant::now();
    let (cm, mat) = commit(&t, &params);
    let commit_ms = t0.elapsed().as_secs_f64() * 1e3;

    // Row bytes hashed during commit: rows_total * row_width * 16 per level
    // (only the top level is hashed for the commitment itself).
    let (mu0, nu0) = params.dims[0];
    let row_bytes_hashed = (4usize << mu0) * (1usize << nu0) * 16;

    let mut prover = LigeritoProver::new(params.clone(), t);
    let mut tr = Transcript::new("mpcs-ligerito-bench");
    tr.absorb_bytes(dom::PCS_CM, &cm);
    let t1 = Instant::now();
    let proof = prover.open(&mut tr, &r, v);
    let open_ms = t1.elapsed().as_secs_f64() * 1e3;

    let mut vtr = Transcript::new("mpcs-ligerito-bench");
    vtr.absorb_bytes(dom::PCS_CM, &cm);
    let t2 = Instant::now();
    let ok = verify(&params, &cm, &r, v, &proof, &mut vtr);
    let verify_ms = t2.elapsed().as_secs_f64() * 1e3;
    assert!(ok, "bench proof must verify");
    let _ = mat;

    BenchResult {
        n,
        commit_ms,
        open_ms,
        verify_ms,
        row_bytes_hashed,
        hash_mib_s: row_bytes_hashed as f64 / (1024.0 * 1024.0) / (commit_ms / 1e3),
    }
}

impl BenchResult {
    pub fn report(&self) {
        println!(
            "N={:2} commit {:>9.1} ms  open {:>9.1} ms  verify {:>8.1} ms  row-bytes {:>8} ({:6.1} MiB)  hash {:>7.1} MiB/s",
            self.n,
            self.commit_ms,
            self.open_ms,
            self.verify_ms,
            self.row_bytes_hashed,
            self.row_bytes_hashed as f64 / (1024.0 * 1024.0),
            self.hash_mib_s
        );
    }
}
