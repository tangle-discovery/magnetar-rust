//! mpcs::bench — timing helpers for the Ligerito commit/open benchmark.
//!
//! `crates/mpcs/src/bin/ligbench.rs` drives these at N = 14, 16 (and 17 when
//! memory allows) with queries = 64 (run with --release), plus the preprocess
//! commitments (ROM a_rom=14/W=203, RAM0 2^14 words). Reports wall time for
//! commit and open, the hashing throughput (total committed row bytes /
//! commit time), and the user-CPU/wall ratio (parallel efficiency).

use std::time::Instant;

use mfield::tower256::F256;
use mfield::K;

use crate::commit::{commit, LigeritoParams};
use crate::evalarg::{verify, LigeritoProver};
use mhash::{dom, Transcript};
use mpoly::mle_eval256;

pub struct BenchResult {
    pub n: u32,
    pub commit_ms: f64,
    pub open_ms: f64,
    pub verify_ms: f64,
    pub row_bytes_hashed: usize,
    pub hash_mib_s: f64,
    /// user+system CPU seconds per wall second during the phase (>= 1 means
    /// the encode threads are actually running in parallel).
    pub commit_cpu_per_wall: f64,
    pub open_cpu_per_wall: f64,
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

fn rand_f256(s: &mut u64) -> F256 {
    F256 {
        lo: rand_k(s),
        hi: rand_k(s),
    }
}

/// Total user+system CPU time of this process in seconds (Linux /proc).
fn cpu_seconds() -> f64 {
    let Ok(stat) = std::fs::read_to_string("/proc/self/stat") else {
        return 0.0;
    };
    // After the last ')' (end of comm): utime is the 12th remaining field
    // (stat fields 14/15, 1-based including pid and comm).
    let after = &stat[stat.rfind(')').map(|i| i + 2).unwrap_or(0)..];
    let ticks: Vec<&str> = after.split_whitespace().collect();
    let get = |i: usize| -> f64 {
        ticks
            .get(i)
            .and_then(|t| t.parse::<u64>().ok())
            .map(|v| v as f64)
            .unwrap_or(0.0)
    };
    let hz = 100.0; // USER_HZ on Linux
    (get(11) + get(12)) / hz
}

/// Warm every lazily-built table (tower, g-sparse, Frobenius permutations,
/// point tables) so timed regions exclude one-time process setup.
fn warm_tables() {
    let warm: Vec<K> = (1..=64u128).map(K).collect();
    let _ = crate::rs::rs_extend(&warm);
    let _ = crate::rs::fft_eval(&warm, 6, 8);
    let _ = crate::tower::points(10);
}

/// [extbench seam] pub wrapper over `rs::rs_extend_rate_into` (the
/// encoder's sequential per-column cores) for the encoder benchmark
/// binary `crates/mpcs/src/bin/extbench.rs`: rate-1/2^log_inv_rate RS
/// extension of one 2^mu column, buffer-carrying, never allocating.
/// Same cores the prover's per-thread column encode runs.
pub fn column_extend_seq(
    vals: &[K],
    log_inv_rate: u32,
    out: &mut [K],
    interp_buf: &mut [K],
    interp_scratch: &mut [K],
    eval_scratch: &mut [K],
) {
    crate::rs::rs_extend_rate_into(
        vals,
        log_inv_rate,
        out,
        interp_buf,
        interp_scratch,
        eval_scratch,
    );
}

/// [extbench seam] pub wrapper over `rs::rs_extend_rate_into_par` (the
/// encoder's parallel-leaf column cores: interp once, then the eval's
/// coset leaves on `inner` scoped threads). Same cores the prover's wave
/// encode runs per in-flight column.
pub fn column_extend_par(
    vals: &[K],
    log_inv_rate: u32,
    out: &mut [K],
    interp_buf: &mut [K],
    interp_scratch: &mut [K],
    eval_scratch: &mut [K],
    inner: usize,
) {
    crate::rs::rs_extend_rate_into_par(
        vals,
        log_inv_rate,
        out,
        interp_buf,
        interp_scratch,
        eval_scratch,
        inner,
    );
}

/// [extbench seam] Warm the lazily-built tables so benchmarked regions
/// exclude one-time process setup. The caller's untimed warmup round
/// materializes the scale-specific caches (pts/interp tables at mu+e) by
/// running the real leg once — identical cost in both A/B arms.
pub fn warm_tables_pub() {
    warm_tables();
}

/// Bench one (N, dims, queries) instance: commit, open, verify. `open` runs
/// on a fresh prover (worst case: it re-encodes the top matrix).
pub fn bench_instance(n: u32, dims: Vec<(u32, u32)>, queries: usize, seed: u64) -> BenchResult {
    warm_tables();
    let params = LigeritoParams::new(dims, queries);
    let nvars = n as usize;
    let mut s = seed;
    let t: Vec<K> = (0..(1usize << nvars)).map(|_| rand_k(&mut s)).collect();
    let r: Vec<F256> = (0..nvars).map(|_| rand_f256(&mut s)).collect();
    let v = mle_eval256(&t, &r);

    let cpu0 = cpu_seconds();
    let t0 = Instant::now();
    let (cm, mat) = commit(&t, &params);
    let wall = t0.elapsed().as_secs_f64();
    let commit_ms = wall * 1e3;
    let commit_cpu_per_wall = (cpu_seconds() - cpu0) / wall.max(1e-9);
    drop(mat);

    // Row bytes hashed during commit: rows_total * row_width * 16 per level
    // (only the top level is hashed for the commitment itself).
    let (mu0, nu0) = params.dims[0];
    let row_bytes_hashed = (4usize << mu0) * (1usize << nu0) * 16;

    let mut prover = LigeritoProver::new(params.clone(), t);
    let mut tr = Transcript::new("mpcs-ligerito-bench");
    tr.absorb_bytes(dom::PCS, &cm);
    let (proof, open_ms, open_cpu_per_wall) = {
        let cpu0 = cpu_seconds();
        let t1 = Instant::now();
        let proof = prover.open(&mut tr, &r, v);
        let wall = t1.elapsed().as_secs_f64();
        (proof, wall * 1e3, (cpu_seconds() - cpu0) / wall.max(1e-9))
    };

    let mut vtr = Transcript::new("mpcs-ligerito-bench");
    vtr.absorb_bytes(dom::PCS, &cm);
    let t2 = Instant::now();
    let ok = verify(&params, &cm, &r, v, &proof, &mut vtr);
    let verify_ms = t2.elapsed().as_secs_f64() * 1e3;
    assert!(ok, "bench proof must verify");

    BenchResult {
        n,
        commit_ms,
        open_ms,
        verify_ms,
        row_bytes_hashed,
        hash_mib_s: row_bytes_hashed as f64 / (1024.0 * 1024.0) / (commit_ms / 1e3),
        commit_cpu_per_wall,
        open_cpu_per_wall,
    }
}

/// Bench the preprocess commitments: packed ROM (a_rom=14, W=203 -> padded
/// 256 columns, 2^15-element table) and RAM0 (2^14 words -> 2^13 elements),
/// plus the full ROM column-opening flow.
pub struct PreprocessBench {
    pub rom_commit_ms: f64,
    pub ram0_commit_ms: f64,
    pub rom_open_ms: f64,
}

pub fn bench_preprocess() -> PreprocessBench {
    use crate::preprocess::{commit_ram0, commit_rom, open_rom_columns_with_matrix, RomShape};
    warm_tables();

    // ROM: a_rom=14, W = 175 + 2*a_rom = 203 -> 256 padded columns.
    let a = 14u32;
    let w = 175 + 2 * a;
    let shape = RomShape::new(a, w);
    let mut s = 0x5EED_0001u64;
    let columns: Vec<Vec<u8>> = (0..w as usize)
        .map(|_c| {
            (0..(1usize << a))
                .map(|_| ((splitmix(&mut s) >> 33) & 1) as u8)
                .collect()
        })
        .collect();
    let p_rom = crate::params::params_for_log_len(shape.log_len());
    let params_rom = LigeritoParams {
        dims: p_rom.dims.clone(),
        queries: p_rom.queries,
        log_inv_rate: p_rom.log_inv_rate,
    };
    let t0 = Instant::now();
    let (vk_rom, table_rom, matrix_rom) = commit_rom(&shape, &columns, &params_rom);
    let rom_commit_ms = t0.elapsed().as_secs_f64() * 1e3;

    // RAM0: 2^14 words -> 2^13 elements.
    let words: Vec<u64> = (0..(1usize << 14))
        .map(|i| (i as u64).wrapping_mul(0x9E3779B97F4A7C15))
        .collect();
    let p_ram = crate::params::params_for_log_len(13);
    let params_ram = LigeritoParams {
        dims: p_ram.dims.clone(),
        queries: p_ram.queries,
        log_inv_rate: p_ram.log_inv_rate,
    };
    let t0 = Instant::now();
    let (_vk_ram, _table_ram, _m_ram) = commit_ram0(&words, &params_ram);
    let ram0_commit_ms = t0.elapsed().as_secs_f64() * 1e3;

    // ROM opening flow (mosaic batch + ring switch + one Ligerito open).
    let r0: Vec<F256> = (0..a).map(|_| rand_f256(&mut s)).collect();
    let bits_k = |c: &Vec<u8>| c.iter().map(|&b| K::from_bool(b == 1)).collect::<Vec<_>>();
    let claims = vec![(0usize, r0.clone(), mle_eval256(&bits_k(&columns[0]), &r0))];
    let mut tr = Transcript::new("mpcs-preprocess-bench");
    tr.absorb_bytes(dom::ROM, &vk_rom.cm_rom);
    for (i, r, v) in &claims {
        tr.absorb_u32(dom::ROM, *i as u32);
        for x in r {
            tr.absorb_field256(dom::ROM, *x);
        }
        tr.absorb_field256(dom::ROM, *v);
    }
    let t0 = Instant::now();
    let _opening = open_rom_columns_with_matrix(
        &mut tr,
        &shape,
        &columns,
        &table_rom,
        &params_rom,
        &claims,
        Some(matrix_rom),
    );
    let rom_open_ms = t0.elapsed().as_secs_f64() * 1e3;

    PreprocessBench {
        rom_commit_ms,
        ram0_commit_ms,
        rom_open_ms,
    }
}

impl BenchResult {
    pub fn report(&self) {
        println!(
            "N={:2} commit {:>9.1} ms (cpu/wall {:>5.2})  open {:>9.1} ms (cpu/wall {:>5.2})  verify {:>8.1} ms  row-bytes {:>8} ({:6.1} MiB)  hash {:>7.1} MiB/s",
            self.n,
            self.commit_ms,
            self.commit_cpu_per_wall,
            self.open_ms,
            self.open_cpu_per_wall,
            self.verify_ms,
            self.row_bytes_hashed,
            self.row_bytes_hashed as f64 / (1024.0 * 1024.0),
            self.hash_mib_s
        );
    }
}
