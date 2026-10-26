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

// ---------------- RS-extend microbenchmark (bin extbench) ----------------

/// Summary of [`ext_bench`] — the numbers the rs-extend SIMD path decides on.
pub struct ExtBenchSummary {
    pub mu: u32,
    pub nu: u32,
    pub lir: u32,
    /// Sequential per-column extend wall (best of 3), seconds.
    pub seq_col_s: f64,
    /// Codeword bytes written per column / seq wall — the floor on the
    /// memory traffic any faster kernel must still pay.
    pub seq_write_gib_s: f64,
    /// Streaming-encode wall at the crate's own wave geometry (extend +
    /// absorb + tree), seconds.
    pub encode_wall_s: f64,
    /// Single-thread XOR-stream ceiling, GiB/s (read+write counted).
    pub memcpy_st_gib_s: f64,
    /// Multi-thread XOR-stream ceiling at the crate thread count, GiB/s.
    pub memcpy_mt_gib_s: f64,
    /// Independent scalar K::mul rate, ns/mul.
    pub mul_ns: f64,
    /// Fraction of the single-thread streaming ceiling the sequential
    /// extend's WRITE traffic already demands (0.0-1.0+): near 1.0 means
    /// memory-bound (kill criterion (a) of the ledger row).
    pub write_fraction_of_ceiling: f64,
}

/// Microbenchmark of the RS-extend leg the prover pays twice per proof
/// (streaming commit encode + virtual_rows re-extend): sequential per-column
/// interp/eval split, pure-extend waves at every candidate geometry, one full
/// `encode_matrix` (MAGNETAR_TIMING split on stderr), and the machine's
/// memcpy / scalar-mul ceilings. Deterministic input (fixed seed); prints a
/// report line per measurement and returns the decision summary.
pub fn ext_bench(mu: u32, nu: u32, lir: u32) -> ExtBenchSummary {
    use crate::commit::encode_matrix;
    use crate::rs::{eval_into, interp_into, pts_cached, rs_extend_rate_into_par};
    use std::time::Instant;

    std::env::set_var("MAGNETAR_TIMING", "1");
    std::env::set_var("MAGNETAR_TREE_TIMING", "1");
    let threads = crate::commit::auto_threads();
    let n_cols = 1usize << nu;
    let n = 1usize << mu;
    let rows_total = (1usize << lir) << mu;
    println!(
        "extbench: mu={mu} nu={nu} lir={lir} cols={n_cols} col_len=2^{mu} rows_total=2^{} threads={threads}",
        mu + lir
    );

    // Warm every lazily-built table the extend touches at this scale.
    {
        let warm: Vec<K> = (1..=256u128).map(K).collect();
        let _ = crate::rs::rs_extend(&warm);
        let _ = crate::rs::fft_eval(&warm, 8, 11);
        let _ = pts_cached(mu + lir);
    }

    let mut seed = 0xE1E2_E3E4_E5E6_E7E8u64;
    let t_src: Vec<K> = (0..(n_cols * n)).map(|_| rand_k(&mut seed)).collect();

    // --- sequential per-column rates (best of 3) -------------------------
    let mut col = vec![K::ZERO; n];
    let mut coeffs = vec![K::ZERO; n];
    let mut interp_scratch = vec![K::ZERO; 2 * n];
    let mut cw = vec![K::ZERO; rows_total];
    let mut eval_scratch = vec![K::ZERO; (2 * lir as usize + 4) * n];
    let (mut best_interp, mut best_eval) = (f64::INFINITY, f64::INFINITY);
    for c in 0..3u32 {
        for (r, dst) in col.iter_mut().enumerate() {
            *dst = t_src[r * n_cols + c as usize];
        }
        let t0 = Instant::now();
        interp_into(&col, &mut coeffs, &mut interp_scratch);
        let t_interp = t0.elapsed().as_secs_f64();
        let t1 = Instant::now();
        eval_into(&coeffs, mu + lir, &mut cw, &mut eval_scratch);
        let t_eval = t1.elapsed().as_secs_f64();
        best_interp = best_interp.min(t_interp);
        best_eval = best_eval.min(t_eval);
    }
    let seq_col_s = best_interp + best_eval;
    let cw_bytes = rows_total * 16;
    let seq_write_gib_s = cw_bytes as f64 / (1024.0 * 1024.0 * 1024.0) / seq_col_s;
    println!(
        "  seq col: interp {:>9.3} ms  eval {:>9.3} ms  total {:>9.3} ms  ({:>8.0} K-elem/s, codeword-write {:>6.2} GiB/s)",
        best_interp * 1e3,
        best_eval * 1e3,
        seq_col_s * 1e3,
        n as f64 / seq_col_s,
        seq_write_gib_s
    );

    // --- pure-extend waves (no hashing), every candidate geometry --------
    let codeword_total_gib = (n_cols * cw_bytes) as f64 / (1024.0 * 1024.0 * 1024.0);
    for &wave in [4usize, 8, 16, 32].iter().filter(|w| **w <= n_cols) {
        let mut carousel: Vec<Vec<K>> = (0..wave).map(|_| vec![K::ZERO; rows_total]).collect();
        let mut scratch: Vec<(Vec<K>, Vec<K>, Vec<K>, Vec<K>)> = (0..wave)
            .map(|_| {
                (
                    vec![K::ZERO; n],
                    vec![K::ZERO; n],
                    vec![K::ZERO; 2 * n],
                    vec![K::ZERO; (2 * lir as usize + 4) * n],
                )
            })
            .collect();
        // one warm wave so page faults do not pollute the timed passes
        {
            let cv = &mut carousel[0];
            let sv = &mut scratch[0];
            for (r, dst) in sv.0.iter_mut().enumerate() {
                *dst = t_src[r * n_cols];
            }
            let gcol: Vec<K> = sv.0.clone();
            rs_extend_rate_into_par(&gcol, lir, &mut cv[..], &mut sv.1, &mut sv.2, &mut sv.3, 1);
        }
        let cpu0 = cpu_seconds();
        let t0 = Instant::now();
        let n_waves = n_cols / wave;
        let tsrc = &t_src[..];
        for wv in 0..n_waves {
            let car = &mut carousel;
            let scr = &mut scratch;
            std::thread::scope(|scope| {
                for (off, (cv, sv)) in car.iter_mut().zip(scr.iter_mut()).enumerate() {
                    let c = wv * wave + off;
                    scope.spawn(move || {
                        for (r, dst) in sv.0.iter_mut().enumerate() {
                            *dst = tsrc[r * n_cols + c];
                        }
                        rs_extend_rate_into_par(
                            &sv.0,
                            lir,
                            &mut cv[..],
                            &mut sv.1,
                            &mut sv.2,
                            &mut sv.3,
                            1,
                        );
                    });
                }
            });
        }
        let wall = t0.elapsed().as_secs_f64();
        let cpu = cpu_seconds() - cpu0;
        println!(
            "  wave {:>2}x1: wall {:>8.3} s  cpu/wall {:>5.2}  per-col {:>7.1} ms  codeword {:>6.2} GiB/s",
            wave,
            wall,
            cpu / wall.max(1e-9),
            wall * 1e3 / n_cols as f64,
            codeword_total_gib / wall
        );
        drop(carousel);
        drop(scratch);
    }

    // --- full streaming encode (the prove leg itself) --------------------
    drop(cw);
    drop(eval_scratch);
    let t0 = Instant::now();
    let encoded = encode_matrix(&t_src, mu, nu, lir);
    let encode_wall_s = t0.elapsed().as_secs_f64();
    println!(
        "  encode_matrix: {:>8.3} s  root {}",
        encode_wall_s,
        encoded
            .root()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    drop(encoded);
    drop(t_src);

    // --- digest-tree phase probes (digest-tree-parallel ledger row) ------
    tree_phase_probes(rows_total);

    // --- machine ceilings -------------------------------------------------
    let ceils = stream_ceilings();
    let mul_ns = scalar_mul_ns();

    let write_fraction_of_ceiling = seq_write_gib_s / ceils.0.max(1e-9);
    println!(
        "  ceilings: memcpy 1T {:>6.2} GiB/s  {threads}T {:>6.2} GiB/s  mul {:>5.2} ns  |  seq extend write = {:>5.1}% of 1T ceiling",
        ceils.0,
        ceils.1,
        mul_ns,
        100.0 * write_fraction_of_ceiling
    );
    println!(
        "  VERDICT inputs: extend is {} at the write ceiling",
        if write_fraction_of_ceiling >= 0.7 {
            ">=70% (MEMORY-BOUND — kill criterion (a) fires)"
        } else {
            "<70% (compute headroom present — SIMD path proceeds)"
        }
    );

    ExtBenchSummary {
        mu,
        nu,
        lir,
        seq_col_s,
        seq_write_gib_s,
        encode_wall_s,
        memcpy_st_gib_s: ceils.0,
        memcpy_mt_gib_s: ceils.1,
        mul_ns,
        write_fraction_of_ceiling,
    }
}

/// XOR-stream bandwidth ceilings: dst[i] ^= src[i] over 256 MiB, single
/// thread and at the crate thread count. Returns (single, multi) GiB/s
/// counting read+write bytes.
fn stream_ceilings() -> (f64, f64) {
    use std::time::Instant;
    let words = (256 << 20) / 8;
    let src = vec![0x3131_3131_3131_3131u64; words];
    let mut dst = vec![0x5959_5959_5959_5959u64; words];
    let run = |d: &mut [u64], s: &[u64]| -> u64 {
        let mut acc = 0u64;
        for i in 0..8u64 {
            for j in 0..d.len() {
                d[j] ^= s[j].wrapping_add(i);
            }
            acc ^= d[0];
        }
        acc
    };
    let t0 = Instant::now();
    let acc = run(&mut dst[..], &src[..]);
    let st = t0.elapsed().as_secs_f64() / 8.0;
    let gib = 2.0 * (words as f64 * 8.0) / (1024.0 * 1024.0 * 1024.0); // read + write
    let single = gib / st.max(1e-9);
    let threads = crate::commit::auto_threads().max(1);
    let chunk = words.div_ceil(threads);
    let t0 = Instant::now();
    std::thread::scope(|scope| {
        for (t, ds) in dst.chunks_mut(chunk).enumerate() {
            let start = t * chunk;
            let ss = &src[start..start + ds.len()];
            scope.spawn(move || {
                let _ = run(ds, ss);
            });
        }
    });
    let mt = t0.elapsed().as_secs_f64() / 8.0;
    let multi = gib / mt.max(1e-9);
    std::hint::black_box(acc);
    (single, multi)
}

/// [digest-tree-parallel] probes for the post-wave tree legs the encode
/// pays: single-core `merkle_node` rate (the tree's hashing ceiling),
/// single-core `LeafMidstate::absorb_group` rate (the wave-absorb ceiling),
/// and a PURE digest-tree build at the encode's `rows_total` over
/// deterministic pseudo-random leaves (its own per-level MAGNETAR_TREE_TIMING
/// split prints to stderr). PSI before/after.
fn tree_phase_probes(rows_total: usize) {
    use crate::commit::{digest_tree_levels_from, psi_snapshot};
    use std::time::Instant;

    // single-core merkle_node rate: dependent chain, 2^22 ops
    let n = 1usize << 22;
    let mut h = [7u8; 32];
    let t0 = Instant::now();
    for _ in 0..n {
        h = mhash::merkle_node(&h, &h);
    }
    let node_ns = t0.elapsed().as_secs_f64() / n as f64 * 1e9;
    std::hint::black_box(h);

    // single-core absorb rate: one midstate, 2^22 dependent group absorbs
    let mut m = mhash::LeafMidstate::new(0);
    let group = [0xABu8; 64];
    let t1 = Instant::now();
    for _ in 0..n {
        m.absorb_group(&group);
    }
    let absorb_ns = t1.elapsed().as_secs_f64() / n as f64 * 1e9;
    std::hint::black_box(m.finish(1 << 18));
    println!(
        "  tree probes: merkle_node {:.1} ns ({:.2} M/s/core) | absorb_group {:.1} ns ({:.2} M/s/core) | psi {}",
        node_ns,
        1e3 / node_ns,
        absorb_ns,
        1e3 / absorb_ns,
        psi_snapshot()
    );

    // pure digest-tree build at rows_total deterministic leaves
    let mut s = 0x7EE5_0000_0000_0001u64;
    let mut leaves = vec![[0u8; 32]; rows_total];
    for l in leaves.iter_mut() {
        let a = rand_k(&mut s).0.to_le_bytes();
        let b = rand_k(&mut s).0.to_le_bytes();
        l[..16].copy_from_slice(&a);
        l[16..].copy_from_slice(&b);
    }
    let t2 = Instant::now();
    let levels = digest_tree_levels_from(leaves);
    let twall = t2.elapsed().as_secs_f64();
    let root = levels.last().expect("nonempty")[0];
    println!(
        "  tree build ({} leaves): wall {:.3} s root {} | psi {}",
        rows_total,
        twall,
        root.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        psi_snapshot()
    );
}

/// Independent scalar K::mul rate over 2^24 pairs (ns/mul).
fn scalar_mul_ns() -> f64 {
    use std::time::Instant;
    let n = 1usize << 24;
    let mut s = 0xC0FF_EE01u64;
    let a: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
    let b: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
    let t0 = Instant::now();
    let mut sum = K::ZERO;
    for i in 0..n {
        sum = sum.add(a[i].mul(b[i]));
    }
    let dt = t0.elapsed().as_secs_f64();
    std::hint::black_box(sum);
    dt / n as f64 * 1e9
}
