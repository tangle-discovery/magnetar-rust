//! ligbench — time Ligerito commit/open/verify at N = 14, 16, 17
//! (queries = 64 at the reference shapes; the W3 row prints the landed
//! schedule with its own queries/rate), plus the preprocess commitments.
//! Run with --release.

use mpcs::bench::{bench_instance, bench_preprocess};

fn dims_for(n: u32) -> Vec<(u32, u32)> {
    // (mu0,nu0)=(N-6,6), then (N-10,4), (N-14,4) as N allows.
    let mut dims = vec![(n - 6, 6u32)];
    if n >= 10 {
        dims.push((n - 10, 4));
    }
    if n >= 14 {
        dims.push((n - 14, 4));
    }
    dims
}

fn main() {
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    println!("ligbench: ref-shape queries=64 rate=1/4; W3 row = engine params; threads={threads}");
    // Pure SHA-256 throughput reference (single thread).
    {
        let buf = vec![0x5au8; 1 << 20];
        let t0 = std::time::Instant::now();
        let reps = 64;
        for _ in 0..reps {
            let _ = mhash::sha256(&buf);
        }
        let s = t0.elapsed().as_secs_f64();
        println!(
            "sha256 single-thread: {:.1} MiB/s",
            reps as f64 / s
        );
    }
    for n in [14u32, 16, 17] {
        let res = bench_instance(n, dims_for(n), 64, 0x8E4C_0000u64 ^ (n as u64));
        res.report();
    }
    // W3's soundness-modeled production schedule at N=16 for comparison.
    {
        use mpcs::commit::LigeritoParams;
        let p = mpcs::params::params_for_log_len(16);
        let my = LigeritoParams {
            dims: p.dims.clone(),
            queries: p.queries,
            log_inv_rate: p.log_inv_rate,
            basis: p.basis,
        };
        let dims = my.dims.clone();
        let queries = my.queries;
        println!("W3 schedule at N=16: dims={dims:?} queries={queries}");
        let res = mpcs::bench::bench_instance(16, dims, queries, 0x8E4C_7E57u64);
        res.report();
    }
    // Preprocess commitments (M3): ROM a_rom=14/W=203 and RAM0 2^14 words.
    {
        let b = bench_preprocess();
        println!(
            "preprocess: commit_rom(a=14,W=203) {:>8.1} ms  commit_ram0(2^14 words) {:>8.1} ms  rom_open(1 column) {:>8.1} ms",
            b.rom_commit_ms, b.ram0_commit_ms, b.rom_open_ms
        );
    }
}
