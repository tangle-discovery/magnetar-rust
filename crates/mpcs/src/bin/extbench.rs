//! extbench — encoder-leg A/B benchmark for the Ligerito/MosaicPCS RS
//! encode path (the K::mul-bound legs). Three legs, all at column height
//! 2^mu with rate 1/2^log_inv_rate (production log_inv_rate = 2):
//!
//!   seq-col      one 2^mu column extended sequentially
//!                (`rs_extend_rate_into` cores — interp + domain-extended
//!                additive-FFT eval, the per-thread working set)
//!   waves        the same column through the parallel-leaf cores
//!                (`rs_extend_rate_into_par`, `inner` scoped threads on
//!                the eval's coset leaves + Taylor shifts)
//!   whole-encode the full commit-time encode shape: `cols` columns of
//!                2^mu driven wave-parallel (`wave` columns in flight,
//!                inner=1 each — the landed e18 wave=32x1 schedule)
//!
//! Deterministic seeded input (fixed SplitMix64, seed independent of arm),
//! one untimed warmup round per leg (materializes the lazy tables), then
//! `--rounds` timed rounds printing `EXTBENCH` lines and an
//! order-sensitive digest of every output word per leg+round. A/B arms
//! (base vs karatsuba builds) must print IDENTICAL digests — the encode
//! outputs are field values, so bit-identity is checkable end to end.
//!
//! Usage: extbench [--mu 18] [--rate-e 2] [--rounds 1] [--tag NAME]
//!                 [--legs seq-col,waves,whole-encode] [--inner 4]
//!                 [--cols 64] [--wave 16]

use std::hint::black_box;
use std::time::Instant;

use mfield::K;
use mpcs::bench::{column_extend_par, column_extend_seq, warm_tables_pub};

fn splitmix(s: &mut u64) -> u64 {
    *s = s.wrapping_add(0x9E3779B97F4A7C15);
    let z = *s;
    let z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
    (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB)
}

fn rand_k(s: &mut u64) -> K {
    K(((splitmix(s) as u128) << 64) | splitmix(s) as u128)
}

/// Order-sensitive fold over output words: rotating XOR (splitmix-style
/// avalanche on the accumulator). Identical outputs in any order give
/// different digests; identical runs give identical digests.
fn digest_words(out: &[K]) -> u128 {
    let mut h: u128 = 0x6B5A_4E2D_7C1F_0839_6B5A_4E2D_7C1F_0839;
    for (j, w) in out.iter().enumerate() {
        h ^= w.0;
        h = h.rotate_left(31).wrapping_mul(0xC2B2_AE3D_27D4_EB4F ^ (j as u128));
    }
    h ^= (out.len() as u128) << 1;
    h ^= h.rotate_left(17);
    h
}

struct Buffers {
    out: Vec<K>,
    interp: Vec<K>,
    iscratch: Vec<K>,
    escratch: Vec<K>,
}

fn buffers_for(n: usize, e: u32) -> Buffers {
    Buffers {
        out: vec![K::ZERO; n << e],
        interp: vec![K::ZERO; n],
        iscratch: vec![K::ZERO; 2 * n],
        escratch: vec![K::ZERO; (2 * e as usize + 4) * n],
    }
}

fn main() {
    let mut mu: u32 = 18;
    let mut e: u32 = 2;
    let mut rounds: usize = 1;
    let mut tag = String::from("local");
    let mut legs = String::from("seq-col,waves,whole-encode");
    let mut inner: usize = 4;
    let mut cols: usize = 64;
    let mut wave: usize = 16;
    let mut args = std::env::args();
    let _ = args.next();
    while let Some(a) = args.next() {
        let val = |args: &mut std::env::Args| args.next().expect("missing arg value");
        match a.as_str() {
            "--mu" => mu = val(&mut args).parse().unwrap(),
            "--rate-e" => e = val(&mut args).parse().unwrap(),
            "--rounds" => rounds = val(&mut args).parse().unwrap(),
            "--tag" => tag = val(&mut args),
            "--legs" => legs = val(&mut args),
            "--inner" => inner = val(&mut args).parse().unwrap(),
            "--cols" => cols = val(&mut args).parse().unwrap(),
            "--wave" => wave = val(&mut args).parse().unwrap(),
            other => panic!("unknown arg {other}"),
        }
    }
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    println!(
        "EXTBENCH id mu={mu} rate_e={e} rounds={rounds} tag={tag} legs={legs} inner={inner} cols={cols} wave={wave} threads={threads}"
    );
    warm_tables_pub();

    let n = 1usize << mu;
    // Deterministic column data: one SplitMix stream over the whole
    // matrix, independent of arm/tag/rounds.
    let mut s = 0xD1CE_BA5E_1234_5678u64;
    let col0: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();

    let want: Vec<&str> = legs.split(',').map(|t| t.trim()).collect();
    let do_leg = |name: &str| want.iter().any(|w| *w == name) || want[0] == "all";

    // seq-col + waves share the column and (fresh) buffer sets.
    if do_leg("seq-col") || do_leg("waves") {
        let mut b_seq = buffers_for(n, e);
        let mut b_par = buffers_for(n, e);
        let run_seq = |b: &mut Buffers| {
            let t0 = Instant::now();
            column_extend_seq(&col0, e, &mut b.out, &mut b.interp, &mut b.iscratch, &mut b.escratch);
            t0.elapsed().as_secs_f64() * 1e3
        };
        let run_par = |b: &mut Buffers| {
            let t0 = Instant::now();
            column_extend_par(&col0, e, &mut b.out, &mut b.interp, &mut b.iscratch, &mut b.escratch, inner);
            t0.elapsed().as_secs_f64() * 1e3
        };
        if do_leg("seq-col") {
            let _ = black_box(run_seq(&mut b_seq)); // warmup (tables)
            for r in 1..=rounds {
                let ms = run_seq(&mut b_seq);
                println!(
                    "EXTBENCH round leg=seq-col arm={tag} r={r} wall_ms={ms:.2} digest={:032x}",
                    digest_words(&b_seq.out)
                );
            }
            let d = digest_words(&b_seq.out);
            println!("EXTBENCH_SUM leg=seq-col arm={tag} digest={d:032x} out_k={}", b_seq.out.len());
        }
        if do_leg("waves") {
            let _ = black_box(run_par(&mut b_par)); // warmup
            for r in 1..=rounds {
                let ms = run_par(&mut b_par);
                println!(
                    "EXTBENCH round leg=waves arm={tag} r={r} wall_ms={ms:.2} digest={:032x}",
                    digest_words(&b_par.out)
                );
            }
            let d = digest_words(&b_par.out);
            println!("EXTBENCH_SUM leg=waves arm={tag} digest={d:032x} out_k={}", b_par.out.len());
        }
    }

    if do_leg("whole-encode") {
        // Full matrix: cols columns of n words from the same stream, wave
        // columns in flight, each extended with the par cores at inner=1
        // (the landed wave=W x inner=1 schedule). Digest: per-column
        // digest rotated by column index, XOR-folded (commutative fold of
        // order-sensitive column digests — column order is preserved).
        let mut s = 0xD1CE_BA5E_1234_5678u64;
        let matrix: Vec<Vec<K>> = (0..cols)
            .map(|_| (0..n).map(|_| rand_k(&mut s)).collect())
            .collect();
        let wave = wave.min(cols).max(1);
        let mut bufs: Vec<Buffers> = (0..wave).map(|_| buffers_for(n, e)).collect();
        let run = |matrix: &[Vec<K>], bufs: &mut [Buffers]| -> (f64, u128) {
            let t0 = Instant::now();
            let acc = std::sync::Mutex::new(0u128);
            std::thread::scope(|sc| {
                let next = std::sync::atomic::AtomicUsize::new(0);
                for b in bufs.iter_mut() {
                    let matrix = matrix;
                    let next = &next;
                    let acc = &acc;
                    sc.spawn(move || {
                        loop {
                            let c = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            if c >= matrix.len() {
                                break;
                            }
                            column_extend_par(
                                &matrix[c], e, &mut b.out, &mut b.interp, &mut b.iscratch,
                                &mut b.escratch, 1,
                            );
                            let hh = digest_words(&b.out).rotate_left((c % 127) as u32);
                            *acc.lock().unwrap() ^= hh;
                        }
                    });
                }
            });
            (t0.elapsed().as_secs_f64() * 1e3, *acc.lock().unwrap())
        };
        let _ = black_box(run(&matrix, &mut bufs)); // warmup
        for r in 1..=rounds {
            let (ms, d) = run(&matrix, &mut bufs);
            println!(
                "EXTBENCH round leg=whole-encode arm={tag} r={r} wall_ms={ms:.2} digest={d:032x}"
            );
        }
        let (_, d) = run(&matrix, &mut bufs);
        println!(
            "EXTBENCH_SUM leg=whole-encode arm={tag} digest={d:032x} cols={cols} out_k={}",
            cols * (n << e)
        );
    }
    println!("EXTBENCH_DONE tag={tag}");
}
