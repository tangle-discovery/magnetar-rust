//! libbench — library-adoption measurement harness (dev-only, detached
//! workspace; NOT part of the release build path).
//!
//! Compares our std-only primitives against the vendored upstream crates on
//! THIS host. Rows and decisions: docs/library-choices.md. Sources pinned in
//! the provenance table there; rejected candidates live in vendor/ as
//! eval-only entries so this harness builds offline.
//!
//! Timing: best-of-5 / median-of-5 wall time, std::hint::black_box against
//! DCE, 2 warmup runs per measurement. Run:
//!   cargo run --release --offline --locked -- <suite>
//! suites: sha2 | keccak | f128 | f256 | merkle | par | all

use std::hint::black_box;
use std::time::Instant;

fn bench<T, F: FnMut() -> T>(mut f: F) -> (std::time::Duration, std::time::Duration) {
    for _ in 0..2 {
        f();
    }
    let mut runs = Vec::new();
    for _ in 0..5 {
        let t = Instant::now();
        f();
        runs.push(t.elapsed());
    }
    runs.sort();
    (runs[0], runs[2])
}

fn ns_per(best: std::time::Duration, n: u64) -> f64 {
    best.as_nanos() as f64 / n as f64
}

struct SplitMix(u64);
impl SplitMix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z ^ (z >> 31)
    }
    fn next128(&mut self) -> u128 {
        ((self.next() as u128) << 64) | (self.next() as u128)
    }
}

// ---------------- SHA-256: ours (vendored-delegated) vs sha2 crate direct ----------------
// NOTE: since adoption, mhash::sha2 IS the sha2 crate; both rows measure the
// same backend through the mhash adapter vs direct crate calls, which
// additionally shows the adapter overhead is ~0. The pre-adoption numbers
// (our hand-rolled SHA-NI impl) are recorded in docs/library-choices.md.

fn bench_sha2() {
    let mut rng = SplitMix(42);
    let msg64: Vec<u8> = (0..64).map(|_| rng.next() as u8).collect();
    let big: Vec<u8> = (0..1 << 20).map(|_| rng.next() as u8).collect();

    let (b, m) = bench(|| {
        let mut acc = [0u8; 32];
        for _ in 0..20_000 {
            acc = black_box(mhash::sha2::sha256(black_box(&msg64)));
        }
        acc
    });
    println!(
        "sha256 64B   mhash adapter: {:>8.1} ns/hash (best) {:>8.1} (median)",
        ns_per(b, 20_000),
        ns_per(m, 20_000)
    );

    use sha2::Digest;
    let (b, m) = bench(|| {
        let mut acc = [0u8; 32];
        for _ in 0..20_000 {
            let d = sha2::Sha256::digest(black_box(&msg64));
            acc.copy_from_slice(&d);
        }
        acc
    });
    println!(
        "sha256 64B   sha2 direct  : {:>8.1} ns/hash (best) {:>8.1} (median)",
        ns_per(b, 20_000),
        ns_per(m, 20_000)
    );

    let (b, _m) = bench(|| black_box(mhash::sha2::sha256(black_box(&big))));
    println!(
        "sha256 1MiB  mhash adapter: {:>8.1} us/hash, {:>6.0} MiB/s",
        b.as_secs_f64() * 1e6,
        1.0 / b.as_secs_f64()
    );

    let (b, _m) = bench(|| black_box(sha2::Sha256::digest(black_box(&big))));
    println!(
        "sha256 1MiB  sha2 direct  : {:>8.1} us/hash, {:>6.0} MiB/s",
        b.as_secs_f64() * 1e6,
        1.0 / b.as_secs_f64()
    );

    let o = mhash::sha2::sha256(&msg64);
    let c: [u8; 32] = sha2::Sha256::digest(&msg64).into();
    assert_eq!(o, c, "sha2 mismatch ours vs crate");
    println!("sha256 cross-check: mhash adapter == sha2 crate on 64B vector: OK");
}

// ---------------- Keccak: ours vs keccak 0.2.2 (kept ours; row in docs) ----------------

fn bench_keccak() {
    let mut st_ours = [0x243F6A8885A308D3u64; 25];
    let mut st_crate = [0x243F6A8885A308D3u64; 25];
    let kc = keccak::Keccak::new();

    let (b, m) = bench(|| {
        for _ in 0..50_000 {
            mhash::keccak::keccak_f1600(black_box(&mut st_ours));
        }
        st_ours
    });
    println!(
        "f1600        ours         : {:>8.1} ns/perm (best) {:>8.1} (median)",
        ns_per(b, 50_000),
        ns_per(m, 50_000)
    );

    let (b, m) = bench(|| {
        for _ in 0..50_000 {
            kc.with_f1600(|f| f(black_box(&mut st_crate)));
        }
        st_crate
    });
    println!(
        "f1600        keccak crate : {:>8.1} ns/perm (best) {:>8.1} (median)",
        ns_per(b, 50_000),
        ns_per(m, 50_000)
    );

    let mut rng = SplitMix(7);
    let data: Vec<u8> = (0..4 << 20).map(|_| rng.next() as u8).collect();
    let (b, _m) = bench(|| {
        let mut sp = mhash::keccak::Shake256::new();
        sp.absorb(black_box(&data));
        let mut out = [0u8; 32];
        sp.squeeze(&mut out);
        out
    });
    println!(
        "shake256 absorb 4MiB ours: {:>8.1} ms, {:>6.0} MiB/s",
        b.as_secs_f64() * 1e3,
        4.0 / b.as_secs_f64()
    );

    let (b, _m) = bench(|| {
        let mut st = [0u64; 25];
        let mut i = 0;
        while i + 136 <= data.len() {
            for j in 0..17 {
                let mut w = [0u8; 8];
                w.copy_from_slice(&data[i + j * 8..i + j * 8 + 8]);
                st[j] ^= u64::from_le_bytes(w);
            }
            kc.with_f1600(|f| f(&mut st));
            i += 136;
        }
        st[0]
    });
    println!(
        "keccak crate absorb 4MiB (same rate loop): {:>8.1} ms, {:>6.0} MiB/s",
        b.as_secs_f64() * 1e3,
        4.0 / b.as_secs_f64()
    );

    let mut a = [0u64; 25];
    let mut bb = [0u64; 25];
    let mut rng = SplitMix(99);
    for i in 0..25 {
        a[i] = rng.next();
        bb[i] = a[i];
    }
    mhash::keccak::keccak_f1600(&mut a);
    kc.with_f1600(|f| f(&mut bb));
    assert_eq!(a, bb, "f1600 mismatch");
    println!("f1600 cross-check: ours == keccak crate on random state: OK");
}

// ---------------- F128 mul: ours vs polyval 0.7.3 ----------------

fn bench_f128() {
    use mfield::K;
    let mut rng = SplitMix(11);
    let a0 = rng.next128();
    let c = K(rng.next128());

    // ours: dependent chain x = x*c (variable x variable) — sumcheck hot shape
    let n = 2_000_000u64;
    let (b, m) = bench(|| {
        let mut x = K(a0);
        for _ in 0..n {
            x = x.mul(black_box(c));
        }
        x
    });
    println!(
        "F128 mul     ours (PCLMUL): {:>8.3} ns/mul (best) {:>8.3} (median)",
        ns_per(b, n),
        ns_per(m, n)
    );

    // polyval: FieldElement mul (portable path), dependent chain
    use polyval::hazmat::FieldElement;
    let pv_c: FieldElement = c.0.into();
    let (b, m) = bench(|| {
        let mut x: FieldElement = a0.into();
        for _ in 0..n {
            x = black_box(x) * black_box(pv_c);
        }
        x
    });
    println!(
        "F128 mul     polyval      : {:>8.3} ns/mul (best) {:>8.3} (median)  [portable Mul impl]",
        ns_per(b, n),
        ns_per(m, n)
    );

    // polyval fixed-key UHF stream (its PCLMUL R/F path) vs the equivalent
    // ours chain (state = (state + block) * h) — different primitive, shown
    // for context: the win exists only for fixed-H MACs we do not run.
    let nblk = 65_536usize;
    let blocks: Vec<K> = (0..nblk).map(|_| K(rng.next128())).collect();
    let h = K(rng.next128());
    let (b, _m) = bench(|| {
        let mut st = K::ZERO;
        for i in 0..nblk {
            st = st.add(blocks[i]).mul(h);
        }
        st
    });
    println!(
        "F128 uhf-stream ours      : {:>8.3} ns/block ({:>5.0} MiB/s)",
        ns_per(b, nblk as u64),
        (nblk as f64 * 16.0 / 1e6) / b.as_secs_f64()
    );

    use polyval::{universal_hash::UniversalHash as _, Polyval};
    let hkey: polyval::Key = h.0.to_le_bytes().into();
    let mut pv = Polyval::new(&hkey);
    let bytes: Vec<u8> = blocks.iter().flat_map(|k| k.0.to_le_bytes()).collect();
    let (b, _m) = bench(|| {
        let mut p = pv.clone();
        p.update_padded(black_box(&bytes));
        p
    });
    println!(
        "F128 uhf-stream polyval   : {:>8.3} ns/block ({:>5.0} MiB/s) [PCLMUL R/F, fixed-H]",
        ns_per(b, nblk as u64),
        (nblk as f64 * 16.0 / 1e6) / b.as_secs_f64()
    );

    // basis check: polyval multiplies in the reciprocal polynomial
    // x^128+x^127+x^126+x^121+1 (RFC 8452) — NOT our packing basis
    // x^128+x^7+x^2+x+1, so identical u128 bits denote different elements.
    let mut mism = 0;
    for i in 0..1000 {
        let a = K(blocks[i].0);
        let b2 = K(blocks[i + 1].0);
        let ours = a.mul(b2).0;
        let pa: FieldElement = a.0.into();
        let pb: FieldElement = b2.0.into();
        let theirs: u128 = (pa * pb).into();
        if theirs != ours {
            mism += 1;
        }
    }
    println!(
        "F128 basis check: polyval(a)*polyval(b) == ours(a)*ours(b) on same u128 bits: {} of 1000 differ (expected: all — encodings differ)",
        mism
    );
}

// ---------------- F256 mul (ours; no drop-in candidate) ----------------

fn bench_f256() {
    use mfield::tower256::F256;
    let mut rng = SplitMix(13);
    let a0 = F256 {
        lo: mfield::K(rng.next128()),
        hi: mfield::K(rng.next128()),
    };
    let c = F256 {
        lo: mfield::K(rng.next128()),
        hi: mfield::K(rng.next128()),
    };
    let n = 2_000_000u64;
    let (b, m) = bench(|| {
        let mut x = a0;
        for _ in 0..n {
            x = x.mul(black_box(c));
        }
        x
    });
    println!(
        "F256 mul     ours         : {:>8.3} ns/mul (best) {:>8.3} (median)  [no drop-in candidate]",
        ns_per(b, n),
        ns_per(m, n)
    );
}

// ---------------- Merkle (ours; no maintained candidate) ----------------

fn bench_merkle() {
    let mut rng = SplitMix(17);
    let leaves: Vec<[u8; 32]> = (0..1 << 16)
        .map(|_| {
            let mut l = [0u8; 32];
            for c in l.iter_mut() {
                *c = rng.next() as u8;
            }
            l
        })
        .collect();
    let (b, _m) = bench(|| black_box(mhash::merkle::merkle_root(black_box(&leaves))));
    println!(
        "merkle root 2^16 leaves ours: {:>8.1} ms ({:>6.0} kleaf/s)",
        b.as_secs_f64() * 1e3,
        65536.0 / b.as_secs_f64() / 1000.0
    );
}

// ---------------- parallelism: our chunked threads vs rayon (record-only) ----------------

fn bench_parallel() {
    // Same workload shape as the hot stages: chunk-exclusive writes of
    // independent F128-mul-heavy results (the engine's par_fill contract).
    let make = |n: usize| -> Vec<mfield::K> {
        let mut rng = SplitMix(19);
        (0..n).map(|_| mfield::K(rng.next128())).collect()
    };
    let work_chunk = |src: &Vec<mfield::K>, base: usize, ch: &mut [mfield::K]| {
        for (j, slot) in ch.iter_mut().enumerate() {
            let mut x = src[(base + j) & (src.len() - 1)];
            for _ in 0..16 {
                x = x.mul(mfield::K(0x9E37_79B9_7F4A_7C15_85AE_F3A9_2DE2_3D6D));
            }
            *slot = x;
        }
    };

    for logn in [12usize, 16, 18, 20, 22] {
        let n = 1usize << logn;
        let src = make(4096);
        let threads = std::thread::available_parallelism()
            .map(|v| v.get())
            .unwrap_or(8);
        let mut dst = vec![mfield::K::ZERO; n];
        // ours: par_fill replica (fixed chunks + Mutex queue, from msumcheck::parallel)
        let (b, _m) = bench(|| {
            par_fill_replica(&mut dst, threads, |base, ch| work_chunk(&src, base, ch));
            dst[0]
        });
        let ours = b.as_secs_f64();
        // rayon: par_chunks_mut with the same fixed chunk length
        let (b2, _m) = bench(|| {
            use rayon::prelude::*;
            let clen = n.div_ceil(threads);
            dst.par_chunks_mut(clen).enumerate().for_each(|(c, ch)| {
                let base = c * clen;
                work_chunk(&src, base, ch);
            });
            dst[0]
        });
        let ray = b2.as_secs_f64();
        println!(
            "par n=2^{:<2} threads={:<3} ours par_fill: {:>7.2} ms | rayon par_chunks: {:>7.2} ms | ratio ours/rayon {:>5.2}x",
            logn,
            threads,
            ours * 1e3,
            ray * 1e3,
            ours / ray
        );
    }
}

// replica of msumcheck::parallel::par_fill (crate-private upstream; same code shape)
fn par_fill_replica(
    dst: &mut [mfield::K],
    threads: usize,
    f: impl Fn(usize, &mut [mfield::K]) + Sync,
) {
    if dst.is_empty() {
        return;
    }
    let n = threads.max(1);
    let clen = dst.len().div_ceil(n);
    if n == 1 || dst.len() <= clen {
        for (start, ch) in dst.chunks_mut(clen).enumerate() {
            let base = start * clen;
            f(base, ch);
        }
        return;
    }
    let chunks: Vec<(usize, &mut [mfield::K])> = dst
        .chunks_mut(clen)
        .enumerate()
        .map(|(i, ch)| (i * clen, ch))
        .collect();
    let total = chunks.len();
    let queue = std::sync::Mutex::new(chunks);
    let f = &f;
    std::thread::scope(|s| {
        for _ in 0..total.min(n) {
            s.spawn(|| loop {
                let item = queue.lock().unwrap().pop();
                match item {
                    Some((base, ch)) => f(base, ch),
                    None => break,
                }
            });
        }
    });
}

fn main() {
    let what = std::env::args().nth(1).unwrap_or_else(|| "all".into());
    match what.as_str() {
        "sha2" => bench_sha2(),
        "keccak" => bench_keccak(),
        "f128" => bench_f128(),
        "f256" => bench_f256(),
        "merkle" => bench_merkle(),
        "par" => bench_parallel(),
        _ => {
            bench_sha2();
            bench_keccak();
            bench_f128();
            bench_f256();
            bench_merkle();
            bench_parallel();
        }
    }
}
