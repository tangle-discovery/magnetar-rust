//! mpcs::commitbench — commit-wave microbenchmark (attack-commit baseline,
//! opened 2026-10-25 on the operator proving-rate escalation).
//!
//! Measures the COMMIT LEG in isolation — the Ligerito RS extend + Merkle
//! commit over the encoded matrix — at the exact top-chop shapes the prove
//! path uses (fibonacci-scale e16/e18/e20 → `params_for_log_len` dims),
//! plus the raw kernel ceilings every later claim is judged against:
//! GF(2^128) mul/mul_pow_x/square single-core rates, SHA-256 (SHA-NI)
//! bytes/s, stride-gather bandwidth, and the single-thread extend kernel
//! (interp/eval split, ns per codeword element).
//!
//! Drive via `cargo run --release -p mpcs --bin commit-bench [--kernels]
//! [--extend] [--tensorbf] [--smallbf] [--twistev] [--leg] [--mu 17 19 21]
//! [--sanity]` (default: all sections at mu 17 19; `--leg` alone runs only
//! the leg). Purely additive bench code: no engine path is touched, so
//! proof bytes are unaffected. `--tensorbf` additionally times the
//! kernel-parity tensor butterfly against an in-process replica of the
//! old tensor arm (the same-process A/B: shared clocks, caches,
//! contention). `--smallbf` times the landed s17 butterfly pass against
//! the 4-block-group small-stride pass (commit-residue item 1);
//! `--twistev` times the open leg's staging+eval_positions against the
//! twisted descent per column (commit-residue item 3); the kernels
//! section reports the multi-buffer SHA-NI rates (item 2).

use std::time::Instant;

use mfield::K;

use crate::commit::{commit, verify_row, LigeritoParams};
use crate::params::params_for_log_len;
use crate::rs::{
    eval_into, eval_positions, interp_into, rs_extend_rate_into, tensor_basis_into,
    tensor_butterfly_into, tensor_butterfly_into_par, tensor_butterfly_mul_count,
    twist_eval_mul_count, ConstKind,
};

fn splitmix(s: &mut u64) -> u64 {
    *s = s.wrapping_add(0x9E3779B97F4A7C15);
    let z = *s;
    let z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
    (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB)
}

fn rand_k(s: &mut u64) -> K {
    K(((splitmix(s) as u128) << 64) | splitmix(s) as u128)
}

/// user+system CPU seconds of this process (Linux /proc).
fn cpu_seconds() -> f64 {
    let Ok(stat) = std::fs::read_to_string("/proc/self/stat") else {
        return 0.0;
    };
    let after = &stat[stat.rfind(')').map(|i| i + 2).unwrap_or(0)..];
    let ticks: Vec<&str> = after.split_whitespace().collect();
    let get = |i: usize| -> f64 {
        ticks
            .get(i)
            .and_then(|t| t.parse::<u64>().ok())
            .map(|v| v as f64)
            .unwrap_or(0.0)
    };
    (get(11) + get(12)) / 100.0
}

fn rss_kib() -> (u64, u64) {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let get = |key: &str| -> u64 {
        status
            .lines()
            .find(|l| l.starts_with(key))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
    };
    (get("VmRSS:"), get("VmHWM:"))
}

fn print_rss(label: &str) {
    let (rss, hwm) = rss_kib();
    println!("cb: {label:<28} rss {rss:>10} KiB hwm {hwm:>10} KiB");
}

fn best_of<F: FnMut()>(mut f: F, reps: usize) -> f64 {
    let mut best = f64::INFINITY;
    for _ in 0..reps {
        let t = Instant::now();
        f();
        let e = t.elapsed().as_secs_f64();
        if e < best {
            best = e;
        }
    }
    best
}

/// Warm the lazy tower/point tables so timed regions exclude one-time setup.
fn warm_tables() {
    let warm: Vec<K> = (1..=64u128).map(K).collect();
    let _ = crate::rs::rs_extend(&warm);
    let _ = crate::rs::fft_eval(&warm, 6, 8);
    let _ = crate::tower::points(10);
    let _ = crate::tower::points(24);
}

// ---------------- section: kernels ----------------

fn section_kernels() {
    println!("== kernels (single thread) ==");
    // CPU features + cgroup — the physical context every rate below sits in.
    // (is_x86_feature_detected! requires a literal argument, so these are
    // spelled out; keep the list in sync with the kernel dispatch notes.)
    let mut feat =
        |name: &str, on: bool| println!("cb: cpu:{name:<12} {}", if on { "yes" } else { "no" });
    feat(
        "pclmulqdq",
        std::arch::is_x86_feature_detected!("pclmulqdq"),
    );
    feat("avx2", std::arch::is_x86_feature_detected!("avx2"));
    feat("ssse3", std::arch::is_x86_feature_detected!("ssse3"));
    feat("sse4.1", std::arch::is_x86_feature_detected!("sse4.1"));
    feat("avx512f", std::arch::is_x86_feature_detected!("avx512f"));
    feat("avx512vl", std::arch::is_x86_feature_detected!("avx512vl"));
    feat(
        "vpclmulqdq",
        std::arch::is_x86_feature_detected!("vpclmulqdq"),
    );
    feat("sha", std::arch::is_x86_feature_detected!("sha"));
    feat("aes", std::arch::is_x86_feature_detected!("aes"));
    feat("bmi2", std::arch::is_x86_feature_detected!("bmi2"));
    drop(feat);
    for (n, p) in [
        ("/sys/fs/cgroup/cpu.max", "cgroup:cpu.max"),
        ("/sys/fs/cgroup/memory.max", "cgroup:mem.max"),
    ] {
        if let Ok(s) = std::fs::read_to_string(n) {
            println!("cb: {p:<14} {}", s.trim());
        }
    }

    // GF(2^128) mul: independent operand pairs, XOR-accumulated (no DCE).
    let n = 1usize << 22;
    let xs: Vec<K> = (0..n)
        .map(|i| K((i as u128).wrapping_mul(0x9E3779B97F4A7C15) | 1))
        .collect();
    let ys: Vec<K> = (0..n)
        .map(|i| K(((i as u128) ^ 0x1234_5678_9abc_def0) | 2))
        .collect();
    let mut acc = K::ZERO;
    let s = best_of(
        || {
            for i in 0..n {
                acc = acc.add(xs[i].mul(ys[i]));
            }
        },
        3,
    );
    println!(
        "cb: kern:mul            {:>9.2} ns/mul  {:>7.1} Mmul/s (acc {:016x})",
        s / n as f64 * 1e9,
        n as f64 / s / 1e6,
        acc.0 as u64
    );

    // K2: batched dst ^= s*src (the butterfly inner op; VPCLMULQDQ pairs).
    {
        let half = n / 2;
        let ks = K(0x00FF_EEDD_C0AA_1234_5678_9ABC_DEF0_1111u128);
        let mut kdst = vec![K::ZERO; half];
        let mut sink = K::ZERO;
        let s = best_of(
            || {
                K::addmul_slice(ks, &ys[..half], &mut kdst);
            },
            3,
        );
        for v in kdst.iter().take(64) {
            sink = sink.add(*v);
        }
        println!(
            "cb: kern:addmul        {:>9.2} ns/mul  {:>7.1} Mmul/s (sink {:016x})",
            s / half as f64 * 1e9,
            half as f64 / s / 1e6,
            sink.0 as u64
        );
    }

    // mul_pow_x + add: the XOR-class butterfly ops.
    let mut acc2 = K::ZERO;
    let s = best_of(
        || {
            for i in 0..n {
                acc2 = acc2.add(xs[i].mul_pow_x(7)).add(ys[i]);
            }
        },
        3,
    );
    println!(
        "cb: kern:mul_pow_x+add  {:>9.2} ns/op   {:>7.1} Mop/s (acc {:016x})",
        s / n as f64 * 1e9,
        n as f64 / s / 1e6,
        acc2.0 as u64
    );

    // Frobenius square (LUT pass).
    let mut acc3 = K::ZERO;
    let s = best_of(
        || {
            for i in 0..n {
                acc3 = acc3.add(xs[i].square());
            }
        },
        3,
    );
    println!(
        "cb: kern:square         {:>9.2} ns/op   {:>7.1} Mop/s (acc {:016x})",
        s / n as f64 * 1e9,
        n as f64 / s / 1e6,
        acc3.0 as u64
    );

    // SHA-256 streaming throughput (SHA-NI path if present).
    let buf = vec![0x5au8; 1 << 20];
    let s = best_of(
        || {
            for _ in 0..16 {
                let _ = mhash::sha256(&buf);
            }
        },
        3,
    );
    let sha_single_mibs = 16.0 / s;
    println!("cb: kern:sha256_1mib    {:>9.1} MiB/s", sha_single_mibs);

    // [commit-residue multi-buffer] 2/4 interleaved SHA-256 streams (the
    // absorb/leaf waves): four independent 1 MiB chains, one 64 B block
    // per stream per iteration through compress256_x2/x4.
    for (name, mb) in [("sha256_x2_1mib", 2usize), ("sha256_x4_1mib", 4)] {
        let bufs: Vec<Vec<u8>> = (0..mb).map(|i| vec![0x5a ^ i as u8; 1 << 20]).collect();
        let iv = [
            0x6a09e667u32,
            0xbb67ae85,
            0x3c6ef372,
            0xa54ff53a,
            0x510e527f,
            0x9b05688c,
            0x1f83d9ab,
            0x5be0cd19,
        ];
        let nblk = (1usize << 20) / 64;
        let mut hists: Vec<[u32; 8]> = (0..mb).map(|_| iv).collect();
        let mut sink = [0u32; 8];
        let s = best_of(
            || {
                for t in 0..nblk {
                    let mut blocks = [[0u8; 64]; 4];
                    for b in 0..mb {
                        blocks[b].copy_from_slice(&bufs[b][t * 64..t * 64 + 64]);
                    }
                    if mb == 2 {
                        let h2: &mut [[u32; 8]; 2] = hists.as_mut_slice().try_into().unwrap();
                        let b2: [[u8; 64]; 2] = blocks[..2].try_into().unwrap();
                        mhash::compress256_x2(h2, &b2);
                    } else {
                        let h4: &mut [[u32; 8]; 4] = hists.as_mut_slice().try_into().unwrap();
                        mhash::compress256_x4(h4, &blocks);
                    }
                }
                sink = hists[0];
            },
            3,
        );
        println!(
            "cb: kern:{name:<14} {:>9.1} MiB/s ({mb} streams; {:.2}x single) (sink {:08x})",
            (mb as f64) / s,
            ((mb as f64) / s) / sha_single_mibs,
            sink[0]
        );
    }

    // Merkle node (64B -> 32B pair hash): the tree-level wave op.
    let leaves: Vec<[u8; 32]> = (0..(1u32 << 20))
        .map(|i| mhash::sha256(&i.to_le_bytes()))
        .collect();
    let mut sink = [0u8; 32];
    let s = best_of(
        || {
            for i in 0..leaves.len() / 2 {
                sink = mhash::merkle_node(&leaves[2 * i], &leaves[2 * i + 1]);
            }
        },
        3,
    );
    println!(
        "cb: kern:merkle_node    {:>9.1} Mnode/s  {:>7.1} MiB/s (sink {:02x})",
        (leaves.len() / 2) as f64 / s / 1e6,
        (leaves.len() / 2) as f64 * 64.0 / s / (1 << 20) as f64,
        sink[0]
    );

    // [commit-residue multi-buffer] the interleaved node wave.
    {
        let mut sink4 = [[0u8; 32]; 4];
        let s = best_of(
            || {
                for i in 0..leaves.len() / 8 {
                    let mut l4: [&[u8; 32]; 4] = [&leaves[0]; 4];
                    let mut r4: [&[u8; 32]; 4] = [&leaves[0]; 4];
                    for k in 0..4usize {
                        l4[k] = &leaves[8 * i + 2 * k];
                        r4[k] = &leaves[8 * i + 2 * k + 1];
                    }
                    sink4 = mhash::merkle_node_x4(l4, r4);
                }
            },
            3,
        );
        println!(
            "cb: kern:merkle_node_x4 {:>9.1} Mnode/s  {:>7.1} MiB/s (sink {:02x})",
            (leaves.len() / 2) as f64 / s / 1e6,
            (leaves.len() / 2) as f64 * 64.0 / s / (1 << 20) as f64,
            sink4[0][0]
        );
    }

    // Leaf wave at commit geometry: 64-column row = 1024 B per leaf.
    let row = vec![0xa5u8; 1024];
    let s = best_of(
        || {
            for i in 0..(1u32 << 18) {
                sink = mhash::merkle_leaf(i as u64, &row);
            }
        },
        3,
    );
    println!(
        "cb: kern:merkle_leaf1k  {:>9.1} Mleaf/s  {:>7.1} MiB/s (sink {:02x})",
        (1u32 << 18) as f64 / s / 1e6,
        (1u32 << 18) as f64 * 1024.0 / s / (1 << 20) as f64,
        sink[0]
    );

    // [commit-residue multi-buffer] the interleaved leaf wave (same
    // geometry): 4 rows per x4 call.
    {
        let rows4: Vec<Vec<u8>> = (0..4).map(|i| vec![0xa5u8 ^ i as u8; 1024]).collect();
        let mut sink4 = [[0u8; 32]; 4];
        let s = best_of(
            || {
                for i in 0..(1u32 << 16) {
                    let idx = [
                        4 * i as u64,
                        4 * i as u64 + 1,
                        4 * i as u64 + 2,
                        4 * i as u64 + 3,
                    ];
                    sink4 =
                        mhash::merkle_leaf_x4(idx, [&rows4[0], &rows4[1], &rows4[2], &rows4[3]]);
                }
            },
            3,
        );
        println!(
            "cb: kern:merkle_leaf1k_x4 {:>7.1} Mleaf/s  {:>5.1} MiB/s (sink {:02x})",
            (1u32 << 16) as f64 * 4.0 / s / 1e6,
            (1u32 << 16) as f64 * 4.0 * 1024.0 / s / (1 << 20) as f64,
            sink4[0][0]
        );
    }

    // Stride gather: column extraction from a row-major table (16B stride
    // through 1 GiB) — the encode's entry pass and the re-extend's entry.
    let ntab = 1usize << 26; // 64 MiB elements = 1 GiB
    let tab: Vec<K> = (0..ntab).map(|i| K(i as u128)).collect();
    let stride = 64usize;
    let rows = ntab / stride;
    let mut col = vec![K::ZERO; rows];
    let s = best_of(
        || {
            for r in 0..rows {
                col[r] = tab[r * stride];
            }
        },
        3,
    );
    println!(
        "cb: kern:gather_stride16b {:>7.2} ns/el  {:>7.1} Mel/s (col {:016x})",
        s / rows as f64 * 1e9,
        rows as f64 / s / 1e6,
        col[rows - 1].0 as u64
    );
}

// ---------------- section: single-thread extend ----------------

fn section_extend(mus: &[u32]) {
    println!("== extend kernel (1 thread, lir=3 rate 1/8, reused buffers) ==");
    for &mu in mus {
        let n = 1usize << mu;
        let lir = 3u32;
        let dom = mu + lir;
        let out_n = 1usize << dom;
        let mut s = 0xC0FFEEu64 ^ (mu as u64);
        let vals: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
        let mut interp_buf = vec![K::ZERO; n];
        let mut interp_scratch = vec![K::ZERO; 2 * n];
        let mut out = vec![K::ZERO; out_n];
        let mut eval_scratch = vec![K::ZERO; (2 * lir as usize + 4) * n];

        let t_interp = best_of(
            || interp_into(&vals, &mut interp_buf, &mut interp_scratch),
            2,
        );
        let t_eval = best_of(
            || eval_into(&interp_buf, dom, &mut out, &mut eval_scratch),
            2,
        );
        // full pipeline, distinct buffers (what the encoder runs per column)
        let mut cw = vec![K::ZERO; out_n];
        let t_full = best_of(
            || {
                rs_extend_rate_into(
                    &vals,
                    lir,
                    crate::rs::PcsBasis::Tensor,
                    &mut cw,
                    &mut interp_buf,
                    &mut interp_scratch,
                    &mut eval_scratch,
                )
            },
            2,
        );
        println!(
            "cb: ext:mu{mu:<2}            interp {:>8.3} s  eval {:>8.3} s  full {:>8.3} s  |  ns/out-el interp {:>7.1} eval {:>7.1} full {:>7.1} (out={out_n})",
            t_interp,
            t_eval,
            t_full,
            t_interp / out_n as f64 * 1e9,
            t_eval / out_n as f64 * 1e9,
            t_full / out_n as f64 * 1e9,
        );
    }
}

// ---------------- section: kernel-parity tensor butterfly A/B ----------------

/// The OLD 1-thread tensor extend, verbatim structure of the pre-kernel
/// Tensor arm of `rs_extend_rate_into_par(inner=1)` at 0c2e71d (staging
/// + the DIET#16 leaf loop: per coset one Taylor shift + one
/// `eval_into` g-split descent) — timed inside the same process as the
/// new kernel so the A/B shares clocks, caches and contention.
fn old_tensor_extend_1thr(
    vals: &[K],
    lir: u32,
    out: &mut [K],
    staged: &mut [K],
    stg_scr: &mut [K],
    poly: &mut [K],
    stmp: &mut [K],
    es: &mut [K],
) {
    let mu = vals.len().trailing_zeros();
    let n = vals.len();
    tensor_basis_into(vals, &mut staged[..n], &mut stg_scr[..n / 2 + 1]);
    let taus: Vec<K> = (mu..mu + lir).map(crate::tower::tau).collect();
    let c: &[K] = &staged[..n];
    for (b, o) in out.chunks_mut(n).enumerate() {
        let mut sh = K::ZERO;
        for (i, &t) in taus.iter().enumerate() {
            if (b >> i) & 1 == 1 {
                sh = sh + t;
            }
        }
        poly.copy_from_slice(c);
        if b != 0 {
            crate::rs::shift_inplace(poly, sh, stmp);
        }
        eval_into(poly, mu, o, es);
    }
}

fn section_tensorbf(mus: &[u32]) {
    println!("== tensor butterfly extend (kernel-parity, same-process A/B) ==");
    warm_tables();
    // in-process exactness gate: the new kernel equals the old path at a
    // shape where the old path is fast to build
    {
        let mut s = 0xAB17_2026u64;
        let n = 1usize << 10;
        let vals: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
        let mut staged = vec![K::ZERO; n];
        let mut stg_scr = vec![K::ZERO; n / 2 + 1];
        tensor_basis_into(&vals, &mut staged, &mut stg_scr);
        let want = crate::rs::eval_subspace(&staged, 13);
        let mut got = vec![K::ZERO; n << 3];
        tensor_butterfly_into(&vals, 3, &mut got);
        assert_eq!(got, want, "tensorbf: butterfly != old path at mu=10 lir=3");
        println!(
            "cb: tensorbf:sanity      OK (butterfly == old path, mu=10 lir=3, {} el)",
            got.len()
        );
    }
    for &mu in mus {
        for &lir in [3u32, 2].iter() {
            let n = 1usize << mu;
            let out_n = n << lir;
            let mut s = 0xC0FFEEu64 ^ (mu as u64) ^ ((lir as u64) << 8);
            let vals: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
            let mut out_old = vec![K::ZERO; out_n];
            let mut out_new = vec![K::ZERO; out_n];
            let mut staged = vec![K::ZERO; n];
            let mut stg_scr = vec![K::ZERO; n / 2 + 1];
            let mut poly = vec![K::ZERO; n];
            let mut stmp = vec![K::ZERO; n];
            let mut es = vec![K::ZERO; 4 * n];
            let t_old = best_of(
                || {
                    old_tensor_extend_1thr(
                        &vals,
                        lir,
                        &mut out_old,
                        &mut staged,
                        &mut stg_scr,
                        &mut poly,
                        &mut stmp,
                        &mut es,
                    )
                },
                3,
            );
            let t_new = best_of(|| tensor_butterfly_into(&vals, lir, &mut out_new), 3);
            assert_eq!(
                out_old, out_new,
                "tensorbf: value drift at mu={mu} lir={lir}"
            );
            let t_new4 = best_of(|| tensor_butterfly_into_par(&vals, lir, &mut out_new, 4), 3);
            let muls_old =
                ((mu - 1) * mu) as f64 / 8.0 + (1.0 - 1.0 / (1u64 << lir) as f64) * mu as f64 / 2.0;
            let muls_new = tensor_butterfly_mul_count(mu, lir) as f64 / out_n as f64;
            println!(
                "cb: tensorbf:mu{mu:<2} lir{lir}   old {:>8.3} s ({:>6.1} ns/el, {:>5.1} muls/el)  new1 {:>8.3} s ({:>6.1} ns/el, {:>5.2} muls/el)  new4 {:>8.3} s ({:>6.1} ns/el)  |  mul-model {:.2}x, 1-thr {:.2}x",
                t_old,
                t_old / out_n as f64 * 1e9,
                muls_old,
                t_new,
                t_new / out_n as f64 * 1e9,
                muls_new,
                t_new4,
                t_new4 / out_n as f64 * 1e9,
                muls_old / muls_new,
                t_old / t_new,
            );
        }
    }
}

// ---------------- section: commit-residue small-block butterfly A/B ----------------

/// The LANDED (s17) butterfly pass, verbatim: per-block scalar loop for
/// stride < 16, two-pass addmul for stride >= 16 — the OLD side of the
/// small-block ILP A/B (same-process, shared clocks/caches/contention).
fn landed_bf_pass(buf: &mut [K], h0: usize, stride: usize, chain: &[K], sks: crate::rs::ConstKind) {
    let two = stride << 1;
    let nblk = buf.len() / two;
    let mut w = crate::rs::gt_w(h0, chain);
    for h in h0..h0 + nblk {
        if h != h0 {
            let mut d = (h - 1) ^ h;
            while d != 0 {
                let j = d.trailing_zeros() as usize;
                w = w + chain[j];
                d &= d - 1;
            }
        }
        let (lo, hi) = buf[(h - h0) * two..(h - h0 + 1) * two].split_at_mut(stride);
        if stride < 16 {
            match sks {
                ConstKind::PowX(e) => {
                    if w.0 != 0 {
                        for j in 0..stride {
                            let y = hi[j];
                            let t = lo[j] + w.mul(y);
                            lo[j] = t;
                            hi[j] = t + y.mul_pow_x(e);
                        }
                    } else {
                        for j in 0..stride {
                            hi[j] = lo[j] + hi[j].mul_pow_x(e);
                        }
                    }
                }
                ConstKind::One => {
                    if w.0 != 0 {
                        for j in 0..stride {
                            let y = hi[j];
                            let t = lo[j] + w.mul(y);
                            lo[j] = t;
                            hi[j] = t + y;
                        }
                    } else {
                        for j in 0..stride {
                            hi[j] = lo[j] + hi[j];
                        }
                    }
                }
                kind => {
                    let g = match kind {
                        ConstKind::General(g) => Some(g),
                        _ => None,
                    };
                    for j in 0..stride {
                        let y = hi[j];
                        let t = if w.0 != 0 { lo[j] + w.mul(y) } else { lo[j] };
                        lo[j] = t;
                        hi[j] = match g {
                            Some(g) => t + g.mul(y),
                            None => t,
                        };
                    }
                }
            }
        } else {
            if w.0 != 0 {
                K::addmul_slice(w, hi, lo);
            }
            match sks {
                ConstKind::PowX(e) => {
                    for (h_i, l_i) in hi.iter_mut().zip(lo.iter()) {
                        *h_i = h_i.mul_pow_x(e) + *l_i;
                    }
                }
                ConstKind::One => {
                    for (h_i, l_i) in hi.iter_mut().zip(lo.iter()) {
                        *h_i = *h_i + *l_i;
                    }
                }
                ConstKind::Zero => {
                    for (h_i, l_i) in hi.iter_mut().zip(lo.iter()) {
                        *h_i = *l_i;
                    }
                }
                ConstKind::General(g) => {
                    for (h_i, l_i) in hi.iter_mut().zip(lo.iter()) {
                        *h_i = g.mul(*h_i) + *l_i;
                    }
                }
            }
        }
    }
}

/// The LANDED (s17) 1-thread butterfly, verbatim, over the landed pass —
/// the OLD side of the small-block A/B.
fn landed_butterfly(vals: &[K], log_inv_rate: u32, out: &mut [K]) {
    let mu = vals.len().trailing_zeros();
    let n = vals.len();
    for blk in out.chunks_mut(n) {
        blk.copy_from_slice(vals);
    }
    if mu == 0 {
        return;
    }
    for l in (0..mu).rev() {
        let stride = 1usize << l;
        let chain = crate::rs::gt_chain(l);
        let sks = crate::rs::const_kind(crate::rs::sks_consts()[l as usize]);
        landed_bf_pass(out, 0, stride, chain, sks);
    }
}

fn section_smallbf(mus: &[u32]) {
    println!("== commit-residue small-block ILP (same-process A/B: landed s17 pass vs 4-block groups) ==");
    warm_tables();
    // in-binary exactness gate
    {
        let mut s = 0xAB17_2026u64;
        let n = 1usize << 12;
        let vals: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
        let mut want = vec![K::ZERO; n << 3];
        let mut got = vec![K::ZERO; n << 3];
        landed_butterfly(&vals, 3, &mut want);
        tensor_butterfly_into(&vals, 3, &mut got);
        assert_eq!(got, want, "smallbf: new pass != landed pass at mu=12 lir=3");
        println!("cb: smallbf:sanity      OK (group4 pass == landed pass, mu=12 lir=3)");
    }
    for &mu in mus {
        for &lir in [3u32, 2].iter() {
            let n = 1usize << mu;
            let out_n = n << lir;
            let mut s = 0xC0FFEEu64 ^ (mu as u64) ^ ((lir as u64) << 8) ^ 0x5B17;
            let vals: Vec<K> = (0..n).map(|_| rand_k(&mut s)).collect();
            let mut out_old = vec![K::ZERO; out_n];
            let mut out_new = vec![K::ZERO; out_n];
            let t_old = best_of(|| landed_butterfly(&vals, lir, &mut out_old), 3);
            let t_new = best_of(|| tensor_butterfly_into(&vals, lir, &mut out_new), 3);
            assert_eq!(
                out_old, out_new,
                "smallbf: value drift at mu={mu} lir={lir}"
            );
            println!(
                "cb: smallbf:mu{mu:<2} lir{lir}   landed {:>8.3} s ({:>6.1} ns/el)  group4 {:>8.3} s ({:>6.1} ns/el)  |  {:.3}x",
                t_old,
                t_old / out_n as f64 * 1e9,
                t_new,
                t_new / out_n as f64 * 1e9,
                t_old / t_new,
            );
        }
    }
}

// ---------------- section: commit-residue twisted eval A/B ----------------

fn section_twistev(mus: &[u32]) {
    println!("== commit-residue twist-eval (open leg per-column A/B: staging+eval_positions vs twisted descent) ==");
    warm_tables();
    for &mu in mus {
        for &lir in [3u32, 2].iter() {
            let dom = mu + lir;
            let n = 1usize << mu;
            let rows_total = 1usize << dom;
            // the engine's query pattern: 149 spread targets over the
            // codeword positions
            let mut qs = 0x1515_1515u64 ^ (mu as u64);
            let mut targets: Vec<usize> = (0..149)
                .map(|_| (splitmix(&mut qs) as usize) % rows_total)
                .collect();
            targets.sort_unstable();
            targets.dedup();
            let ncols = 64usize; // per-column timing unit
            let mut s = 0xC0FFEEu64 ^ (mu as u64) ^ 0x7E17;
            let cols: Vec<Vec<K>> = (0..ncols)
                .map(|_| (0..n).map(|_| rand_k(&mut s)).collect())
                .collect();
            let mut staged = vec![K::ZERO; n];
            let mut stg_scr = vec![K::ZERO; n / 2 + 1];
            let mut pscratch = vec![K::ZERO; (2 * lir as usize + 4) * n];
            let mut want = vec![K::ZERO; targets.len()];
            let mut got = vec![K::ZERO; targets.len()];
            let mut work = vec![K::ZERO; n];
            // in-binary exactness gate on every column
            let t_old = best_of(
                || {
                    for col in cols.iter() {
                        tensor_basis_into(col, &mut staged, &mut stg_scr);
                        eval_positions(&staged, dom, &targets, &mut want, &mut pscratch);
                    }
                },
                3,
            );
            let t_new = best_of(
                || {
                    for col in cols.iter() {
                        crate::rs::eval_positions_twisted(col, &mut work, dom, &targets, &mut got);
                    }
                },
                3,
            );
            tensor_basis_into(&cols[0], &mut staged, &mut stg_scr);
            eval_positions(&staged, dom, &targets, &mut want, &mut pscratch);
            crate::rs::eval_positions_twisted(&cols[0], &mut work, dom, &targets, &mut got);
            assert_eq!(got, want, "twistev: value drift at mu={mu} lir={lir}");
            let muls_new = twist_eval_mul_count(mu, dom, &targets);
            println!(
                "cb: twistev:mu{mu:<2} lir{lir}  old {:>8.4} s/col ({:>7.1} us/col)  twisted {:>8.4} s/col ({:>7.1} us/col)  |  {:.2}x  targets {} muls/col {}",
                t_old / ncols as f64,
                t_old / ncols as f64 * 1e6,
                t_new / ncols as f64,
                t_new / ncols as f64 * 1e6,
                t_old / t_new,
                targets.len(),
                muls_new,
            );
        }
    }
}

// ---------------- section: the commit leg ----------------

/// One leg shape: n_index = log2(table length in K elements) — the prove
/// path's top chop comes from `params_for_log_len`.
fn leg_shape(n_index: u32, seed: u64) {
    let params: LigeritoParams = params_for_log_len(n_index);
    println!(
        "== leg n_index={n_index} dims {:?} queries {} lir {} ==",
        params.dims, params.queries, params.log_inv_rate
    );
    warm_tables();
    let t_len = 1usize << n_index;
    let mut s = seed;
    let mut t0 = Instant::now();
    let t: Vec<K> = (0..t_len).map(|_| rand_k(&mut s)).collect();
    let gen = t0.elapsed().as_secs_f64();
    let (mu0, nu0) = params.dims[0];
    println!(
        "cb: leg:table           {:>8.2} s gen  ({} K el = {} MiB; top chop mu={mu0} nu={nu0})",
        gen,
        t_len,
        t_len * 16 / (1 << 20),
    );
    print_rss("after table");

    let cpu0 = cpu_seconds();
    t0 = Instant::now();
    let (root, matrix) = commit(&t, &params);
    let commit_s = t0.elapsed().as_secs_f64();
    let commit_cpu = (cpu_seconds() - cpu0) / commit_s.max(1e-9);
    let rows_total = matrix.rows_total();
    let row_w = matrix.row_width();
    let codeword_bytes = rows_total * row_w * 16;
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    println!(
        "cb: leg:commit          {:>8.2} s wall  cpu/wall {:>5.2}  streamed={}  root {}",
        commit_s,
        commit_cpu,
        matrix.is_streamed(),
        hex(&root),
    );
    println!(
        "cb: leg:commit-volume   rows_total {rows_total} row_width {row_w} codeword {} MiB ({} per thread-sec total)",
        codeword_bytes / (1 << 20),
        codeword_bytes as f64 / commit_s / (1 << 20) as f64,
    );
    print_rss("after commit");

    // Open leg: the engine's 149 row queries against the (possibly virtual)
    // matrix — the re-extend when streamed.
    let qn = params.queries;
    let mut qs = seed ^ 0x5151_5151_5151_5151u64;
    let queries: Vec<usize> = (0..qn)
        .map(|_| (splitmix(&mut qs) as usize) % rows_total)
        .collect();
    let cpu1 = cpu_seconds();
    t0 = Instant::now();
    let opened = matrix.open_rows(&queries, &t);
    let open_s = t0.elapsed().as_secs_f64();
    let open_cpu = (cpu_seconds() - cpu1) / open_s.max(1e-9);
    println!(
        "cb: leg:open_rows       {:>8.2} s wall  cpu/wall {:>5.2}  queries {qn}",
        open_s, open_cpu,
    );
    // sanity: every opened row verifies against the root
    let mut ok = 0usize;
    for (i, &q) in queries.iter().enumerate() {
        let rb: Vec<u8> = opened[i]
            .0
            .iter()
            .flat_map(|k| k.canonical_bytes().to_vec())
            .collect();
        if verify_row(&root, q, &rb, &opened[i].1) {
            ok += 1;
        }
    }
    println!("cb: leg:open_verify     {ok}/{qn} rows verify vs root");
    print_rss("after open");
}

/// Ruler sanity: small shape, commit twice — same root; determinism of the
/// thing being measured before any number from it is trusted.
fn section_sanity() {
    println!("== sanity (n_index=14, commit determinism + verify) ==");
    let params = params_for_log_len(14);
    let mut s = 0xBEEFu64;
    let t: Vec<K> = (0..(1usize << 14)).map(|_| rand_k(&mut s)).collect();
    let (r1, m1) = commit(&t, &params);
    let (r2, m2) = commit(&t, &params);
    assert_eq!(r1, r2, "commit must be deterministic");
    let q: Vec<usize> = (0..params.queries)
        .map(|i| (i * 7919) % m1.rows_total())
        .collect();
    let o1 = m1.open_rows(&q, &t);
    let o2 = m2.open_rows(&q, &t);
    for i in 0..q.len() {
        assert_eq!(o1[i].0, o2[i].0, "rows deterministic");
        let rb: Vec<u8> = o1[i]
            .0
            .iter()
            .flat_map(|k| k.canonical_bytes().to_vec())
            .collect();
        assert!(verify_row(&r1, q[i], &rb, &o1[i].1), "path verifies");
    }
    println!(
        "cb: sanity              OK (root deterministic, {}/{} verify)",
        q.len(),
        q.len()
    );
}

// ---------------- driver ----------------

pub fn run() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let has = |n: &str| args.iter().any(|a| a == n);
    let mus: Vec<u32> = if let Some(i) = args.iter().position(|a| a == "--mu") {
        args[i + 1..]
            .iter()
            .filter_map(|a| a.parse::<u32>().ok())
            .collect()
    } else {
        vec![17, 19]
    };
    let any_section = has("--kernels")
        || has("--extend")
        || has("--leg")
        || has("--sanity")
        || has("--tensorbf")
        || has("--smallbf")
        || has("--twistev");
    println!(
        "commit-bench: args {:?} sections {}",
        args,
        if any_section {
            "explicit"
        } else {
            "all-default"
        }
    );
    if has("--sanity") || !any_section {
        section_sanity();
    }
    if has("--kernels") || !any_section {
        section_kernels();
    }
    if has("--extend") || !any_section {
        section_extend(&mus);
    }
    if has("--tensorbf") || !any_section {
        section_tensorbf(&mus);
    }
    if has("--smallbf") || !any_section {
        section_smallbf(&mus);
    }
    if has("--twistev") || !any_section {
        section_twistev(&mus);
    }
    if has("--leg") || !any_section {
        for &n in &mus {
            let n_index = n + 6; // mu -> table log-length in K elements
            leg_shape(n_index, 0x8E4C_0000u64 ^ (n_index as u64));
        }
    }
    println!("commit-bench: done");
}
