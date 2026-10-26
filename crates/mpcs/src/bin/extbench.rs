//! extbench — microbenchmark of the RS-extend leg the prover pays twice per
//! proof (streaming commit encode + virtual_rows re-extend), with the
//! machine ceilings (memcpy stream, scalar K::mul) and CPU-feature /
//! carry-less-throughput probes that decide the rs-extend-simd-throughput
//! ledger row: compute-bound (SIMD kernel proceeds) vs memory-bound (path
//! ends as tried-negative). Run with --release; args: <mu> <nu> <lir>
//! (default 18 6 3 — the 2^20 true-trace prove's top-level extend shape).

use mpcs::bench::ext_bench;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let parse = |i: usize, d: u32| -> u32 {
        args.get(i)
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(d)
    };
    let mu = parse(1, 18);
    let nu = parse(2, 6);
    let lir = parse(3, 3);
    report_host();
    simd_probe();
    let s = ext_bench(mu, nu, lir);
    println!(
        "extbench-summary mu={} nu={} lir={} seq_col_s={:.4} seq_write_gib_s={:.2} encode_wall_s={:.2} memcpy_st={:.2} memcpy_mt={:.2} mul_ns={:.2} write_frac={:.3}",
        s.mu, s.nu, s.lir, s.seq_col_s, s.seq_write_gib_s, s.encode_wall_s,
        s.memcpy_st_gib_s, s.memcpy_mt_gib_s, s.mul_ns, s.write_fraction_of_ceiling
    );
}

fn report_host() {
    let cpuinfo = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let model = cpuinfo
        .lines()
        .find(|l| l.starts_with("model name"))
        .and_then(|l| l.split(':').nth(1).map(|s| s.trim().to_string()))
        .unwrap_or_else(|| "unknown".into());
    let mhz = cpuinfo
        .lines()
        .find(|l| l.starts_with("cpu MHz"))
        .and_then(|l| l.split(':').nth(1).map(|s| s.trim().to_string()))
        .unwrap_or_else(|| "unknown".into());
    let quota = std::fs::read_to_string("/sys/fs/cgroup/cpu.max")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "n/a".into());
    println!(
        "host: {} @ {} MHz | cgroup cpu.max = {} | nproc = {}",
        model,
        mhz,
        quota,
        std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(0)
    );
}

/// CPU feature report plus raw carry-less-multiply throughput probes
/// (scalar PCLMULQDQ vs 512-bit VPCLMULQDQ), predicting the ceiling a
/// column-blocked butterfly kernel can reach on this host.
#[allow(unused)]
fn simd_probe() {
    #[cfg(target_arch = "x86_64")]
    {
        let feats: Vec<(&str, bool)> = vec![
            ("pclmulqdq", std::arch::is_x86_feature_detected!("pclmulqdq")),
            ("sse4.1", std::arch::is_x86_feature_detected!("sse4.1")),
            ("avx2", std::arch::is_x86_feature_detected!("avx2")),
            ("vaes", std::arch::is_x86_feature_detected!("vaes")),
            ("avx512f", std::arch::is_x86_feature_detected!("avx512f")),
            ("avx512vl", std::arch::is_x86_feature_detected!("avx512vl")),
            ("avx512dq", std::arch::is_x86_feature_detected!("avx512dq")),
            ("vpclmulqdq", std::arch::is_x86_feature_detected!("vpclmulqdq")),
            ("gfni", std::arch::is_x86_feature_detected!("gfni")),
            ("sha", std::arch::is_x86_feature_detected!("sha")),
        ];
        let have: Vec<String> = feats
            .iter()
            .filter(|(_, ok)| *ok)
            .map(|(n, _)| n.to_string())
            .collect();
        println!("features: {}", have.join(" "));

        let iters = 1usize << 24;

        #[target_feature(enable = "pclmulqdq")]
        unsafe fn clmul_scalar_chain(iters: usize) -> u64 {
            use std::arch::x86_64::*;
            let a = _mm_set_epi64x(
                0x0123_4567_89ab_cdefi64,
                0xfedc_ba98_7654_3210u64 as i64,
            );
            let mut b = _mm_set_epi64x(
                0x1357_9bdf_2468_ace0i64,
                0x0864_2eca_fdbe_9753i64,
            );
            let mut acc = _mm_setzero_si128();
            for _ in 0..iters {
                let p = _mm_clmulepi64_si128(a, b, 0x00);
                acc = _mm_xor_si128(acc, p);
                b = _mm_xor_si128(b, acc);
            }
            (_mm_extract_epi64(acc, 0) as u64) ^ (_mm_extract_epi64(acc, 1) as u64)
        }

        #[target_feature(enable = "avx512f", enable = "vpclmulqdq")]
        unsafe fn clmul_zmm_chain(iters: usize) -> u64 {
            use std::arch::x86_64::*;
            let a = _mm512_set1_epi64(0x0123_4567_89ab_cdefi64);
            let mut b = _mm512_set1_epi64(0x1357_9bdf_2468_ace0i64);
            let mut acc = _mm512_setzero_si512();
            for _ in 0..iters {
                let p = _mm512_clmulepi64_epi128(a, b, 0x00);
                acc = _mm512_xor_si512(acc, p);
                b = _mm512_xor_si512(b, acc);
            }
            let mut tmp = [0i64; 8];
            _mm512_storeu_si512(tmp.as_mut_ptr() as *mut _, acc);
            tmp.iter().fold(0u64, |x, &v| x ^ (v as u64))
        }

        if std::arch::is_x86_feature_detected!("pclmulqdq") {
            let t0 = std::time::Instant::now();
            let acc = unsafe { clmul_scalar_chain(iters) };
            let dt = t0.elapsed().as_secs_f64();
            std::hint::black_box(acc);
            println!(
                "clmul scalar: {:.3} ns per 64x64 ({:.1} M/s)",
                dt / iters as f64 * 1e9,
                iters as f64 / dt / 1e6
            );
        }
        if std::arch::is_x86_feature_detected!("vpclmulqdq")
            && std::arch::is_x86_feature_detected!("avx512f")
        {
            let t0 = std::time::Instant::now();
            let acc = unsafe { clmul_zmm_chain(iters) };
            let dt = t0.elapsed().as_secs_f64();
            std::hint::black_box(acc);
            println!(
                "clmul zmm (4 lanes/inst): {:.3} ns per 64x64 ({:.1} M/s)",
                dt / (iters as f64 * 4.0) * 1e9,
                iters as f64 * 4.0 / dt / 1e6
            );
        }
    }
}
