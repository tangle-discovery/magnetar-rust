//! Independent source/work-unit census. This example changes no prover code.
//! Run: sumcheck_census ELF SEED CYCLES [--prove] [--calibrate]
//! Work formulas cover the lazy OUTER INSTANCE phase only; memory traffic is
//! logical loads/stores, never hardware DRAM traffic. Zero challenge weights
//! can skip rows: counts assume nonzero eq weights and are labeled as such.
use mfield::{tower256::F256, K};
use std::{
    alloc::{GlobalAlloc, Layout as AllocLayout, System},
    collections::{BTreeMap, BTreeSet},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::Instant,
};

// Optional, trace-builder-scoped counts of Rust allocation requests. This
// records requested sizes, not allocator traffic, RSS or libc-internal work.
// The product binaries and all shared crates retain their original allocator.
struct TraceAllocMeter;
static METER_ON: AtomicBool = AtomicBool::new(false);
static ALLOCS: AtomicU64 = AtomicU64::new(0);
static ALLOC_BYTES: AtomicU64 = AtomicU64::new(0);
static ZEROED: AtomicU64 = AtomicU64::new(0);
static REALLOCS: AtomicU64 = AtomicU64::new(0);
static REALLOC_BYTES: AtomicU64 = AtomicU64::new(0);
static DEALLOCS: AtomicU64 = AtomicU64::new(0);
static DEALLOC_BYTES: AtomicU64 = AtomicU64::new(0);
unsafe impl GlobalAlloc for TraceAllocMeter {
    unsafe fn alloc(&self, layout: AllocLayout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() && METER_ON.load(Ordering::Relaxed) {
            ALLOCS.fetch_add(1, Ordering::Relaxed);
            ALLOC_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        }
        p
    }
    unsafe fn alloc_zeroed(&self, layout: AllocLayout) -> *mut u8 {
        let p = unsafe { System.alloc_zeroed(layout) };
        if !p.is_null() && METER_ON.load(Ordering::Relaxed) {
            ALLOCS.fetch_add(1, Ordering::Relaxed);
            ZEROED.fetch_add(1, Ordering::Relaxed);
            ALLOC_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: AllocLayout) {
        if METER_ON.load(Ordering::Relaxed) {
            DEALLOCS.fetch_add(1, Ordering::Relaxed);
            DEALLOC_BYTES.fetch_add(layout.size() as u64, Ordering::Relaxed);
        }
        unsafe { System.dealloc(p, layout) };
    }
    unsafe fn realloc(&self, p: *mut u8, layout: AllocLayout, n: usize) -> *mut u8 {
        let out = unsafe { System.realloc(p, layout, n) };
        if !out.is_null() && METER_ON.load(Ordering::Relaxed) {
            REALLOCS.fetch_add(1, Ordering::Relaxed);
            REALLOC_BYTES.fetch_add(n as u64, Ordering::Relaxed);
        }
        out
    }
}
#[global_allocator]
static ALLOCATOR: TraceAllocMeter = TraceAllocMeter;

struct ObservedTranscript {
    inner: mhash::transcript::Transcript,
    rinst_count: usize,
    rinst_nonzero_nonone: bool,
}
impl mspartan::ChallengeSource for ObservedTranscript {
    fn challenge_field(&mut self, dom: u32) -> K {
        self.inner.challenge_field(dom)
    }
    fn challenge_field256(&mut self, dom: u32) -> F256 {
        let c = self.inner.challenge_field256(dom);
        if dom == mhash::dom::VS_RINST {
            self.rinst_count += 1;
            self.rinst_nonzero_nonone &= c != F256::ZERO && c != F256::ONE;
        }
        c
    }
}

fn resources(label: &str, start: Instant, old_cpu: f64) {
    let (cpu, hwm) = usage();
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let rss: u64 = status
        .lines()
        .find(|s| s.starts_with("VmRSS:"))
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    println!("{{\"kind\":\"resources\",\"stage\":\"{label}\",\"wall_s\":{:.9},\"process_cpu_s\":{:.9},\"live_rss_kib_at_end\":{rss},\"process_hwm_kib\":{hwm}}}", start.elapsed().as_secs_f64(), cpu-old_cpu);
}
fn usage() -> (f64, i64) {
    let mut ru = std::mem::MaybeUninit::<libc::rusage>::uninit();
    unsafe {
        assert_eq!(libc::getrusage(libc::RUSAGE_SELF, ru.as_mut_ptr()), 0);
        let ru = ru.assume_init();
        (
            ru.ru_utime.tv_sec as f64
                + ru.ru_utime.tv_usec as f64 / 1e6
                + ru.ru_stime.tv_sec as f64
                + ru.ru_stime.tv_usec as f64 / 1e6,
            ru.ru_maxrss,
        )
    }
}
fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 {
        return Err("usage: sumcheck_census ELF SEED CYCLES [--prove] [--calibrate]".into());
    }
    unsafe {
        libc::mallopt(libc::M_MMAP_THRESHOLD, 1024 * 1024);
    }
    let bytes = std::fs::read(&args[1]).map_err(|e| e.to_string())?;
    let seed: [u8; 32] = std::fs::read(&args[2])
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|_| "seed must be exactly 32 bytes")?;
    let budget: u64 = args[3].parse().map_err(|_| "invalid cycles")?;
    let prog = mvm::elf::load(&bytes).map_err(|e| e.to_string())?;
    let exp = mvm::virt::expand(&prog).map_err(|e| e.to_string())?;
    println!("{{\"kind\":\"identity\",\"elf_sha256\":\"{}\",\"seed_sha256\":\"{}\",\"requested_cycles\":{budget},\"engine_threads\":{},\"sizeof_step_record\":{},\"sizeof_k\":{},\"sizeof_f256\":{},\"sizeof_sparse_entry\":{}}}",
        mprove::audit::hex(&mhash::sha2::sha256(&bytes)), mprove::audit::hex(&mhash::sha2::sha256(&seed)),
        mspartan::engine_threads(), std::mem::size_of::<mvm::micro::StepRecord>(), std::mem::size_of::<K>(), std::mem::size_of::<F256>(), std::mem::size_of::<(u32,u32,K)>());
    let t = Instant::now();
    let cpu = usage().0;
    let architectural =
        mvm::interp::run(&prog, seed, budget).map_err(|e| format!("interp: {e:?}"))?;
    if !matches!(architectural, mvm::interp::RunEnd::Halted { .. }) {
        return Err("guest does not halt within requested architectural budget".into());
    }
    resources("architectural_interp", t, cpu);
    let t = Instant::now();
    let cpu = usage().0;
    let (records, output) = mprove::protocol3::run_guest_with_end(&prog, &exp, seed, budget)?;
    resources("run_guest_with_end", t, cpu);
    assert_eq!(output, architectural.output());
    let first_halt = records
        .iter()
        .position(|r| r.halted)
        .ok_or("no halt record")?;
    assert_eq!(records[first_halt].retired as u64, architectural.cycles());
    println!("{{\"kind\":\"trace\",\"architectural_retired\":{},\"virtual_nonhalt_rows\":{first_halt},\"first_halt_row\":{first_halt},\"padded_t\":{},\"records_capacity\":{},\"output_hex\":\"{}\"}}",architectural.cycles(),records.len(),records.capacity(),mprove::audit::hex(&output));
    let t = Instant::now();
    let cpu = usage().0;
    let count_allocations = args.iter().any(|s| s == "--count-trace-allocations");
    METER_ON.store(count_allocations, Ordering::Relaxed);
    let ds_result = mprove::protocol3::build_dual_with_records(&exp, &records, seed, 30);
    METER_ON.store(false, Ordering::Relaxed);
    let mut ds = ds_result?;
    resources("build_dual_with_records", t, cpu);
    if count_allocations {
        println!("{{\"kind\":\"trace_rust_allocation_requests\",\"scope\":\"build_dual_with_records\",\"alloc_calls\":{},\"alloc_zeroed_calls_subset\":{},\"alloc_requested_bytes\":{},\"realloc_calls\":{},\"realloc_new_requested_bytes\":{},\"dealloc_calls\":{},\"dealloc_requested_bytes\":{}}}",ALLOCS.load(Ordering::Relaxed),ZEROED.load(Ordering::Relaxed),ALLOC_BYTES.load(Ordering::Relaxed),REALLOCS.load(Ordering::Relaxed),REALLOC_BYTES.load(Ordering::Relaxed),DEALLOCS.load(Ordering::Relaxed),DEALLOC_BYTES.load(Ordering::Relaxed));
    }
    let s1rows = ds.s1.mats.rows.len();
    let s2rows = ds.s2.mats.rows.len();
    let a_rom = ds.layout.a_rom;
    let log_t = ds.log_t;
    let (words, rw, q, wv) = std::mem::take(&mut ds.w_bits).into_parts();
    let t = Instant::now();
    let cpu = usage().0;
    let ones: u64 = words.iter().map(|w| w.count_ones() as u64).sum();
    let nzwords = words.iter().filter(|&&w| w != 0).count();
    // Count distinct used columns independently of sparse-matrix support.
    let mut column_union = vec![0u128; rw];
    let mut column_ones = vec![0u64; wv];
    for row in words.chunks_exact(rw) {
        for (wi, (acc, w)) in column_union.iter_mut().zip(row).enumerate() {
            *acc |= *w;
            let mut bits = *w;
            while bits != 0 {
                column_ones[wi * 128 + bits.trailing_zeros() as usize] += 1;
                bits &= bits - 1;
            }
        }
    }
    let active_cols: u64 = column_union.iter().map(|w| w.count_ones() as u64).sum();
    resources("census_scan", t, cpu);
    println!("{{\"kind\":\"storage\",\"q\":{q},\"log_q\":{log_t},\"w_vars\":{wv},\"row_words\":{rw},\"w_packed_bytes\":{},\"w_set_bits\":{ones},\"w_nonzero_words\":{nzwords},\"w_columns_ever_one\":{active_cols},\"records_len_bytes\":{},\"records_capacity_bytes\":{},\"discarded_trace_aux_bytes\":{},\"s1_rows\":{s1rows},\"s2_rows\":{s2rows}}}",words.len()*16,records.len()*std::mem::size_of_val(&records[0]),records.capacity()*std::mem::size_of_val(&records[0]),q*286);
    let t = Instant::now();
    let cpu = usage().0;
    let (dual, seg, wvars) = mprove::protocol3::build_dual_relation(a_rom, log_t)?;
    assert_eq!(wvars as usize, wv);
    for (name, base) in [("bin", &dual.bin.base), ("fld", &dual.fld.base)] {
        let mats = [&base.a, &base.b, &base.c];
        let mut union = BTreeSet::new();
        let bools: Vec<_> = mats
            .iter()
            .map(|m| m.entries.iter().all(|e| e.2 .0 & !1 == 0))
            .collect();
        let mut mul_nnz = 0u64;
        let mut nnz = 0u64;
        let mut raw_selected = 0u64;
        for (i, mat) in mats.iter().enumerate() {
            for (r, _, _) in &mat.entries {
                union.insert(*r);
            }
            nnz += mat.nnz() as u64;
            if !bools[i] {
                mul_nnz += mat.nnz() as u64;
            }
            for &(_, c, _) in &mat.entries {
                raw_selected += if c % 2 == 0 {
                    column_ones[c as usize / 2]
                } else {
                    let k = c as usize / 2;
                    let bit = if k == 0 {
                        1
                    } else if k <= 256 {
                        (seed[(k - 1) / 8] >> ((k - 1) % 8)) & 1
                    } else {
                        0
                    };
                    q as u64 * bit as u64
                };
            }
        }
        let mut row_forms: Vec<Vec<Vec<(u32, u128)>>> =
            (0..3).map(|_| vec![Vec::new(); base.m()]).collect();
        for (k, mat) in mats.iter().enumerate() {
            for &(r, c, v) in &mat.entries {
                row_forms[k][r as usize].push((c, v.0));
            }
        }
        let mut classes: BTreeMap<&str, u64> = BTreeMap::new();
        for &r in &union {
            let a = &row_forms[0][r as usize];
            let b = &row_forms[1][r as usize];
            let class = if a.is_empty() || b.is_empty() {
                "zero_product"
            } else if a.iter().all(|(c, _)| c % 2 == 1) || b.iter().all(|(c, _)| c % 2 == 1) {
                "instance_constant_operand"
            } else {
                let mut diff: BTreeMap<u32, u128> = BTreeMap::new();
                for &(c, v) in a.iter().chain(b) {
                    *diff.entry(c).or_default() ^= v;
                }
                if diff.iter().all(|(c, v)| *v == 0 || c % 2 == 1) {
                    "same_linear_form_plus_public_constant"
                } else {
                    "general_product"
                }
            };
            *classes.entry(class).or_default() += 1;
        }
        println!(
            "{{\"kind\":\"row_classes\",\"rel\":\"{name}\",\"classes\":{{{}}}}}",
            classes
                .iter()
                .map(|(k, v)| format!("\"{k}\":{v}"))
                .collect::<Vec<_>>()
                .join(",")
        );
        println!("{{\"kind\":\"matrix\",\"rel\":\"{name}\",\"a_rom\":{a_rom},\"m\":{},\"nnz_a\":{},\"nnz_b\":{},\"nnz_c\":{},\"union_rows\":{},\"bool_mats\":{:?},\"nonbool_matrix_nnz\":{mul_nnz}}}",base.m(),base.a.nnz(),base.b.nnz(),base.c.nnz(),union.len(),bools);
        for level in 0..log_t {
            let blocks = (q as u64) >> level;
            let pairs = blocks / 2;
            let general = !bools.iter().all(|&b| b);
            let k_muls = if level == 0 {
                if general {
                    9 * pairs * union.len() as u64
                } else {
                    0
                }
            } else {
                2 * blocks * mul_nnz
            };
            let f_muls = 4 * pairs
                + if level == 0 {
                    0
                } else {
                    6 * pairs * union.len() as u64
                };
            let k_adds = if level == 0 {
                if general {
                    raw_selected + 13 * pairs * union.len() as u64
                } else {
                    0
                }
            } else {
                2 * blocks * mul_nnz
            };
            let f_adds = 16 * pairs
                + if level == 0 {
                    if general {
                        0
                    } else {
                        3 * pairs * union.len() as u64
                    }
                } else {
                    10 * pairs * union.len() as u64 + blocks * (nnz - mul_nnz)
                };
            let passes = if level == 0 { 0 } else { 1u64 };
            println!("{{\"kind\":\"outer_instance_model\",\"assumption\":\"nonzero_eq_weights\",\"rel\":\"{name}\",\"level\":{level},\"pairs\":{pairs},\"matrix_entry_visits\":{},\"k_muls_matvec_and_pair\":{k_muls},\"f256_muls_pair_and_scale\":{f_muls},\"w_word_visits\":{},\"w_fold_xor_updates_f256\":{},\"w_fold_logical_read_bytes\":{},\"w_fold_logical_rmw_bytes\":{},\"fold_buffer_zero_bytes\":{}}}",blocks*nnz,passes*words.len() as u64,passes*ones,passes*words.len() as u64*16,passes*ones*64,if level==0{0}else{blocks*wv as u64*32});
            println!("{{\"kind\":\"outer_instance_add_model\",\"rel\":\"{name}\",\"level\":{level},\"k_adds_matvec_and_pair\":{k_adds},\"f256_adds_matvec_and_pair\":{f_adds},\"f256_mul_x_pair_scale\":{},\"raw_bit_xors_level0\":{}}}",8*pairs,if level==0 && !general {raw_selected}else{0});
        }
        println!("{{\"kind\":\"outer_boundary_model\",\"assumption\":\"nonzero_eq_weights\",\"rel\":\"{name}\",\"w_word_visits\":{},\"w_fold_xor_updates_f256\":{ones}}}",words.len());
    }
    drop(ds);
    let mut x = vec![K::ZERO; wv - 1];
    for (i, &b) in marith::layout::Layout::public_input_poly(&seed)
        .iter()
        .enumerate()
    {
        x[i] = K((b & 1) as u128);
    }
    let sys = mprove::protocol3::VsSystem {
        dual,
        seg,
        w_rows: mspartan::WitnessBits::from_packed(words, rw, q, wv),
        x,
        log_t,
        a_rom,
        stubs: Vec::new(),
    };
    resources("prepare_vs_and_models", t, cpu);
    // Keep records resident, as production c3 does during Virtual Spartan.
    if args.iter().any(|a| a == "--prove" || a == "--calibrate") {
        let t = Instant::now();
        let cpu = usage().0;
        let mut ts = ObservedTranscript {
            inner: mhash::transcript::Transcript::new("sumcheck-census"),
            rinst_count: 0,
            rinst_nonzero_nonone: true,
        };
        // Exactly protocol3::absorb_vs_statement, followed by the generic
        // public engine. --calibrate pins this path to production bytes.
        ts.inner.absorb_u32(mhash::dom::VSO, a_rom);
        ts.inner.absorb_u32(mhash::dom::VSO, log_t);
        ts.inner.absorb_bytes(mhash::dom::VSO, &seed);
        let p = mspartan::virtual_spartan_prove(&sys.dual, &sys.seg, &mut ts, &sys.w_rows, &sys.x)
            .map_err(|e| e.to_string())?;
        resources("prove_vs", t, cpu);
        println!("{{\"kind\":\"model_assumption_check\",\"rinst_count\":{},\"all_rinst_nonzero_nonone\":{}}}",ts.rinst_count,ts.rinst_nonzero_nonone);
        let wire = mprove::protocol3::vs_proof_to_bytes(&p);
        let t = Instant::now();
        let cpu = usage().0;
        let mut tv = mhash::transcript::Transcript::new("sumcheck-census");
        mprove::protocol3::verify_vs(a_rom, log_t, &seed, &p, &mut tv)?;
        let mut bad = p.clone();
        bad.outer[0][0][0] = bad.outer[0][0][0] + F256::ONE;
        let mut tb = mhash::transcript::Transcript::new("sumcheck-census");
        assert!(mprove::protocol3::verify_vs(a_rom, log_t, &seed, &bad, &mut tb).is_err());
        println!("{{\"kind\":\"vs_check\",\"honest\":true,\"tamper_rejected\":true,\"proof_sha256\":\"{}\"}}",mprove::audit::hex(&mhash::sha2::sha256(&wire)));
        resources("verify_vs_and_tamper", t, cpu);
        if args.iter().any(|a| a == "--calibrate") {
            assert!(
                q <= 4096,
                "calibration is deliberately limited to small traces"
            );
            let production = mprove::protocol3::build_vs_with_records(&prog, &records, &seed)?;
            let mut ts = mhash::transcript::Transcript::new("sumcheck-census");
            let (reference, _) = mprove::protocol3::prove_vs(&production, &seed, &mut ts)?;
            assert_eq!(wire, mprove::protocol3::vs_proof_to_bytes(&reference));
            println!("{{\"kind\":\"calibration\",\"production_vs_byte_identical\":true}}");
        }
    }
    Ok(())
}
