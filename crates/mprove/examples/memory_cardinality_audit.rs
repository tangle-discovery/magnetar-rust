//! Opt-in measurement of the unchanged production Twist RAM stage.
//! Synthetic stage witnesses are not RV64I executions or full PCS proofs.
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Instant;

use marith::layout::SegId;
use mhash::Transcript;
use mmem::twist::TwistTrace;
use mprove::memwire::*;

struct RequestAudit;
static ACTIVE: AtomicBool = AtomicBool::new(false);
static MAX_REQUEST: AtomicUsize = AtomicUsize::new(0);
static REQUESTS: AtomicUsize = AtomicUsize::new(0);
static KERNEL_BYTES: AtomicUsize = AtomicUsize::new(0);
static KERNEL_SIZED_REQUESTS: AtomicUsize = AtomicUsize::new(0);

fn record(size: usize) {
    if ACTIVE.load(Ordering::Relaxed) {
        MAX_REQUEST.fetch_max(size, Ordering::Relaxed);
        REQUESTS.fetch_add(1, Ordering::Relaxed);
        if size == KERNEL_BYTES.load(Ordering::Relaxed) {
            KERNEL_SIZED_REQUESTS.fetch_add(1, Ordering::Relaxed);
        }
    }
}

unsafe impl GlobalAlloc for RequestAudit {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        record(l.size());
        System.alloc(l)
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        record(l.size());
        System.alloc_zeroed(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        System.dealloc(p, l)
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, size: usize) -> *mut u8 {
        record(size);
        System.realloc(p, l, size)
    }
}

#[global_allocator]
static ALLOCATOR: RequestAudit = RequestAudit;

fn cpu_seconds() -> f64 {
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut ts) };
    assert_eq!(rc, 0, "process CPU clock unavailable");
    ts.tv_sec as f64 + ts.tv_nsec as f64 * 1e-9
}

fn rss_kib(key: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .expect("Linux proc status")
        .lines()
        .find_map(|line| line.strip_prefix(key))
        .expect("RSS field")
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap()
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    assert_eq!(args.len(), 3, "usage: memory_cardinality_audit LOG_T DISTINCT");
    let n: usize = args[1].parse().expect("LOG_T integer");
    assert!((3..=12).contains(&n), "LOG_T must be 3..12");
    let t = 1usize << n;
    let distinct: usize = args[2].parse().expect("DISTINCT integer");
    assert!(distinct.is_power_of_two() && distinct <= t, "DISTINCT power of two <= T");
    let addr = |i: usize| (i * 65537 + 0x12345) & ((1usize << RAM_A) - 1);
    let reads: Vec<usize> = (0..t).map(|j| addr(j % distinct)).collect();
    let writes: Vec<usize> = (0..t).map(|j| addr((j * 17 + 3) % distinct)).collect();
    let mut seed = 0x98d0_b9a7_1234_5678u64;
    let incs: Vec<u64> = (0..t)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        })
        .collect();
    let trace = TwistTrace {
        n, a: RAM_A, read_addrs: vec![reads], write_addrs: writes, incs, m0: vec![0],
    };
    let params = TwistStageParams {
        a: RAM_A, d: RAM_D, n, p: 1, log_words: 0, regs: false,
        inc_code: AUX_INC_RAM, prior_row_low: false,
    };
    let codes = vec![SegId::RamR.code(), SegId::RamWv.code()];
    let domain = "memory-cardinality-audit-v1";
    let mut tr = Transcript::new(domain);
    let kernel_bytes = distinct * distinct * std::mem::size_of::<u128>();
    KERNEL_BYTES.store(kernel_bytes, Ordering::Relaxed);
    // Atomic allocation accounting adds overhead: these timings are not
    // the exact CLI release profile and cannot establish a speed gain.
    let rss_start = rss_kib("VmRSS:");
    let cpu_start = cpu_seconds();
    let wall_start = Instant::now();
    ACTIVE.store(true, Ordering::Relaxed);
    let out = twist_stage_prove(&mut tr, &trace, &params, &[], codes.clone());
    ACTIVE.store(false, Ordering::Relaxed);
    let wall = wall_start.elapsed().as_secs_f64();
    let cpu = cpu_seconds() - cpu_start;
    let largest = MAX_REQUEST.load(Ordering::Relaxed);
    let requests = REQUESTS.load(Ordering::Relaxed);
    let kernel_requests = KERNEL_SIZED_REQUESTS.load(Ordering::Relaxed);
    let rss_end = rss_kib("VmRSS:");
    let hwm = rss_kib("VmHWM:");

    let wire = twist_stage_to_bytes(&out.proof);
    let decoded = twist_stage_from_bytes(&wire).expect("stage codec roundtrip");
    let mut tv = Transcript::new(domain);
    let claims = twist_stage_verify(&mut tv, &params, &codes, &decoded).expect("stage verifies");
    assert_eq!(claims.len(), out.claims.len());
    for (v, p) in claims.iter().zip(&out.claims) {
        assert_eq!((v.code, &v.point, v.value), (p.code, &p.point, p.value));
    }
    let mut bad = decoded;
    assert!(bad.flip_message(0));
    let mut tb = Transcript::new(domain);
    assert!(twist_stage_verify(&mut tb, &params, &codes, &bad).is_err(), "degraded stage accepted");
    // I2 and I3 each allocate one R*W kernel per address round.
    let kernel_entries = 2 * RAM_A * distinct * distinct;
    println!(
        "{{\"schema\":1,\"t\":{t},\"distinct_read\":{distinct},\"distinct_write\":{distinct},\"a\":{RAM_A},\"d\":{RAM_D},\"p\":1,\"stage_wall_s\":{wall:.9},\"stage_cpu_s\":{cpu:.9},\"cpu_per_wall\":{:.6},\"rss_start_kib\":{rss_start},\"rss_end_kib\":{rss_end},\"process_hwm_through_stage_kib\":{hwm},\"largest_stage_allocation_request_bytes\":{largest},\"stage_allocation_requests\":{requests},\"kernel_sized_stage_allocation_requests\":{kernel_requests},\"source_kernel_bytes\":{kernel_bytes},\"source_kernel_entries_across_i2_i3\":{kernel_entries},\"stage_wire_bytes\":{},\"claims\":{},\"roundtrip\":true,\"first_message_corruption_rejected\":true}}",
        cpu / wall, wire.len(), claims.len()
    );
}
