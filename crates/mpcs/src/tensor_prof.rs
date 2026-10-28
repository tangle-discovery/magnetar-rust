//! Opt-in attribution, never a timing gate. Set MAGNETAR_TENSOR_PROFILE=1.
//! CPU is whole-process CPU (all threads); allocation traffic is requested
//! bytes, not resident memory. Nested spans overlap. RSS/HWM are endpoints
//! and cumulative process HWM, not per-span peaks. The allocator is installed
//! only by the two native CLIs; library clients need not use it.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::Mutex;
use std::time::Instant;

static ENABLED: AtomicBool = AtomicBool::new(false);
static ALLOCS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);
static FREES: AtomicU64 = AtomicU64::new(0);
static FREED: AtomicU64 = AtomicU64::new(0);
static REALLOCS: AtomicU64 = AtomicU64::new(0);

/// System allocator with optional, process-wide requested-traffic counters.
pub struct CountingAllocator;
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = System.alloc(layout);
        if !p.is_null() && ENABLED.load(Relaxed) {
            ALLOCS.fetch_add(1, Relaxed);
            BYTES.fetch_add(layout.size() as u64, Relaxed);
        }
        p
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let p = System.alloc_zeroed(layout);
        if !p.is_null() && ENABLED.load(Relaxed) {
            ALLOCS.fetch_add(1, Relaxed);
            BYTES.fetch_add(layout.size() as u64, Relaxed);
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        if ENABLED.load(Relaxed) {
            FREES.fetch_add(1, Relaxed);
            FREED.fetch_add(layout.size() as u64, Relaxed);
        }
        System.dealloc(p, layout);
    }
    unsafe fn realloc(&self, p: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let q = System.realloc(p, layout, size);
        if !q.is_null() && ENABLED.load(Relaxed) {
            REALLOCS.fetch_add(1, Relaxed);
            BYTES.fetch_add(size as u64, Relaxed);
            FREED.fetch_add(layout.size() as u64, Relaxed);
        }
        q
    }
}

pub fn init() {
    ENABLED.store(std::env::var_os("MAGNETAR_TENSOR_PROFILE").is_some(), Relaxed);
}

#[cfg(target_os = "linux")]
fn cpu_ns() -> Option<u64> {
    #[repr(C)]
    struct Timespec { sec: std::os::raw::c_long, nsec: std::os::raw::c_long }
    extern "C" { fn clock_gettime(id: std::os::raw::c_int, ts: *mut Timespec) -> i32; }
    let mut t = Timespec { sec: 0, nsec: 0 };
    // Linux CLOCK_PROCESS_CPUTIME_ID; no platform-specific value elsewhere.
    if unsafe { clock_gettime(2, &mut t) } != 0 { return None; }
    Some(t.sec as u64 * 1_000_000_000 + t.nsec as u64)
}
#[cfg(not(target_os = "linux"))]
fn cpu_ns() -> Option<u64> { None }

#[derive(Clone, Copy)]
struct Snapshot {
    wall: Instant, cpu: Option<u64>, allocs: u64, bytes: u64,
    frees: u64, freed: u64, reallocs: u64,
}
impl Snapshot {
    fn now() -> Self {
        Self { wall: Instant::now(), cpu: cpu_ns(), allocs: ALLOCS.load(Relaxed),
            bytes: BYTES.load(Relaxed), frees: FREES.load(Relaxed),
            freed: FREED.load(Relaxed), reallocs: REALLOCS.load(Relaxed) }
    }
}

fn rss() -> (u64, u64, u64) {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let get = |key| status.lines().find(|l| l.starts_with(key))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse::<u64>().ok()).unwrap_or(0) * 1024;
    (get("VmRSS:"), get("VmHWM:"), get("Threads:") / 1024)
}

/// A measured inclusive span with an explicit loop-bound work count.
pub struct Span {
    start: Option<Snapshot>, stage: &'static str, basis: &'static str,
    k: usize, queries: usize, units: u64, unit: &'static str,
    materialized_fields: u64,
}
impl Span {
    pub fn new(stage: &'static str, basis: &'static str, k: usize, queries: usize,
               units: u64, unit: &'static str, materialized_fields: u64) -> Self {
        Self { start: ENABLED.load(Relaxed).then(Snapshot::now), stage, basis,
            k, queries, units, unit, materialized_fields }
    }
    fn emit(&self, start: Snapshot, end: Snapshot, label: &str) {
        let cpu = start.cpu.zip(end.cpu).map(|(s,e)| (e-s).to_string())
            .unwrap_or_else(|| "null".into());
        // Take the counters before formatting or /proc reads: the span's
        // own emission allocations are excluded. Outer spans can include it.
        let (rss_b, hwm_b, threads) = rss();
        eprintln!(concat!("[tensor-profile] {{\"stage\":\"{}\",\"basis\":\"{}\",",
            "\"k\":{},\"queries\":{},\"work_units\":{},\"work_kind\":\"{}\",",
            "\"dual_row_fields\":{},\"wall_ns\":{},\"process_cpu_ns\":{},",
            "\"alloc_calls\":{},\"alloc_bytes\":{},\"free_calls\":{},",
            "\"free_bytes\":{},\"realloc_calls\":{},\"rss_end_B\":{},\"process_hwm_B\":{},\"threads_at_end\":{}}}"),
            label, self.basis, self.k, self.queries, self.units, self.unit,
            self.materialized_fields, end.wall.duration_since(start.wall).as_nanos(), cpu,
            end.allocs-start.allocs, end.bytes-start.bytes, end.frees-start.frees,
            end.freed-start.freed, end.reallocs-start.reallocs, rss_b, hwm_b, threads);
    }
}
impl Drop for Span {
    fn drop(&mut self) {
        if let Some(start) = self.start { self.emit(start, Snapshot::now(), self.stage); }
    }
}

/// Consecutive stage boundaries. Independent of the old rounded wall marks;
/// includes profiling overhead between boundaries and is not a local peak.
static LAST: Mutex<Option<Snapshot>> = Mutex::new(None);

pub fn begin() {
    if ENABLED.load(Relaxed) { *LAST.lock().unwrap() = Some(Snapshot::now()); }
}

pub fn mark(label: &str) {
    if !ENABLED.load(Relaxed) { return; }
    let now = Snapshot::now();
    let previous = LAST.lock().unwrap().replace(now);
    if let Some(start) = previous {
        let span = Span { start: None, stage: "stage_boundary", basis: "mixed", k: 0,
            queries: 0, units: 0, unit: "stage_boundary", materialized_fields: 0 };
        span.emit(start, now, label);
    }
}
