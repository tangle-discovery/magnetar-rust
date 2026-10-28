//! Opt-in audit instrumentation. Counts requested allocation bytes (not RSS),
//! and CLOCK_PROCESS_CPUTIME_ID across all threads. No protocol inputs change.
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::Mutex;
use std::time::Instant;

static ENABLED: AtomicBool = AtomicBool::new(false);
static CALLS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);
static LAST: Mutex<Option<Snapshot>> = Mutex::new(None);

pub struct CountingAllocator;
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if ENABLED.load(Relaxed) {
            CALLS.fetch_add(1, Relaxed);
            BYTES.fetch_add(layout.size() as u64, Relaxed);
        }
        System.alloc(layout)
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if ENABLED.load(Relaxed) {
            CALLS.fetch_add(1, Relaxed);
            BYTES.fetch_add(layout.size() as u64, Relaxed);
        }
        System.alloc_zeroed(layout)
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        System.dealloc(ptr, layout)
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        if ENABLED.load(Relaxed) {
            CALLS.fetch_add(1, Relaxed);
            BYTES.fetch_add(size as u64, Relaxed);
        }
        System.realloc(ptr, layout, size)
    }
}

pub struct Snapshot {
    wall: Instant,
    cpu_ns: u64,
    calls: u64,
    bytes: u64,
}
fn cpu_ns() -> u64 {
    let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_PROCESS_CPUTIME_ID, &mut t) };
    assert_eq!(rc, 0, "process CPU clock unavailable");
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}
pub fn snapshot() -> Snapshot {
    Snapshot {
        wall: Instant::now(), cpu_ns: cpu_ns(),
        calls: CALLS.load(Relaxed), bytes: BYTES.load(Relaxed),
    }
}
pub fn enable() {
    ENABLED.store(true, Relaxed);
    // Warm stderr once before establishing the first interval.
    eprintln!("[public-layout-profile] enabled cpu=process bytes=requested-allocation");
    *LAST.lock().unwrap() = Some(snapshot());
}
pub fn enabled() -> bool { ENABLED.load(Relaxed) }
pub fn report(label: &str, before: &Snapshot) {
    let now = snapshot();
    eprintln!("[public-layout-profile] {{\"stage\":\"{label}\",\"wall_ns\":{},\"cpu_ns\":{},\"allocation_calls\":{},\"requested_bytes\":{}}}",
        now.wall.duration_since(before.wall).as_nanos(), now.cpu_ns - before.cpu_ns,
        now.calls - before.calls, now.bytes - before.bytes);
}
/// Delta from preceding mark; callers must label boundaries explicitly.
pub fn mark(label: &str) {
    if !enabled() { return; }
    let mut last = LAST.lock().unwrap();
    if let Some(before) = &*last { report(label, before); }
    // Exclude report I/O from the following interval.
    *last = Some(snapshot());
}
