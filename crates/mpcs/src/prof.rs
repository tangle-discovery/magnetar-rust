//! Verify-path profiling marks (this run's speed program): with
//! MAGNETAR_TIMING set, prints per-phase wall time to stderr; zero cost
//! otherwise (one relaxed bool read per mark).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Instant;

static ENABLED: AtomicBool = AtomicBool::new(false);
static INIT: AtomicBool = AtomicBool::new(false);
static LAST: Mutex<Option<Instant>> = Mutex::new(None);

fn enabled() -> bool {
    if !INIT.load(Ordering::Relaxed) {
        let e = std::env::var("MAGNETAR_TIMING").is_ok();
        ENABLED.store(e, Ordering::Relaxed);
        INIT.store(true, Ordering::Relaxed);
    }
    ENABLED.load(Ordering::Relaxed)
}

/// Delta mark: prints seconds since the previous mark (verifier phases are
/// strictly sequential, so one shared clock is exact).
pub fn mark(label: &str) {
    audit_mark("mpcs", label);
    if !enabled() {
        return;
    }
    let now = Instant::now();
    let mut g = LAST.lock().unwrap();
    if let Some(t) = *g {
        eprintln!(
            "[mpcs-timing] {:>24} {:>9.3} s",
            label,
            now.duration_since(t).as_secs_f64()
        );
    } else {
        eprintln!("[mpcs-timing] {:>24} {:>9}", label, "start");
    }
    *g = Some(now);
}

/// Reset the shared mark clock to "no previous mark" — used by the
/// verifier's warm-repeat mode so each repeat's marks start fresh.
pub fn reset() {
    let mut g = LAST.lock().unwrap();
    *g = None;
    audit_reset("mpcs");
}

// Observation-only Linux process metrics. Coarse C3 and nested PCS clocks
// are separate scopes; summing both would double-count nested work.
struct AuditSample {
    wall: Instant,
    cpu_ns: Option<u64>,
}
static AUDIT_LAST: Mutex<Vec<(&'static str, AuditSample)>> = Mutex::new(Vec::new());

#[cfg(target_os = "linux")]
fn process_cpu_ns() -> Option<u64> {
    #[repr(C)]
    struct Timespec { sec: std::os::raw::c_long, nsec: std::os::raw::c_long }
    extern "C" { fn clock_gettime(id: i32, out: *mut Timespec) -> i32; }
    let mut out = Timespec { sec: 0, nsec: 0 };
    // CLOCK_PROCESS_CPUTIME_ID, including all threads in this process.
    if unsafe { clock_gettime(2, &mut out) } == 0 {
        Some(out.sec as u64 * 1_000_000_000 + out.nsec as u64)
    } else { None }
}
#[cfg(not(target_os = "linux"))]
fn process_cpu_ns() -> Option<u64> { None }

pub fn audit_reset(scope: &'static str) {
    if std::env::var_os("MAGNETAR_AUDIT_METRICS").is_none() { return; }
    let mut entries = AUDIT_LAST.lock().unwrap();
    entries.retain(|(s,_)| *s != scope);
    entries.push((scope, AuditSample { wall: Instant::now(), cpu_ns: process_cpu_ns() }));
}

pub fn audit_mark(scope: &'static str, label: &str) {
    if std::env::var_os("MAGNETAR_AUDIT_METRICS").is_none() { return; }
    let now = AuditSample { wall: Instant::now(), cpu_ns: process_cpu_ns() };
    let mut entries = AUDIT_LAST.lock().unwrap();
    if let Some((_,old)) = entries.iter_mut().find(|(s,_)| *s == scope) {
        let wall_ns = now.wall.duration_since(old.wall).as_nanos();
        let cpu_ns = now.cpu_ns.zip(old.cpu_ns).map(|(a,b)| (a-b).to_string())
            .unwrap_or_else(|| "UNKNOWN".into());
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let value = |k: &str| status.lines().find(|s| s.starts_with(k))
            .and_then(|s| s.split_whitespace().nth(1)).unwrap_or("UNKNOWN");
        eprintln!("[audit-metrics] scope={scope} label={label} wall_ns={wall_ns} cpu_ns={cpu_ns} rss_kib={} hwm_kib={}", value("VmRSS:"), value("VmHWM:"));
        *old = now;
    } else {
        entries.push((scope,now));
    }
}
