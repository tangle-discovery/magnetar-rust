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
    if !enabled() {
        return;
    }
    let now = Instant::now();
    let mut g = LAST.lock().unwrap();
    if let Some(t) = *g {
        eprintln!(
            "[mpcs-timing] {:>24} {:>12.6} s",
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
}
