//! Opt-in verifier stage accounting (`MAGNETAR_VERIFY_PROFILE=1`).
//!
//! Each session owns its clocks: repeated/concurrent verifications cannot
//! inherit another call's last mark. Output is deferred until the session
//! finishes. CPU is process user/system time (all threads), not thread CPU;
//! RSS is the process lifetime high-water mark, not attributable stage RSS.
//! Disabled sessions allocate nothing and do not read a clock. Enabled wall
//! totals include sampling/bookkeeping but exclude this session's final emit.

use std::sync::OnceLock;
use std::time::Instant;

#[derive(Clone, Copy)]
struct Sample {
    wall: Instant,
    usage: Option<(u64, u64, u64)>,
}

impl Sample {
    fn read() -> Self {
        Self {
            wall: Instant::now(),
            usage: usage(),
        }
    }
}

#[cfg(target_os = "linux")]
fn usage() -> Option<(u64, u64, u64)> {
    let mut r = std::mem::MaybeUninit::<libc::rusage>::uninit();
    // getrusage initializes the complete result on success.
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, r.as_mut_ptr()) } != 0 {
        return None;
    }
    let r = unsafe { r.assume_init() };
    let ns = |t: libc::timeval| t.tv_sec as u64 * 1_000_000_000 + t.tv_usec as u64 * 1_000;
    Some((ns(r.ru_utime), ns(r.ru_stime), r.ru_maxrss as u64 * 1024))
}

#[cfg(not(target_os = "linux"))]
fn usage() -> Option<(u64, u64, u64)> {
    None
}

struct Active {
    start: Sample,
    last: Sample,
    events: Vec<(&'static str, Sample, Sample)>,
    dimensions: Vec<(&'static str, u64)>,
    sample_wall_ns: u128,
}

/// A single measured call, with machine-readable stderr records. `null`
/// means unavailable; it must never be interpreted as zero CPU or RSS.
pub struct Session {
    scope: &'static str,
    active: Option<Active>,
}

impl Session {
    pub fn new(scope: &'static str) -> Self {
        static ENABLED: OnceLock<bool> = OnceLock::new();
        let enabled = *ENABLED
            .get_or_init(|| std::env::var("MAGNETAR_VERIFY_PROFILE").is_ok_and(|v| v == "1"));
        let active = if enabled {
            let start = Sample::read();
            Some(Active {
                start,
                last: start,
                events: Vec::with_capacity(24),
                dimensions: Vec::with_capacity(12),
                sample_wall_ns: start.wall.elapsed().as_nanos(),
            })
        } else {
            None
        };
        Self { scope, active }
    }

    pub fn mark(&mut self, stage: &'static str) {
        if let Some(a) = self.active.as_mut() {
            let now = Sample::read();
            a.sample_wall_ns += now.wall.elapsed().as_nanos();
            a.events.push((stage, a.last, now));
            a.last = now;
        }
    }

    pub fn dimension(&mut self, name: &'static str, value: u64) {
        if let Some(a) = self.active.as_mut() {
            a.dimensions.push((name, value));
        }
    }

    /// Complete status comes from the actual verifier Result, never a timer.
    pub fn finish(mut self, accepted: bool) {
        self.mark("return_and_drop");
        let Some(a) = self.active.take() else { return };
        for (stage, start, end) in &a.events {
            emit(self.scope, stage, *start, *end, None);
        }
        for (name, value) in &a.dimensions {
            eprintln!(
                "[verify-profile] {{\"scope\":\"{}\",\"dimension\":\"{}\",\"value\":{}}}",
                self.scope, name, value
            );
        }
        emit(self.scope, "total", a.start, a.last, Some(accepted));
        eprintln!("[verify-profile] {{\"scope\":\"{}\",\"sample_wall_ns\":{},\"samples\":{},\"cpu_scope\":\"process_all_threads\",\"rss_scope\":\"process_lifetime_high_water\",\"emit_scope\":\"excluded_from_own_total\"}}", self.scope, a.sample_wall_ns, a.events.len() + 1);
    }
}

fn emit(scope: &str, stage: &str, start: Sample, end: Sample, accepted: Option<bool>) {
    let number = |v: Option<u64>| v.map_or_else(|| "null".to_owned(), |n| n.to_string());
    let user = end
        .usage
        .zip(start.usage)
        .map(|(e, s)| e.0.saturating_sub(s.0));
    let system = end
        .usage
        .zip(start.usage)
        .map(|(e, s)| e.1.saturating_sub(s.1));
    let rss = end.usage.map(|r| r.2);
    let status = accepted.map_or("null", |ok| if ok { "true" } else { "false" });
    eprintln!("[verify-profile] {{\"scope\":\"{}\",\"stage\":\"{}\",\"wall_ns\":{},\"user_ns\":{},\"system_ns\":{},\"peak_rss_bytes\":{},\"accepted\":{}}}", scope, stage, end.wall.duration_since(start.wall).as_nanos(), number(user), number(system), number(rss), status);
}
