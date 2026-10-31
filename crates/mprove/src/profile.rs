//! Opt-in process accounting. Observations only: no transcript or proof inputs.
//! `rss_kib` is Linux getrusage(RUSAGE_SELF).ru_maxrss: the process lifetime
//! high-water mark at the boundary, NOT memory attributable to that interval.
use std::sync::Mutex;
use std::time::Instant;

struct Snapshot {
    wall: Instant,
    user: f64,
    system: f64,
}
static LAST: Mutex<Option<Snapshot>> = Mutex::new(None);

pub fn enabled() -> bool {
    std::env::var_os("MAGNETAR_PROFILE").is_some()
}

pub fn start() {
    if enabled() {
        mspartan::set_profile_observer(mark);
        *LAST.lock().unwrap() = None;
        mark("profile_start");
        eprintln!("[stage-config] available_parallelism={} engine_threads={} fill_threads={}",
            std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0),
            mspartan::engine_threads(), crate::fill_threads());
    }
}

pub fn work(stage: &str, unit: &str, count: usize) {
    if enabled() {
        eprintln!("[stage-work] stage={stage} unit={unit} count={count}");
    }
}

pub fn mark(stage: &str) {
    if !enabled() {
        return;
    }
    #[cfg(target_os = "linux")]
    {
        let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
        let mut mono = std::mem::MaybeUninit::<libc::timespec>::uninit();
        if unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) } != 0
            || unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, mono.as_mut_ptr()) } != 0
        {
            eprintln!("[stage-profile-error] getrusage/clock_gettime failed");
            return;
        }
        let usage = unsafe { usage.assume_init() };
        let mono = unsafe { mono.assume_init() };
        let user = usage.ru_utime.tv_sec as f64 + usage.ru_utime.tv_usec as f64 / 1e6;
        let system = usage.ru_stime.tv_sec as f64 + usage.ru_stime.tv_usec as f64 / 1e6;
        let now = Instant::now();
        let mut last = LAST.lock().unwrap();
        let (wall_s, user_s, system_s) = match last.as_ref() {
            Some(prev) => (now.duration_since(prev.wall).as_secs_f64(), user - prev.user, system - prev.system),
            None => (0.0, 0.0, 0.0),
        };
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let value = |key: &str| status.lines().find(|l| l.starts_with(key))
            .and_then(|l| l.split_whitespace().nth(1)).unwrap_or("UNKNOWN");
        eprintln!("[stage-profile] stage={stage} mono_s={:.9} wall_s={wall_s:.9} user_s={user_s:.6} system_s={system_s:.6} rss_kib={} rss_now_kib={} threads={}",
            mono.tv_sec as f64 + mono.tv_nsec as f64 / 1e9, usage.ru_maxrss, value("VmRSS:"), value("Threads:"));
        *last = Some(Snapshot { wall: now, user, system });
    }
    #[cfg(not(target_os = "linux"))]
    eprintln!("[stage-profile-error] process accounting requires Linux");
}
