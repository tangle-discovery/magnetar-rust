//! Opt-in Linux call-site measurements; no transcript, parameters or algorithms change.
//! Each mark is a cumulative snapshot. Subtract consecutive marks from THIS stream
//! only; other timing streams have independent clocks and may nest.
use std::sync::OnceLock;

pub fn enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("MAGNETAR_PROFILE").is_some())
}

fn clock_ns(clock: libc::clockid_t) -> Option<u128> {
    let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    if unsafe { libc::clock_gettime(clock, &mut t) } != 0 { return None; }
    Some(t.tv_sec as u128 * 1_000_000_000 + t.tv_nsec as u128)
}

/// Label must be a fixed ASCII protocol-stage name (JSON-safe).
pub fn mark(label: &str) {
    if !enabled() { return; }
    let wall = clock_ns(libc::CLOCK_MONOTONIC).expect("profile monotonic clock");
    let cpu = clock_ns(libc::CLOCK_PROCESS_CPUTIME_ID).expect("profile process clock");
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let get = |key: &str| -> String {
        status.lines().find_map(|l| l.strip_prefix(key))
            .and_then(|v| v.split_whitespace().next())
            .and_then(|v| v.parse::<u64>().ok()).map(|v| v.to_string())
            .unwrap_or_else(|| "null".to_owned())
    };
    eprintln!("[profile-mark] {{\"label\":\"{label}\",\"monotonic_ns\":{wall},\"cpu_ns\":{cpu},\"rss_kib\":{},\"cumulative_hwm_kib\":{},\"threads\":{}}}",
        get("VmRSS:"), get("VmHWM:"), get("Threads:"));
}
