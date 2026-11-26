//! Pure safe numeric, formatting, and Linux `/proc` helpers (`#![forbid(unsafe_code)]`).

use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

/// Lossless `u64` to `f64` conversion without `as` casts.
#[must_use]
pub fn u64_to_f64(v: u64) -> f64 {
    let hi = u32::try_from(v >> 32).unwrap_or(u32::MAX);
    let lo = u32::try_from(v & 0xffff_ffff).unwrap_or(u32::MAX);
    f64::from(hi).mul_add(4_294_967_296.0, f64::from(lo))
}

/// Lossless `usize` to `f64` conversion without `as` casts.
#[must_use]
pub fn usize_to_f64(v: usize) -> f64 {
    u64_to_f64(u64::try_from(v).unwrap_or(u64::MAX))
}

/// Rounds `v` to 2 decimal places.
#[must_use]
pub fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

/// Rounds `v` to 4 decimal places.
#[must_use]
pub fn round4(v: f64) -> f64 {
    (v * 10_000.0).round() / 10_000.0
}

/// Returns current Unix timestamp in whole seconds.
#[must_use]
pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Returns current Unix timestamp in milliseconds as `f64`.
#[must_use]
pub fn now_unix_ms() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64() * 1000.0)
}

/// Returns a monotonic-ish nanosecond suffix for unique temp directory names.
#[must_use]
pub fn unique_nonce() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!("{}-{nanos}", std::process::id())
}

/// Renders a Unicode progress bar without float-to-integer `as` conversions.
#[must_use]
pub fn progress_bar(frac: f64, width: usize) -> String {
    let clamped = frac.clamp(0.0, 1.0);
    let threshold = (clamped * usize_to_f64(width)).round();
    let mut out = String::with_capacity(width.saturating_mul(3));
    for idx in 0..width {
        if usize_to_f64(idx) < threshold {
            out.push('█');
        } else {
            out.push('░');
        }
    }
    out
}

/// Reads cumulative child user/sys CPU seconds from Linux `/proc/self/stat` and peak RSS
/// from `/proc/self/status` without `unsafe` `libc::getrusage`.
#[must_use]
pub fn read_linux_rusage() -> (f64, f64, f64) {
    // `/proc/self/stat`: fields after closing `)` of comm are 1-indexed from state (field 3).
    // cutime is field 16 (index 13 after ')'), cstime is field 17 (index 14 after ')').
    // Linux USER_HZ is 100 ticks/sec on standard x86_64/aarch64 kernels.
    let (user_s, sys_s) = fs::read_to_string("/proc/self/stat")
        .ok()
        .and_then(|raw| {
            let after_comm = raw.rsplit_once(')')?.1;
            let fields: Vec<&str> = after_comm.split_whitespace().collect();
            let user_ticks: u64 = fields.get(13)?.parse().ok()?;
            let sys_ticks: u64 = fields.get(14)?.parse().ok()?;
            Some((
                round4(u64_to_f64(user_ticks) / 100.0),
                round4(u64_to_f64(sys_ticks) / 100.0),
            ))
        })
        .unwrap_or((0.0, 0.0));

    let rss_mb = fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|raw| {
            for line in raw.lines() {
                if let Some(rest) = line.strip_prefix("VmHWM:") {
                    let kb_str = rest.split_whitespace().next()?;
                    let kb: u64 = kb_str.parse().ok()?;
                    return Some((u64_to_f64(kb) / 1024.0 * 10.0).round() / 10.0);
                }
            }
            None
        })
        .unwrap_or(0.0);

    (user_s, sys_s, rss_mb)
}
