//! Persisted atomic `PullState` mirroring `quint/types.qnt::HostState` 1:1.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Persistence errors for [`PullState`] and Prometheus metrics.
#[derive(Debug, Error)]
pub enum StateError {
    /// Filesystem I/O failure.
    #[error("state I/O error at {path}: {source}")]
    Io {
        /// Target file path.
        path: String,
        /// Cause.
        #[source]
        source: std::io::Error,
    },
    /// JSON serialization/deserialization error.
    #[error("state JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Durable host convergence state stored on `/persist` to prevent boot-crash loops (`ADR-0017`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullState {
    /// Currently active calibration epoch.
    pub active_epoch: u64,
    /// Currently active NixOS system toplevel path.
    pub active_closure: String,
    /// Most recent epoch that passed all `α` survival probes and committed.
    pub last_healthy_epoch: u64,
    /// Most recent committed healthy NixOS system toplevel path.
    pub last_healthy_closure: String,
    /// Highest calibration epoch ever observed (strict anti-downgrade ratchet).
    pub max_seen_epoch: u64,
    /// Set of epochs that failed `α` probes or crashed mid-switch (never re-entered).
    pub failed_epochs: BTreeSet<u64>,
    /// Unix timestamp of the last verified calibration manifest.
    pub last_calibration_time: u64,
    /// Non-`None` strictly during an active switch; surviving across reboot signals power loss/panic.
    pub pending_epoch: Option<u64>,
    /// True when the last check observed a stale or expired manifest (TUF freeze alert).
    pub freeze_alert: bool,
    /// True when the most recent switch rolled back or recovered from a crash.
    pub rollback_alert: bool,
    /// Cumulative number of probe-triggered atomic rollbacks.
    pub rollback_count: u64,
    /// Cumulative number of mid-switch crash recoveries.
    pub crash_recovery_count: u64,
}

impl PullState {
    /// Loads state from `path`, or returns a fresh default genesis state if `path` does not exist.
    ///
    /// # Errors
    ///
    /// Returns [`StateError`] if the file exists but cannot be read or parsed.
    pub fn load_or_default(path: &Path) -> Result<Self, StateError> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path).map_err(|source| StateError::Io {
            path: path.display().to_string(),
            source,
        })?;
        Ok(serde_json::from_str(&raw)?)
    }

    /// Atomically persists state via sibling temporary file + `fsync` + `rename`.
    ///
    /// # Errors
    ///
    /// Returns [`StateError`] on directory creation, write, sync, or rename failure.
    pub fn save_atomic(&self, path: &Path) -> Result<(), StateError> {
        let payload = serde_json::to_string_pretty(self)?;
        write_atomic(path, payload.as_bytes(), 0o644)
    }

    /// Reconciles an interrupted mid-switch crash (`quint/triadic_pull.qnt::hostCrashMidSwitch`).
    ///
    /// If `pending_epoch` remained persisted on disk across a crash or reboot, records that epoch
    /// in `failed_epochs`, restores `active_*` to `last_healthy_*`, increments `crash_recovery_count`,
    /// and clears `pending_epoch`.
    pub fn recover_mid_switch_crash(&mut self) -> Option<u64> {
        let crashed_epoch = self.pending_epoch.take()?;
        self.failed_epochs.insert(crashed_epoch);
        self.active_epoch = self.last_healthy_epoch;
        self.active_closure.clone_from(&self.last_healthy_closure);
        self.rollback_alert = true;
        self.crash_recovery_count = self.crash_recovery_count.saturating_add(1);
        Some(crashed_epoch)
    }

    /// Formats current state in Prometheus textfile exposition format.
    #[must_use]
    pub fn render_prometheus_metrics(&self, host_id: &str) -> String {
        let escaped = host_id.replace('\\', "\\\\").replace('"', "\\\"");
        let mut buf = String::with_capacity(1024);
        let _ = writeln!(
            buf,
            "# HELP verft_pull_active_epoch Currently active calibration epoch."
        );
        let _ = writeln!(buf, "# TYPE verft_pull_active_epoch gauge");
        let _ = writeln!(
            buf,
            "verft_pull_active_epoch{{host=\"{escaped}\"}} {}",
            self.active_epoch
        );
        let _ = writeln!(
            buf,
            "# HELP verft_pull_last_healthy_epoch Last committed healthy calibration epoch."
        );
        let _ = writeln!(buf, "# TYPE verft_pull_last_healthy_epoch gauge");
        let _ = writeln!(
            buf,
            "verft_pull_last_healthy_epoch{{host=\"{escaped}\"}} {}",
            self.last_healthy_epoch
        );
        let _ = writeln!(
            buf,
            "# HELP verft_pull_max_seen_epoch Highest calibration epoch observed (anti-downgrade)."
        );
        let _ = writeln!(buf, "# TYPE verft_pull_max_seen_epoch gauge");
        let _ = writeln!(
            buf,
            "verft_pull_max_seen_epoch{{host=\"{escaped}\"}} {}",
            self.max_seen_epoch
        );
        let _ = writeln!(
            buf,
            "# HELP verft_pull_freeze_alert 1 if the latest calibration check detected staleness/expiration."
        );
        let _ = writeln!(buf, "# TYPE verft_pull_freeze_alert gauge");
        let _ = writeln!(
            buf,
            "verft_pull_freeze_alert{{host=\"{escaped}\"}} {}",
            u8::from(self.freeze_alert)
        );
        let _ = writeln!(
            buf,
            "# HELP verft_pull_rollback_alert 1 if the most recent convergence attempt rolled back or recovered from a crash."
        );
        let _ = writeln!(buf, "# TYPE verft_pull_rollback_alert gauge");
        let _ = writeln!(
            buf,
            "verft_pull_rollback_alert{{host=\"{escaped}\"}} {}",
            u8::from(self.rollback_alert)
        );
        let _ = writeln!(
            buf,
            "# HELP verft_pull_rollback_total Cumulative count of probe-triggered atomic rollbacks."
        );
        let _ = writeln!(buf, "# TYPE verft_pull_rollback_total counter");
        let _ = writeln!(
            buf,
            "verft_pull_rollback_total{{host=\"{escaped}\"}} {}",
            self.rollback_count
        );
        let _ = writeln!(
            buf,
            "# HELP verft_pull_crash_recovery_total Cumulative count of mid-switch crash recoveries."
        );
        let _ = writeln!(buf, "# TYPE verft_pull_crash_recovery_total counter");
        let _ = writeln!(
            buf,
            "verft_pull_crash_recovery_total{{host=\"{escaped}\"}} {}",
            self.crash_recovery_count
        );
        let _ = writeln!(
            buf,
            "# HELP verft_pull_failed_epochs_count Number of permanently quarantined failed epochs."
        );
        let _ = writeln!(buf, "# TYPE verft_pull_failed_epochs_count gauge");
        let _ = writeln!(
            buf,
            "verft_pull_failed_epochs_count{{host=\"{escaped}\"}} {}",
            self.failed_epochs.len()
        );
        buf
    }
}

/// Atomically writes `bytes` to `path` with POSIX `mode` via temporary file + `sync_all` + `rename`.
///
/// # Errors
///
/// Returns [`StateError::Io`] on any filesystem error.
pub fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), StateError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|source| StateError::Io {
            path: parent.display().to_string(),
            source,
        })?;
    }
    let tmp = path.with_extension("tmp");
    {
        let mut f = File::create(&tmp).map_err(|source| StateError::Io {
            path: tmp.display().to_string(),
            source,
        })?;
        f.write_all(bytes).map_err(|source| StateError::Io {
            path: tmp.display().to_string(),
            source,
        })?;
        f.sync_all().map_err(|source| StateError::Io {
            path: tmp.display().to_string(),
            source,
        })?;
    }
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode)).map_err(|source| {
        StateError::Io {
            path: tmp.display().to_string(),
            source,
        }
    })?;
    fs::rename(&tmp, path).map_err(|source| StateError::Io {
        path: path.display().to_string(),
        source,
    })?;
    Ok(())
}
