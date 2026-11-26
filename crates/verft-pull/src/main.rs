//! **`verft-pull`** — Minimal zero-eval host TUF pull convergence daemon (`ADR-0013` / `ADR-0017`).
//!
//! Directly realizes `quint/triadic_pull.qnt`:
//! - Ed25519 TUF signature verification (multi-key: online CI Snapshot + offline Human Root)
//! - Anti-downgrade monotonic `max_seen_epoch` & anti-freeze staleness/expiration checks
//! - Persisted `failed_epochs` & `pending_epoch` crash recovery on `/persist`
//! - Exclusive `flock` switch serialization (`rustix::fs::flock`, `#![forbid(unsafe_code)]`)
//! - Cache-only `--max-jobs 0` closure realization (zero local Nix eval)
//! - Two-phase `switch-to-configuration test` -> `α` survival probes -> `boot` commit or atomic rollback

mod state;
mod tuf;

use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use rustix::fs::{FlockOperation, flock};
use serde::Serialize;
use thiserror::Error;

use crate::state::{PullState, StateError, write_atomic};
use crate::tuf::{
    CandidateVerdict, TufError, evaluate_candidate, generate_keypair, hex_encode, load_signing_key,
    load_verifying_key, sign_manifest_bytes,
};

#[derive(Debug, Parser)]
#[command(
    name = "verft-pull",
    version,
    about = "Minimal zero-eval host TUF autonomous pull daemon with Ed25519 verification & atomic rollback"
)]
struct Cli {
    /// Emit machine-readable JSON output on stdout.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Execute one TUF pull convergence tick against ordered mirror sources.
    Run {
        /// Local host identifier matching `hosts.<id>` in `calibration.json`.
        #[arg(long)]
        host: String,
        /// Ordered calibration mirror URLs or local directories (tried in order for failover).
        #[arg(long = "source", required = true)]
        sources: Vec<String>,
        /// Trusted Ed25519 public key (64-char hex or file path; repeatable for CI + Human Root keys).
        #[arg(long = "signing-key", required = true)]
        signing_keys: Vec<String>,
        /// Persistent pull-state JSON path (store on `/persist` on impermanent roots).
        #[arg(long, default_value = "/var/lib/verft/pull-state.json")]
        state_file: PathBuf,
        /// Exclusive switch serialization lock file (`flock`).
        #[arg(long, default_value = "/run/verft-switch.lock")]
        lock_file: PathBuf,
        /// Maximum allowed calibration age in seconds before raising `freeze_alert`.
        #[arg(long, default_value_t = 172_800)]
        max_staleness_secs: u64,
        /// Maximum allowed single-step epoch jump (`0` disables jump cap).
        #[arg(long, default_value_t = 1_000)]
        max_epoch_jump: u64,
        /// Optional Prometheus textfile `.prom` output path (atomic rename).
        #[arg(long)]
        metrics_out: Option<PathBuf>,
        /// Evaluate and verify candidate without activating or mutating system state.
        #[arg(long)]
        dry_run: bool,
        /// Repeatable `α` survival probe shell commands (`sh -c <probe>`). All must exit 0 to commit.
        #[arg(long = "probe")]
        probes: Vec<String>,
        /// Optional custom closure realization command template (`{toplevel}` replaced; default `nix-store --realise`).
        #[arg(long)]
        realise_cmd: Option<String>,
        /// Optional custom switch command template (`{toplevel}` & `{action}` replaced; default `{toplevel}/bin/switch-to-configuration {action}`).
        #[arg(long)]
        switch_cmd: Option<String>,
        /// Optional custom profile-set command template (`{toplevel}` replaced; default `nix-env -p /nix/var/nix/profiles/system --set {toplevel}`).
        #[arg(long)]
        profile_cmd: Option<String>,
        /// Optional override Unix timestamp (seconds) for deterministic testing.
        #[arg(long)]
        now_secs: Option<u64>,
    },
    /// Verify a local `calibration.json` + `.sig` against trusted keys & state without switching.
    Verify {
        /// Local host identifier.
        #[arg(long)]
        host: String,
        /// Path to `calibration.json`.
        #[arg(long)]
        manifest: PathBuf,
        /// Path to `calibration.json.sig`.
        #[arg(long)]
        signature: PathBuf,
        /// Trusted Ed25519 public key (64-char hex or file path; repeatable).
        #[arg(long = "signing-key", required = true)]
        signing_keys: Vec<String>,
        /// Optional existing pull-state JSON file.
        #[arg(long)]
        state_file: Option<PathBuf>,
        /// Maximum allowed calibration age in seconds.
        #[arg(long, default_value_t = 172_800)]
        max_staleness_secs: u64,
        /// Maximum allowed single-step epoch jump.
        #[arg(long, default_value_t = 1_000)]
        max_epoch_jump: u64,
        /// Optional override Unix timestamp (seconds).
        #[arg(long)]
        now_secs: Option<u64>,
    },
    /// Sign a `calibration.json` manifest with an Ed25519 secret key.
    Sign {
        /// Path to 64-char hex Ed25519 secret key file.
        #[arg(long)]
        key_file: PathBuf,
        /// Path to `calibration.json`.
        #[arg(long)]
        manifest: PathBuf,
        /// Output path for `calibration.json.sig`.
        #[arg(long)]
        out: PathBuf,
    },
    /// Generate a fresh Ed25519 signing/verifying keypair.
    Keygen {
        /// Output path for 64-char hex secret key (mode `0600`).
        #[arg(long)]
        secret_out: PathBuf,
        /// Output path for 64-char hex public key (mode `0644`).
        #[arg(long)]
        public_out: PathBuf,
    },
    /// Inspect persisted `PullState`.
    Status {
        /// Path to `pull-state.json`.
        #[arg(long, default_value = "/var/lib/verft/pull-state.json")]
        state_file: PathBuf,
    },
}

#[derive(Debug, Error)]
enum PullError {
    #[error(transparent)]
    Tuf(#[from] TufError),
    #[error(transparent)]
    State(#[from] StateError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("failed to acquire switch lock {path}: {reason}")]
    Lock { path: String, reason: String },
    #[error("failed to fetch calibration from all {count} source(s): {last_error}")]
    FetchFailed { count: usize, last_error: String },
    #[error("command failed ({step}): {reason}")]
    CommandFailed { step: String, reason: String },
}

#[derive(Debug, Serialize)]
struct RunOutcome {
    host: String,
    source_used: String,
    action: String,
    epoch: u64,
    crashed_epoch_recovered: Option<u64>,
    rolled_back: bool,
    freeze_alert: bool,
    detail: String,
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn fetch_file_from_source(source: &str, filename: &str) -> Result<Vec<u8>, String> {
    let trimmed = source.trim_end_matches('/');
    if let Some(dir_str) = trimmed.strip_prefix("file://") {
        let p = Path::new(dir_str).join(filename);
        return fs::read(&p).map_err(|e| format!("read {}: {e}", p.display()));
    }
    if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        let url = format!("{trimmed}/{filename}");
        let out = Command::new("curl")
            .args(["-fsSL", "--max-time", "15", &url])
            .output()
            .map_err(|e| format!("spawn curl for {url}: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "curl {url} failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        return Ok(out.stdout);
    }
    let p = Path::new(trimmed).join(filename);
    fs::read(&p).map_err(|e| format!("read {}: {e}", p.display()))
}

fn fetch_calibration(sources: &[String]) -> Result<(String, Vec<u8>, String), PullError> {
    let mut last_error = String::from("no sources configured");
    for src in sources {
        match (
            fetch_file_from_source(src, "calibration.json"),
            fetch_file_from_source(src, "calibration.json.sig"),
        ) {
            (Ok(manifest), Ok(sig_bytes)) => {
                let sig = String::from_utf8_lossy(&sig_bytes).trim().to_string();
                return Ok((src.clone(), manifest, sig));
            }
            (Err(e), _) | (_, Err(e)) => {
                last_error = format!("{src}: {e}");
            }
        }
    }
    Err(PullError::FetchFailed {
        count: sources.len(),
        last_error,
    })
}

fn run_shell_command(step: &str, script: &str) -> Result<(), PullError> {
    let status = Command::new("sh")
        .args(["-c", script])
        .status()
        .map_err(|e| PullError::CommandFailed {
            step: step.to_string(),
            reason: e.to_string(),
        })?;
    if status.success() {
        Ok(())
    } else {
        Err(PullError::CommandFailed {
            step: step.to_string(),
            reason: format!("exited with {status}"),
        })
    }
}

#[allow(clippy::literal_string_with_formatting_args)]
fn realise_closure(toplevel: &str, custom_cmd: Option<&str>) -> Result<(), PullError> {
    if let Some(tpl) = custom_cmd {
        let script = tpl.replace("{toplevel}", toplevel);
        return run_shell_command("realise", &script);
    }
    let status = Command::new("nix-store")
        .args(["--realise", toplevel, "--option", "max-jobs", "0"])
        .status()
        .map_err(|e| PullError::CommandFailed {
            step: "nix-store --realise".to_string(),
            reason: e.to_string(),
        })?;
    if status.success() {
        Ok(())
    } else {
        Err(PullError::CommandFailed {
            step: "nix-store --realise".to_string(),
            reason: format!("exited with {status}"),
        })
    }
}

#[allow(clippy::literal_string_with_formatting_args)]
fn invoke_switch(toplevel: &str, action: &str, custom_cmd: Option<&str>) -> Result<(), PullError> {
    if let Some(tpl) = custom_cmd {
        let script = tpl
            .replace("{toplevel}", toplevel)
            .replace("{action}", action);
        return run_shell_command(&format!("switch:{action}"), &script);
    }
    let bin = Path::new(toplevel).join("bin/switch-to-configuration");
    let status = Command::new(&bin)
        .arg(action)
        .status()
        .map_err(|e| PullError::CommandFailed {
            step: format!("{} {action}", bin.display()),
            reason: e.to_string(),
        })?;
    if status.success() {
        Ok(())
    } else {
        Err(PullError::CommandFailed {
            step: format!("switch-to-configuration {action}"),
            reason: format!("exited with {status}"),
        })
    }
}

#[allow(clippy::literal_string_with_formatting_args)]
fn set_system_profile(toplevel: &str, custom_cmd: Option<&str>) -> Result<(), PullError> {
    if let Some(tpl) = custom_cmd {
        let script = tpl.replace("{toplevel}", toplevel);
        return run_shell_command("profile-set", &script);
    }
    let status = Command::new("nix-env")
        .args(["-p", "/nix/var/nix/profiles/system", "--set", toplevel])
        .status()
        .map_err(|e| PullError::CommandFailed {
            step: "nix-env --set".to_string(),
            reason: e.to_string(),
        })?;
    if status.success() {
        Ok(())
    } else {
        Err(PullError::CommandFailed {
            step: "nix-env --set".to_string(),
            reason: format!("exited with {status}"),
        })
    }
}

fn run_survival_probes(probes: &[String]) -> Result<(), String> {
    for (idx, probe) in probes.iter().enumerate() {
        let status = Command::new("sh")
            .args(["-c", probe])
            .status()
            .map_err(|e| format!("probe #{idx} spawn failed: {e}"))?;
        if !status.success() {
            return Err(format!("probe #{idx} (`{probe}`) failed with {status}"));
        }
    }
    Ok(())
}

fn emit_metrics_if_requested(
    metrics_out: Option<&Path>,
    state: &PullState,
    host_id: &str,
) -> Result<(), PullError> {
    if let Some(path) = metrics_out {
        let prom = state.render_prometheus_metrics(host_id);
        write_atomic(path, prom.as_bytes(), 0o644)?;
    }
    Ok(())
}

fn print_outcome(outcome: &RunOutcome, as_json: bool) -> Result<(), PullError> {
    if as_json {
        println!("{}", serde_json::to_string_pretty(outcome)?);
    } else {
        println!(
            "verft-pull [{}] action={} epoch={} source={} detail={}",
            outcome.host, outcome.action, outcome.epoch, outcome.source_used, outcome.detail
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn cmd_run(
    host: &str,
    sources: &[String],
    signing_key_specs: &[String],
    state_file: &Path,
    lock_file: &Path,
    max_staleness_secs: u64,
    max_epoch_jump: u64,
    metrics_out: Option<&Path>,
    dry_run: bool,
    probes: &[String],
    realise_cmd: Option<&str>,
    switch_cmd: Option<&str>,
    profile_cmd: Option<&str>,
    now_override: Option<u64>,
    as_json: bool,
) -> Result<bool, PullError> {
    let trusted_keys = signing_key_specs
        .iter()
        .map(|s| load_verifying_key(s))
        .collect::<Result<Vec<_>, _>>()?;

    if let Some(parent) = lock_file.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let lock_fd = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(lock_file)?;
    flock(&lock_fd, FlockOperation::NonBlockingLockExclusive).map_err(|e| PullError::Lock {
        path: lock_file.display().to_string(),
        reason: e.to_string(),
    })?;

    let mut state = PullState::load_or_default(state_file)?;
    let crashed_epoch = state.recover_mid_switch_crash();
    if crashed_epoch.is_some() && !dry_run {
        state.save_atomic(state_file)?;
    }

    let (source_used, raw_manifest, raw_sig) = fetch_calibration(sources)?;
    let now = now_override.unwrap_or_else(current_unix_secs);
    let verdict = evaluate_candidate(
        &raw_manifest,
        &raw_sig,
        &trusted_keys,
        host,
        &state,
        now,
        max_staleness_secs,
        max_epoch_jump,
    );

    match verdict {
        CandidateVerdict::Apply {
            manifest,
            host: host_cal,
            matched_key_index,
        } => {
            if dry_run {
                print_outcome(
                    &RunOutcome {
                        host: host.to_string(),
                        source_used,
                        action: "dry_run_apply".to_string(),
                        epoch: manifest.epoch,
                        crashed_epoch_recovered: crashed_epoch,
                        rolled_back: false,
                        freeze_alert: false,
                        detail: format!(
                            "verified by key #{matched_key_index}; would activate {}",
                            host_cal.toplevel
                        ),
                    },
                    as_json,
                )?;
                return Ok(true);
            }

            // Phase 0: Cache-only closure fetch (zero local Nix eval)
            realise_closure(&host_cal.toplevel, realise_cmd)?;

            // Record pending epoch & anti-downgrade watermark BEFORE switching so mid-switch
            // crashes or power losses are deterministically caught on reboot.
            state.pending_epoch = Some(manifest.epoch);
            state.max_seen_epoch = manifest.epoch;
            state.last_calibration_time = manifest.issued_at;
            state.freeze_alert = false;
            state.save_atomic(state_file)?;

            // Phase 1 + 2: `switch-to-configuration test` + `α` survival probes
            let activation_res = invoke_switch(&host_cal.toplevel, "test", switch_cmd)
                .map_err(|e| e.to_string())
                .and_then(|()| run_survival_probes(probes));

            match activation_res {
                Ok(()) => {
                    // Phase 3: Commit profile & bootloader entry
                    set_system_profile(&host_cal.toplevel, profile_cmd)?;
                    invoke_switch(&host_cal.toplevel, "boot", switch_cmd)?;

                    state.active_epoch = manifest.epoch;
                    state.active_closure.clone_from(&host_cal.toplevel);
                    state.last_healthy_epoch = manifest.epoch;
                    state.last_healthy_closure.clone_from(&host_cal.toplevel);
                    state.pending_epoch = None;
                    state.rollback_alert = false;
                    state.save_atomic(state_file)?;
                    emit_metrics_if_requested(metrics_out, &state, host)?;

                    print_outcome(
                        &RunOutcome {
                            host: host.to_string(),
                            source_used,
                            action: "committed".to_string(),
                            epoch: manifest.epoch,
                            crashed_epoch_recovered: crashed_epoch,
                            rolled_back: false,
                            freeze_alert: false,
                            detail: format!(
                                "verified by key #{matched_key_index}; committed {}",
                                host_cal.toplevel
                            ),
                        },
                        as_json,
                    )?;
                    Ok(true)
                }
                Err(failure_reason) => {
                    // Atomic rollback to last known healthy generation
                    if !state.last_healthy_closure.is_empty() {
                        let _ = invoke_switch(&state.last_healthy_closure, "test", switch_cmd);
                    }
                    state.active_epoch = state.last_healthy_epoch;
                    state.active_closure.clone_from(&state.last_healthy_closure);
                    state.failed_epochs.insert(manifest.epoch);
                    state.pending_epoch = None;
                    state.rollback_alert = true;
                    state.rollback_count = state.rollback_count.saturating_add(1);
                    state.save_atomic(state_file)?;
                    emit_metrics_if_requested(metrics_out, &state, host)?;

                    print_outcome(
                        &RunOutcome {
                            host: host.to_string(),
                            source_used,
                            action: "rolled_back".to_string(),
                            epoch: state.active_epoch,
                            crashed_epoch_recovered: crashed_epoch,
                            rolled_back: true,
                            freeze_alert: false,
                            detail: format!(
                                "quarantined epoch {}: {failure_reason}",
                                manifest.epoch
                            ),
                        },
                        as_json,
                    )?;
                    Ok(false)
                }
            }
        }
        CandidateVerdict::FreezeDetected { reason } => {
            state.freeze_alert = true;
            if !dry_run {
                state.save_atomic(state_file)?;
                emit_metrics_if_requested(metrics_out, &state, host)?;
            }
            print_outcome(
                &RunOutcome {
                    host: host.to_string(),
                    source_used,
                    action: "freeze_alert".to_string(),
                    epoch: state.active_epoch,
                    crashed_epoch_recovered: crashed_epoch,
                    rolled_back: false,
                    freeze_alert: true,
                    detail: reason,
                },
                as_json,
            )?;
            Ok(false)
        }
        CandidateVerdict::AlreadyCurrent { epoch } => {
            state.freeze_alert = false;
            if !dry_run {
                emit_metrics_if_requested(metrics_out, &state, host)?;
            }
            print_outcome(
                &RunOutcome {
                    host: host.to_string(),
                    source_used,
                    action: "up_to_date".to_string(),
                    epoch,
                    crashed_epoch_recovered: crashed_epoch,
                    rolled_back: false,
                    freeze_alert: false,
                    detail: "host already converged on latest calibration epoch".to_string(),
                },
                as_json,
            )?;
            Ok(true)
        }
        other => {
            if !dry_run {
                emit_metrics_if_requested(metrics_out, &state, host)?;
            }
            let detail = serde_json::to_string(&other)?;
            print_outcome(
                &RunOutcome {
                    host: host.to_string(),
                    source_used,
                    action: "rejected".to_string(),
                    epoch: state.active_epoch,
                    crashed_epoch_recovered: crashed_epoch,
                    rolled_back: false,
                    freeze_alert: state.freeze_alert,
                    detail,
                },
                as_json,
            )?;
            Ok(false)
        }
    }
}

#[allow(clippy::too_many_lines)]
fn run(cli: &Cli) -> Result<bool, PullError> {
    match &cli.command {
        Cmd::Run {
            host,
            sources,
            signing_keys,
            state_file,
            lock_file,
            max_staleness_secs,
            max_epoch_jump,
            metrics_out,
            dry_run,
            probes,
            realise_cmd,
            switch_cmd,
            profile_cmd,
            now_secs,
        } => cmd_run(
            host,
            sources,
            signing_keys,
            state_file,
            lock_file,
            *max_staleness_secs,
            *max_epoch_jump,
            metrics_out.as_deref(),
            *dry_run,
            probes,
            realise_cmd.as_deref(),
            switch_cmd.as_deref(),
            profile_cmd.as_deref(),
            *now_secs,
            cli.json,
        ),
        Cmd::Verify {
            host,
            manifest,
            signature,
            signing_keys,
            state_file,
            max_staleness_secs,
            max_epoch_jump,
            now_secs,
        } => {
            let trusted_keys = signing_keys
                .iter()
                .map(|s| load_verifying_key(s))
                .collect::<Result<Vec<_>, _>>()?;
            let raw_manifest = fs::read(manifest)?;
            let raw_sig = fs::read_to_string(signature)?;
            let state = match state_file {
                Some(p) => PullState::load_or_default(p)?,
                None => PullState::default(),
            };
            let now = now_secs.unwrap_or_else(current_unix_secs);
            let verdict = evaluate_candidate(
                &raw_manifest,
                &raw_sig,
                &trusted_keys,
                host,
                &state,
                now,
                *max_staleness_secs,
                *max_epoch_jump,
            );
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&verdict)?);
            } else {
                println!("{verdict:?}");
            }
            Ok(matches!(
                verdict,
                CandidateVerdict::Apply { .. } | CandidateVerdict::AlreadyCurrent { .. }
            ))
        }
        Cmd::Sign {
            key_file,
            manifest,
            out,
        } => {
            let sk = load_signing_key(key_file)?;
            let raw = fs::read(manifest)?;
            let sig_hex = sign_manifest_bytes(&sk, &raw);
            write_atomic(out, format!("{sig_hex}\n").as_bytes(), 0o644)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "signed": manifest.display().to_string(),
                        "signatureFile": out.display().to_string(),
                    }))?
                );
            } else {
                println!("Signed {} -> {}", manifest.display(), out.display());
            }
            Ok(true)
        }
        Cmd::Keygen {
            secret_out,
            public_out,
        } => {
            let (sk, vk) = generate_keypair()?;
            let sk_hex = format!("{}\n", hex_encode(&sk.to_bytes()));
            let vk_hex = format!("{}\n", hex_encode(&vk.to_bytes()));
            write_atomic(secret_out, sk_hex.as_bytes(), 0o600)?;
            write_atomic(public_out, vk_hex.as_bytes(), 0o644)?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "secretKey": secret_out.display().to_string(),
                        "publicKey": public_out.display().to_string(),
                        "publicKeyHex": hex_encode(&vk.to_bytes()),
                    }))?
                );
            } else {
                println!(
                    "Generated Ed25519 keypair: secret={} public={}",
                    secret_out.display(),
                    public_out.display()
                );
            }
            Ok(true)
        }
        Cmd::Status { state_file } => {
            let state = PullState::load_or_default(state_file)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&state)?);
            } else {
                println!(
                    "active_epoch={} last_healthy_epoch={} max_seen_epoch={} failed_epochs={:?} rollbacks={} crash_recoveries={} freeze_alert={}",
                    state.active_epoch,
                    state.last_healthy_epoch,
                    state.max_seen_epoch,
                    state.failed_epochs,
                    state.rollback_count,
                    state.crash_recovery_count,
                    state.freeze_alert
                );
            }
            Ok(true)
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(err) => {
            eprintln!("verft-pull error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tuf::{CalibrationManifest, HostCalibration};
    use std::collections::BTreeMap;

    fn sample_manifest(epoch: u64, issued_at: u64, expires_at: u64) -> Vec<u8> {
        let mut hosts = BTreeMap::new();
        hosts.insert(
            "node-a".to_string(),
            HostCalibration {
                system: "x86_64-linux".to_string(),
                toplevel: format!("/nix/store/0000000000000000000000000000000{epoch}-nixos-system"),
            },
        );
        let m = CalibrationManifest {
            version: 1,
            epoch,
            git_rev: "deadbeef".to_string(),
            issued_at,
            expires_at,
            hosts,
        };
        serde_json::to_vec(&m).unwrap()
    }

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "verft-pull-test-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn ed25519_forged_downgrade_freeze_and_failed_epoch_rejected() {
        let (sk_ci, vk_ci) = generate_keypair().unwrap();
        let (sk_root, vk_root) = generate_keypair().unwrap();
        let (sk_evil, _) = generate_keypair().unwrap();
        let trusted = vec![vk_ci, vk_root];

        let mut state = PullState {
            active_epoch: 2,
            active_closure: "/nix/store/00000000000000000000000000000002-nixos-system".into(),
            last_healthy_epoch: 2,
            last_healthy_closure: "/nix/store/00000000000000000000000000000002-nixos-system".into(),
            max_seen_epoch: 3,
            ..PullState::default()
        };
        state.failed_epochs.insert(3);

        // 1. Forged signature rejected (`invNeverActivatesForged`)
        let m4 = sample_manifest(4, 1_000, 2_000);
        let evil_sig = sign_manifest_bytes(&sk_evil, &m4);
        assert_eq!(
            evaluate_candidate(&m4, &evil_sig, &trusted, "node-a", &state, 1_100, 500, 100),
            CandidateVerdict::InvalidSignature
        );

        // 2. Downgrade rejected (`invMonotonicHealthyLineage`)
        let m2 = sample_manifest(2, 1_000, 2_000);
        let sig2 = sign_manifest_bytes(&sk_ci, &m2);
        assert!(matches!(
            evaluate_candidate(&m2, &sig2, &trusted, "node-a", &state, 1_100, 500, 100),
            CandidateVerdict::RejectedDowngrade {
                manifest_epoch: 2,
                max_seen_epoch: 3
            }
        ));

        // 3. Previously failed epoch rejected (`invNeverReEntersFailedEpoch`)
        let m3 = sample_manifest(3, 1_000, 2_000);
        let sig3 = sign_manifest_bytes(&sk_ci, &m3);
        assert_eq!(
            evaluate_candidate(&m3, &sig3, &trusted, "node-a", &state, 1_100, 500, 100),
            CandidateVerdict::RejectedFailedEpoch { epoch: 3 }
        );

        // 4. Stale/expired manifest triggers freeze alert
        let sig4 = sign_manifest_bytes(&sk_ci, &m4);
        assert!(matches!(
            evaluate_candidate(&m4, &sig4, &trusted, "node-a", &state, 2_500, 500, 100),
            CandidateVerdict::FreezeDetected { .. }
        ));

        // 5. Two-role TUF custody: offline human root key signs valid epoch 4
        let root_sig4 = sign_manifest_bytes(&sk_root, &m4);
        assert!(matches!(
            evaluate_candidate(&m4, &root_sig4, &trusted, "node-a", &state, 1_100, 500, 100),
            CandidateVerdict::Apply {
                matched_key_index: 1,
                ..
            }
        ));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn end_to_end_commit_rollback_and_mid_switch_crash_recovery() {
        let work = temp_dir("e2e");
        let mirror_down = work.join("missing-mirror");
        let mirror_ok = work.join("mirror");
        fs::create_dir_all(&mirror_ok).unwrap();
        let state_file = work.join("persist/pull-state.json");
        let lock_file = work.join("run/switch.lock");
        let metrics_file = work.join("metrics/pull.prom");
        let (sk, vk) = generate_keypair().unwrap();
        let vk_hex = hex_encode(&vk.to_bytes());

        // Step 1: Healthy commit of epoch 1 via failover mirror
        let m1 = sample_manifest(1, 1_000, 2_000);
        fs::write(mirror_ok.join("calibration.json"), &m1).unwrap();
        fs::write(
            mirror_ok.join("calibration.json.sig"),
            sign_manifest_bytes(&sk, &m1),
        )
        .unwrap();

        let ok = cmd_run(
            "node-a",
            &[
                mirror_down.display().to_string(),
                mirror_ok.display().to_string(),
            ],
            std::slice::from_ref(&vk_hex),
            &state_file,
            &lock_file,
            600,
            100,
            Some(&metrics_file),
            false,
            &["true".to_string()],
            Some("true"),
            Some("true"),
            Some("true"),
            Some(1_100),
            true,
        )
        .unwrap();
        assert!(ok);

        let st1 = PullState::load_or_default(&state_file).unwrap();
        assert_eq!(st1.active_epoch, 1);
        assert_eq!(st1.last_healthy_epoch, 1);
        assert_eq!(st1.pending_epoch, None);
        assert!(
            fs::read_to_string(&metrics_file)
                .unwrap()
                .contains("verft_pull_active_epoch{host=\"node-a\"} 1")
        );

        // Step 2: Bad epoch 2 fails survival probe -> atomic rollback & quarantined in failed_epochs
        let m2 = sample_manifest(2, 1_200, 2_200);
        fs::write(mirror_ok.join("calibration.json"), &m2).unwrap();
        fs::write(
            mirror_ok.join("calibration.json.sig"),
            sign_manifest_bytes(&sk, &m2),
        )
        .unwrap();

        let ok2 = cmd_run(
            "node-a",
            std::slice::from_ref(&mirror_ok.display().to_string()),
            std::slice::from_ref(&vk_hex),
            &state_file,
            &lock_file,
            600,
            100,
            Some(&metrics_file),
            false,
            &["false".to_string()],
            Some("true"),
            Some("true"),
            Some("true"),
            Some(1_250),
            true,
        )
        .unwrap();
        assert!(!ok2);

        let mut st2 = PullState::load_or_default(&state_file).unwrap();
        assert_eq!(st2.active_epoch, 1);
        assert_eq!(st2.max_seen_epoch, 2);
        assert!(st2.failed_epochs.contains(&2));
        assert_eq!(st2.rollback_count, 1);
        assert!(st2.rollback_alert);

        // Step 3: Simulate mid-switch power crash during epoch 3, then recover and apply epoch 4
        st2.pending_epoch = Some(3);
        st2.max_seen_epoch = 3;
        st2.save_atomic(&state_file).unwrap();

        let m4 = sample_manifest(4, 1_300, 2_300);
        fs::write(mirror_ok.join("calibration.json"), &m4).unwrap();
        fs::write(
            mirror_ok.join("calibration.json.sig"),
            sign_manifest_bytes(&sk, &m4),
        )
        .unwrap();

        let ok4 = cmd_run(
            "node-a",
            std::slice::from_ref(&mirror_ok.display().to_string()),
            std::slice::from_ref(&vk_hex),
            &state_file,
            &lock_file,
            600,
            100,
            Some(&metrics_file),
            false,
            &["true".to_string()],
            Some("true"),
            Some("true"),
            Some("true"),
            Some(1_350),
            true,
        )
        .unwrap();
        assert!(ok4);

        let st4 = PullState::load_or_default(&state_file).unwrap();
        assert_eq!(st4.active_epoch, 4);
        assert!(st4.failed_epochs.contains(&2));
        assert!(st4.failed_epochs.contains(&3));
        assert_eq!(st4.crash_recovery_count, 1);

        let _ = fs::remove_dir_all(&work);
    }
}
