//! Transparent multi-call `nix` PATH shim intercepting nested Nix invocations during `nixprof trace`.

use std::collections::BTreeMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::util::now_unix_ms;

/// Maps Nix internal-json activity codes (from Nix `libutil/logging.hh`) to readable names.
#[must_use]
pub const fn activity_type_name(code: i64) -> &'static str {
    match code {
        0 => "unknown",
        100 => "copyPath",
        101 => "fileTransfer",
        102 => "realise",
        103 => "copyPaths",
        104 => "builds",
        105 => "build",
        106 => "optimiseStore",
        107 => "verifyPaths",
        108 => "substitute",
        109 => "queryPathInfo",
        110 => "postBuildHook",
        111 => "buildWaiting",
        112 => "fetchTree",
        _ => "other",
    }
}

/// Recorded Nix internal-json activity span.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NixActivity {
    /// Nix internal activity ID.
    pub id: u64,
    /// Parent activity ID.
    pub parent: u64,
    /// Normalized activity kind (e.g. `build`, `substitute`, `fetchTree`).
    pub kind: String,
    /// Human activity label.
    pub text: String,
    /// Extracted `/nix/store/...` basename if present.
    pub drv: Option<String>,
    /// Start timestamp relative to trace origin (ms).
    pub start_ms: f64,
    /// End timestamp relative to trace origin (ms).
    pub end_ms: f64,
    /// Activity duration (ms).
    pub duration_ms: f64,
}

/// Parsed `NIX_SHOW_STATS=1` evaluation summary.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NixStatsSummary {
    /// CPU time spent in Nix evaluation (seconds).
    pub cpu_s: f64,
    /// GC time (seconds).
    pub gc_s: f64,
    /// Fraction of time spent in GC (`0.0..=1.0`).
    pub gc_fraction: f64,
    /// Number of GC cycles.
    pub gc_cycles: u64,
    /// Peak Boehm GC heap size (MiB).
    pub heap_mb: f64,
    /// Total allocated bytes across evaluation (MiB).
    pub total_alloc_mb: f64,
    /// Function calls evaluated.
    pub nr_function_calls: u64,
    /// Thunks allocated.
    pub nr_thunks: u64,
    /// Primop calls evaluated.
    pub nr_primop_calls: u64,
    /// Attribute set update operations.
    pub nr_op_updates: u64,
    /// Values copied during attribute updates.
    pub nr_op_update_values_copied: u64,
    /// List concatenations.
    pub list_concats: u64,
    /// Attribute lookups.
    pub nr_lookups: u64,
}

/// Complete telemetry record for a single intercepted `nix` invocation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NixInvocationRecord {
    /// Sequential invocation ID within the trace session.
    pub id: u64,
    /// Child OS process ID.
    pub pid: u32,
    /// Detected Nix subcommand (e.g. `eval`, `build`, `flake`).
    pub subcommand: String,
    /// Original CLI arguments passed to `nix`.
    pub args: Vec<String>,
    /// Working directory of the invocation.
    pub cwd: String,
    /// Start offset relative to session origin (ms).
    pub start_ms: f64,
    /// End offset relative to session origin (ms).
    pub end_ms: f64,
    /// Total wall duration (seconds).
    pub wall_s: f64,
    /// Exit status code.
    pub exit_code: i32,
    /// Optional `NIX_SHOW_STATS` summary.
    pub stats: Option<NixStatsSummary>,
    /// Optional path to folded eval profiler samples.
    pub profile_file: Option<String>,
    /// Recorded internal-json activities.
    pub activities: Vec<NixActivity>,
    /// Cumulative milliseconds per activity kind.
    pub phase_totals_ms: BTreeMap<String, f64>,
}

fn next_invocation_id(session_dir: &Path) -> u64 {
    let counter_dir = session_dir.join("counters");
    let _ = fs::create_dir_all(&counter_dir);
    for idx in 1..100_000u64 {
        let marker = counter_dir.join(format!("{idx:05}"));
        if OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&marker)
            .is_ok()
        {
            return idx;
        }
    }
    99_999
}

/// Identifies the Nix subcommand and its argument index, skipping leading global options.
#[must_use]
pub fn find_subcommand(args: &[String]) -> Option<(usize, String)> {
    let mut i = 0usize;
    while let Some(a) = args.get(i) {
        if a == "--" {
            return None;
        }
        if a.starts_with('-') {
            let step = match a.as_str() {
                "--option" | "--arg" | "--argstr" | "--override-input" => 3,
                "--extra-experimental-features"
                | "--experimental-features"
                | "--store"
                | "--eval-store"
                | "-I"
                | "--log-format" => 2,
                _ => 1,
            };
            i = i.saturating_add(step);
            continue;
        }
        return Some((i, a.clone()));
    }
    None
}

fn subcommand_supports_eval_profiler(sub: &str) -> bool {
    matches!(
        sub,
        "eval" | "build" | "flake" | "run" | "develop" | "shell" | "fmt" | "search" | "path-info"
    )
}

fn subcommand_supports_internal_json(sub: &str) -> bool {
    !matches!(sub, "repl" | "edit" | "help" | "doctor")
}

fn parse_nix_stats(path: &Path) -> Option<NixStatsSummary> {
    let raw = fs::read_to_string(path).ok()?;
    let v: Value = serde_json::from_str(&raw).ok()?;
    Some(NixStatsSummary {
        cpu_s: v.get("cpuTime").and_then(Value::as_f64).unwrap_or(0.0),
        gc_s: v.pointer("/time/gc").and_then(Value::as_f64).unwrap_or(0.0),
        gc_fraction: v
            .pointer("/time/gcFraction")
            .and_then(Value::as_f64)
            .unwrap_or(0.0),
        gc_cycles: v.pointer("/gc/cycles").and_then(Value::as_u64).unwrap_or(0),
        heap_mb: v
            .pointer("/gc/heapSize")
            .and_then(Value::as_f64)
            .unwrap_or(0.0)
            / (1024.0 * 1024.0),
        total_alloc_mb: v
            .pointer("/gc/totalBytes")
            .and_then(Value::as_f64)
            .unwrap_or(0.0)
            / (1024.0 * 1024.0),
        nr_function_calls: v
            .get("nrFunctionCalls")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        nr_thunks: v.get("nrThunks").and_then(Value::as_u64).unwrap_or(0),
        nr_primop_calls: v.get("nrPrimOpCalls").and_then(Value::as_u64).unwrap_or(0),
        nr_op_updates: v.get("nrOpUpdates").and_then(Value::as_u64).unwrap_or(0),
        nr_op_update_values_copied: v
            .get("nrOpUpdateValuesCopied")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        list_concats: v
            .pointer("/list/concats")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        nr_lookups: v.get("nrLookups").and_then(Value::as_u64).unwrap_or(0),
    })
}

fn extract_drv_from_fields(fields: &[Value], text: &str) -> Option<String> {
    for f in fields {
        if let Some(s) = f.as_str()
            && s.starts_with("/nix/store/")
        {
            return Some(
                Path::new(s)
                    .file_name()
                    .map_or_else(|| s.to_string(), |n| n.to_string_lossy().into_owned()),
            );
        }
    }
    if let Some((_, after)) = text.split_once("/nix/store/") {
        let tok = after
            .split(|c: char| c.is_whitespace() || c == '\'' || c == '"')
            .next()
            .unwrap_or("");
        if !tok.is_empty() {
            return Some(tok.to_string());
        }
    }
    None
}

/// Executes the transparent `nix` shim when `nixprof` is invoked via the session's `.shim/nix` symlink.
#[allow(clippy::too_many_lines)]
pub fn run_shim() -> i32 {
    let session_dir = PathBuf::from(env::var("NIXPROF_SESSION_DIR").unwrap_or_default());
    let real_nix = env::var("NIXPROF_REAL_NIX").unwrap_or_else(|_| "nix".to_string());
    let origin_ms: f64 = env::var("NIXPROF_ORIGIN_MS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0.0);
    let freq = env::var("NIXPROF_FREQ").unwrap_or_else(|_| "500".to_string());
    let cold = env::var("NIXPROF_COLD").is_ok_and(|v| v == "1");
    let verbose_nix = env::var("NIXPROF_VERBOSE_NIX").is_ok_and(|v| v == "1");

    let orig_args: Vec<String> = env::args().skip(1).collect();
    let inv_id = next_invocation_id(&session_dir);
    let inv_dir = session_dir.join("invocations");
    let _ = fs::create_dir_all(&inv_dir);

    let stats_path = inv_dir.join(format!("inv-{inv_id:04}.stats.json"));
    let profile_path = inv_dir.join(format!("inv-{inv_id:04}.folded"));
    let meta_path = inv_dir.join(format!("inv-{inv_id:04}.meta.json"));

    let subcommand = find_subcommand(&orig_args).map_or_else(|| "unknown".to_string(), |(_, s)| s);

    let inject_eval = subcommand_supports_eval_profiler(&subcommand);
    let inject_json = subcommand_supports_internal_json(&subcommand)
        && !orig_args.iter().any(|a| a == "--log-format");

    let mut final_args: Vec<String> = Vec::with_capacity(orig_args.len().saturating_add(12));
    let split_pos = orig_args
        .iter()
        .position(|a| a == "--")
        .unwrap_or(orig_args.len());

    if let Some(head) = orig_args.get(..split_pos) {
        final_args.extend_from_slice(head);
    }

    if inject_json {
        final_args.push("--log-format".into());
        final_args.push("internal-json".into());
    }
    if inject_eval {
        if cold && !orig_args.iter().any(|a| a == "--no-eval-cache") {
            final_args.push("--no-eval-cache".into());
        }
        final_args.push("--option".into());
        final_args.push("eval-profiler".into());
        final_args.push("flamegraph".into());
        final_args.push("--option".into());
        final_args.push("eval-profiler-frequency".into());
        final_args.push(freq);
        final_args.push("--option".into());
        final_args.push("eval-profile-file".into());
        final_args.push(profile_path.to_string_lossy().into_owned());
    }

    if let Some(tail) = orig_args.get(split_pos..) {
        final_args.extend_from_slice(tail);
    }

    let start_ms = now_unix_ms() - origin_ms;
    let mut cmd = Command::new(&real_nix);
    cmd.args(&final_args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(if inject_json {
            Stdio::piped()
        } else {
            Stdio::inherit()
        });

    if inject_eval {
        cmd.env("NIX_SHOW_STATS", "1");
        cmd.env("NIX_SHOW_STATS_PATH", &stats_path);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("nixprof shim: failed to exec {real_nix}: {e}");
            return 127;
        }
    };

    let child_pid = child.id();
    let mut active: BTreeMap<u64, (u64, String, String, Option<String>, f64)> = BTreeMap::new();
    let mut finished_activities: Vec<NixActivity> = Vec::new();
    let mut phase_totals_ms: BTreeMap<String, f64> = BTreeMap::new();

    if let Some(stderr) = child.stderr.take() {
        let reader = BufReader::new(stderr);
        let mut err_out = std::io::stderr();
        for line in reader.lines().map_while(Result::ok) {
            if let Some(json_part) = line.strip_prefix("@nix ") {
                if let Ok(v) = serde_json::from_str::<Value>(json_part) {
                    let action = v.get("action").and_then(Value::as_str).unwrap_or("");
                    let ts = now_unix_ms() - origin_ms;
                    match action {
                        "start" => {
                            let id = v.get("id").and_then(Value::as_u64).unwrap_or(0);
                            let parent = v.get("parent").and_then(Value::as_u64).unwrap_or(0);
                            let ty = v.get("type").and_then(Value::as_i64).unwrap_or(0);
                            let kind = activity_type_name(ty).to_string();
                            let text = v
                                .get("text")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string();
                            let fields = v
                                .get("fields")
                                .and_then(Value::as_array)
                                .cloned()
                                .unwrap_or_default();
                            let drv = extract_drv_from_fields(&fields, &text);
                            active.insert(id, (parent, kind, text, drv, ts));
                        }
                        "stop" => {
                            let id = v.get("id").and_then(Value::as_u64).unwrap_or(0);
                            if let Some((parent, kind, text, drv, s_ms)) = active.remove(&id) {
                                let dur = (ts - s_ms).max(0.0);
                                let entry = phase_totals_ms.entry(kind.clone()).or_insert(0.0);
                                *entry += dur;
                                finished_activities.push(NixActivity {
                                    id,
                                    parent,
                                    kind,
                                    text,
                                    drv,
                                    start_ms: s_ms,
                                    end_ms: ts,
                                    duration_ms: dur,
                                });
                            }
                        }
                        "msg" => {
                            let level = v.get("level").and_then(Value::as_u64).unwrap_or(3);
                            let msg = v.get("msg").and_then(Value::as_str).unwrap_or("");
                            if level <= 1 || verbose_nix {
                                let _ = writeln!(err_out, "{msg}");
                            }
                        }
                        _ => {}
                    }
                }
            } else {
                let _ = writeln!(err_out, "{line}");
            }
        }
    }

    let exit_status = child.wait();
    let end_ms = now_unix_ms() - origin_ms;
    let exit_code = exit_status.map_or(1, |s| s.code().unwrap_or(1));

    for (id, (parent, kind, text, drv, s_ms)) in active {
        let dur = (end_ms - s_ms).max(0.0);
        let entry = phase_totals_ms.entry(kind.clone()).or_insert(0.0);
        *entry += dur;
        finished_activities.push(NixActivity {
            id,
            parent,
            kind,
            text,
            drv,
            start_ms: s_ms,
            end_ms,
            duration_ms: dur,
        });
    }

    let eval_stats = if stats_path.exists() {
        parse_nix_stats(&stats_path)
    } else {
        None
    };

    let record = NixInvocationRecord {
        id: inv_id,
        pid: child_pid,
        subcommand,
        args: orig_args,
        cwd: env::current_dir()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default(),
        start_ms,
        end_ms,
        wall_s: ((end_ms - start_ms).max(0.0)) / 1000.0,
        exit_code,
        stats: eval_stats,
        profile_file: if profile_path.exists() {
            Some(profile_path.to_string_lossy().into_owned())
        } else {
            None
        },
        activities: finished_activities,
        phase_totals_ms,
    };

    if let Ok(json) = serde_json::to_string_pretty(&record) {
        let _ = fs::write(&meta_path, json);
    }

    exit_code
}
