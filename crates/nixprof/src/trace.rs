//! End-to-end command tracing via transparent `nix` PATH shimming.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::flamegraph::{
    ProfileSummary, merge_and_analyze_folded, write_speedscope_json, write_svg_flamegraph,
};
use crate::shim::NixInvocationRecord;
use crate::util::{now_unix_ms, now_unix_secs, progress_bar, read_linux_rusage, round2, round4};

/// Options for `nixprof trace`.
#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)]
pub struct TraceOpts {
    /// Pass `--no-eval-cache` to intercepted Nix invocations.
    pub cold: bool,
    /// Nix eval profiler sampling frequency in Hz.
    pub freq: u32,
    /// Output directory for report & visualization artifacts.
    pub out: Option<PathBuf>,
    /// Human trace label.
    pub name: String,
    /// Generate SVG flamegraph.
    pub svg: bool,
    /// Generate Speedscope JSON timeline.
    pub speedscope: bool,
    /// Suppress terminal summary on stderr.
    pub quiet: bool,
    /// Forward all Nix internal-json messages.
    pub verbose_nix: bool,
    /// Target command and arguments.
    pub cmd: Vec<String>,
}

/// Process resource usage snapshot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceUsage {
    /// Cumulative child user CPU seconds.
    pub user_cpu_s: f64,
    /// Cumulative child system CPU seconds.
    pub sys_cpu_s: f64,
    /// High-water mark RSS (MiB).
    pub max_rss_mb: f64,
}

/// Summary of a slow Nix build/substitution/copy activity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BuildSpanSummary {
    /// Activity kind.
    pub kind: String,
    /// Target derivation basename or text.
    pub target: String,
    /// Duration in seconds.
    pub duration_s: f64,
}

/// Complete JSON report emitted by `nixprof trace`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TraceReport {
    /// Discriminator (`"trace"`).
    pub report_type: String,
    /// Human label.
    pub name: String,
    /// Unix timestamp.
    pub timestamp: u64,
    /// Executed command line.
    pub command: Vec<String>,
    /// Exit status code.
    pub exit_code: i32,
    /// Wall-clock duration (seconds).
    pub wall_s: f64,
    /// Resource usage summary.
    pub rusage: ResourceUsage,
    /// Number of intercepted `nix` calls.
    pub nix_invocation_count: usize,
    /// Sum of wall times across Nix invocations.
    pub nix_total_wall_s: f64,
    /// Sum of Nix eval CPU times.
    pub nix_total_cpu_s: f64,
    /// Sum of Nix GC times.
    pub nix_total_gc_s: f64,
    /// Sum of Nix allocations (MiB).
    pub nix_total_alloc_mb: f64,
    /// Sum of Nix function calls.
    pub nix_total_fn_calls: u64,
    /// Cumulative seconds per Nix activity phase.
    pub phase_totals_s: BTreeMap<String, f64>,
    /// Top slowest build/substitution spans.
    pub slowest_activities: Vec<BuildSpanSummary>,
    /// Per-invocation telemetry records.
    pub invocations: Vec<NixInvocationRecord>,
    /// Merged Nix eval flamegraph summary.
    pub eval_profile: ProfileSummary,
    /// Output artifact paths.
    pub artifacts: BTreeMap<String, String>,
}

fn find_in_path(binary: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(binary);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn git_root_string() -> String {
    Command::new("git")
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

/// Runs `nixprof trace` and writes `report.json`, optional `eval-flamegraph.svg`, and `timeline.speedscope.json`.
///
/// # Errors
///
/// Returns an error message if setup, execution, or artifact writing fails.
#[allow(clippy::too_many_lines)]
pub fn run(opts: TraceOpts) -> Result<i32, String> {
    let Some((prog, prog_args)) = opts.cmd.split_first() else {
        return Err("missing command to trace".to_string());
    };
    let ts = now_unix_secs();

    let out_dir = opts
        .out
        .unwrap_or_else(|| PathBuf::from(format!(".bench/traces/{}-{ts}", opts.name)));
    fs::create_dir_all(&out_dir).map_err(|e| format!("create output dir: {e}"))?;

    let shim_dir = out_dir.join(".shim");
    fs::create_dir_all(&shim_dir).map_err(|e| format!("create shim dir: {e}"))?;

    let current_exe = env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let nix_shim_path = shim_dir.join("nix");
    let _ = fs::remove_file(&nix_shim_path);
    symlink(&current_exe, &nix_shim_path).map_err(|e| format!("symlink nix shim: {e}"))?;

    let real_nix =
        find_in_path("nix").map_or_else(|| "nix".to_string(), |p| p.to_string_lossy().into_owned());

    let orig_path = env::var("PATH").unwrap_or_default();
    let new_path = format!("{}:{orig_path}", shim_dir.to_string_lossy());
    let origin_ms = now_unix_ms();

    let t0 = Instant::now();
    let status = Command::new(prog)
        .args(prog_args)
        .env("PATH", new_path)
        .env("NIXPROF_SESSION_DIR", &out_dir)
        .env("NIXPROF_REAL_NIX", &real_nix)
        .env("NIXPROF_ORIGIN_MS", format!("{origin_ms:.3}"))
        .env("NIXPROF_FREQ", opts.freq.to_string())
        .env("NIXPROF_COLD", if opts.cold { "1" } else { "0" })
        .env(
            "NIXPROF_VERBOSE_NIX",
            if opts.verbose_nix { "1" } else { "0" },
        )
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .map_err(|e| format!("failed to execute `{prog}`: {e}"))?;
    let wall_s = t0.elapsed().as_secs_f64();
    let exit_code = status.code().unwrap_or(1);
    let (user_cpu_s, sys_cpu_s, max_rss_mb) = read_linux_rusage();
    let rusage = ResourceUsage {
        user_cpu_s,
        sys_cpu_s,
        max_rss_mb,
    };

    let _ = fs::remove_dir_all(&shim_dir);

    let inv_dir = out_dir.join("invocations");
    let mut invocations: Vec<NixInvocationRecord> = Vec::new();
    if inv_dir.exists() {
        let mut entries: Vec<PathBuf> = fs::read_dir(&inv_dir)
            .map_err(|e| format!("read invocations dir: {e}"))?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".meta.json"))
            })
            .collect();
        entries.sort();
        for p in entries {
            if let Ok(raw) = fs::read_to_string(&p)
                && let Ok(rec) = serde_json::from_str::<NixInvocationRecord>(&raw)
            {
                invocations.push(rec);
            }
        }
    }

    let mut nix_total_wall_s = 0.0;
    let mut nix_total_cpu_s = 0.0;
    let mut nix_total_gc_s = 0.0;
    let mut nix_total_alloc_mb = 0.0;
    let mut nix_total_fn_calls = 0u64;
    let mut phase_totals_ms: BTreeMap<String, f64> = BTreeMap::new();
    let mut all_spans: Vec<BuildSpanSummary> = Vec::new();
    let mut profile_paths: Vec<PathBuf> = Vec::new();

    for inv in &invocations {
        nix_total_wall_s += inv.wall_s;
        if let Some(st) = &inv.stats {
            nix_total_cpu_s += st.cpu_s;
            nix_total_gc_s += st.gc_s;
            nix_total_alloc_mb += st.total_alloc_mb;
            nix_total_fn_calls = nix_total_fn_calls.saturating_add(st.nr_function_calls);
        }
        for (k, v) in &inv.phase_totals_ms {
            let entry = phase_totals_ms.entry(k.clone()).or_insert(0.0);
            *entry += *v;
        }
        for act in &inv.activities {
            if act.duration_ms >= 20.0
                && matches!(
                    act.kind.as_str(),
                    "build" | "substitute" | "copyPath" | "fetchTree" | "fileTransfer"
                )
            {
                all_spans.push(BuildSpanSummary {
                    kind: act.kind.clone(),
                    target: act.drv.clone().unwrap_or_else(|| act.text.clone()),
                    duration_s: round2(act.duration_ms / 1000.0),
                });
            }
        }
        if let Some(pf) = &inv.profile_file {
            let p = PathBuf::from(pf);
            if p.exists() {
                profile_paths.push(p);
            }
        }
    }

    all_spans.sort_by(|a, b| b.duration_s.total_cmp(&a.duration_s));
    all_spans.truncate(20);

    let phase_seconds: BTreeMap<String, f64> = phase_totals_ms
        .into_iter()
        .map(|(k, v)| (k, round2(v / 1000.0)))
        .collect();

    let repo_root = git_root_string();
    let pf_refs: Vec<&Path> = profile_paths.iter().map(PathBuf::as_path).collect();
    let (folded_lines, eval_profile) = merge_and_analyze_folded(&pf_refs, &repo_root);

    let mut artifacts: BTreeMap<String, String> = BTreeMap::new();

    if !folded_lines.is_empty() {
        let folded_out = out_dir.join("eval.folded");
        fs::write(&folded_out, format!("{}\n", folded_lines.join("\n")))
            .map_err(|e| format!("write folded: {e}"))?;
        artifacts.insert("folded".into(), folded_out.to_string_lossy().into_owned());

        if opts.svg {
            let svg_out = out_dir.join("eval-flamegraph.svg");
            write_svg_flamegraph(
                &folded_lines,
                &format!("nixprof eval flamegraph: {}", opts.name),
                &svg_out,
            )?;
            artifacts.insert("svg".into(), svg_out.to_string_lossy().into_owned());
        }
    }

    if opts.speedscope && (!invocations.is_empty() || !folded_lines.is_empty()) {
        let ss_out = out_dir.join("timeline.speedscope.json");
        write_speedscope_json(
            &opts.name,
            wall_s * 1000.0,
            &invocations,
            &folded_lines,
            opts.freq,
            &ss_out,
        )?;
        artifacts.insert("speedscope".into(), ss_out.to_string_lossy().into_owned());
    }

    let report_path = out_dir.join("report.json");
    artifacts.insert("report".into(), report_path.to_string_lossy().into_owned());

    let report = TraceReport {
        report_type: "trace".into(),
        name: opts.name,
        timestamp: ts,
        command: opts.cmd,
        exit_code,
        wall_s: round4(wall_s),
        rusage,
        nix_invocation_count: invocations.len(),
        nix_total_wall_s: round4(nix_total_wall_s),
        nix_total_cpu_s: round4(nix_total_cpu_s),
        nix_total_gc_s: round4(nix_total_gc_s),
        nix_total_alloc_mb: (nix_total_alloc_mb * 10.0).round() / 10.0,
        nix_total_fn_calls,
        phase_totals_s: phase_seconds,
        slowest_activities: all_spans,
        invocations,
        eval_profile,
        artifacts,
    };

    let json =
        serde_json::to_string_pretty(&report).map_err(|e| format!("serialize report: {e}"))?;
    fs::write(&report_path, json).map_err(|e| format!("write report: {e}"))?;

    if !opts.quiet {
        print_trace_summary(&report);
    }

    Ok(exit_code)
}

fn print_trace_summary(r: &TraceReport) {
    eprintln!("\n==============================================================================");
    eprintln!(
        " nixprof trace: {}  |  wall={:.2}s  exit={}  cpu={:.2}s+{:.2}s  rss={:.0}MB",
        r.name, r.wall_s, r.exit_code, r.rusage.user_cpu_s, r.rusage.sys_cpu_s, r.rusage.max_rss_mb
    );
    eprintln!("==============================================================================");

    if !r.invocations.is_empty() {
        eprintln!(
            "\n[Nix Invocations: {}  |  sum_wall={:.2}s  eval_cpu={:.2}s  gc={:.2}s  alloc={:.0}MB  fn_calls={}]",
            r.nix_invocation_count,
            r.nix_total_wall_s,
            r.nix_total_cpu_s,
            r.nix_total_gc_s,
            r.nix_total_alloc_mb,
            r.nix_total_fn_calls
        );
        for inv in &r.invocations {
            let frac = if r.wall_s > 0.0 {
                inv.wall_s / r.wall_s
            } else {
                0.0
            };
            let cmd_preview = inv
                .args
                .iter()
                .take(5)
                .cloned()
                .collect::<Vec<_>>()
                .join(" ");
            let alloc_str = inv.stats.as_ref().map_or_else(String::new, |s| {
                format!(
                    "cpu={:.2}s gc={:.0}% alloc={:.0}MB",
                    s.cpu_s,
                    s.gc_fraction * 100.0,
                    s.total_alloc_mb
                )
            });
            eprintln!(
                "  #{:02} {:6.2}s {} nix {cmd_preview}  ({alloc_str})",
                inv.id,
                inv.wall_s,
                progress_bar(frac, 16),
            );
        }
    }

    if !r.phase_totals_s.is_empty() {
        let mut phases: Vec<(&String, &f64)> = r.phase_totals_s.iter().collect();
        phases.sort_by(|a, b| b.1.total_cmp(a.1));
        eprintln!("\n[Nix Activity Phase Totals]");
        for (k, v) in phases.iter().take(10) {
            if **v >= 0.01 {
                eprintln!("  {k:<18} {v:7.2}s");
            }
        }
    }

    if !r.slowest_activities.is_empty() {
        eprintln!("\n[Slowest Individual Builds / Substitutions / Copies]");
        for sp in r.slowest_activities.iter().take(10) {
            eprintln!("  {:6.2}s  [{:<10}] {}", sp.duration_s, sp.kind, sp.target);
        }
    }

    if r.eval_profile.total_samples > 0 {
        eprintln!(
            "\n[Nix Eval Flamegraph Breakdown ({} samples)]",
            r.eval_profile.total_samples
        );
        for a in r.eval_profile.by_area.iter().take(10) {
            eprintln!(
                "    {:<28} self={:5.1}% {} incl={:5.1}%",
                a.area,
                a.self_pct,
                progress_bar(a.self_pct / 100.0, 14),
                a.incl_pct
            );
        }
        eprintln!("  Top self frames:");
        for f in r.eval_profile.top_self.iter().take(10) {
            eprintln!("    {:5.1}%  {}", f.pct, f.frame);
        }
    }

    eprintln!("\n[Artifacts]");
    for (k, v) in &r.artifacts {
        eprintln!("  {k:<12}: {v}");
    }
}
