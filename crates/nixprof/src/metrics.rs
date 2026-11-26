//! Generic Prometheus textfile exporter for CI, binary cache probes, and Nix evaluation telemetry.

use std::fmt::Write as _;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use serde_json::Value;

use crate::cache::snapshot_flake_all;
use crate::ci;
use crate::util::{now_unix_secs, unique_nonce};

/// Options for `nixprof metrics` (100% generic — zero hardcoded personal URLs or hostnames).
#[derive(Debug)]
pub struct MetricsOpts {
    /// Collect GitHub Actions CI timings and configured binary cache probes.
    pub ci: bool,
    /// Collect uncached Nix evaluation timings, allocations, and optional README cache-isolation probe.
    pub eval: bool,
    /// Prometheus metric name prefix (default: `nixprof`).
    pub metric_prefix: String,
    /// Optional GitHub repository slug `owner/repo`.
    pub repo: Option<String>,
    /// Number of recent workflow runs to inspect.
    pub limit: u32,
    /// Repeatable `name=url` binary cache endpoints to probe via `nix-cache-info`.
    pub caches: Vec<(String, String)>,
    /// Repeatable `label=flake_attr` evaluation targets for `--eval`.
    pub eval_attrs: Vec<(String, String)>,
    /// Optional `name=dir` storage directories to measure total bytes & files.
    pub storage_dirs: Vec<(String, PathBuf)>,
    /// Optional path to a local pre-commit hook JSON telemetry file.
    pub precommit_state: Option<PathBuf>,
    /// Local git repository checkout for `--eval` benchmarks.
    pub repo_dir: PathBuf,
    /// Target Nix system tuple for `--eval`.
    pub system: String,
    /// Run a temporary worktree `README.md` cache-isolation check during `--eval`.
    pub probe_readme: bool,
    /// Output Prometheus `.prom` file path (atomic rename; stdout if omitted).
    pub out: Option<PathBuf>,
}

fn prom_escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

fn probe_cache(url: &str) -> (bool, f64) {
    let target = format!("{}/nix-cache-info", url.trim_end_matches('/'));
    let out = Command::new("curl")
        .args([
            "-fsS",
            "--max-time",
            "8",
            "-o",
            "/dev/null",
            "-w",
            "%{time_total}",
            &target,
        ])
        .output();
    match out {
        Ok(o) if o.status.success() => {
            let secs = String::from_utf8_lossy(&o.stdout)
                .trim()
                .parse::<f64>()
                .unwrap_or(0.0);
            (true, secs)
        }
        _ => (false, 0.0),
    }
}

fn dir_size_and_count(root: &Path) -> (u64, u64) {
    let mut bytes = 0u64;
    let mut files = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                bytes = bytes.saturating_add(meta.len());
                files = files.saturating_add(1);
            }
        }
    }
    (bytes, files)
}

#[allow(clippy::too_many_lines)]
fn collect_ci_metrics(opts: &MetricsOpts, buf: &mut String) {
    let pfx = &opts.metric_prefix;
    let _ = writeln!(
        buf,
        "# HELP {pfx}_ci_workflow_wall_seconds Latest completed GitHub Actions workflow wall-clock duration in seconds."
    );
    let _ = writeln!(buf, "# TYPE {pfx}_ci_workflow_wall_seconds gauge");
    let _ = writeln!(
        buf,
        "# HELP {pfx}_ci_workflow_runner_seconds Total cumulative runner seconds across all jobs in the latest workflow run."
    );
    let _ = writeln!(buf, "# TYPE {pfx}_ci_workflow_runner_seconds gauge");
    let _ = writeln!(
        buf,
        "# HELP {pfx}_ci_workflow_setup_seconds Cumulative setup/teardown seconds in the latest workflow run."
    );
    let _ = writeln!(buf, "# TYPE {pfx}_ci_workflow_setup_seconds gauge");
    let _ = writeln!(
        buf,
        "# HELP {pfx}_ci_workflow_work_seconds Cumulative build/test work seconds in the latest workflow run."
    );
    let _ = writeln!(buf, "# TYPE {pfx}_ci_workflow_work_seconds gauge");
    let _ = writeln!(
        buf,
        "# HELP {pfx}_ci_workflow_jobs Number of jobs in the latest workflow run."
    );
    let _ = writeln!(buf, "# TYPE {pfx}_ci_workflow_jobs gauge");
    let _ = writeln!(
        buf,
        "# HELP {pfx}_ci_workflow_success Whether the latest completed workflow run succeeded (1) or not (0)."
    );
    let _ = writeln!(buf, "# TYPE {pfx}_ci_workflow_success gauge");
    let _ = writeln!(
        buf,
        "# HELP {pfx}_ci_job_duration_seconds Total duration of individual CI jobs in the latest workflow run."
    );
    let _ = writeln!(buf, "# TYPE {pfx}_ci_job_duration_seconds gauge");
    let _ = writeln!(
        buf,
        "# HELP {pfx}_ci_job_work_seconds Work duration (excluding runner setup) of individual CI jobs."
    );
    let _ = writeln!(buf, "# TYPE {pfx}_ci_job_work_seconds gauge");

    match ci::collect(opts.repo.clone(), opts.limit, false) {
        Ok(report) => {
            for (wf_name, wf) in &report.workflows {
                let wf_esc = prom_escape(wf_name);
                let ok_val = u8::from(wf.conclusion == "success");
                let _ = writeln!(
                    buf,
                    "{pfx}_ci_workflow_wall_seconds{{workflow=\"{wf_esc}\"}} {:.3}",
                    wf.wall_s
                );
                let _ = writeln!(
                    buf,
                    "{pfx}_ci_workflow_runner_seconds{{workflow=\"{wf_esc}\"}} {:.3}",
                    wf.total_runner_s
                );
                let _ = writeln!(
                    buf,
                    "{pfx}_ci_workflow_setup_seconds{{workflow=\"{wf_esc}\"}} {:.3}",
                    wf.setup_teardown_s
                );
                let _ = writeln!(
                    buf,
                    "{pfx}_ci_workflow_work_seconds{{workflow=\"{wf_esc}\"}} {:.3}",
                    wf.work_s
                );
                let _ = writeln!(
                    buf,
                    "{pfx}_ci_workflow_jobs{{workflow=\"{wf_esc}\"}} {}",
                    wf.job_count
                );
                let _ = writeln!(
                    buf,
                    "{pfx}_ci_workflow_success{{workflow=\"{wf_esc}\"}} {ok_val}"
                );

                for job in &wf.slowest_jobs {
                    if job.conclusion == "skipped" || job.run_s <= 0.0 {
                        continue;
                    }
                    let j_esc = prom_escape(&job.name);
                    let _ = writeln!(
                        buf,
                        "{pfx}_ci_job_duration_seconds{{workflow=\"{wf_esc}\",job=\"{j_esc}\"}} {:.3}",
                        job.run_s
                    );
                    let _ = writeln!(
                        buf,
                        "{pfx}_ci_job_work_seconds{{workflow=\"{wf_esc}\",job=\"{j_esc}\"}} {:.3}",
                        job.work_s
                    );
                }
            }
        }
        Err(err) => {
            eprintln!(
                "nixprof metrics: GitHub Actions poll failed (continuing with cache probes): {err}"
            );
        }
    }

    let _ = writeln!(
        buf,
        "# HELP {pfx}_cache_probe_up Whether the binary cache responded HTTP 200 to nix-cache-info (1=up, 0=down)."
    );
    let _ = writeln!(buf, "# TYPE {pfx}_cache_probe_up gauge");
    let _ = writeln!(
        buf,
        "# HELP {pfx}_cache_probe_latency_seconds Round-trip latency to fetch nix-cache-info from the binary cache."
    );
    let _ = writeln!(buf, "# TYPE {pfx}_cache_probe_latency_seconds gauge");

    let default_caches = [("nixos".to_string(), "https://cache.nixos.org".to_string())];
    let caches: &[(String, String)] = if opts.caches.is_empty() {
        &default_caches
    } else {
        &opts.caches
    };
    for (name, url) in caches {
        let name_esc = prom_escape(name);
        let (up, latency) = probe_cache(url);
        let _ = writeln!(
            buf,
            "{pfx}_cache_probe_up{{cache=\"{name_esc}\"}} {}",
            u8::from(up)
        );
        if up {
            let _ = writeln!(
                buf,
                "{pfx}_cache_probe_latency_seconds{{cache=\"{name_esc}\"}} {latency:.6}"
            );
        }
    }

    if !opts.storage_dirs.is_empty() {
        let _ = writeln!(
            buf,
            "# HELP {pfx}_storage_dir_bytes Total bytes stored inside monitored directory."
        );
        let _ = writeln!(buf, "# TYPE {pfx}_storage_dir_bytes gauge");
        let _ = writeln!(
            buf,
            "# HELP {pfx}_storage_dir_files Total files stored inside monitored directory."
        );
        let _ = writeln!(buf, "# TYPE {pfx}_storage_dir_files gauge");
        for (label, dir) in &opts.storage_dirs {
            if dir.is_dir() {
                let esc = prom_escape(label);
                let (bytes, files) = dir_size_and_count(dir);
                let _ = writeln!(buf, "{pfx}_storage_dir_bytes{{name=\"{esc}\"}} {bytes}");
                let _ = writeln!(buf, "{pfx}_storage_dir_files{{name=\"{esc}\"}} {files}");
            }
        }
    }

    if let Some(pc_path) = &opts.precommit_state
        && let Ok(raw) = fs::read_to_string(pc_path)
        && let Ok(v) = serde_json::from_str::<Value>(&raw)
    {
        let runs = v.get("runs_total").and_then(Value::as_u64).unwrap_or(0);
        let dur = v
            .get("last_duration_s")
            .and_then(Value::as_f64)
            .unwrap_or(0.0);
        let mode = v
            .get("last_mode")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        let exit_code = v.get("last_exit").and_then(Value::as_i64).unwrap_or(0);
        let ts = v.get("last_timestamp").and_then(Value::as_u64).unwrap_or(0);
        let mode_esc = prom_escape(mode);

        let _ = writeln!(
            buf,
            "# HELP {pfx}_precommit_runs_total Cumulative count of local pre-commit hook executions."
        );
        let _ = writeln!(buf, "# TYPE {pfx}_precommit_runs_total counter");
        let _ = writeln!(buf, "{pfx}_precommit_runs_total {runs}");
        let _ = writeln!(
            buf,
            "# HELP {pfx}_precommit_last_duration_seconds Wall-clock duration of the most recent local pre-commit hook execution."
        );
        let _ = writeln!(buf, "# TYPE {pfx}_precommit_last_duration_seconds gauge");
        let _ = writeln!(
            buf,
            "{pfx}_precommit_last_duration_seconds{{mode=\"{mode_esc}\"}} {dur:.3}"
        );
        let _ = writeln!(
            buf,
            "# HELP {pfx}_precommit_last_exit_code Exit status of the most recent local pre-commit hook execution."
        );
        let _ = writeln!(buf, "# TYPE {pfx}_precommit_last_exit_code gauge");
        let _ = writeln!(buf, "{pfx}_precommit_last_exit_code {exit_code}");
        let _ = writeln!(
            buf,
            "# HELP {pfx}_precommit_last_timestamp_seconds Unix timestamp of the most recent local pre-commit hook execution."
        );
        let _ = writeln!(buf, "# TYPE {pfx}_precommit_last_timestamp_seconds gauge");
        let _ = writeln!(buf, "{pfx}_precommit_last_timestamp_seconds {ts}");
    }
}

fn measure_nix_cmd(args: &[String]) -> Option<(f64, f64, u64)> {
    let stats_path = std::env::temp_dir().join(format!("nixprof-stats-{}.json", unique_nonce()));

    let t0 = Instant::now();
    let status = Command::new("nix")
        .args(args)
        .env("NIX_SHOW_STATS", "1")
        .env("NIX_SHOW_STATS_PATH", &stats_path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .ok()?;
    let wall_s = t0.elapsed().as_secs_f64();

    let (cpu_s, alloc_bytes) = fs::read_to_string(&stats_path).map_or((wall_s, 0), |raw| {
        let v: Value = serde_json::from_str(&raw).unwrap_or(Value::Null);
        let cpu = v.get("cpuTime").and_then(Value::as_f64).unwrap_or(wall_s);
        let bytes = v
            .pointer("/gc/totalBytes")
            .and_then(Value::as_u64)
            .unwrap_or(0);
        (cpu, bytes)
    });
    let _ = fs::remove_file(&stats_path);

    if status.success() {
        Some((wall_s, cpu_s, alloc_bytes))
    } else {
        None
    }
}

fn measure_nix_eval(repo_dir: &Path, attr: &str) -> Option<(f64, f64, u64)> {
    let target = format!("git+file://{}#{attr}", repo_dir.display());
    measure_nix_cmd(&[
        "eval".into(),
        "--raw".into(),
        "--no-eval-cache".into(),
        target,
    ])
}

fn measure_readme_cache_leaks(repo_dir: &Path, system: &str) -> Option<usize> {
    let wt = std::env::temp_dir().join(format!("nixprof-readme-wt-{}", unique_nonce()));

    let add_ok = Command::new("git")
        .current_dir(repo_dir)
        .args(["worktree", "add", "--detach", "-q"])
        .arg(&wt)
        .arg("HEAD")
        .status()
        .ok()?
        .success();
    if !add_ok {
        return None;
    }

    let result = (|| {
        let before = snapshot_flake_all(&wt, system).ok()?;
        let readme = wt.join("README.md");
        let orig = fs::read_to_string(&readme).ok()?;
        fs::write(&readme, format!("{orig}\n<!-- nixprof-cache-probe -->\n")).ok()?;
        let _ = Command::new("git")
            .current_dir(&wt)
            .args(["add", "README.md"])
            .status();
        let after = snapshot_flake_all(&wt, system).ok()?;

        let mut changed_non_docs = 0usize;
        for (k, v1) in &before {
            if k.contains("doc") {
                continue;
            }
            if after.get(k) != Some(v1) {
                changed_non_docs = changed_non_docs.saturating_add(1);
            }
        }
        Some(changed_non_docs)
    })();

    let _ = Command::new("git")
        .current_dir(repo_dir)
        .args(["worktree", "remove", "--force"])
        .arg(&wt)
        .status();
    let _ = fs::remove_dir_all(&wt);

    result
}

fn collect_eval_metrics(opts: &MetricsOpts, buf: &mut String) {
    let pfx = &opts.metric_prefix;
    let repo_dir = fs::canonicalize(&opts.repo_dir).unwrap_or_else(|_| opts.repo_dir.clone());
    if !repo_dir.join("flake.nix").is_file() {
        eprintln!(
            "nixprof metrics: skipping --eval (no flake.nix at {})",
            repo_dir.display()
        );
        return;
    }

    let _ = writeln!(
        buf,
        "# HELP {pfx}_eval_wall_seconds Uncached Nix evaluation wall-clock time in seconds."
    );
    let _ = writeln!(buf, "# TYPE {pfx}_eval_wall_seconds gauge");
    let _ = writeln!(
        buf,
        "# HELP {pfx}_eval_cpu_seconds Uncached Nix evaluation CPU time in seconds."
    );
    let _ = writeln!(buf, "# TYPE {pfx}_eval_cpu_seconds gauge");
    let _ = writeln!(
        buf,
        "# HELP {pfx}_eval_alloc_bytes Total bytes allocated by Nix evaluator during uncached eval."
    );
    let _ = writeln!(buf, "# TYPE {pfx}_eval_alloc_bytes gauge");

    for (label, attr) in &opts.eval_attrs {
        let lbl_esc = prom_escape(label);
        if let Some((wall, cpu, bytes)) = measure_nix_eval(&repo_dir, attr) {
            let _ = writeln!(
                buf,
                "{pfx}_eval_wall_seconds{{target=\"{lbl_esc}\"}} {wall:.3}"
            );
            let _ = writeln!(
                buf,
                "{pfx}_eval_cpu_seconds{{target=\"{lbl_esc}\"}} {cpu:.3}"
            );
            let _ = writeln!(
                buf,
                "{pfx}_eval_alloc_bytes{{target=\"{lbl_esc}\"}} {bytes}"
            );
        }
    }

    let uri = format!("git+file://{}", repo_dir.display());
    let flake_check_args = vec![
        "flake".into(),
        "check".into(),
        "--no-build".into(),
        "--no-eval-cache".into(),
        uri,
    ];
    if let Some((wall, cpu, bytes)) = measure_nix_cmd(&flake_check_args) {
        let _ = writeln!(
            buf,
            "# HELP {pfx}_check_wall_seconds Uncached wall-clock time of `nix flake check --no-build`."
        );
        let _ = writeln!(buf, "# TYPE {pfx}_check_wall_seconds gauge");
        let _ = writeln!(
            buf,
            "{pfx}_check_wall_seconds{{check=\"flake-check-nobuild\"}} {wall:.3}"
        );
        let _ = writeln!(
            buf,
            "# HELP {pfx}_check_cpu_seconds Uncached CPU time of `nix flake check --no-build`."
        );
        let _ = writeln!(buf, "# TYPE {pfx}_check_cpu_seconds gauge");
        let _ = writeln!(
            buf,
            "{pfx}_check_cpu_seconds{{check=\"flake-check-nobuild\"}} {cpu:.3}"
        );
        let _ = writeln!(
            buf,
            "# HELP {pfx}_check_alloc_bytes Total bytes allocated during `nix flake check --no-build`."
        );
        let _ = writeln!(buf, "# TYPE {pfx}_check_alloc_bytes gauge");
        let _ = writeln!(
            buf,
            "{pfx}_check_alloc_bytes{{check=\"flake-check-nobuild\"}} {bytes}"
        );
    }

    if opts.probe_readme
        && let Some(leaks) = measure_readme_cache_leaks(&repo_dir, &opts.system)
    {
        let _ = writeln!(
            buf,
            "# HELP {pfx}_cache_invalidated_non_docs_drvs Number of non-docs derivations invalidated by a README.md edit (0 = healthy isolation)."
        );
        let _ = writeln!(buf, "# TYPE {pfx}_cache_invalidated_non_docs_drvs gauge");
        let _ = writeln!(
            buf,
            "{pfx}_cache_invalidated_non_docs_drvs{{mutation=\"readme\"}} {leaks}"
        );
    }
}

/// Executes `nixprof metrics` and emits Prometheus exposition text (stdout or atomic file).
///
/// # Errors
///
/// Returns an error string on atomic file write failure.
pub fn run(opts: &MetricsOpts) -> Result<i32, String> {
    let do_ci = opts.ci || !opts.eval;
    let do_eval = opts.eval;
    let pfx = &opts.metric_prefix;

    let mut buf = String::with_capacity(4096);
    let ts = now_unix_secs();

    if do_ci {
        collect_ci_metrics(opts, &mut buf);
    }
    if do_eval {
        collect_eval_metrics(opts, &mut buf);
    }

    let _ = writeln!(
        buf,
        "# HELP {pfx}_perf_metrics_timestamp_seconds Unix timestamp of last nixprof metrics collection."
    );
    let _ = writeln!(buf, "# TYPE {pfx}_perf_metrics_timestamp_seconds gauge");
    let _ = writeln!(buf, "{pfx}_perf_metrics_timestamp_seconds {ts}");

    match &opts.out {
        Some(path) => {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
            }
            let tmp = path.with_extension("prom.tmp");
            fs::write(&tmp, &buf).map_err(|e| format!("write {}: {e}", tmp.display()))?;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644));
            fs::rename(&tmp, path).map_err(|e| format!("rename to {}: {e}", path.display()))?;
        }
        None => {
            print!("{buf}");
        }
    }

    Ok(0)
}
