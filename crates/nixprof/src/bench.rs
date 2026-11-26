//! Statistical multi-run benchmark runner (delegating to `hyperfine` when available).

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::time::Instant;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::trace::{self, TraceOpts};
use crate::util::{now_unix_secs, round4, unique_nonce, usize_to_f64};

/// Options for `nixprof bench`.
#[derive(Debug)]
pub struct BenchOpts {
    /// Measured run count.
    pub runs: u32,
    /// Warmup run count.
    pub warmup: u32,
    /// Also run a cold traced profile pass when benchmarking a single command.
    pub cold: bool,
    /// Output JSON path.
    pub out: Option<PathBuf>,
    /// Shell commands to benchmark.
    pub commands: Vec<String>,
}

/// Summary statistics for one benchmarked command.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchEntry {
    /// Command string.
    pub command: String,
    /// Arithmetic mean runtime (seconds).
    pub mean_s: f64,
    /// Standard deviation (seconds).
    pub stddev_s: f64,
    /// Median runtime (seconds).
    pub median_s: f64,
    /// Minimum runtime (seconds).
    pub min_s: f64,
    /// Maximum runtime (seconds).
    pub max_s: f64,
    /// Individual measured runtimes.
    pub runs: Vec<f64>,
}

/// JSON report emitted by `nixprof bench`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchReport {
    /// Discriminator (`"bench"`).
    pub report_type: String,
    /// Unix timestamp.
    pub timestamp: u64,
    /// Runner engine (`"hyperfine"` or `"builtin"`).
    pub engine: String,
    /// Measured entries.
    pub entries: Vec<BenchEntry>,
}

fn has_hyperfine() -> bool {
    Command::new("hyperfine")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

/// Executes `nixprof bench` and writes the benchmark JSON report.
///
/// # Errors
///
/// Returns an error string on execution or I/O failure.
#[allow(clippy::too_many_lines)]
pub fn run(opts: BenchOpts) -> Result<i32, String> {
    let ts = now_unix_secs();
    let out_path = opts
        .out
        .unwrap_or_else(|| PathBuf::from(format!(".bench/results/bench-{ts}.json")));
    if let Some(p) = out_path.parent() {
        fs::create_dir_all(p).map_err(|e| format!("mkdir: {e}"))?;
    }

    let use_hf = has_hyperfine();
    let entries = if use_hf {
        let hf_json = std::env::temp_dir().join(format!("nixprof-hf-{}.json", unique_nonce()));
        let mut cmd = Command::new("hyperfine");
        cmd.args([
            "--warmup",
            &opts.warmup.to_string(),
            "--runs",
            &opts.runs.to_string(),
            "--export-json",
            &hf_json.to_string_lossy(),
        ]);
        for c in &opts.commands {
            cmd.arg(c);
        }
        let status = cmd.status().map_err(|e| format!("hyperfine failed: {e}"))?;
        if !status.success() {
            return Ok(status.code().unwrap_or(1));
        }
        let raw = fs::read_to_string(&hf_json).map_err(|e| format!("read hyperfine json: {e}"))?;
        let _ = fs::remove_file(&hf_json);
        let parsed: Value = serde_json::from_str(&raw).map_err(|e| format!("parse hf: {e}"))?;
        let mut out = Vec::new();
        if let Some(arr) = parsed.get("results").and_then(Value::as_array) {
            for item in arr {
                let times: Vec<f64> = item
                    .get("times")
                    .and_then(Value::as_array)
                    .map(|a| a.iter().filter_map(Value::as_f64).collect())
                    .unwrap_or_default();
                out.push(BenchEntry {
                    command: item
                        .get("command")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                    mean_s: item.get("mean").and_then(Value::as_f64).unwrap_or(0.0),
                    stddev_s: item.get("stddev").and_then(Value::as_f64).unwrap_or(0.0),
                    median_s: item.get("median").and_then(Value::as_f64).unwrap_or(0.0),
                    min_s: item.get("min").and_then(Value::as_f64).unwrap_or(0.0),
                    max_s: item.get("max").and_then(Value::as_f64).unwrap_or(0.0),
                    runs: times,
                });
            }
        }
        out
    } else {
        let mut out = Vec::new();
        for c in &opts.commands {
            for _ in 0..opts.warmup {
                let _ = Command::new("sh").args(["-c", c]).status();
            }
            let cap = usize::try_from(opts.runs).unwrap_or(0);
            let mut times = Vec::with_capacity(cap);
            for _ in 0..opts.runs {
                let t0 = Instant::now();
                let st = Command::new("sh")
                    .args(["-c", c])
                    .status()
                    .map_err(|e| format!("run `{c}`: {e}"))?;
                if !st.success() {
                    return Ok(st.code().unwrap_or(1));
                }
                times.push(t0.elapsed().as_secs_f64());
            }
            let mut sorted = times.clone();
            sorted.sort_by(f64::total_cmp);
            let denom = usize_to_f64(times.len().max(1));
            let mean = times.iter().sum::<f64>() / denom;
            let var = times.iter().map(|t| (t - mean).powi(2)).sum::<f64>() / denom;
            let median = sorted.get(sorted.len() / 2).copied().unwrap_or(0.0);
            let min_v = sorted.first().copied().unwrap_or(0.0);
            let max_v = sorted.last().copied().unwrap_or(0.0);
            out.push(BenchEntry {
                command: c.clone(),
                mean_s: round4(mean),
                stddev_s: round4(var.sqrt()),
                median_s: round4(median),
                min_s: round4(min_v),
                max_s: round4(max_v),
                runs: times,
            });
        }
        out
    };

    if opts.commands.len() == 1
        && opts.cold
        && let Some(single_cmd) = opts.commands.first()
    {
        let _ = trace::run(TraceOpts {
            cold: true,
            freq: 500,
            out: None,
            name: "bench-profiled".into(),
            svg: true,
            speedscope: true,
            quiet: false,
            verbose_nix: false,
            cmd: vec!["sh".into(), "-c".into(), single_cmd.clone()],
        });
    }

    let report = BenchReport {
        report_type: "bench".into(),
        timestamp: ts,
        engine: if use_hf {
            "hyperfine".into()
        } else {
            "builtin".into()
        },
        entries,
    };

    let json = serde_json::to_string_pretty(&report).map_err(|e| format!("serialize: {e}"))?;
    fs::write(&out_path, json).map_err(|e| format!("write: {e}"))?;
    eprintln!("\nBenchmark report saved to: {}", out_path.display());
    Ok(0)
}
