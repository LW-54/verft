//! **`nixprof`** — Standalone Nix evaluation/build profiler, flamegraph & Speedscope generator,
//! `cache-diff` derivation invalidation analyzer, and Prometheus telemetry exporter.

mod bench;
mod cache;
mod ci;
mod compare;
mod flamegraph;
mod metrics;
mod native;
mod shim;
mod trace;
mod util;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(
    name = "nixprof",
    version,
    about = "Standalone Nix & command profiler with transparent nix PATH shim, SVG flamegraphs, Speedscope timelines, cache-diff, and CI telemetry"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Trace any command or script, transparently profiling every nested `nix` invocation.
    Trace {
        /// Force cold Nix evaluation (`--no-eval-cache`) on all intercepted `nix` calls.
        #[arg(long)]
        cold: bool,
        /// Nix eval-profiler sampling frequency in Hz.
        #[arg(long, default_value_t = 500)]
        freq: u32,
        /// Output directory for trace artifacts (`report.json`, `eval-flamegraph.svg`, `timeline.speedscope.json`).
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Human label for this trace.
        #[arg(long, default_value = "trace")]
        name: String,
        /// Skip SVG flamegraph generation.
        #[arg(long)]
        no_svg: bool,
        /// Skip Speedscope JSON generation.
        #[arg(long)]
        no_speedscope: bool,
        /// Suppress terminal summary on stderr.
        #[arg(short, long)]
        quiet: bool,
        /// Forward raw Nix internal-json stderr messages.
        #[arg(long)]
        verbose_nix: bool,
        /// Command and arguments to trace (after `--`).
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },

    /// Statistical multi-run benchmark (delegates to `hyperfine` when available) + profiled Nix stats.
    Bench {
        /// Number of benchmark runs.
        #[arg(short = 'r', long, default_value_t = 3)]
        runs: u32,
        /// Number of warmup runs.
        #[arg(short = 'w', long, default_value_t = 1)]
        warmup: u32,
        /// Pass `--no-eval-cache` to intercepted `nix` calls during a profiled pass.
        #[arg(long)]
        cold: bool,
        /// Output JSON report path.
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Command string(s) to benchmark.
        #[arg(required = true)]
        commands: Vec<String>,
    },

    /// Native CPU profiling via `samply` (Firefox Profiler interactive flamegraph & call tree).
    Native {
        /// Output profile path (`.json.gz`).
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Save only (do not launch browser UI).
        #[arg(long)]
        save_only: bool,
        /// Command and arguments to profile (after `--`).
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },

    /// Analyze Nix derivation cache invalidations and build-closure sizes.
    CacheDiff {
        /// Specific flake installables to track (or use `--flake-all`).
        #[arg(value_name = "INSTALLABLE")]
        installables: Vec<String>,
        /// Auto-discover checks, packages, devShells, and nixosConfigurations in current flake.
        #[arg(long)]
        flake_all: bool,
        /// Target system for `--flake-all` discovery.
        #[arg(long, default_value = "x86_64-linux")]
        system: String,
        /// Synthetic file(s) to mutate in an isolated temporary git worktree (repeatable).
        #[arg(long = "mutate")]
        mutate: Vec<PathBuf>,
        /// Compare two git refs instead of synthetic mutations (format: `BASE..HEAD`).
        #[arg(long)]
        between: Option<String>,
        /// Base git ref for worktree mutations.
        #[arg(long, default_value = "HEAD")]
        base_ref: String,
        /// Snapshot the current uncommitted working tree instead of a committed git ref.
        #[arg(long)]
        working_tree: bool,
        /// Maximum number of invalidated derivations to run `nix-diff` on per mutation.
        #[arg(long, default_value_t = 8)]
        max_diffs: usize,
        /// Output JSON report path.
        #[arg(short, long)]
        out: Option<PathBuf>,
    },

    /// Analyze GitHub Actions workflow/job/step timings, runner overhead, and critical paths.
    Ci {
        /// Repository slug `owner/repo` (auto-detected from `git remote origin` if omitted).
        #[arg(long)]
        repo: Option<String>,
        /// Number of recent workflow runs to inspect.
        #[arg(long, default_value_t = 12)]
        limit: u32,
        /// Output JSON report path.
        #[arg(short, long)]
        out: Option<PathBuf>,
    },

    /// Compare two saved `nixprof` JSON reports side-by-side.
    Compare {
        /// Baseline report JSON.
        before: PathBuf,
        /// New report JSON.
        after: PathBuf,
    },

    /// Export CI, binary cache, Nix eval, and cache-isolation telemetry in Prometheus textfile format.
    Metrics {
        /// Collect GitHub Actions CI timings and configured binary cache probes.
        #[arg(long)]
        ci: bool,
        /// Collect uncached Nix eval timings and optional `README.md` cache-isolation probe.
        #[arg(long)]
        eval: bool,
        /// Prometheus metric prefix.
        #[arg(long, default_value = "nixprof")]
        metric_prefix: String,
        /// GitHub repository slug `owner/repo`.
        #[arg(long)]
        repo: Option<String>,
        /// Number of recent workflow runs to inspect.
        #[arg(long, default_value_t = 12)]
        limit: u32,
        /// Repeatable `name=url` binary cache endpoint probes (defaults to `nixos=https://cache.nixos.org`).
        #[arg(long = "cache")]
        caches: Vec<String>,
        /// Repeatable `label=flake_attr` evaluation targets for `--eval`.
        #[arg(long = "eval-attr")]
        eval_attrs: Vec<String>,
        /// Repeatable `name=path` local storage directories to measure bytes/files.
        #[arg(long = "storage-dir")]
        storage_dirs: Vec<String>,
        /// Path to local pre-commit hook JSON telemetry file to export.
        #[arg(long)]
        precommit_state: Option<PathBuf>,
        /// Local git repository checkout for `--eval` benchmarks.
        #[arg(long, default_value = ".")]
        repo_dir: PathBuf,
        /// Target Nix system for `--eval` benchmarks.
        #[arg(long, default_value = "x86_64-linux")]
        system: String,
        /// Probe `README.md` edit cache isolation inside a temporary git worktree.
        #[arg(long)]
        probe_readme: bool,
        /// Output Prometheus `.prom` file path (atomic write; prints to stdout if omitted).
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
}

fn parse_key_val(raw: &str) -> Result<(String, String), String> {
    let (k, v) = raw
        .split_once('=')
        .ok_or_else(|| format!("expected `name=value`, got `{raw}`"))?;
    Ok((k.to_string(), v.to_string()))
}

fn is_nix_shim_invocation() -> bool {
    if std::env::var_os("NIXPROF_SESSION_DIR").is_none() {
        return false;
    }
    std::env::args_os()
        .next()
        .and_then(|p| {
            PathBuf::from(p)
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
        })
        .is_some_and(|name| name == "nix")
}

fn exit_code_from_i32(code: i32) -> ExitCode {
    ExitCode::from(u8::try_from(code.clamp(0, 255)).unwrap_or(1))
}

#[allow(clippy::too_many_lines)]
fn dispatch(command: Commands) -> Result<i32, String> {
    match command {
        Commands::Trace {
            cold,
            freq,
            out,
            name,
            no_svg,
            no_speedscope,
            quiet,
            verbose_nix,
            cmd,
        } => trace::run(trace::TraceOpts {
            cold,
            freq,
            out,
            name,
            svg: !no_svg,
            speedscope: !no_speedscope,
            quiet,
            verbose_nix,
            cmd,
        }),
        Commands::Bench {
            runs,
            warmup,
            cold,
            out,
            commands,
        } => bench::run(bench::BenchOpts {
            runs,
            warmup,
            cold,
            out,
            commands,
        }),
        Commands::Native {
            out,
            save_only,
            cmd,
        } => native::run(out, save_only, &cmd),
        Commands::CacheDiff {
            installables,
            flake_all,
            system,
            mutate,
            between,
            base_ref,
            working_tree,
            max_diffs,
            out,
        } => cache::run(cache::CacheOpts {
            installables,
            flake_all,
            system,
            mutate,
            between,
            base_ref,
            working_tree,
            max_diffs,
            out,
        }),
        Commands::Ci { repo, limit, out } => ci::run(repo, limit, out),
        Commands::Compare { before, after } => compare::run(&before, &after),
        Commands::Metrics {
            ci,
            eval,
            metric_prefix,
            repo,
            limit,
            caches,
            eval_attrs,
            storage_dirs,
            precommit_state,
            repo_dir,
            system,
            probe_readme,
            out,
        } => {
            let parsed_caches = caches
                .iter()
                .map(|s| parse_key_val(s))
                .collect::<Result<Vec<_>, _>>()?;
            let parsed_evals = eval_attrs
                .iter()
                .map(|s| parse_key_val(s))
                .collect::<Result<Vec<_>, _>>()?;
            let parsed_dirs = storage_dirs
                .iter()
                .map(|s| parse_key_val(s).map(|(k, v)| (k, PathBuf::from(v))))
                .collect::<Result<Vec<_>, _>>()?;
            metrics::run(&metrics::MetricsOpts {
                ci,
                eval,
                metric_prefix,
                repo,
                limit,
                caches: parsed_caches,
                eval_attrs: parsed_evals,
                storage_dirs: parsed_dirs,
                precommit_state,
                repo_dir,
                system,
                probe_readme,
                out,
            })
        }
    }
}

fn main() -> ExitCode {
    if is_nix_shim_invocation() {
        return exit_code_from_i32(shim::run_shim());
    }

    let cli = Cli::parse();
    match dispatch(cli.command) {
        Ok(code) => exit_code_from_i32(code),
        Err(err) => {
            eprintln!("nixprof error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_nix_store_and_guillemet_frames() {
        let raw = "«github:NixOS/nixpkgs/1d060086?narHash=sha256-abc»/lib/modules.nix:42";
        assert_eq!(
            flamegraph::strip_store_prefix(raw, "/work/repo"),
            "input:nixpkgs/lib/modules.nix:42"
        );
        assert_eq!(
            flamegraph::classify_area("input:nixpkgs/lib/modules.nix:42"),
            "nixpkgs/module-system"
        );

        let store = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-source/nix/realize.nix:10";
        assert_eq!(
            flamegraph::strip_store_prefix(store, ""),
            "repo/nix/realize.nix:10"
        );
        assert_eq!(
            flamegraph::classify_area("repo/nix/realize.nix:10"),
            "repo/nix"
        );
    }

    #[test]
    fn parses_iso_utc_and_nix_subcommands() {
        assert_eq!(ci::parse_iso_utc("1970-01-01T00:00:00Z"), Some(0.0));
        assert_eq!(
            ci::parse_iso_utc("2026-11-26T12:00:00Z"),
            Some(1_795_694_400.0)
        );

        let args: Vec<String> = vec![
            "--option".into(),
            "max-jobs".into(),
            "0".into(),
            "eval".into(),
            ".#foo".into(),
        ];
        assert_eq!(shim::find_subcommand(&args), Some((3, "eval".to_string())));
        assert_eq!(shim::activity_type_name(105), "build");
        assert_eq!(shim::activity_type_name(108), "substitute");
    }

    #[test]
    fn progress_bar_and_u64_conversion_are_exact() {
        assert_eq!(util::progress_bar(0.5, 4), "██░░");
        assert_eq!(util::progress_bar(1.0, 3), "███");
        assert!((util::u64_to_f64(123_456_789) - 123_456_789.0).abs() < f64::EPSILON);
    }
}
