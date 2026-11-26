//! **`verft`** — Thin `git`-style Unix dispatcher (`ADR-0017` §2.2).
//!
//! Invokes the underlying sharp single-purpose binaries (`baugr`, `baugr-doc`, `verft-pull`,
//! `verft-cap`, `nixprof`) directly via `execvp` (`CommandExt::exec`, `#![forbid(unsafe_code)]`)
//! with zero duplicated business logic and full preservation of pipes, TTYs, signals, and exit codes.

use std::collections::BTreeMap;
use std::env;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, ExitCode};

use clap::{Parser, Subcommand};
use serde::Serialize;
use thiserror::Error;

/// Thin Unix dispatcher unifying the Baugr + Verft toolbelt.
#[derive(Debug, Parser)]
#[command(
    name = "verft",
    version,
    about = "Thin Unix dispatcher over baugr, baugr-doc, verft-pull, verft-cap, and nixprof",
    after_help = "Examples:\n  verft check --root ./examples/smart-grid\n  verft resolve --root ./examples/smart-grid microgrid\n  verft graph --root ./examples/smart-grid --json | verft doc --out /tmp/docs\n  verft cap plan --cap-dir ./capabilities github-cli\n  verft pull status --state-file /var/lib/verft/pull-state.json --json\n  verft prof cache-diff --flake-all"
)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Verify Promise Theory boundaries, schemas, invariants & Cedar policies (`baugr check`).
    Check {
        /// Arguments forwarded verbatim to `baugr check`.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Lower ERG-L2 shorthand manifests into Layer-0 JSON (`baugr desugar`).
    Desugar {
        /// Arguments forwarded verbatim to `baugr desugar`.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Emit Draft 2020-12 JSON Schema (`baugr schema-json`).
    SchemaJson {
        /// Arguments forwarded verbatim to `baugr schema-json`.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Explain a Cedar L3+ authorization decision (`baugr explain`).
    Explain {
        /// Arguments forwarded verbatim to `baugr explain`.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Compute sound-and-complete Cedar blast radius (`baugr blast-radius`).
    BlastRadius {
        /// Arguments forwarded verbatim to `baugr blast-radius`.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Project Cedar authorization matrix for an action (`baugr project`).
    Project {
        /// Arguments forwarded verbatim to `baugr project`.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Project Semantic Spacetime γ(3,4) graph (`baugr graph`).
    Graph {
        /// Arguments forwarded verbatim to `baugr graph`.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Resolve deterministic S1 bindings (`baugr resolve`).
    Resolve {
        /// Arguments forwarded verbatim to `baugr resolve`.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Run Differential Randomized Testing against Lean 4 (`baugr drt`).
    Drt {
        /// Arguments forwarded verbatim to `baugr drt`.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Render mdBook Markdown + Mermaid docs from `baugr graph --json` (`baugr-doc`).
    Doc {
        /// Arguments forwarded verbatim to `baugr-doc`.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Host TUF autonomous pull daemon (`verft-pull`).
    Pull {
        /// Arguments forwarded verbatim to `verft-pull`.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Ephemeral `CLONE_NEWNS` + `PR_SET_PDEATHSIG` capability supervisor (`verft-cap`).
    #[command(alias = "with")]
    Cap {
        /// Arguments forwarded verbatim to `verft-cap`.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Nix eval/build & cache-diff profiler (`nixprof`).
    Prof {
        /// Arguments forwarded verbatim to `nixprof`.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Inspect resolved binary paths of all underlying Unix ecosystem tools.
    Tools {
        /// Emit JSON output.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Error)]
enum DispatchError {
    #[error(
        "required tool `{binary}` not found in sibling directory or PATH (override via `{env_var}`)"
    )]
    ToolNotFound {
        binary: &'static str,
        env_var: &'static str,
    },
    #[error("failed to exec `{path}`: {source}")]
    Exec {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ToolSpec {
    binary: &'static str,
    env_var: &'static str,
}

const TOOL_BAUGR: ToolSpec = ToolSpec {
    binary: "baugr",
    env_var: "VERFT_BAUGR_BIN",
};
const TOOL_BAUGR_DOC: ToolSpec = ToolSpec {
    binary: "baugr-doc",
    env_var: "VERFT_BAUGR_DOC_BIN",
};
const TOOL_PULL: ToolSpec = ToolSpec {
    binary: "verft-pull",
    env_var: "VERFT_PULL_BIN",
};
const TOOL_CAP: ToolSpec = ToolSpec {
    binary: "verft-cap",
    env_var: "VERFT_CAP_BIN",
};
const TOOL_NIXPROF: ToolSpec = ToolSpec {
    binary: "nixprof",
    env_var: "VERFT_NIXPROF_BIN",
};

const TOOLS: [ToolSpec; 5] = [
    TOOL_BAUGR,
    TOOL_BAUGR_DOC,
    TOOL_PULL,
    TOOL_CAP,
    TOOL_NIXPROF,
];

#[derive(Debug, Serialize)]
struct ToolDiscovery {
    tools: BTreeMap<String, Option<String>>,
}

fn resolve_tool(spec: ToolSpec) -> Option<PathBuf> {
    if let Ok(explicit) = env::var(spec.env_var)
        && !explicit.is_empty()
    {
        return Some(PathBuf::from(explicit));
    }
    if let Ok(exe) = env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join(spec.binary);
        if sibling.is_file() {
            return Some(sibling);
        }
    }
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(spec.binary);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn route_command(cmd: &Cmd) -> Option<(ToolSpec, Option<&'static str>, &[String])> {
    match cmd {
        Cmd::Check { args } => Some((TOOL_BAUGR, Some("check"), args)),
        Cmd::Desugar { args } => Some((TOOL_BAUGR, Some("desugar"), args)),
        Cmd::SchemaJson { args } => Some((TOOL_BAUGR, Some("schema-json"), args)),
        Cmd::Explain { args } => Some((TOOL_BAUGR, Some("explain"), args)),
        Cmd::BlastRadius { args } => Some((TOOL_BAUGR, Some("blast-radius"), args)),
        Cmd::Project { args } => Some((TOOL_BAUGR, Some("project"), args)),
        Cmd::Graph { args } => Some((TOOL_BAUGR, Some("graph"), args)),
        Cmd::Resolve { args } => Some((TOOL_BAUGR, Some("resolve"), args)),
        Cmd::Drt { args } => Some((TOOL_BAUGR, Some("drt"), args)),
        Cmd::Doc { args } => Some((TOOL_BAUGR_DOC, None, args)),
        Cmd::Pull { args } => Some((TOOL_PULL, None, args)),
        Cmd::Cap { args } => Some((TOOL_CAP, None, args)),
        Cmd::Prof { args } => Some((TOOL_NIXPROF, None, args)),
        Cmd::Tools { .. } => None,
    }
}

fn exec_tool(
    spec: ToolSpec,
    subcommand: Option<&str>,
    args: &[String],
) -> Result<(), DispatchError> {
    let bin = resolve_tool(spec).ok_or(DispatchError::ToolNotFound {
        binary: spec.binary,
        env_var: spec.env_var,
    })?;

    let mut command = Command::new(&bin);
    if let Some(sub) = subcommand {
        // Place `baugr` global flags (`--root <dir>`, `--strict-schemas`, `--json`) seamlessly
        // whether the user placed them before or after the subcommand (baugr accepts global flags anywhere).
        command.arg(sub);
    }
    command.args(args);

    let err = command.exec();
    Err(DispatchError::Exec {
        path: bin.display().to_string(),
        source: err,
    })
}

fn run(cli: &Cli) -> Result<(), DispatchError> {
    if let Cmd::Tools { json } = &cli.command {
        let mut tools = BTreeMap::new();
        for spec in TOOLS {
            let resolved = resolve_tool(spec).map(|p| p.display().to_string());
            tools.insert(spec.binary.to_string(), resolved);
        }
        if *json {
            println!(
                "{}",
                serde_json::to_string_pretty(&ToolDiscovery { tools })?
            );
        } else {
            for (name, path) in &tools {
                println!(
                    "{name:<12} {}",
                    path.as_deref().unwrap_or("<not found in PATH>")
                );
            }
        }
        return Ok(());
    }

    if let Some((spec, sub, args)) = route_command(&cli.command) {
        exec_tool(spec, sub, args)?;
    }
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("verft error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_every_ecosystem_subcommand_cleanly() {
        let c1 = Cli::parse_from(["verft", "check", "--root", "./foo"]);
        let (spec1, sub1, args1) = route_command(&c1.command).unwrap();
        assert_eq!(spec1.binary, "baugr");
        assert_eq!(sub1, Some("check"));
        assert_eq!(args1, &["--root", "./foo"]);

        let c2 = Cli::parse_from(["verft", "with", "plan", "sops-root"]);
        let (spec2, sub2, args2) = route_command(&c2.command).unwrap();
        assert_eq!(spec2.binary, "verft-cap");
        assert_eq!(sub2, None);
        assert_eq!(args2, &["plan", "sops-root"]);

        let c3 = Cli::parse_from(["verft", "pull", "status", "--json"]);
        let (spec3, sub3, args3) = route_command(&c3.command).unwrap();
        assert_eq!(spec3.binary, "verft-pull");
        assert_eq!(sub3, None);
        assert_eq!(args3, &["status", "--json"]);

        let c4 = Cli::parse_from(["verft", "prof", "cache-diff", "--flake-all"]);
        let (spec4, sub4, args4) = route_command(&c4.command).unwrap();
        assert_eq!(spec4.binary, "nixprof");
        assert_eq!(sub4, None);
        assert_eq!(args4, &["cache-diff", "--flake-all"]);

        let c5 = Cli::parse_from(["verft", "doc", "--out", "/tmp/d"]);
        let (spec5, sub5, args5) = route_command(&c5.command).unwrap();
        assert_eq!(spec5.binary, "baugr-doc");
        assert_eq!(sub5, None);
        assert_eq!(args5, &["--out", "/tmp/d"]);
    }
}
