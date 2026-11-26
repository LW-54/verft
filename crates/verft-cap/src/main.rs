//! **`verft-cap`** — Linux `CLONE_NEWNS` + `PR_SET_PDEATHSIG` ephemeral capability supervisor
//! (`ADR-0016` / `ADR-0017`).
//!
//! Directly realizes `quint/capability_session.qnt`:
//! - Declarative `capabilities/*.toml` topological DAG resolution & deduplication
//! - Posture (`online` vs `offline`) & symmetric `conflicts` enforcement
//! - Optional `baugr explain <actor> assume-capability <cap>` Cedar `L3+` policy gate
//! - Kernel-owned `unshare(CLONE_NEWUSER | CLONE_NEWNS)` private RAM `tmpfs` (zero host `/run` files)
//! - Scoped additive `ssh-agent` attached via `PR_SET_PDEATHSIG(SIGKILL)`
//! - Bounded TTL watchdog & secret-free Observability 2.0 wide audit events

mod dag;
mod isolate;

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use serde::Serialize;
use thiserror::Error;

use crate::dag::{
    CapabilitySpec, DagError, Posture, ProvideKind, ProvideSpec, load_catalog, resolve_plan,
};
use crate::isolate::{
    IsolateError, IsolationMode, add_ssh_key_to_agent, enter_private_tmpfs_namespace,
    run_pdeathsig_exec, spawn_scoped_ssh_agent, write_secret_ram_file,
};

#[derive(Debug, Parser)]
#[command(
    name = "verft-cap",
    version,
    about = "Linux CLONE_NEWNS + PR_SET_PDEATHSIG ephemeral capability session supervisor"
)]
struct Cli {
    /// Emit machine-readable JSON output where applicable.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Cmd,
}

#[derive(Debug, Subcommand)]
enum Cmd {
    /// Resolve capabilities, enter a private `CLONE_NEWNS` RAM `tmpfs`, and run a command or shell.
    Run {
        /// Directory containing `*.toml` capability manifests.
        #[arg(long, default_value = "capabilities")]
        cap_dir: PathBuf,
        /// Active session posture (`online` or `offline`).
        #[arg(long, value_enum, default_value_t = Posture::Online)]
        posture: Posture,
        /// Optional maximum session TTL override in seconds.
        #[arg(long)]
        ttl: Option<u64>,
        /// Optional actor principal ID (required when `--baugr-root` is enabled).
        #[arg(long, default_value = "human")]
        actor: String,
        /// Optional repeatable Baugr root directories to enforce Cedar `assume-capability` policies.
        #[arg(long = "baugr-root")]
        baugr_roots: Vec<PathBuf>,
        /// Path or binary name for `baugr` when `--baugr-root` is set.
        #[arg(long, default_value = "baugr")]
        baugr_bin: PathBuf,
        /// Size of the private RAM `tmpfs` in MiB.
        #[arg(long, default_value_t = 16)]
        tmpfs_size_mb: u32,
        /// Emit a secret-free Observability 2.0 wide audit JSON event on stderr upon exit.
        #[arg(long)]
        audit_json: bool,
        /// TEST-ONLY: permit falling back to a cleaned local temp directory if the container kernel
        /// blocks unprivileged `CLONE_NEWUSER`. Never use in production (`capability_session_naive`!).
        #[arg(long, hide = true)]
        allow_unisolated_test_fallback: bool,
        /// Requested capability IDs followed optionally by `-- <command> [args...]`.
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Dry-run capability DAG resolution, deduplication, posture/conflict checks, and TTL calculation.
    Plan {
        /// Directory containing `*.toml` capability manifests.
        #[arg(long, default_value = "capabilities")]
        cap_dir: PathBuf,
        /// Active session posture (`online` or `offline`).
        #[arg(long, value_enum, default_value_t = Posture::Online)]
        posture: Posture,
        /// Optional maximum session TTL override in seconds.
        #[arg(long)]
        ttl: Option<u64>,
        /// Requested capability IDs.
        #[arg(required = true)]
        capabilities: Vec<String>,
    },
    /// List all discovered capabilities in `--cap-dir`.
    List {
        /// Directory containing `*.toml` capability manifests.
        #[arg(long, default_value = "capabilities")]
        cap_dir: PathBuf,
    },
    /// Internal safe helper setting `PR_SET_PDEATHSIG(SIGKILL)` before `exec` (zero `unsafe`).
    #[command(name = "__pdeathsig-exec", hide = true)]
    PdeathsigExec {
        /// Expected supervisor parent PID (closes fork-race).
        #[arg(long)]
        parent_pid: u32,
        /// Target command and arguments.
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },
}

#[derive(Debug, Error)]
enum CapError {
    #[error(transparent)]
    Dag(#[from] DagError),
    #[error(transparent)]
    Isolate(#[from] IsolateError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Cedar policy denied actor `{actor}` capability `{cap_id}`: {detail}")]
    PolicyDenied {
        actor: String,
        cap_id: String,
        detail: String,
    },
    #[error("provider `{name}` in capability `{cap_id}` failed: {reason}")]
    Provider {
        cap_id: String,
        name: String,
        reason: String,
    },
}

/// Secret-free Observability 2.0 wide audit record emitted when `--audit-json` is set.
#[derive(Debug, Serialize)]
struct AuditEvent {
    event: &'static str,
    actor: String,
    posture: Posture,
    isolation: &'static str,
    capabilities: Vec<String>,
    ttl_seconds: u64,
    ssh_agent: bool,
    timed_out: bool,
    duration_ms: u64,
    exit_code: i32,
}

fn split_caps_and_cmd(raw_args: &[String]) -> (Vec<String>, Vec<String>) {
    raw_args.iter().position(|a| a == "--").map_or_else(
        || (raw_args.to_vec(), Vec::new()),
        |pos| {
            let caps = raw_args.get(..pos).unwrap_or_default().to_vec();
            let cmd = raw_args
                .get(pos.saturating_add(1)..)
                .unwrap_or_default()
                .to_vec();
            (caps, cmd)
        },
    )
}

fn check_baugr_policy(
    baugr_bin: &Path,
    baugr_roots: &[PathBuf],
    actor: &str,
    cap_ids: &[String],
) -> Result<(), CapError> {
    if baugr_roots.is_empty() {
        return Ok(());
    }
    for cap_id in cap_ids {
        let mut cmd = Command::new(baugr_bin);
        for root in baugr_roots {
            cmd.arg("--root").arg(root);
        }
        cmd.args(["explain", actor, "assume-capability", cap_id]);
        let out = cmd.output().map_err(|e| CapError::PolicyDenied {
            actor: actor.to_string(),
            cap_id: cap_id.clone(),
            detail: format!("failed to invoke `{}`: {e}", baugr_bin.display()),
        })?;
        if !out.status.success() {
            let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let stdout_msg = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let detail = if msg.is_empty() { stdout_msg } else { msg };
            return Err(CapError::PolicyDenied {
                actor: actor.to_string(),
                cap_id: cap_id.clone(),
                detail,
            });
        }
    }
    Ok(())
}

fn resolve_provider_bytes(
    cap_id: &str,
    spec: &ProvideSpec,
    accumulated_env: &BTreeMap<String, String>,
) -> Result<Vec<u8>, CapError> {
    if let Some(val) = &spec.static_value {
        return Ok(val.as_bytes().to_vec());
    }
    if let Some(var_name) = &spec.env_from {
        if let Some(v) = accumulated_env.get(var_name) {
            return Ok(v.as_bytes().to_vec());
        }
        return env::var(var_name)
            .map(String::into_bytes)
            .map_err(|_| CapError::Provider {
                cap_id: cap_id.to_string(),
                name: spec.name.clone(),
                reason: format!("environment variable `{var_name}` not set"),
            });
    }
    if let Some(path) = &spec.file_from {
        return fs::read(path).map_err(|e| CapError::Provider {
            cap_id: cap_id.to_string(),
            name: spec.name.clone(),
            reason: format!("failed to read `{}`: {e}", path.display()),
        });
    }
    if let Some((prog, args)) = spec.command.split_first() {
        let out = Command::new(prog)
            .args(args)
            .envs(accumulated_env)
            .output()
            .map_err(|e| CapError::Provider {
                cap_id: cap_id.to_string(),
                name: spec.name.clone(),
                reason: format!("spawn `{prog}` failed: {e}"),
            })?;
        if !out.status.success() {
            return Err(CapError::Provider {
                cap_id: cap_id.to_string(),
                name: spec.name.clone(),
                reason: format!(
                    "`{prog}` exited with {}: {}",
                    out.status,
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
            });
        }
        return Ok(out.stdout);
    }
    Err(CapError::Provider {
        cap_id: cap_id.to_string(),
        name: spec.name.clone(),
        reason:
            "provider must specify one of `command`, `file_from`, `env_from`, or `static_value`"
                .to_string(),
    })
}

fn session_mount_dir() -> PathBuf {
    let base = env::var_os("XDG_RUNTIME_DIR").map_or_else(env::temp_dir, PathBuf::from);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    base.join(format!("verft-cap-{}-{nanos}", std::process::id()))
}

fn wait_with_ttl(child: &mut Child, ttl_seconds: u64) -> Result<(i32, bool), std::io::Error> {
    let start = Instant::now();
    let max_dur = Duration::from_secs(ttl_seconds);
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok((status.code().unwrap_or(1), false));
        }
        if start.elapsed() >= max_dur {
            let _ = child.kill();
            let _ = child.wait();
            return Ok((124, true));
        }
        thread::sleep(Duration::from_millis(25));
    }
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn cmd_run(
    cap_dir: &Path,
    posture: Posture,
    ttl: Option<u64>,
    actor: &str,
    baugr_roots: &[PathBuf],
    baugr_bin: &Path,
    tmpfs_size_mb: u32,
    audit_json: bool,
    allow_unisolated_test_fallback: bool,
    raw_args: &[String],
) -> Result<u8, CapError> {
    let t0 = Instant::now();
    let (requested_caps, child_cmd) = split_caps_and_cmd(raw_args);
    let catalog = load_catalog(cap_dir)?;
    let plan = resolve_plan(&catalog, &requested_caps, posture, ttl)?;

    // Enforce Cedar `L3+` policy BEFORE entering namespace or unlocking any secrets.
    check_baugr_policy(baugr_bin, baugr_roots, actor, &plan.ordered_ids)?;

    let mount_dir = session_mount_dir();
    let isolation_mode = match enter_private_tmpfs_namespace(&mount_dir, tmpfs_size_mb) {
        Ok(()) => IsolationMode::KernelMountNs,
        Err(err) if allow_unisolated_test_fallback => {
            eprintln!(
                "verft-cap WARNING: kernel_mount_ns unavailable ({err}); using unisolated_test_fallback"
            );
            fs::create_dir_all(&mount_dir)?;
            IsolationMode::UnisolatedTestFallback
        }
        Err(err) => return Err(CapError::Isolate(err)),
    };

    let (ssh_agent_child, ssh_auth_sock) = if plan.needs_ssh_agent {
        let (agent_child, sock) = spawn_scoped_ssh_agent(&mount_dir)?;
        (Some(agent_child), Some(sock))
    } else {
        (None, None)
    };

    let mut child_env: BTreeMap<String, String> = BTreeMap::new();
    child_env.insert("VERFT_CAP_SESSION".to_string(), plan.ordered_ids.join(","));
    child_env.insert(
        "VERFT_CAP_POSTURE".to_string(),
        match plan.posture {
            Posture::Online => "online",
            Posture::Offline => "offline",
        }
        .to_string(),
    );
    child_env.insert(
        "VERFT_CAP_ISOLATION".to_string(),
        isolation_mode.as_str().to_string(),
    );
    if let Some(sock) = &ssh_auth_sock {
        child_env.insert("SSH_AUTH_SOCK".to_string(), sock.display().to_string());
    }

    for cap_id in &plan.ordered_ids {
        let Some(spec) = catalog.get(cap_id) else {
            continue;
        };
        for prov in &spec.provides {
            let bytes = resolve_provider_bytes(cap_id, prov, &child_env)?;
            match prov.kind {
                ProvideKind::Env => {
                    let val = String::from_utf8_lossy(&bytes)
                        .trim_end_matches(['\r', '\n'])
                        .to_string();
                    child_env.insert(prov.name.clone(), val);
                }
                ProvideKind::RamFile => {
                    let fname = prov
                        .filename
                        .clone()
                        .unwrap_or_else(|| format!("{cap_id}-{}", prov.name.to_lowercase()));
                    let path = write_secret_ram_file(&mount_dir, &fname, &bytes)?;
                    child_env.insert(prov.name.clone(), path.display().to_string());
                }
                ProvideKind::SshKey => {
                    if let Some(sock) = &ssh_auth_sock {
                        add_ssh_key_to_agent(sock, &bytes, plan.effective_ttl_seconds)?;
                    }
                }
            }
        }
    }

    let (prog, prog_args): (String, Vec<String>) =
        if let Some((first, rest)) = child_cmd.split_first() {
            (first.clone(), rest.to_vec())
        } else {
            let shell = env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_string());
            (shell, Vec::new())
        };

    let mut child = Command::new(&prog)
        .args(&prog_args)
        .envs(&child_env)
        .spawn()?;

    let (exit_code, timed_out) = wait_with_ttl(&mut child, plan.effective_ttl_seconds)?;

    if let Some(mut agent) = ssh_agent_child {
        let _ = agent.kill();
        let _ = agent.wait();
    }
    if isolation_mode == IsolationMode::UnisolatedTestFallback {
        let _ = fs::remove_dir_all(&mount_dir);
    } else {
        // Remove empty host mountpoint dir once the private mount namespace finishes.
        let _ = fs::remove_dir(&mount_dir);
    }

    if audit_json {
        let duration_ms = u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX);
        let event = AuditEvent {
            event: "cap_session",
            actor: actor.to_string(),
            posture: plan.posture,
            isolation: isolation_mode.as_str(),
            capabilities: plan.ordered_ids,
            ttl_seconds: plan.effective_ttl_seconds,
            ssh_agent: plan.needs_ssh_agent,
            timed_out,
            duration_ms,
            exit_code,
        };
        eprintln!("{}", serde_json::to_string(&event)?);
    }

    Ok(u8::try_from(exit_code.clamp(0, 255)).unwrap_or(1))
}

fn run(cli: &Cli) -> Result<u8, CapError> {
    match &cli.command {
        Cmd::Run {
            cap_dir,
            posture,
            ttl,
            actor,
            baugr_roots,
            baugr_bin,
            tmpfs_size_mb,
            audit_json,
            allow_unisolated_test_fallback,
            args,
        } => cmd_run(
            cap_dir,
            *posture,
            *ttl,
            actor,
            baugr_roots,
            baugr_bin,
            *tmpfs_size_mb,
            *audit_json,
            *allow_unisolated_test_fallback,
            args,
        ),
        Cmd::Plan {
            cap_dir,
            posture,
            ttl,
            capabilities,
        } => {
            let catalog = load_catalog(cap_dir)?;
            let plan = resolve_plan(&catalog, capabilities, *posture, *ttl)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&plan)?);
            } else {
                println!(
                    "Capabilities: [{}] | posture={:?} | ttl={}s | ssh_agent={}",
                    plan.ordered_ids.join(" -> "),
                    plan.posture,
                    plan.effective_ttl_seconds,
                    plan.needs_ssh_agent
                );
            }
            Ok(0)
        }
        Cmd::List { cap_dir } => {
            let catalog = load_catalog(cap_dir)?;
            if cli.json {
                let items: Vec<&CapabilitySpec> = catalog.values().collect();
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else {
                for spec in catalog.values() {
                    println!(
                        "{:<20} posture={:?} ttl={}s  {}",
                        spec.id, spec.posture, spec.ttl_seconds, spec.description
                    );
                }
            }
            Ok(0)
        }
        Cmd::PdeathsigExec { parent_pid, cmd } => {
            run_pdeathsig_exec(*parent_pid, cmd)?;
            Ok(0)
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("verft-cap error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dag::{CapPosture, CapabilitySpec, ProvideKind, ProvideSpec};

    fn sample_catalog() -> BTreeMap<String, CapabilitySpec> {
        let mut cat = BTreeMap::new();
        cat.insert(
            "vault-session".into(),
            CapabilitySpec {
                id: "vault-session".into(),
                description: "Root vault unlock".into(),
                posture: CapPosture::Online,
                requires: vec![],
                conflicts: vec!["breakglass".into()],
                ttl_seconds: 1_800,
                ssh_agent: false,
                provides: vec![],
            },
        );
        cat.insert(
            "sops-root".into(),
            CapabilitySpec {
                id: "sops-root".into(),
                description: "SOPS age root key".into(),
                posture: CapPosture::Any,
                requires: vec!["vault-session".into()],
                conflicts: vec![],
                ttl_seconds: 900,
                ssh_agent: false,
                provides: vec![ProvideSpec {
                    kind: ProvideKind::RamFile,
                    name: "SOPS_AGE_KEY_FILE".into(),
                    filename: Some("age.key".into()),
                    command: vec![],
                    file_from: None,
                    env_from: None,
                    static_value: Some("AGE-SECRET-KEY-TEST-ONLY".into()),
                }],
            },
        );
        cat.insert(
            "github-cli".into(),
            CapabilitySpec {
                id: "github-cli".into(),
                description: "Scoped GitHub CLI".into(),
                posture: CapPosture::Online,
                requires: vec!["sops-root".into()],
                conflicts: vec!["breakglass".into()],
                ttl_seconds: 600,
                ssh_agent: true,
                provides: vec![],
            },
        );
        cat.insert(
            "r2-admin".into(),
            CapabilitySpec {
                id: "r2-admin".into(),
                description: "R2 admin".into(),
                posture: CapPosture::Online,
                requires: vec!["sops-root".into()],
                conflicts: vec![],
                ttl_seconds: 1_200,
                ssh_agent: false,
                provides: vec![],
            },
        );
        cat.insert(
            "breakglass".into(),
            CapabilitySpec {
                id: "breakglass".into(),
                description: "Offline cold recovery key".into(),
                posture: CapPosture::Offline,
                requires: vec![],
                conflicts: vec!["github-cli".into(), "vault-session".into()],
                ttl_seconds: 300,
                ssh_agent: false,
                provides: vec![],
            },
        );
        cat
    }

    #[test]
    fn diamond_dag_deduplicates_and_bounds_ttl() {
        let cat = sample_catalog();
        let plan = resolve_plan(
            &cat,
            &["github-cli".into(), "r2-admin".into()],
            Posture::Online,
            None,
        )
        .unwrap();

        assert_eq!(
            plan.ordered_ids,
            vec!["vault-session", "sops-root", "github-cli", "r2-admin"]
        );
        assert_eq!(plan.effective_ttl_seconds, 600);
        assert!(plan.needs_ssh_agent);

        let capped =
            resolve_plan(&cat, &["github-cli".into()], Posture::Online, Some(120)).unwrap();
        assert_eq!(capped.effective_ttl_seconds, 120);
    }

    #[test]
    fn enforces_posture_conflicts_and_cycles() {
        let mut cat = sample_catalog();

        // Breakglass forbidden in online posture (`invPostureMatchesCaps`)
        assert!(matches!(
            resolve_plan(&cat, &["breakglass".into()], Posture::Online, None),
            Err(DagError::PostureMismatch { .. })
        ));

        // Online-only forbidden in offline posture
        assert!(matches!(
            resolve_plan(&cat, &["github-cli".into()], Posture::Offline, None),
            Err(DagError::PostureMismatch { .. })
        ));

        // Explicit conflict rejected even if posture made Any (`invBreakglassMutuallyExclusiveWithOnline`)
        cat.get_mut("breakglass").unwrap().posture = CapPosture::Any;
        assert!(matches!(
            resolve_plan(
                &cat,
                &["breakglass".into(), "github-cli".into()],
                Posture::Online,
                None
            ),
            Err(DagError::Conflict { .. })
        ));

        // Dependency cycle detected
        cat.insert(
            "cyc-a".into(),
            CapabilitySpec {
                id: "cyc-a".into(),
                description: String::new(),
                posture: CapPosture::Any,
                requires: vec!["cyc-b".into()],
                conflicts: vec![],
                ttl_seconds: 60,
                ssh_agent: false,
                provides: vec![],
            },
        );
        cat.insert(
            "cyc-b".into(),
            CapabilitySpec {
                id: "cyc-b".into(),
                description: String::new(),
                posture: CapPosture::Any,
                requires: vec!["cyc-a".into()],
                conflicts: vec![],
                ttl_seconds: 60,
                ssh_agent: false,
                provides: vec![],
            },
        );
        assert!(matches!(
            resolve_plan(&cat, &["cyc-a".into()], Posture::Online, None),
            Err(DagError::Cycle(_))
        ));
    }

    #[test]
    fn audit_event_contains_zero_secret_material() {
        let ev = AuditEvent {
            event: "cap_session",
            actor: "human".into(),
            posture: Posture::Online,
            isolation: IsolationMode::KernelMountNs.as_str(),
            capabilities: vec!["sops-root".into()],
            ttl_seconds: 300,
            ssh_agent: false,
            timed_out: false,
            duration_ms: 42,
            exit_code: 0,
        };
        let rendered = serde_json::to_string(&ev).unwrap();
        assert!(rendered.contains("\"isolation\":\"kernel_mount_ns\""));
        assert!(!rendered.contains("AGE-SECRET-KEY"));
    }
}
