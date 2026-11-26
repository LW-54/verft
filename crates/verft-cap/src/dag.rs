//! Declarative `capabilities/*.toml` DAG resolver, deduplicator, posture & conflict enforcer.
//!
//! Directly realizes `quint/capability_session.qnt` policy/posture/TTL invariants.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Active session network/trust posture (`quint/capability_session.qnt::Posture`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Posture {
    /// Connected session (disallows offline-only break-glass capabilities).
    Online,
    /// Air-gapped / offline session (disallows online-only capabilities).
    Offline,
}

/// Posture compatibility declared by a capability manifest.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CapPosture {
    /// Allowed in both `online` and `offline` postures.
    #[default]
    Any,
    /// Allowed strictly in `online` posture.
    Online,
    /// Allowed strictly in `offline` posture (e.g. cold break-glass).
    Offline,
}

impl CapPosture {
    /// Returns `true` iff this capability is compatible with `session_posture`.
    #[must_use]
    pub const fn allows(self, session_posture: Posture) -> bool {
        match (self, session_posture) {
            (Self::Any, _)
            | (Self::Online, Posture::Online)
            | (Self::Offline, Posture::Offline) => true,
            (Self::Online, Posture::Offline) | (Self::Offline, Posture::Online) => false,
        }
    }
}

/// Mechanism by which a capability materializes a secret inside the isolated session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProvideKind {
    /// Export resolved value as an environment variable to the child process.
    Env,
    /// Write resolved value to a `0600` file inside the private `CLONE_NEWNS` RAM `tmpfs`
    /// and export its path via `name`.
    RamFile,
    /// Load private SSH key material into the session's scoped `PR_SET_PDEATHSIG` `ssh-agent`
    /// with `-t <ttl>`.
    SshKey,
}

/// Single secret/artifact provisioning entry declared inside `[[provides]]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvideSpec {
    /// Provisioning mechanism (`env`, `ram_file`, or `ssh_key`).
    pub kind: ProvideKind,
    /// Environment variable name (`env`/`ram_file`) or key label (`ssh_key`).
    pub name: String,
    /// Optional relative filename inside the private RAM `tmpfs` (for `ram_file`).
    #[serde(default)]
    pub filename: Option<String>,
    /// Optional command whose stdout supplies the material (executed once per capability).
    #[serde(default)]
    pub command: Vec<String>,
    /// Optional local file path (e.g. cold recovery medium) copied into RAM `tmpfs`.
    #[serde(default)]
    pub file_from: Option<PathBuf>,
    /// Optional environment variable name from which to copy the value.
    #[serde(default)]
    pub env_from: Option<String>,
    /// Optional literal value (useful for non-secret config or unit tests).
    #[serde(default)]
    pub static_value: Option<String>,
}

/// Declarative capability manifest parsed from `capabilities/*.toml`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilitySpec {
    /// Unique capability identifier (e.g. `sops-root`, `github-cli`, `breakglass`).
    pub id: String,
    /// Concise human-readable description.
    #[serde(default)]
    pub description: String,
    /// Allowed session posture (`any`, `online`, `offline`).
    #[serde(default)]
    pub posture: CapPosture,
    /// Prerequisite capability IDs resolved & deduplicated before this capability.
    #[serde(default)]
    pub requires: Vec<String>,
    /// Mutually exclusive capability IDs forbidden in the same session.
    #[serde(default)]
    pub conflicts: Vec<String>,
    /// Maximum lifetime of this capability in seconds (default: 1800s / 30 min).
    #[serde(default = "default_ttl")]
    pub ttl_seconds: u64,
    /// Explicitly request the scoped RAM-tmpfs `ssh-agent` even if no `ssh_key` provider is declared.
    #[serde(default)]
    pub ssh_agent: bool,
    /// Materialized secrets/env/SSH keys provided by this capability.
    #[serde(default)]
    pub provides: Vec<ProvideSpec>,
}

const fn default_ttl() -> u64 {
    1_800
}

/// Validated, topologically ordered, deduplicated session execution plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct SessionPlan {
    /// Deduplicated capability IDs in topological dependency order (prerequisites first).
    pub ordered_ids: Vec<String>,
    /// Active session posture.
    pub posture: Posture,
    /// Effective bounded session TTL (minimum across all capabilities & optional CLI cap).
    pub effective_ttl_seconds: u64,
    /// Whether this session requires the scoped `PR_SET_PDEATHSIG` `ssh-agent`.
    pub needs_ssh_agent: bool,
}

/// Deterministic errors during capability loading or DAG/posture/conflict validation.
#[derive(Debug, Error)]
pub enum DagError {
    /// Filesystem I/O error reading `capabilities/*.toml`.
    #[error("I/O error at {path}: {source}")]
    Io {
        /// Path that failed.
        path: String,
        /// Cause.
        #[source]
        source: std::io::Error,
    },
    /// TOML parse error in a capability manifest.
    #[error("TOML parse error in {path}: {source}")]
    Toml {
        /// File path.
        path: String,
        /// Cause.
        #[source]
        source: toml::de::Error,
    },
    /// No capabilities were requested.
    #[error("at least one capability ID must be requested")]
    EmptyRequest,
    /// Requested or required capability ID does not exist in the catalog.
    #[error("unknown capability `{0}`")]
    UnknownCapability(String),
    /// Cyclic dependency in `requires`.
    #[error("capability dependency cycle detected involving `{0}`")]
    Cycle(String),
    /// Capability incompatible with the active session posture (`invPostureMatchesCaps`).
    #[error(
        "capability `{cap_id}` requires posture `{required:?}`, incompatible with session posture `{session:?}`"
    )]
    PostureMismatch {
        /// Offending capability ID.
        cap_id: String,
        /// Required posture.
        required: CapPosture,
        /// Session posture.
        session: Posture,
    },
    /// Two capabilities in the resolved closure declare a mutual conflict.
    #[error("capability conflict: `{left}` cannot coexist with `{right}` in the same session")]
    Conflict {
        /// First capability ID.
        left: String,
        /// Conflicting capability ID.
        right: String,
    },
    /// Effective TTL would be zero.
    #[error("effective session TTL must be at least 1 second")]
    ZeroTtl,
}

/// Recursively discovers and loads all `*.toml` capability manifests under `dir`.
///
/// # Errors
///
/// Returns [`DagError`] on I/O or TOML syntax errors.
pub fn load_catalog(dir: &Path) -> Result<BTreeMap<String, CapabilitySpec>, DagError> {
    let mut catalog = BTreeMap::new();
    if !dir.is_dir() {
        return Ok(catalog);
    }
    walk_toml(dir, &mut catalog)?;
    Ok(catalog)
}

fn walk_toml(dir: &Path, catalog: &mut BTreeMap<String, CapabilitySpec>) -> Result<(), DagError> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|source| DagError::Io {
            path: dir.display().to_string(),
            source,
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|source| DagError::Io {
            path: dir.display().to_string(),
            source,
        })?
        .into_iter()
        .map(|e| e.path())
        .collect();
    entries.sort();

    for path in entries {
        if path.is_dir() {
            walk_toml(&path, catalog)?;
        } else if path.extension().and_then(|s| s.to_str()) == Some("toml") {
            let raw = fs::read_to_string(&path).map_err(|source| DagError::Io {
                path: path.display().to_string(),
                source,
            })?;
            let spec: CapabilitySpec = toml::from_str(&raw).map_err(|source| DagError::Toml {
                path: path.display().to_string(),
                source,
            })?;
            catalog.insert(spec.id.clone(), spec);
        }
    }
    Ok(())
}

/// Resolves requested capabilities into a deduplicated topological [`SessionPlan`].
///
/// Enforces:
/// - Acyclic prerequisite DAG with deduplication (each shared dependency unlocked once)
/// - Posture compatibility (`invPostureMatchesCaps`)
/// - Symmetric conflict exclusion (`invBreakglassMutuallyExclusiveWithOnline`)
/// - Minimum bounded TTL (`invTtlBounded`)
///
/// # Errors
///
/// Returns [`DagError`] if any capability is missing, cyclic, conflicting, or posture-incompatible.
pub fn resolve_plan(
    catalog: &BTreeMap<String, CapabilitySpec>,
    requested: &[String],
    posture: Posture,
    ttl_override: Option<u64>,
) -> Result<SessionPlan, DagError> {
    if requested.is_empty() {
        return Err(DagError::EmptyRequest);
    }

    let mut visiting = BTreeSet::new();
    let mut visited = BTreeSet::new();
    let mut ordered_ids = Vec::new();

    for id in requested {
        dfs_visit(catalog, id, &mut visiting, &mut visited, &mut ordered_ids)?;
    }

    let mut effective_ttl = ttl_override.unwrap_or(u64::MAX);
    let mut needs_ssh_agent = false;

    for id in &ordered_ids {
        let spec = catalog
            .get(id)
            .ok_or_else(|| DagError::UnknownCapability(id.clone()))?;

        if !spec.posture.allows(posture) {
            return Err(DagError::PostureMismatch {
                cap_id: spec.id.clone(),
                required: spec.posture,
                session: posture,
            });
        }

        for conflict_id in &spec.conflicts {
            if visited.contains(conflict_id) {
                return Err(DagError::Conflict {
                    left: spec.id.clone(),
                    right: conflict_id.clone(),
                });
            }
        }

        effective_ttl = effective_ttl.min(spec.ttl_seconds);
        if spec.ssh_agent || spec.provides.iter().any(|p| p.kind == ProvideKind::SshKey) {
            needs_ssh_agent = true;
        }
    }

    if effective_ttl == 0 || effective_ttl == u64::MAX {
        return Err(DagError::ZeroTtl);
    }

    Ok(SessionPlan {
        ordered_ids,
        posture,
        effective_ttl_seconds: effective_ttl,
        needs_ssh_agent,
    })
}

fn dfs_visit(
    catalog: &BTreeMap<String, CapabilitySpec>,
    id: &str,
    visiting: &mut BTreeSet<String>,
    visited: &mut BTreeSet<String>,
    ordered: &mut Vec<String>,
) -> Result<(), DagError> {
    if visited.contains(id) {
        return Ok(());
    }
    if !visiting.insert(id.to_string()) {
        return Err(DagError::Cycle(id.to_string()));
    }
    let spec = catalog
        .get(id)
        .ok_or_else(|| DagError::UnknownCapability(id.to_string()))?;

    for req in &spec.requires {
        dfs_visit(catalog, req, visiting, visited, ordered)?;
    }

    visiting.remove(id);
    visited.insert(id.to_string());
    ordered.push(id.to_string());
    Ok(())
}
