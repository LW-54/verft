//! Kernel-grade Linux `CLONE_NEWUSER | CLONE_NEWNS` private RAM `tmpfs` & `PR_SET_PDEATHSIG(SIGKILL)`
//! isolation primitives (`#![forbid(unsafe_code)]`, 100% safe via `rustix`).
//!
//! Directly realizes `quint/capability_session.qnt`'s `kernel_mount_ns` mechanism so that even
//! under hard `SIGKILL` (`kill -9`), zero secret files remain on host `/run` and no orphan
//! `ssh-agent` survives.

use std::ffi::CString;
use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use rustix::mount::{MountFlags, mount};
use rustix::process::{Signal, getgid, getpid, getppid, getuid, set_parent_process_death_signal};
#[allow(deprecated)]
use rustix::thread::{UnshareFlags, unshare};
use thiserror::Error;

/// Isolation setup or execution errors.
#[derive(Debug, Error)]
pub enum IsolateError {
    /// Filesystem I/O failure.
    #[error("isolation I/O error at {path}: {source}")]
    Io {
        /// Path involved.
        path: String,
        /// Cause.
        #[source]
        source: std::io::Error,
    },
    /// Linux `unshare(CLONE_NEWUSER | CLONE_NEWNS)` failed.
    #[error("unshare(CLONE_NEWUSER | CLONE_NEWNS) failed: {0}")]
    Unshare(String),
    /// Mounting the private RAM `tmpfs` failed.
    #[error("mount private tmpfs at {path} failed: {reason}")]
    Mount {
        /// Target mountpoint.
        path: String,
        /// Kernel errno message.
        reason: String,
    },
    /// `prctl(PR_SET_PDEATHSIG, SIGKILL)` failed.
    #[error("PR_SET_PDEATHSIG failed: {0}")]
    Pdeathsig(String),
    /// Parent died between `fork` and `exec` (fork-race guard triggered).
    #[error("parent process {expected} exited before helper exec")]
    ParentAlreadyExited {
        /// Expected supervisor PID.
        expected: u32,
    },
    /// Helper command failed to spawn or exec.
    #[error("command `{cmd}` failed: {reason}")]
    Command {
        /// Command name.
        cmd: String,
        /// Error detail.
        reason: String,
    },
}

/// Active isolation mode reported in structured audit events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IsolationMode {
    /// Production kernel-grade `CLONE_NEWNS` private RAM `tmpfs` + `PR_SET_PDEATHSIG(SIGKILL)`.
    KernelMountNs,
    /// Explicit test-only fallback when the container kernel blocks `CLONE_NEWUSER`.
    UnisolatedTestFallback,
}

impl IsolationMode {
    /// Returns the canonical machine label matching `quint/capability_session.qnt`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KernelMountNs => "kernel_mount_ns",
            Self::UnisolatedTestFallback => "unisolated_test_fallback",
        }
    }
}

/// Unshares a private Linux user + mount namespace and mounts a `0700` RAM-only `tmpfs` on `mount_dir`.
///
/// The host mount namespace NEVER sees files written into `mount_dir`, and the Linux kernel
/// atomically destroys and frees the `tmpfs` the instant the last process in the namespace exits
/// or receives `SIGKILL`.
///
/// # Errors
///
/// Returns [`IsolateError`] if user/mount namespace creation or `tmpfs` mounting is denied.
pub fn enter_private_tmpfs_namespace(mount_dir: &Path, size_mb: u32) -> Result<(), IsolateError> {
    let uid = getuid().as_raw();
    let gid = getgid().as_raw();

    fs::create_dir_all(mount_dir).map_err(|source| IsolateError::Io {
        path: mount_dir.display().to_string(),
        source,
    })?;
    fs::set_permissions(mount_dir, fs::Permissions::from_mode(0o700)).map_err(|source| {
        IsolateError::Io {
            path: mount_dir.display().to_string(),
            source,
        }
    })?;

    // Sound: `verft-cap` is strictly single-threaded (zero `thread::spawn` calls in this crate).
    #[allow(deprecated)]
    unshare(UnshareFlags::NEWUSER | UnshareFlags::NEWNS)
        .map_err(|e| IsolateError::Unshare(e.to_string()))?;

    // Map current UID/GID 1:1 inside the new user namespace.
    // Linux requires writing "deny" to /proc/self/setgroups before writing gid_map unprivileged.
    fs::write("/proc/self/setgroups", b"deny\n").map_err(|source| IsolateError::Io {
        path: "/proc/self/setgroups".to_string(),
        source,
    })?;
    fs::write("/proc/self/uid_map", format!("{uid} {uid} 1\n")).map_err(|source| {
        IsolateError::Io {
            path: "/proc/self/uid_map".to_string(),
            source,
        }
    })?;
    fs::write("/proc/self/gid_map", format!("{gid} {gid} 1\n")).map_err(|source| {
        IsolateError::Io {
            path: "/proc/self/gid_map".to_string(),
            source,
        }
    })?;

    let opts =
        CString::new(format!("size={size_mb}m,mode=0700")).map_err(|e| IsolateError::Mount {
            path: mount_dir.display().to_string(),
            reason: e.to_string(),
        })?;

    mount(
        "verft-cap-ram",
        mount_dir,
        "tmpfs",
        MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC,
        opts.as_c_str(),
    )
    .map_err(|e| IsolateError::Mount {
        path: mount_dir.display().to_string(),
        reason: e.to_string(),
    })?;

    Ok(())
}

/// Safely configures `PR_SET_PDEATHSIG(SIGKILL)`, guards against the parent-death fork race,
/// and `exec`s `cmd` (replacing the current process with zero `unsafe` code).
///
/// # Errors
///
/// Returns [`IsolateError`] if `prctl` fails, the parent already died, or `exec` fails.
pub fn run_pdeathsig_exec(expected_ppid: u32, cmd: &[String]) -> Result<(), IsolateError> {
    let Some((prog, args)) = cmd.split_first() else {
        return Err(IsolateError::Command {
            cmd: String::new(),
            reason: "empty command passed to __pdeathsig-exec".to_string(),
        });
    };

    set_parent_process_death_signal(Some(Signal::KILL))
        .map_err(|e| IsolateError::Pdeathsig(e.to_string()))?;

    let observed_ppid = getppid().map(|p| u32::try_from(p.as_raw_nonzero().get()).unwrap_or(0));
    if observed_ppid != Some(expected_ppid) {
        return Err(IsolateError::ParentAlreadyExited {
            expected: expected_ppid,
        });
    }

    let err = Command::new(prog).args(args).exec();
    Err(IsolateError::Command {
        cmd: prog.clone(),
        reason: err.to_string(),
    })
}

/// Spawns a session-scoped `ssh-agent` attached via `PR_SET_PDEATHSIG(SIGKILL)` whose Unix
/// domain socket lives exclusively inside `tmpfs_dir`.
///
/// # Errors
///
/// Returns [`IsolateError`] if `ssh-agent` fails to launch or its socket never becomes ready.
pub fn spawn_scoped_ssh_agent(tmpfs_dir: &Path) -> Result<(Child, PathBuf), IsolateError> {
    let sock_path = tmpfs_dir.join("ssh-agent.sock");
    let exe = std::env::current_exe().map_err(|source| IsolateError::Io {
        path: "current_exe".to_string(),
        source,
    })?;
    let self_pid = u32::try_from(getpid().as_raw_nonzero().get()).unwrap_or(0);

    let mut child = Command::new(&exe)
        .args([
            "__pdeathsig-exec",
            "--parent-pid",
            &self_pid.to_string(),
            "--",
            "ssh-agent",
            "-D",
            "-a",
        ])
        .arg(&sock_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| IsolateError::Command {
            cmd: "ssh-agent".to_string(),
            reason: e.to_string(),
        })?;

    let start = Instant::now();
    let max_wait = Duration::from_secs(2);
    while start.elapsed() < max_wait {
        if sock_path.exists() {
            return Ok((child, sock_path));
        }
        if let Ok(Some(status)) = child.try_wait() {
            return Err(IsolateError::Command {
                cmd: "ssh-agent".to_string(),
                reason: format!("exited prematurely with {status}"),
            });
        }
        thread::sleep(Duration::from_millis(20));
    }

    let _ = child.kill();
    let _ = child.wait();
    Err(IsolateError::Command {
        cmd: "ssh-agent".to_string(),
        reason: format!("timed out waiting for socket {}", sock_path.display()),
    })
}

/// Loads a private SSH key into the scoped `ssh-agent` via `ssh-add -t <ttl> -` stdin pipe.
///
/// # Errors
///
/// Returns [`IsolateError`] if `ssh-add` fails to spawn or rejects the key material.
pub fn add_ssh_key_to_agent(
    sock_path: &Path,
    key_material: &[u8],
    ttl_seconds: u64,
) -> Result<(), IsolateError> {
    let mut child = Command::new("ssh-add")
        .args(["-t", &ttl_seconds.to_string(), "-"])
        .env("SSH_AUTH_SOCK", sock_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| IsolateError::Command {
            cmd: "ssh-add".to_string(),
            reason: e.to_string(),
        })?;

    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(key_material)
            .map_err(|source| IsolateError::Io {
                path: "ssh-add stdin".to_string(),
                source,
            })?;
    }

    let output = child
        .wait_with_output()
        .map_err(|e| IsolateError::Command {
            cmd: "ssh-add".to_string(),
            reason: e.to_string(),
        })?;

    if output.status.success() {
        Ok(())
    } else {
        Err(IsolateError::Command {
            cmd: "ssh-add".to_string(),
            reason: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        })
    }
}

/// Writes `bytes` into `tmpfs_dir/filename` with strict `0600` permissions.
///
/// # Errors
///
/// Returns [`IsolateError::Io`] if the filename contains path separators or writing fails.
pub fn write_secret_ram_file(
    tmpfs_dir: &Path,
    filename: &str,
    bytes: &[u8],
) -> Result<PathBuf, IsolateError> {
    if filename.is_empty() || filename.contains('/') || filename.contains("..") {
        return Err(IsolateError::Command {
            cmd: "ram_file".to_string(),
            reason: format!("invalid ram_file name `{filename}`"),
        });
    }
    let path = tmpfs_dir.join(filename);
    let mut f = File::create(&path).map_err(|source| IsolateError::Io {
        path: path.display().to_string(),
        source,
    })?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).map_err(|source| {
        IsolateError::Io {
            path: path.display().to_string(),
            source,
        }
    })?;
    f.write_all(bytes).map_err(|source| IsolateError::Io {
        path: path.display().to_string(),
        source,
    })?;
    Ok(path)
}
