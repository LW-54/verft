//! TUF `calibration.json` manifest verification, Ed25519 signing, and candidate evaluation.
//!
//! Directly realizes `quint/types.qnt::isCalibratedCandidate` and `quint/triadic_pull.qnt`.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::state::PullState;

/// Errors returned during TUF key parsing, signing, or manifest verification.
#[derive(Debug, Error)]
pub enum TufError {
    /// Underlying filesystem I/O failure.
    #[error("I/O error at {path}: {source}")]
    Io {
        /// Path that triggered the error.
        path: String,
        /// Cause.
        #[source]
        source: std::io::Error,
    },
    /// Invalid hexadecimal key or signature encoding.
    #[error("invalid hex encoding: {0}")]
    Hex(String),
    /// Invalid Ed25519 key material length or point.
    #[error("invalid Ed25519 key: {0}")]
    Key(String),
    /// Invalid Ed25519 signature bytes.
    #[error("invalid Ed25519 signature: {0}")]
    Signature(String),
}

/// Per-host closure entry inside `calibration.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostCalibration {
    /// Target Nix system tuple (e.g. `x86_64-linux`, `aarch64-linux`).
    pub system: String,
    /// NixOS system toplevel store path (`/nix/store/...`).
    pub toplevel: String,
}

/// Signed TUF calibration snapshot published by CI or offline human root (`ADR-0013`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalibrationManifest {
    /// Schema format version (currently `1`).
    pub version: u32,
    /// Strictly monotonic anti-downgrade calibration epoch.
    pub epoch: u64,
    /// Source Git revision that produced this calibration.
    pub git_rev: String,
    /// Unix timestamp (seconds) when the calibration was issued.
    pub issued_at: u64,
    /// Unix timestamp (seconds) after which this calibration is expired.
    pub expires_at: u64,
    /// Map of `host_id -> HostCalibration`.
    pub hosts: BTreeMap<String, HostCalibration>,
}

/// Deterministic decision returned by [`evaluate_candidate`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum CandidateVerdict {
    /// Candidate passed all cryptographic, freshness, monotonicity, and failure-history checks.
    Apply {
        /// Verified calibration manifest.
        manifest: CalibrationManifest,
        /// Target host calibration entry.
        host: HostCalibration,
        /// Zero-based index of the trusted signing key that verified the manifest.
        matched_key_index: usize,
    },
    /// Host is already converged on this epoch.
    AlreadyCurrent {
        /// Active epoch.
        epoch: u64,
    },
    /// Epoch previously failed probes or mid-switch crash (`invNeverReEntersFailedEpoch`).
    RejectedFailedEpoch {
        /// Previously failed epoch.
        epoch: u64,
    },
    /// Epoch is older than `max_seen_epoch` (anti-downgrade defense).
    RejectedDowngrade {
        /// Candidate epoch.
        manifest_epoch: u64,
        /// Highest previously observed epoch.
        max_seen_epoch: u64,
    },
    /// Epoch jump exceeds configured `--max-epoch-jump` safety cap.
    RejectedEpochJump {
        /// Candidate epoch.
        manifest_epoch: u64,
        /// Highest previously observed epoch.
        max_seen_epoch: u64,
        /// Configured maximum jump.
        max_jump: u64,
    },
    /// Manifest is expired or stale beyond `max_staleness_secs` (TUF freeze attack alert).
    FreezeDetected {
        /// Human-readable freeze explanation.
        reason: String,
    },
    /// Manifest does not contain an entry for this host.
    HostNotInManifest {
        /// Local host identifier.
        host_id: String,
    },
    /// Signature failed verification against every trusted public key (`invNeverActivatesForged`).
    InvalidSignature,
    /// Manifest JSON or store path is structurally malformed.
    InvalidManifest {
        /// Parse or validation error message.
        reason: String,
    },
}

/// Encodes raw bytes as lowercase hexadecimal.
#[must_use]
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: [char; 16] = [
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
    ];
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        let hi = usize::from(b >> 4);
        let lo = usize::from(b & 0x0f);
        if let (Some(&c1), Some(&c2)) = (HEX.get(hi), HEX.get(lo)) {
            out.push(c1);
            out.push(c2);
        }
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => b.checked_sub(b'0'),
        b'a'..=b'f' => b.checked_sub(b'a').and_then(|v| v.checked_add(10)),
        b'A'..=b'F' => b.checked_sub(b'A').and_then(|v| v.checked_add(10)),
        _ => None,
    }
}

/// Decodes a hexadecimal string (ignoring surrounding whitespace) into raw bytes.
///
/// # Errors
///
/// Returns [`TufError::Hex`] if the string has odd length or non-hexadecimal characters.
pub fn hex_decode(input: &str) -> Result<Vec<u8>, TufError> {
    let trimmed = input.trim();
    let bytes = trimmed.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(TufError::Hex("odd hexadecimal string length".to_string()));
    }
    let (chunks, _) = bytes.as_chunks::<2>();
    let mut out = Vec::with_capacity(chunks.len());
    for &[b0, b1] in chunks {
        let hi =
            hex_nibble(b0).ok_or_else(|| TufError::Hex(format!("invalid hex byte: 0x{b0:02x}")))?;
        let lo =
            hex_nibble(b1).ok_or_else(|| TufError::Hex(format!("invalid hex byte: 0x{b1:02x}")))?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Generates a fresh Ed25519 keypair from OS CSPRNG (`/dev/urandom`).
///
/// # Errors
///
/// Returns [`TufError::Io`] if `/dev/urandom` cannot be read.
pub fn generate_keypair() -> Result<(SigningKey, VerifyingKey), TufError> {
    let mut seed = [0u8; 32];
    let mut rng = File::open("/dev/urandom").map_err(|source| TufError::Io {
        path: "/dev/urandom".to_string(),
        source,
    })?;
    rng.read_exact(&mut seed).map_err(|source| TufError::Io {
        path: "/dev/urandom".to_string(),
        source,
    })?;
    let signing = SigningKey::from_bytes(&seed);
    let verifying = signing.verifying_key();
    Ok((signing, verifying))
}

/// Parses an Ed25519 verifying (public) key from either a 64-char hex string or a file path.
///
/// # Errors
///
/// Returns [`TufError`] if the file cannot be read or the key bytes are malformed.
pub fn load_verifying_key(spec: &str) -> Result<VerifyingKey, TufError> {
    let raw_hex = if Path::new(spec).is_file() {
        fs::read_to_string(spec).map_err(|source| TufError::Io {
            path: spec.to_string(),
            source,
        })?
    } else {
        spec.to_string()
    };
    let bytes = hex_decode(&raw_hex)?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| TufError::Key("expected 32-byte (64 hex char) Ed25519 public key".into()))?;
    VerifyingKey::from_bytes(&arr).map_err(|e| TufError::Key(e.to_string()))
}

/// Loads an Ed25519 signing (secret) key from a 64-char hex file.
///
/// # Errors
///
/// Returns [`TufError`] if the file cannot be read or the key length is invalid.
pub fn load_signing_key(path: &Path) -> Result<SigningKey, TufError> {
    let raw_hex = fs::read_to_string(path).map_err(|source| TufError::Io {
        path: path.display().to_string(),
        source,
    })?;
    let bytes = hex_decode(&raw_hex)?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| TufError::Key("expected 32-byte (64 hex char) Ed25519 secret key".into()))?;
    Ok(SigningKey::from_bytes(&arr))
}

/// Signs raw manifest bytes with `signing_key` and returns a lowercase 128-char hex signature.
#[must_use]
pub fn sign_manifest_bytes(signing_key: &SigningKey, raw_manifest: &[u8]) -> String {
    let sig: Signature = signing_key.sign(raw_manifest);
    hex_encode(&sig.to_bytes())
}

/// Verifies `sig_hex` over `raw_manifest` against any key in `trusted_keys` (supports multi-role TUF keys).
///
/// # Errors
///
/// Returns [`TufError`] if `sig_hex` cannot be parsed or no trusted key verifies the signature.
pub fn verify_signature(
    trusted_keys: &[VerifyingKey],
    raw_manifest: &[u8],
    sig_hex: &str,
) -> Result<usize, TufError> {
    let sig_bytes = hex_decode(sig_hex)?;
    let arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| TufError::Signature("expected 64-byte Ed25519 signature".to_string()))?;
    let sig = Signature::from_bytes(&arr);
    for (idx, vk) in trusted_keys.iter().enumerate() {
        if vk.verify(raw_manifest, &sig).is_ok() {
            return Ok(idx);
        }
    }
    Err(TufError::Signature(
        "signature did not verify against any trusted TUF key".to_string(),
    ))
}

/// Validates that `path` is a clean canonical Nix store path without traversal or control characters.
#[must_use]
pub fn is_valid_nix_store_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("/nix/store/") else {
        return false;
    };
    !rest.is_empty()
        && !rest.contains("..")
        && !rest.contains('/')
        && rest
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+' | '='))
}

/// Evaluates a fetched `(calibration.json, calibration.json.sig)` pair against all TUF invariants.
///
/// Enforces:
/// 1. `invNeverActivatesForged` (Ed25519 signature verification over raw bytes)
/// 2. TUF anti-freeze (`now <= expires_at` and `now - issued_at <= max_staleness_secs`)
/// 3. `invNeverReEntersFailedEpoch` (`!state.failed_epochs.contains(&epoch)`)
/// 4. `invMonotonicHealthyLineage` (`epoch > state.max_seen_epoch`, plus bounded jump cap)
/// 5. Clean Nix store path validation
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn evaluate_candidate(
    raw_manifest: &[u8],
    raw_sig: &str,
    trusted_keys: &[VerifyingKey],
    host_id: &str,
    state: &PullState,
    now_secs: u64,
    max_staleness_secs: u64,
    max_epoch_jump: u64,
) -> CandidateVerdict {
    let Ok(matched_key_index) = verify_signature(trusted_keys, raw_manifest, raw_sig) else {
        return CandidateVerdict::InvalidSignature;
    };

    let manifest: CalibrationManifest = match serde_json::from_slice(raw_manifest) {
        Ok(m) => m,
        Err(err) => {
            return CandidateVerdict::InvalidManifest {
                reason: format!("JSON parse error: {err}"),
            };
        }
    };

    if manifest.version != 1 {
        return CandidateVerdict::InvalidManifest {
            reason: format!(
                "unsupported calibration schema version {}",
                manifest.version
            ),
        };
    }

    if now_secs > manifest.expires_at {
        return CandidateVerdict::FreezeDetected {
            reason: format!(
                "calibration expired at {} (now={now_secs})",
                manifest.expires_at
            ),
        };
    }

    let age = now_secs.saturating_sub(manifest.issued_at);
    if age > max_staleness_secs {
        return CandidateVerdict::FreezeDetected {
            reason: format!("calibration age {age}s exceeds max staleness {max_staleness_secs}s"),
        };
    }

    if state.failed_epochs.contains(&manifest.epoch) {
        return CandidateVerdict::RejectedFailedEpoch {
            epoch: manifest.epoch,
        };
    }

    if manifest.epoch == state.active_epoch && manifest.epoch == state.max_seen_epoch {
        return CandidateVerdict::AlreadyCurrent {
            epoch: manifest.epoch,
        };
    }

    if manifest.epoch <= state.max_seen_epoch {
        return CandidateVerdict::RejectedDowngrade {
            manifest_epoch: manifest.epoch,
            max_seen_epoch: state.max_seen_epoch,
        };
    }

    let jump = manifest.epoch.saturating_sub(state.max_seen_epoch);
    if max_epoch_jump > 0 && state.max_seen_epoch > 0 && jump > max_epoch_jump {
        return CandidateVerdict::RejectedEpochJump {
            manifest_epoch: manifest.epoch,
            max_seen_epoch: state.max_seen_epoch,
            max_jump: max_epoch_jump,
        };
    }

    let Some(host) = manifest.hosts.get(host_id).cloned() else {
        return CandidateVerdict::HostNotInManifest {
            host_id: host_id.to_string(),
        };
    };

    if !is_valid_nix_store_path(&host.toplevel) {
        return CandidateVerdict::InvalidManifest {
            reason: format!("invalid Nix store path `{}`", host.toplevel),
        };
    }

    CandidateVerdict::Apply {
        manifest,
        host,
        matched_key_index,
    }
}
