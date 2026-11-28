//! Error mapping between core, vault, policy, sandbox, and transport errors and the wire
//! [`ProtocolError`] / [`ErrorCode`] contract with secret-scrubbed detail sanitization.

use keeper_core::json_guard::JsonGuardError;
use keeper_core::origin::OriginError;
use keeper_core::protocol::{ErrorCode, FrameError, ProtocolError};
use keeper_core::usage::UsageError;
use keeper_policy::PolicyError;
use keeper_transports::contract::TransportError;
use keeper_vault::VaultError;
use keeper_win_sandbox::SandboxError;
use serde_json::{Map, Value};
use thiserror::Error;

use crate::util::{proto_err, scrub_detail};

/// Result type returned by broker operations before wire serialization.
pub type BrokerResult<T> = Result<T, BrokerError>;

/// Unified error type across broker subsystems that deterministically maps to wire [`ProtocolError`].
#[derive(Debug, Error)]
pub enum BrokerError {
    /// Already-classified wire protocol error.
    #[error("{0}")]
    Protocol(#[from] ProtocolError),
    /// NDJSON frame parsing or framing size violation.
    #[error("{0}")]
    Frame(#[from] FrameError),
    /// Strict JSON validation violation.
    #[error("{0}")]
    Json(#[from] JsonGuardError),
    /// Invalid credential usage or workflow manifest descriptor.
    #[error("{0}")]
    Usage(#[from] UsageError),
    /// Invalid destination or origin URL.
    #[error("{0}")]
    Origin(#[from] OriginError),
    /// Vault worker or KDBX error.
    #[error("{0}")]
    Vault(#[from] VaultError),
    /// Policy, enrollment, grant, edit, or SQLite audit store error.
    #[error("{0}")]
    Policy(#[from] PolicyError),
    /// Outbound HTTP, SSH, or console transport error.
    #[error("{0}")]
    Transport(#[from] TransportError),
    /// Command sandbox or local IPC error.
    #[error("{0}")]
    Sandbox(#[from] SandboxError),
    /// Underlying OS I/O error.
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

impl BrokerError {
    /// Converts this error into a sanitized wire [`ProtocolError`], scrubbing any loaded secrets.
    pub fn into_protocol_error(self, secrets: &[&str]) -> ProtocolError {
        match self {
            Self::Protocol(err) => scrub_protocol_error(err, secrets),
            Self::Frame(err) => {
                let code = match err {
                    FrameError::TooLarge { .. } => ErrorCode::TooLarge,
                    _ => ErrorCode::InvalidRequest,
                };
                proto_err(code, scrub_detail(&err.to_string(), secrets))
            }
            Self::Json(err) => proto_err(
                ErrorCode::InvalidRequest,
                scrub_detail(&err.to_string(), secrets),
            ),
            Self::Usage(err) => proto_err(
                ErrorCode::InvalidRequest,
                scrub_detail(&err.to_string(), secrets),
            ),
            Self::Origin(err) => proto_err(
                ErrorCode::InvalidRequest,
                scrub_detail(&err.to_string(), secrets),
            ),
            Self::Vault(err) => map_vault_error(err, secrets),
            Self::Policy(err) => map_policy_error(err, secrets),
            Self::Transport(err) => map_transport_error(err, secrets),
            Self::Sandbox(err) => map_sandbox_error(err, secrets),
            Self::Io(err) => proto_err(
                ErrorCode::Unavailable,
                scrub_detail(&err.to_string(), secrets),
            ),
        }
    }
}

/// Scrubs any secret fragments from an existing [`ProtocolError`].
pub fn scrub_protocol_error(err: ProtocolError, secrets: &[&str]) -> ProtocolError {
    match err.detail {
        Some(detail) => {
            let clean = scrub_detail(&detail, secrets);
            proto_err(err.error, clean)
        }
        None => err,
    }
}

/// Maps a [`VaultError`] into a wire [`ProtocolError`].
pub fn map_vault_error(err: VaultError, secrets: &[&str]) -> ProtocolError {
    let raw = err.to_string();
    let code = match &err {
        VaultError::ChooseEntryGroup => ErrorCode::ChooseEntryGroup,
        VaultError::TooLarge => ErrorCode::TooLarge,
        VaultError::Busy => ErrorCode::Busy,
        VaultError::VaultChanged | VaultError::Cancelled => ErrorCode::Revoked,
        VaultError::InvalidInput(_)
        | VaultError::InvalidCredentials
        | VaultError::UnsupportedVersion(_)
        | VaultError::FormatOrCrypto(_) => ErrorCode::InvalidRequest,
        VaultError::NotFound(_)
        | VaultError::Cycle
        | VaultError::ReadOnly
        | VaultError::RecycleBinDisabled
        | VaultError::DuplicateUuid { .. }
        | VaultError::MissingFile(_)
        | VaultError::SaveFailed(_)
        | VaultError::Io(_)
        | VaultError::Worker(_) => ErrorCode::Unavailable,
    };
    proto_err(code, scrub_detail(&raw, secrets))
}

/// Maps a [`PolicyError`] into a wire [`ProtocolError`].
pub fn map_policy_error(err: PolicyError, secrets: &[&str]) -> ProtocolError {
    scrub_protocol_error(err.to_protocol_error(), secrets)
}

/// Maps a [`TransportError`] into a wire [`ProtocolError`].
pub fn map_transport_error(err: TransportError, secrets: &[&str]) -> ProtocolError {
    let code = err.error_code();
    proto_err(code, scrub_detail(&err.to_string(), secrets))
}

/// Maps a [`SandboxError`] into a wire [`ProtocolError`].
pub fn map_sandbox_error(err: SandboxError, secrets: &[&str]) -> ProtocolError {
    let raw = err.to_string();
    let lower = raw.to_ascii_lowercase();
    let code = match &err {
        SandboxError::UnauthorizedClient { .. } => ErrorCode::Revoked,
        SandboxError::InvalidSid(_)
        | SandboxError::InvalidPath(_)
        | SandboxError::UntrustedExecutable(_) => ErrorCode::InvalidRequest,
        _ => {
            if lower.contains("timeout") || lower.contains("timed out") {
                ErrorCode::WaitElapsed
            } else if lower.contains("too large") || lower.contains("limit exceeded") {
                ErrorCode::TooLarge
            } else if lower.contains("busy") {
                ErrorCode::Busy
            } else if lower.contains("invalid") {
                ErrorCode::InvalidRequest
            } else {
                ErrorCode::Unavailable
            }
        }
    };
    proto_err(code, scrub_detail(&raw, secrets))
}

/// Converts a [`ProtocolError`] to the exact wire JSON object `{"error": ..., "detail"?: ...}`.
pub fn protocol_error_to_json(err: &ProtocolError, secrets: &[&str]) -> Value {
    let mut map = Map::with_capacity(2);
    map.insert(
        "error".to_owned(),
        Value::String(err.error.as_str().to_owned()),
    );
    if let Some(detail) = &err.detail {
        let clean = scrub_detail(detail, secrets);
        if !clean.is_empty() {
            map.insert("detail".to_owned(), Value::String(clean));
        }
    }
    Value::Object(map)
}
