//! Error types for `keeper-policy` mapped cleanly to [`keeper_core::protocol::ErrorCode`].

use keeper_core::json_guard::JsonGuardError;
use keeper_core::origin::OriginError;
use keeper_core::protocol::{ErrorCode, ProtocolError};
use keeper_core::usage::UsageError;
use thiserror::Error;

/// Convenience result alias for policy operations.
pub type PolicyResult<T> = Result<T, PolicyError>;

/// Unified error type returned by `keeper-policy` stores and policy evaluators.
#[derive(Debug, Error)]
pub enum PolicyError {
    /// Wire-level protocol rejection carrying a verbatim [`ErrorCode`] and optional detail.
    #[error("{0}")]
    Protocol(#[from] ProtocolError),

    /// Configuration or JSON persistence failure (`access.json`, `tokens.json`, `workspace.json`, etc.).
    #[error("settings error: {0}")]
    Settings(String),

    /// SQLite audit store or crash recovery failure (`activity.sqlite`).
    #[error("activity store error: {0}")]
    Activity(String),

    /// Validation error on user/agent inputs before protocol mapping.
    #[error("validation error: {0}")]
    Validation(String),

    /// Vault state or precondition error (`EditError` / `VaultError` parity).
    #[error("vault policy error: {0}")]
    Vault(String),

    /// Vault contents changed concurrently during staging (`VaultChanged`).
    #[error("the vault changed while staging the operation")]
    VaultChanged,

    /// Keyring cleanup callback error during `WorkspaceRegistry::cleanup_pending`.
    #[error("keyring error: {0}")]
    Keyring(String),
}

impl PolicyError {
    /// Constructs a [`PolicyError::Protocol`] with sanitized detail text.
    pub fn protocol(code: ErrorCode, detail: impl Into<Option<String>>) -> Self {
        let detail_opt = detail.into();
        Self::Protocol(ProtocolError::new(code, detail_opt.as_deref()))
    }

    /// Maps any [`PolicyError`] into its broker wire [`ProtocolError`].
    pub fn to_protocol_error(&self) -> ProtocolError {
        match self {
            Self::Protocol(err) => err.clone(),
            Self::Settings(_) | Self::Activity(_) => {
                ProtocolError::new(ErrorCode::AuditUnavailable, None)
            }
            Self::Validation(msg) => ProtocolError::new(ErrorCode::InvalidRequest, Some(msg)),
            Self::Vault(msg) => ProtocolError::new(ErrorCode::Ineligible, Some(msg)),
            Self::VaultChanged => ProtocolError::new(ErrorCode::Revoked, None),
            Self::Keyring(msg) => ProtocolError::new(ErrorCode::Unavailable, Some(msg)),
        }
    }

    /// Returns the wire [`ErrorCode`] if this is a protocol error.
    pub fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Protocol(err) => Some(err.error),
            _ => None,
        }
    }
}

impl From<UsageError> for PolicyError {
    fn from(err: UsageError) -> Self {
        Self::Validation(err.to_string())
    }
}

impl From<OriginError> for PolicyError {
    fn from(err: OriginError) -> Self {
        Self::Validation(err.to_string())
    }
}

impl From<JsonGuardError> for PolicyError {
    fn from(err: JsonGuardError) -> Self {
        Self::Settings(err.to_string())
    }
}

impl From<rusqlite::Error> for PolicyError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Activity(err.to_string())
    }
}

impl From<std::io::Error> for PolicyError {
    fn from(err: std::io::Error) -> Self {
        Self::Settings(err.to_string())
    }
}
