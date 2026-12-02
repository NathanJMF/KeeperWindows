//! Shared transport request/response types, fail-closed secret handling, and async backend trait.

use std::collections::BTreeMap;
use std::fmt;

use async_trait::async_trait;
use keeper_core::protocol::ErrorCode;
use keeper_core::usage::{MultipartUploadSpec, RawBodySpec};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use zeroize::Zeroizing;

/// Decrypted entry secret material passed into transport drivers.
///
/// Custom `Debug` redacts all sensitive fields, and this type intentionally does
/// not implement `Serialize` so secrets are never accidentally written to JSON frames.
#[derive(Clone, Default)]
pub struct SecretMaterial {
    pub username: String,
    pub password: Zeroizing<String>,
    pub url: String,
    pub totp_code: Option<Zeroizing<String>>,
    pub custom_attributes: BTreeMap<String, Zeroizing<String>>,
    pub ssh_private_key: Option<Zeroizing<String>>,
    pub ssh_passphrase: Option<Zeroizing<String>>,
    pub forbidden_variants: Vec<String>,
}

impl fmt::Debug for SecretMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretMaterial")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("url", &self.url)
            .field("totp_code", &self.totp_code.as_ref().map(|_| "[REDACTED]"))
            .field(
                "custom_attributes",
                &self
                    .custom_attributes
                    .keys()
                    .map(|k| (k.as_str(), "[REDACTED]"))
                    .collect::<BTreeMap<_, _>>(),
            )
            .field(
                "ssh_private_key",
                &self.ssh_private_key.as_ref().map(|_| "[REDACTED]"),
            )
            .field(
                "ssh_passphrase",
                &self.ssh_passphrase.as_ref().map(|_| "[REDACTED]"),
            )
            .field("forbidden_variants_count", &self.forbidden_variants.len())
            .finish()
    }
}

/// Errors returned by [`TransportBackend`] implementations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TransportError {
    /// Target presented an untrusted or self-signed TLS certificate requiring owner confirmation.
    #[error("TLS certificate pin required for {origin} ({fingerprint})")]
    CertificatePinRequired { origin: String, fingerprint: String },

    /// Target TLS certificate did not match the pinned SHA-256 fingerprint.
    #[error("TLS certificate pin mismatch for {origin}")]
    CertificateMismatch { origin: String },

    /// Target presented an unpinned SSH host key requiring owner confirmation.
    #[error("SSH host key pin required for {origin} ({fingerprint})")]
    HostKeyPinRequired { origin: String, fingerprint: String },

    /// Target SSH host key did not match the pinned SHA-256 fingerprint.
    #[error("SSH host key mismatch for {origin}")]
    HostKeyMismatch { origin: String },

    /// Output or projected result contained forbidden secret material.
    #[error("transport result rejected because it contained private secret material")]
    ForbiddenOutput,

    /// Response, frame, or upload artifact exceeded strict byte limits.
    #[error("transport payload or response exceeded size limits")]
    TooLarge,

    /// Remote connection, HTTP request, SSH command, or console operation timed out.
    #[error("transport operation timed out")]
    Timeout,

    /// Authentication against the remote endpoint failed.
    #[error("remote authentication failed")]
    AuthFailed,

    /// Invalid usage descriptor, URL, header, or request parameter.
    #[error("invalid usage descriptor: {0}")]
    InvalidUsage(String),

    /// Upstream HTTPS endpoint returned an error HTTP status code.
    #[error("upstream HTTP request failed with status {status}")]
    HttpStatus { status: u16, body: Option<String> },

    /// Transport unavailable or failed to complete.
    #[error("transport unavailable: {0}")]
    Unavailable(String),
}

impl TransportError {
    /// Convenience constructor for a non-2xx HTTP status without body text.
    pub const fn http_status(status: u16) -> Self {
        Self::HttpStatus { status, body: None }
    }

    /// Maps this transport error onto the wire [`ErrorCode`] contract.
    pub fn error_code(&self) -> ErrorCode {
        match self {
            Self::CertificatePinRequired { .. } | Self::HostKeyPinRequired { .. } => {
                ErrorCode::WriteApprovalRequired
            }
            Self::CertificateMismatch { .. } => ErrorCode::ConsoleFailed,
            Self::HostKeyMismatch { .. } => ErrorCode::HostKeyMismatch,
            Self::ForbiddenOutput => ErrorCode::InvalidResponse,
            Self::TooLarge => ErrorCode::TooLarge,
            Self::Timeout => ErrorCode::WaitElapsed,
            Self::AuthFailed => ErrorCode::Declined,
            Self::InvalidUsage(_) => ErrorCode::InvalidRequest,
            Self::HttpStatus { .. } => ErrorCode::Unavailable,
            Self::Unavailable(_) => ErrorCode::Unavailable,
        }
    }
}

/// Browser form sign-in specification attached to an [`HttpsActionRequest`] when
/// `usage_type == "browser"`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserSignInSpec {
    pub submit_url: String,
    pub form_id: String,
    pub username_field: String,
    pub password_field: String,
    pub success_id: String,
    #[serde(default)]
    pub success_url: Option<String>,
}

/// Request parameters for fire-and-forget `https`, `https_body`, or `browser` injection.
#[derive(Clone, Debug)]
pub struct HttpsActionRequest {
    pub usage_type: String,
    pub url: String,
    pub method: String,
    pub headers: BTreeMap<String, String>,
    pub query: BTreeMap<String, String>,
    pub json_body: Option<Value>,
    pub form_body: Option<BTreeMap<String, String>>,
    pub raw_body: Option<RawBodySpec>,
    pub multipart: Option<MultipartUploadSpec>,
    pub upload_bytes: Option<Vec<u8>>,
    pub browser: Option<BrowserSignInSpec>,
    pub certificate_sha256: Option<String>,
    pub pinned_certificates: Vec<(String, String)>,
    pub timeout_secs: u64,
    pub secret: SecretMaterial,
}

/// Result metadata for `https` / `https_body` execution (body is discarded).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpsActionResponse {
    pub status: u16,
    pub certificate_fingerprint: Option<String>,
}

/// Request parameters for projected `https_results` calls.
#[derive(Clone, Debug)]
pub struct HttpsResultRequest {
    pub origin: String,
    pub certificate_sha256: Option<String>,
    pub pinned_certificates: Vec<(String, String)>,
    pub descriptor: Value,
    pub upload: Option<Vec<u8>>,
    pub session_cache_key: Option<String>,
    /// Optional vault UUID string included in `SessionLoginCache` keying.
    pub vault_id: Option<String>,
    /// Optional entry UUID string included in `SessionLoginCache` keying.
    pub entry_id: Option<String>,
    /// Optional credential `use_revision` included in `SessionLoginCache` keying.
    pub use_revision: Option<String>,
    /// Whether the caller's token scope explicitly permits disclosing the entry username.
    /// Defaults to `false` (fail-closed username redaction).
    pub allow_username: bool,
    pub secret: SecretMaterial,
}

/// Projected response from `https_results`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HttpsResultResponse {
    pub status: u16,
    pub payload: Value,
    pub certificate_fingerprint: Option<String>,
}

/// Request parameters for provisioning an existing service account via `provision_account`.
#[derive(Clone, Debug)]
pub struct AccountProvisionRequest {
    pub origin: String,
    pub certificate_sha256: Option<String>,
    pub pinned_certificates: Vec<(String, String)>,
    pub descriptor: Value,
    pub provision: Value,
    /// Whether the caller's token scope explicitly permits disclosing the primary entry username.
    pub allow_username: bool,
    /// Primary API/admin entry credentials used to authenticate the provisioning endpoint.
    pub secret: SecretMaterial,
    /// Existing account entry credentials whose username/password are sent in the request body.
    pub account_secret: Option<SecretMaterial>,
}

/// Output from a completed `provision_account` call.
#[derive(Clone)]
pub struct AccountProvisionResponse {
    pub generated_password: Zeroizing<String>,
    pub payload: Value,
}

impl fmt::Debug for AccountProvisionResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountProvisionResponse")
            .field("generated_password", &"[REDACTED]")
            .field("payload", &self.payload)
            .finish()
    }
}

/// Request parameters for remote `ssh_exec`.
#[derive(Clone, Debug)]
pub struct SshExecRequest {
    pub origin: String,
    pub host: String,
    pub port: u16,
    pub command: String,
    pub use_sudo: bool,
    pub timeout_secs: u64,
    pub pinned_host_keys: Vec<(String, String)>,
    pub secret: SecretMaterial,
}

/// Request parameters for SFTP `ssh_upload`.
#[derive(Clone, Debug)]
pub struct SshUploadRequest {
    pub origin: String,
    pub host: String,
    pub port: u16,
    pub remote_path: String,
    pub upload_bytes: Vec<u8>,
    pub mode: Option<u32>,
    pub use_sudo: bool,
    pub timeout_secs: u64,
    pub pinned_host_keys: Vec<(String, String)>,
    pub secret: SecretMaterial,
}

/// Request parameters for SFTP `ssh_download`.
#[derive(Clone, Debug)]
pub struct SshDownloadRequest {
    pub origin: String,
    pub host: String,
    pub port: u16,
    pub remote_path: String,
    pub max_bytes: usize,
    pub use_sudo: bool,
    pub timeout_secs: u64,
    pub pinned_host_keys: Vec<(String, String)>,
    pub secret: SecretMaterial,
}

/// Result returned from `ssh_exec`, `ssh_upload`, or `ssh_download`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshResultResponse {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub bytes: Option<Vec<u8>>,
    #[serde(default)]
    pub truncated: bool,
    pub host_key_fingerprint: Option<String>,
}

/// Request parameters for opening a pinned WebSocket VNC console session.
#[derive(Clone, Debug)]
pub struct ConsoleOpenRequest {
    pub console_id: String,
    pub origin: String,
    pub certificate_sha256: Option<String>,
    pub pinned_certificates: Vec<(String, String)>,
    pub descriptor: Value,
    pub reuse_minutes: Option<u64>,
    pub session_key: Option<String>,
    pub secret: SecretMaterial,
}

/// Request parameters for viewing/reading a VNC console framebuffer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleViewRequest {
    pub console_id: String,
    pub image: bool,
    pub status_only: bool,
}

/// Request parameters for sending ordered keyboard/pointer events to a VNC console.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ConsoleInputRequest {
    pub console_id: String,
    pub events: Vec<Value>,
}

/// Request parameters for waiting on a VNC framebuffer change.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleWaitRequest {
    pub console_id: String,
    pub timeout_secs: u64,
}

/// Request parameters for closing a VNC console session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsoleCloseRequest {
    pub console_id: String,
}

/// Result metadata and optional rendered PNG framebuffer from console operations.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ConsoleResponse {
    pub console_id: String,
    pub width: u16,
    pub height: u16,
    pub scale: u8,
    pub png_bytes: Option<Vec<u8>>,
    pub changed: Option<bool>,
    pub payload: Value,
}

/// Request to extract HTML form fields using script-disabled DOM parsing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserFormRequest {
    pub url: String,
    pub html_bytes: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check_element_id: Option<String>,
}

/// Extracted HTML form descriptors from `inspect_html_forms`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BrowserFormResponse {
    pub url: String,
    pub forms: Vec<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub element_id_count: Option<usize>,
}

/// Async transport abstraction executed by the Keeper broker.
#[async_trait]
pub trait TransportBackend: Send + Sync {
    /// Executes an approved `https` or `https_body` injection request.
    async fn https_action(
        &self,
        request: HttpsActionRequest,
    ) -> Result<HttpsActionResponse, TransportError>;

    /// Executes an approved `https_results` query/action with strict projection & scrubbing.
    async fn https_results(
        &self,
        request: HttpsResultRequest,
    ) -> Result<HttpsResultResponse, TransportError>;

    /// Generates and registers a new password on an approved endpoint.
    async fn provision_account(
        &self,
        request: AccountProvisionRequest,
    ) -> Result<AccountProvisionResponse, TransportError>;

    /// Executes an approved remote SSH command with optional sudo password delivery.
    async fn ssh_exec(&self, request: SshExecRequest) -> Result<SshResultResponse, TransportError>;

    /// Uploads raw bytes over SFTP (with optional sudo move/write).
    async fn ssh_upload(
        &self,
        request: SshUploadRequest,
    ) -> Result<SshResultResponse, TransportError>;

    /// Downloads raw bytes over SFTP (up to `max_bytes`).
    async fn ssh_download(
        &self,
        request: SshDownloadRequest,
    ) -> Result<SshResultResponse, TransportError>;

    /// Opens or reuses a pinned WebSocket VNC console session.
    async fn console_open(
        &self,
        request: ConsoleOpenRequest,
    ) -> Result<ConsoleResponse, TransportError>;

    /// Captures a PNG framebuffer or status update from an active console session.
    async fn console_view(
        &self,
        request: ConsoleViewRequest,
    ) -> Result<ConsoleResponse, TransportError>;

    /// Dispatches ordered keyboard, text, or left-click events to an active console session.
    async fn console_input(
        &self,
        request: ConsoleInputRequest,
    ) -> Result<ConsoleResponse, TransportError>;

    /// Waits up to `timeout_secs` for a framebuffer change on an active console session.
    async fn console_wait(
        &self,
        request: ConsoleWaitRequest,
    ) -> Result<ConsoleResponse, TransportError>;

    /// Closes an active console session.
    async fn console_close(
        &self,
        request: ConsoleCloseRequest,
    ) -> Result<ConsoleResponse, TransportError>;

    /// Extracts forms from static HTML bytes using an isolated script-disabled DOM parser.
    async fn inspect_html_forms(
        &self,
        request: BrowserFormRequest,
    ) -> Result<BrowserFormResponse, TransportError>;
}

/// Default fail-closed no-op [`TransportBackend`] used when live network transports are disabled.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopTransportBackend;

#[async_trait]
impl TransportBackend for NoopTransportBackend {
    async fn https_action(
        &self,
        _request: HttpsActionRequest,
    ) -> Result<HttpsActionResponse, TransportError> {
        Err(TransportError::Unavailable(
            "HTTPS transport backend is not configured".to_string(),
        ))
    }

    async fn https_results(
        &self,
        _request: HttpsResultRequest,
    ) -> Result<HttpsResultResponse, TransportError> {
        Err(TransportError::Unavailable(
            "HTTPS results transport backend is not configured".to_string(),
        ))
    }

    async fn provision_account(
        &self,
        _request: AccountProvisionRequest,
    ) -> Result<AccountProvisionResponse, TransportError> {
        Err(TransportError::Unavailable(
            "account provisioning transport backend is not configured".to_string(),
        ))
    }

    async fn ssh_exec(
        &self,
        _request: SshExecRequest,
    ) -> Result<SshResultResponse, TransportError> {
        Err(TransportError::Unavailable(
            "SSH transport backend is not configured".to_string(),
        ))
    }

    async fn ssh_upload(
        &self,
        _request: SshUploadRequest,
    ) -> Result<SshResultResponse, TransportError> {
        Err(TransportError::Unavailable(
            "SFTP upload transport backend is not configured".to_string(),
        ))
    }

    async fn ssh_download(
        &self,
        _request: SshDownloadRequest,
    ) -> Result<SshResultResponse, TransportError> {
        Err(TransportError::Unavailable(
            "SFTP download transport backend is not configured".to_string(),
        ))
    }

    async fn console_open(
        &self,
        _request: ConsoleOpenRequest,
    ) -> Result<ConsoleResponse, TransportError> {
        Err(TransportError::Unavailable(
            "console transport backend is not configured".to_string(),
        ))
    }

    async fn console_view(
        &self,
        _request: ConsoleViewRequest,
    ) -> Result<ConsoleResponse, TransportError> {
        Err(TransportError::Unavailable(
            "console transport backend is not configured".to_string(),
        ))
    }

    async fn console_input(
        &self,
        _request: ConsoleInputRequest,
    ) -> Result<ConsoleResponse, TransportError> {
        Err(TransportError::Unavailable(
            "console transport backend is not configured".to_string(),
        ))
    }

    async fn console_wait(
        &self,
        _request: ConsoleWaitRequest,
    ) -> Result<ConsoleResponse, TransportError> {
        Err(TransportError::Unavailable(
            "console transport backend is not configured".to_string(),
        ))
    }

    async fn console_close(
        &self,
        _request: ConsoleCloseRequest,
    ) -> Result<ConsoleResponse, TransportError> {
        Err(TransportError::Unavailable(
            "console transport backend is not configured".to_string(),
        ))
    }

    async fn inspect_html_forms(
        &self,
        _request: BrowserFormRequest,
    ) -> Result<BrowserFormResponse, TransportError> {
        Err(TransportError::Unavailable(
            "HTML form inspection worker is not configured".to_string(),
        ))
    }
}
