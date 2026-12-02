//! Wire protocol constants, 32 broker error codes, detail sanitization, and frame validation.

use std::fmt;
use std::io::{BufRead, Read};
use std::str::FromStr;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{escape_json_to_ascii, is_printable_char};

/// Wire protocol version matching Linux Keeper (`LIST_REQUEST["version"]`).
pub const PROTOCOL_VERSION: u32 = 1;
/// Maximum single JSON broker/CLI request frame size in bytes (128 KiB).
pub const REQUEST_LIMIT: usize = 131_072;
/// Maximum upload artifact size in bytes for commands and SSH SFTP (8 MiB).
pub const UPLOAD_LIMIT: usize = 8_388_608;
/// Maximum binary upload artifact size in bytes for `https` and `https_results` (100 MiB).
pub const HTTPS_UPLOAD_LIMIT: usize = 104_857_600;
/// Maximum single JSON broker reply frame size in bytes (1 MiB).
pub const RESPONSE_LIMIT: usize = 1_048_576;
/// Maximum stdio JSON-RPC proxy line size in bytes for `keeper-connect` (16 MiB).
pub const MAX_LINE_BYTES: usize = 16_777_216;
/// Maximum MCP runner stdio frame size in bytes (`agent_runner.py`).
pub const MAX_MESSAGE: usize = 4 * UPLOAD_LIMIT.div_ceil(3) + REQUEST_LIMIT * 4;

/// Initial frame read / upload stream timeout in seconds.
pub const REQUEST_TIMEOUT: u64 = 5;
/// Vault worker IPC control call timeout in seconds.
pub const WORKER_TIMEOUT: u64 = 3;
/// Owner approval queue wait timeout in seconds.
pub const APPROVAL_TIMEOUT: u64 = 60;
/// Client request deadline in seconds (`APPROVAL_TIMEOUT + 35`).
pub const CLIENT_TIMEOUT: u64 = APPROVAL_TIMEOUT + 35;

/// `REQUEST_TIMEOUT` as a [`Duration`].
pub const REQUEST_TIMEOUT_DURATION: Duration = Duration::from_secs(REQUEST_TIMEOUT);
/// `WORKER_TIMEOUT` as a [`Duration`].
pub const WORKER_TIMEOUT_DURATION: Duration = Duration::from_secs(WORKER_TIMEOUT);
/// `APPROVAL_TIMEOUT` as a [`Duration`].
pub const APPROVAL_TIMEOUT_DURATION: Duration = Duration::from_secs(APPROVAL_TIMEOUT);
/// `CLIENT_TIMEOUT` as a [`Duration`].
pub const CLIENT_TIMEOUT_DURATION: Duration = Duration::from_secs(CLIENT_TIMEOUT);

/// Active VNC WebSocket console lifetime in seconds (15 min).
pub const CONSOLE_SECONDS: u64 = 900;
/// Console reconnect permit maximum reuse window in minutes.
pub const MAX_CONSOLE_REUSE_MINUTES: u64 = 60;
/// Guest command endpoint maximum reuse window in minutes.
pub const MAX_GUEST_REUSE_MINUTES: u64 = 60;
/// SSH/SFTP endpoint maximum reuse window in minutes.
pub const MAX_SSH_REUSE_MINUTES: u64 = 60;
/// Maximum SSH/SFTP operation timeout in seconds.
pub const MAX_SSH_TIMEOUT: u64 = 120;
/// Maximum `guest_wait` / `console_wait` timeout in seconds.
pub const MAX_WAIT_SECONDS: u64 = 60;
/// Maximum grant TTL in days.
pub const MAX_TOKEN_LIFESPAN_DAYS: u32 = 365;
/// Default grant TTL in days.
pub const DEFAULT_TOKEN_LIFESPAN_DAYS: u32 = 3;
/// Minimum grant TTL in days.
pub const MIN_TOKEN_LIFESPAN_DAYS: u32 = 1;
/// Maximum guest command and projected guest text length in characters.
pub const MAX_GUEST_TEXT: usize = 2048;

/// Maximum number of arguments after the executable path (`1 <= argv.len() <= 33`).
pub const MAX_COMMAND_ARGS: usize = 32;
/// Maximum UTF-8 byte length of any single command argument.
pub const MAX_COMMAND_ARG_BYTES: usize = 4096;
/// Maximum JSON-encoded command array byte length.
pub const MAX_COMMAND_JSON_BYTES: usize = 16_384;

/// Maximum sanitized error detail length in Unicode scalar characters.
pub const MAX_ERROR_DETAIL_CHARS: usize = 240;

/// Supported MCP `initialize` protocol versions in preference order.
pub const MCP_PROTOCOLS: [&str; 3] = ["2025-06-18", "2025-03-26", "2024-11-05"];

/// Optional entry metadata fields exposed to `list_entries`.
pub const ENTRY_FIELDS: [&str; 6] = [
    "username",
    "url",
    "notes",
    "has_totp",
    "custom_attribute_keys",
    "attachments",
];

/// Wire operation names for interactive guest consoles.
pub const CONSOLE_OPERATIONS: [&str; 4] = [
    "console_open",
    "console_view",
    "console_input",
    "console_close",
];

/// Wire operation names for guest command endpoints.
pub const GUEST_OPERATIONS: [&str; 3] = ["guest_run", "guest_status", "guest_release"];

/// Wire operation names for SSH/SFTP endpoints.
pub const SSH_OPERATIONS: [&str; 3] = ["ssh_exec", "ssh_upload", "ssh_download"];

/// Wire operation names for reviewed multi-step workflows.
pub const WORKFLOW_OPERATIONS: [&str; 3] = ["workflow_request", "workflow_run", "workflow_status"];

/// All 32 JSON-RPC / broker wire error codes matching `protocol.py` `ERRORS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    Unavailable,
    InvalidRequest,
    InvalidResponse,
    Declined,
    Expired,
    Revoked,
    Busy,
    Ineligible,
    ChooseEntryGroup,
    WriteApprovalRequired,
    ReceiptExists,
    ReceiptConflict,
    ReceiptLimit,
    ConsoleClosed,
    ConsoleTimeout,
    ConsoleFailed,
    GuestJobUnavailable,
    WorkflowUnavailable,
    DependencyUnavailable,
    WaitElapsed,
    CredentialChanged,
    TokenChangePending,
    TokenExtensionPending,
    IdentityInUse,
    TokenRequired,
    Paused,
    SelectVault,
    TokenStorage,
    AuditUnavailable,
    TooLarge,
    HostKeyMismatch,
    SshFailed,
}

impl ErrorCode {
    /// Complete ordered array of all 32 wire error codes.
    pub const ALL: [ErrorCode; 32] = [
        Self::Unavailable,
        Self::InvalidRequest,
        Self::InvalidResponse,
        Self::Declined,
        Self::Expired,
        Self::Revoked,
        Self::Busy,
        Self::Ineligible,
        Self::ChooseEntryGroup,
        Self::WriteApprovalRequired,
        Self::ReceiptExists,
        Self::ReceiptConflict,
        Self::ReceiptLimit,
        Self::ConsoleClosed,
        Self::ConsoleTimeout,
        Self::ConsoleFailed,
        Self::GuestJobUnavailable,
        Self::WorkflowUnavailable,
        Self::DependencyUnavailable,
        Self::WaitElapsed,
        Self::CredentialChanged,
        Self::TokenChangePending,
        Self::TokenExtensionPending,
        Self::IdentityInUse,
        Self::TokenRequired,
        Self::Paused,
        Self::SelectVault,
        Self::TokenStorage,
        Self::AuditUnavailable,
        Self::TooLarge,
        Self::HostKeyMismatch,
        Self::SshFailed,
    ];

    /// Wire `snake_case` identifier for this error code.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Unavailable => "unavailable",
            Self::InvalidRequest => "invalid_request",
            Self::InvalidResponse => "invalid_response",
            Self::Declined => "declined",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
            Self::Busy => "busy",
            Self::Ineligible => "ineligible",
            Self::ChooseEntryGroup => "choose_entry_group",
            Self::WriteApprovalRequired => "write_approval_required",
            Self::ReceiptExists => "receipt_exists",
            Self::ReceiptConflict => "receipt_conflict",
            Self::ReceiptLimit => "receipt_limit",
            Self::ConsoleClosed => "console_closed",
            Self::ConsoleTimeout => "console_timeout",
            Self::ConsoleFailed => "console_failed",
            Self::GuestJobUnavailable => "guest_job_unavailable",
            Self::WorkflowUnavailable => "workflow_unavailable",
            Self::DependencyUnavailable => "dependency_unavailable",
            Self::WaitElapsed => "wait_elapsed",
            Self::CredentialChanged => "credential_changed",
            Self::TokenChangePending => "token_change_pending",
            Self::TokenExtensionPending => "token_extension_pending",
            Self::IdentityInUse => "identity_in_use",
            Self::TokenRequired => "token_required",
            Self::Paused => "paused",
            Self::SelectVault => "select_vault",
            Self::TokenStorage => "token_storage",
            Self::AuditUnavailable => "audit_unavailable",
            Self::TooLarge => "too_large",
            Self::HostKeyMismatch => "host_key_mismatch",
            Self::SshFailed => "ssh_failed",
        }
    }

    /// Verbatim default human-readable message from `protocol.py` `ERRORS`.
    pub const fn default_message(&self) -> &'static str {
        match self {
            Self::Unavailable => {
                "Agent access is unavailable. Ask the vault owner to check broker access."
            }
            Self::InvalidRequest => "The broker rejected the request.",
            Self::InvalidResponse => "The broker returned an invalid response.",
            Self::Declined => "The owner declined the request.",
            Self::Expired => "The approval request timed out.",
            Self::Revoked => "Agent access changed before the request completed.",
            Self::Busy => "The broker is busy.",
            Self::Ineligible => "The requested operation is unavailable for this token.",
            Self::ChooseEntryGroup => {
                "Choose a named group for the entry. Agents cannot create or move entries directly under the vault root."
            }
            Self::WriteApprovalRequired => {
                "This token allows reads here. Set approve_write_once to true on the protected HTTPS write to request approval for just that operation."
            }
            Self::ReceiptExists => {
                "This write is already tracked. Check its receipt instead of submitting it again."
            }
            Self::ReceiptConflict => {
                "This receipt ID already refers to another write. Check the original receipt."
            }
            Self::ReceiptLimit => {
                "This token has reached its write receipt limit. Ask the vault owner for a new task token."
            }
            Self::ConsoleClosed => {
                "This console is closed or unavailable to this token. Request a new console if you still need it."
            }
            Self::ConsoleTimeout => {
                "The console did not respond in time. The session is still open; retry viewing or sending input."
            }
            Self::ConsoleFailed => {
                "Keeper could not complete the console operation. Check the approved endpoint and certificate or reopen the console."
            }
            Self::GuestJobUnavailable => {
                "This guest job is unavailable to the profile. Check its write receipt and verify the remote state before submitting again."
            }
            Self::WorkflowUnavailable => {
                "This reviewed workflow is unavailable to the profile. Check the individual write receipts before requesting new approval."
            }
            Self::DependencyUnavailable => {
                "An earlier workflow step has not supplied the expected result. Check its receipt and the remote state."
            }
            Self::WaitElapsed => {
                "The wait ended before Keeper received a status response. Check the existing operation again without resubmitting it."
            }
            Self::CredentialChanged => {
                "That entry's credential changed after approval. Request a permission change for owner review."
            }
            Self::TokenChangePending => {
                "This token already has a permission change awaiting review."
            }
            Self::TokenExtensionPending => {
                "This token already has a life span extension awaiting review."
            }
            Self::IdentityInUse => {
                "That identity is already in use. Choose a different identity and retry the request."
            }
            Self::TokenRequired => {
                "An approved access token is required. Request access through this runner."
            }
            Self::Paused => "The owner has paused agent access.",
            Self::SelectVault => {
                "Choose a vault with --vault using your scoped vault catalog."
            }
            Self::TokenStorage => "The runner token file is unavailable or unsafe.",
            Self::AuditUnavailable => {
                "The broker could not verify settings or record the decision."
            }
            Self::TooLarge => "The request or response exceeds the size limit.",
            Self::HostKeyMismatch => {
                "The SSH server presented a host key that does not match the expected fingerprint."
            }
            Self::SshFailed => "The SSH operation could not be completed.",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned when parsing an unknown [`ErrorCode`] string tag.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("unknown error code: {0}")]
pub struct ParseErrorCodeError(String);

impl FromStr for ErrorCode {
    type Err = ParseErrorCodeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|code| code.as_str() == s)
            .ok_or_else(|| ParseErrorCodeError(s.to_owned()))
    }
}

/// Sanitizes an optional wire error detail string matching `protocol.py:sanitize_error_detail`.
///
/// Replaces control and non-printable characters with spaces, collapses whitespace runs
/// to single ASCII spaces, returns `None` if empty, and truncates to 240 characters.
pub fn sanitize_error_detail(detail: &str) -> Option<String> {
    let mut normalized = String::with_capacity(detail.len().min(MAX_ERROR_DETAIL_CHARS));
    let mut pending_space = false;
    let mut count = 0usize;

    for ch in detail.chars() {
        let printable = is_printable_char(ch) && ch != ' ';
        if !printable {
            if !normalized.is_empty() {
                pending_space = true;
            }
            continue;
        }
        if pending_space {
            if count >= MAX_ERROR_DETAIL_CHARS {
                break;
            }
            normalized.push(' ');
            count += 1;
            pending_space = false;
        }
        if count >= MAX_ERROR_DETAIL_CHARS {
            break;
        }
        normalized.push(ch);
        count += 1;
    }

    if normalized.is_empty() {
        None
    } else {
        Some(normalized)
    }
}

/// Structured wire error payload (`{"error": ..., "detail": ...}`), matching `ListingError`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Error)]
pub struct ProtocolError {
    pub error: ErrorCode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl ProtocolError {
    /// Constructs a [`ProtocolError`] and sanitizes any attached detail text.
    pub fn new(error: ErrorCode, detail: Option<&str>) -> Self {
        Self {
            error,
            detail: detail.and_then(sanitize_error_detail),
        }
    }

    /// Returns the combined human-readable message (`default_message` + optional detail).
    pub fn message(&self) -> String {
        match &self.detail {
            Some(detail) => format!("{} {detail}", self.error.default_message()),
            None => self.error.default_message().to_owned(),
        }
    }
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.detail {
            Some(detail) => write!(f, "{} {detail}", self.error.default_message()),
            None => f.write_str(self.error.default_message()),
        }
    }
}

/// Errors produced by wire frame encoding, reading, and validation helpers.
#[derive(Debug, Error)]
pub enum FrameError {
    #[error("frame exceeds size limit of {limit} bytes")]
    TooLarge { limit: usize },
    #[error("invalid wire frame: {0}")]
    InvalidFrame(&'static str),
    #[error("trailing data after wire frame")]
    TrailingData,
    #[error("unexpected end of stream while reading wire frame")]
    UnexpectedEof,
    #[error("JSON serialization failed: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("I/O error while reading wire frame: {0}")]
    Io(#[from] std::io::Error),
}

impl FrameError {
    /// Maps a [`FrameError`] to its corresponding wire [`ErrorCode`].
    pub const fn error_code(&self) -> ErrorCode {
        match self {
            Self::TooLarge { .. } => ErrorCode::TooLarge,
            Self::InvalidFrame(_) | Self::TrailingData | Self::Serialize(_) => {
                ErrorCode::InvalidRequest
            }
            Self::UnexpectedEof | Self::Io(_) => ErrorCode::Unavailable,
        }
    }
}

/// Serializes `value` as compact ASCII JSON terminated with `\n`, enforcing `limit`.
pub fn encode_ndjson_frame<T: Serialize>(value: &T, limit: usize) -> Result<Vec<u8>, FrameError> {
    let json = serde_json::to_string(value)?;
    let ascii = escape_json_to_ascii(&json);
    let total = ascii.len() + 1;
    if total > limit {
        return Err(FrameError::TooLarge { limit });
    }
    let mut bytes = ascii.into_bytes();
    bytes.push(b'\n');
    Ok(bytes)
}

/// Validates a newline-delimited JSON frame (`frame.len() <= limit`, single trailing `\n`)
/// and returns the JSON payload bytes without the trailing newline.
pub fn validate_ndjson_frame(frame: &[u8], limit: usize) -> Result<&[u8], FrameError> {
    if frame.len() > limit {
        return Err(FrameError::TooLarge { limit });
    }
    let Some(newline_pos) = frame.iter().position(|&b| b == b'\n') else {
        return Err(FrameError::InvalidFrame("frame missing trailing newline"));
    };
    if newline_pos + 1 != frame.len() {
        return Err(FrameError::TrailingData);
    }
    let payload = &frame[..newline_pos];
    if payload.is_empty() {
        return Err(FrameError::InvalidFrame("empty frame payload"));
    }
    Ok(payload)
}

/// Validates a broker request NDJSON frame against [`REQUEST_LIMIT`].
pub fn validate_request_frame(frame: &[u8]) -> Result<&[u8], FrameError> {
    validate_ndjson_frame(frame, REQUEST_LIMIT)
}

/// Validates a broker response NDJSON frame against [`RESPONSE_LIMIT`].
pub fn validate_response_frame(frame: &[u8]) -> Result<&[u8], FrameError> {
    validate_ndjson_frame(frame, RESPONSE_LIMIT)
}

/// Reads a single newline-terminated frame from `reader` up to `limit` bytes,
/// matching `protocol.py:read_frame`.
pub fn read_ndjson_frame<R: Read>(reader: &mut R, limit: usize) -> Result<Vec<u8>, FrameError> {
    let mut data = Vec::new();
    let mut buf = [0u8; 65_536];
    while data.len() < limit {
        let to_read = buf.len().min(limit - data.len());
        let read_len = reader.read(&mut buf[..to_read])?;
        if read_len == 0 {
            return Err(FrameError::UnexpectedEof);
        }
        let start = data.len();
        data.extend_from_slice(&buf[..read_len]);
        if let Some(rel_pos) = data[start..].iter().position(|&b| b == b'\n') {
            let newline_pos = start + rel_pos;
            if newline_pos + 1 != data.len() {
                return Err(FrameError::TrailingData);
            }
            return Ok(data);
        }
    }
    Err(FrameError::TooLarge { limit })
}

/// Reads one newline-terminated line from a buffered stream up to `limit` bytes.
pub fn read_ndjson_line<R: BufRead>(reader: &mut R, limit: usize) -> Result<Vec<u8>, FrameError> {
    let mut line = Vec::new();
    let mut chunk_reader = reader.take((limit as u64).saturating_add(1));
    let n = chunk_reader.read_until(b'\n', &mut line)?;
    if n == 0 {
        return Err(FrameError::UnexpectedEof);
    }
    if line.len() > limit {
        return Err(FrameError::TooLarge { limit });
    }
    if !line.ends_with(b"\n") {
        return Err(FrameError::UnexpectedEof);
    }
    Ok(line)
}

/// Encodes `value` as compact ASCII JSON prefixed by a 4-byte big-endian length header.
///
/// The payload size must not exceed `limit`.
pub fn encode_length_prefixed_frame<T: Serialize>(
    value: &T,
    limit: usize,
) -> Result<Vec<u8>, FrameError> {
    let json = serde_json::to_string(value)?;
    let ascii = escape_json_to_ascii(&json);
    if ascii.len() > limit || ascii.len() > u32::MAX as usize {
        return Err(FrameError::TooLarge { limit });
    }
    let len = ascii.len() as u32;
    let mut frame = Vec::with_capacity(4 + ascii.len());
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(ascii.as_bytes());
    Ok(frame)
}

/// Validates a complete 4-byte big-endian length-prefixed frame against `limit`
/// and returns its JSON payload slice.
pub fn validate_length_prefixed_frame(frame: &[u8], limit: usize) -> Result<&[u8], FrameError> {
    if frame.len() < 4 {
        return Err(FrameError::InvalidFrame(
            "length-prefixed frame shorter than 4-byte header",
        ));
    }
    let declared_len = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if declared_len == 0 {
        return Err(FrameError::InvalidFrame("empty length-prefixed payload"));
    }
    if declared_len > limit {
        return Err(FrameError::TooLarge { limit });
    }
    let expected_total = 4usize
        .checked_add(declared_len)
        .ok_or(FrameError::TooLarge { limit })?;
    if frame.len() < expected_total {
        return Err(FrameError::InvalidFrame(
            "truncated length-prefixed frame payload",
        ));
    }
    if frame.len() > expected_total {
        return Err(FrameError::TrailingData);
    }
    Ok(&frame[4..expected_total])
}

/// Reads a 4-byte big-endian length-prefixed payload from `reader`, enforcing `limit`.
pub fn read_length_prefixed_frame<R: Read>(
    reader: &mut R,
    limit: usize,
) -> Result<Vec<u8>, FrameError> {
    let mut header = [0u8; 4];
    match reader.read_exact(&mut header) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
            return Err(FrameError::UnexpectedEof);
        }
        Err(err) => return Err(FrameError::Io(err)),
    }
    let declared_len = u32::from_be_bytes(header) as usize;
    if declared_len == 0 {
        return Err(FrameError::InvalidFrame("empty length-prefixed payload"));
    }
    if declared_len > limit {
        return Err(FrameError::TooLarge { limit });
    }
    let mut payload = vec![0u8; declared_len];
    match reader.read_exact(&mut payload) {
        Ok(()) => Ok(payload),
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
            Err(FrameError::UnexpectedEof)
        }
        Err(err) => Err(FrameError::Io(err)),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::io::Cursor;

    use super::*;

    #[test]
    fn wire_constants_match_linux_parity() {
        assert_eq!(PROTOCOL_VERSION, 1);
        assert_eq!(REQUEST_LIMIT, 131_072);
        assert_eq!(UPLOAD_LIMIT, 8_388_608);
        assert_eq!(RESPONSE_LIMIT, 1_048_576);
        assert_eq!(MAX_LINE_BYTES, 16_777_216);
        assert_eq!(MAX_MESSAGE, 11_709_100);
        assert_eq!(REQUEST_TIMEOUT, 5);
        assert_eq!(WORKER_TIMEOUT, 3);
        assert_eq!(APPROVAL_TIMEOUT, 60);
        assert_eq!(CLIENT_TIMEOUT, 95);
        assert_eq!(CONSOLE_SECONDS, 900);
        assert_eq!(MAX_CONSOLE_REUSE_MINUTES, 60);
        assert_eq!(MAX_GUEST_REUSE_MINUTES, 60);
        assert_eq!(MAX_SSH_REUSE_MINUTES, 60);
        assert_eq!(MAX_SSH_TIMEOUT, 120);
        assert_eq!(MAX_WAIT_SECONDS, 60);
        assert_eq!(MAX_TOKEN_LIFESPAN_DAYS, 365);
        assert_eq!(DEFAULT_TOKEN_LIFESPAN_DAYS, 3);
        assert_eq!(MIN_TOKEN_LIFESPAN_DAYS, 1);
        assert_eq!(MAX_GUEST_TEXT, 2048);
        assert_eq!(MCP_PROTOCOLS, ["2025-06-18", "2025-03-26", "2024-11-05"]);
    }

    #[test]
    fn all_32_error_codes_have_verbatim_messages_and_serde_tags() {
        let expected: [(&str, &str); 32] = [
            (
                "unavailable",
                "Agent access is unavailable. Ask the vault owner to check broker access.",
            ),
            ("invalid_request", "The broker rejected the request."),
            ("invalid_response", "The broker returned an invalid response."),
            ("declined", "The owner declined the request."),
            ("expired", "The approval request timed out."),
            ("revoked", "Agent access changed before the request completed."),
            ("busy", "The broker is busy."),
            (
                "ineligible",
                "The requested operation is unavailable for this token.",
            ),
            (
                "choose_entry_group",
                "Choose a named group for the entry. Agents cannot create or move entries directly under the vault root.",
            ),
            (
                "write_approval_required",
                "This token allows reads here. Set approve_write_once to true on the protected HTTPS write to request approval for just that operation.",
            ),
            (
                "receipt_exists",
                "This write is already tracked. Check its receipt instead of submitting it again.",
            ),
            (
                "receipt_conflict",
                "This receipt ID already refers to another write. Check the original receipt.",
            ),
            (
                "receipt_limit",
                "This token has reached its write receipt limit. Ask the vault owner for a new task token.",
            ),
            (
                "console_closed",
                "This console is closed or unavailable to this token. Request a new console if you still need it.",
            ),
            (
                "console_timeout",
                "The console did not respond in time. The session is still open; retry viewing or sending input.",
            ),
            (
                "console_failed",
                "Keeper could not complete the console operation. Check the approved endpoint and certificate or reopen the console.",
            ),
            (
                "guest_job_unavailable",
                "This guest job is unavailable to the profile. Check its write receipt and verify the remote state before submitting again.",
            ),
            (
                "workflow_unavailable",
                "This reviewed workflow is unavailable to the profile. Check the individual write receipts before requesting new approval.",
            ),
            (
                "dependency_unavailable",
                "An earlier workflow step has not supplied the expected result. Check its receipt and the remote state.",
            ),
            (
                "wait_elapsed",
                "The wait ended before Keeper received a status response. Check the existing operation again without resubmitting it.",
            ),
            (
                "credential_changed",
                "That entry's credential changed after approval. Request a permission change for owner review.",
            ),
            (
                "token_change_pending",
                "This token already has a permission change awaiting review.",
            ),
            (
                "token_extension_pending",
                "This token already has a life span extension awaiting review.",
            ),
            (
                "identity_in_use",
                "That identity is already in use. Choose a different identity and retry the request.",
            ),
            (
                "token_required",
                "An approved access token is required. Request access through this runner.",
            ),
            ("paused", "The owner has paused agent access."),
            (
                "select_vault",
                "Choose a vault with --vault using your scoped vault catalog.",
            ),
            (
                "token_storage",
                "The runner token file is unavailable or unsafe.",
            ),
            (
                "audit_unavailable",
                "The broker could not verify settings or record the decision.",
            ),
            ("too_large", "The request or response exceeds the size limit."),
            (
                "host_key_mismatch",
                "The SSH server presented a host key that does not match the expected fingerprint.",
            ),
            ("ssh_failed", "The SSH operation could not be completed."),
        ];

        assert_eq!(ErrorCode::ALL.len(), 32);
        let mut seen = HashSet::new();
        for (code, (tag, msg)) in ErrorCode::ALL.iter().zip(expected.iter()) {
            assert!(seen.insert(*code));
            assert_eq!(code.as_str(), *tag);
            assert_eq!(code.default_message(), *msg);
            assert_eq!(ErrorCode::from_str(tag).unwrap(), *code);
            let json = serde_json::to_string(code).unwrap();
            assert_eq!(json, format!("\"{tag}\""));
            let parsed: ErrorCode = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed, *code);
        }
    }

    #[test]
    fn sanitize_error_detail_strips_controls_collapses_spaces_and_truncates() {
        assert_eq!(sanitize_error_detail(""), None);
        assert_eq!(sanitize_error_detail(" \n\t\r\x00\u{202e} "), None);
        assert_eq!(
            sanitize_error_detail("bad\n\tinput\x07here\u{00a0}  now"),
            Some("bad input here now".to_owned())
        );

        let long = "x".repeat(300);
        let sanitized = sanitize_error_detail(&long).unwrap();
        assert_eq!(sanitized.chars().count(), 240);

        let err = ProtocolError::new(ErrorCode::InvalidRequest, Some("detail\x1b[31m text"));
        assert_eq!(err.detail.as_deref(), Some("detail [31m text"));
        assert_eq!(
            err.to_string(),
            "The broker rejected the request. detail [31m text"
        );
    }

    #[test]
    fn ndjson_and_length_prefixed_frame_validation() {
        let payload = serde_json::json!({"version": 1, "ok": "hé"});
        let frame = encode_ndjson_frame(&payload, REQUEST_LIMIT).unwrap();
        assert!(frame.is_ascii());
        assert!(frame.ends_with(b"\n"));
        let raw = validate_request_frame(&frame).unwrap();
        assert_eq!(raw, &frame[..frame.len() - 1]);

        let mut cursor = Cursor::new(frame.clone());
        assert_eq!(
            read_ndjson_frame(&mut cursor, REQUEST_LIMIT).unwrap(),
            frame
        );

        // Trailing data after newline must be rejected.
        let mut bad = frame.clone();
        bad.extend_from_slice(b"extra");
        assert!(matches!(
            validate_request_frame(&bad),
            Err(FrameError::TrailingData)
        ));
        assert!(matches!(
            read_ndjson_frame(&mut Cursor::new(bad), REQUEST_LIMIT),
            Err(FrameError::TrailingData)
        ));

        // Oversized frame returns TooLarge.
        let big = vec![b'a'; REQUEST_LIMIT + 1];
        assert!(matches!(
            validate_request_frame(&big),
            Err(FrameError::TooLarge {
                limit: REQUEST_LIMIT
            })
        ));
        assert!(matches!(
            validate_response_frame(&vec![b'a'; RESPONSE_LIMIT + 1]),
            Err(FrameError::TooLarge {
                limit: RESPONSE_LIMIT
            })
        ));

        // Length-prefixed round-trip & bounds.
        let lp = encode_length_prefixed_frame(&payload, REQUEST_LIMIT).unwrap();
        let inner = validate_length_prefixed_frame(&lp, REQUEST_LIMIT).unwrap();
        assert_eq!(inner, raw);
        let read_inner =
            read_length_prefixed_frame(&mut Cursor::new(lp.clone()), REQUEST_LIMIT).unwrap();
        assert_eq!(read_inner, raw);

        let mut lp_trailing = lp.clone();
        lp_trailing.push(0);
        assert!(matches!(
            validate_length_prefixed_frame(&lp_trailing, REQUEST_LIMIT),
            Err(FrameError::TrailingData)
        ));
    }
}
