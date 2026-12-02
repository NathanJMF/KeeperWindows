//! Canonical Linux-parity wire contracts and typed approval keys shared across
//! `keeper-core`, `keeper-policy`, `keeper-broker`, `keeper-transports`, `keeper-mcp`,
//! and `keeper-cli`.
//!
//! Matches Linux Keeper `console_request.py`, `console_transport.py`, `guest_request.py`,
//! `account_provision.py`, and `access_settings.py`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::json_guard::{canonical_json_ascii, validate_json_value, REQUEST_MAX_DEPTH};
use crate::origin::Destination;
use crate::protocol::MAX_GUEST_TEXT;
use crate::usage::{
    validate_http_headers, validate_http_query, validate_json_pointer, validate_optional_pin,
    validate_resource_path, validate_result_projection, validate_results_login_strict,
    validate_results_request, CaptureValue, HttpMethod, HttpsAuth, ResultProjection, ResultsLogin,
    ResultsRequest, UsageDescriptor,
};
use crate::{escape_json_to_ascii, is_printable_char};

/// Maximum canonical JSON byte length for a `ConsoleOpenDescriptor` (`console_request.py:65`).
pub const MAX_CONSOLE_DESCRIPTOR_BYTES: usize = 3_500;
/// Maximum canonical JSON byte length for a `GuestWorkflowDescriptor` (`guest_request.py:71`).
pub const MAX_GUEST_WORKFLOW_BYTES: usize = 3_000;
/// Maximum number of console input events per request (`console_transport.py:82`).
pub const MAX_CONSOLE_INPUT_EVENTS: usize = 16;
/// Maximum printable ASCII text length in a single `ConsoleInputEvent::Text` (`console_transport.py:95`).
pub const MAX_CONSOLE_TEXT_LEN: usize = 160;
/// Exclusive upper bound for console click coordinates (`console_transport.py:97`).
pub const MAX_CONSOLE_COORD: u16 = 2048;

/// Errors returned when validating canonical wire contracts or parsing approval keys.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ContractError {
    #[error("unknown approval key: {0}")]
    UnknownKey(String),
    #[error("{0}")]
    InvalidContract(&'static str),
    #[error("{0}")]
    InvalidDetail(String),
}

// ============================================================================
// Typed Approval Keys (matching Linux `access_settings.py` verbatim)
// ============================================================================

/// All 18 owner review action keys matching `access_settings.py:REVIEW_ACTIONS` verbatim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewActionKey {
    ListVaults,
    CreateGroup,
    ListEntries,
    RenameGroup,
    MoveGroup,
    RecycleGroup,
    CreateEntry,
    UpdateEntry,
    MoveEntry,
    RecycleEntry,
    UseHttps,
    UseLocalCommand,
    UseNetworkedCommand,
    UseBrowser,
    UseSsh,
    UseSshSftp,
    ReplacePassword,
    ReadResults,
}

impl ReviewActionKey {
    /// Complete ordered array of all 18 `REVIEW_ACTIONS` keys.
    pub const ALL: [ReviewActionKey; 18] = [
        Self::ListVaults,
        Self::CreateGroup,
        Self::ListEntries,
        Self::RenameGroup,
        Self::MoveGroup,
        Self::RecycleGroup,
        Self::CreateEntry,
        Self::UpdateEntry,
        Self::MoveEntry,
        Self::RecycleEntry,
        Self::UseHttps,
        Self::UseLocalCommand,
        Self::UseNetworkedCommand,
        Self::UseBrowser,
        Self::UseSsh,
        Self::UseSshSftp,
        Self::ReplacePassword,
        Self::ReadResults,
    ];

    /// The 6 credential review action keys (`access_settings.py:CREDENTIAL_REVIEW_ACTIONS`).
    pub const CREDENTIAL_ACTIONS: [ReviewActionKey; 6] = [
        Self::UseHttps,
        Self::UseLocalCommand,
        Self::UseNetworkedCommand,
        Self::UseBrowser,
        Self::UseSsh,
        Self::UseSshSftp,
    ];

    /// Exact wire/settings `snake_case` key string matching Linux `access_settings.py`.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::ListVaults => "list_vaults",
            Self::CreateGroup => "create_group",
            Self::ListEntries => "list_entries",
            Self::RenameGroup => "rename_group",
            Self::MoveGroup => "move_group",
            Self::RecycleGroup => "recycle_group",
            Self::CreateEntry => "create_entry",
            Self::UpdateEntry => "update_entry",
            Self::MoveEntry => "move_entry",
            Self::RecycleEntry => "recycle_entry",
            Self::UseHttps => "use_https",
            Self::UseLocalCommand => "use_local_command",
            Self::UseNetworkedCommand => "use_networked_command",
            Self::UseBrowser => "use_browser",
            Self::UseSsh => "use_ssh",
            Self::UseSshSftp => "use_ssh_sftp",
            Self::ReplacePassword => "replace_password",
            Self::ReadResults => "read_results",
        }
    }

    /// Owner-facing label matching `access_settings.py:REVIEW_ACTIONS`.
    pub const fn label(&self) -> &'static str {
        match self {
            Self::ListVaults => "Vaults - List",
            Self::CreateGroup => "Groups - Create",
            Self::ListEntries => "Groups and Entries - Read",
            Self::RenameGroup => "Groups - Update Name",
            Self::MoveGroup => "Groups - Move",
            Self::RecycleGroup => "Groups - Delete (Move to Recycle Bin)",
            Self::CreateEntry => "Entries - Create",
            Self::UpdateEntry => "Entries - Update",
            Self::MoveEntry => "Entries - Move",
            Self::RecycleEntry => "Entries - Delete (Move to Recycle Bin)",
            Self::UseHttps => "Passwords - HTTPS Requests",
            Self::UseLocalCommand => "Passwords - Local Commands",
            Self::UseNetworkedCommand => "Passwords - Networked Commands",
            Self::UseBrowser => "Passwords - Browser Sign-ins",
            Self::UseSsh => "Passwords - SSH Commands",
            Self::UseSshSftp => "Passwords - SSH File Transfers",
            Self::ReplacePassword => "Passwords - Replace",
            Self::ReadResults => "Results - Read",
        }
    }

    /// Returns `true` when this key is in `CREDENTIAL_REVIEW_ACTIONS`.
    pub const fn is_credential_action(&self) -> bool {
        matches!(
            self,
            Self::UseHttps
                | Self::UseLocalCommand
                | Self::UseNetworkedCommand
                | Self::UseBrowser
                | Self::UseSsh
                | Self::UseSshSftp
        )
    }
}

impl fmt::Display for ReviewActionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ReviewActionKey {
    type Err = ContractError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|k| k.as_str() == s)
            .ok_or_else(|| ContractError::UnknownKey(s.to_owned()))
    }
}

/// Guest auto-approval keys matching `access_settings.py:GUEST_AUTO_APPROVAL_OPTIONS` verbatim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestAutoApprovalKey {
    ConsoleOpen,
    GuestRun,
}

impl GuestAutoApprovalKey {
    /// Complete ordered array of all guest auto-approval keys.
    pub const ALL: [GuestAutoApprovalKey; 2] = [Self::ConsoleOpen, Self::GuestRun];

    /// Exact wire/settings `snake_case` key string matching Linux `access_settings.py`.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::ConsoleOpen => "console_open",
            Self::GuestRun => "guest_run",
        }
    }

    /// Owner-facing label matching `access_settings.py:GUEST_AUTO_APPROVAL_OPTIONS`.
    pub const fn label(&self) -> &'static str {
        match self {
            Self::ConsoleOpen => "Guest Consoles - Open and Reconnect",
            Self::GuestRun => "Guest Commands - Run",
        }
    }
}

impl fmt::Display for GuestAutoApprovalKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for GuestAutoApprovalKey {
    type Err = ContractError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|k| k.as_str() == s)
            .ok_or_else(|| ContractError::UnknownKey(s.to_owned()))
    }
}

/// Scoped auto-approval keys matching `access_settings.py:SCOPED_AUTO_APPROVAL_OPTIONS` verbatim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopedAutoApprovalKey {
    TlsFirstPin,
    TlsCertRepin,
    SshFirstPin,
    SshKeyRepin,
    SshReuse,
    HttpsWriteOnce,
    Workflow,
    GuestFirstUse,
    ProvisionAccount,
}

impl ScopedAutoApprovalKey {
    /// Complete ordered array of all 9 scoped auto-approval keys.
    pub const ALL: [ScopedAutoApprovalKey; 9] = [
        Self::TlsFirstPin,
        Self::TlsCertRepin,
        Self::SshFirstPin,
        Self::SshKeyRepin,
        Self::SshReuse,
        Self::HttpsWriteOnce,
        Self::Workflow,
        Self::GuestFirstUse,
        Self::ProvisionAccount,
    ];

    /// Exact wire/settings `snake_case` key string matching Linux `access_settings.py`.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::TlsFirstPin => "tls_first_pin",
            Self::TlsCertRepin => "tls_cert_repin",
            Self::SshFirstPin => "ssh_first_pin",
            Self::SshKeyRepin => "ssh_key_repin",
            Self::SshReuse => "ssh_reuse",
            Self::HttpsWriteOnce => "https_write_once",
            Self::Workflow => "workflow",
            Self::GuestFirstUse => "guest_first_use",
            Self::ProvisionAccount => "provision_account",
        }
    }

    /// Owner-facing label matching `access_settings.py:SCOPED_AUTO_APPROVAL_OPTIONS`.
    pub const fn label(&self) -> &'static str {
        match self {
            Self::TlsFirstPin => "TLS Certificates - First Use",
            Self::TlsCertRepin => "TLS Certificates - Accept Changed Fingerprint",
            Self::SshFirstPin => "SSH Host Keys - First Use",
            Self::SshKeyRepin => "SSH Host Keys - Accept Changed Key",
            Self::SshReuse => "SSH Connections - Reuse Window",
            Self::HttpsWriteOnce => "HTTPS - One-Time Writes",
            Self::Workflow => "Workflows - Run",
            Self::GuestFirstUse => "Guest Connections - First Use",
            Self::ProvisionAccount => "Accounts - Provision",
        }
    }
}

impl fmt::Display for ScopedAutoApprovalKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ScopedAutoApprovalKey {
    type Err = ContractError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|k| k.as_str() == s)
            .ok_or_else(|| ContractError::UnknownKey(s.to_owned()))
    }
}

// ============================================================================
// Console Open Descriptor (matching `console_request.py` & `SKILL.md:229-250`)
// ============================================================================

/// Console ticket-creation POST request (`connect` block of [`ConsoleOpenDescriptor`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleConnectRequest {
    pub path: String,
    pub method: HttpMethod,
    pub auth: HttpsAuth,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub query: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub form: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub json: Option<serde_json::Value>,
    pub capture: BTreeMap<String, String>,
}

impl ConsoleConnectRequest {
    /// Converts the non-capture request fields into a [`ResultsRequest`] for shared validation.
    pub fn as_results_request(&self) -> ResultsRequest {
        ResultsRequest {
            path: self.path.clone(),
            auth: self.auth,
            method: Some(self.method),
            headers: self.headers.clone(),
            query: self.query.clone(),
            form: self.form.clone(),
            json: self.json.clone(),
            raw_body: None,
            multipart: None,
        }
    }
}

/// WebSocket upgrade specification (`socket` block of [`ConsoleOpenDescriptor`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleSocketSpec {
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub query: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

/// Canonical Linux-parity console open descriptor (`console_request.py:parse_console`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleOpenDescriptor {
    pub origin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_sha256: Option<String>,
    pub login: ResultsLogin,
    pub connect: ConsoleConnectRequest,
    pub socket: ConsoleSocketSpec,
}

impl ConsoleOpenDescriptor {
    /// Validates all fields against `console_request.py:parse_console` and returns the
    /// normalized canonical descriptor with canonicalized HTTPS origin.
    pub fn validate(&self) -> Result<Self, ContractError> {
        let dest = Destination::parse_https_origin(&self.origin).map_err(|_| {
            ContractError::InvalidContract("Provide a valid HTTPS origin for the console.")
        })?;
        validate_optional_pin(self.certificate_sha256.as_deref())
            .map_err(|e| ContractError::InvalidDetail(e.to_string()))?;

        if self.connect.method != HttpMethod::Post {
            return Err(ContractError::InvalidContract(
                "Console creation must be a POST with private captures.",
            ));
        }
        if self.connect.auth != HttpsAuth::Session {
            return Err(ContractError::InvalidContract(
                "Console creation needs private session authentication and distinct captures.",
            ));
        }
        if self.connect.capture.is_empty() || self.connect.capture.len() > 4 {
            return Err(ContractError::InvalidContract(
                "Use named console captures.",
            ));
        }
        for (key, pointer) in &self.connect.capture {
            if !is_valid_capture_name(key) {
                return Err(ContractError::InvalidContract(
                    "Use named console captures.",
                ));
            }
            validate_json_pointer(pointer)
                .map_err(|e| ContractError::InvalidDetail(e.to_string()))?;
        }

        let login_refs = validate_results_login_strict(&self.login)
            .map_err(|e| ContractError::InvalidDetail(e.to_string()))?;

        // Connect capture names must not collide with login capture names.
        for key in self.connect.capture.keys() {
            if self.login.capture.contains_key(key) {
                return Err(ContractError::InvalidContract(
                    "Console creation needs private session authentication and distinct captures.",
                ));
            }
        }

        let connect_req = self.connect.as_results_request();
        validate_results_request(&connect_req, &login_refs, None)
            .map_err(|e| ContractError::InvalidDetail(e.to_string()))?;

        // Validate WebSocket target, headers, query, and optional RFB password reference.
        validate_resource_path(&self.socket.path)
            .map_err(|e| ContractError::InvalidDetail(e.to_string()))?;
        validate_http_headers(&self.socket.headers)
            .map_err(|e| ContractError::InvalidDetail(e.to_string()))?;
        if self.socket.headers.keys().any(|name| {
            let lower = name.to_ascii_lowercase();
            lower == "origin" || lower.starts_with("sec-websocket-")
        }) {
            return Err(ContractError::InvalidContract("Reserved WebSocket header."));
        }

        if self.socket.query.len() > 8 {
            return Err(ContractError::InvalidContract("Invalid WebSocket query."));
        }
        for (k, v) in &self.socket.query {
            if !is_valid_ws_query_key(k) || v.len() > 256 || !v.chars().all(is_printable_char) {
                return Err(ContractError::InvalidContract("Invalid WebSocket query."));
            }
        }

        let console_refs: BTreeSet<String> = self
            .connect
            .capture
            .keys()
            .map(|k| format!("session.{k}"))
            .collect();

        let header_refs = extract_and_check_session_refs(&self.socket.headers, &login_refs)?;
        let query_refs = extract_and_check_session_refs(&self.socket.query, &console_refs)?;
        if header_refs.is_empty() || query_refs.is_empty() {
            return Err(ContractError::InvalidContract(
                "The WebSocket requires private login and console authorization.",
            ));
        }

        if let Some(password_ref) = &self.socket.password {
            let inner = password_ref
                .strip_prefix("{{")
                .and_then(|s| s.strip_suffix("}}"))
                .ok_or(ContractError::InvalidContract(
                    "The RFB password must be a private console capture.",
                ))?;
            if !console_refs.contains(inner) {
                return Err(ContractError::InvalidContract(
                    "The RFB password must be a private console capture.",
                ));
            }
        }

        let mut normalized = self.clone();
        normalized.origin = dest.url();
        if normalized.login.method.is_none() {
            normalized.login.method = Some(HttpMethod::Post);
        }

        let canonical = normalized.canonical_json()?;
        if canonical.len() + 1 > MAX_CONSOLE_DESCRIPTOR_BYTES {
            return Err(ContractError::InvalidContract(
                "The console descriptor is too large.",
            ));
        }

        Ok(normalized)
    }

    /// Serializes this descriptor to canonical ASCII JSON (sorted keys, compact separators).
    pub fn canonical_json(&self) -> Result<String, ContractError> {
        let value = serde_json::to_value(self).map_err(|_| {
            ContractError::InvalidContract("Failed to serialize console descriptor.")
        })?;
        canonical_json_ascii(&value).map_err(|_| {
            ContractError::InvalidContract("Failed to canonicalize console descriptor.")
        })
    }
}

// ============================================================================
// Console Input Event (matching `console_transport.py:validate_inputs`)
// ============================================================================

/// Single console input event matching Linux `console_transport.py`:
/// `{"key": "..."}` | `{"text": "..."}` | `{"x": u16, "y": u16}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum ConsoleInputEvent {
    Key { key: String },
    Text { text: String },
    Click { x: u16, y: u16 },
}

const NAMED_CONSOLE_KEYS: &[&str] = &[
    "BackSpace",
    "Tab",
    "Enter",
    "Escape",
    "Home",
    "Left",
    "Up",
    "Right",
    "Down",
    "PageUp",
    "PageDown",
    "End",
    "Insert",
    "Delete",
    "Del",
    "F1",
    "F2",
    "F3",
    "F4",
    "F5",
    "F6",
    "F7",
    "F8",
    "F9",
    "F10",
    "F11",
    "F12",
];

impl ConsoleInputEvent {
    /// Validates one console input event matching `console_transport.py:validate_inputs`.
    pub fn validate(&self) -> Result<(), ContractError> {
        match self {
            Self::Key { key } => validate_console_key_spec(key),
            Self::Text { text } => {
                if text.is_empty()
                    || text.len() > MAX_CONSOLE_TEXT_LEN
                    || !text.bytes().all(|b| (0x20..=0x7e).contains(&b))
                {
                    return Err(ContractError::InvalidContract(
                        "Use a supported key, printable ASCII text, or a click coordinate.",
                    ));
                }
                Ok(())
            }
            Self::Click { x, y } => {
                if *x >= MAX_CONSOLE_COORD || *y >= MAX_CONSOLE_COORD {
                    return Err(ContractError::InvalidContract(
                        "Use a supported key, printable ASCII text, or a click coordinate.",
                    ));
                }
                Ok(())
            }
        }
    }
}

/// Validates a batch of 1 to 16 [`ConsoleInputEvent`] items (`console_transport.py:validate_inputs`).
pub fn validate_console_inputs(events: &[ConsoleInputEvent]) -> Result<(), ContractError> {
    if events.is_empty() || events.len() > MAX_CONSOLE_INPUT_EVENTS {
        return Err(ContractError::InvalidContract(
            "Use one to sixteen console input events.",
        ));
    }
    for event in events {
        event.validate()?;
    }
    Ok(())
}

fn is_valid_base_console_key(base: &str) -> bool {
    if NAMED_CONSOLE_KEYS.contains(&base) {
        return true;
    }
    let bytes = base.as_bytes();
    bytes.len() == 1 && (0x20..=0x7e).contains(&bytes[0])
}

fn modifier_canonical_code(part: &str) -> Option<u32> {
    match part.to_ascii_lowercase().as_str() {
        "ctrl" | "control" => Some(0xffe3),
        "alt" => Some(0xffe9),
        "shift" => Some(0xffe1),
        "super" | "meta" => Some(0xffeb),
        _ => None,
    }
}

/// Validates a key specification matching `console_transport.py:_parse_key`.
pub fn validate_console_key_spec(spec: &str) -> Result<(), ContractError> {
    if is_valid_base_console_key(spec) {
        return Ok(());
    }
    if spec.contains('+') {
        let parts: Vec<&str> = if let Some(prefix) = spec.strip_suffix("++") {
            let mut v: Vec<&str> = prefix.split('+').collect();
            v.push("+");
            v
        } else {
            spec.split('+').collect()
        };
        if parts.len() >= 2 {
            let mod_parts = &parts[..parts.len() - 1];
            let base = parts[parts.len() - 1];
            if (1..=4).contains(&mod_parts.len())
                && mod_parts.iter().all(|p| !p.is_empty())
                && is_valid_base_console_key(base)
            {
                let mut seen = BTreeSet::new();
                for part in mod_parts {
                    let Some(code) = modifier_canonical_code(part) else {
                        return Err(ContractError::InvalidContract("Unsupported key modifier."));
                    };
                    if !seen.insert(code) {
                        return Err(ContractError::InvalidContract("Unsupported key modifier."));
                    }
                }
                return Ok(());
            }
        }
    }
    Err(ContractError::InvalidContract(
        "Unsupported key specification.",
    ))
}

// ============================================================================
// Guest Workflow Descriptor (matching `guest_request.py` & `SKILL.md:270-291`)
// ============================================================================

/// Body encoding for guest commands and account provisioning (`"form"` or `"json"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BodyEncoding {
    Form,
    Json,
}

impl BodyEncoding {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Form => "form",
            Self::Json => "json",
        }
    }
}

impl fmt::Display for BodyEncoding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Submit stage of a [`GuestWorkflowDescriptor`] (`submit: {request, job_path}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestSubmitSpec {
    pub request: ResultsRequest,
    pub job_path: String,
}

/// Poll stage of a [`GuestWorkflowDescriptor`] (`poll: {request, result}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestPollSpec {
    pub request: ResultsRequest,
    pub result: ResultProjection,
}

/// Canonical Linux-parity guest command workflow descriptor (`guest_request.py:parse_guest_request`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestWorkflowDescriptor {
    pub origin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login: Option<ResultsLogin>,
    pub body_type: BodyEncoding,
    pub command_field: String,
    pub job_query: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub argument_prefix: Option<Vec<String>>,
    pub submit: GuestSubmitSpec,
    pub poll: GuestPollSpec,
}

impl GuestWorkflowDescriptor {
    /// Validates all fields against `guest_request.py:parse_guest_request` and returns a
    /// normalized copy with canonicalized HTTPS origin.
    pub fn validate(&self) -> Result<Self, ContractError> {
        let dest = Destination::parse_https_origin(&self.origin).map_err(|_| {
            ContractError::InvalidContract("Use a valid HTTPS origin for the guest workflow.")
        })?;
        validate_optional_pin(self.certificate_sha256.as_deref())
            .map_err(|e| ContractError::InvalidDetail(e.to_string()))?;

        if !is_valid_field_name(&self.command_field) || !is_valid_field_name(&self.job_query) {
            return Err(ContractError::InvalidContract(
                "Choose one command field and one job query parameter.",
            ));
        }

        if let Some(prefix) = &self.argument_prefix {
            if self.body_type != BodyEncoding::Json
                || prefix.is_empty()
                || prefix.len() > 8
                || prefix.iter().any(|arg| {
                    arg.is_empty()
                        || arg.len() > 128
                        || !arg.bytes().all(|b| (0x20..=0x7e).contains(&b))
                })
            {
                return Err(ContractError::InvalidContract(
                    "Supply a short, fixed JSON argument prefix.",
                ));
            }
        }

        let session_refs = match &self.login {
            Some(login) => validate_results_login_strict(login)
                .map_err(|e| ContractError::InvalidDetail(e.to_string()))?,
            None => BTreeSet::new(),
        };

        // Validate submit stage as an `https_results` with scalar job_id projection.
        validate_results_request(&self.submit.request, &session_refs, None)
            .map_err(|e| ContractError::InvalidDetail(e.to_string()))?;
        let submit_proj = ResultProjection {
            path: self.submit.job_path.clone(),
            columns: None,
            scalar: Some("job_id".to_owned()),
            headers: None,
        };
        validate_result_projection(&submit_proj)
            .map_err(|e| ContractError::InvalidDetail(e.to_string()))?;

        // Validate poll stage as an `https_results` with poll.result projection.
        validate_results_request(&self.poll.request, &session_refs, None)
            .map_err(|e| ContractError::InvalidDetail(e.to_string()))?;
        validate_result_projection(&self.poll.result)
            .map_err(|e| ContractError::InvalidDetail(e.to_string()))?;

        let submit_method = self.submit.request.method.unwrap_or(HttpMethod::Get);
        let poll_method = self.poll.request.method.unwrap_or(HttpMethod::Get);
        if submit_method != HttpMethod::Post || poll_method != HttpMethod::Get {
            return Err(ContractError::InvalidContract(
                "Use a POST command, a GET status request, and unassigned value fields.",
            ));
        }

        // Forbid mixing opposite body type, and require command_field / job_query unassigned.
        match self.body_type {
            BodyEncoding::Form => {
                if self.submit.request.json.is_some() {
                    return Err(ContractError::InvalidContract(
                        "Use a POST command, a GET status request, and unassigned value fields.",
                    ));
                }
                if let Some(form) = &self.submit.request.form {
                    if form
                        .keys()
                        .any(|k| k.eq_ignore_ascii_case(&self.command_field))
                    {
                        return Err(ContractError::InvalidContract(
                            "Use a POST command, a GET status request, and unassigned value fields.",
                        ));
                    }
                }
            }
            BodyEncoding::Json => {
                if self.submit.request.form.is_some() {
                    return Err(ContractError::InvalidContract(
                        "Use a POST command, a GET status request, and unassigned value fields.",
                    ));
                }
                if let Some(serde_json::Value::Object(map)) = &self.submit.request.json {
                    if map
                        .keys()
                        .any(|k| k.eq_ignore_ascii_case(&self.command_field))
                    {
                        return Err(ContractError::InvalidContract(
                            "Use a POST command, a GET status request, and unassigned value fields.",
                        ));
                    }
                }
            }
        }

        if self
            .poll
            .request
            .query
            .keys()
            .any(|k| k.eq_ignore_ascii_case(&self.job_query))
        {
            return Err(ContractError::InvalidContract(
                "Use a POST command, a GET status request, and unassigned value fields.",
            ));
        }

        let canonical = self.canonical_json()?;
        if canonical.len() + 1 > MAX_GUEST_WORKFLOW_BYTES {
            return Err(ContractError::InvalidContract(
                "The guest command template exceeds the size limit.",
            ));
        }

        let mut normalized = self.clone();
        normalized.origin = dest.url();
        Ok(normalized)
    }

    /// Validates a guest command string matching `guest_request.py:GuestRequest.start`.
    ///
    /// Allows ASCII printable characters up to [`MAX_GUEST_TEXT`] bytes; JSON body workflows
    /// also allow `\n` and `\t` for multiline commands.
    pub fn validate_command(&self, command: &str) -> Result<(), ContractError> {
        let valid = !command.is_empty()
            && command.len() <= MAX_GUEST_TEXT
            && command.is_ascii()
            && command.chars().all(|ch| {
                is_printable_char(ch)
                    || (self.body_type == BodyEncoding::Json && matches!(ch, '\n' | '\t'))
            });
        if !valid {
            return Err(ContractError::InvalidContract(
                "Use a bounded guest command. JSON commands may contain line breaks and tabs.",
            ));
        }
        Ok(())
    }

    /// Validates a remote guest job identifier matching `guest_request.py:GuestRequest.status`:
    /// integer `1 <= id < 2^53` or string matching `^[A-Za-z0-9_-]{16,64}$`.
    pub fn validate_job_id(job: &CaptureValue) -> Result<(), ContractError> {
        match job {
            CaptureValue::Int(n) if (1..(1u64 << 53)).contains(n) => Ok(()),
            CaptureValue::Text(s)
                if (16..=64).contains(&s.len())
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')) =>
            {
                Ok(())
            }
            _ => Err(ContractError::InvalidContract(
                "The guest service did not return a supported job identifier.",
            )),
        }
    }

    /// Builds the concrete `UsageDescriptor::HttpsResults` for submitting `command`.
    pub fn build_submit_usage(&self, command: &str) -> Result<UsageDescriptor, ContractError> {
        let normalized = self.validate()?;
        normalized.validate_command(command)?;

        let mut req = normalized.submit.request.clone();
        match normalized.body_type {
            BodyEncoding::Form => {
                let form = req.form.get_or_insert_with(BTreeMap::new);
                form.insert(normalized.command_field.clone(), command.to_owned());
            }
            BodyEncoding::Json => {
                let value = match &normalized.argument_prefix {
                    Some(prefix) => {
                        let mut arr: Vec<serde_json::Value> = prefix
                            .iter()
                            .map(|a| serde_json::Value::String(a.clone()))
                            .collect();
                        arr.push(serde_json::Value::String(command.to_owned()));
                        serde_json::Value::Array(arr)
                    }
                    None => serde_json::Value::String(command.to_owned()),
                };
                let obj = match req.json.take() {
                    Some(serde_json::Value::Object(map)) => map,
                    None => serde_json::Map::new(),
                    _ => {
                        return Err(ContractError::InvalidContract(
                            "Guest JSON submit body must be a JSON object.",
                        ));
                    }
                };
                let mut map = obj;
                map.insert(normalized.command_field.clone(), value);
                let json_val = serde_json::Value::Object(map);
                validate_json_value(&json_val, REQUEST_MAX_DEPTH).map_err(|_| {
                    ContractError::InvalidContract("Guest JSON submit body exceeds limits.")
                })?;
                req.json = Some(json_val);
            }
        }

        let usage = UsageDescriptor::HttpsResults {
            origin: normalized.origin,
            certificate_sha256: normalized.certificate_sha256,
            login: normalized.login,
            request: req,
            approve_write_once: None,
            result: ResultProjection {
                path: normalized.submit.job_path,
                columns: None,
                scalar: Some("job_id".to_owned()),
                headers: None,
            },
        };
        // Note: JSON multiline commands contain `\n`/`\t` which are valid JSON string values;
        // form commands are already verified printable by `validate_command`.
        if normalized.body_type == BodyEncoding::Form {
            usage
                .validate()
                .map_err(|e| ContractError::InvalidDetail(e.to_string()))?;
        }
        Ok(usage)
    }

    /// Builds the concrete `UsageDescriptor::HttpsResults` for polling `job`.
    pub fn build_poll_usage(&self, job: &CaptureValue) -> Result<UsageDescriptor, ContractError> {
        let normalized = self.validate()?;
        Self::validate_job_id(job)?;

        let job_str = match job {
            CaptureValue::Int(n) => n.to_string(),
            CaptureValue::Text(s) => s.clone(),
        };
        let mut req = normalized.poll.request.clone();
        req.query.insert(normalized.job_query.clone(), job_str);
        validate_http_query(&req.query).map_err(|e| ContractError::InvalidDetail(e.to_string()))?;

        let usage = UsageDescriptor::HttpsResults {
            origin: normalized.origin,
            certificate_sha256: normalized.certificate_sha256,
            login: normalized.login,
            request: req,
            approve_write_once: None,
            result: normalized.poll.result,
        };
        usage
            .validate()
            .map_err(|e| ContractError::InvalidDetail(e.to_string()))?;
        Ok(usage)
    }

    /// Serializes this descriptor to canonical ASCII JSON.
    pub fn canonical_json(&self) -> Result<String, ContractError> {
        let value = serde_json::to_value(self).map_err(|_| {
            ContractError::InvalidContract("Failed to serialize guest workflow descriptor.")
        })?;
        canonical_json_ascii(&value).map_err(|_| {
            ContractError::InvalidContract("Failed to canonicalize guest workflow descriptor.")
        })
    }
}

// ============================================================================
// Provision Account Payload (matching `account_provision.py` & `SKILL.md:359-372`)
// ============================================================================

/// Mapping from logical account role (`password`, optional `username`) to destination API field name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvisionAccountFields {
    pub password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
}

/// Canonical Linux-parity account provisioning payload (`account_provision.py:parse_provision`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvisionAccountPayload {
    pub vault: Uuid,
    pub entry: Uuid,
    pub account: Uuid,
    pub receipt: Uuid,
    pub workflow: UsageDescriptor,
    pub body_type: BodyEncoding,
    pub fields: ProvisionAccountFields,
}

impl ProvisionAccountPayload {
    /// Validates all provisioning invariants matching `account_provision.py:parse_provision`.
    pub fn validate(&self) -> Result<(), ContractError> {
        if !is_valid_field_name(&self.fields.password) {
            return Err(ContractError::InvalidContract(
                "Bind the account password and optional username to named fields.",
            ));
        }
        let mut target_fields_lower = BTreeSet::new();
        target_fields_lower.insert(self.fields.password.to_ascii_lowercase());
        if let Some(username_field) = &self.fields.username {
            if !is_valid_field_name(username_field) {
                return Err(ContractError::InvalidContract(
                    "Bind the account password and optional username to named fields.",
                ));
            }
            if !target_fields_lower.insert(username_field.to_ascii_lowercase()) {
                return Err(ContractError::InvalidContract(
                    "Use a one-time write with unassigned account body fields.",
                ));
            }
        }

        let UsageDescriptor::HttpsResults {
            request,
            approve_write_once,
            ..
        } = &self.workflow
        else {
            return Err(ContractError::InvalidContract(
                "Account provisioning requires a protected https_results workflow.",
            ));
        };
        self.workflow
            .validate()
            .map_err(|e| ContractError::InvalidDetail(e.to_string()))?;

        let method = request.method.unwrap_or(HttpMethod::Get);
        if !matches!(method, HttpMethod::Post | HttpMethod::Put)
            || *approve_write_once != Some(true)
        {
            return Err(ContractError::InvalidContract(
                "Use a one-time write with unassigned account body fields.",
            ));
        }

        match self.body_type {
            BodyEncoding::Json => {
                if request.form.is_some() {
                    return Err(ContractError::InvalidContract(
                        "Use a one-time write with unassigned account body fields.",
                    ));
                }
                if let Some(serde_json::Value::Object(map)) = &request.json {
                    if map
                        .keys()
                        .any(|k| target_fields_lower.contains(&k.to_ascii_lowercase()))
                    {
                        return Err(ContractError::InvalidContract(
                            "Use a one-time write with unassigned account body fields.",
                        ));
                    }
                }
            }
            BodyEncoding::Form => {
                if request.json.is_some() {
                    return Err(ContractError::InvalidContract(
                        "Use a one-time write with unassigned account body fields.",
                    ));
                }
                if let Some(form) = &request.form {
                    if form
                        .keys()
                        .any(|k| target_fields_lower.contains(&k.to_ascii_lowercase()))
                    {
                        return Err(ContractError::InvalidContract(
                            "Use a one-time write with unassigned account body fields.",
                        ));
                    }
                }
            }
        }

        Ok(())
    }
}

// ============================================================================
// Internal validation helpers
// ============================================================================

fn is_valid_capture_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name.as_bytes()[0].is_ascii_alphabetic()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn is_valid_field_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name.as_bytes()[0].is_ascii_alphabetic()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn is_valid_ws_query_key(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Extracts all `{{session.<name>}}` references from map values while rejecting any keys with
/// template markers or values containing disallowed/malformed `{{...}}` placeholders.
fn extract_and_check_session_refs(
    map: &BTreeMap<String, String>,
    allowed: &BTreeSet<String>,
) -> Result<BTreeSet<String>, ContractError> {
    let mut found = BTreeSet::new();
    for (k, v) in map {
        if k.contains("{{") || k.contains("}}") {
            return Err(ContractError::InvalidContract(
                "Credential references belong in values.",
            ));
        }
        let mut rest = v.as_str();
        while let Some(start) = rest.find("{{") {
            let before = &rest[..start];
            if before.contains("}}") {
                return Err(ContractError::InvalidContract(
                    "Unsupported credential reference.",
                ));
            }
            let after_open = &rest[start + 2..];
            let Some(end) = after_open.find("}}") else {
                return Err(ContractError::InvalidContract(
                    "Unsupported credential reference.",
                ));
            };
            let ref_name = &after_open[..end];
            if !allowed.contains(ref_name) {
                return Err(ContractError::InvalidContract(
                    "Unsupported credential reference.",
                ));
            }
            found.insert(ref_name.to_owned());
            rest = &after_open[end + 2..];
        }
        if rest.contains("}}") {
            return Err(ContractError::InvalidContract(
                "Unsupported credential reference.",
            ));
        }
    }
    Ok(found)
}

/// Helper to encode a value to compact ASCII JSON for size checks.
#[allow(dead_code)]
fn encode_ascii_json<T: Serialize>(value: &T) -> Result<String, ContractError> {
    let raw = serde_json::to_string(value)
        .map_err(|_| ContractError::InvalidContract("Failed to encode JSON contract."))?;
    Ok(escape_json_to_ascii(&raw))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approval_key_enums_match_linux_access_settings_verbatim() {
        let expected_review = [
            "list_vaults",
            "create_group",
            "list_entries",
            "rename_group",
            "move_group",
            "recycle_group",
            "create_entry",
            "update_entry",
            "move_entry",
            "recycle_entry",
            "use_https",
            "use_local_command",
            "use_networked_command",
            "use_browser",
            "use_ssh",
            "use_ssh_sftp",
            "replace_password",
            "read_results",
        ];
        assert_eq!(ReviewActionKey::ALL.len(), expected_review.len());
        for (key, tag) in ReviewActionKey::ALL.iter().zip(expected_review.iter()) {
            assert_eq!(key.as_str(), *tag);
            assert_eq!(ReviewActionKey::from_str(tag).unwrap(), *key);
            assert_eq!(serde_json::to_string(key).unwrap(), format!("\"{tag}\""));
        }
        // Invalid/legacy fail-open strings must be rejected.
        assert!(ReviewActionKey::from_str("ssh_exec").is_err());
        assert!(ReviewActionKey::from_str("write_results").is_err());

        assert_eq!(GuestAutoApprovalKey::ALL.len(), 2);
        assert_eq!(
            GuestAutoApprovalKey::from_str("console_open").unwrap(),
            GuestAutoApprovalKey::ConsoleOpen
        );
        assert_eq!(
            GuestAutoApprovalKey::from_str("guest_run").unwrap(),
            GuestAutoApprovalKey::GuestRun
        );
        assert!(GuestAutoApprovalKey::from_str("console_view").is_err());

        let expected_scoped = [
            "tls_first_pin",
            "tls_cert_repin",
            "ssh_first_pin",
            "ssh_key_repin",
            "ssh_reuse",
            "https_write_once",
            "workflow",
            "guest_first_use",
            "provision_account",
        ];
        assert_eq!(ScopedAutoApprovalKey::ALL.len(), expected_scoped.len());
        for (key, tag) in ScopedAutoApprovalKey::ALL
            .iter()
            .zip(expected_scoped.iter())
        {
            assert_eq!(key.as_str(), *tag);
            assert_eq!(ScopedAutoApprovalKey::from_str(tag).unwrap(), *key);
        }
        assert!(ScopedAutoApprovalKey::from_str("ssh_exec").is_err());
    }

    #[test]
    fn console_open_descriptor_matches_linux_skill_md_schema() {
        let json = r#"{
            "origin": "https://proxmox.example.test:8006/",
            "login": {
                "path": "/api2/json/access/ticket",
                "form": {"username": "{{username}}", "realm": "pam", "password": "{{password}}"},
                "capture": {"cookie": "/data/ticket", "csrf": "/data/CSRFPreventionToken"}
            },
            "connect": {
                "method": "POST",
                "path": "/api2/json/nodes/example/qemu/103/vncproxy",
                "auth": "session",
                "headers": {"Cookie": "PVEAuthCookie={{session.cookie}}", "CSRFPreventionToken": "{{session.csrf}}"},
                "form": {"websocket": "1"},
                "capture": {"vnc": "/data/ticket", "port": "/data/port", "vnc_password": "/data/password"}
            },
            "socket": {
                "path": "/api2/json/nodes/example/qemu/103/vncwebsocket",
                "headers": {"Cookie": "PVEAuthCookie={{session.cookie}}"},
                "query": {"port": "{{session.port}}", "vncticket": "{{session.vnc}}"},
                "password": "{{session.vnc_password}}"
            }
        }"#;
        let desc: ConsoleOpenDescriptor = serde_json::from_str(json).unwrap();
        let norm = desc.validate().unwrap();
        assert_eq!(norm.origin, "https://proxmox.example.test:8006/");

        // Reject reserved WebSocket header.
        let mut bad_hdr = desc.clone();
        bad_hdr
            .socket
            .headers
            .insert("Sec-WebSocket-Key".into(), "abc".into());
        assert!(bad_hdr.validate().is_err());

        // Reject duplicate capture names between login and connect.
        let mut dup_cap = desc.clone();
        dup_cap
            .connect
            .capture
            .insert("cookie".into(), "/data/other".into());
        assert!(dup_cap.validate().is_err());

        // Reject RFB password referencing a login capture instead of connect capture.
        let mut bad_pw = desc;
        bad_pw.socket.password = Some("{{session.cookie}}".into());
        assert!(bad_pw.validate().is_err());
    }

    #[test]
    fn console_input_event_matches_linux_schema_and_validates() {
        let events: Vec<ConsoleInputEvent> = serde_json::from_str(
            r#"[{"key":"Tab"},{"key":"Ctrl+Alt+Del"},{"key":"Ctrl++"},{"text":"echo hi"},{"x":80,"y":45}]"#,
        )
        .unwrap();
        assert!(validate_console_inputs(&events).is_ok());

        // Reject mixed keys (deny_unknown_fields).
        assert!(
            serde_json::from_str::<ConsoleInputEvent>(r#"{"key":"Enter","text":"hi"}"#).is_err()
        );

        // Reject out-of-range click, bad modifier, empty text, and >16 events.
        assert!(ConsoleInputEvent::Click { x: 2048, y: 10 }
            .validate()
            .is_err());
        assert!(ConsoleInputEvent::Key {
            key: "Ctrl+Ctrl+C".into()
        }
        .validate()
        .is_err());
        assert!(ConsoleInputEvent::Text {
            text: "bad\nline".into()
        }
        .validate()
        .is_err());
        let too_many: Vec<ConsoleInputEvent> = (0..17)
            .map(|_| ConsoleInputEvent::Key {
                key: "Enter".into(),
            })
            .collect();
        assert!(validate_console_inputs(&too_many).is_err());
    }

    #[test]
    fn guest_workflow_descriptor_validates_and_builds_submit_and_poll() {
        let json = r#"{
            "origin": "https://guest.example.test/",
            "certificate_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "body_type": "json",
            "command_field": "command",
            "job_query": "pid",
            "argument_prefix": ["/bin/bash", "-c"],
            "submit": {
                "request": {"method": "POST", "path": "/guests/103/exec", "auth": "bearer"},
                "job_path": "/data/pid"
            },
            "poll": {
                "request": {"method": "GET", "path": "/guests/103/status", "auth": "bearer"},
                "result": {"path": "/data", "columns": ["exited", "exitcode", "out-data"]}
            }
        }"#;
        let wf: GuestWorkflowDescriptor = serde_json::from_str(json).unwrap();
        let norm = wf.validate().unwrap();
        assert_eq!(norm.origin, "https://guest.example.test:443/");

        // Multiline command allowed in JSON body_type.
        let submit = norm.build_submit_usage("echo a\necho\tb").unwrap();
        match submit {
            UsageDescriptor::HttpsResults { request, .. } => {
                assert_eq!(
                    request.json.unwrap()["command"],
                    serde_json::json!(["/bin/bash", "-c", "echo a\necho\tb"])
                );
            }
            _ => panic!("expected HttpsResults"),
        }

        // Poll binds integer or 16..=64-char job ID.
        assert!(norm.build_poll_usage(&CaptureValue::Int(42)).is_ok());
        assert!(norm
            .build_poll_usage(&CaptureValue::Text("job_1234567890abcdef".into()))
            .is_ok());
        assert!(norm
            .build_poll_usage(&CaptureValue::Text("short".into()))
            .is_err());

        // Form body_type forbids multiline command and argument_prefix.
        let mut form_wf = wf.clone();
        form_wf.body_type = BodyEncoding::Form;
        assert!(form_wf.validate().is_err());
        form_wf.argument_prefix = None;
        assert!(form_wf.validate().is_ok());
        assert!(form_wf.validate_command("line1\nline2").is_err());
    }

    #[test]
    fn provision_account_payload_validates_role_to_api_field_mapping() {
        let payload: ProvisionAccountPayload = serde_json::from_value(serde_json::json!({
            "vault": Uuid::new_v4(),
            "entry": Uuid::new_v4(),
            "account": Uuid::new_v4(),
            "receipt": Uuid::new_v4(),
            "workflow": {
                "type": "https_results",
                "origin": "https://service.example.test/",
                "approve_write_once": true,
                "request": {
                    "path": "/accounts",
                    "method": "POST",
                    "auth": "bearer",
                    "json": {"enabled": true}
                },
                "result": {"path": "/data", "columns": ["id", "created"]}
            },
            "body_type": "json",
            "fields": {"username": "login", "password": "initial_password"}
        }))
        .unwrap();
        assert!(payload.validate().is_ok());

        // Reject if password field collides with an already-assigned body field.
        let mut collides = payload.clone();
        collides.fields.password = "Enabled".into();
        assert!(collides.validate().is_err());

        // Reject if approve_write_once is missing.
        let mut no_approve = payload;
        if let UsageDescriptor::HttpsResults {
            ref mut approve_write_once,
            ..
        } = no_approve.workflow
        {
            *approve_write_once = None;
        }
        assert!(no_approve.validate().is_err());
    }
}
