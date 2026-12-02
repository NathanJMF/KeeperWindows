//! Credential uses, grant invariants, edit operations, usage descriptors,
//! workflow manifests, and Windows trusted command path validation.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

use crate::json_guard::{
    canonical_json_ascii, canonical_json_utf8, parse_strict_object, validate_json_value,
    REQUEST_MAX_DEPTH,
};
use crate::origin::{Destination, Scheme};
use crate::protocol::{MAX_COMMAND_ARGS, MAX_COMMAND_ARG_BYTES, MAX_COMMAND_JSON_BYTES};
use crate::{escape_json_to_ascii, is_lower_sha256_hex, is_printable_char};

/// Maximum number of approved destinations per grant item (`grants.py:MAX_ORIGINS`).
pub const MAX_ORIGINS: usize = 16;
/// Maximum number of steps per workflow manifest (`workflow.py:MAX_STEPS`).
pub const MAX_WORKFLOW_STEPS: usize = 8;
/// Maximum HTTPS JSON body length in UTF-8 bytes (`access_settings.py:HTTPS_BODY_LIMIT`).
pub const HTTPS_BODY_LIMIT: usize = 65_536;
/// Maximum canonical `https_results` descriptor size in ASCII bytes (`result_delivery.py`).
pub const RESULT_USAGE_LIMIT: usize = 73_728;
/// Maximum projected columns in `https_results` (`result_delivery.py:MAX_COLUMNS`).
pub const MAX_RESULT_COLUMNS: usize = 32;

const PROTECTED_ENV_VARS: &[&str] = &[
    "PATH",
    "HOME",
    "USERPROFILE",
    "COMSPEC",
    "PATHEXT",
    "SYSTEMROOT",
    "WINDIR",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "DBUS_SESSION_BUS_ADDRESS",
    "XDG_RUNTIME_DIR",
    "SSH_AUTH_SOCK",
    "GCONV_PATH",
    "LOCPATH",
];

const RESERVED_HTTP_HEADERS: &[&str] = &[
    "host",
    "connection",
    "content-length",
    "transfer-encoding",
    "proxy-authorization",
    "proxy-connection",
    "upgrade",
    "te",
    "trailer",
];

const PRIVATE_RESULT_COLUMNS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "ticket",
    "csrfpreventiontoken",
    "authorization",
    "cookie",
    "setcookie",
    "session",
    "apikey",
    "privatekey",
    "accesstoken",
    "refreshtoken",
    "csrftoken",
    "credential",
    "credentials",
];

const FORBIDDEN_RESULT_HEADERS: &[&str] = &[
    "set-cookie",
    "authorization",
    "authentication-info",
    "x-auth-token",
    "x-csrf-token",
    "proxy-authenticate",
    "www-authenticate",
    "cookie",
];

/// Errors produced when validating credential uses, edits, commands, usage descriptors, or workflows.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum UsageError {
    #[error("unknown value: {0}")]
    UnknownVariant(String),
    #[error("{0}")]
    InvalidGrantInvariant(&'static str),
    #[error("{0}")]
    InvalidCommand(&'static str),
    #[error("{0}")]
    InvalidUsage(&'static str),
    #[error("{0}")]
    InvalidUsageDetail(String),
    #[error("{0}")]
    InvalidEdit(&'static str),
    #[error("{0}")]
    InvalidWorkflow(&'static str),
}

/// All 9 credential use capabilities matching `grants.py:CREDENTIAL_USES`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialUse {
    LocalCommand,
    NetworkedCommand,
    Https,
    HttpsBody,
    HttpsResults,
    Browser,
    SshExec,
    SshSftp,
    SshSudo,
}

impl CredentialUse {
    /// Complete ordered array of all 9 credential uses.
    pub const ALL: [CredentialUse; 9] = [
        Self::LocalCommand,
        Self::NetworkedCommand,
        Self::Https,
        Self::HttpsBody,
        Self::HttpsResults,
        Self::Browser,
        Self::SshExec,
        Self::SshSftp,
        Self::SshSudo,
    ];

    /// Wire `snake_case` capability key.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::LocalCommand => "local_command",
            Self::NetworkedCommand => "networked_command",
            Self::Https => "https",
            Self::HttpsBody => "https_body",
            Self::HttpsResults => "https_results",
            Self::Browser => "browser",
            Self::SshExec => "ssh_exec",
            Self::SshSftp => "ssh_sftp",
            Self::SshSudo => "ssh_sudo",
        }
    }

    /// Owner-facing label matching `grants.py:CREDENTIAL_USES`.
    pub const fn owner_label(&self) -> &'static str {
        match self {
            Self::LocalCommand => "Use Password in Local Commands",
            Self::NetworkedCommand => "Use Password in Networked Commands",
            Self::Https => "Use Password in HTTPS Requests",
            Self::HttpsBody => "API Request Bodies (Credential Disclosure)",
            Self::HttpsResults => "Read Selected HTTPS Results",
            Self::Browser => "Use Password in Browser Sign-ins",
            Self::SshExec => "Run SSH Commands",
            Self::SshSftp => "Transfer Files Over SSH",
            Self::SshSudo => "Run Elevated SSH Commands (sudo)",
        }
    }

    /// Returns `true` when this capability transmits credentials or opens a network session.
    pub const fn is_network_use(&self) -> bool {
        !matches!(self, Self::LocalCommand)
    }
}

impl fmt::Display for CredentialUse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for CredentialUse {
    type Err = UsageError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|u| u.as_str() == s)
            .ok_or_else(|| UsageError::UnknownVariant(s.to_owned()))
    }
}

/// Validates and normalizes `(uses, origins)` against `grants.py:credential_permissions` invariants.
///
/// Enforces:
/// - No duplicate uses or duplicate normalized origins; at most [`MAX_ORIGINS`] destinations.
/// - Group items cannot hold credential uses or origins.
/// - `https_body` requires `https` or `https_results` in the same item.
/// - `ssh_sudo` requires `ssh_exec` in the same item.
/// - `local_command` alone (no network uses) forbids origins; any network use requires explicit origins.
/// - `ssh_*` uses require at least one `ssh://` origin; HTTPS/browser uses require at least one
///   `https://` origin (`path == "/"`); `networked_command` requires at least one `https://` or `tcp://` origin.
pub fn validate_credential_permissions<S: AsRef<str>>(
    uses: &[CredentialUse],
    origins: &[S],
    is_group: bool,
) -> Result<(Vec<CredentialUse>, Vec<String>), UsageError> {
    let mut use_set = BTreeSet::new();
    for u in uses {
        if !use_set.insert(*u) {
            return Err(UsageError::InvalidGrantInvariant(
                "duplicate credential use in grant item",
            ));
        }
    }

    if is_group && (!use_set.is_empty() || !origins.is_empty()) {
        return Err(UsageError::InvalidGrantInvariant(
            "Credential use permissions belong to individual entries.",
        ));
    }

    if use_set.contains(&CredentialUse::HttpsBody)
        && !use_set.contains(&CredentialUse::Https)
        && !use_set.contains(&CredentialUse::HttpsResults)
    {
        return Err(UsageError::InvalidGrantInvariant(
            "Credential request bodies also require HTTPS use permission.",
        ));
    }
    if use_set.contains(&CredentialUse::SshSudo) && !use_set.contains(&CredentialUse::SshExec) {
        return Err(UsageError::InvalidGrantInvariant(
            "Elevated SSH commands also require SSH command execution permission.",
        ));
    }
    if origins.len() > MAX_ORIGINS {
        return Err(UsageError::InvalidGrantInvariant(
            "Choose at most 16 approved destinations.",
        ));
    }

    let needs_ssh = use_set.iter().any(|u| {
        matches!(
            u,
            CredentialUse::SshExec | CredentialUse::SshSftp | CredentialUse::SshSudo
        )
    });
    let needs_https = use_set.iter().any(|u| {
        matches!(
            u,
            CredentialUse::Https
                | CredentialUse::HttpsBody
                | CredentialUse::HttpsResults
                | CredentialUse::Browser
        )
    });
    let needs_network_cmd = use_set.contains(&CredentialUse::NetworkedCommand);

    let mut allowed_schemes = Vec::new();
    if needs_https || needs_network_cmd {
        allowed_schemes.push(Scheme::Https);
    }
    if needs_ssh {
        allowed_schemes.push(Scheme::Ssh);
    }
    if needs_network_cmd {
        allowed_schemes.push(Scheme::Tcp);
    }

    if allowed_schemes.is_empty() && !origins.is_empty() {
        return Err(UsageError::InvalidGrantInvariant(
            "Local command use forbids network destinations; network credential use requires explicit approved destinations.",
        ));
    }

    let mut normalized_set = BTreeSet::new();
    let mut seen_schemes = BTreeSet::new();
    for raw_origin in origins {
        let dest = Destination::parse_origin(raw_origin.as_ref(), &allowed_schemes)
            .map_err(|_| UsageError::InvalidGrantInvariant("Invalid approved destination."))?;
        let canonical = dest.url();
        if !normalized_set.insert(canonical) {
            return Err(UsageError::InvalidGrantInvariant(
                "Approved destinations must be unique.",
            ));
        }
        seen_schemes.insert(dest.scheme);
    }

    let has_network_use = use_set.iter().any(CredentialUse::is_network_use);
    if has_network_use != !normalized_set.is_empty() {
        return Err(UsageError::InvalidGrantInvariant(
            "Network credential use requires explicit approved destinations.",
        ));
    }
    if needs_ssh && !seen_schemes.contains(&Scheme::Ssh) {
        return Err(UsageError::InvalidGrantInvariant(
            "SSH credential uses require at least one ssh:// destination.",
        ));
    }
    if needs_https && !seen_schemes.contains(&Scheme::Https) {
        return Err(UsageError::InvalidGrantInvariant(
            "HTTPS and browser credential uses require at least one https:// destination.",
        ));
    }
    if needs_network_cmd
        && !seen_schemes.contains(&Scheme::Https)
        && !seen_schemes.contains(&Scheme::Tcp)
    {
        return Err(UsageError::InvalidGrantInvariant(
            "Networked command use requires an https:// or tcp:// destination.",
        ));
    }

    Ok((
        use_set.into_iter().collect(),
        normalized_set.into_iter().collect(),
    ))
}

/// All 10 vault edit permissions matching `grants.py:ENTRY_EDITS` and `GROUP_EDITS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EditOperation {
    UpdateEntry,
    MoveEntry,
    RecycleEntry,
    ReplacePassword,
    CreateEntry,
    CreateGroup,
    RenameGroup,
    MoveGroup,
    RecycleGroup,
    MoveInto,
}

impl EditOperation {
    /// Entry-level edit permissions (`grants.py:ENTRY_EDITS`).
    pub const ENTRY_EDITS: [EditOperation; 4] = [
        Self::UpdateEntry,
        Self::MoveEntry,
        Self::RecycleEntry,
        Self::ReplacePassword,
    ];

    /// Group-level edit permissions (`grants.py:GROUP_EDITS`).
    pub const GROUP_EDITS: [EditOperation; 6] = [
        Self::CreateEntry,
        Self::CreateGroup,
        Self::RenameGroup,
        Self::MoveGroup,
        Self::RecycleGroup,
        Self::MoveInto,
    ];

    /// Wire `snake_case` operation name.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::UpdateEntry => "update_entry",
            Self::MoveEntry => "move_entry",
            Self::RecycleEntry => "recycle_entry",
            Self::ReplacePassword => "replace_password",
            Self::CreateEntry => "create_entry",
            Self::CreateGroup => "create_group",
            Self::RenameGroup => "rename_group",
            Self::MoveGroup => "move_group",
            Self::RecycleGroup => "recycle_group",
            Self::MoveInto => "move_into",
        }
    }

    /// Owner-facing permission label matching `grants.py`.
    pub const fn owner_label(&self) -> &'static str {
        match self {
            Self::UpdateEntry => "Update Entry Details",
            Self::MoveEntry => "Move Entry",
            Self::RecycleEntry => "Move Entry to Recycle Bin",
            Self::ReplacePassword => "Replace Password",
            Self::CreateEntry => "Create Entries in Group",
            Self::CreateGroup => "Create Groups in Group",
            Self::RenameGroup => "Rename Group",
            Self::MoveGroup => "Move Group and Its Contents",
            Self::RecycleGroup => "Move Group and Its Contents to Recycle Bin",
            Self::MoveInto => "Move Entries or Groups into Group",
        }
    }

    /// Returns `true` when this permission belongs to `ENTRY_EDITS`.
    pub const fn is_entry_edit(&self) -> bool {
        matches!(
            self,
            Self::UpdateEntry | Self::MoveEntry | Self::RecycleEntry | Self::ReplacePassword
        )
    }

    /// Returns `true` when this permission belongs to `GROUP_EDITS`.
    pub const fn is_group_edit(&self) -> bool {
        !self.is_entry_edit()
    }

    /// Returns `true` when this operation can be submitted in `request_edit` (excludes `MoveInto`).
    pub const fn is_request_operation(&self) -> bool {
        !matches!(self, Self::MoveInto)
    }
}

impl fmt::Display for EditOperation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for EditOperation {
    type Err = UsageError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::ENTRY_EDITS
            .into_iter()
            .chain(Self::GROUP_EDITS)
            .find(|op| op.as_str() == s)
            .ok_or_else(|| UsageError::UnknownVariant(s.to_owned()))
    }
}

/// Password generation policy for `create_entry` and `replace_password`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasswordSource {
    Generate,
    Owner,
}

/// Validated `request_edit` payload matching `edit_requests.py:EditRequest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditRequest {
    pub id: Uuid,
    pub operation: EditOperation,
    pub vault: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<Uuid>,
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_source: Option<PasswordSource>,
}

impl EditRequest {
    /// Validates target UUID presence, allowed/required fields, XML-safe text, and `password_source`.
    pub fn validate(&self) -> Result<(), UsageError> {
        let (need_entry, need_group, need_parent, allowed_fields, required_fields): (
            bool,
            bool,
            bool,
            &[&str],
            &[&str],
        ) = match self.operation {
            EditOperation::CreateEntry => (
                false,
                false,
                true,
                &["title", "username", "url", "notes"],
                &["title"],
            ),
            EditOperation::UpdateEntry => (
                true,
                false,
                false,
                &["title", "username", "url", "notes"],
                &[],
            ),
            EditOperation::CreateGroup => (false, false, true, &["name"], &["name"]),
            EditOperation::RenameGroup => (false, true, false, &["name"], &["name"]),
            EditOperation::MoveEntry => (true, false, true, &[], &[]),
            EditOperation::MoveGroup => (false, true, true, &[], &[]),
            EditOperation::RecycleEntry => (true, false, false, &[], &[]),
            EditOperation::RecycleGroup => (false, true, false, &[], &[]),
            EditOperation::ReplacePassword => (true, false, false, &[], &[]),
            EditOperation::MoveInto => {
                return Err(UsageError::InvalidEdit(
                    "move_into is a group permission, not an edit operation",
                ));
            }
        };

        if self.entry.is_some() != need_entry
            || self.group.is_some() != need_group
            || self.parent.is_some() != need_parent
        {
            return Err(UsageError::InvalidEdit(
                "invalid target or parent references for edit operation",
            ));
        }

        match self.operation {
            EditOperation::ReplacePassword if self.password_source.is_none() => {
                return Err(UsageError::InvalidEdit(
                    "replace_password requires password_source",
                ));
            }
            EditOperation::CreateEntry | EditOperation::ReplacePassword => {}
            _ if self.password_source.is_some() => {
                return Err(UsageError::InvalidEdit(
                    "password_source is only valid for create_entry or replace_password",
                ));
            }
            _ => {}
        }

        if self.operation == EditOperation::UpdateEntry && self.fields.is_empty() {
            return Err(UsageError::InvalidEdit(
                "update_entry requires at least one field",
            ));
        }

        for req in required_fields {
            if !self.fields.contains_key(*req) {
                return Err(UsageError::InvalidEdit("missing required edit field"));
            }
        }
        for (name, value) in &self.fields {
            if !allowed_fields.contains(&name.as_str()) {
                return Err(UsageError::InvalidEdit("unsupported edit field"));
            }
            let required = matches!(name.as_str(), "title" | "name");
            if value.len() > 4096 || (required && value.trim().is_empty()) || !is_xml_safe(value) {
                return Err(UsageError::InvalidEdit("invalid edit field text"));
            }
        }
        Ok(())
    }
}

fn is_xml_safe(value: &str) -> bool {
    value.chars().all(|ch| {
        matches!(ch, '\t' | '\n' | '\r')
            || (0x20..=0xD7FF).contains(&(ch as u32))
            || (0xE000..=0xFFFD).contains(&(ch as u32))
            || (0x10000..=0x10FFFF).contains(&(ch as u32))
    })
}

/// Trusted Windows directory roots permitted for `local_command` and `networked_command`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsTrustedRoots {
    pub roots: Vec<String>,
}

impl Default for WindowsTrustedRoots {
    fn default() -> Self {
        Self::from_env()
    }
}

impl WindowsTrustedRoots {
    /// Builds trusted roots from `%SystemRoot%` (`System32` and `SysWOW64`), `%ProgramFiles%`,
    /// and `%ProgramFiles(x86)%` when set to canonical drive paths, falling back to standard
    /// `C:\...` defaults.
    pub fn from_env() -> Self {
        let mut roots = Vec::with_capacity(4);
        let mut push_unique = |candidate: String| {
            let trimmed = candidate.trim_end_matches('\\').to_owned();
            if !roots
                .iter()
                .any(|existing: &String| existing.eq_ignore_ascii_case(&trimmed))
            {
                roots.push(trimmed);
            }
        };
        let sysroot = env::var("SystemRoot")
            .ok()
            .filter(|v| is_canonical_windows_dir(v))
            .unwrap_or_else(|| r"C:\Windows".to_owned());
        let sysroot = sysroot.trim_end_matches('\\');
        push_unique(format!("{sysroot}\\System32"));
        push_unique(format!("{sysroot}\\SysWOW64"));
        push_unique(
            env::var("ProgramFiles")
                .ok()
                .filter(|v| is_canonical_windows_dir(v))
                .unwrap_or_else(|| r"C:\Program Files".to_owned()),
        );
        push_unique(
            env::var("ProgramFiles(x86)")
                .ok()
                .filter(|v| is_canonical_windows_dir(v))
                .unwrap_or_else(|| r"C:\Program Files (x86)".to_owned()),
        );
        Self { roots }
    }
}

fn is_canonical_windows_dir(path: &str) -> bool {
    let trimmed = path.strip_suffix('\\').unwrap_or(path);
    validate_windows_drive_path_syntax(trimmed).is_ok()
}

fn validate_windows_drive_path_syntax(path: &str) -> Result<(), UsageError> {
    if path.is_empty() {
        return Err(UsageError::InvalidCommand("empty Windows executable path"));
    }
    if path.starts_with(r"\\") || path.starts_with("//") {
        return Err(UsageError::InvalidCommand(
            "UNC and Win32 device paths are forbidden",
        ));
    }
    if path.contains('/') {
        return Err(UsageError::InvalidCommand(
            "Windows executable path must use canonical backslashes",
        ));
    }
    let bytes = path.as_bytes();
    if bytes.len() < 4 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return Err(UsageError::InvalidCommand(
            "Windows executable path must be a canonical drive-absolute path",
        ));
    }
    let rest = &path[3..];
    if rest.contains(':') {
        return Err(UsageError::InvalidCommand(
            "alternate data streams and colons are forbidden in executable path",
        ));
    }
    for segment in rest.split('\\') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(UsageError::InvalidCommand(
                "executable path must not contain empty, '.' or '..' components",
            ));
        }
        if segment.ends_with(' ') || segment.ends_with('.') {
            return Err(UsageError::InvalidCommand(
                "executable path components must not end with space or '.'",
            ));
        }
        if segment
            .chars()
            .any(|c| !is_printable_char(c) || matches!(c, '<' | '>' | '"' | '|' | '?' | '*'))
        {
            return Err(UsageError::InvalidCommand(
                "executable path contains forbidden filename characters",
            ));
        }
    }
    Ok(())
}

/// Validates a command argv list and its Windows trusted executable path against default
/// `%SystemRoot%\System32`, `%ProgramFiles%`, and `%ProgramFiles(x86)%` roots.
pub fn validate_windows_command_path<S: AsRef<str>>(
    command: &[S],
) -> Result<Vec<String>, UsageError> {
    validate_windows_command_path_with_roots(command, &WindowsTrustedRoots::default())
}

/// Validates a command argv list and its Windows trusted executable path against `roots`.
pub fn validate_windows_command_path_with_roots<S: AsRef<str>>(
    command: &[S],
    roots: &WindowsTrustedRoots,
) -> Result<Vec<String>, UsageError> {
    if command.is_empty() || command.len() > MAX_COMMAND_ARGS + 1 {
        return Err(UsageError::InvalidCommand(
            "command must contain between 1 and 33 arguments",
        ));
    }
    let mut out = Vec::with_capacity(command.len());
    for arg in command {
        let s = arg.as_ref();
        if s.contains('\0')
            || s.len() > MAX_COMMAND_ARG_BYTES
            || (!s.is_empty() && !s.chars().all(is_printable_char))
        {
            return Err(UsageError::InvalidCommand(
                "command arguments must be short printable strings without NUL bytes",
            ));
        }
        out.push(s.to_owned());
    }

    let serialized = escape_json_to_ascii(
        &serde_json::to_string(&out)
            .map_err(|_| UsageError::InvalidCommand("failed to encode command arguments"))?,
    );
    if serialized.len() + 1 > MAX_COMMAND_JSON_BYTES {
        return Err(UsageError::InvalidCommand(
            "command argument list exceeds 16 KiB wire limit",
        ));
    }

    let exe = &out[0];
    validate_windows_drive_path_syntax(exe)?;
    let lower_exe = exe.to_ascii_lowercase();
    if !(lower_exe.ends_with(".exe") || lower_exe.ends_with(".com")) {
        return Err(UsageError::InvalidCommand(
            "Windows executable must end in .exe or .com",
        ));
    }
    let file_name = exe.rsplit('\\').next().unwrap_or("");
    if file_name.len() <= 4 {
        return Err(UsageError::InvalidCommand(
            "Windows executable filename cannot be empty",
        ));
    }

    let inside_trusted_root = roots.roots.iter().any(|root| {
        let trimmed = root.strip_suffix('\\').unwrap_or(root);
        let lower_root = trimmed.to_ascii_lowercase();
        lower_exe.starts_with(&lower_root)
            && lower_exe.as_bytes().get(lower_root.len()) == Some(&b'\\')
    });
    if !inside_trusted_root {
        return Err(UsageError::InvalidCommand(
            "Choose a trusted Windows executable under System32 or Program Files.",
        ));
    }

    Ok(out)
}

/// Supported HTTPS authentication schemes for `https` and `https_results`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpsAuth {
    Basic,
    Bearer,
    Template,
    Session,
}

/// Supported HTTPS methods matching `access_settings.py:HTTPS_METHODS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    Get,
    Head,
    Post,
    Put,
    Patch,
    Delete,
    Options,
}

impl HttpMethod {
    /// Returns `true` for mutating methods (`POST`, `PUT`, `PATCH`, `DELETE`).
    pub const fn is_write(&self) -> bool {
        matches!(self, Self::Post | Self::Put | Self::Patch | Self::Delete)
    }
}

/// Private POST authentication exchange inside an `https_results` descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultsLogin {
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<HttpMethod>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub form: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub json: Option<serde_json::Value>,
    pub capture: BTreeMap<String, String>,
}

/// Raw binary upload body options for `https` and `https_results`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RawBodySpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
}

/// `multipart/form-data` binary upload body options for `https` and `https_results`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultipartUploadSpec {
    pub file_field: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filename: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub json_fields: BTreeMap<String, serde_json::Value>,
}

/// Protected resource request inside an `https_results` descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultsRequest {
    pub path: String,
    pub auth: HttpsAuth,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<HttpMethod>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub query: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub form: Option<BTreeMap<String, String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub json: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_body: Option<RawBodySpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multipart: Option<MultipartUploadSpec>,
}

/// Projected scalar/column output specification for `https_results`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultProjection {
    #[serde(default)]
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub columns: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scalar: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headers: Option<Vec<String>>,
}

/// Agent-supplied credential usage descriptor (`agent_cli.py:USE_TYPES`).
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UsageDescriptor {
    LocalCommand {
        command: Vec<String>,
    },
    NetworkedCommand {
        command: Vec<String>,
        origin: String,
        prompt_variable: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prompt_contains: Option<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        environment: BTreeMap<String, String>,
    },
    Https {
        url: String,
        auth: HttpsAuth,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        method: Option<HttpMethod>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        json: Option<serde_json::Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        raw_body: Option<RawBodySpec>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        multipart: Option<MultipartUploadSpec>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        headers: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        query: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        certificate_sha256: Option<String>,
    },
    HttpsResults {
        origin: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        certificate_sha256: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        login: Option<ResultsLogin>,
        request: ResultsRequest,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approve_write_once: Option<bool>,
        result: ResultProjection,
    },
    Browser {
        url: String,
        submit_url: String,
        form_id: String,
        username_field: String,
        password_field: String,
        success_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        success_url: Option<String>,
    },
}

impl UsageDescriptor {
    /// Returns the required [`CredentialUse`] capability for this descriptor.
    pub const fn credential_use(&self) -> CredentialUse {
        match self {
            Self::LocalCommand { .. } => CredentialUse::LocalCommand,
            Self::NetworkedCommand { .. } => CredentialUse::NetworkedCommand,
            Self::Https { .. } => CredentialUse::Https,
            Self::HttpsResults { .. } => CredentialUse::HttpsResults,
            Self::Browser { .. } => CredentialUse::Browser,
        }
    }

    /// Returns `true` when this descriptor declares an upload body (`raw_body` or `multipart`).
    pub fn requires_upload_payload(&self) -> bool {
        match self {
            Self::Https {
                raw_body,
                multipart,
                ..
            } => raw_body.is_some() || multipart.is_some(),
            Self::HttpsResults { request, .. } => {
                request.raw_body.is_some() || request.multipart.is_some()
            }
            _ => false,
        }
    }

    /// Returns `true` when `input_path` / `input_base64` binary upload is valid for this descriptor.
    pub fn allows_upload_payload(&self) -> bool {
        match self {
            Self::NetworkedCommand { .. } => true,
            Self::Https { method, json, .. } => {
                method.unwrap_or(HttpMethod::Get).is_write() && json.is_none()
            }
            Self::HttpsResults { request, .. } => {
                request.method.unwrap_or(HttpMethod::Get).is_write()
                    && request.json.is_none()
                    && request.form.is_none()
            }
            _ => false,
        }
    }

    /// Validates all descriptor fields, origins, command paths, headers, JSON bodies, and projections.
    pub fn validate(&self) -> Result<(), UsageError> {
        match self {
            Self::LocalCommand { command } => {
                validate_windows_command_path(command)?;
                Ok(())
            }
            Self::NetworkedCommand {
                command,
                origin,
                prompt_variable,
                prompt_contains,
                environment,
            } => {
                validate_windows_command_path(command)?;
                Destination::parse_origin(origin, &[Scheme::Https, Scheme::Tcp])
                    .map_err(|_| UsageError::InvalidUsage("invalid networked_command origin"))?;
                if !is_valid_askpass_var(prompt_variable) {
                    return Err(UsageError::InvalidUsage(
                        "prompt_variable must match ^[A-Z][A-Z0-9_]{0,39}_ASKPASS$",
                    ));
                }
                if let Some(match_text) = prompt_contains {
                    if match_text.len() > 80
                        || match_text.trim().is_empty()
                        || !match_text.chars().all(is_printable_char)
                    {
                        return Err(UsageError::InvalidUsage(
                            "prompt_contains must be a short printable substring",
                        ));
                    }
                }
                validate_command_environment(environment)?;
                Ok(())
            }
            Self::Https {
                url,
                auth,
                method,
                json,
                raw_body,
                multipart,
                headers,
                query,
                certificate_sha256,
            } => {
                if *auth == HttpsAuth::Session {
                    return Err(UsageError::InvalidUsage(
                        "session auth is only valid for https_results",
                    ));
                }
                Destination::parse(url, &[Scheme::Https])
                    .map_err(|_| UsageError::InvalidUsage("invalid HTTPS target URL"))?;
                validate_optional_pin(certificate_sha256.as_deref())?;
                validate_http_headers(headers)?;
                validate_http_query(query)?;
                let effective_method = method.unwrap_or(HttpMethod::Get);
                let canonical_body = validate_optional_json_object(json.as_ref())?;
                let body_kind_count = usize::from(canonical_body.is_some())
                    + usize::from(raw_body.is_some())
                    + usize::from(multipart.is_some());
                if body_kind_count > 1 {
                    return Err(UsageError::InvalidUsage(
                        "specify at most one of json, raw_body, or multipart",
                    ));
                }
                if body_kind_count > 0 && !effective_method.is_write() {
                    return Err(UsageError::InvalidUsage(
                        "only write HTTPS methods (POST, PUT, PATCH, DELETE) accept a request body",
                    ));
                }
                if let Some(raw) = raw_body {
                    validate_raw_body_spec(raw)?;
                }
                if let Some(mp) = multipart {
                    if headers
                        .keys()
                        .any(|k| k.eq_ignore_ascii_case("content-type"))
                    {
                        return Err(UsageError::InvalidUsage(
                            "multipart request bodies set Content-Type with boundary automatically",
                        ));
                    }
                    validate_multipart_upload_spec(mp)?;
                }
                match auth {
                    HttpsAuth::Basic | HttpsAuth::Bearer => {
                        if headers
                            .keys()
                            .any(|k| k.eq_ignore_ascii_case("authorization"))
                        {
                            return Err(UsageError::InvalidUsage(
                                "Basic and Bearer requests set Authorization automatically",
                            ));
                        }
                        if headers
                            .values()
                            .any(|v| v.contains("{{") || v.contains("}}"))
                        {
                            return Err(UsageError::InvalidUsage(
                                "Basic and Bearer headers cannot embed credential references",
                            ));
                        }
                    }
                    HttpsAuth::Template => {
                        if canonical_body.is_some()
                            && headers
                                .keys()
                                .any(|k| k.eq_ignore_ascii_case("content-type"))
                        {
                            return Err(UsageError::InvalidUsage(
                                "JSON request bodies set Content-Type automatically",
                            ));
                        }
                        let mut refs = BTreeSet::new();
                        for (k, v) in headers {
                            if k.contains("{{") || k.contains("}}") {
                                return Err(UsageError::InvalidUsage(
                                    "credential references belong in header values, not names",
                                ));
                            }
                            collect_template_refs(v, &mut refs)?;
                        }
                        if let Some(body) = &canonical_body {
                            if contains_credential_ref_in_keys(body) {
                                return Err(UsageError::InvalidUsage(
                                    "credential references belong in JSON values, not keys",
                                ));
                            }
                            collect_template_refs_in_json(body, &mut refs)?;
                        }
                        if !has_secret_credential_ref(&refs) {
                            return Err(UsageError::InvalidUsage(
                                "template auth must reference {{password}}, {{totp}}, or {{attr.<name>}} in a transmitted value",
                            ));
                        }
                    }
                    HttpsAuth::Session => unreachable!(),
                }
                Ok(())
            }
            Self::HttpsResults {
                origin,
                certificate_sha256,
                login,
                request,
                approve_write_once,
                result,
            } => {
                Destination::parse_https_origin(origin)
                    .map_err(|_| UsageError::InvalidUsage("invalid https_results origin"))?;
                validate_optional_pin(certificate_sha256.as_deref())?;
                let session_refs = match login {
                    Some(l) => validate_results_login(l)?,
                    None => BTreeSet::new(),
                };
                validate_results_request(request, &session_refs, *approve_write_once)?;
                validate_result_projection(result)?;
                Ok(())
            }
            Self::Browser {
                url,
                submit_url,
                form_id,
                username_field,
                password_field,
                success_id,
                success_url,
            } => {
                let entry_dest = Destination::parse(url, &[Scheme::Https])
                    .map_err(|_| UsageError::InvalidUsage("invalid browser URL"))?;
                let submit_dest = Destination::parse(submit_url, &[Scheme::Https])
                    .map_err(|_| UsageError::InvalidUsage("invalid browser submit_url"))?;
                if (submit_dest.host.as_str(), submit_dest.port)
                    != (entry_dest.host.as_str(), entry_dest.port)
                {
                    return Err(UsageError::InvalidUsage(
                        "browser url and submit_url must share the same HTTPS origin",
                    ));
                }
                if let Some(succ) = success_url.as_deref().filter(|s| !s.is_empty()) {
                    let succ_dest = Destination::parse(succ, &[Scheme::Https])
                        .map_err(|_| UsageError::InvalidUsage("invalid browser success_url"))?;
                    if (succ_dest.host.as_str(), succ_dest.port)
                        != (entry_dest.host.as_str(), entry_dest.port)
                    {
                        return Err(UsageError::InvalidUsage(
                            "browser success_url must share the same HTTPS origin",
                        ));
                    }
                }
                for field in [form_id, username_field, password_field, success_id] {
                    if !is_valid_html_identifier(field) {
                        return Err(UsageError::InvalidUsage(
                            "invalid HTML identifier or input name",
                        ));
                    }
                }
                if username_field == password_field {
                    return Err(UsageError::InvalidUsage(
                        "username_field and password_field must differ",
                    ));
                }
                Ok(())
            }
        }
    }
}

pub(crate) fn validate_optional_pin(pin: Option<&str>) -> Result<(), UsageError> {
    if let Some(p) = pin {
        if !is_lower_sha256_hex(p) {
            return Err(UsageError::InvalidUsage(
                "certificate_sha256 must be 64 lowercase hex characters",
            ));
        }
    }
    Ok(())
}

fn is_valid_askpass_var(name: &str) -> bool {
    let Some(prefix) = name.strip_suffix("_ASKPASS") else {
        return false;
    };
    !prefix.is_empty()
        && prefix.len() <= 40
        && prefix.as_bytes()[0].is_ascii_uppercase()
        && prefix
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

fn validate_command_environment(env_map: &BTreeMap<String, String>) -> Result<(), UsageError> {
    if env_map.len() > 16 {
        return Err(UsageError::InvalidUsage(
            "use at most 16 command environment variables",
        ));
    }
    let mut total = 0usize;
    for (name, value) in env_map {
        if name.is_empty()
            || name.len() > 64
            || !(name.as_bytes()[0].is_ascii_alphabetic() || name.as_bytes()[0] == b'_')
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(UsageError::InvalidUsage(
                "invalid environment variable name",
            ));
        }
        let upper = name.to_ascii_uppercase();
        if PROTECTED_ENV_VARS.contains(&upper.as_str())
            || upper.starts_with("KEEPER_")
            || upper.starts_with("LD_")
            || upper.starts_with("DYLD_")
            || upper.starts_with("PYTHON")
            || upper.ends_with("_ASKPASS")
        {
            return Err(UsageError::InvalidUsage(
                "protected or credential-routing environment variable is forbidden",
            ));
        }
        if value.len() > 1024
            || (!value.is_empty() && !value.chars().all(is_printable_char))
            || value.contains("{{password}}")
            || value.contains("{{username}}")
        {
            return Err(UsageError::InvalidUsage(
                "invalid command environment value",
            ));
        }
        total += name.len() + value.len();
    }
    if total > 4096 {
        return Err(UsageError::InvalidUsage(
            "command environment exceeds 4096 byte limit",
        ));
    }
    Ok(())
}

fn sanitize_diagnostic_label(raw: &str, max_len: usize) -> String {
    let mut out = String::new();
    for ch in raw.chars().take(max_len) {
        if ch.is_ascii_graphic() || ch == ' ' {
            out.push(ch);
        } else {
            out.push_str(&format!("\\u{{{:x}}}", ch as u32));
        }
    }
    if raw.chars().count() > max_len {
        out.push_str("...");
    }
    out
}

pub(crate) fn validate_http_headers(headers: &BTreeMap<String, String>) -> Result<(), UsageError> {
    if headers.len() > 16 {
        return Err(UsageError::InvalidUsage("use at most 16 headers"));
    }
    let mut seen_lower = BTreeSet::new();
    let mut total = 0usize;
    for (name, value) in headers {
        if name.is_empty() || name.len() > 64 || !name.bytes().all(is_http_token_byte) {
            let preview = sanitize_diagnostic_label(name, 48);
            let hint = if name.contains('"') || name.contains('\'') {
                " (remove literal quotes from the header key name)"
            } else if name.bytes().any(|b| b.is_ascii_whitespace()) {
                " (header names cannot contain whitespace)"
            } else {
                " (must be 1..=64 RFC 9110 token characters)"
            };
            return Err(UsageError::InvalidUsageDetail(format!(
                "invalid HTTP header name '{preview}'{hint}"
            )));
        }
        let lowered = name.to_ascii_lowercase();
        if RESERVED_HTTP_HEADERS.contains(&lowered.as_str()) {
            return Err(UsageError::InvalidUsageDetail(format!(
                "reserved HTTP header name '{lowered}' cannot be overridden"
            )));
        }
        if !seen_lower.insert(lowered.clone()) {
            return Err(UsageError::InvalidUsageDetail(format!(
                "duplicate HTTP header name '{lowered}'"
            )));
        }
        if value.len() > 2048 || !value.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
            return Err(UsageError::InvalidUsageDetail(format!(
                "invalid HTTP header value for '{lowered}' (must be printable ASCII, <= 2048 bytes)"
            )));
        }
        total += name.len() + value.len();
    }
    if total > 4096 {
        return Err(UsageError::InvalidUsage("headers exceed 4096 byte limit"));
    }
    Ok(())
}

pub(crate) fn validate_content_type_value(ct: &str) -> Result<(), UsageError> {
    let trimmed = ct.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || !trimmed.bytes().all(|b| (0x20..=0x7e).contains(&b))
        || trimmed.contains(['\r', '\n', '\0'])
        || trimmed.contains("{{")
        || trimmed.contains("}}")
        || !trimmed.contains('/')
    {
        let preview = sanitize_diagnostic_label(ct, 48);
        return Err(UsageError::InvalidUsageDetail(format!(
            "invalid MIME content_type '{preview}' (expected type/subtype without control chars or templates)"
        )));
    }
    Ok(())
}

pub(crate) fn validate_raw_body_spec(raw: &RawBodySpec) -> Result<(), UsageError> {
    if let Some(ct) = &raw.content_type {
        validate_content_type_value(ct)?;
    }
    Ok(())
}

pub(crate) fn validate_multipart_upload_spec(mp: &MultipartUploadSpec) -> Result<(), UsageError> {
    if mp.file_field.is_empty()
        || mp.file_field.len() > 64
        || !mp.file_field.bytes().all(is_http_token_byte)
    {
        let preview = sanitize_diagnostic_label(&mp.file_field, 48);
        return Err(UsageError::InvalidUsageDetail(format!(
            "invalid multipart.file_field '{preview}' (must be 1..=64 token characters)"
        )));
    }
    if let Some(filename) = &mp.filename {
        if filename.is_empty()
            || filename.len() > 160
            || !filename.bytes().all(|b| (0x20..=0x7e).contains(&b))
            || filename.contains(['/', '\\', '"', '\r', '\n', '\0'])
            || filename.contains("{{")
            || filename.contains("}}")
        {
            let preview = sanitize_diagnostic_label(filename, 48);
            return Err(UsageError::InvalidUsageDetail(format!(
                "invalid multipart.filename '{preview}' (must be printable ASCII without path separators or quotes)"
            )));
        }
    }
    if let Some(ct) = &mp.content_type {
        validate_content_type_value(ct)?;
    }
    if mp.fields.len() > 16 {
        return Err(UsageError::InvalidUsage(
            "multipart.fields accepts at most 16 entries",
        ));
    }
    if mp.json_fields.len() > 8 {
        return Err(UsageError::InvalidUsage(
            "multipart.json_fields accepts at most 8 entries",
        ));
    }
    let mut seen_names = BTreeSet::new();
    seen_names.insert(mp.file_field.as_str());
    let mut total_meta_bytes = 0usize;
    for (k, v) in &mp.fields {
        if k.is_empty() || k.len() > 64 || !k.bytes().all(is_http_token_byte) {
            let preview = sanitize_diagnostic_label(k, 48);
            return Err(UsageError::InvalidUsageDetail(format!(
                "invalid multipart field name '{preview}'"
            )));
        }
        if !seen_names.insert(k.as_str()) {
            return Err(UsageError::InvalidUsageDetail(format!(
                "duplicate multipart field name '{k}'"
            )));
        }
        if !v.chars().all(is_printable_char) || v.contains("{{") || v.contains("}}") {
            return Err(UsageError::InvalidUsageDetail(format!(
                "multipart field '{k}' must be printable text without credential templates"
            )));
        }
        total_meta_bytes = total_meta_bytes.saturating_add(k.len() + v.len());
    }
    for (k, v) in &mp.json_fields {
        if k.is_empty() || k.len() > 64 || !k.bytes().all(is_http_token_byte) {
            let preview = sanitize_diagnostic_label(k, 48);
            return Err(UsageError::InvalidUsageDetail(format!(
                "invalid multipart json_field name '{preview}'"
            )));
        }
        if !seen_names.insert(k.as_str()) {
            return Err(UsageError::InvalidUsageDetail(format!(
                "duplicate multipart field name '{k}'"
            )));
        }
        if !v.is_object() {
            return Err(UsageError::InvalidUsageDetail(format!(
                "multipart.json_fields['{k}'] must be a JSON object"
            )));
        }
        validate_json_value(v, REQUEST_MAX_DEPTH).map_err(|_| {
            UsageError::InvalidUsage("multipart JSON field exceeds depth or number rules")
        })?;
        if contains_template_markers(v) {
            return Err(UsageError::InvalidUsage(
                "multipart JSON fields cannot embed credential or session placeholders",
            ));
        }
        let serialized = canonical_json_utf8(v)
            .map_err(|_| UsageError::InvalidUsage("invalid multipart JSON field"))?;
        total_meta_bytes = total_meta_bytes.saturating_add(k.len() + serialized.len());
    }
    if total_meta_bytes > HTTPS_BODY_LIMIT {
        return Err(UsageError::InvalidUsage(
            "multipart text/JSON metadata exceeds 65536 byte limit",
        ));
    }
    Ok(())
}

pub(crate) fn validate_http_query(query: &BTreeMap<String, String>) -> Result<(), UsageError> {
    if query.len() > 32 {
        return Err(UsageError::InvalidUsage("use at most 32 query parameters"));
    }
    let mut encoded_len = 0usize;
    for (idx, (name, value)) in query.iter().enumerate() {
        if name.is_empty()
            || !name.chars().all(is_printable_char)
            || !value.chars().all(is_printable_char)
            || name.contains("{{password}}")
            || name.contains("{{username}}")
            || value.contains("{{password}}")
            || value.contains("{{username}}")
        {
            return Err(UsageError::InvalidUsage("invalid HTTP query parameter"));
        }
        if idx > 0 {
            encoded_len += 1;
        }
        encoded_len += url::form_urlencoded::byte_serialize(name.as_bytes())
            .map(str::len)
            .sum::<usize>();
        encoded_len += 1;
        encoded_len += url::form_urlencoded::byte_serialize(value.as_bytes())
            .map(str::len)
            .sum::<usize>();
    }
    if encoded_len > 2048 {
        return Err(UsageError::InvalidUsage("query exceeds 2048 byte limit"));
    }
    Ok(())
}

fn validate_optional_json_object(
    value: Option<&serde_json::Value>,
) -> Result<Option<serde_json::Value>, UsageError> {
    let Some(val) = value else {
        return Ok(None);
    };
    let parsed = match val {
        serde_json::Value::String(s) => {
            if s.is_empty() {
                return Ok(None);
            }
            if s.len() > HTTPS_BODY_LIMIT {
                return Err(UsageError::InvalidUsage("JSON body exceeds 65536 bytes"));
            }
            let obj = parse_strict_object(s, REQUEST_MAX_DEPTH)
                .map_err(|_| UsageError::InvalidUsage("invalid JSON request body"))?;
            serde_json::Value::Object(obj)
        }
        serde_json::Value::Object(_) => {
            validate_json_value(val, REQUEST_MAX_DEPTH)
                .map_err(|_| UsageError::InvalidUsage("JSON body exceeds depth or number rules"))?;
            val.clone()
        }
        _ => {
            return Err(UsageError::InvalidUsage(
                "JSON body must be an object or JSON string",
            ));
        }
    };
    let serialized = canonical_json_utf8(&parsed)
        .map_err(|_| UsageError::InvalidUsage("invalid JSON request body"))?;
    if serialized.len() > HTTPS_BODY_LIMIT {
        return Err(UsageError::InvalidUsage("JSON body exceeds 65536 bytes"));
    }
    Ok(Some(parsed))
}

fn contains_credential_ref_in_keys(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Object(map) => map.iter().any(|(k, v)| {
            k.contains("{{") || k.contains("}}") || contains_credential_ref_in_keys(v)
        }),
        serde_json::Value::Array(items) => items.iter().any(contains_credential_ref_in_keys),
        _ => false,
    }
}

fn is_valid_credential_template_ref(ref_name: &str) -> bool {
    if matches!(ref_name, "password" | "username" | "totp") {
        return true;
    }
    if let Some(attr) = ref_name.strip_prefix("attr.") {
        return !attr.is_empty()
            && attr.len() <= 64
            && attr != "otp"
            && attr
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
    }
    false
}

fn collect_template_refs(value: &str, out: &mut BTreeSet<String>) -> Result<(), UsageError> {
    let mut rest = value;
    while let Some(start) = rest.find("{{") {
        let before = &rest[..start];
        if before.contains("}}") {
            return Err(UsageError::InvalidUsage("unsupported credential reference"));
        }
        let after_open = &rest[start + 2..];
        let Some(end) = after_open.find("}}") else {
            return Err(UsageError::InvalidUsage("unsupported credential reference"));
        };
        let ref_name = &after_open[..end];
        if !is_valid_credential_template_ref(ref_name) {
            return Err(UsageError::InvalidUsage("unsupported credential reference"));
        }
        out.insert(ref_name.to_owned());
        rest = &after_open[end + 2..];
    }
    if rest.contains("}}") {
        return Err(UsageError::InvalidUsage("unsupported credential reference"));
    }
    Ok(())
}

fn collect_template_refs_in_json(
    value: &serde_json::Value,
    out: &mut BTreeSet<String>,
) -> Result<(), UsageError> {
    match value {
        serde_json::Value::String(s) => collect_template_refs(s, out),
        serde_json::Value::Array(items) => {
            for item in items {
                collect_template_refs_in_json(item, out)?;
            }
            Ok(())
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                if k.contains("{{") || k.contains("}}") {
                    return Err(UsageError::InvalidUsage(
                        "credential references belong in JSON values, not keys",
                    ));
                }
                collect_template_refs_in_json(v, out)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn has_secret_credential_ref(refs: &BTreeSet<String>) -> bool {
    refs.iter()
        .any(|r| r == "password" || r == "totp" || r.starts_with("attr."))
}

fn contains_template_markers(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::String(s) => s.contains("{{") || s.contains("}}"),
        serde_json::Value::Array(items) => items.iter().any(contains_template_markers),
        serde_json::Value::Object(map) => map
            .iter()
            .any(|(k, v)| k.contains("{{") || k.contains("}}") || contains_template_markers(v)),
        _ => false,
    }
}

fn is_http_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn is_valid_html_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 80
        && (value.as_bytes()[0].is_ascii_alphanumeric() || value.as_bytes()[0] == b'_')
        && value.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'[' | b']' | b'-')
        })
}

pub(crate) fn validate_resource_path(path: &str) -> Result<(), UsageError> {
    if path.is_empty()
        || path.len() > 2048
        || !path.starts_with('/')
        || path.starts_with("//")
        || !path.bytes().all(|b| (0x21..=0x7e).contains(&b))
        || path.contains('?')
        || path.contains('#')
        || path.contains('\\')
        || path.contains("{{")
        || path.contains("}}")
    {
        return Err(UsageError::InvalidUsage(
            "use a root-relative resource path without query, fragment, or templates",
        ));
    }
    Ok(())
}

pub(crate) fn validate_json_pointer(pointer: &str) -> Result<(), UsageError> {
    if pointer.is_empty() {
        return Ok(());
    }
    if pointer.len() > 256 || !pointer.starts_with('/') || !pointer.chars().all(is_printable_char) {
        return Err(UsageError::InvalidUsage("invalid JSON pointer"));
    }
    let parts: Vec<&str> = pointer.split('/').skip(1).collect();
    if parts.len() > 16 {
        return Err(UsageError::InvalidUsage("JSON pointer exceeds 16 segments"));
    }
    for part in parts {
        let mut chars = part.chars();
        while let Some(ch) = chars.next() {
            if ch == '~' && !matches!(chars.next(), Some('0' | '1')) {
                return Err(UsageError::InvalidUsage("invalid JSON pointer escape"));
            }
        }
    }
    Ok(())
}

pub(crate) fn validate_results_login(login: &ResultsLogin) -> Result<BTreeSet<String>, UsageError> {
    validate_results_login_inner(login, false)
}

pub(crate) fn validate_results_login_strict(
    login: &ResultsLogin,
) -> Result<BTreeSet<String>, UsageError> {
    validate_results_login_inner(login, true)
}

fn validate_results_login_inner(
    login: &ResultsLogin,
    require_secret_ref: bool,
) -> Result<BTreeSet<String>, UsageError> {
    validate_resource_path(&login.path)?;
    if let Some(m) = login.method {
        if m != HttpMethod::Post {
            return Err(UsageError::InvalidUsage(
                "results login method must be POST",
            ));
        }
    }
    if login.form.is_some() && login.json.is_some() {
        return Err(UsageError::InvalidUsage(
            "login cannot specify both form and json",
        ));
    }
    if login.form.is_none() && login.json.is_none() && login.headers.is_empty() {
        return Err(UsageError::InvalidUsage(
            "login requires form, json, or headers",
        ));
    }
    validate_http_headers(&login.headers)?;
    let mut login_refs = BTreeSet::new();
    for (k, v) in &login.headers {
        if k.contains("{{") || k.contains("}}") {
            return Err(UsageError::InvalidUsage(
                "credential references belong in header values, not names",
            ));
        }
        collect_template_refs(v, &mut login_refs)?;
    }
    if let Some(form) = &login.form {
        if form.len() > 16
            || form.iter().any(|(k, v)| {
                k.is_empty()
                    || k.contains("{{")
                    || k.contains("}}")
                    || !k.chars().all(is_printable_char)
                    || !v.chars().all(is_printable_char)
            })
        {
            return Err(UsageError::InvalidUsage("invalid login form map"));
        }
        for v in form.values() {
            collect_template_refs(v, &mut login_refs)?;
        }
    }
    if let Some(body) = validate_optional_json_object(login.json.as_ref())? {
        collect_template_refs_in_json(&body, &mut login_refs)?;
    }
    if require_secret_ref && !has_secret_credential_ref(&login_refs) {
        return Err(UsageError::InvalidUsage(
            "private login must reference {{password}}, {{totp}}, or {{attr.<name>}}",
        ));
    }
    if login.capture.is_empty() || login.capture.len() > 4 {
        return Err(UsageError::InvalidUsage(
            "login capture requires 1 to 4 named entries",
        ));
    }
    let mut session_refs = BTreeSet::new();
    for (key, target) in &login.capture {
        if !is_valid_capture_name(key) {
            return Err(UsageError::InvalidUsage("invalid login capture name"));
        }
        if let Some(h) = target.strip_prefix("header:") {
            if h.is_empty() || h.len() > 64 || !h.bytes().all(is_http_token_byte) {
                return Err(UsageError::InvalidUsage("invalid header capture target"));
            }
        } else if let Some(c) = target.strip_prefix("cookie:") {
            if c.is_empty() || c.len() > 64 || !c.bytes().all(is_http_token_byte) {
                return Err(UsageError::InvalidUsage("invalid cookie capture target"));
            }
        } else {
            validate_json_pointer(target)?;
        }
        session_refs.insert(format!("session.{key}"));
    }
    Ok(session_refs)
}

pub(crate) fn validate_results_request(
    req: &ResultsRequest,
    session_refs: &BTreeSet<String>,
    approve_write_once: Option<bool>,
) -> Result<(), UsageError> {
    validate_resource_path(&req.path)?;
    let method = req.method.unwrap_or(HttpMethod::Get);
    if let Some(flag) = approve_write_once {
        if !flag || !method.is_write() {
            return Err(UsageError::InvalidUsage(
                "approve_write_once=true requires a write HTTP method",
            ));
        }
    }
    let body_kind_count = usize::from(req.form.is_some())
        + usize::from(req.json.is_some())
        + usize::from(req.raw_body.is_some())
        + usize::from(req.multipart.is_some());
    if body_kind_count > 1 {
        return Err(UsageError::InvalidUsage(
            "request can specify at most one of form, json, raw_body, or multipart",
        ));
    }
    if body_kind_count > 0 && !method.is_write() {
        return Err(UsageError::InvalidUsage(
            "request body requires a write HTTP method (POST, PUT, PATCH, DELETE)",
        ));
    }
    if let Some(raw) = &req.raw_body {
        validate_raw_body_spec(raw)?;
    }
    if let Some(mp) = &req.multipart {
        if req
            .headers
            .keys()
            .any(|k| k.eq_ignore_ascii_case("content-type"))
        {
            return Err(UsageError::InvalidUsage(
                "multipart request bodies set Content-Type with boundary automatically",
            ));
        }
        validate_multipart_upload_spec(mp)?;
    }
    if let Some(form) = &req.form {
        for (k, v) in form {
            if k.is_empty()
                || !k.chars().all(is_printable_char)
                || !v.chars().all(is_printable_char)
                || k.contains("{{")
                || v.contains("{{")
            {
                return Err(UsageError::InvalidUsage("invalid resource form body"));
            }
        }
    }
    if let Some(body) = validate_optional_json_object(req.json.as_ref())? {
        if contains_template_markers(&body) {
            return Err(UsageError::InvalidUsage(
                "resource request bodies cannot embed credential or session placeholders",
            ));
        }
    }
    validate_http_headers(&req.headers)?;
    validate_http_query(&req.query)?;
    if matches!(req.auth, HttpsAuth::Basic | HttpsAuth::Bearer)
        && req
            .headers
            .keys()
            .any(|k| k.eq_ignore_ascii_case("authorization"))
    {
        return Err(UsageError::InvalidUsage(
            "Basic and Bearer requests set Authorization automatically",
        ));
    }
    if req.auth == HttpsAuth::Session {
        if session_refs.is_empty() {
            return Err(UsageError::InvalidUsage(
                "session auth requires a private login with captures",
            ));
        }
        let uses_session = req.headers.values().any(|v| {
            session_refs
                .iter()
                .any(|sref| v.contains(&format!("{{{{{sref}}}}}")))
        });
        if !uses_session {
            return Err(UsageError::InvalidUsage(
                "session auth headers must reference a captured session token",
            ));
        }
    } else if req.auth == HttpsAuth::Template {
        let mut refs = BTreeSet::new();
        for v in req.headers.values() {
            collect_template_refs(v, &mut refs)?;
        }
        if !has_secret_credential_ref(&refs) {
            return Err(UsageError::InvalidUsage(
                "template auth headers must reference {{password}}, {{totp}}, or {{attr.<name>}}",
            ));
        }
    }
    Ok(())
}

pub(crate) fn validate_result_projection(proj: &ResultProjection) -> Result<(), UsageError> {
    validate_json_pointer(&proj.path)?;
    let cols = match (&proj.columns, &proj.scalar) {
        (Some(cols), None) => cols.as_slice(),
        (None, Some(scalar)) => std::slice::from_ref(scalar),
        _ => {
            return Err(UsageError::InvalidUsage(
                "projection must specify exactly one of columns or scalar",
            ));
        }
    };
    if cols.is_empty() || cols.len() > MAX_RESULT_COLUMNS {
        return Err(UsageError::InvalidUsage(
            "projection requires 1 to 32 unique columns",
        ));
    }
    let mut unique = BTreeSet::new();
    for col in cols {
        if !is_valid_result_column(col) || !unique.insert(col.as_str()) {
            return Err(UsageError::InvalidUsage(
                "invalid or duplicate noncredential result column",
            ));
        }
    }
    if proj.scalar.is_some() && proj.path.split('/').any(is_private_column_segment) {
        return Err(UsageError::InvalidUsage(
            "scalar result path cannot reference a credential field",
        ));
    }
    if let Some(hdrs) = &proj.headers {
        if hdrs.is_empty() || hdrs.len() > 8 {
            return Err(UsageError::InvalidUsage(
                "result headers must contain 1 to 8 unique header names",
            ));
        }
        let mut seen = BTreeSet::new();
        for h in hdrs {
            if h.is_empty()
                || h.len() > 64
                || !h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err(UsageError::InvalidUsage("invalid result header name"));
            }
            let lower = h.to_ascii_lowercase();
            if FORBIDDEN_RESULT_HEADERS.contains(&lower.as_str()) || !seen.insert(lower) {
                return Err(UsageError::InvalidUsage(
                    "forbidden or duplicate result header name",
                ));
            }
        }
    }
    Ok(())
}

fn is_valid_capture_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name.as_bytes()[0].is_ascii_alphabetic()
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn is_valid_result_column(name: &str) -> bool {
    if name.is_empty()
        || name.len() > 128
        || name.starts_with('.')
        || name.ends_with('.')
        || name.contains("..")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return false;
    }
    name.split('.')
        .all(|segment| !segment.is_empty() && !is_private_column_segment(segment))
}

fn is_private_column_segment(segment: &str) -> bool {
    if segment.is_empty() {
        return false;
    }
    let normalized: String = segment
        .chars()
        .filter(|&c| c != '_' && c != '-')
        .flat_map(|c| c.to_lowercase())
        .collect();
    PRIVATE_RESULT_COLUMNS.contains(&normalized.as_str())
}

/// Kind of step inside a reviewed [`WorkflowManifest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkflowStepKind {
    #[default]
    Write,
    Console,
    Guest,
}

/// Typed `expected_id` capture value (`1 <= int < 2^53` or short printable string).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CaptureValue {
    Int(u64),
    Text(String),
}

impl CaptureValue {
    /// Checks `workflow.py:_valid_capture` limits.
    pub fn is_valid(&self) -> bool {
        match self {
            Self::Int(v) => (1..(1u64 << 53)).contains(v),
            Self::Text(s) => {
                !s.is_empty()
                    && s.len() <= 128
                    && s.chars().all(is_printable_char)
                    && !s.contains('\0')
                    && !s.contains("{{")
                    && !s.contains("}}")
            }
        }
    }
}

/// Single step in a [`WorkflowManifest`] matching `workflow.py`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowStep {
    pub name: String,
    #[serde(default)]
    pub kind: WorkflowStepKind,
    pub request: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<ResultProjection>,
    #[serde(default)]
    pub capture_id: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_id: Option<CaptureValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
}

/// Multi-step reviewed workflow manifest (`workflow.py`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkflowManifest {
    pub id: Uuid,
    pub vault: Uuid,
    pub entry: Uuid,
    pub origin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login: Option<ResultsLogin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minutes: Option<u32>,
    pub steps: Vec<WorkflowStep>,
}

impl WorkflowManifest {
    /// Deterministic UUIDv5 write receipt ID for `(workflow_id, step_name)`, matching `workflow.py:receipt_id`.
    pub fn receipt_id(workflow_id: Uuid, step_name: &str) -> Uuid {
        Uuid::new_v5(&workflow_id, step_name.as_bytes())
    }

    /// Validates manifest invariants, origin/pin, step ordering, and `{step}` / `$from` bindings.
    pub fn validate(&self) -> Result<(), UsageError> {
        Destination::parse_https_origin(&self.origin)
            .map_err(|_| UsageError::InvalidWorkflow("invalid workflow HTTPS origin"))?;
        validate_optional_pin(self.certificate_sha256.as_deref())?;
        if let Some(login) = &self.login {
            validate_results_login(login)?;
        }
        let minutes = self.minutes.unwrap_or(30);
        if !(1..=60).contains(&minutes) {
            return Err(UsageError::InvalidWorkflow(
                "workflow window must be between 1 and 60 minutes",
            ));
        }
        if self.steps.is_empty() || self.steps.len() > MAX_WORKFLOW_STEPS {
            return Err(UsageError::InvalidWorkflow(
                "workflow must define between 1 and 8 steps",
            ));
        }

        let mut seen_steps = BTreeSet::new();
        let mut captured_steps = BTreeSet::new();

        for step in &self.steps {
            if !is_valid_step_name(&step.name) || !seen_steps.insert(step.name.as_str()) {
                return Err(UsageError::InvalidWorkflow(
                    "workflow steps must have distinct valid lowercase names",
                ));
            }
            if !step.request.is_object() {
                return Err(UsageError::InvalidWorkflow(
                    "workflow step request must be a JSON object",
                ));
            }
            match step.kind {
                WorkflowStepKind::Write => {
                    if step.command.is_some() {
                        return Err(UsageError::InvalidWorkflow(
                            "write workflow steps cannot carry a guest command",
                        ));
                    }
                    let proj = step.result.as_ref().ok_or(UsageError::InvalidWorkflow(
                        "write workflow steps require a result projection",
                    ))?;
                    validate_result_projection(proj)?;
                    if step.capture_id && proj.scalar.is_none() {
                        return Err(UsageError::InvalidWorkflow(
                            "captured ID must come from a scalar result projection",
                        ));
                    }
                    if let Some(expected) = &step.expected_id {
                        if !step.capture_id || !expected.is_valid() {
                            return Err(UsageError::InvalidWorkflow(
                                "expected_id requires capture_id=true and a bounded value",
                            ));
                        }
                    }
                    validate_step_references(&step.request, &captured_steps)?;
                }
                WorkflowStepKind::Console => {
                    if step.capture_id || step.expected_id.is_some() || step.result.is_some() {
                        return Err(UsageError::InvalidWorkflow(
                            "console step does not support result or capture fields",
                        ));
                    }
                    let obj = step.request.as_object().unwrap();
                    if obj.len() != 2 || !obj.contains_key("connect") || !obj.contains_key("socket")
                    {
                        return Err(UsageError::InvalidWorkflow(
                            "console step request must contain only connect and socket",
                        ));
                    }
                    validate_step_references(&obj["connect"], &captured_steps)?;
                    validate_step_references(&obj["socket"], &captured_steps)?;
                }
                WorkflowStepKind::Guest => {
                    if step.capture_id || step.expected_id.is_some() || step.result.is_some() {
                        return Err(UsageError::InvalidWorkflow(
                            "guest step does not support result or capture fields",
                        ));
                    }
                    let obj = step.request.as_object().unwrap();
                    if obj.contains_key("origin")
                        || obj.contains_key("login")
                        || obj.contains_key("certificate_sha256")
                    {
                        return Err(UsageError::InvalidWorkflow(
                            "guest workflow steps inherit manifest origin, login, and pin",
                        ));
                    }
                    if let Some(cmd) = &step.command {
                        if cmd.is_empty() || cmd.len() > 2048 || !cmd.is_ascii() {
                            return Err(UsageError::InvalidWorkflow("invalid guest step command"));
                        }
                    }
                    for stage in ["submit", "poll"] {
                        if let Some(req) = obj.get(stage).and_then(|s| s.get("request")) {
                            validate_step_references(req, &captured_steps)?;
                        }
                    }
                }
            }
            if step.capture_id {
                captured_steps.insert(step.name.as_str());
            }
        }
        Ok(())
    }

    /// Computes canonical SHA-256 hex digest of the manifest matching `workflow.py`.
    pub fn digest(&self) -> Result<String, UsageError> {
        let value = serde_json::to_value(self)
            .map_err(|_| UsageError::InvalidWorkflow("failed to serialize workflow manifest"))?;
        let canonical = canonical_json_ascii(&value)
            .map_err(|_| UsageError::InvalidWorkflow("failed to canonicalize workflow manifest"))?;
        let mut bytes = canonical.into_bytes();
        bytes.push(b'\n');
        use sha2::{Digest, Sha256};
        Ok(hex::encode(Sha256::digest(&bytes)))
    }
}

fn is_valid_step_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && name.as_bytes()[0].is_ascii_lowercase()
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn validate_step_references(
    req: &serde_json::Value,
    captured_steps: &BTreeSet<&str>,
) -> Result<(), UsageError> {
    if let Some(path) = req.get("path").and_then(|v| v.as_str()) {
        for segment in path.split('/') {
            let lower = segment.to_ascii_lowercase();
            if segment.starts_with('{') && segment.ends_with('}') && segment.len() > 2 {
                let target = &segment[1..segment.len() - 1];
                if !is_valid_step_name(target) || !captured_steps.contains(target) {
                    return Err(UsageError::InvalidWorkflow(
                        "path step reference must name an earlier capture_id step",
                    ));
                }
            } else if segment.contains('{')
                || segment.contains('}')
                || lower.contains("%7b")
                || lower.contains("%7d")
            {
                return Err(UsageError::InvalidWorkflow(
                    "only whole path segments may reference approved step results",
                ));
            }
        }
    }
    for field in ["json", "query", "form"] {
        if let Some(val) = req.get(field) {
            if !val.is_object() {
                return Err(UsageError::InvalidWorkflow(
                    "workflow request bodies and parameters must be objects",
                ));
            }
            validate_from_bindings(val, captured_steps)?;
        }
    }
    Ok(())
}

fn validate_from_bindings(
    value: &serde_json::Value,
    captured_steps: &BTreeSet<&str>,
) -> Result<(), UsageError> {
    match value {
        serde_json::Value::Object(map) => {
            if map.len() == 1 {
                if let Some(target_val) = map.get("$from") {
                    let target = target_val.as_str().ok_or(UsageError::InvalidWorkflow(
                        "$from binding must name a preceding step",
                    ))?;
                    if !captured_steps.contains(target) {
                        return Err(UsageError::InvalidWorkflow(
                            "$from reference must identify a preceding capture_id step",
                        ));
                    }
                    return Ok(());
                }
            }
            for item in map.values() {
                validate_from_bindings(item, captured_steps)?;
            }
            Ok(())
        }
        serde_json::Value::Array(items) => {
            for item in items {
                validate_from_bindings(item, captured_steps)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_use_invariants_enforce_ssh_sudo_https_body_and_local_command() {
        assert_eq!(CredentialUse::ALL.len(), 9);

        // ssh_sudo requires ssh_exec in the same item.
        assert!(validate_credential_permissions(
            &[CredentialUse::SshSudo],
            &["ssh://host.example"],
            false
        )
        .is_err());
        let (uses, origins) = validate_credential_permissions(
            &[CredentialUse::SshSudo, CredentialUse::SshExec],
            &["ssh://host.example"],
            false,
        )
        .unwrap();
        assert_eq!(uses, vec![CredentialUse::SshExec, CredentialUse::SshSudo]);
        assert_eq!(origins, vec!["ssh://host.example:22"]);

        // https_body requires https or https_results.
        assert!(validate_credential_permissions(
            &[CredentialUse::HttpsBody],
            &["https://api.example.com/"],
            false
        )
        .is_err());
        assert!(validate_credential_permissions(
            &[CredentialUse::HttpsBody, CredentialUse::HttpsResults],
            &["https://api.example.com/"],
            false
        )
        .is_ok());

        // local_command forbids origins.
        assert!(validate_credential_permissions(
            &[CredentialUse::LocalCommand],
            &["https://api.example.com/"],
            false
        )
        .is_err());
        let (local_uses, local_origins) =
            validate_credential_permissions(&[CredentialUse::LocalCommand], &[] as &[&str], false)
                .unwrap();
        assert_eq!(local_uses, vec![CredentialUse::LocalCommand]);
        assert!(local_origins.is_empty());
    }

    #[test]
    fn windows_command_path_validator_checks_roots_and_rejects_bad_paths() {
        for good in [
            vec![r"C:\Windows\System32\curl.exe", "--version"],
            vec![r"c:\windows\system32\OpenSSH\ssh.exe", "-V"],
            vec![r"C:\Program Files\Git\cmd\git.exe", "status"],
            vec![r"C:\Program Files (x86)\Tool\app.com", "--flag"],
        ] {
            assert!(
                validate_windows_command_path(&good).is_ok(),
                "expected valid path: {:?}",
                good
            );
        }

        // Empty argv and >33 args rejected.
        assert!(validate_windows_command_path(&[] as &[&str]).is_err());
        let mut max_ok = vec![r"C:\Windows\System32\cmd.exe".to_owned()];
        max_ok.extend((0..32).map(|i| format!("arg{i}")));
        assert_eq!(max_ok.len(), 33);
        assert!(validate_windows_command_path(&max_ok).is_ok());
        max_ok.push("extra".to_owned());
        assert_eq!(max_ok.len(), 34);
        assert!(validate_windows_command_path(&max_ok).is_err());

        for bad in [
            r"\\server\share\tool.exe",
            r"\\?\C:\Windows\System32\curl.exe",
            r"C:\Windows\System32\..\Temp\evil.exe",
            r"C:\Windows\System32\.\curl.exe",
            r"curl.exe",
            r"\Windows\System32\curl.exe",
            r"C:/Windows/System32/curl.exe",
            r"C:\Windows\System32Evil\curl.exe",
            r"C:\Users\nathan\Desktop\tool.exe",
            r"C:\Windows\System32\curl.bat",
            r"C:\Windows\System32\curl.exe:stream",
            r"C:\Windows\System32\curl.exe.",
            r"%SystemRoot%\System32\curl.exe",
        ] {
            assert!(
                validate_windows_command_path(&[bad]).is_err(),
                "expected rejection for {bad}"
            );
        }
    }

    #[test]
    fn edit_operations_and_edit_request_validation() {
        assert_eq!(EditOperation::ENTRY_EDITS.len(), 4);
        assert_eq!(EditOperation::GROUP_EDITS.len(), 6);

        let mut fields = BTreeMap::new();
        fields.insert("title".to_owned(), "Database".to_owned());
        let req = EditRequest {
            id: Uuid::new_v4(),
            operation: EditOperation::CreateEntry,
            vault: Uuid::new_v4(),
            entry: None,
            group: None,
            parent: Some(Uuid::new_v4()),
            fields,
            password_source: Some(PasswordSource::Generate),
        };
        assert!(req.validate().is_ok());

        let invalid_replace = EditRequest {
            id: Uuid::new_v4(),
            operation: EditOperation::ReplacePassword,
            vault: Uuid::new_v4(),
            entry: Some(Uuid::new_v4()),
            group: None,
            parent: None,
            fields: BTreeMap::new(),
            password_source: None,
        };
        assert!(invalid_replace.validate().is_err());
    }

    #[test]
    fn usage_descriptor_and_workflow_manifest_validation() {
        let usage: UsageDescriptor = serde_json::from_str(
            r#"{
                "type": "https",
                "url": "https://api.example.com/v2/check",
                "auth": "template",
                "method": "POST",
                "headers": {"X-API-Key": "{{password}}"},
                "json": {"user": "{{username}}", "secret": "{{password}}"}
            }"#,
        )
        .unwrap();
        assert_eq!(usage.credential_use(), CredentialUse::Https);
        assert!(usage.validate().is_ok());

        let wf_id = Uuid::parse_str("11111111-2222-4333-8444-555555555555").unwrap();
        let receipt = WorkflowManifest::receipt_id(wf_id, "create");
        // Verify RFC 4122 UUIDv5 determinism.
        assert_eq!(receipt.get_version_num(), 5);
        assert_eq!(WorkflowManifest::receipt_id(wf_id, "create"), receipt);

        let manifest: WorkflowManifest = serde_json::from_value(serde_json::json!({
            "id": wf_id,
            "vault": Uuid::new_v4(),
            "entry": Uuid::new_v4(),
            "origin": "https://fixtures.example.test/",
            "steps": [
                {
                    "name": "create",
                    "request": {"path": "/guests", "method": "POST", "auth": "bearer", "json": {"name": "vm"}},
                    "result": {"path": "/data/id", "scalar": "guest_id"},
                    "capture_id": true
                },
                {
                    "name": "start",
                    "request": {"path": "/guests/{create}/state", "method": "PUT", "auth": "bearer", "json": {"id": {"$from": "create"}}},
                    "result": {"path": "/data", "columns": ["state"]}
                }
            ]
        }))
        .unwrap();
        assert!(manifest.validate().is_ok());
        assert_eq!(manifest.digest().unwrap().len(), 64);

        // Forward reference (reversed steps) must fail.
        let mut reversed = manifest.clone();
        reversed.steps.reverse();
        assert!(reversed.validate().is_err());

        // Partial segment template must fail.
        let mut partial = manifest;
        partial.steps[1].request["path"] = serde_json::json!("/guests/prefix-{create}");
        assert!(partial.validate().is_err());
    }

    #[test]
    fn https_template_allows_totp_only_and_attr_only_and_rejects_reserved_attr() {
        let totp_only: UsageDescriptor = serde_json::from_str(
            r#"{
                "type": "https",
                "url": "https://api.example.com/mfa",
                "auth": "template",
                "method": "POST",
                "json": {"code": "{{totp}}"}
            }"#,
        )
        .unwrap();
        assert!(totp_only.validate().is_ok());

        let attr_only: UsageDescriptor = serde_json::from_str(
            r#"{
                "type": "https",
                "url": "https://api.example.com/v1/items",
                "auth": "template",
                "headers": {"X-Api-Key": "{{attr.api_key}}"}
            }"#,
        )
        .unwrap();
        assert!(attr_only.validate().is_ok());

        // Username alone is not a secret credential reference.
        let user_only: UsageDescriptor = serde_json::from_str(
            r#"{
                "type": "https",
                "url": "https://api.example.com/v1/items",
                "auth": "template",
                "headers": {"X-User": "{{username}}"}
            }"#,
        )
        .unwrap();
        assert!(user_only.validate().is_err());

        // Reserved attr.otp must be rejected.
        let reserved_otp: UsageDescriptor = serde_json::from_str(
            r#"{
                "type": "https",
                "url": "https://api.example.com/v1/items",
                "auth": "template",
                "headers": {"X-Otp": "{{attr.otp}}"}
            }"#,
        )
        .unwrap();
        assert!(reserved_otp.validate().is_err());
    }

    #[test]
    fn windows_trusted_roots_default_includes_syswow64() {
        let roots = WindowsTrustedRoots::default();
        assert!(roots
            .roots
            .iter()
            .any(|r| r.to_ascii_lowercase().ends_with(r"\syswow64")));
        assert!(validate_windows_command_path(&[r"C:\Windows\SysWOW64\cmd.exe"]).is_ok());
    }

    #[test]
    fn api_key_header_casings_header_diagnostics_and_multipart_raw_body_validation() {
        // 1. Standard x-api-key casings pass on both https and https_results with template auth.
        for key in ["x-api-key", "X-API-Key", "X-Api-Key"] {
            let https_desc: UsageDescriptor = serde_json::from_value(serde_json::json!({
                "type": "https",
                "url": "https://apis.roblox.com/cloud/v2/universes/10780503066",
                "auth": "template",
                "method": "GET",
                "headers": { key: "{{password}}" }
            }))
            .unwrap();
            assert!(https_desc.validate().is_ok(), "https failed for {key}");

            let results_desc: UsageDescriptor = serde_json::from_value(serde_json::json!({
                "type": "https_results",
                "origin": "https://apis.roblox.com/",
                "request": {
                    "path": "/cloud/v2/universes/10780503066",
                    "auth": "template",
                    "method": "GET",
                    "headers": { key: "{{password}}" }
                },
                "result": {
                    "path": "",
                    "columns": ["path", "displayName"]
                }
            }))
            .unwrap();
            assert!(
                results_desc.validate().is_ok(),
                "https_results failed for {key}"
            );
        }

        // 2. Quoted header name echoes the offending key + quote hint without leaking values.
        let quoted: UsageDescriptor = serde_json::from_value(serde_json::json!({
            "type": "https",
            "url": "https://apis.roblox.com/cloud/v2/universes/10780503066",
            "auth": "template",
            "headers": { "\"X-API-Key\"": "{{password}}" }
        }))
        .unwrap();
        let err = quoted.validate().unwrap_err().to_string();
        assert!(err.contains("\"X-API-Key\""), "got: {err}");
        assert!(err.contains("remove literal quotes"), "got: {err}");
        assert!(!err.contains("{{password}}"), "must not echo value: {err}");

        // 3. Reserved and duplicate headers name the offending header.
        let reserved: UsageDescriptor = serde_json::from_value(serde_json::json!({
            "type": "https",
            "url": "https://apis.roblox.com/v1",
            "auth": "bearer",
            "headers": { "Host": "evil.example" }
        }))
        .unwrap();
        assert!(reserved
            .validate()
            .unwrap_err()
            .to_string()
            .contains("'host'"));

        let duplicate: UsageDescriptor = serde_json::from_value(serde_json::json!({
            "type": "https",
            "url": "https://apis.roblox.com/v1",
            "auth": "template",
            "headers": { "X-API-Key": "{{password}}", "x-api-key": "other" }
        }))
        .unwrap();
        assert!(duplicate
            .validate()
            .unwrap_err()
            .to_string()
            .contains("duplicate HTTP header name 'x-api-key'"));

        // 4. Roblox-style multipart and raw_body descriptors validate on POST and reject GET / bad combinations.
        let mp_ok: UsageDescriptor = serde_json::from_value(serde_json::json!({
            "type": "https_results",
            "origin": "https://apis.roblox.com/",
            "request": {
                "path": "/assets/v1/assets",
                "auth": "template",
                "method": "POST",
                "headers": { "X-API-Key": "{{password}}" },
                "multipart": {
                    "file_field": "fileContent",
                    "filename": "dojo_hub_theme.ogg",
                    "content_type": "audio/ogg",
                    "json_fields": {
                        "request": {
                            "assetType": "Audio",
                            "displayName": "Dojo Hub Theme"
                        }
                    }
                }
            },
            "result": { "path": "", "columns": ["path", "operationId", "done"] }
        }))
        .unwrap();
        assert!(mp_ok.validate().is_ok());
        assert!(mp_ok.requires_upload_payload());
        assert!(mp_ok.allows_upload_payload());

        let raw_ok: UsageDescriptor = serde_json::from_value(serde_json::json!({
            "type": "https",
            "url": "https://apis.roblox.com/universes/v1/1/places/2/versions",
            "auth": "template",
            "method": "POST",
            "headers": { "X-API-Key": "{{password}}" },
            "query": { "versionType": "Saved" },
            "raw_body": { "content_type": "application/xml" }
        }))
        .unwrap();
        assert!(raw_ok.validate().is_ok());
        assert!(raw_ok.requires_upload_payload());
        assert!(raw_ok.allows_upload_payload());

        // Multipart must reject GET, manual Content-Type, and secret templates inside fields.
        let mp_get: UsageDescriptor = serde_json::from_value(serde_json::json!({
            "type": "https",
            "url": "https://apis.roblox.com/assets/v1/assets",
            "auth": "template",
            "method": "GET",
            "headers": { "X-API-Key": "{{password}}" },
            "multipart": { "file_field": "fileContent" }
        }))
        .unwrap();
        assert!(mp_get.validate().is_err());

        let mp_ct: UsageDescriptor = serde_json::from_value(serde_json::json!({
            "type": "https",
            "url": "https://apis.roblox.com/assets/v1/assets",
            "auth": "template",
            "method": "POST",
            "headers": { "X-API-Key": "{{password}}", "Content-Type": "multipart/form-data" },
            "multipart": { "file_field": "fileContent" }
        }))
        .unwrap();
        assert!(mp_ct.validate().is_err());

        let mp_secret_field: UsageDescriptor = serde_json::from_value(serde_json::json!({
            "type": "https",
            "url": "https://apis.roblox.com/assets/v1/assets",
            "auth": "template",
            "method": "POST",
            "headers": { "X-API-Key": "{{password}}" },
            "multipart": {
                "file_field": "fileContent",
                "fields": { "leak": "{{password}}" }
            }
        }))
        .unwrap();
        assert!(mp_secret_field.validate().is_err());
    }
}
