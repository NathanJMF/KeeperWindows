//! Owner-only access settings (`access.json`), request pop-up preferences
//! (`desktop-notifications.json`), saved action policies, and atomic private JSON persistence.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use keeper_core::json_guard::{
    canonical_json_utf8, parse_strict_json, parse_strict_object, REQUEST_MAX_DEPTH,
};
use keeper_core::origin::{Destination, Scheme};
use keeper_core::protocol::{
    DEFAULT_TOKEN_LIFESPAN_DAYS as CORE_DEFAULT_LIFESPAN_DAYS,
    MAX_TOKEN_LIFESPAN_DAYS as CORE_MAX_LIFESPAN_DAYS,
    MIN_TOKEN_LIFESPAN_DAYS as CORE_MIN_LIFESPAN_DAYS,
};
use keeper_core::usage::{HttpMethod, HTTPS_BODY_LIMIT};
pub use keeper_core::{GuestAutoApprovalKey, ReviewActionKey, ScopedAutoApprovalKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tempfile::Builder as TempFileBuilder;
use uuid::Uuid;

use crate::error::{PolicyError, PolicyResult};

/// Conversion trait allowing typed [`ReviewActionKey`] or legacy `&str` keys (fail-closed on unknown strings).
pub trait IntoReviewActionKey {
    fn into_review_key(self) -> Option<ReviewActionKey>;
    fn raw_key_name(&self) -> &str;
}

impl IntoReviewActionKey for ReviewActionKey {
    fn into_review_key(self) -> Option<ReviewActionKey> {
        Some(self)
    }

    fn raw_key_name(&self) -> &str {
        self.as_str()
    }
}

impl IntoReviewActionKey for &str {
    fn into_review_key(self) -> Option<ReviewActionKey> {
        ReviewActionKey::from_str(self).ok()
    }

    fn raw_key_name(&self) -> &str {
        self
    }
}

impl IntoReviewActionKey for &String {
    fn into_review_key(self) -> Option<ReviewActionKey> {
        ReviewActionKey::from_str(self.as_str()).ok()
    }

    fn raw_key_name(&self) -> &str {
        self.as_str()
    }
}

impl IntoReviewActionKey for &&str {
    fn into_review_key(self) -> Option<ReviewActionKey> {
        ReviewActionKey::from_str(self).ok()
    }

    fn raw_key_name(&self) -> &str {
        self
    }
}

/// Conversion trait allowing typed [`GuestAutoApprovalKey`] or legacy `&str` keys (fail-closed on unknown strings).
pub trait IntoGuestAutoApprovalKey {
    fn into_guest_key(self) -> Option<GuestAutoApprovalKey>;
    fn raw_key_name(&self) -> &str;
}

impl IntoGuestAutoApprovalKey for GuestAutoApprovalKey {
    fn into_guest_key(self) -> Option<GuestAutoApprovalKey> {
        Some(self)
    }

    fn raw_key_name(&self) -> &str {
        self.as_str()
    }
}

impl IntoGuestAutoApprovalKey for &str {
    fn into_guest_key(self) -> Option<GuestAutoApprovalKey> {
        GuestAutoApprovalKey::from_str(self).ok()
    }

    fn raw_key_name(&self) -> &str {
        self
    }
}

impl IntoGuestAutoApprovalKey for &String {
    fn into_guest_key(self) -> Option<GuestAutoApprovalKey> {
        GuestAutoApprovalKey::from_str(self.as_str()).ok()
    }

    fn raw_key_name(&self) -> &str {
        self.as_str()
    }
}

impl IntoGuestAutoApprovalKey for &&str {
    fn into_guest_key(self) -> Option<GuestAutoApprovalKey> {
        GuestAutoApprovalKey::from_str(self).ok()
    }

    fn raw_key_name(&self) -> &str {
        self
    }
}

/// Conversion trait allowing typed [`ScopedAutoApprovalKey`] or legacy `&str` keys (fail-closed on unknown strings).
pub trait IntoScopedAutoApprovalKey {
    fn into_scoped_key(self) -> Option<ScopedAutoApprovalKey>;
    fn raw_key_name(&self) -> &str;
}

impl IntoScopedAutoApprovalKey for ScopedAutoApprovalKey {
    fn into_scoped_key(self) -> Option<ScopedAutoApprovalKey> {
        Some(self)
    }

    fn raw_key_name(&self) -> &str {
        self.as_str()
    }
}

impl IntoScopedAutoApprovalKey for &str {
    fn into_scoped_key(self) -> Option<ScopedAutoApprovalKey> {
        ScopedAutoApprovalKey::from_str(self).ok()
    }

    fn raw_key_name(&self) -> &str {
        self
    }
}

impl IntoScopedAutoApprovalKey for &String {
    fn into_scoped_key(self) -> Option<ScopedAutoApprovalKey> {
        ScopedAutoApprovalKey::from_str(self.as_str()).ok()
    }

    fn raw_key_name(&self) -> &str {
        self.as_str()
    }
}

impl IntoScopedAutoApprovalKey for &&str {
    fn into_scoped_key(self) -> Option<ScopedAutoApprovalKey> {
        ScopedAutoApprovalKey::from_str(self).ok()
    }

    fn raw_key_name(&self) -> &str {
        self
    }
}

/// Default grant lifespan in days (`3`).
pub const DEFAULT_TOKEN_LIFESPAN_DAYS: u32 = CORE_DEFAULT_LIFESPAN_DAYS;
/// Minimum grant lifespan / retention in days (`1`).
pub const MIN_TOKEN_LIFESPAN_DAYS: u32 = CORE_MIN_LIFESPAN_DAYS;
/// Maximum grant lifespan / retention in days (`365`).
pub const MAX_TOKEN_LIFESPAN_DAYS: u32 = CORE_MAX_LIFESPAN_DAYS;
/// Default SQLite activity retention in days (`30`).
pub const DEFAULT_RETENTION_DAYS: u32 = 30;
/// Maximum retention in days (`365`).
pub const MAX_RETENTION_DAYS: u32 = 365;

/// All 6 credential review action keys expanded from legacy `"use_password"`.
pub const CREDENTIAL_REVIEW_ACTIONS: [&str; 6] = [
    "use_https",
    "use_local_command",
    "use_networked_command",
    "use_browser",
    "use_ssh",
    "use_ssh_sftp",
];

/// All 18 valid review action keys matching `access_settings.py:REVIEW_ACTIONS`.
pub const REVIEW_ACTIONS: [&str; 18] = [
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

/// All 9 token auto-approval danger switches gated by `token_auto_approval_acknowledged`.
pub const TOKEN_AUTO_APPROVAL_OPTIONS: [&str; 9] = [
    "auto_approve_tokens",
    "auto_approve_token_changes",
    "auto_approve_token_extensions",
    "auto_approve_extended_lifespans",
    "auto_approve_token_credential_uses",
    "auto_approve_token_rotations",
    "auto_approve_released_entry_restores",
    "auto_approve_expanded_scoped_actions",
    "auto_approve_unscoped_edits",
];

/// Supported guest auto-approval operation keys (`access_settings.py:GUEST_AUTO_APPROVAL_OPTIONS`).
pub const GUEST_AUTO_APPROVAL_OPTIONS: [&str; 2] = ["console_open", "guest_run"];

/// Supported scoped auto-approval operation keys (`access_settings.py:SCOPED_AUTO_APPROVAL_OPTIONS`).
pub const SCOPED_AUTO_APPROVAL_OPTIONS: [&str; 9] = [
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

/// Legacy access mode enum matching `access_settings.py:AccessMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum AccessMode {
    #[serde(rename = "Allow all")]
    Allow,
    #[default]
    #[serde(rename = "Review all")]
    Review,
    #[serde(rename = "Smart access")]
    Smart,
}

/// Checks whether `ch` matches Python's `str.isprintable()` semantics.
pub fn is_printable_char(ch: char) -> bool {
    if ch.is_ascii() {
        return (' '..='~').contains(&ch);
    }
    if ch.is_control() || ch.is_whitespace() {
        return false;
    }
    !matches!(
        ch as u32,
        0x00AD
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x180E
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

/// Validates a short printable label (`1..=limit` chars), matching `access_settings.py:label`.
pub fn validate_label(value: &str, limit: usize) -> PolicyResult<String> {
    if value.is_empty() || value.chars().count() > limit || !value.chars().all(is_printable_char) {
        return Err(PolicyError::Validation(
            "Enter a short, printable label.".to_owned(),
        ));
    }
    Ok(value.to_owned())
}

/// Validates an action identifier (`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`).
pub fn validate_action_id(value: &str) -> PolicyResult<String> {
    let bytes = value.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 64
        || !bytes[0].is_ascii_alphanumeric()
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(PolicyError::Validation(
            "Action ID must contain letters, digits, dots, underscores, or hyphens.".to_owned(),
        ));
    }
    Ok(value.to_owned())
}

/// Parses a UUID string and returns its canonical lowercase hyphenated [`Uuid`].
pub fn parse_uuid(value: &str) -> PolicyResult<Uuid> {
    Uuid::parse_str(value).map_err(|_| PolicyError::Validation(format!("invalid UUID: {value}")))
}

/// Returns the canonical lowercase hyphenated string for a [`Uuid`].
pub fn uuid_text(id: Uuid) -> String {
    id.hyphenated().to_string()
}

/// Normalizes a list of review actions, expanding legacy `"use_password"` into all 6
/// [`CREDENTIAL_REVIEW_ACTIONS`] and rejecting unknown action keys.
pub fn normalize_review_actions<I, S>(actions: I) -> PolicyResult<BTreeSet<String>>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut selected = BTreeSet::new();
    for action in actions {
        let s = action.as_ref();
        if s == "use_password" {
            for cred in CREDENTIAL_REVIEW_ACTIONS {
                selected.insert(cred.to_owned());
            }
        } else if REVIEW_ACTIONS.contains(&s) {
            selected.insert(s.to_owned());
        } else {
            return Err(PolicyError::Settings(format!(
                "unsupported review action: {s}"
            )));
        }
    }
    Ok(selected)
}

/// Atomically writes JSON to `path` via a private temp file in the same directory,
/// flush + `sync_all`, and atomic rename (`ReplaceFileW`/`MoveFileExW` on Windows,
/// `0o600` + `persist` + parent dir `sync_all` on Unix).
pub fn write_private_json<T: Serialize + ?Sized>(path: &Path, value: &T) -> PolicyResult<()> {
    let bytes = serde_json::to_vec_pretty(value)
        .map_err(|err| PolicyError::Settings(format!("failed to serialize JSON: {err}")))?;
    write_private_bytes(path, &bytes)
}

/// Atomically writes raw bytes to `path` with owner-only permissions on Unix.
pub fn write_private_bytes(path: &Path, bytes: &[u8]) -> PolicyResult<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    ensure_private_dir(parent)?;

    let mut staged = TempFileBuilder::new()
        .prefix(".keeper-")
        .suffix(".tmp")
        .tempfile_in(parent)
        .map_err(|err| PolicyError::Settings(format!("could not create staging file: {err}")))?;

    {
        let mut writer = BufWriter::new(staged.as_file_mut());
        writer
            .write_all(bytes)
            .and_then(|_| writer.flush())
            .map_err(|err| PolicyError::Settings(format!("could not write staging file: {err}")))?;
    }
    staged
        .as_file_mut()
        .sync_all()
        .map_err(|err| PolicyError::Settings(format!("could not sync staging file: {err}")))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(staged.path(), fs::Permissions::from_mode(0o600)).map_err(|err| {
            PolicyError::Settings(format!("could not set private file permissions: {err}"))
        })?;
        staged.persist(path).map_err(|err| {
            PolicyError::Settings(format!("could not persist file: {}", err.error))
        })?;
        if let Ok(dir) = fs::File::open(parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    }

    #[cfg(windows)]
    {
        keeper_win_sandbox::restrict_path_to_owner(staged.path()).map_err(|err| {
            PolicyError::Settings(format!("could not restrict staging file ACL: {err}"))
        })?;
        let temp_path = staged.into_temp_path();
        if path.exists() {
            windows_replace_file(path, temp_path.as_ref())?;
        } else {
            windows_move_file_replace(temp_path.as_ref(), path)?;
        }
        let _ = temp_path.keep();
        keeper_win_sandbox::restrict_path_to_owner(path).map_err(|err| {
            PolicyError::Settings(format!("could not restrict private file ACL: {err}"))
        })?;
        Ok(())
    }
}

fn ensure_private_dir(dir: &Path) -> PolicyResult<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|err| {
                PolicyError::Settings(format!("could not create config directory: {err}"))
            })
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir).map_err(|err| {
            PolicyError::Settings(format!("could not create config directory: {err}"))
        })?;
        keeper_win_sandbox::restrict_path_to_owner(dir).map_err(|err| {
            PolicyError::Settings(format!("could not restrict config directory ACL: {err}"))
        })
    }
}

#[cfg(windows)]
fn to_wide_null(path: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(windows)]
fn windows_replace_file(target_path: &Path, replacement_path: &Path) -> PolicyResult<()> {
    const REPLACEFILE_WRITE_THROUGH: u32 = 1;
    const REPLACEFILE_IGNORE_MERGE_ERRORS: u32 = 2;

    #[link(name = "kernel32")]
    extern "system" {
        fn ReplaceFileW(
            lp_replaced_file_name: *const u16,
            lp_replacement_file_name: *const u16,
            lp_backup_file_name: *const u16,
            dw_replace_flags: u32,
            lp_exclude: *const core::ffi::c_void,
            lp_reserved: *const core::ffi::c_void,
        ) -> i32;
    }

    let replaced_w = to_wide_null(target_path);
    let replacement_w = to_wide_null(replacement_path);
    let ok = unsafe {
        ReplaceFileW(
            replaced_w.as_ptr(),
            replacement_w.as_ptr(),
            std::ptr::null(),
            REPLACEFILE_WRITE_THROUGH | REPLACEFILE_IGNORE_MERGE_ERRORS,
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    if ok != 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    if err.kind() == std::io::ErrorKind::NotFound {
        return windows_move_file_replace(replacement_path, target_path);
    }
    Err(PolicyError::Settings(format!(
        "could not replace private file: {err}"
    )))
}

#[cfg(windows)]
fn windows_move_file_replace(src: &Path, dst: &Path) -> PolicyResult<()> {
    const MOVEFILE_REPLACE_EXISTING: u32 = 1;
    const MOVEFILE_WRITE_THROUGH: u32 = 8;

    #[link(name = "kernel32")]
    extern "system" {
        fn MoveFileExW(
            lp_existing_file_name: *const u16,
            lp_new_file_name: *const u16,
            dw_flags: u32,
        ) -> i32;
    }

    let src_w = to_wide_null(src);
    let dst_w = to_wide_null(dst);
    let ok = unsafe {
        MoveFileExW(
            src_w.as_ptr(),
            dst_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok != 0 {
        Ok(())
    } else {
        Err(PolicyError::Settings(format!(
            "could not move private file: {}",
            std::io::Error::last_os_error()
        )))
    }
}

/// Reads and strictly validates a JSON file (rejecting duplicate keys, NaN/Infinity, and trailing data).
pub(crate) fn read_strict_json_file(path: &Path) -> Result<Option<serde_json::Value>, PolicyError> {
    let text = match fs::read_to_string(path) {
        Ok(content) => content,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(PolicyError::Settings(format!(
                "could not read {}: {err}",
                path.display()
            )));
        }
    };
    let val = parse_strict_json(&text, 64).map_err(|err| {
        PolicyError::Settings(format!("invalid JSON in {}: {err}", path.display()))
    })?;
    Ok(Some(val))
}

/// Kind of saved credential action (`access_settings.py:ActionType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ActionType {
    #[default]
    #[serde(rename = "https_basic_get")]
    Basic,
    #[serde(rename = "https_bearer_get")]
    Bearer,
    #[serde(rename = "local_command_stdin")]
    Stdin,
    #[serde(rename = "network_command_prompt")]
    NetworkPrompt,
    #[serde(rename = "browser_form_post")]
    Browser,
    #[serde(rename = "https_credential_template")]
    Template,
    #[serde(rename = "https_result_workflow")]
    Results,
}

impl ActionType {
    /// Typed [`ReviewActionKey`] checked against `review_actions` / `review_results`.
    pub const fn review_action_key(&self) -> ReviewActionKey {
        match self {
            Self::Stdin => ReviewActionKey::UseLocalCommand,
            Self::NetworkPrompt => ReviewActionKey::UseNetworkedCommand,
            Self::Browser => ReviewActionKey::UseBrowser,
            Self::Results => ReviewActionKey::ReadResults,
            Self::Basic | Self::Bearer | Self::Template => ReviewActionKey::UseHttps,
        }
    }

    /// Corresponding operation name checked against `review_actions` / `review_results`.
    pub const fn review_operation(&self) -> &'static str {
        self.review_action_key().as_str()
    }

    /// Human-readable label matching `access_settings.py:ActionType.label`.
    pub const fn label(&self) -> &'static str {
        match self {
            Self::Basic => "HTTPS Basic Auth",
            Self::Bearer => "HTTPS Bearer Token",
            Self::Stdin => "Isolated command stdin",
            Self::NetworkPrompt => "Networked command prompt",
            Self::Browser => "Browser Sign-in",
            Self::Template => "HTTPS Credential Template",
            Self::Results => "Read HTTPS Results",
        }
    }
}

/// Browser form selector profile attached to [`SavedAction`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserForm {
    pub submit_url: String,
    pub form_id: String,
    pub username_field: String,
    pub password_field: String,
    pub success_id: String,
    #[serde(default)]
    pub success_url: String,
}

impl BrowserForm {
    /// Validates form identifiers and normalizes `submit_url` / `success_url`.
    pub fn normalized(mut self) -> PolicyResult<Self> {
        for field in [
            &self.form_id,
            &self.username_field,
            &self.password_field,
            &self.success_id,
        ] {
            if !is_valid_html_identifier(field) {
                return Err(PolicyError::Validation(
                    "Enter short HTML IDs and input names.".to_owned(),
                ));
            }
        }
        if self.username_field == self.password_field {
            return Err(PolicyError::Validation(
                "The username and password inputs must have different names.".to_owned(),
            ));
        }
        self.submit_url = Destination::parse(&self.submit_url, &[Scheme::Https])?.url();
        if !self.success_url.is_empty() {
            self.success_url = Destination::parse(&self.success_url, &[Scheme::Https])?.url();
        }
        Ok(self)
    }
}

fn is_valid_html_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 80
        && (value.as_bytes()[0].is_ascii_alphanumeric() || value.as_bytes()[0] == b'_')
        && value.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'[' | b']' | b'-')
        })
}

/// Saved credential action definition persisted inside `access.json` / `workspace.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedAction {
    pub id: String,
    pub name: String,
    pub entry: Uuid,
    #[serde(default)]
    pub url: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub kind: ActionType,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub executable_sha256: String,
    #[serde(default)]
    pub prompt_variable: String,
    #[serde(default)]
    pub accepts_input: bool,
    #[serde(default = "default_get_method")]
    pub method: String,
    #[serde(default)]
    pub request_json: String,
    #[serde(default)]
    pub browser: Option<BrowserForm>,
    #[serde(default)]
    pub opaque: bool,
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    #[serde(default)]
    pub query: Vec<(String, String)>,
    #[serde(default)]
    pub environment: Vec<(String, String)>,
    #[serde(default)]
    pub prompt_contains: String,
    #[serde(default)]
    pub result_request: String,
    #[serde(default)]
    pub certificate_sha256: String,
}

fn default_true() -> bool {
    true
}

fn default_get_method() -> String {
    "GET".to_owned()
}

impl SavedAction {
    /// Returns `true` when this action executes a local or networked command.
    pub const fn is_command(&self) -> bool {
        matches!(self.kind, ActionType::Stdin | ActionType::NetworkPrompt)
    }

    /// Human-readable destination summary matching `access_settings.py:Action.destination`.
    pub fn destination_summary(&self) -> String {
        match self.kind {
            ActionType::Results => format!("Protected HTTPS result read · {}", self.url),
            ActionType::Stdin => format!("Local stdin · {}", self.command.join(" ")),
            ActionType::NetworkPrompt => {
                let suffix = if self.accepts_input {
                    " · read-only input"
                } else {
                    ""
                };
                format!(
                    "{} · {} · {}{}",
                    self.url,
                    self.prompt_variable,
                    self.command.join(" "),
                    suffix
                )
            }
            _ if self.browser.is_some() => {
                let b = self.browser.as_ref().unwrap();
                let mut out = format!("GET {} · POST {}", self.url, b.submit_url);
                if !b.success_url.is_empty() {
                    out.push_str(&format!(" · GET {}", b.success_url));
                }
                out
            }
            _ => {
                let base = if self.query.is_empty() {
                    self.url.clone()
                } else {
                    let qs = self
                        .query
                        .iter()
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect::<Vec<_>>()
                        .join("&");
                    format!("{}?{qs}", self.url)
                };
                if self.method == "GET" {
                    base
                } else {
                    format!("{} {base}", self.method)
                }
            }
        }
    }

    /// Canonical request summary matching `access_settings.py:Action.request_summary`.
    pub fn request_summary(&self) -> Option<String> {
        if let Some(browser) = &self.browser {
            return Some(format!(
                "Form ID {} · Username input {} · Password input {} · Success element ID {}",
                browser.form_id, browser.username_field, browser.password_field, browser.success_id
            ));
        }
        if !self.request_json.is_empty() {
            let body = self.request_json.as_bytes();
            let digest = hex::encode(Sha256::digest(body));
            return Some(format!(
                "Fixed JSON body · {} bytes · SHA-256 {}",
                body.len(),
                digest
            ));
        }
        if matches!(self.method.as_str(), "POST" | "PUT" | "PATCH" | "DELETE") {
            return Some("No request body".to_owned());
        }
        None
    }

    /// Canonical scope tuple key used to preserve compatible binding revisions on save.
    pub fn scope_key(&self) -> String {
        serde_json::json!({
            "kind": self.kind,
            "url": self.url,
            "id": self.id,
            "command": self.command,
            "executable_sha256": self.executable_sha256,
            "prompt_variable": self.prompt_variable,
            "accepts_input": self.accepts_input,
            "method": self.method,
            "request_json": self.request_json,
            "browser": self.browser,
            "opaque": self.opaque,
            "headers": self.headers,
            "query": self.query,
            "environment": self.environment,
            "prompt_contains": self.prompt_contains,
            "result_request": self.result_request,
            "certificate_sha256": self.certificate_sha256,
        })
        .to_string()
    }

    /// Validates all action fields and normalizes endpoints/JSON bodies.
    pub fn validated(mut self) -> PolicyResult<Self> {
        validate_action_id(&self.id)?;
        validate_label(&self.name, 160)?;
        if !self.certificate_sha256.is_empty() && !is_lower_sha256_hex(&self.certificate_sha256) {
            return Err(PolicyError::Validation(
                "Use a lowercase SHA-256 certificate fingerprint.".to_owned(),
            ));
        }
        if self.kind == ActionType::Results {
            if self.result_request.is_empty()
                || self.opaque
                || !self.command.is_empty()
                || !self.executable_sha256.is_empty()
                || !self.prompt_variable.is_empty()
                || self.accepts_input
                || !self.request_json.is_empty()
                || self.browser.is_some()
                || !self.headers.is_empty()
                || !self.query.is_empty()
                || !self.environment.is_empty()
                || !self.prompt_contains.is_empty()
                || self.method != "GET"
                || !self.certificate_sha256.is_empty()
            {
                return Err(PolicyError::Validation(
                    "A protected result read contains only its declared workflow.".to_owned(),
                ));
            }
            self.url = Destination::parse_https_origin(&self.url)?.url();
            return Ok(self);
        }
        if !self.result_request.is_empty() {
            return Err(PolicyError::Validation(
                "Choose a protected result read for a result workflow.".to_owned(),
            ));
        }
        if self.opaque && !self.is_command() {
            return Err(PolicyError::Validation(
                "Dispatch-only output applies to commands.".to_owned(),
            ));
        }
        if let Some(browser) = self.browser.take() {
            if self.kind != ActionType::Browser {
                return Err(PolicyError::Validation(
                    "Choose Browser Sign-in to configure an HTML form.".to_owned(),
                ));
            }
            let normalized = browser.normalized()?;
            let origin = Destination::parse(&self.url, &[Scheme::Https])?;
            let submit = Destination::parse(&normalized.submit_url, &[Scheme::Https])?;
            if (submit.host.as_str(), submit.port) != (origin.host.as_str(), origin.port) {
                return Err(PolicyError::Validation(
                    "Login, submit, and success pages must share the same HTTPS origin.".to_owned(),
                ));
            }
            if !normalized.success_url.is_empty() {
                let succ = Destination::parse(&normalized.success_url, &[Scheme::Https])?;
                if (succ.host.as_str(), succ.port) != (origin.host.as_str(), origin.port) {
                    return Err(PolicyError::Validation(
                        "Login, submit, and success pages must share the same HTTPS origin."
                            .to_owned(),
                    ));
                }
            }
            if self.method != "GET" || !self.request_json.is_empty() {
                return Err(PolicyError::Validation(
                    "Browser sign-ins use their configured form settings.".to_owned(),
                ));
            }
            self.browser = Some(normalized);
        } else if self.kind == ActionType::Browser {
            return Err(PolicyError::Validation(
                "Configure a browser form first.".to_owned(),
            ));
        }

        if self.is_command() {
            if self.method != "GET" || !self.request_json.is_empty() {
                return Err(PolicyError::Validation(
                    "Command actions do not accept HTTP method or body settings.".to_owned(),
                ));
            }
            if !is_lower_sha256_hex(&self.executable_sha256) {
                return Err(PolicyError::Validation(
                    "Choose a pinned system executable.".to_owned(),
                ));
            }
            self.command = keeper_core::usage::validate_windows_command_path(&self.command)?;
            if self.kind == ActionType::NetworkPrompt {
                self.url =
                    Destination::parse_origin(&self.url, &[Scheme::Https, Scheme::Tcp])?.url();
            } else if !self.url.is_empty() || !self.prompt_variable.is_empty() || self.accepts_input
            {
                return Err(PolicyError::Validation(
                    "Local stdin actions do not accept network or input settings.".to_owned(),
                ));
            }
        } else {
            if !self.command.is_empty()
                || !self.executable_sha256.is_empty()
                || !self.prompt_variable.is_empty()
                || self.accepts_input
            {
                return Err(PolicyError::Validation(
                    "HTTPS actions do not accept command settings.".to_owned(),
                ));
            }
            let parsed_method: HttpMethod = serde_json::from_value(serde_json::Value::String(
                self.method.clone(),
            ))
            .map_err(|_| PolicyError::Validation("Choose a supported HTTPS method.".to_owned()))?;
            if !self.request_json.is_empty() {
                if self.request_json.len() > HTTPS_BODY_LIMIT {
                    return Err(PolicyError::Validation(
                        "JSON body exceeds 65536 bytes.".to_owned(),
                    ));
                }
                let obj = parse_strict_object(&self.request_json, REQUEST_MAX_DEPTH)?;
                let canonical = canonical_json_utf8(&serde_json::Value::Object(obj))?;
                if canonical.len() > HTTPS_BODY_LIMIT {
                    return Err(PolicyError::Validation(
                        "JSON body exceeds 65536 bytes.".to_owned(),
                    ));
                }
                if !parsed_method.is_write() {
                    return Err(PolicyError::Validation(
                        "Only write HTTPS methods accept a JSON body.".to_owned(),
                    ));
                }
                self.request_json = canonical;
            }
            self.url = Destination::parse(&self.url, &[Scheme::Https])?.url();
        }
        Ok(self)
    }
}

fn is_lower_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Legacy per-vault action policy stored in `access.json`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VaultPolicy {
    #[serde(default)]
    pub automatic: BTreeSet<Uuid>,
    #[serde(default)]
    pub actions: Vec<SavedAction>,
}

/// Complete owner access configuration persisted in `access.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AccessSettings {
    pub mode: AccessMode,
    pub endpoint: Option<String>,
    pub uid: Option<i64>,
    pub retention_days: u32,
    pub vaults: BTreeMap<Uuid, VaultPolicy>,
    pub review_usage: bool,
    pub review_actions: BTreeSet<String>,
    pub start_unlocked: bool,
    pub auto_approve_tokens: bool,
    pub auto_approve_token_changes: bool,
    pub token_auto_approval_acknowledged: bool,
    pub review_results: bool,
    pub auto_approve_guest_actions: BTreeSet<String>,
    pub auto_approve_scoped_actions: BTreeSet<String>,
    pub agent_paused: bool,
    pub auto_approve_token_credential_uses: bool,
    pub auto_approve_token_rotations: bool,
    pub auto_approve_token_extensions: bool,
    pub token_lifespan_days: u32,
    pub unlock_on_desktop_unlock: bool,
    pub resume_on_desktop_unlock: bool,
    pub auto_approve_extended_lifespans: bool,
    pub auto_approve_released_entry_restores: bool,
    pub auto_approve_expanded_scoped_actions: bool,
    pub auto_approve_unscoped_edits: bool,
}

impl Default for AccessSettings {
    fn default() -> Self {
        Self {
            mode: AccessMode::Review,
            endpoint: None,
            uid: None,
            retention_days: DEFAULT_RETENTION_DAYS,
            vaults: BTreeMap::new(),
            review_usage: false,
            review_actions: BTreeSet::new(),
            start_unlocked: true,
            auto_approve_tokens: false,
            auto_approve_token_changes: false,
            token_auto_approval_acknowledged: false,
            review_results: true,
            auto_approve_guest_actions: BTreeSet::new(),
            auto_approve_scoped_actions: BTreeSet::new(),
            agent_paused: true,
            auto_approve_token_credential_uses: false,
            auto_approve_token_rotations: false,
            auto_approve_token_extensions: false,
            token_lifespan_days: DEFAULT_TOKEN_LIFESPAN_DAYS,
            unlock_on_desktop_unlock: false,
            resume_on_desktop_unlock: false,
            auto_approve_extended_lifespans: false,
            auto_approve_released_entry_restores: false,
            auto_approve_expanded_scoped_actions: false,
            auto_approve_unscoped_edits: false,
        }
    }
}

impl AccessSettings {
    /// Returns the legacy [`VaultPolicy`] for `vault_identity`, or an empty default.
    pub fn for_vault(&self, vault_identity: Uuid) -> VaultPolicy {
        self.vaults
            .get(&vault_identity)
            .cloned()
            .unwrap_or_default()
    }

    /// Validates ranges, expands legacy `"use_password"`, and normalizes persisted fields.
    pub fn validate(&mut self) -> PolicyResult<()> {
        if !(1..=MAX_RETENTION_DAYS).contains(&self.retention_days) {
            return Err(PolicyError::Settings(
                "retention_days must be between 1 and 365".to_owned(),
            ));
        }
        if !(MIN_TOKEN_LIFESPAN_DAYS..=MAX_TOKEN_LIFESPAN_DAYS).contains(&self.token_lifespan_days)
        {
            return Err(PolicyError::Settings(format!(
                "token_lifespan_days must be between {MIN_TOKEN_LIFESPAN_DAYS} and {MAX_TOKEN_LIFESPAN_DAYS}"
            )));
        }
        if self.endpoint.is_none() && self.uid.is_some() {
            return Err(PolicyError::Settings(
                "uid cannot be set without endpoint".to_owned(),
            ));
        }
        self.review_actions = normalize_review_actions(&self.review_actions)?;
        for op in &self.auto_approve_guest_actions {
            if !GUEST_AUTO_APPROVAL_OPTIONS.contains(&op.as_str()) {
                return Err(PolicyError::Settings(format!(
                    "unsupported guest auto-approval action: {op}"
                )));
            }
        }
        for op in &self.auto_approve_scoped_actions {
            if !SCOPED_AUTO_APPROVAL_OPTIONS.contains(&op.as_str()) {
                return Err(PolicyError::Settings(format!(
                    "unsupported scoped auto-approval action: {op}"
                )));
            }
        }
        for policy in self.vaults.values_mut() {
            let mut seen_ids = BTreeSet::new();
            let mut validated_actions = Vec::with_capacity(policy.actions.len());
            for action in policy.actions.drain(..) {
                let action = action.validated()?;
                if !seen_ids.insert(action.id.clone()) {
                    return Err(PolicyError::Settings(
                        "Action IDs must be unique within a vault.".to_owned(),
                    ));
                }
                validated_actions.push(action);
            }
            policy.actions = validated_actions;
        }
        Ok(())
    }

    /// Returns `true` when `operation` requires owner review under current settings.
    ///
    /// Unknown string keys fail closed (`true`).
    pub fn requires_review(&self, operation: impl IntoReviewActionKey) -> bool {
        if self.review_usage {
            return true;
        }
        let Some(key) = operation.into_review_key() else {
            return true;
        };
        if key == ReviewActionKey::ReadResults {
            return self.review_results;
        }
        self.review_actions.contains(key.as_str())
    }

    /// Updates review state for `operation` (handling `"read_results"` via `review_results`).
    pub fn set_review_action(
        &mut self,
        operation: impl IntoReviewActionKey,
        reviewed: bool,
    ) -> PolicyResult<bool> {
        let raw = operation.raw_key_name().to_owned();
        let Some(key) = operation.into_review_key() else {
            return Err(PolicyError::Validation(format!(
                "unsupported review action: {raw}"
            )));
        };
        if key == ReviewActionKey::ReadResults {
            let changed = self.review_results != reviewed;
            self.review_results = reviewed;
            return Ok(changed);
        }
        let changed = if reviewed {
            self.review_actions.insert(key.as_str().to_owned())
        } else {
            self.review_actions.remove(key.as_str())
        };
        Ok(changed)
    }

    /// Returns `true` when `setting` (one of [`TOKEN_AUTO_APPROVAL_OPTIONS`]) is active.
    pub fn token_auto_approval_enabled(&self, setting: &str) -> bool {
        if self.review_usage || !self.token_auto_approval_acknowledged {
            return false;
        }
        self.get_token_auto_approval_flag(setting).unwrap_or(false)
    }

    /// Reads one of the 9 [`TOKEN_AUTO_APPROVAL_OPTIONS`] flags directly.
    pub fn get_token_auto_approval_flag(&self, setting: &str) -> Option<bool> {
        match setting {
            "auto_approve_tokens" => Some(self.auto_approve_tokens),
            "auto_approve_token_changes" => Some(self.auto_approve_token_changes),
            "auto_approve_token_extensions" => Some(self.auto_approve_token_extensions),
            "auto_approve_extended_lifespans" => Some(self.auto_approve_extended_lifespans),
            "auto_approve_token_credential_uses" => Some(self.auto_approve_token_credential_uses),
            "auto_approve_token_rotations" => Some(self.auto_approve_token_rotations),
            "auto_approve_released_entry_restores" => {
                Some(self.auto_approve_released_entry_restores)
            }
            "auto_approve_expanded_scoped_actions" => {
                Some(self.auto_approve_expanded_scoped_actions)
            }
            "auto_approve_unscoped_edits" => Some(self.auto_approve_unscoped_edits),
            _ => None,
        }
    }

    /// Sets `token_auto_approval_acknowledged`.
    ///
    /// Turning off or changing the acknowledgement resets all 9 [`TOKEN_AUTO_APPROVAL_OPTIONS`]
    /// to `false` so a fresh opt-in or revocation cannot leave stale switches enabled.
    /// Returns `true` if any previously enabled danger option was turned off.
    pub fn set_token_auto_approval_acknowledged(&mut self, acknowledged: bool) -> bool {
        let had_any_enabled = self.any_token_auto_approval_enabled();
        if self.token_auto_approval_acknowledged == acknowledged && acknowledged {
            return false;
        }
        self.token_auto_approval_acknowledged = acknowledged;
        self.reset_token_auto_approval_options();
        !acknowledged && had_any_enabled
    }

    /// Resets all 9 [`TOKEN_AUTO_APPROVAL_OPTIONS`] flags to `false`.
    pub fn reset_token_auto_approval_options(&mut self) {
        self.auto_approve_tokens = false;
        self.auto_approve_token_changes = false;
        self.auto_approve_token_extensions = false;
        self.auto_approve_extended_lifespans = false;
        self.auto_approve_token_credential_uses = false;
        self.auto_approve_token_rotations = false;
        self.auto_approve_released_entry_restores = false;
        self.auto_approve_expanded_scoped_actions = false;
        self.auto_approve_unscoped_edits = false;
    }

    /// Returns `true` if any of the 9 [`TOKEN_AUTO_APPROVAL_OPTIONS`] switches is `true`.
    pub fn any_token_auto_approval_enabled(&self) -> bool {
        TOKEN_AUTO_APPROVAL_OPTIONS
            .iter()
            .any(|key| self.get_token_auto_approval_flag(key) == Some(true))
    }

    /// Sets one of the 9 [`TOKEN_AUTO_APPROVAL_OPTIONS`], requiring `token_auto_approval_acknowledged`
    /// when enabling.
    pub fn set_token_auto_approval(&mut self, setting: &str, enabled: bool) -> PolicyResult<bool> {
        if !TOKEN_AUTO_APPROVAL_OPTIONS.contains(&setting) {
            return Err(PolicyError::Validation(
                "Choose a token auto-approval setting.".to_owned(),
            ));
        }
        if enabled && !self.token_auto_approval_acknowledged {
            return Err(PolicyError::Validation(
                "Accept the warning before enabling token auto-approval.".to_owned(),
            ));
        }
        let slot = match setting {
            "auto_approve_tokens" => &mut self.auto_approve_tokens,
            "auto_approve_token_changes" => &mut self.auto_approve_token_changes,
            "auto_approve_token_extensions" => &mut self.auto_approve_token_extensions,
            "auto_approve_extended_lifespans" => &mut self.auto_approve_extended_lifespans,
            "auto_approve_token_credential_uses" => &mut self.auto_approve_token_credential_uses,
            "auto_approve_token_rotations" => &mut self.auto_approve_token_rotations,
            "auto_approve_released_entry_restores" => {
                &mut self.auto_approve_released_entry_restores
            }
            "auto_approve_expanded_scoped_actions" => {
                &mut self.auto_approve_expanded_scoped_actions
            }
            "auto_approve_unscoped_edits" => &mut self.auto_approve_unscoped_edits,
            _ => unreachable!(),
        };
        let changed = *slot != enabled;
        *slot = enabled;
        Ok(changed)
    }

    /// Returns `true` when guest auto-approval for `operation` (`console_open` / `guest_run`) is active.
    ///
    /// Unknown string keys fail closed (`false`).
    pub fn guest_auto_approval_enabled(&self, operation: impl IntoGuestAutoApprovalKey) -> bool {
        let Some(key) = operation.into_guest_key() else {
            return false;
        };
        !self.review_usage && self.auto_approve_guest_actions.contains(key.as_str())
    }

    /// Enables or disables a guest auto-approval switch.
    pub fn set_guest_auto_approval(
        &mut self,
        operation: impl IntoGuestAutoApprovalKey,
        enabled: bool,
    ) -> PolicyResult<bool> {
        let Some(key) = operation.into_guest_key() else {
            return Err(PolicyError::Validation(
                "Choose a supported guest operation.".to_owned(),
            ));
        };
        Ok(if enabled {
            self.auto_approve_guest_actions
                .insert(key.as_str().to_owned())
        } else {
            self.auto_approve_guest_actions.remove(key.as_str())
        })
    }

    /// Checks whether transport prerequisites are met for a scoped auto-approval option,
    /// matching `workspace.py:scoped_auto_approval_available` exactly.
    pub fn scoped_auto_approval_available(
        &self,
        operation: impl IntoScopedAutoApprovalKey,
    ) -> bool {
        if self.review_usage {
            return false;
        }
        let Some(key) = operation.into_scoped_key() else {
            return false;
        };
        match key {
            ScopedAutoApprovalKey::TlsFirstPin | ScopedAutoApprovalKey::TlsCertRepin => {
                !self.requires_review(ReviewActionKey::UseHttps)
            }
            ScopedAutoApprovalKey::SshFirstPin | ScopedAutoApprovalKey::SshKeyRepin => {
                !self.requires_review(ReviewActionKey::UseSsh)
                    || !self.requires_review(ReviewActionKey::UseSshSftp)
            }
            ScopedAutoApprovalKey::SshReuse => true,
            ScopedAutoApprovalKey::HttpsWriteOnce
            | ScopedAutoApprovalKey::Workflow
            | ScopedAutoApprovalKey::GuestFirstUse
            | ScopedAutoApprovalKey::ProvisionAccount => {
                !self.requires_review(ReviewActionKey::UseHttps)
                    && !self.requires_review(ReviewActionKey::ReadResults)
            }
        }
    }

    /// Returns `true` when `operation` is enabled AND its transport prerequisites are satisfied.
    pub fn scoped_auto_approval_enabled(&self, operation: impl IntoScopedAutoApprovalKey) -> bool {
        let Some(key) = operation.into_scoped_key() else {
            return false;
        };
        self.scoped_auto_approval_available(key)
            && self.auto_approve_scoped_actions.contains(key.as_str())
    }

    /// Enables or disables a scoped auto-approval switch.
    pub fn set_scoped_auto_approval(
        &mut self,
        operation: impl IntoScopedAutoApprovalKey,
        enabled: bool,
    ) -> PolicyResult<bool> {
        let Some(key) = operation.into_scoped_key() else {
            return Err(PolicyError::Validation(
                "Choose a supported scoped operation.".to_owned(),
            ));
        };
        Ok(if enabled {
            self.auto_approve_scoped_actions
                .insert(key.as_str().to_owned())
        } else {
            self.auto_approve_scoped_actions.remove(key.as_str())
        })
    }
}

/// Persistent store for `access.json`.
#[derive(Debug, Clone)]
pub struct AccessStore {
    path: PathBuf,
}

impl AccessStore {
    /// Creates an [`AccessStore`] backed by `path` (typically `config/access.json`).
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Returns the underlying `access.json` path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Reads and validates `access.json`, returning [`AccessSettings::default`] if the file does not exist.
    pub fn read(&self) -> PolicyResult<AccessSettings> {
        let Some(value) = read_strict_json_file(&self.path)? else {
            return Ok(AccessSettings::default());
        };
        let mut settings: AccessSettings = serde_json::from_value(value).map_err(|err| {
            PolicyError::Settings(format!("Access settings could not be read: {err}"))
        })?;
        settings.validate()?;
        Ok(settings)
    }

    /// Validates and atomically writes `access.json` (stripping `"read_results"` from `review_actions`
    /// while persisting `review_results` separately).
    pub fn write(&self, settings: &AccessSettings) -> PolicyResult<()> {
        let mut normalized = settings.clone();
        normalized.validate()?;
        normalized.review_actions.remove("read_results");
        write_private_json(&self.path, &normalized)
    }
}

/// Persisted request pop-up toggle in `desktop-notifications.json` (`review_popups.py`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DesktopNotifications {
    pub desktop_notifications: bool,
}

impl Default for DesktopNotifications {
    fn default() -> Self {
        Self {
            desktop_notifications: true,
        }
    }
}

/// Persistent store for `desktop-notifications.json`.
#[derive(Debug, Clone)]
pub struct DesktopNotificationsStore {
    path: PathBuf,
}

impl DesktopNotificationsStore {
    /// Creates a [`DesktopNotificationsStore`] backed by `path` (typically `config/desktop-notifications.json`).
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Returns the underlying `desktop-notifications.json` path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Reads `desktop-notifications.json`, defaulting to `true` when absent.
    pub fn read(&self) -> PolicyResult<bool> {
        let Some(value) = read_strict_json_file(&self.path)? else {
            return Ok(true);
        };
        let parsed: DesktopNotifications = serde_json::from_value(value).map_err(|_| {
            PolicyError::Settings("Could not read the request pop-up setting.".to_owned())
        })?;
        Ok(parsed.desktop_notifications)
    }

    /// Atomically saves the `desktop_notifications` toggle.
    pub fn write(&self, enabled: bool) -> PolicyResult<()> {
        write_private_json(
            &self.path,
            &DesktopNotifications {
                desktop_notifications: enabled,
            },
        )
    }
}
