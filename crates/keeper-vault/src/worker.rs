//! Per-vault isolated worker process JSON pipe protocol and cross-platform launcher.

use std::collections::HashSet;
use std::fmt;
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader as AsyncBufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{VaultError, VaultResult};
use crate::kdbx::{
    EditCommitOutcome, KdbxVault, OwnerSnapshot, SshCredentials, TotpSettings, VaultCatalog,
    VaultEditSpec, RESPONSE_LIMIT,
};
use crate::secret::SecretText;

/// Default worker control IPC timeout matching Linux `protocol.py::WORKER_TIMEOUT`.
pub const WORKER_TIMEOUT: Duration = Duration::from_secs(3);

/// Timeout for vault unlock (Argon2 KDF).
pub const UNLOCK_TIMEOUT: Duration = Duration::from_secs(30);

/// Timeout for staged edits matching Linux `vault_edits.py::EDIT_TIMEOUT`.
pub const EDIT_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum incoming JSON request line size (1 MiB matching Linux `EDIT_LIMIT`).
pub const EDIT_LIMIT: usize = RESPONSE_LIMIT;

/// Maximum JSON nesting depth allowed in worker frames.
pub const MAX_JSON_DEPTH: usize = 64;

/// What secret material is requested via `secret_for_action`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SecretPurpose {
    Password,
    Notes,
    Totp,
    CustomAttribute {
        name: String,
    },
    Attachment {
        name: String,
    },
    SshCredentials {
        #[serde(default)]
        sudo_entry_id: Option<Uuid>,
        #[serde(default)]
        attachment_name: Option<String>,
    },
}

/// Incoming JSON frame sent over stdin to `keeper-vault-worker`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum WorkerRequest {
    Ping,
    Unlock {
        database: PathBuf,
        #[serde(default)]
        key_file: Option<PathBuf>,
        #[serde(default)]
        password: Option<SecretText>,
        #[serde(default)]
        writable: bool,
    },
    Snapshot,
    DiscoverCatalog,
    OwnerEdit {
        edit: VaultEditSpec,
        #[serde(default)]
        staged: bool,
    },
    AgentEdit {
        request_id: Uuid,
        edit: VaultEditSpec,
        #[serde(default)]
        staged: bool,
    },
    SecretForAction {
        entry_id: Uuid,
        purpose: SecretPurpose,
    },
    Lock,
    Commit,
    Abort,
}

impl fmt::Debug for WorkerRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ping => f.write_str("Ping"),
            Self::Unlock {
                database,
                key_file,
                password,
                writable,
            } => f
                .debug_struct("Unlock")
                .field("database", database)
                .field("has_key_file", &key_file.is_some())
                .field("has_password", &password.is_some())
                .field("writable", writable)
                .finish(),
            Self::Snapshot => f.write_str("Snapshot"),
            Self::DiscoverCatalog => f.write_str("DiscoverCatalog"),
            Self::OwnerEdit { edit, staged } => f
                .debug_struct("OwnerEdit")
                .field("edit", edit)
                .field("staged", staged)
                .finish(),
            Self::AgentEdit {
                request_id,
                edit,
                staged,
            } => f
                .debug_struct("AgentEdit")
                .field("request_id", request_id)
                .field("edit", edit)
                .field("staged", staged)
                .finish(),
            Self::SecretForAction { entry_id, purpose } => f
                .debug_struct("SecretForAction")
                .field("entry_id", entry_id)
                .field("purpose", purpose)
                .finish(),
            Self::Lock => f.write_str("Lock"),
            Self::Commit => f.write_str("Commit"),
            Self::Abort => f.write_str("Abort"),
        }
    }
}

/// Secret payload returned by `secret_for_action`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SecretPayload {
    Password {
        username: String,
        password: SecretText,
    },
    Notes {
        notes: String,
    },
    Totp {
        totp_secret: SecretText,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        settings: Option<TotpSettings>,
    },
    CustomAttribute {
        name: String,
        value: SecretText,
    },
    Attachment {
        name: String,
        data_base64: SecretText,
    },
    SshCredentials(SshCredentials),
}

impl fmt::Debug for SecretPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Password { username, password } => f
                .debug_struct("Password")
                .field("username", username)
                .field("password", password)
                .finish(),
            Self::Notes { notes } => f
                .debug_struct("Notes")
                .field("notes_len", &notes.len())
                .finish(),
            Self::Totp {
                totp_secret,
                settings,
            } => f
                .debug_struct("Totp")
                .field("totp_secret", totp_secret)
                .field("settings", settings)
                .finish(),
            Self::CustomAttribute { name, value } => f
                .debug_struct("CustomAttribute")
                .field("name", name)
                .field("value", value)
                .finish(),
            Self::Attachment { name, data_base64 } => f
                .debug_struct("Attachment")
                .field("name", name)
                .field("data_len", &data_base64.len())
                .finish(),
            Self::SshCredentials(creds) => f.debug_tuple("SshCredentials").field(creds).finish(),
        }
    }
}

/// Metadata returned on successful `unlock`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnlockInfo {
    pub vault_id: Uuid,
    pub fingerprint: String,
    pub version: String,
    pub writable: bool,
}

/// Outgoing JSON frame written by `keeper-vault-worker`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "response", rename_all = "snake_case")]
pub enum WorkerResponse {
    Ping {
        unlocked: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vault_id: Option<Uuid>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fingerprint: Option<String>,
    },
    Unlocked {
        vault_id: Uuid,
        fingerprint: String,
        version: String,
        writable: bool,
    },
    Snapshot {
        snapshot: OwnerSnapshot,
    },
    Catalog {
        catalog: VaultCatalog,
    },
    Ready {
        ready: bool,
    },
    Edited {
        id: Uuid,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request_id: Option<Uuid>,
        fingerprint: String,
        snapshot: OwnerSnapshot,
        durable: bool,
        credential_rotated: bool,
    },
    Secret {
        entry_id: Uuid,
        payload: SecretPayload,
    },
    Locked {
        locked: bool,
    },
    Error {
        code: String,
        message: String,
    },
}

impl fmt::Debug for WorkerResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ping {
                unlocked,
                vault_id,
                fingerprint,
            } => f
                .debug_struct("Ping")
                .field("unlocked", unlocked)
                .field("vault_id", vault_id)
                .field("fingerprint", fingerprint)
                .finish(),
            Self::Unlocked {
                vault_id,
                fingerprint,
                version,
                writable,
            } => f
                .debug_struct("Unlocked")
                .field("vault_id", vault_id)
                .field("fingerprint", fingerprint)
                .field("version", version)
                .field("writable", writable)
                .finish(),
            Self::Snapshot { snapshot } => f
                .debug_struct("Snapshot")
                .field("groups", &snapshot.groups.len())
                .field("entries", &snapshot.entries.len())
                .finish(),
            Self::Catalog { catalog } => f
                .debug_struct("Catalog")
                .field("groups", &catalog.groups.len())
                .field("entries", &catalog.entries.len())
                .finish(),
            Self::Ready { ready } => f.debug_struct("Ready").field("ready", ready).finish(),
            Self::Edited {
                id,
                request_id,
                fingerprint,
                durable,
                credential_rotated,
                ..
            } => f
                .debug_struct("Edited")
                .field("id", id)
                .field("request_id", request_id)
                .field("fingerprint", fingerprint)
                .field("durable", durable)
                .field("credential_rotated", credential_rotated)
                .finish(),
            Self::Secret { entry_id, payload } => f
                .debug_struct("Secret")
                .field("entry_id", entry_id)
                .field("payload", payload)
                .finish(),
            Self::Locked { locked } => f.debug_struct("Locked").field("locked", locked).finish(),
            Self::Error { code, message } => f
                .debug_struct("Error")
                .field("code", code)
                .field("message", message)
                .finish(),
        }
    }
}

/// Validate raw JSON bytes against duplicate object keys, excessive nesting depth,
/// and trailing garbage before passing to `serde_json`.
pub fn validate_strict_json(input: &[u8], max_depth: usize) -> VaultResult<()> {
    let text = std::str::from_utf8(input)
        .map_err(|_| VaultError::InvalidInput("Frame is not valid UTF-8.".to_string()))?;
    let mut parser = StrictJsonScanner {
        bytes: text.as_bytes(),
        pos: 0,
        max_depth,
    };
    parser.skip_ws();
    parser.parse_value(1)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(VaultError::InvalidInput(
            "Trailing data after JSON frame.".to_string(),
        ));
    }
    Ok(())
}

struct StrictJsonScanner<'a> {
    bytes: &'a [u8],
    pos: usize,
    max_depth: usize,
}

impl<'a> StrictJsonScanner<'a> {
    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next(&mut self) -> VaultResult<u8> {
        let b = self
            .bytes
            .get(self.pos)
            .copied()
            .ok_or_else(|| VaultError::InvalidInput("Unexpected end of JSON.".to_string()))?;
        self.pos += 1;
        Ok(b)
    }

    fn parse_value(&mut self, depth: usize) -> VaultResult<()> {
        if depth > self.max_depth {
            return Err(VaultError::InvalidInput(
                "JSON nesting depth limit exceeded.".to_string(),
            ));
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth),
            Some(b'[') => self.parse_array(depth),
            Some(b'"') => self.parse_string().map(|_| ()),
            Some(b't') => self.expect_bytes(b"true"),
            Some(b'f') => self.expect_bytes(b"false"),
            Some(b'n') => self.expect_bytes(b"null"),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            _ => Err(VaultError::InvalidInput(
                "Malformed JSON value.".to_string(),
            )),
        }
    }

    fn expect_bytes(&mut self, lit: &[u8]) -> VaultResult<()> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(VaultError::InvalidInput(
                "Malformed JSON literal.".to_string(),
            ))
        }
    }

    fn parse_object(&mut self, depth: usize) -> VaultResult<()> {
        self.next()?; // '{'
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(());
        }
        let mut keys = HashSet::new();
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(VaultError::InvalidInput(
                    "Expected JSON object key.".to_string(),
                ));
            }
            let key = self.parse_string()?;
            if !keys.insert(key) {
                return Err(VaultError::InvalidInput(
                    "Duplicate JSON object key.".to_string(),
                ));
            }
            self.skip_ws();
            if self.next()? != b':' {
                return Err(VaultError::InvalidInput(
                    "Expected ':' after JSON object key.".to_string(),
                ));
            }
            self.parse_value(depth + 1)?;
            self.skip_ws();
            match self.next()? {
                b',' => continue,
                b'}' => return Ok(()),
                _ => {
                    return Err(VaultError::InvalidInput(
                        "Expected ',' or '}' in JSON object.".to_string(),
                    ))
                }
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> VaultResult<()> {
        self.next()?; // '['
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(());
        }
        loop {
            self.parse_value(depth + 1)?;
            self.skip_ws();
            match self.next()? {
                b',' => continue,
                b']' => return Ok(()),
                _ => {
                    return Err(VaultError::InvalidInput(
                        "Expected ',' or ']' in JSON array.".to_string(),
                    ))
                }
            }
        }
    }

    fn parse_string(&mut self) -> VaultResult<String> {
        if self.next()? != b'"' {
            return Err(VaultError::InvalidInput("Expected '\"'.".to_string()));
        }
        let start = self.pos;
        let mut has_escape = false;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                let end = self.pos;
                self.pos += 1;
                let slice = &self.bytes[start..end];
                if !has_escape {
                    let s = std::str::from_utf8(slice).map_err(|_| {
                        VaultError::InvalidInput("Invalid UTF-8 in JSON string.".to_string())
                    })?;
                    return Ok(s.to_owned());
                }
                let raw_quoted =
                    std::str::from_utf8(&self.bytes[start - 1..self.pos]).map_err(|_| {
                        VaultError::InvalidInput("Invalid UTF-8 in JSON string.".to_string())
                    })?;
                return serde_json::from_str::<String>(raw_quoted).map_err(|_| {
                    VaultError::InvalidInput("Invalid JSON string escape.".to_string())
                });
            }
            if b == b'\\' {
                has_escape = true;
                self.pos += 1;
                let esc = self.next()?;
                if esc == b'u' {
                    for _ in 0..4 {
                        let hex = self.next()?;
                        if !hex.is_ascii_hexdigit() {
                            return Err(VaultError::InvalidInput(
                                "Invalid unicode escape.".to_string(),
                            ));
                        }
                    }
                }
                continue;
            }
            if b < 0x20 {
                return Err(VaultError::InvalidInput(
                    "Unescaped control character in JSON string.".to_string(),
                ));
            }
            self.pos += 1;
        }
        Err(VaultError::InvalidInput(
            "Unterminated JSON string.".to_string(),
        ))
    }

    fn parse_number(&mut self) -> VaultResult<()> {
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(VaultError::InvalidInput("Invalid JSON number.".to_string())),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(VaultError::InvalidInput(
                    "Invalid JSON fraction.".to_string(),
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(VaultError::InvalidInput(
                    "Invalid JSON exponent.".to_string(),
                ));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Ok(())
    }
}

fn encode_response_frame(resp: &WorkerResponse) -> VaultResult<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(
        serde_json::to_vec(resp).map_err(|err| VaultError::Worker(err.to_string()))?,
    );
    bytes.push(b'\n');
    if bytes.len() > RESPONSE_LIMIT {
        return Err(VaultError::TooLarge);
    }
    Ok(bytes)
}

fn write_response_frame<W: Write>(writer: &mut W, resp: &WorkerResponse) -> io::Result<()> {
    let bytes = match encode_response_frame(resp) {
        Ok(b) => b,
        Err(err) => {
            let fallback = WorkerResponse::Error {
                code: err.code().to_string(),
                message: err.to_string(),
            };
            let mut b = Zeroizing::new(serde_json::to_vec(&fallback).unwrap_or_default());
            b.push(b'\n');
            b
        }
    };
    writer.write_all(&bytes)?;
    writer.flush()
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    limit: usize,
) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let mut buf = Zeroizing::new(Vec::new());
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(None);
            }
            return Ok(Some(buf));
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let consume_len = nl_pos + 1;
            if buf.len() + consume_len > limit {
                reader.consume(consume_len);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Frame exceeds size limit",
                ));
            }
            buf.extend_from_slice(&available[..nl_pos]);
            reader.consume(consume_len);
            return Ok(Some(buf));
        }
        let avail_len = available.len();
        if buf.len() + avail_len > limit {
            reader.consume(avail_len);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Frame exceeds size limit",
            ));
        }
        buf.extend_from_slice(available);
        reader.consume(avail_len);
    }
}

fn decode_request_line(line: &[u8]) -> VaultResult<WorkerRequest> {
    let trimmed = line.strip_suffix(b"\r").unwrap_or(line);
    validate_strict_json(trimmed, MAX_JSON_DEPTH)?;
    serde_json::from_slice::<WorkerRequest>(trimmed)
        .map_err(|err| VaultError::InvalidInput(err.to_string()))
}

/// Run the synchronous stdio worker protocol loop on `stdin`/`stdout` (used by `keeper-vault-worker`).
pub fn run_worker_stdio() -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let reader = BufReader::new(stdin.lock());
    let writer = BufWriter::new(stdout.lock());
    serve_worker_io(reader, writer)
}

/// Execute the worker JSON-frame loop over arbitrary buffered reader/writer streams.
pub fn serve_worker_io<R: BufRead, W: Write>(mut reader: R, mut writer: W) -> io::Result<()> {
    let mut vault: Option<KdbxVault> = None;

    loop {
        let line = match read_bounded_line(&mut reader, EDIT_LIMIT) {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(_) => {
                write_response_frame(
                    &mut writer,
                    &WorkerResponse::Error {
                        code: "too_large".to_string(),
                        message: VaultError::TooLarge.to_string(),
                    },
                )?;
                continue;
            }
        };

        if line.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }

        let req = match decode_request_line(&line) {
            Ok(r) => r,
            Err(err) => {
                write_response_frame(
                    &mut writer,
                    &WorkerResponse::Error {
                        code: err.code().to_string(),
                        message: err.to_string(),
                    },
                )?;
                continue;
            }
        };

        match req {
            WorkerRequest::Ping => {
                let resp = match &vault {
                    Some(v) => WorkerResponse::Ping {
                        unlocked: true,
                        vault_id: Some(v.root_uuid()),
                        fingerprint: Some(v.fingerprint().to_string()),
                    },
                    None => WorkerResponse::Ping {
                        unlocked: false,
                        vault_id: None,
                        fingerprint: None,
                    },
                };
                write_response_frame(&mut writer, &resp)?;
            }
            WorkerRequest::Unlock {
                database,
                key_file,
                password,
                writable,
            } => {
                if vault.is_some() {
                    write_response_frame(
                        &mut writer,
                        &WorkerResponse::Error {
                            code: "invalid".to_string(),
                            message: "Worker already holds an unlocked vault.".to_string(),
                        },
                    )?;
                    continue;
                }
                let pw = password.map(SecretText::into_zeroizing);
                match KdbxVault::open_with_optional_key(
                    &database,
                    pw,
                    key_file.as_deref(),
                    writable,
                ) {
                    Ok(opened) => {
                        let resp = WorkerResponse::Unlocked {
                            vault_id: opened.root_uuid(),
                            fingerprint: opened.fingerprint().to_string(),
                            version: opened.version_string(),
                            writable: opened.is_writable(),
                        };
                        vault = Some(opened);
                        write_response_frame(&mut writer, &resp)?;
                    }
                    Err(err) => {
                        write_response_frame(
                            &mut writer,
                            &WorkerResponse::Error {
                                code: err.code().to_string(),
                                message: err.to_string(),
                            },
                        )?;
                    }
                }
            }
            WorkerRequest::Snapshot => {
                let resp = match &vault {
                    Some(v) => WorkerResponse::Snapshot {
                        snapshot: v.owner_snapshot(),
                    },
                    None => WorkerResponse::Error {
                        code: "unavailable".to_string(),
                        message: "Vault is locked.".to_string(),
                    },
                };
                write_response_frame(&mut writer, &resp)?;
            }
            WorkerRequest::DiscoverCatalog => {
                let resp = match &vault {
                    Some(v) => WorkerResponse::Catalog {
                        catalog: v.discover_catalog(),
                    },
                    None => WorkerResponse::Error {
                        code: "unavailable".to_string(),
                        message: "Vault is locked.".to_string(),
                    },
                };
                write_response_frame(&mut writer, &resp)?;
            }
            WorkerRequest::OwnerEdit { edit, staged } => {
                handle_edit_request(
                    &mut vault,
                    None,
                    &edit,
                    staged,
                    false,
                    &mut reader,
                    &mut writer,
                )?;
            }
            WorkerRequest::AgentEdit {
                request_id,
                edit,
                staged,
            } => {
                handle_edit_request(
                    &mut vault,
                    Some(request_id),
                    &edit,
                    staged,
                    true,
                    &mut reader,
                    &mut writer,
                )?;
            }
            WorkerRequest::SecretForAction { entry_id, purpose } => {
                let resp = match &vault {
                    Some(v) => match resolve_secret_for_action(v, entry_id, &purpose) {
                        Ok(payload) => WorkerResponse::Secret { entry_id, payload },
                        Err(err) => WorkerResponse::Error {
                            code: err.code().to_string(),
                            message: err.to_string(),
                        },
                    },
                    None => WorkerResponse::Error {
                        code: "unavailable".to_string(),
                        message: "Vault is locked.".to_string(),
                    },
                };
                write_response_frame(&mut writer, &resp)?;
            }
            WorkerRequest::Lock => {
                if let Some(mut v) = vault.take() {
                    v.lock();
                }
                write_response_frame(&mut writer, &WorkerResponse::Locked { locked: true })?;
            }
            WorkerRequest::Commit | WorkerRequest::Abort => {
                write_response_frame(
                    &mut writer,
                    &WorkerResponse::Error {
                        code: "invalid".to_string(),
                        message: "No staged edit is awaiting confirmation.".to_string(),
                    },
                )?;
            }
        }
    }

    if let Some(mut v) = vault.take() {
        v.lock();
    }
    Ok(())
}

fn handle_edit_request<R: BufRead, W: Write>(
    vault_opt: &mut Option<KdbxVault>,
    request_id: Option<Uuid>,
    edit: &VaultEditSpec,
    staged: bool,
    is_agent: bool,
    reader: &mut R,
    writer: &mut W,
) -> io::Result<()> {
    let Some(vault) = vault_opt.as_mut() else {
        return write_response_frame(
            writer,
            &WorkerResponse::Error {
                code: "unavailable".to_string(),
                message: "Vault is locked.".to_string(),
            },
        );
    };

    let staged_edit = match vault.stage_edit(edit, is_agent) {
        Ok(s) => s,
        Err(err) => {
            return write_response_frame(
                writer,
                &WorkerResponse::Error {
                    code: err.code().to_string(),
                    message: err.to_string(),
                },
            );
        }
    };

    if staged {
        write_response_frame(writer, &WorkerResponse::Ready { ready: true })?;
        let next_line = match read_bounded_line(reader, EDIT_LIMIT) {
            Ok(Some(l)) => l,
            Ok(None) => {
                staged_edit.abort();
                return Ok(());
            }
            Err(_) => {
                staged_edit.abort();
                return write_response_frame(
                    writer,
                    &WorkerResponse::Error {
                        code: "invalid".to_string(),
                        message: "Invalid confirmation frame.".to_string(),
                    },
                );
            }
        };
        let decision = decode_request_line(&next_line);
        match decision {
            Ok(WorkerRequest::Commit) => {}
            Ok(WorkerRequest::Abort) => {
                staged_edit.abort();
                return write_response_frame(
                    writer,
                    &WorkerResponse::Error {
                        code: "cancelled".to_string(),
                        message: VaultError::Cancelled.to_string(),
                    },
                );
            }
            _ => {
                staged_edit.abort();
                return write_response_frame(
                    writer,
                    &WorkerResponse::Error {
                        code: "invalid".to_string(),
                        message: "Expected commit or abort during staged edit.".to_string(),
                    },
                );
            }
        }
    }

    match staged_edit.commit(vault) {
        Ok(outcome) => write_response_frame(
            writer,
            &WorkerResponse::Edited {
                id: outcome.id,
                request_id,
                fingerprint: outcome.fingerprint,
                snapshot: outcome.snapshot,
                durable: outcome.durable,
                credential_rotated: outcome.credential_rotated,
            },
        ),
        Err(err) => {
            if matches!(err, VaultError::VaultChanged) {
                if let Some(mut v) = vault_opt.take() {
                    v.lock();
                }
            }
            write_response_frame(
                writer,
                &WorkerResponse::Error {
                    code: err.code().to_string(),
                    message: err.to_string(),
                },
            )
        }
    }
}

fn resolve_secret_for_action(
    vault: &KdbxVault,
    entry_id: Uuid,
    purpose: &SecretPurpose,
) -> VaultResult<SecretPayload> {
    match purpose {
        SecretPurpose::Password => {
            let snap = vault.owner_snapshot();
            let username = snap
                .entries
                .into_iter()
                .find(|e| e.id == entry_id)
                .map(|e| e.username)
                .unwrap_or_default();
            let pw = vault.entry_password(entry_id)?;
            Ok(SecretPayload::Password {
                username,
                password: SecretText::from_zeroizing(pw),
            })
        }
        SecretPurpose::Notes => {
            let notes = vault.entry_notes(entry_id)?;
            Ok(SecretPayload::Notes { notes })
        }
        SecretPurpose::Totp => {
            let (secret, settings) = vault.entry_totp_secret(entry_id)?;
            Ok(SecretPayload::Totp {
                totp_secret: SecretText::from_zeroizing(secret),
                settings,
            })
        }
        SecretPurpose::CustomAttribute { name } => {
            let value = vault.entry_custom_attribute(entry_id, name)?;
            Ok(SecretPayload::CustomAttribute {
                name: name.clone(),
                value: SecretText::from_zeroizing(value),
            })
        }
        SecretPurpose::Attachment { name } => {
            let bytes = vault.entry_attachment(entry_id, name)?;
            let encoded = Zeroizing::new(BASE64.encode(&*bytes));
            Ok(SecretPayload::Attachment {
                name: name.clone(),
                data_base64: SecretText::from_zeroizing(encoded),
            })
        }
        SecretPurpose::SshCredentials {
            sudo_entry_id,
            attachment_name,
        } => {
            let creds =
                vault.ssh_credentials(entry_id, *sudo_entry_id, attachment_name.as_deref())?;
            Ok(SecretPayload::SshCredentials(creds))
        }
    }
}

/// Configuration for launching an isolated `keeper-vault-worker` child process.
#[derive(Debug, Clone)]
pub struct VaultWorkerConfig {
    /// Override worker binary path. When `None`, auto-discovers `keeper-vault-worker`.
    pub executable: Option<PathBuf>,
    pub worker_timeout: Duration,
    pub unlock_timeout: Duration,
    pub edit_timeout: Duration,
}

impl Default for VaultWorkerConfig {
    fn default() -> Self {
        Self {
            executable: None,
            worker_timeout: WORKER_TIMEOUT,
            unlock_timeout: UNLOCK_TIMEOUT,
            edit_timeout: EDIT_TIMEOUT,
        }
    }
}

/// Locate `keeper-vault-worker` binary across installed layout and `cargo test` target layout.
pub fn resolve_worker_executable(override_path: Option<&Path>) -> VaultResult<PathBuf> {
    if let Some(p) = override_path {
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
        return Err(VaultError::MissingFile("vault worker binary".to_string()));
    }

    if let Some(cargo_bin) = option_env!("CARGO_BIN_EXE_keeper-vault-worker") {
        let candidate = PathBuf::from(cargo_bin);
        if candidate.is_file() {
            return Ok(candidate);
        }
    }

    let bin_name = if cfg!(windows) {
        "keeper-vault-worker.exe"
    } else {
        "keeper-vault-worker"
    };

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join(bin_name);
            if sibling.is_file() {
                return Ok(sibling);
            }
            // In `cargo test`, test binaries reside under `target/<profile>/deps/`.
            if dir.file_name().is_some_and(|n| n == "deps") {
                if let Some(parent_dir) = dir.parent() {
                    let target_bin = parent_dir.join(bin_name);
                    if target_bin.is_file() {
                        return Ok(target_bin);
                    }
                }
            }
        }
    }

    Err(VaultError::MissingFile(
        "keeper-vault-worker executable".to_string(),
    ))
}

#[cfg(windows)]
struct WindowsJobGuard {
    handle: *mut core::ffi::c_void,
}

#[cfg(windows)]
unsafe impl Send for WindowsJobGuard {}
#[cfg(windows)]
unsafe impl Sync for WindowsJobGuard {}

#[cfg(windows)]
impl Drop for WindowsJobGuard {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            #[link(name = "kernel32")]
            extern "system" {
                fn CloseHandle(h_object: *mut core::ffi::c_void) -> i32;
            }
            unsafe {
                CloseHandle(self.handle);
            }
        }
    }
}

#[cfg(windows)]
fn attach_kill_on_job_close(child: &Child) -> VaultResult<WindowsJobGuard> {
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: i32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct JobObjectBasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(
            lp_job_attributes: *const core::ffi::c_void,
            lp_name: *const u16,
        ) -> *mut core::ffi::c_void;
        fn SetInformationJobObject(
            h_job: *mut core::ffi::c_void,
            job_object_information_class: i32,
            lp_job_object_information: *const core::ffi::c_void,
            cb_job_object_information_length: u32,
        ) -> i32;
        fn AssignProcessToJobObject(
            h_job: *mut core::ffi::c_void,
            h_process: *mut core::ffi::c_void,
        ) -> i32;
    }

    let proc_handle = child
        .raw_handle()
        .ok_or_else(|| VaultError::Worker("Missing child process handle.".to_string()))?;

    let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    if job.is_null() {
        return Err(VaultError::Worker(format!(
            "CreateJobObjectW failed: {}",
            io::Error::last_os_error()
        )));
    }
    let guard = WindowsJobGuard { handle: job };

    let mut info: JobObjectExtendedLimitInformation = unsafe { std::mem::zeroed() };
    info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

    let set_ok = unsafe {
        SetInformationJobObject(
            guard.handle,
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
            (&info as *const JobObjectExtendedLimitInformation).cast(),
            std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
        )
    };
    if set_ok == 0 {
        return Err(VaultError::Worker(format!(
            "SetInformationJobObject failed: {}",
            io::Error::last_os_error()
        )));
    }

    let assign_ok = unsafe { AssignProcessToJobObject(guard.handle, proc_handle.cast()) };
    if assign_ok == 0 {
        return Err(VaultError::Worker(format!(
            "AssignProcessToJobObject failed: {}",
            io::Error::last_os_error()
        )));
    }

    Ok(guard)
}

struct WorkerIo {
    child: Child,
    stdin: ChildStdin,
    stdout: AsyncBufReader<ChildStdout>,
    #[cfg(windows)]
    _job_guard: WindowsJobGuard,
}

/// Async client managing a single isolated `keeper-vault-worker` subprocess.
pub struct VaultWorkerClient {
    io: Mutex<Option<WorkerIo>>,
    config: VaultWorkerConfig,
}

impl fmt::Debug for VaultWorkerClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultWorkerClient")
            .field("config", &self.config)
            .finish()
    }
}

impl VaultWorkerClient {
    /// Spawn a fresh isolated `keeper-vault-worker` child process.
    pub async fn spawn(config: VaultWorkerConfig) -> VaultResult<Self> {
        let exe = resolve_worker_executable(config.executable.as_deref())?;
        let mut cmd = Command::new(&exe);
        cmd.arg("--parent-pid")
            .arg(std::process::id().to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);

        #[cfg(windows)]
        {
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = cmd
            .spawn()
            .map_err(|err| VaultError::Worker(format!("Failed to launch vault worker: {err}")))?;

        #[cfg(windows)]
        let job_guard = attach_kill_on_job_close(&child)?;

        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| VaultError::Worker("Missing worker stdin pipe.".to_string()))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| VaultError::Worker("Missing worker stdout pipe.".to_string()))?;

        Ok(Self {
            io: Mutex::new(Some(WorkerIo {
                child,
                stdin,
                stdout: AsyncBufReader::new(stdout),
                #[cfg(windows)]
                _job_guard: job_guard,
            })),
            config,
        })
    }

    /// Check worker health and unlocked state.
    pub async fn ping(&self) -> VaultResult<(bool, Option<Uuid>, Option<String>)> {
        match self
            .exchange(&WorkerRequest::Ping, self.config.worker_timeout)
            .await?
        {
            WorkerResponse::Ping {
                unlocked,
                vault_id,
                fingerprint,
            } => Ok((unlocked, vault_id, fingerprint)),
            WorkerResponse::Error { code, message } => Err(map_worker_error(&code, &message)),
            other => Err(VaultError::Worker(format!(
                "Unexpected response to ping: {other:?}"
            ))),
        }
    }

    /// Unlock a KDBX 3.1 / 4 vault inside the isolated worker process.
    pub async fn unlock(
        &self,
        database: impl AsRef<Path>,
        password: Option<Zeroizing<String>>,
        key_file: Option<&Path>,
        writable: bool,
    ) -> VaultResult<UnlockInfo> {
        let req = WorkerRequest::Unlock {
            database: database.as_ref().to_path_buf(),
            key_file: key_file.map(Path::to_path_buf),
            password: password.map(SecretText::from_zeroizing),
            writable,
        };
        match self.exchange(&req, self.config.unlock_timeout).await? {
            WorkerResponse::Unlocked {
                vault_id,
                fingerprint,
                version,
                writable,
            } => Ok(UnlockInfo {
                vault_id,
                fingerprint,
                version,
                writable,
            }),
            WorkerResponse::Error { code, message } => Err(map_worker_error(&code, &message)),
            other => Err(VaultError::Worker(format!(
                "Unexpected response to unlock: {other:?}"
            ))),
        }
    }

    /// Retrieve the full secret-free owner snapshot from the worker.
    pub async fn snapshot(&self) -> VaultResult<OwnerSnapshot> {
        match self
            .exchange(&WorkerRequest::Snapshot, self.config.worker_timeout)
            .await?
        {
            WorkerResponse::Snapshot { snapshot } => Ok(snapshot),
            WorkerResponse::Error { code, message } => Err(map_worker_error(&code, &message)),
            other => Err(VaultError::Worker(format!(
                "Unexpected response to snapshot: {other:?}"
            ))),
        }
    }

    /// Retrieve the minimal discovery catalog from the worker.
    pub async fn discover_catalog(&self) -> VaultResult<VaultCatalog> {
        match self
            .exchange(&WorkerRequest::DiscoverCatalog, self.config.worker_timeout)
            .await?
        {
            WorkerResponse::Catalog { catalog } => Ok(catalog),
            WorkerResponse::Error { code, message } => Err(map_worker_error(&code, &message)),
            other => Err(VaultError::Worker(format!(
                "Unexpected response to discover_catalog: {other:?}"
            ))),
        }
    }

    /// Apply and atomically publish an owner edit in one roundtrip.
    pub async fn owner_edit(&self, edit: VaultEditSpec) -> VaultResult<EditCommitOutcome> {
        let req = WorkerRequest::OwnerEdit {
            edit,
            staged: false,
        };
        self.parse_edit_response(self.exchange(&req, self.config.edit_timeout).await?)
    }

    /// Apply a two-phase staged owner edit: stages KDBX4 temp file, receives `Ready`,
    /// calls `gate()`, and sends `Commit` (if `true`) or `Abort` (if `false`).
    pub async fn owner_edit_staged<F, Fut>(
        &self,
        edit: VaultEditSpec,
        gate: F,
    ) -> VaultResult<EditCommitOutcome>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        let req = WorkerRequest::OwnerEdit { edit, staged: true };
        self.staged_edit_exchange(&req, gate).await
    }

    /// Apply and atomically publish an agent edit in one roundtrip.
    pub async fn agent_edit(
        &self,
        request_id: Uuid,
        edit: VaultEditSpec,
    ) -> VaultResult<EditCommitOutcome> {
        let req = WorkerRequest::AgentEdit {
            request_id,
            edit,
            staged: false,
        };
        self.parse_edit_response(self.exchange(&req, self.config.edit_timeout).await?)
    }

    /// Apply a two-phase staged agent edit with confirmation gate.
    pub async fn agent_edit_staged<F, Fut>(
        &self,
        request_id: Uuid,
        edit: VaultEditSpec,
        gate: F,
    ) -> VaultResult<EditCommitOutcome>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        let req = WorkerRequest::AgentEdit {
            request_id,
            edit,
            staged: true,
        };
        self.staged_edit_exchange(&req, gate).await
    }

    /// Retrieve explicit secret-scoped material for an action inside the broker/transport layer.
    pub async fn secret_for_action(
        &self,
        entry_id: Uuid,
        purpose: SecretPurpose,
    ) -> VaultResult<SecretPayload> {
        let req = WorkerRequest::SecretForAction { entry_id, purpose };
        match self.exchange(&req, self.config.worker_timeout).await? {
            WorkerResponse::Secret { payload, .. } => Ok(payload),
            WorkerResponse::Error { code, message } => Err(map_worker_error(&code, &message)),
            other => Err(VaultError::Worker(format!(
                "Unexpected response to secret_for_action: {other:?}"
            ))),
        }
    }

    /// Lock and zeroize the vault inside the worker process while keeping the worker responsive to `ping`.
    pub async fn lock(&self) -> VaultResult<()> {
        match self
            .exchange(&WorkerRequest::Lock, self.config.worker_timeout)
            .await?
        {
            WorkerResponse::Locked { locked: true } => Ok(()),
            WorkerResponse::Error { code, message } => Err(map_worker_error(&code, &message)),
            other => Err(VaultError::Worker(format!(
                "Unexpected response to lock: {other:?}"
            ))),
        }
    }

    /// Send `lock` (best-effort), terminate the worker process, and discard its address space.
    pub async fn shutdown(&self) {
        let _ = self.lock().await;
        let mut guard = self.io.lock().await;
        if let Some(mut io) = guard.take() {
            drop(io.stdin);
            let _ = io.child.kill().await;
            let _ = io.child.wait().await;
        }
    }

    fn parse_edit_response(&self, resp: WorkerResponse) -> VaultResult<EditCommitOutcome> {
        match resp {
            WorkerResponse::Edited {
                id,
                fingerprint,
                snapshot,
                durable,
                credential_rotated,
                ..
            } => Ok(EditCommitOutcome {
                id,
                fingerprint,
                snapshot,
                durable,
                credential_rotated,
            }),
            WorkerResponse::Error { code, message } => Err(map_worker_error(&code, &message)),
            other => Err(VaultError::Worker(format!(
                "Unexpected edit response: {other:?}"
            ))),
        }
    }

    async fn exchange(
        &self,
        req: &WorkerRequest,
        timeout: Duration,
    ) -> VaultResult<WorkerResponse> {
        let mut guard = self.io.lock().await;
        let io = guard
            .as_mut()
            .ok_or_else(|| VaultError::Worker("Vault worker process is closed.".to_string()))?;

        let result = tokio::time::timeout(timeout, async {
            send_json_frame(&mut io.stdin, req).await?;
            read_json_frame(&mut io.stdout, RESPONSE_LIMIT).await
        })
        .await;

        match result {
            Ok(Ok(resp)) => Ok(resp),
            Ok(Err(err)) => {
                // Transport cannot be resumed after a framing error.
                if let Some(mut closed) = guard.take() {
                    let _ = closed.child.kill().await;
                    let _ = closed.child.wait().await;
                }
                Err(err)
            }
            Err(_) => {
                if let Some(mut closed) = guard.take() {
                    let _ = closed.child.kill().await;
                    let _ = closed.child.wait().await;
                }
                Err(VaultError::Worker(
                    "Vault worker operation timed out.".to_string(),
                ))
            }
        }
    }

    async fn staged_edit_exchange<F, Fut>(
        &self,
        req: &WorkerRequest,
        gate: F,
    ) -> VaultResult<EditCommitOutcome>
    where
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        let mut guard = self.io.lock().await;
        let io = guard
            .as_mut()
            .ok_or_else(|| VaultError::Worker("Vault worker process is closed.".to_string()))?;

        let timeout = self.config.edit_timeout;
        let stage_res = tokio::time::timeout(timeout, async {
            send_json_frame(&mut io.stdin, req).await?;
            read_json_frame(&mut io.stdout, RESPONSE_LIMIT).await
        })
        .await;

        let initial_resp = match stage_res {
            Ok(Ok(r)) => r,
            Ok(Err(err)) => {
                if let Some(mut closed) = guard.take() {
                    let _ = closed.child.kill().await;
                    let _ = closed.child.wait().await;
                }
                return Err(err);
            }
            Err(_) => {
                if let Some(mut closed) = guard.take() {
                    let _ = closed.child.kill().await;
                    let _ = closed.child.wait().await;
                }
                return Err(VaultError::Worker(
                    "Vault worker edit staging timed out.".to_string(),
                ));
            }
        };

        match initial_resp {
            WorkerResponse::Ready { ready: true } => {}
            WorkerResponse::Error { code, message } => {
                return Err(map_worker_error(&code, &message))
            }
            other => {
                return Err(VaultError::Worker(format!(
                    "Unexpected staged edit response: {other:?}"
                )))
            }
        }

        let proceed = gate().await;
        let decision = if proceed {
            WorkerRequest::Commit
        } else {
            WorkerRequest::Abort
        };

        let commit_res = tokio::time::timeout(timeout, async {
            send_json_frame(&mut io.stdin, &decision).await?;
            read_json_frame(&mut io.stdout, RESPONSE_LIMIT).await
        })
        .await;

        match commit_res {
            Ok(Ok(resp)) => self.parse_edit_response(resp),
            Ok(Err(err)) => {
                if let Some(mut closed) = guard.take() {
                    let _ = closed.child.kill().await;
                    let _ = closed.child.wait().await;
                }
                Err(err)
            }
            Err(_) => {
                if let Some(mut closed) = guard.take() {
                    let _ = closed.child.kill().await;
                    let _ = closed.child.wait().await;
                }
                Err(VaultError::Worker(
                    "Vault worker edit commit timed out.".to_string(),
                ))
            }
        }
    }
}

async fn send_json_frame(stdin: &mut ChildStdin, req: &WorkerRequest) -> VaultResult<()> {
    let mut encoded = Zeroizing::new(
        serde_json::to_vec(req).map_err(|err| VaultError::InvalidInput(err.to_string()))?,
    );
    if encoded.len() + 1 > EDIT_LIMIT {
        return Err(VaultError::TooLarge);
    }
    encoded.push(b'\n');
    stdin.write_all(&encoded).await?;
    stdin.flush().await?;
    Ok(())
}

async fn read_json_frame(
    stdout: &mut AsyncBufReader<ChildStdout>,
    limit: usize,
) -> VaultResult<WorkerResponse> {
    let mut line = Zeroizing::new(Vec::new());
    let mut limited = stdout.take((limit + 1) as u64);
    let read = limited.read_until(b'\n', &mut line).await?;
    if read == 0 {
        return Err(VaultError::Worker(
            "Vault worker closed stdout unexpectedly.".to_string(),
        ));
    }
    if line.len() > limit {
        return Err(VaultError::TooLarge);
    }
    let trimmed = line.strip_suffix(b"\n").unwrap_or(&line);
    let trimmed = trimmed.strip_suffix(b"\r").unwrap_or(trimmed);
    serde_json::from_slice::<WorkerResponse>(trimmed)
        .map_err(|err| VaultError::Worker(format!("Invalid worker response JSON: {err}")))
}

fn map_worker_error(code: &str, message: &str) -> VaultError {
    match code {
        "credentials" => VaultError::InvalidCredentials,
        "ambiguous" => VaultError::DuplicateUuid {
            kind: "entry",
            uuid: Uuid::nil(),
        },
        "version" => VaultError::UnsupportedVersion(message.to_string()),
        "read_only" => VaultError::ReadOnly,
        "recycle_disabled" => VaultError::RecycleBinDisabled,
        "choose_entry_group" => VaultError::ChooseEntryGroup,
        "cycle" => VaultError::Cycle,
        "invalid" => VaultError::InvalidInput(message.to_string()),
        "changed" => VaultError::VaultChanged,
        "busy" => VaultError::Busy,
        "cancelled" => VaultError::Cancelled,
        "too_large" => VaultError::TooLarge,
        "save_failed" => VaultError::SaveFailed(message.to_string()),
        "unavailable" => VaultError::NotFound(message.to_string()),
        _ => VaultError::Worker(message.to_string()),
    }
}
