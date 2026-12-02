//! MCP JSON-RPC 2.0 server (`keeper-runner`) with 4-level profile isolation,
//! strict request/response validation, `console_view` image blocks, and
//! `guest_wait` / `console_wait` polling loops.

use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64_STANDARD;
use base64::Engine;
use parking_lot::Mutex;
use regex::Regex;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use uuid::Uuid;

use keeper_core::json_guard::parse_strict_json_bytes;
use keeper_core::origin::{Destination, Scheme};
use keeper_core::protocol::{
    encode_ndjson_frame, ErrorCode, ProtocolError, CLIENT_TIMEOUT, ENTRY_FIELDS,
    HTTPS_UPLOAD_LIMIT, MAX_CONSOLE_REUSE_MINUTES, MAX_GUEST_REUSE_MINUTES, MAX_GUEST_TEXT,
    MAX_MESSAGE, MAX_SSH_REUSE_MINUTES, MAX_SSH_TIMEOUT, MAX_TOKEN_LIFESPAN_DAYS, MAX_WAIT_SECONDS,
    MCP_PROTOCOLS, PROTOCOL_VERSION, REQUEST_LIMIT, SSH_OPERATIONS, UPLOAD_LIMIT,
};
use keeper_core::usage::{
    validate_windows_command_path, EditOperation, EditRequest, UsageDescriptor, WorkflowManifest,
};
use keeper_core::{
    validate_console_inputs, BodyEncoding, ConsoleInputEvent, ConsoleOpenDescriptor,
    GuestWorkflowDescriptor, ProvisionAccountPayload,
};

use crate::broker::BrokerTransport;
use crate::schemas::{
    all_tools, is_known_tool, tool_definition_ref, CHAT_ID_PATTERN, CHAT_META_KEYS,
    PROFILE_NAME_PATTERN, SERVER_INSTRUCTIONS,
};

/// MCP resource URI serving the embedded Windows Keeper Agent Skill document.
pub const SKILL_MD_URI: &str = "keeper://skill/SKILL.md";
/// Human-readable MCP resource name for `skills/keeper/SKILL.md`.
pub const SKILL_MD_NAME: &str = "Keeper Windows Agent Skill";
/// Embedded Markdown contents of `skills/keeper/SKILL.md`.
pub const SKILL_MD_CONTENT: &str = include_str!("../../../skills/keeper/SKILL.md");

const MAX_VALIDATION_ERROR_CHARS: usize = 400;

/// Maximum JSON nesting depth allowed for incoming MCP JSON-RPC frames.
///
/// Deep enough for valid `workflow_request` / `https_results` bodies (inner body
/// limit is `16`), while still bounding pathological recursion.
pub const MCP_JSON_MAX_DEPTH: usize = 32;

const TOKEN_FILE_NAME: &str = "token";
const UNINITIALIZED_PROFILE_MSG: &str = "This runner profile has no token. Request access first.";

static TOKEN_CREATION_MUTEX: Mutex<()> = Mutex::new(());

fn profile_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(PROFILE_NAME_PATTERN).expect("valid profile regex"))
}

fn chat_id_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(CHAT_ID_PATTERN).expect("valid chat id regex"))
}

fn until_field_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[A-Za-z_][A-Za-z0-9_.-]{0,79}$").expect("valid until regex"))
}

fn workflow_step_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[a-z][a-z0-9_-]{0,31}$").expect("valid step regex"))
}

fn mode_octal_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-7]{3,4}$").expect("valid mode regex"))
}

/// Optional attribution fields inherited from the host launcher (`KEEPASSXC_AGENT_*`).
#[derive(Debug, Clone, Default)]
pub struct RunnerAttribution {
    pub identity: Option<String>,
    pub project: Option<String>,
    pub model: Option<String>,
    pub chat: Option<String>,
    pub chat_id: Option<String>,
}

impl RunnerAttribution {
    /// Reads attribution fields from `KEEPASSXC_AGENT_*` environment variables.
    pub fn from_env() -> Self {
        Self {
            identity: std::env::var("KEEPASSXC_AGENT_IDENTITY").ok(),
            project: std::env::var("KEEPASSXC_AGENT_PROJECT").ok(),
            model: std::env::var("KEEPASSXC_AGENT_MODEL").ok(),
            chat: std::env::var("KEEPASSXC_AGENT_CHAT").ok(),
            chat_id: std::env::var("KEEPASSXC_AGENT_CHAT_ID").ok(),
        }
    }

    fn effective_chat_id<'a>(&'a self, override_chat_id: Option<&'a str>) -> Option<&'a str> {
        override_chat_id.or(self.chat_id.as_deref())
    }
}

/// Profile isolation mode for [`McpRunner`], matching `AgentRunner` and `ProjectRunner`.
#[derive(Debug, Clone)]
pub enum RunnerMode {
    /// Fixed runner-owned profile directory (`--profile-dir`).
    FixedProfile { profile_dir: PathBuf },
    /// Project profile root (`--project-profiles` with optional `--connection-profiles`).
    ProjectProfiles {
        profiles_root: PathBuf,
        connection_profiles: bool,
    },
}

/// Exponential backoff configuration for `guest_wait` and `console_wait` loops.
#[derive(Debug, Clone, Copy)]
pub struct WaitBackoff {
    pub initial: Duration,
    pub max: Duration,
}

impl Default for WaitBackoff {
    fn default() -> Self {
        Self {
            initial: Duration::from_secs(1),
            max: Duration::from_secs(5),
        }
    }
}

struct EphemeralProfileDir(PathBuf);

impl EphemeralProfileDir {
    fn create_in(root: &Path) -> std::io::Result<Self> {
        let dir = root.join(format!("connection-{}", Uuid::new_v4().simple()));
        create_private_directory(&dir)?;
        let meta = std::fs::symlink_metadata(&dir)?;
        verify_private_dir_metadata(&meta)?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for EphemeralProfileDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Async MCP JSON-RPC 2.0 server dispatching Keeper's 27 tools to a [`BrokerTransport`].
pub struct McpRunner {
    broker: Arc<dyn BrokerTransport>,
    mode: RunnerMode,
    attribution: RunnerAttribution,
    ephemeral_dir: Option<EphemeralProfileDir>,
    named_profile: Option<PathBuf>,
    initialized: bool,
    backoff: WaitBackoff,
}

fn is_eof_notification(frame: &[u8]) -> bool {
    let Ok(msg) = parse_strict_json_bytes(frame, 4) else {
        return false;
    };
    let Some(obj) = msg.as_object() else {
        return false;
    };
    obj.get("jsonrpc").and_then(Value::as_str) == Some("2.0")
        && obj.get("method").and_then(Value::as_str) == Some("keeper/eof")
        && !obj.contains_key("id")
}

impl McpRunner {
    /// Creates a new [`McpRunner`] after validating and preparing the configured profile root.
    pub fn new(
        broker: Arc<dyn BrokerTransport>,
        mode: RunnerMode,
        attribution: RunnerAttribution,
    ) -> Result<Self, String> {
        let ephemeral_dir = match &mode {
            RunnerMode::FixedProfile { profile_dir } => {
                ensure_private_directory(profile_dir)
                    .map_err(|e| format!("Keeper runner profile is unavailable or unsafe: {e}"))?;
                None
            }
            RunnerMode::ProjectProfiles {
                profiles_root,
                connection_profiles,
            } => {
                ensure_private_directory(profiles_root)
                    .map_err(|e| format!("Keeper runner profile is unavailable or unsafe: {e}"))?;
                if *connection_profiles {
                    let temp = EphemeralProfileDir::create_in(profiles_root).map_err(|e| {
                        format!("Failed to create ephemeral connection profile: {e}")
                    })?;
                    Some(temp)
                } else {
                    None
                }
            }
        };

        Ok(Self {
            broker,
            mode,
            attribution,
            ephemeral_dir,
            named_profile: None,
            initialized: false,
            backoff: WaitBackoff::default(),
        })
    }

    /// Overrides the wait polling backoff schedule (primarily for fast tests without paused time).
    pub fn with_backoff(mut self, backoff: WaitBackoff) -> Self {
        self.backoff = backoff;
        self
    }

    /// Serves newline-delimited JSON-RPC 2.0 messages from `reader` to `writer` until EOF.
    ///
    /// Enforces [`MAX_MESSAGE`] per frame and writes compact ASCII JSON terminated with `\n`.
    pub async fn serve<R, W>(&mut self, mut reader: R, mut writer: W) -> std::io::Result<()>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        loop {
            match read_mcp_frame(&mut reader, MAX_MESSAGE).await? {
                FrameRead::Eof => break,
                FrameRead::TooLarge => {
                    let err_frame = encode_jsonrpc_error(
                        -32600,
                        "Message exceeds maximum size limit.",
                        Value::Null,
                    );
                    writer.write_all(&err_frame).await?;
                    writer.flush().await?;
                }
                FrameRead::Line(frame) => {
                    if is_eof_notification(&frame) {
                        break;
                    }
                    let (reply_bytes, close_conn) =
                        self.handle_stream_frame(&frame, &mut reader).await;
                    if let Some(bytes) = reply_bytes {
                        writer.write_all(&bytes).await?;
                        writer.flush().await?;
                    }
                    if close_conn {
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    async fn handle_stream_frame<R: AsyncBufRead + Unpin>(
        &mut self,
        frame: &[u8],
        reader: &mut R,
    ) -> (Option<Vec<u8>>, bool) {
        if frame.len() > MAX_MESSAGE {
            return (
                Some(encode_jsonrpc_error(
                    -32600,
                    "Message exceeds maximum size limit.",
                    Value::Null,
                )),
                false,
            );
        }
        let message = match parse_strict_json_bytes(frame, MCP_JSON_MAX_DEPTH) {
            Ok(v) => v,
            Err(_) => {
                return (
                    Some(encode_jsonrpc_error(-32700, "Parse error", Value::Null)),
                    false,
                );
            }
        };

        let identifier = message.get("id").cloned();
        let sideband_upload = match extract_connect_upload_meta(&message) {
            Ok(None) => None,
            Err(msg) => {
                // Invalid sideband upload metadata: cannot safely resync stream length.
                return (
                    Some(encode_jsonrpc_error(
                        -32602,
                        msg,
                        identifier.unwrap_or(Value::Null),
                    )),
                    true,
                );
            }
            Ok(Some((size, expected_sha256))) => {
                let mut upload_bytes = vec![0u8; size];
                match tokio::time::timeout(
                    Duration::from_secs(CLIENT_TIMEOUT),
                    reader.read_exact(&mut upload_bytes),
                )
                .await
                {
                    Ok(Ok(_)) => {}
                    Ok(Err(_)) | Err(_) => {
                        let reply = identifier.map(|id| {
                            let res = tool_result(
                                "Connection closed or timed out before receiving declared upload payload.",
                                true,
                            );
                            encode_jsonrpc_result(id, res)
                        });
                        return (reply, true);
                    }
                }
                if sha256_hex_bytes(&upload_bytes) != expected_sha256 {
                    let reply = identifier.map(|id| {
                        let res = tool_result(
                            "Invalid Keeper tool or arguments. Upload payload checksum mismatch.",
                            true,
                        );
                        encode_jsonrpc_result(id, res)
                    });
                    return (reply, false);
                }
                Some(upload_bytes)
            }
        };

        let Some(response) = self
            .dispatch_message_with_upload(message, sideband_upload)
            .await
        else {
            return (None, false);
        };
        let encoded = match encode_ndjson_frame(&response, MAX_MESSAGE) {
            Ok(bytes) => bytes,
            Err(_) => encode_jsonrpc_error(
                -32603,
                "Response exceeds maximum size limit.",
                response.get("id").cloned().unwrap_or(Value::Null),
            ),
        };
        (Some(encoded), false)
    }

    /// Parses and dispatches one raw UTF-8 JSON-RPC frame, returning encoded ASCII NDJSON bytes
    /// when a response is required (or `None` for notifications).
    pub async fn dispatch_frame(&mut self, frame: &[u8]) -> Option<Vec<u8>> {
        if frame.len() > MAX_MESSAGE {
            return Some(encode_jsonrpc_error(
                -32600,
                "Message exceeds maximum size limit.",
                Value::Null,
            ));
        }
        let message = match parse_strict_json_bytes(frame, MCP_JSON_MAX_DEPTH) {
            Ok(v) => v,
            Err(_) => return Some(encode_jsonrpc_error(-32700, "Parse error", Value::Null)),
        };

        let response = self.dispatch_message_with_upload(message, None).await?;
        match encode_ndjson_frame(&response, MAX_MESSAGE) {
            Ok(bytes) => Some(bytes),
            Err(_) => Some(encode_jsonrpc_error(
                -32603,
                "Response exceeds maximum size limit.",
                response.get("id").cloned().unwrap_or(Value::Null),
            )),
        }
    }

    /// Dispatches a parsed JSON-RPC 2.0 message, returning `None` for notifications.
    pub async fn dispatch_message(&mut self, message: Value) -> Option<Value> {
        self.dispatch_message_with_upload(message, None).await
    }

    async fn dispatch_message_with_upload(
        &mut self,
        message: Value,
        sideband_upload: Option<Vec<u8>>,
    ) -> Option<Value> {
        let Some(obj) = message.as_object() else {
            return Some(jsonrpc_error_value(-32600, "Invalid request", Value::Null));
        };
        if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return Some(jsonrpc_error_value(-32600, "Invalid request", Value::Null));
        }

        let method = obj.get("method").and_then(Value::as_str);

        if matches!(
            &self.mode,
            RunnerMode::ProjectProfiles {
                connection_profiles: true,
                ..
            }
        ) {
            if method == Some("keeper/profile") && !obj.contains_key("id") && !self.initialized {
                if let Some(name) = obj
                    .get("params")
                    .and_then(Value::as_object)
                    .and_then(|p| p.get("name"))
                    .and_then(Value::as_str)
                {
                    if profile_regex().is_match(name) {
                        if let RunnerMode::ProjectProfiles { profiles_root, .. } = &self.mode {
                            let digest = sha256_hex_str(&format!("connection:{name}"));
                            self.named_profile = Some(profiles_root.join(digest));
                        }
                    }
                }
                return None;
            }
            if matches!(method, Some("initialize" | "tools/call")) {
                self.initialized = true;
            }
        }

        let Some(identifier) = obj.get("id").cloned() else {
            // All other notifications produce no reply.
            return None;
        };

        let params = match obj.get("params") {
            None => Value::Object(Map::new()),
            Some(v) if v.is_object() => v.clone(),
            Some(_) => return Some(jsonrpc_error_value(-32602, "Invalid params", identifier)),
        };

        let result = match method {
            Some("initialize") => {
                let requested = params
                    .get("protocolVersion")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let negotiated = if MCP_PROTOCOLS.contains(&requested) {
                    requested
                } else {
                    MCP_PROTOCOLS[0]
                };
                json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": {},
                        "resources": {}
                    },
                    "serverInfo": {"name": "Keeper", "version": "1"},
                    "instructions": SERVER_INSTRUCTIONS
                })
            }
            Some("ping") => json!({}),
            Some("tools/list") => json!({"tools": all_tools()}),
            Some("tools/call") => self.call_tool_with_upload(&params, sideband_upload).await,
            Some("resources/list") => json!({
                "resources": [{
                    "uri": SKILL_MD_URI,
                    "name": SKILL_MD_NAME,
                    "description": "Complete Keeper for Windows agent guide, MCP tool schemas, Windows AppContainer command rules, and PowerShell CLI fallback.",
                    "mimeType": "text/markdown"
                }]
            }),
            Some("resources/templates/list") => json!({"resourceTemplates": []}),
            Some("resources/read") => {
                let Some(uri) = params.get("uri").and_then(Value::as_str) else {
                    return Some(jsonrpc_error_value(
                        -32602,
                        "Invalid params: uri must be a string.",
                        identifier,
                    ));
                };
                if uri != SKILL_MD_URI {
                    return Some(jsonrpc_error_value(
                        -32002,
                        "Resource not found.",
                        identifier,
                    ));
                }
                json!({
                    "contents": [{
                        "uri": SKILL_MD_URI,
                        "mimeType": "text/markdown",
                        "text": SKILL_MD_CONTENT
                    }]
                })
            }
            _ => return Some(jsonrpc_error_value(-32601, "Method not found", identifier)),
        };

        Some(json!({
            "jsonrpc": "2.0",
            "result": result,
            "id": identifier
        }))
    }

    /// Executes an MCP `tools/call` request with exact 4-level profile resolution and
    /// schema/argument validation.
    pub async fn call_tool(&self, params: &Value) -> Value {
        self.call_tool_with_upload(params, None).await
    }

    /// Executes an MCP `tools/call` request with an optional raw binary upload streamed
    /// over the connect pipe (`_connect_upload`).
    pub async fn call_tool_with_upload(
        &self,
        params: &Value,
        sideband_upload: Option<Vec<u8>>,
    ) -> Value {
        let Some(params_obj) = params.as_object() else {
            return tool_result("Invalid Keeper tool or arguments.", true);
        };
        let arguments = match params_obj.get("arguments") {
            None => Value::Object(Map::new()),
            Some(v) => v.clone(),
        };

        let (profile_dir, resolved_chat_id) = match self.resolve_profile(params_obj, &arguments) {
            Ok(resolved) => resolved,
            Err(err_result) => return err_result,
        };

        let Some(tool_name) = params_obj.get("name").and_then(Value::as_str) else {
            return tool_result("Invalid Keeper tool or arguments.", true);
        };

        let mut context = build_broker_context(
            &self.attribution,
            resolved_chat_id.as_deref(),
            arguments.as_object(),
        );

        let built = match build_invocation(tool_name, &arguments, &mut context, sideband_upload) {
            Ok(inv) => inv,
            Err(msg) => {
                let clean = sanitize_validation_error(&msg);
                if !clean.is_empty() {
                    return tool_result(
                        &format!("Invalid Keeper tool or arguments. {clean}"),
                        true,
                    );
                }
                return tool_result("Invalid Keeper tool or arguments.", true);
            }
        };

        let mut payload = built.payload;
        if !context.is_empty() {
            if let Some(obj) = payload.as_object_mut() {
                obj.insert("context".to_owned(), Value::Object(context));
            }
        }

        if built.requires_token {
            match load_or_create_token(&profile_dir, built.create_token) {
                Ok(token) => {
                    if let Some(obj) = payload.as_object_mut() {
                        obj.insert("token".to_owned(), Value::String(token));
                    }
                }
                Err(TokenError::Uninitialized) => {
                    if tool_name == "access_status" {
                        let details = arguments
                            .get("details")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        let mut status_obj = Map::new();
                        status_obj.insert(
                            "status".to_owned(),
                            Value::String("uninitialized".to_owned()),
                        );
                        if details {
                            status_obj.insert(
                                "identity".to_owned(),
                                self.attribution
                                    .identity
                                    .clone()
                                    .map(Value::String)
                                    .unwrap_or(Value::Null),
                            );
                            status_obj.insert(
                                "project".to_owned(),
                                self.attribution
                                    .project
                                    .clone()
                                    .map(Value::String)
                                    .unwrap_or(Value::Null),
                            );
                            status_obj.insert(
                                "model".to_owned(),
                                self.attribution
                                    .model
                                    .clone()
                                    .map(Value::String)
                                    .unwrap_or(Value::Null),
                            );
                            status_obj.insert(
                                "chat".to_owned(),
                                self.attribution
                                    .chat
                                    .clone()
                                    .map(Value::String)
                                    .unwrap_or(Value::Null),
                            );
                            status_obj.insert(
                                "chat_id".to_owned(),
                                self.attribution
                                    .effective_chat_id(resolved_chat_id.as_deref())
                                    .map(|s| Value::String(s.to_owned()))
                                    .unwrap_or(Value::Null),
                            );
                            status_obj.insert("scope".to_owned(), Value::Array(Vec::new()));
                            status_obj
                                .insert("requested_items".to_owned(), Value::Array(Vec::new()));
                            status_obj.insert("pending_change".to_owned(), Value::Null);
                        }
                        return encode_json_tool_result(&Value::Object(status_obj), false);
                    }
                    return tool_result(UNINITIALIZED_PROFILE_MSG, true);
                }
                Err(TokenError::UnsafeStorage) => {
                    return tool_result(ErrorCode::TokenStorage.default_message(), true);
                }
            }
        }

        let result = match built.wait_spec {
            Some(wait_spec) => self.run_wait_loop(payload, wait_spec).await,
            None => {
                self.broker
                    .call(payload, built.upload.as_deref(), built.timeout)
                    .await
            }
        };

        match result {
            Ok(mut reply) => {
                if tool_name == "console_view" && arguments.get("image") == Some(&Value::Bool(true))
                {
                    let Some(obj) = reply.as_object_mut() else {
                        return tool_result(ErrorCode::InvalidResponse.default_message(), true);
                    };
                    let Some(png_val) = obj.remove("png_base64") else {
                        return tool_result(ErrorCode::InvalidResponse.default_message(), true);
                    };
                    let Some(png_b64) = png_val.as_str() else {
                        return tool_result(ErrorCode::InvalidResponse.default_message(), true);
                    };
                    let Ok(decoded_png) = B64_STANDARD.decode(png_b64) else {
                        return tool_result(ErrorCode::InvalidResponse.default_message(), true);
                    };
                    if !decoded_png.starts_with(b"\x89PNG\r\n\x1a\n") || decoded_png.len() > 700_000
                    {
                        return tool_result(ErrorCode::InvalidResponse.default_message(), true);
                    }
                    let mut content = encode_json_tool_result(&reply, false);
                    if let Some(arr) = content.get_mut("content").and_then(Value::as_array_mut) {
                        arr.push(json!({
                            "type": "image",
                            "data": png_b64,
                            "mimeType": "image/png"
                        }));
                    }
                    return content;
                }
                let is_outcome_error = reply
                    .get("outcome")
                    .and_then(Value::as_str)
                    .is_some_and(|o| matches!(o, "failed" | "uncertain"));
                encode_json_tool_result(&reply, is_outcome_error)
            }
            Err(err) => {
                let mut text = err.message();
                if text.chars().count() > 400 {
                    text = text.chars().take(400).collect();
                }
                tool_result(&text, true)
            }
        }
    }

    fn resolve_profile(
        &self,
        params_obj: &Map<String, Value>,
        arguments: &Value,
    ) -> Result<(PathBuf, Option<String>), Value> {
        let profile_dir = match &self.mode {
            RunnerMode::FixedProfile { profile_dir } => {
                return Ok((profile_dir.clone(), self.attribution.chat_id.clone()));
            }
            RunnerMode::ProjectProfiles {
                profiles_root,
                connection_profiles,
            } => {
                let mut chat_id_val: Option<&Value> = None;
                if let Some(meta) = params_obj.get("_meta").and_then(Value::as_object) {
                    for key in CHAT_META_KEYS {
                        if let Some(val) = meta.get(key) {
                            chat_id_val = Some(val);
                            break;
                        }
                    }
                }

                let requested_profile = match arguments.as_object().and_then(|a| a.get("profile")) {
                    None => None,
                    Some(Value::String(s)) if profile_regex().is_match(s) => Some(s.as_str()),
                    Some(_) => return Err(tool_result("Invalid Keeper tool or arguments.", true)),
                };

                let mut resolved_chat_id: Option<String> = None;
                let mut ephemeral = false;
                let target_dir: PathBuf;

                if let Some(raw_chat) = chat_id_val {
                    // Level 1: _meta threadId / conversationId / sessionId / chatId
                    let Some(chat_str) = raw_chat.as_str().filter(|s| chat_id_regex().is_match(s))
                    else {
                        return Err(tool_result(
                            "Keeper needs a valid client thread or conversation ID on this project connection.",
                            true,
                        ));
                    };
                    target_dir = profiles_root.join(sha256_hex_str(chat_str));
                    resolved_chat_id = Some(chat_str.to_owned());
                } else if *connection_profiles {
                    if let Some(prof) = requested_profile {
                        // Level 2: connection mode + arguments.profile
                        target_dir = profiles_root.join(sha256_hex_str(&format!("task:{prof}")));
                        resolved_chat_id = Some(prof.to_owned());
                    } else if let Some(named) = &self.named_profile {
                        // Level 3: connection mode + keeper/profile notification
                        target_dir = named.clone();
                    } else if let Some(temp) = &self.ephemeral_dir {
                        // Level 4: ephemeral connection temp directory
                        target_dir = temp.path().to_path_buf();
                        ephemeral = true;
                    } else {
                        return Err(tool_result(
                            "Keeper runner profile is unavailable or unsafe.",
                            true,
                        ));
                    }
                } else {
                    return Err(tool_result(
                        "Keeper needs the client thread or conversation ID on this project connection.",
                        true,
                    ));
                }

                let Some(tool_name) = params_obj.get("name").and_then(Value::as_str) else {
                    return Err(tool_result("Invalid Keeper tool or arguments.", true));
                };
                if !is_known_tool(tool_name) {
                    return Err(tool_result("Invalid Keeper tool or arguments.", true));
                }

                let has_registration = arguments
                    .as_object()
                    .is_some_and(|a| a.contains_key("registration"));
                if ephemeral
                    && (tool_name == "request_access"
                        || (tool_name == "workflow_request" && has_registration))
                {
                    return Err(tool_result(
                        "Pass a persistent profile parameter (or connect with keeper-connect --profile NAME) before requesting access on a shared MCP connection.",
                        true,
                    ));
                }

                if ensure_private_directory(&target_dir).is_err() {
                    return Err(tool_result(
                        "Keeper runner profile is unavailable or unsafe.",
                        true,
                    ));
                }
                (target_dir, resolved_chat_id)
            }
        };

        Ok(profile_dir)
    }

    async fn run_wait_loop(
        &self,
        payload: Value,
        wait_spec: WaitSpec,
    ) -> Result<Value, ProtocolError> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(wait_spec.timeout_secs);
        let mut delay = self.backoff.initial;
        let mut last: Option<Value> = None;

        while tokio::time::Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match self.broker.call(payload.clone(), None, remaining).await {
                Err(err) if err.error == ErrorCode::WaitElapsed => break,
                Err(err) if err.error == ErrorCode::Busy => {}
                Err(err) => return Err(err),
                Ok(result) => {
                    let Some(obj) = result.as_object() else {
                        return Err(ProtocolError::new(ErrorCode::InvalidResponse, None));
                    };
                    last = Some(result.clone());
                    if obj.get("outcome").and_then(Value::as_str) == Some("failed") {
                        let mut out = obj.clone();
                        out.insert("wait".to_owned(), Value::String("failed".to_owned()));
                        return Ok(Value::Object(out));
                    }
                    match &wait_spec.kind {
                        WaitKind::Console => {
                            let Some(changed) = obj.get("changed").and_then(Value::as_bool) else {
                                return Err(ProtocolError::new(ErrorCode::InvalidResponse, None));
                            };
                            if changed {
                                let mut out = obj.clone();
                                out.insert("wait".to_owned(), Value::String("changed".to_owned()));
                                return Ok(Value::Object(out));
                            }
                        }
                        WaitKind::Guest { until, equals } => {
                            let Some(rows) = obj.get("data").and_then(Value::as_array) else {
                                return Err(ProtocolError::new(ErrorCode::InvalidResponse, None));
                            };
                            let matched = rows.iter().any(|row| {
                                row.as_object()
                                    .and_then(|m| m.get(until))
                                    .is_some_and(|val| json_scalar_strict_eq(val, equals))
                            });
                            if matched {
                                let mut out = obj.clone();
                                out.insert("wait".to_owned(), Value::String("matched".to_owned()));
                                return Ok(Value::Object(out));
                            }
                        }
                    }
                }
            }
            let remaining_after = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining_after.is_zero() {
                break;
            }
            tokio::time::sleep(delay.min(remaining_after)).await;
            delay = (delay * 2).min(self.backoff.max);
        }

        let Some(last_val) = last else {
            return Err(ProtocolError::new(ErrorCode::WaitElapsed, None));
        };
        let mut out = last_val.as_object().cloned().unwrap_or_default();
        out.remove("data");
        out.insert("wait".to_owned(), Value::String("timed_out".to_owned()));
        Ok(Value::Object(out))
    }
}

/// Builds an MCP `CallToolResult` object (`{"content": [{"type": "text", "text": ...}], "isError": ...}`).
pub fn tool_result(message: &str, error: bool) -> Value {
    json!({
        "content": [{"type": "text", "text": message}],
        "isError": error
    })
}

fn encode_json_tool_result(value: &Value, error: bool) -> Value {
    match encode_ndjson_frame(value, MAX_MESSAGE) {
        Ok(bytes) => {
            let trimmed = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
            let text = std::str::from_utf8(trimmed).unwrap_or("{}");
            tool_result(text, error)
        }
        Err(_) => tool_result("Response exceeds maximum size limit.", true),
    }
}

fn jsonrpc_error_value(code: i64, message: &str, id: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "error": {"code": code, "message": message},
        "id": id
    })
}

fn encode_jsonrpc_error(code: i64, message: &str, id: Value) -> Vec<u8> {
    let val = jsonrpc_error_value(code, message, id);
    encode_ndjson_frame(&val, MAX_MESSAGE)
        .unwrap_or_else(|_| b"{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32603,\"message\":\"Internal error\"},\"id\":null}\n".to_vec())
}

fn encode_jsonrpc_result(id: Value, result: Value) -> Vec<u8> {
    let val = json!({
        "jsonrpc": "2.0",
        "result": result,
        "id": id
    });
    encode_ndjson_frame(&val, MAX_MESSAGE).unwrap_or_else(|_| {
        encode_jsonrpc_error(-32603, "Response exceeds maximum size limit.", Value::Null)
    })
}

fn extract_connect_upload_meta(message: &Value) -> Result<Option<(usize, String)>, &'static str> {
    let Some(obj) = message.as_object() else {
        return Ok(None);
    };
    if obj.get("method").and_then(Value::as_str) != Some("tools/call") {
        return Ok(None);
    }
    let Some(params) = obj.get("params").and_then(Value::as_object) else {
        return Ok(None);
    };
    if params.get("name").and_then(Value::as_str) != Some("use_password") {
        return Ok(None);
    }
    let Some(args) = params.get("arguments").and_then(Value::as_object) else {
        return Ok(None);
    };
    let Some(meta_val) = args.get("_connect_upload") else {
        return Ok(None);
    };
    let Some(meta) = meta_val.as_object() else {
        return Err("Invalid _connect_upload metadata.");
    };
    if meta.len() != 2 || !meta.contains_key("size") || !meta.contains_key("sha256") {
        return Err("Invalid _connect_upload metadata.");
    }
    let Some(size_u64) = meta.get("size").and_then(Value::as_u64) else {
        return Err("Invalid _connect_upload size.");
    };
    if size_u64 == 0 || size_u64 as usize > HTTPS_UPLOAD_LIMIT {
        return Err("Upload payload exceeds the 100 MiB limit.");
    }
    let Some(sha256) = meta.get("sha256").and_then(Value::as_str) else {
        return Err("Invalid _connect_upload checksum.");
    };
    if sha256.len() != 64
        || !sha256
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err("Invalid _connect_upload checksum.");
    }
    Ok(Some((size_u64 as usize, sha256.to_owned())))
}

enum FrameRead {
    Eof,
    TooLarge,
    Line(Vec<u8>),
}

async fn read_mcp_frame<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_len: usize,
) -> std::io::Result<FrameRead> {
    let mut line = Vec::new();
    let mut oversized = false;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if line.is_empty() && !oversized {
                return Ok(FrameRead::Eof);
            }
            return Ok(if oversized {
                FrameRead::TooLarge
            } else {
                FrameRead::Line(line)
            });
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if oversized || line.len().saturating_add(take) > max_len {
                reader.consume(take);
                return Ok(FrameRead::TooLarge);
            }
            line.extend_from_slice(&available[..take]);
            reader.consume(take);
            return Ok(FrameRead::Line(line));
        }
        let len = available.len();
        if !oversized {
            if line.len().saturating_add(len) > max_len {
                oversized = true;
                line.clear();
            } else {
                line.extend_from_slice(available);
            }
        }
        reader.consume(len);
    }
}

fn sha256_hex_str(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

fn sha256_hex_bytes(input: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input);
    hex::encode(hasher.finalize())
}

fn build_broker_context(
    attribution: &RunnerAttribution,
    resolved_chat_id: Option<&str>,
    arguments: Option<&Map<String, Value>>,
) -> Map<String, Value> {
    let mut context = Map::new();
    let sanitize = |raw: &str, max_chars: usize| -> String {
        let filtered: String = raw
            .chars()
            .take(640)
            .filter(|&c| is_printable_char(c))
            .collect();
        filtered.trim().chars().take(max_chars).collect()
    };
    if let Some(m) = attribution.model.as_deref() {
        let cleaned = sanitize(m, 160);
        if !cleaned.is_empty() {
            context.insert("model".to_owned(), Value::String(cleaned));
        }
    }
    if let Some(c) = attribution.chat.as_deref() {
        let cleaned = sanitize(c, 160);
        if !cleaned.is_empty() {
            context.insert("chat".to_owned(), Value::String(cleaned));
        }
    }
    if let Some(cid) = attribution.effective_chat_id(resolved_chat_id) {
        let cleaned = sanitize(cid, 160);
        if !cleaned.is_empty() {
            context.insert("chat_id".to_owned(), Value::String(cleaned));
        }
    }
    if let Some(Value::String(note)) = arguments.and_then(|a| a.get("note")) {
        let cleaned = sanitize(note, 180);
        if !cleaned.is_empty() {
            context.insert("note".to_owned(), Value::String(cleaned));
        }
    }
    context
}

enum WaitKind {
    Console,
    Guest { until: String, equals: Value },
}

struct WaitSpec {
    timeout_secs: u64,
    kind: WaitKind,
}

struct BuiltInvocation {
    payload: Value,
    upload: Option<Vec<u8>>,
    timeout: Duration,
    requires_token: bool,
    create_token: bool,
    wait_spec: Option<WaitSpec>,
}

fn sanitize_validation_error(msg: &str) -> String {
    let mut out = String::new();
    let mut last_was_space = true;
    for ch in msg.chars() {
        let mapped = match ch {
            '\u{2018}' | '\u{2019}' => '\'',
            '\u{201c}' | '\u{201d}' => '"',
            '\u{2013}' | '\u{2014}' => '-',
            '\n' | '\r' | '\t' => ' ',
            other => other,
        };
        if mapped == ' ' {
            if !last_was_space {
                out.push(' ');
                last_was_space = true;
            }
        } else if is_printable_char(mapped) {
            out.push(mapped);
            last_was_space = false;
        }
    }
    let trimmed = out.trim();
    if trimmed.chars().count() > MAX_VALIDATION_ERROR_CHARS {
        let mut truncated: String = trimmed
            .chars()
            .take(MAX_VALIDATION_ERROR_CHARS - 3)
            .collect();
        truncated.push_str("...");
        truncated
    } else {
        trimmed.to_owned()
    }
}

fn find_unexpected_keys(obj: &Map<String, Value>, allowed: &[&str]) -> Vec<String> {
    let mut unexpected: Vec<String> = obj
        .keys()
        .filter(|k| !allowed.contains(&k.as_str()))
        .cloned()
        .collect();
    unexpected.sort_unstable();
    unexpected
}

fn build_invocation(
    name: &str,
    arguments: &Value,
    _context: &mut Map<String, Value>,
    sideband_upload: Option<Vec<u8>>,
) -> Result<BuiltInvocation, String> {
    if !is_known_tool(name) {
        return Err(format!("Unknown Keeper tool '{name}'."));
    }
    let Some(args) = arguments.as_object() else {
        return Err("Tool arguments must be a JSON object.".to_owned());
    };
    let definition =
        tool_definition_ref(name).ok_or_else(|| format!("Unknown Keeper tool '{name}'."))?;
    let schema = definition
        .get("inputSchema")
        .and_then(Value::as_object)
        .ok_or_else(|| format!("Unknown Keeper tool '{name}'."))?;
    let schema_props = schema
        .get("properties")
        .and_then(Value::as_object)
        .ok_or_else(|| format!("Unknown Keeper tool '{name}'."))?;
    let required: BTreeSet<&str> = schema
        .get("required")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();

    if matches!(name, "use_password" | "ssh_upload") && args.contains_key("input_path") {
        return Err(
            "input_path requires connecting through keeper-connect; pass input_base64 when calling keeper-runner directly."
                .to_owned(),
        );
    }

    let missing: Vec<&str> = required
        .iter()
        .copied()
        .filter(|k| !args.contains_key(*k))
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "Missing required arguments: {}.",
            missing.join(", ")
        ));
    }
    let mut unexpected: Vec<&str> = args
        .keys()
        .map(String::as_str)
        .filter(|k| {
            !schema_props.contains_key(*k) && !(name == "use_password" && *k == "_connect_upload")
        })
        .collect();
    if !unexpected.is_empty() {
        unexpected.sort_unstable();
        return Err(format!(
            "Unexpected tool argument(s) for {name}: {}.",
            unexpected.join(", ")
        ));
    }

    if let Some(note_val) = args.get("note") {
        let Some(note) = note_val.as_str() else {
            return Err("note must be a printable string of 1 to 180 characters.".to_owned());
        };
        if note.trim().is_empty() || note.chars().count() > 180 || !is_printable_text(note) {
            return Err("note must be a printable string of 1 to 180 characters.".to_owned());
        }
    }

    if let Some(prof_val) = args.get("profile") {
        let Some(prof) = prof_val.as_str() else {
            return Err(
                "profile must be 1 to 64 letters, numbers, underscores, or hyphens.".to_owned(),
            );
        };
        if !profile_regex().is_match(prof) {
            return Err(
                "profile must be 1 to 64 letters, numbers, underscores, or hyphens.".to_owned(),
            );
        }
    }

    let mut payload = Map::new();
    payload.insert("version".to_owned(), Value::Number(PROTOCOL_VERSION.into()));
    let wire_op = match name {
        "provision_account" => "use_password",
        "guest_wait" => "guest_status",
        "console_wait" => "console_view",
        other => other,
    };
    payload.insert("operation".to_owned(), Value::String(wire_op.to_owned()));

    let mut upload: Option<Vec<u8>> = None;
    let mut create_token = false;
    let mut wait_spec: Option<WaitSpec> = None;
    let mut timeout = Duration::from_secs(CLIENT_TIMEOUT);

    match name {
        "discover" => {
            if let Some(v) = args.get("vault") {
                payload.insert(
                    "vault".to_owned(),
                    Value::String(parse_uuid_arg(v, "vault")?),
                );
            }
            if let Some(s) = args.get("summary") {
                let b = s
                    .as_bool()
                    .ok_or_else(|| "summary must be a boolean.".to_owned())?;
                if b {
                    payload.insert("summary".to_owned(), Value::Bool(true));
                }
            }
            if let Some(q) = args.get("query") {
                let qs = q.as_str().ok_or_else(|| {
                    "query must be a non-empty printable string of at most 128 characters."
                        .to_owned()
                })?;
                if qs.trim().is_empty() || qs.chars().count() > 128 || !is_printable_text(qs) {
                    return Err(
                        "query must be a non-empty printable string of at most 128 characters."
                            .to_owned(),
                    );
                }
                payload.insert("query".to_owned(), Value::String(qs.to_owned()));
            }
        }
        "access_status" => {
            if let Some(d) = args.get("details") {
                let b = d
                    .as_bool()
                    .ok_or_else(|| "details must be a boolean.".to_owned())?;
                if b {
                    payload.insert("details".to_owned(), Value::Bool(true));
                }
            }
        }
        "request_access" => {
            let req = args
                .get("request")
                .and_then(Value::as_object)
                .ok_or_else(|| "request must be a JSON object.".to_owned())?;
            validate_enrollment_keys(req)?;
            if let Some(mode_val) = req.get("mode") {
                let mode = mode_val
                    .as_str()
                    .ok_or_else(|| "mode must be 'replace' or 'add'.".to_owned())?;
                if mode != "replace" && mode != "add" {
                    return Err("mode must be 'replace' or 'add'.".to_owned());
                }
                if mode == "add" && !req.contains_key("change_id") {
                    return Err("mode 'add' requires change_id.".to_owned());
                }
            }
            if !req.contains_key("change_id") {
                let id_ok = req.get("identity").and_then(Value::as_str).is_some();
                let proj_ok = req.get("project").and_then(Value::as_str).is_some();
                if !id_ok || !proj_ok {
                    return Err(
                        "request must include identity and project strings when creating a new token."
                            .to_owned(),
                    );
                }
                create_token = true;
            }
            payload.insert("request".to_owned(), Value::Object(req.clone()));
        }
        "extend_access" => {
            if let Some(d) = args.get("days") {
                let days = parse_strict_i64(
                    d,
                    1,
                    i64::from(MAX_TOKEN_LIFESPAN_DAYS),
                    &format!("days must be an integer between 1 and {MAX_TOKEN_LIFESPAN_DAYS}."),
                )?;
                payload.insert("days".to_owned(), Value::Number(days.into()));
            }
            if let Some(ext) = args.get("extension_id") {
                payload.insert(
                    "extension_id".to_owned(),
                    Value::String(parse_uuid_arg(ext, "extension_id")?),
                );
            }
        }
        "release_entry" => {
            payload.insert(
                "vault".to_owned(),
                Value::String(parse_uuid_arg(&args["vault"], "vault")?),
            );
            payload.insert(
                "entry".to_owned(),
                Value::String(parse_uuid_arg(&args["entry"], "entry")?),
            );
        }
        "request_edit" => {
            let req = validate_edit_request_json(&args["request"])?;
            payload.insert("request".to_owned(), req);
        }
        "edit_status" => {
            payload.insert(
                "id".to_owned(),
                Value::String(parse_uuid_arg(&args["id"], "id")?),
            );
        }
        "write_status" | "guest_status" | "guest_release" => {
            payload.insert(
                "receipt".to_owned(),
                Value::String(parse_uuid_arg(&args["receipt"], "receipt")?),
            );
        }
        "guest_run" => {
            payload.insert(
                "vault".to_owned(),
                Value::String(parse_uuid_arg(&args["vault"], "vault")?),
            );
            payload.insert(
                "entry".to_owned(),
                Value::String(parse_uuid_arg(&args["entry"], "entry")?),
            );
            payload.insert(
                "receipt".to_owned(),
                Value::String(parse_uuid_arg(&args["receipt"], "receipt")?),
            );
            let wf = &args["workflow"];
            if !wf.is_object() {
                return Err("guest_run requires a workflow JSON object.".to_owned());
            }
            let wf_desc: GuestWorkflowDescriptor = serde_json::from_value(wf.clone())
                .map_err(|e| format!("Invalid guest_run workflow: {e}"))?;
            let normalized_wf = wf_desc
                .validate()
                .map_err(|e| format!("Invalid guest_run workflow: {e}"))?;
            let cmd = args["guest_command"]
                .as_str()
                .ok_or_else(|| "guest_command must be a non-empty ASCII string.".to_owned())?;
            validate_guest_command(cmd, normalized_wf.body_type)?;
            let wf_val = serde_json::to_value(&normalized_wf)
                .map_err(|e| format!("Failed to encode guest_run workflow: {e}"))?;
            payload.insert("workflow".to_owned(), wf_val);
            payload.insert("command".to_owned(), Value::String(cmd.to_owned()));
            if let Some(m) = args.get("reuse_minutes") {
                let mins = parse_strict_i64(
                    m,
                    1,
                    MAX_GUEST_REUSE_MINUTES as i64,
                    &format!(
                        "reuse_minutes must be an integer between 1 and {MAX_GUEST_REUSE_MINUTES}."
                    ),
                )?;
                payload.insert("reuse_minutes".to_owned(), Value::Number(mins.into()));
            }
        }
        "guest_wait" => {
            payload.insert(
                "receipt".to_owned(),
                Value::String(parse_uuid_arg(&args["receipt"], "receipt")?),
            );
            let until = args["until"]
                .as_str()
                .ok_or_else(|| "until must be a valid status field name.".to_owned())?;
            if !until_field_regex().is_match(until)
                || until.starts_with('.')
                || until.ends_with('.')
                || until.contains("..")
            {
                return Err("until must be a valid status field name.".to_owned());
            }
            let equals = &args["equals"];
            if !is_json_scalar_or_null(equals) {
                return Err("equals must be a JSON scalar or null.".to_owned());
            }
            let wait_secs = match args.get("timeout") {
                None => 30,
                Some(t) => parse_strict_i64(
                    t,
                    1,
                    MAX_WAIT_SECONDS as i64,
                    &format!("timeout must be an integer between 1 and {MAX_WAIT_SECONDS}."),
                )? as u64,
            };
            wait_spec = Some(WaitSpec {
                timeout_secs: wait_secs,
                kind: WaitKind::Guest {
                    until: until.to_owned(),
                    equals: equals.clone(),
                },
            });
        }
        "console_open" => {
            payload.insert(
                "vault".to_owned(),
                Value::String(parse_uuid_arg(&args["vault"], "vault")?),
            );
            payload.insert(
                "entry".to_owned(),
                Value::String(parse_uuid_arg(&args["entry"], "entry")?),
            );
            let desc: ConsoleOpenDescriptor = serde_json::from_value(args["request"].clone())
                .map_err(|e| format!("Invalid console_open request descriptor: {e}"))?;
            let normalized = desc
                .validate()
                .map_err(|e| format!("Invalid console_open request descriptor: {e}"))?;
            let req_val = serde_json::to_value(&normalized)
                .map_err(|e| format!("Failed to encode console_open request descriptor: {e}"))?;
            payload.insert("request".to_owned(), req_val);
            if let Some(m) = args.get("reuse_minutes") {
                let mins = parse_strict_i64(
                    m,
                    1,
                    MAX_CONSOLE_REUSE_MINUTES as i64,
                    &format!("reuse_minutes must be an integer between 1 and {MAX_CONSOLE_REUSE_MINUTES}."),
                )?;
                payload.insert("reuse_minutes".to_owned(), Value::Number(mins.into()));
            }
        }
        "console_view" => {
            payload.insert(
                "console".to_owned(),
                Value::String(parse_uuid_arg(&args["console"], "console")?),
            );
            let image = match args.get("image") {
                None => false,
                Some(v) => v
                    .as_bool()
                    .ok_or_else(|| "image must be a boolean.".to_owned())?,
            };
            if !image {
                payload.insert("status_only".to_owned(), Value::Bool(true));
            }
        }
        "console_wait" => {
            payload.insert(
                "console".to_owned(),
                Value::String(parse_uuid_arg(&args["console"], "console")?),
            );
            payload.insert("status_only".to_owned(), Value::Bool(true));
            let wait_secs = match args.get("timeout") {
                None => 30,
                Some(t) => parse_strict_i64(
                    t,
                    1,
                    MAX_WAIT_SECONDS as i64,
                    &format!("timeout must be an integer between 1 and {MAX_WAIT_SECONDS}."),
                )? as u64,
            };
            wait_spec = Some(WaitSpec {
                timeout_secs: wait_secs,
                kind: WaitKind::Console,
            });
        }
        "console_input" => {
            payload.insert(
                "console".to_owned(),
                Value::String(parse_uuid_arg(&args["console"], "console")?),
            );
            let events = parse_and_validate_console_events(&args["events"])?;
            let encoded = serde_json::to_value(&events)
                .map_err(|e| format!("Failed to encode console_input events: {e}"))?;
            payload.insert("events".to_owned(), encoded);
        }
        "console_close" => {
            payload.insert(
                "console".to_owned(),
                Value::String(parse_uuid_arg(&args["console"], "console")?),
            );
        }
        "workflow_request" => {
            let req = validate_workflow_request_json(&args["request"])?;
            payload.insert("request".to_owned(), req);
            if let Some(reg_val) = args.get("registration") {
                let Some(reg_obj) = reg_val.as_object() else {
                    return Err("registration must contain only identity and project, and not duplicate request.registration.".to_owned());
                };
                if reg_obj.len() != 2
                    || !reg_obj.get("identity").is_some_and(Value::is_string)
                    || !reg_obj.get("project").is_some_and(Value::is_string)
                    || args["request"]
                        .as_object()
                        .is_some_and(|r| r.contains_key("registration"))
                {
                    return Err("registration must contain only identity and project, and not duplicate request.registration.".to_owned());
                }
                payload.insert("enrollment".to_owned(), Value::Object(reg_obj.clone()));
                create_token = true;
            }
        }
        "workflow_status" => {
            payload.insert(
                "workflow".to_owned(),
                Value::String(parse_uuid_arg(&args["workflow"], "workflow")?),
            );
        }
        "workflow_run" => {
            payload.insert(
                "workflow".to_owned(),
                Value::String(parse_uuid_arg(&args["workflow"], "workflow")?),
            );
            let step = args["step"]
                .as_str()
                .ok_or_else(|| "Invalid workflow step name.".to_owned())?;
            if !workflow_step_regex().is_match(step) {
                return Err("Invalid workflow step name.".to_owned());
            }
            payload.insert("step".to_owned(), Value::String(step.to_owned()));
        }
        "provision_account" => {
            let vault = parse_uuid_arg(&args["vault"], "vault")?;
            let entry = parse_uuid_arg(&args["entry"], "entry")?;
            let account = parse_uuid_arg(&args["account"], "account")?;
            let receipt = parse_uuid_arg(&args["receipt"], "receipt")?;
            if account == entry {
                return Err("account and entry must refer to separate entries.".to_owned());
            }
            let wf_usage = validate_usage_descriptor(&args["workflow"])?;
            let contract_input = json!({
                "vault": vault,
                "entry": entry,
                "account": account,
                "receipt": receipt,
                "workflow": serde_json::to_value(&wf_usage)
                    .map_err(|e| format!("Invalid provision_account workflow: {e}"))?,
                "body_type": args["body_type"],
                "fields": args["fields"],
            });
            let contract: ProvisionAccountPayload = serde_json::from_value(contract_input)
                .map_err(|e| format!("Invalid provision_account arguments: {e}"))?;
            contract
                .validate()
                .map_err(|e| format!("Invalid provision_account request: {e}"))?;

            payload.insert(
                "vault".to_owned(),
                Value::String(contract.vault.hyphenated().to_string()),
            );
            payload.insert(
                "entry".to_owned(),
                Value::String(contract.entry.hyphenated().to_string()),
            );
            payload.insert(
                "receipt".to_owned(),
                Value::String(contract.receipt.hyphenated().to_string()),
            );
            payload.insert(
                "provision".to_owned(),
                json!({
                    "entry": contract.account.hyphenated().to_string(),
                    "body_type": contract.body_type,
                    "fields": contract.fields,
                }),
            );
            payload.insert(
                "usage".to_owned(),
                serde_json::to_value(&contract.workflow)
                    .map_err(|e| format!("Invalid provision_account workflow: {e}"))?,
            );
        }
        "list_vaults" => {}
        "list_entries" => {
            if let Some(v) = args.get("vault") {
                payload.insert(
                    "vault".to_owned(),
                    Value::String(parse_uuid_arg(v, "vault")?),
                );
            }
            if let Some(fields_val) = args.get("fields") {
                let arr = fields_val.as_array().ok_or_else(|| {
                    format!(
                        "fields must be a list of allowed entry metadata fields ({}).",
                        ENTRY_FIELDS.join(", ")
                    )
                })?;
                if arr.len() > ENTRY_FIELDS.len() {
                    return Err(format!(
                        "fields must be a list of allowed entry metadata fields ({}).",
                        ENTRY_FIELDS.join(", ")
                    ));
                }
                let mut seen = BTreeSet::new();
                let mut deduped = Vec::with_capacity(arr.len());
                for item in arr {
                    let s = item.as_str().ok_or_else(|| {
                        format!(
                            "fields must be a list of allowed entry metadata fields ({}).",
                            ENTRY_FIELDS.join(", ")
                        )
                    })?;
                    if !ENTRY_FIELDS.contains(&s) {
                        return Err(format!(
                            "fields must be a list of allowed entry metadata fields ({}).",
                            ENTRY_FIELDS.join(", ")
                        ));
                    }
                    if seen.insert(s) {
                        deduped.push(Value::String(s.to_owned()));
                    }
                }
                payload.insert("fields".to_owned(), Value::Array(deduped));
            }
        }
        "use_password" => {
            let entry = parse_uuid_arg(&args["entry"], "entry")?;
            payload.insert("entry".to_owned(), Value::String(entry));
            if let Some(v) = args.get("vault") {
                payload.insert(
                    "vault".to_owned(),
                    Value::String(parse_uuid_arg(v, "vault")?),
                );
            }
            let has_action = args.contains_key("action");
            let has_usage = args.contains_key("usage");
            if has_action == has_usage {
                return Err("Provide either usage or action, not both.".to_owned());
            }

            let mut parsed_usage: Option<UsageDescriptor> = None;

            if has_usage {
                if args.contains_key("command") {
                    return Err(
                        "Pass command inside usage instead of as a top-level argument.".to_owned(),
                    );
                }
                let descriptor = validate_usage_descriptor(&args["usage"])?;
                let usage_val = serde_json::to_value(&descriptor)
                    .map_err(|_| "Invalid usage descriptor.".to_owned())?;
                payload.insert("usage".to_owned(), usage_val);
                parsed_usage = Some(descriptor);
            } else if let Some(action_val) = args.get("action") {
                let action = action_val.as_str().ok_or_else(|| {
                    "action must be a non-empty printable string of at most 160 characters."
                        .to_owned()
                })?;
                if action.is_empty() || action.chars().count() > 160 || !is_printable_text(action) {
                    return Err(
                        "action must be a non-empty printable string of at most 160 characters."
                            .to_owned(),
                    );
                }
                payload.insert("action".to_owned(), Value::String(action.to_owned()));
                if let Some(cmd_val) = args.get("command") {
                    let cmd_vec = parse_string_array(cmd_val, "Invalid command array.")?;
                    let validated =
                        validate_windows_command_path(&cmd_vec).map_err(|e| e.to_string())?;
                    payload.insert(
                        "command".to_owned(),
                        Value::Array(validated.into_iter().map(Value::String).collect()),
                    );
                }
            }

            if let Some(receipt_val) = args.get("receipt") {
                let is_https_write = matches!(
                    parsed_usage,
                    Some(UsageDescriptor::HttpsResults { ref request, .. })
                        if request.method.is_some_and(|m| m.is_write())
                );
                if !is_https_write {
                    return Err(
                        "receipt requires an https_results write (POST, PUT, PATCH, or DELETE)."
                            .to_owned(),
                    );
                }
                payload.insert(
                    "receipt".to_owned(),
                    Value::String(parse_uuid_arg(receipt_val, "receipt")?),
                );
            }

            let has_b64 = args.contains_key("input_base64");
            let has_connect_upload = args.contains_key("_connect_upload");
            if has_b64 && has_connect_upload {
                return Err("Pass only one of input_path or input_base64, not both.".to_owned());
            }

            if let Some(b64_val) = args.get("input_base64") {
                let allowed = parsed_usage
                    .as_ref()
                    .is_some_and(UsageDescriptor::allows_upload_payload);
                if !allowed {
                    return Err(
                        "input_base64 / input_path is only valid with networked_command or a write https / https_results usage (without json or form)."
                            .to_owned(),
                    );
                }
                let b64_str = b64_val
                    .as_str()
                    .ok_or_else(|| "input_base64 must be a base64 string.".to_owned())?;
                let decoded = B64_STANDARD
                    .decode(b64_str)
                    .map_err(|_| "input_base64 must be valid base64.".to_owned())?;
                if decoded.is_empty() || decoded.len() > UPLOAD_LIMIT {
                    return Err(
                        "Decoded input_base64 must be between 1 byte and 8 MiB (use input_path for up to 100 MiB on https/https_results)."
                            .to_owned(),
                    );
                }
                payload.insert(
                    "upload".to_owned(),
                    json!({
                        "size": decoded.len(),
                        "sha256": sha256_hex_bytes(&decoded)
                    }),
                );
                upload = Some(decoded);
            } else if let Some(meta_val) = args.get("_connect_upload") {
                let is_https_allowed = matches!(
                    parsed_usage,
                    Some(UsageDescriptor::Https { .. } | UsageDescriptor::HttpsResults { .. })
                ) && parsed_usage
                    .as_ref()
                    .is_some_and(UsageDescriptor::allows_upload_payload);
                if !is_https_allowed {
                    return Err(
                        "Large input_path (> 8 MiB) is only valid with a write https / https_results usage (without json or form)."
                            .to_owned(),
                    );
                }
                let Some(meta) = meta_val.as_object() else {
                    return Err("Invalid _connect_upload metadata.".to_owned());
                };
                let expected_size = meta
                    .get("size")
                    .and_then(Value::as_u64)
                    .ok_or_else(|| "Invalid _connect_upload size.".to_owned())?;
                let expected_sha = meta
                    .get("sha256")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "Invalid _connect_upload checksum.".to_owned())?;
                let data = sideband_upload.ok_or_else(|| {
                    "Missing binary upload stream for _connect_upload.".to_owned()
                })?;
                if data.is_empty()
                    || data.len() > HTTPS_UPLOAD_LIMIT
                    || data.len() as u64 != expected_size
                    || sha256_hex_bytes(&data) != expected_sha
                {
                    return Err("Upload payload size or checksum mismatch.".to_owned());
                }
                payload.insert(
                    "upload".to_owned(),
                    json!({
                        "size": data.len(),
                        "sha256": expected_sha
                    }),
                );
                upload = Some(data);
            }

            if parsed_usage
                .as_ref()
                .is_some_and(UsageDescriptor::requires_upload_payload)
                && upload.is_none()
            {
                return Err(
                    "raw_body and multipart uploads require input_path (up to 100 MiB) or input_base64 (up to 8 MiB)."
                        .to_owned(),
                );
            }
        }
        op if SSH_OPERATIONS.contains(&op) => {
            payload.insert(
                "vault".to_owned(),
                Value::String(parse_uuid_arg(&args["vault"], "vault")?),
            );
            payload.insert(
                "entry".to_owned(),
                Value::String(parse_uuid_arg(&args["entry"], "entry")?),
            );
            let raw_origin = args["origin"]
                .as_str()
                .ok_or_else(|| "origin must be a valid ssh:// origin.".to_owned())?;
            let origin = Destination::parse_origin(raw_origin, &[Scheme::Ssh])
                .map_err(|_| "origin must be a valid ssh:// origin.".to_owned())?
                .url();
            payload.insert("origin".to_owned(), Value::String(origin));

            if let Some(att_val) = args.get("attachment") {
                let att = att_val
                    .as_str()
                    .ok_or_else(|| "attachment must be a short printable filename.".to_owned())?;
                if att.is_empty()
                    || att.chars().count() > 160
                    || !is_printable_text(att)
                    || att == "."
                    || att == ".."
                    || att.contains('/')
                    || att.contains('\\')
                {
                    return Err("attachment must be a short printable filename.".to_owned());
                }
                payload.insert("attachment".to_owned(), Value::String(att.to_owned()));
            }
            if let Some(fp_val) = args.get("host_key_sha256") {
                let fp = fp_val.as_str().ok_or_else(|| {
                    "host_key_sha256 must be a valid SSH host key fingerprint.".to_owned()
                })?;
                if fp.is_empty() || fp.chars().count() > 128 || !is_printable_text(fp) {
                    return Err(
                        "host_key_sha256 must be a valid SSH host key fingerprint.".to_owned()
                    );
                }
                payload.insert("host_key_sha256".to_owned(), Value::String(fp.to_owned()));
            }
            let ssh_timeout = match args.get("timeout") {
                None => 30u64,
                Some(t) => {
                    let secs = parse_strict_i64(
                        t,
                        1,
                        MAX_SSH_TIMEOUT as i64,
                        &format!("timeout must be an integer between 1 and {MAX_SSH_TIMEOUT}."),
                    )? as u64;
                    payload.insert("timeout".to_owned(), Value::Number(secs.into()));
                    secs
                }
            };
            timeout = Duration::from_secs(CLIENT_TIMEOUT + ssh_timeout);
            if let Some(m) = args.get("reuse_minutes") {
                let mins = parse_strict_i64(
                    m,
                    1,
                    MAX_SSH_REUSE_MINUTES as i64,
                    &format!(
                        "reuse_minutes must be an integer between 1 and {MAX_SSH_REUSE_MINUTES}."
                    ),
                )?;
                payload.insert("reuse_minutes".to_owned(), Value::Number(mins.into()));
            }

            if op == "ssh_exec" {
                let cmd = args["command"].as_str().ok_or_else(|| {
                    "command must be a non-empty string of at most 8192 characters.".to_owned()
                })?;
                if cmd.is_empty() || cmd.len() > 8192 || cmd.contains('\0') {
                    return Err(
                        "command must be a non-empty string of at most 8192 characters.".to_owned(),
                    );
                }
                payload.insert("command".to_owned(), Value::String(cmd.to_owned()));
                let sudo = match args.get("sudo") {
                    None => false,
                    Some(v) => v
                        .as_bool()
                        .ok_or_else(|| "sudo must be a boolean.".to_owned())?,
                };
                if sudo {
                    payload.insert("sudo".to_owned(), Value::Bool(true));
                }
                if let Some(se_val) = args.get("sudo_entry") {
                    if !sudo {
                        return Err("sudo_entry requires sudo=true.".to_owned());
                    }
                    payload.insert(
                        "sudo_entry".to_owned(),
                        Value::String(parse_uuid_arg(se_val, "sudo_entry")?),
                    );
                }
            } else if op == "ssh_upload" {
                let remote_path = validate_remote_path(&args["remote_path"])?;
                payload.insert("remote_path".to_owned(), Value::String(remote_path));
                if let Some(mode_val) = args.get("mode") {
                    let mode = mode_val
                        .as_str()
                        .ok_or_else(|| "mode must be a 3- or 4-digit octal string.".to_owned())?;
                    if !mode_octal_regex().is_match(mode) {
                        return Err("mode must be a 3- or 4-digit octal string.".to_owned());
                    }
                    payload.insert("mode".to_owned(), Value::String(mode.to_owned()));
                }
                let has_in = args.contains_key("input_base64");
                let has_content = args.contains_key("content_base64");
                if has_in == has_content {
                    return Err(
                        "Provide either input_base64 or content_base64 for ssh_upload.".to_owned(),
                    );
                }
                let raw_b64 = args
                    .get("input_base64")
                    .or_else(|| args.get("content_base64"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| "Upload content must be a base64 string.".to_owned())?;
                let decoded = B64_STANDARD
                    .decode(raw_b64)
                    .map_err(|_| "Upload content must be valid base64.".to_owned())?;
                if decoded.len() > UPLOAD_LIMIT {
                    return Err("Decoded upload exceeds the 8 MiB limit.".to_owned());
                }
                if !decoded.is_empty() {
                    payload.insert(
                        "upload".to_owned(),
                        json!({
                            "size": decoded.len(),
                            "sha256": sha256_hex_bytes(&decoded)
                        }),
                    );
                    upload = Some(decoded);
                } else if has_in {
                    return Err("Decoded input_base64 must be between 1 byte and 8 MiB.".to_owned());
                } else {
                    payload.insert("content_base64".to_owned(), Value::String(String::new()));
                }
            } else {
                // ssh_download
                let remote_path = validate_remote_path(&args["remote_path"])?;
                payload.insert("remote_path".to_owned(), Value::String(remote_path));
                let encoding = match args.get("encoding") {
                    None => "text",
                    Some(v) => v
                        .as_str()
                        .ok_or_else(|| "encoding must be 'text' or 'base64'.".to_owned())?,
                };
                if encoding != "text" && encoding != "base64" {
                    return Err("encoding must be 'text' or 'base64'.".to_owned());
                }
                if args.contains_key("encoding") {
                    payload.insert("encoding".to_owned(), Value::String(encoding.to_owned()));
                }
                let max_bytes = match args.get("max_bytes") {
                    Some(mb_val) => {
                        let limit = if encoding == "base64" {
                            524_288
                        } else {
                            1_048_576
                        };
                        parse_strict_i64(
                            mb_val,
                            1,
                            limit,
                            &format!("max_bytes must be an integer between 1 and {limit}."),
                        )?
                    }
                    None => {
                        // Clamp omitted max_bytes below RESPONSE_LIMIT so base64/JSON-escaped
                        // responses cannot exceed the broker's 1 MiB NDJSON frame limit.
                        if encoding == "base64" {
                            524_288
                        } else {
                            262_144
                        }
                    }
                };
                payload.insert("max_bytes".to_owned(), Value::Number(max_bytes.into()));
            }
        }
        _ => return Err("Unknown Keeper tool.".to_owned()),
    }

    let payload_val = Value::Object(payload);
    if encode_ndjson_frame(&payload_val, REQUEST_LIMIT).is_err() {
        return Err("Request payload exceeds maximum size limit.".to_owned());
    }

    Ok(BuiltInvocation {
        payload: payload_val,
        upload,
        timeout,
        requires_token: name != "discover",
        create_token,
        wait_spec,
    })
}

fn parse_uuid_arg(val: &Value, field: &str) -> Result<String, String> {
    let Some(s) = val.as_str() else {
        return Err(format!("Expected a valid UUID for {field}."));
    };
    if s.len() > 36 {
        return Err(format!("Expected a valid UUID for {field}."));
    }
    Uuid::parse_str(s)
        .map(|u| u.hyphenated().to_string())
        .map_err(|_| format!("Expected a valid UUID for {field}."))
}

fn parse_strict_i64(val: &Value, min: i64, max: i64, msg: &str) -> Result<i64, String> {
    let Some(n) = val.as_i64() else {
        return Err(msg.to_owned());
    };
    if !(min..=max).contains(&n) {
        return Err(msg.to_owned());
    }
    Ok(n)
}

fn parse_string_array(val: &Value, msg: &str) -> Result<Vec<String>, String> {
    let arr = val.as_array().ok_or_else(|| msg.to_owned())?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().ok_or_else(|| msg.to_owned())?;
        out.push(s.to_owned());
    }
    Ok(out)
}

fn validate_remote_path(val: &Value) -> Result<String, String> {
    let s = val
        .as_str()
        .ok_or_else(|| "remote_path must be a printable path up to 1024 characters.".to_owned())?;
    if s.is_empty()
        || s.len() > 1024
        || s.contains('\0')
        || s.chars().any(|c| (c as u32) < 32 || (c as u32) == 127)
    {
        return Err("remote_path must be a printable path up to 1024 characters.".to_owned());
    }
    Ok(s.to_owned())
}

fn is_json_scalar_or_null(val: &Value) -> bool {
    match val {
        Value::Null | Value::Bool(_) | Value::String(_) => true,
        Value::Number(n) => n.as_f64().is_some_and(f64::is_finite),
        Value::Array(_) | Value::Object(_) => false,
    }
}

fn json_scalar_strict_eq(actual: &Value, expected: &Value) -> bool {
    match (actual, expected) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(a), Value::Bool(b)) => a == b,
        (Value::String(a), Value::String(b)) => a == b,
        (Value::Number(a), Value::Number(b)) => {
            let a_int = a.is_i64() || a.is_u64();
            let b_int = b.is_i64() || b.is_u64();
            if a_int != b_int {
                return false;
            }
            if a_int {
                if let (Some(x), Some(y)) = (a.as_i64(), b.as_i64()) {
                    return x == y;
                }
                if let (Some(x), Some(y)) = (a.as_u64(), b.as_u64()) {
                    return x == y;
                }
                false
            } else {
                a.as_f64() == b.as_f64()
            }
        }
        _ => false,
    }
}

fn validate_enrollment_keys(req: &Map<String, Value>) -> Result<(), String> {
    const ALLOWED_TOP: &[&str] = &["identity", "project", "change_id", "mode", "items"];
    const ALLOWED_ITEM: &[&str] = &[
        "vault", "entry", "group", "edits", "label", "metadata", "username", "url", "notes",
        "action", "uses", "origins",
    ];
    let unexpected_top = find_unexpected_keys(req, ALLOWED_TOP);
    if !unexpected_top.is_empty() {
        return Err(format!(
            "Unexpected field(s) in request: {}.",
            unexpected_top.join(", ")
        ));
    }
    if let Some(cid) = req.get("change_id") {
        parse_uuid_arg(cid, "change_id")?;
    }
    let items = req
        .get("items")
        .and_then(Value::as_array)
        .ok_or_else(|| "request.items must be a non-empty array.".to_owned())?;
    if items.is_empty() || items.len() > 32 {
        return Err("request.items must contain between 1 and 32 items.".to_owned());
    }
    for (idx, item) in items.iter().enumerate() {
        let obj = item
            .as_object()
            .ok_or_else(|| format!("request.items[{idx}] must be a JSON object."))?;
        let unexpected_item = find_unexpected_keys(obj, ALLOWED_ITEM);
        if !unexpected_item.is_empty() {
            return Err(format!(
                "Unexpected field(s) in request.items[{idx}]: {}.",
                unexpected_item.join(", ")
            ));
        }
        let selectors: Vec<&str> = ["entry", "label", "group"]
            .into_iter()
            .filter(|k| obj.contains_key(*k))
            .collect();
        if selectors.len() > 1 {
            return Err(format!(
                "request.items[{idx}] must specify at most one of entry, label, or group (mutually exclusive; found: {}).",
                selectors.join(", ")
            ));
        }
        for key in ["vault", "entry", "group"] {
            if let Some(v) = obj.get(key) {
                parse_uuid_arg(v, &format!("request.items[{idx}].{key}"))?;
            }
        }
    }
    Ok(())
}

fn validate_edit_request_json(val: &Value) -> Result<Value, String> {
    const ALLOWED_KEYS: &[&str] = &[
        "id",
        "operation",
        "vault",
        "entry",
        "group",
        "parent",
        "fields",
        "password_source",
    ];
    const ALLOWED_FIELDS: &[&str] = &["title", "username", "url", "notes", "name"];
    let obj = val
        .as_object()
        .ok_or_else(|| "request must be a JSON object.".to_owned())?;
    let unexpected = find_unexpected_keys(obj, ALLOWED_KEYS);
    if !unexpected.is_empty() {
        return Err(format!(
            "Unexpected field(s) in vault edit request: {}.",
            unexpected.join(", ")
        ));
    }
    if let Some(fields) = obj.get("fields") {
        let f_obj = fields
            .as_object()
            .ok_or_else(|| "request.fields must be a JSON object.".to_owned())?;
        let unexpected_fields = find_unexpected_keys(f_obj, ALLOWED_FIELDS);
        if !unexpected_fields.is_empty() {
            return Err(format!(
                "Unexpected field(s) in request.fields: {}.",
                unexpected_fields.join(", ")
            ));
        }
    }
    let parsed: EditRequest = serde_json::from_value(val.clone())
        .map_err(|e| format!("Invalid vault edit request: {e}"))?;
    if parsed.operation == EditOperation::MoveInto {
        return Err(
            "Operation 'move_into' is a group scope permission, not an edit request operation."
                .to_owned(),
        );
    }
    parsed
        .validate()
        .map_err(|e| format!("Invalid vault edit request: {e}"))?;
    serde_json::to_value(&parsed).map_err(|e| format!("Failed to encode vault edit request: {e}"))
}

fn validate_usage_descriptor(val: &Value) -> Result<UsageDescriptor, String> {
    let obj = val
        .as_object()
        .ok_or_else(|| "usage must be a JSON object.".to_owned())?;
    let kind = obj
        .get("type")
        .and_then(Value::as_str)
        .ok_or_else(|| "usage.type must be one of: browser, https, https_results, local_command, networked_command.".to_owned())?;
    let allowed: &[&str] = match kind {
        "local_command" => &["type", "command"],
        "networked_command" => &[
            "type",
            "command",
            "origin",
            "prompt_variable",
            "prompt_contains",
            "environment",
        ],
        "https" => &[
            "type",
            "url",
            "auth",
            "method",
            "json",
            "raw_body",
            "multipart",
            "headers",
            "query",
            "certificate_sha256",
        ],
        "https_results" => &[
            "type",
            "origin",
            "certificate_sha256",
            "login",
            "request",
            "approve_write_once",
            "result",
        ],
        "browser" => &[
            "type",
            "url",
            "submit_url",
            "form_id",
            "username_field",
            "password_field",
            "success_id",
            "success_url",
        ],
        other => {
            return Err(format!(
                "Unsupported usage.type '{other}'; expected one of: browser, https, https_results, local_command, networked_command."
            ));
        }
    };
    let unexpected = find_unexpected_keys(obj, allowed);
    if !unexpected.is_empty() {
        return Err(format!(
            "Unexpected field(s) in {kind} usage descriptor: {}.",
            unexpected.join(", ")
        ));
    }
    if kind == "https" {
        validate_upload_body_keys(obj, "https")?;
    }
    if kind == "https_results" {
        if let Some(login) = obj.get("login").and_then(Value::as_object) {
            const LOGIN_KEYS: &[&str] = &["path", "method", "headers", "form", "json", "capture"];
            let extra = find_unexpected_keys(login, LOGIN_KEYS);
            if !extra.is_empty() {
                return Err(format!(
                    "Unexpected field(s) in https_results.login: {}.",
                    extra.join(", ")
                ));
            }
        }
        if let Some(req) = obj.get("request").and_then(Value::as_object) {
            const REQ_KEYS: &[&str] = &[
                "path",
                "auth",
                "method",
                "headers",
                "query",
                "json",
                "form",
                "raw_body",
                "multipart",
            ];
            let extra = find_unexpected_keys(req, REQ_KEYS);
            if !extra.is_empty() {
                return Err(format!(
                    "Unexpected field(s) in https_results.request: {}.",
                    extra.join(", ")
                ));
            }
            validate_upload_body_keys(req, "https_results.request")?;
        }
        if let Some(res) = obj.get("result").and_then(Value::as_object) {
            const RES_KEYS: &[&str] = &["path", "columns", "scalar", "headers"];
            let extra = find_unexpected_keys(res, RES_KEYS);
            if !extra.is_empty() {
                return Err(format!(
                    "Unexpected field(s) in https_results.result: {}.",
                    extra.join(", ")
                ));
            }
        }
    }
    let descriptor: UsageDescriptor = serde_json::from_value(val.clone())
        .map_err(|e| format!("Invalid {kind} usage descriptor: {e}"))?;
    descriptor
        .validate()
        .map_err(|e| format!("Invalid {kind} usage descriptor: {e}"))?;
    Ok(descriptor)
}

fn validate_upload_body_keys(parent: &Map<String, Value>, prefix: &str) -> Result<(), String> {
    if let Some(raw_val) = parent.get("raw_body") {
        let Some(raw) = raw_val.as_object() else {
            return Err(format!("{prefix}.raw_body must be a JSON object."));
        };
        const RAW_KEYS: &[&str] = &["content_type"];
        let extra = find_unexpected_keys(raw, RAW_KEYS);
        if !extra.is_empty() {
            return Err(format!(
                "Unexpected field(s) in {prefix}.raw_body: {}.",
                extra.join(", ")
            ));
        }
    }
    if let Some(mp_val) = parent.get("multipart") {
        let Some(mp) = mp_val.as_object() else {
            return Err(format!("{prefix}.multipart must be a JSON object."));
        };
        const MP_KEYS: &[&str] = &[
            "file_field",
            "filename",
            "content_type",
            "fields",
            "json_fields",
        ];
        let extra = find_unexpected_keys(mp, MP_KEYS);
        if !extra.is_empty() {
            return Err(format!(
                "Unexpected field(s) in {prefix}.multipart: {}.",
                extra.join(", ")
            ));
        }
    }
    Ok(())
}

fn validate_workflow_request_json(val: &Value) -> Result<Value, String> {
    const WF_KEYS: &[&str] = &[
        "id",
        "vault",
        "entry",
        "origin",
        "certificate_sha256",
        "login",
        "minutes",
        "steps",
    ];
    const STEP_KEYS: &[&str] = &[
        "name",
        "kind",
        "request",
        "result",
        "capture_id",
        "expected_id",
        "command",
    ];
    let obj = val
        .as_object()
        .ok_or_else(|| "request must be a JSON object.".to_owned())?;
    let unexpected = find_unexpected_keys(obj, WF_KEYS);
    if !unexpected.is_empty() {
        return Err(format!(
            "Unexpected field(s) in workflow manifest: {}.",
            unexpected.join(", ")
        ));
    }
    if let Some(steps) = obj.get("steps").and_then(Value::as_array) {
        for (idx, step) in steps.iter().enumerate() {
            let s_obj = step
                .as_object()
                .ok_or_else(|| format!("workflow.steps[{idx}] must be a JSON object."))?;
            let extra = find_unexpected_keys(s_obj, STEP_KEYS);
            if !extra.is_empty() {
                return Err(format!(
                    "Unexpected field(s) in workflow.steps[{idx}]: {}.",
                    extra.join(", ")
                ));
            }
        }
    }
    let manifest: WorkflowManifest = serde_json::from_value(val.clone())
        .map_err(|e| format!("Invalid workflow manifest: {e}"))?;
    manifest
        .validate()
        .map_err(|e| format!("Invalid workflow manifest: {e}"))?;
    Ok(val.clone())
}

fn validate_guest_command(cmd: &str, body_type: BodyEncoding) -> Result<(), String> {
    if cmd.is_empty() || cmd.len() > MAX_GUEST_TEXT || !cmd.is_ascii() {
        return Err(format!(
            "guest_command must be a non-empty ASCII string of at most {MAX_GUEST_TEXT} bytes."
        ));
    }
    for ch in cmd.chars() {
        if ch == '\0' || (!is_printable_char(ch) && !matches!(ch, '\n' | '\r' | '\t')) {
            return Err(
                "guest_command must not contain NUL or non-printable control characters (only \\n, \\r, and \\t are allowed)."
                    .to_owned(),
            );
        }
        if body_type == BodyEncoding::Form && matches!(ch, '\n' | '\r' | '\t') {
            return Err(
                "guest_command with body_type 'form' cannot contain line breaks or tabs; use body_type 'json' for multiline commands."
                    .to_owned(),
            );
        }
    }
    Ok(())
}

fn parse_and_validate_console_events(val: &Value) -> Result<Vec<ConsoleInputEvent>, String> {
    let arr = val
        .as_array()
        .ok_or_else(|| "events must be a list of 1 to 16 console input events.".to_owned())?;
    let mut events = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let ev: ConsoleInputEvent = serde_json::from_value(item.clone()).map_err(|_| {
            format!(
                "Invalid console_input event at events[{idx}]: use {{\"key\":\"...\"}}, {{\"text\":\"...\"}}, or {{\"x\":0..2047,\"y\":0..2047}}."
            )
        })?;
        events.push(ev);
    }
    validate_console_inputs(&events).map_err(|e| format!("Invalid console_input events: {e}"))?;
    Ok(events)
}

#[derive(Debug)]
enum TokenError {
    Uninitialized,
    UnsafeStorage,
}

fn ensure_private_directory(path: &Path) -> std::io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => verify_private_dir_metadata(&meta),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            create_private_directory(path)?;
            let meta = std::fs::symlink_metadata(path)?;
            verify_private_dir_metadata(&meta)
        }
        Err(err) => Err(err),
    }
}

fn create_private_directory(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(false)
            .mode(0o700)
            .create(path)
            .or_else(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    Ok(())
                } else {
                    Err(e)
                }
            })?;
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir(path).or_else(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                Ok(())
            } else {
                Err(e)
            }
        })?;
    }
    keeper_win_sandbox::restrict_path_to_owner(path)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e.to_string()))?;
    Ok(())
}

fn verify_private_dir_metadata(meta: &std::fs::Metadata) -> std::io::Result<()> {
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "profile path must be a real directory",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let current_uid = crate::current_effective_uid()?;
        if meta.uid() != current_uid || (meta.mode() & 0o077) != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "profile directory permissions or owner are unsafe",
            ));
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "profile directory must not be a reparse point",
            ));
        }
    }
    Ok(())
}

fn generate_hex_token_64() -> String {
    let mut hasher = Sha256::new();
    hasher.update(Uuid::new_v4().as_bytes());
    hasher.update(Uuid::new_v4().as_bytes());
    hasher.update(Uuid::new_v4().as_bytes());
    hex::encode(hasher.finalize())
}

fn load_or_create_token(profile_dir: &Path, create: bool) -> Result<String, TokenError> {
    let _guard = TOKEN_CREATION_MUTEX.lock();
    ensure_private_directory(profile_dir).map_err(|_| TokenError::UnsafeStorage)?;

    let token_path = profile_dir.join(TOKEN_FILE_NAME);
    match std::fs::symlink_metadata(&token_path) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if !create {
                return Err(TokenError::Uninitialized);
            }
            write_new_token_file(profile_dir, &token_path)
                .map_err(|_| TokenError::UnsafeStorage)?;
        }
        Err(_) => return Err(TokenError::UnsafeStorage),
    }

    read_validated_token_file(&token_path).map_err(|_| TokenError::UnsafeStorage)
}

fn write_new_token_file(profile_dir: &Path, token_path: &Path) -> std::io::Result<()> {
    let tmp_name = format!(".token-{}", Uuid::new_v4().simple());
    let tmp_path = profile_dir.join(tmp_name);
    let secret = zeroize::Zeroizing::new(generate_hex_token_64());
    let payload = zeroize::Zeroizing::new(format!("{}\n", secret.as_str()));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }

    let write_res = (|| -> std::io::Result<()> {
        let mut f = opts.open(&tmp_path)?;
        f.write_all(payload.as_bytes())?;
        f.sync_all()?;
        drop(f);
        keeper_win_sandbox::restrict_path_to_owner(&tmp_path).map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, e.to_string())
        })?;
        std::fs::rename(&tmp_path, token_path)?;
        keeper_win_sandbox::restrict_path_to_owner(token_path).map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::PermissionDenied, e.to_string())
        })?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

fn read_validated_token_file(token_path: &Path) -> std::io::Result<String> {
    let lmeta = std::fs::symlink_metadata(token_path)?;
    if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "token must be a regular file",
        ));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file: File = opts.open(token_path)?;
    let fmeta = file.metadata()?;
    if fmeta.file_type().is_symlink() || !fmeta.file_type().is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "token must be a regular file",
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let current_uid = crate::current_effective_uid()?;
        if (lmeta.dev(), lmeta.ino()) != (fmeta.dev(), fmeta.ino())
            || fmeta.uid() != current_uid
            || (fmeta.mode() & 0o077) != 0
            || fmeta.nlink() != 1
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "token file ownership, links, or permissions are unsafe",
            ));
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (lmeta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
            || (fmeta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "token file must not be a reparse point",
            ));
        }
    }

    if fmeta.len() != 65 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "token file has unexpected length",
        ));
    }

    let mut buf = zeroize::Zeroizing::new(Vec::with_capacity(66));
    file.take(66).read_to_end(&mut buf)?;
    if buf.len() != 65 || buf[64] != b'\n' {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "token file is malformed",
        ));
    }
    if !buf[..64]
        .iter()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "token file contains non-hex characters",
        ));
    }
    Ok(String::from_utf8(buf[..64].to_vec()).expect("ascii hex"))
}

/// Returns `true` when `s` consists only of Python-`isprintable()` characters.
pub(crate) fn is_printable_text(s: &str) -> bool {
    s.chars().all(is_printable_char)
}

/// Returns `true` when `ch` matches Python's `str.isprintable()` semantics.
pub(crate) fn is_printable_char(ch: char) -> bool {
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
