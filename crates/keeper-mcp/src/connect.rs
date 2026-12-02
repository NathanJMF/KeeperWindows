//! Stdio <-> Named Pipe (`LocalTransport`) JSON-RPC 2.0 proxy for `keeper-connect`.
//!
//! Handles `--profile` startup `keeper/profile` notifications, `tools/list` schema
//! injection of `input_path` onto `use_password` and `ssh_upload`, and `tools/call`
//! local regular-file validation and base64 encoding (`input_path` -> `input_base64`).

use std::fs::OpenOptions;
use std::io::Read;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as B64_STANDARD;
use base64::Engine;
use regex::Regex;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::Mutex;

use keeper_core::protocol::{
    encode_ndjson_frame, HTTPS_UPLOAD_LIMIT, MAX_LINE_BYTES as CORE_MAX_LINE_BYTES, UPLOAD_LIMIT,
};
use keeper_win_sandbox::ipc::{AsyncTransportStream, LocalTransportClient};

use crate::schemas::{input_path_schema, INPUT_PATH_TOOLS, PROFILE_NAME_PATTERN};

/// Maximum `input_path` inline base64 size in bytes (8 MiB, matching `UPLOAD_LIMIT`).
pub const MAX_INPUT_BYTES: usize = UPLOAD_LIMIT;
/// Maximum stdio JSON-RPC proxy line size in bytes (16 MiB).
pub const MAX_LINE_BYTES: usize = CORE_MAX_LINE_BYTES;

/// One processed outgoing frame from `keeper-connect` to `keeper-runner`.
///
/// For standard requests (`<= 8 MiB`), `binary_upload` is `None`.
/// For large HTTPS uploads (`8 MiB < size <= 100 MiB`), `json_line` carries
/// `"_connect_upload": { "size": <bytes>, "sha256": "<hex>" }` and `binary_upload`
/// holds the exact raw bytes streamed immediately after `json_line` over the
/// authenticated connect pipe (so `NT SERVICE\KeeperRunner` never touches user paths).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutgoingFrame {
    pub json_line: Vec<u8>,
    pub binary_upload: Option<Vec<u8>>,
}

fn sha256_hex_bytes(input: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input);
    hex::encode(hasher.finalize())
}

fn profile_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(PROFILE_NAME_PATTERN).expect("valid profile regex"))
}

/// Validates a `--profile NAME` argument (`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`).
pub fn validate_profile_name(name: &str) -> Result<(), &'static str> {
    if name.len() > 64 {
        return Err("Choose a profile name of at most 64 characters.");
    }
    if name.is_empty() || !profile_regex().is_match(name) {
        return Err("Choose a profile name with letters, numbers, underscores, or hyphens.");
    }
    Ok(())
}

/// Encodes a local MCP tool error JSON-RPC response for `keeper-connect` rejections.
pub fn encode_local_tool_error(request_id: &Value, text: &str) -> Vec<u8> {
    let msg = json!({
        "jsonrpc": "2.0",
        "id": request_id,
        "result": {
            "content": [{"type": "text", "text": text}],
            "isError": true
        }
    });
    encode_ndjson_frame(&msg, MAX_LINE_BYTES).unwrap_or_else(|_| {
        b"{\"jsonrpc\":\"2.0\",\"id\":null,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"Invalid input_path.\"}],\"isError\":true}}\n".to_vec()
    })
}

/// Validates `path` is a real regular file (rejecting symlinks, reparse points,
/// special files, empty files, and files exceeding `MAX_INPUT_BYTES`) and reads its bytes.
pub fn read_regular_input_file(path_str: &str) -> Result<Vec<u8>, &'static str> {
    read_regular_input_file_with_limit(path_str, MAX_INPUT_BYTES)
}

/// Validates `path` is a real regular non-symlink file and reads up to `max_bytes`.
pub fn read_regular_input_file_with_limit(
    path_str: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, &'static str> {
    let (file, file_len) = open_validated_regular_file(path_str, max_bytes)?;
    read_validated_file(file, file_len, max_bytes)
}

fn read_validated_file(
    file: std::fs::File,
    file_len: u64,
    max_bytes: usize,
) -> Result<Vec<u8>, &'static str> {
    let mut data = Vec::with_capacity((file_len as usize).min(max_bytes));
    let mut limited = file.take((max_bytes as u64) + 1);
    limited
        .read_to_end(&mut data)
        .map_err(|_| "Could not read input_path.")?;

    if data.is_empty() {
        return Err("input_path file must not be empty.");
    }
    if data.len() > max_bytes {
        return Err(if max_bytes > UPLOAD_LIMIT {
            "input_path file exceeds the 100 MiB limit."
        } else {
            "input_path file exceeds the 8 MiB limit."
        });
    }
    Ok(data)
}

fn open_validated_regular_file(
    path_str: &str,
    max_bytes: usize,
) -> Result<(std::fs::File, u64), &'static str> {
    if path_str.is_empty() || path_str.contains('\0') {
        return Err("input_path must be a non-empty file path.");
    }
    let path = Path::new(path_str);
    let lmeta = std::fs::symlink_metadata(path).map_err(|_| "Could not open input_path.")?;
    if lmeta.file_type().is_symlink() {
        return Err("input_path must not be a symlink or reparse point.");
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (lmeta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err("input_path must not be a symlink or reparse point.");
        }
    }
    if !lmeta.file_type().is_file() {
        return Err("input_path must refer to a regular file.");
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts.open(path).map_err(|_| "Could not open input_path.")?;
    let fmeta = file.metadata().map_err(|_| "Could not open input_path.")?;

    if fmeta.file_type().is_symlink() {
        return Err("input_path must not be a symlink or reparse point.");
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (fmeta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err("input_path must not be a symlink or reparse point.");
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if (lmeta.dev(), lmeta.ino()) != (fmeta.dev(), fmeta.ino()) {
            return Err("input_path must not be a symlink or reparse point.");
        }
    }
    if !fmeta.file_type().is_file() {
        return Err("input_path must refer to a regular file.");
    }
    if fmeta.len() == 0 {
        return Err("input_path file must not be empty.");
    }
    if fmeta.len() > max_bytes as u64 {
        return Err(if max_bytes > UPLOAD_LIMIT {
            "input_path file exceeds the 100 MiB limit."
        } else {
            "input_path file exceeds the 8 MiB limit."
        });
    }
    Ok((file, fmeta.len()))
}

/// Processes one outgoing client->pipe JSON-RPC line, rewriting `input_path` into
/// `input_base64` (up to 8 MiB) or a sideband `_connect_upload` binary stream (8..=100 MiB
/// on `use_password` HTTPS uploads), or returning a local tool error.
///
/// Returns `(outgoing_to_pipe, local_reply_to_stdout)`.
pub fn process_outgoing_frame(line: &[u8]) -> (Option<OutgoingFrame>, Option<Vec<u8>>) {
    let pass_through = || {
        (
            Some(OutgoingFrame {
                json_line: line.to_vec(),
                binary_upload: None,
            }),
            None,
        )
    };
    let Ok(req_str) = std::str::from_utf8(line) else {
        return pass_through();
    };
    let Ok(mut req) = serde_json::from_str::<Value>(req_str) else {
        return pass_through();
    };
    let Some(req_obj) = req.as_object_mut() else {
        return pass_through();
    };
    if req_obj.get("method").and_then(Value::as_str) != Some("tools/call") {
        return pass_through();
    }
    let req_id = req_obj.get("id").cloned();
    let Some(params_obj) = req_obj.get_mut("params").and_then(Value::as_object_mut) else {
        return pass_through();
    };
    let Some(tool_name) = params_obj.get("name").and_then(Value::as_str) else {
        return pass_through();
    };
    if !INPUT_PATH_TOOLS.contains(&tool_name) {
        return pass_through();
    }
    let is_use_password = tool_name == "use_password";
    let Some(args_obj) = params_obj
        .get_mut("arguments")
        .and_then(Value::as_object_mut)
    else {
        return pass_through();
    };
    if !args_obj.contains_key("input_path") {
        return pass_through();
    }
    let error_reply = |msg: &str| -> (Option<OutgoingFrame>, Option<Vec<u8>>) {
        match &req_id {
            Some(id) => (None, Some(encode_local_tool_error(id, msg))),
            None => (None, None),
        }
    };

    if args_obj.contains_key("input_base64") || args_obj.contains_key("content_base64") {
        return error_reply(
            "Pass only one of input_path, input_base64, or content_base64, not both.",
        );
    }

    let Some(path_str) = args_obj.get("input_path").and_then(Value::as_str) else {
        return error_reply("input_path must be a non-empty file path.");
    };

    let is_https_upload = is_use_password
        && matches!(
            args_obj
                .get("usage")
                .and_then(|u| u.get("type"))
                .and_then(Value::as_str),
            Some("https" | "https_results")
        );
    let max_bytes = if is_https_upload {
        HTTPS_UPLOAD_LIMIT
    } else {
        MAX_INPUT_BYTES
    };

    let (file, file_len) = match open_validated_regular_file(path_str, max_bytes) {
        Ok(ok) => ok,
        Err(msg) => return error_reply(msg),
    };
    let data = match read_validated_file(file, file_len, max_bytes) {
        Ok(bytes) => bytes,
        Err(msg) => return error_reply(msg),
    };

    let binary_upload = if is_https_upload && data.len() > MAX_INPUT_BYTES {
        // Large HTTPS upload (> 8 MiB, <= 100 MiB): stream raw binary bytes immediately after
        // the NDJSON frame over the authenticated connect pipe so `NT SERVICE\KeeperRunner`
        // never needs filesystem read access to user-private folders and never base64-inflates.
        args_obj.remove("input_path");
        args_obj.insert(
            "_connect_upload".to_owned(),
            json!({
                "size": data.len(),
                "sha256": sha256_hex_bytes(&data),
            }),
        );
        Some(data)
    } else {
        args_obj.remove("input_path");
        args_obj.insert(
            "input_base64".to_owned(),
            Value::String(B64_STANDARD.encode(&data)),
        );
        None
    };

    match encode_ndjson_frame(&req, MAX_LINE_BYTES) {
        Ok(encoded) => (
            Some(OutgoingFrame {
                json_line: encoded,
                binary_upload,
            }),
            None,
        ),
        Err(_) => error_reply("Message exceeds maximum size limit."),
    }
}

/// Processes one outgoing client->pipe JSON-RPC line, returning only the JSON-RPC line bytes.
///
/// For large (`> 8 MiB`) HTTPS uploads, prefer [`process_outgoing_frame`] which also returns
/// the raw binary payload to stream after the JSON-RPC line.
pub fn process_outgoing_line(line: &[u8]) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    let (outgoing, local_reply) = process_outgoing_frame(line);
    (outgoing.map(|frame| frame.json_line), local_reply)
}

async fn write_outgoing_frame<W: AsyncWrite + Unpin>(
    pipe_write: &mut W,
    frame: &OutgoingFrame,
) -> std::io::Result<()> {
    pipe_write.write_all(&frame.json_line).await?;
    if let Some(ref bytes) = frame.binary_upload {
        pipe_write.write_all(bytes).await?;
    }
    pipe_write.flush().await
}

/// Processes one incoming pipe->client JSON-RPC line, injecting `input_path` into
/// `use_password` and `ssh_upload` schemas in `tools/list` results.
pub fn process_incoming_line(line: &[u8]) -> Vec<u8> {
    let Ok(resp_str) = std::str::from_utf8(line) else {
        return line.to_vec();
    };
    let Ok(mut resp) = serde_json::from_str::<Value>(resp_str) else {
        return line.to_vec();
    };
    let Some(tools) = resp
        .as_object_mut()
        .and_then(|r| r.get_mut("result"))
        .and_then(Value::as_object_mut)
        .and_then(|res| res.get_mut("tools"))
        .and_then(Value::as_array_mut)
    else {
        return line.to_vec();
    };

    let mut changed = false;
    for item in tools.iter_mut() {
        let Some(item_obj) = item.as_object_mut() else {
            continue;
        };
        let Some(name) = item_obj.get("name").and_then(Value::as_str) else {
            continue;
        };
        if !INPUT_PATH_TOOLS.contains(&name) {
            continue;
        }
        let Some(props) = item_obj
            .get_mut("inputSchema")
            .and_then(Value::as_object_mut)
            .and_then(|s| s.get_mut("properties"))
            .and_then(Value::as_object_mut)
        else {
            continue;
        };
        if !props.contains_key("input_path") {
            props.insert("input_path".to_owned(), input_path_schema());
            changed = true;
        }
    }

    if changed {
        encode_ndjson_frame(&resp, MAX_LINE_BYTES).unwrap_or_else(|_| line.to_vec())
    } else {
        line.to_vec()
    }
}

/// Encodes the startup `keeper/profile` JSON-RPC notification frame.
pub fn encode_profile_notification(profile: &str) -> Result<Vec<u8>, &'static str> {
    validate_profile_name(profile)?;
    let mut params = Map::new();
    params.insert("name".to_owned(), Value::String(profile.to_owned()));
    let msg = json!({
        "jsonrpc": "2.0",
        "method": "keeper/profile",
        "params": Value::Object(params)
    });
    encode_ndjson_frame(&msg, MAX_LINE_BYTES).map_err(|_| "Profile notification exceeds limit.")
}

enum ProxyLineRead {
    Eof,
    TooLarge,
    Line(Vec<u8>),
}

async fn read_proxy_line<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    max_len: usize,
) -> std::io::Result<ProxyLineRead> {
    let mut line = Vec::new();
    let mut oversized = false;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            if line.is_empty() && !oversized {
                return Ok(ProxyLineRead::Eof);
            }
            return Ok(if oversized {
                ProxyLineRead::TooLarge
            } else {
                ProxyLineRead::Line(line)
            });
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if oversized || line.len().saturating_add(take) > max_len {
                reader.consume(take);
                return Ok(ProxyLineRead::TooLarge);
            }
            line.extend_from_slice(&available[..take]);
            reader.consume(take);
            return Ok(ProxyLineRead::Line(line));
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

/// Runs the bidirectional stdio <-> IPC JSON-RPC proxy until the remote stream closes.
pub async fn proxy<R, W, S>(
    stdin_reader: R,
    stdout_writer: W,
    pipe_stream: S,
    profile: Option<&str>,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (pipe_read, mut pipe_write) = tokio::io::split(pipe_stream);
    if let Some(name) = profile {
        let notif = encode_profile_notification(name)
            .map_err(|msg| std::io::Error::new(std::io::ErrorKind::InvalidInput, msg))?;
        pipe_write.write_all(&notif).await?;
        pipe_write.flush().await?;
    }

    let stdout_lock = Arc::new(Mutex::new(stdout_writer));
    let mut stdin_buf = BufReader::new(stdin_reader);
    let mut pipe_buf = BufReader::new(pipe_read);

    let stdout_in = Arc::clone(&stdout_lock);
    let stdin_to_pipe = async {
        loop {
            match read_proxy_line(&mut stdin_buf, MAX_LINE_BYTES).await {
                Ok(ProxyLineRead::Eof) => break,
                Ok(ProxyLineRead::TooLarge) => {
                    let err_msg = json!({
                        "jsonrpc": "2.0",
                        "error": {"code": -32600, "message": "Message exceeds maximum size limit."},
                        "id": Value::Null
                    });
                    if let Ok(bytes) = encode_ndjson_frame(&err_msg, MAX_LINE_BYTES) {
                        let mut out = stdout_in.lock().await;
                        out.write_all(&bytes).await?;
                        out.flush().await?;
                    }
                }
                Ok(ProxyLineRead::Line(line)) => {
                    let (outgoing, local_reply) = process_outgoing_frame(&line);
                    if let Some(frame) = outgoing {
                        if write_outgoing_frame(&mut pipe_write, &frame).await.is_err() {
                            break;
                        }
                    }
                    if let Some(reply_bytes) = local_reply {
                        let mut out = stdout_in.lock().await;
                        out.write_all(&reply_bytes).await?;
                        out.flush().await?;
                    }
                }
                Err(_) => break,
            }
        }
        // Windows Named Pipes lack write half-close (SHUT_WR); notify runner to flush and close cleanly.
        const KEEPER_EOF_FRAME: &[u8] = b"{\"jsonrpc\":\"2.0\",\"method\":\"keeper/eof\"}\n";
        let _ = pipe_write.write_all(KEEPER_EOF_FRAME).await;
        let _ = pipe_write.flush().await;
        let _ = pipe_write.shutdown().await;
        Ok::<(), std::io::Error>(())
    };

    let stdout_out = Arc::clone(&stdout_lock);
    let pipe_to_stdout = async {
        loop {
            match read_proxy_line(&mut pipe_buf, MAX_LINE_BYTES).await {
                Ok(ProxyLineRead::Eof) => break,
                Ok(ProxyLineRead::TooLarge) => continue,
                Ok(ProxyLineRead::Line(line)) => {
                    let processed = process_incoming_line(&line);
                    let mut out = stdout_out.lock().await;
                    out.write_all(&processed).await?;
                    out.flush().await?;
                }
                Err(_) => break,
            }
        }
        Ok::<(), std::io::Error>(())
    };

    tokio::pin!(stdin_to_pipe);
    tokio::pin!(pipe_to_stdout);
    let mut stdin_finished = false;
    loop {
        tokio::select! {
            res = &mut pipe_to_stdout => {
                res?;
                break;
            }
            res = &mut stdin_to_pipe, if !stdin_finished => {
                res?;
                stdin_finished = true;
            }
        }
    }

    Ok(())
}

/// Maximum duration `run_with_client` keeps retrying after an unexpected `KeeperRunner`
/// disconnect (for example while an MSI upgrade stops and restarts `KeeperRunner`).
const RECONNECT_MAX_WAIT: Duration = Duration::from_secs(30);

fn extract_jsonrpc_id(line: &[u8]) -> Option<Value> {
    let text = std::str::from_utf8(line).ok()?;
    let val: Value = serde_json::from_str(text).ok()?;
    let id = val.get("id")?;
    if id.is_null() {
        None
    } else {
        Some(id.clone())
    }
}

fn extract_jsonrpc_method(line: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(line).ok()?;
    let val: Value = serde_json::from_str(text).ok()?;
    val.get("method").and_then(Value::as_str).map(str::to_owned)
}

fn encode_service_restarted_error(id: &Value) -> Vec<u8> {
    let msg = json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": -32000,
            "message": "Keeper service restarted during upgrade; retry the request."
        }
    });
    encode_ndjson_frame(&msg, MAX_LINE_BYTES).unwrap_or_else(|_| {
        b"{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32000,\"message\":\"Keeper service restarted.\"}}\n"
            .to_vec()
    })
}

async fn replay_session_handshake<S>(
    pipe_stream: &mut S,
    profile_notif: Option<&[u8]>,
    initialize_req: Option<&[u8]>,
    initialized_notif: Option<&[u8]>,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if let Some(notif) = profile_notif {
        pipe_stream.write_all(notif).await?;
        pipe_stream.flush().await?;
    }
    if let Some(init_bytes) = initialize_req {
        pipe_stream.write_all(init_bytes).await?;
        pipe_stream.flush().await?;
        // Absorb the single JSON-RPC response for the replayed `initialize` request so
        // the upstream MCP client never observes a duplicate initialization reply.
        let mut reader = BufReader::new(&mut *pipe_stream);
        match tokio::time::timeout(
            Duration::from_secs(5),
            read_proxy_line(&mut reader, MAX_LINE_BYTES),
        )
        .await
        {
            Ok(Ok(ProxyLineRead::Line(_))) => {}
            Ok(Ok(ProxyLineRead::Eof)) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "pipe closed while replaying initialize",
                ));
            }
            Ok(Ok(ProxyLineRead::TooLarge)) => {}
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "timed out waiting for replayed initialize response",
                ));
            }
        }
    }
    if let Some(notif) = initialized_notif {
        pipe_stream.write_all(notif).await?;
        pipe_stream.flush().await?;
    }
    Ok(())
}

/// Connects to `endpoint` via `client` and proxies `stdin`/`stdout` until `stdin` closes,
/// transparently reconnecting and replaying MCP session initialization if `KeeperRunner`
/// restarts (for example during an in-place MSI upgrade).
pub async fn run_with_client<R, W>(
    client: &dyn LocalTransportClient,
    endpoint: &str,
    stdin_reader: R,
    stdout_writer: W,
    profile: Option<&str>,
) -> anyhow::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let profile_notif = match profile {
        Some(name) => {
            validate_profile_name(name).map_err(|m| anyhow::anyhow!(m))?;
            Some(encode_profile_notification(name).map_err(|m| anyhow::anyhow!(m))?)
        }
        None => None,
    };

    let mut stream: Box<dyn AsyncTransportStream> = client.connect(endpoint).await?;
    if let Some(ref notif) = profile_notif {
        stream.write_all(notif).await?;
        stream.flush().await?;
    }

    let mut stdin_buf = BufReader::new(stdin_reader);
    let mut stdout_writer = stdout_writer;
    let mut last_initialize_req: Option<Vec<u8>> = None;
    let mut sent_initialized_notif: Option<Vec<u8>> = None;
    let mut pending_outgoing: Option<OutgoingFrame> = None;

    loop {
        let (pipe_read, mut pipe_write) = tokio::io::split(stream);
        let mut pipe_buf = BufReader::new(pipe_read);
        let mut in_flight: Vec<Value> = Vec::new();
        let mut stdin_closed = false;
        let mut pipe_dropped = false;

        // Flush any request that arrived from stdin while we were reconnecting.
        if let Some(queued) = pending_outgoing.take() {
            if let Some(id) = extract_jsonrpc_id(&queued.json_line) {
                in_flight.push(id);
            }
            if write_outgoing_frame(&mut pipe_write, &queued)
                .await
                .is_err()
            {
                pipe_dropped = true;
            }
        }

        while !pipe_dropped {
            tokio::select! {
                pipe_res = read_proxy_line(&mut pipe_buf, MAX_LINE_BYTES) => {
                    match pipe_res {
                        Ok(ProxyLineRead::Eof) | Err(_) => {
                            pipe_dropped = true;
                        }
                        Ok(ProxyLineRead::TooLarge) => {}
                        Ok(ProxyLineRead::Line(line)) => {
                            if let Some(resp_id) = extract_jsonrpc_id(&line) {
                                if let Some(pos) = in_flight.iter().position(|id| id == &resp_id) {
                                    in_flight.remove(pos);
                                }
                            }
                            let processed = process_incoming_line(&line);
                            stdout_writer.write_all(&processed).await?;
                            stdout_writer.flush().await?;
                        }
                    }
                }
                stdin_res = read_proxy_line(&mut stdin_buf, MAX_LINE_BYTES), if !stdin_closed => {
                    match stdin_res {
                        Ok(ProxyLineRead::Eof) | Err(_) => {
                            stdin_closed = true;
                            const KEEPER_EOF_FRAME: &[u8] = b"{\"jsonrpc\":\"2.0\",\"method\":\"keeper/eof\"}\n";
                            let _ = pipe_write.write_all(KEEPER_EOF_FRAME).await;
                            let _ = pipe_write.flush().await;
                            let _ = pipe_write.shutdown().await;
                        }
                        Ok(ProxyLineRead::TooLarge) => {
                            let err_msg = json!({
                                "jsonrpc": "2.0",
                                "error": {"code": -32600, "message": "Message exceeds maximum size limit."},
                                "id": Value::Null
                            });
                            if let Ok(bytes) = encode_ndjson_frame(&err_msg, MAX_LINE_BYTES) {
                                stdout_writer.write_all(&bytes).await?;
                                stdout_writer.flush().await?;
                            }
                        }
                        Ok(ProxyLineRead::Line(line)) => {
                            match extract_jsonrpc_method(&line).as_deref() {
                                Some("initialize") => {
                                    last_initialize_req = Some(line.clone());
                                }
                                Some("notifications/initialized") => {
                                    sent_initialized_notif = Some(line.clone());
                                }
                                _ => {}
                            }
                            let (outgoing, local_reply) = process_outgoing_frame(&line);
                            if let Some(frame) = outgoing {
                                let req_id = extract_jsonrpc_id(&frame.json_line);
                                if write_outgoing_frame(&mut pipe_write, &frame).await.is_err() {
                                    // Preserve this request (including any binary upload) so it is
                                    // sent once reconnected.
                                    pending_outgoing = Some(frame);
                                    pipe_dropped = true;
                                } else if let Some(id) = req_id {
                                    in_flight.push(id);
                                }
                            }
                            if let Some(reply_bytes) = local_reply {
                                stdout_writer.write_all(&reply_bytes).await?;
                                stdout_writer.flush().await?;
                            }
                        }
                    }
                }
            }
        }

        // If the MCP host closed stdin, exit cleanly without attempting to reconnect.
        if stdin_closed {
            return Ok(());
        }

        // Notify the MCP client cleanly for any in-flight request orphaned by the pipe drop
        // so the agent does not hang indefinitely waiting for a response.
        for orphaned_id in in_flight.drain(..) {
            let err_bytes = encode_service_restarted_error(&orphaned_id);
            stdout_writer.write_all(&err_bytes).await?;
            stdout_writer.flush().await?;
        }

        // Attempt bounded transparent reconnection while still watching stdin for host exit.
        let deadline = Instant::now() + RECONNECT_MAX_WAIT;
        let mut backoff = Duration::from_millis(150);
        let reconnected = loop {
            if let Ok(mut next_stream) = client.connect(endpoint).await {
                if replay_session_handshake(
                    &mut next_stream,
                    profile_notif.as_deref(),
                    last_initialize_req.as_deref(),
                    sent_initialized_notif.as_deref(),
                )
                .await
                .is_ok()
                {
                    break Some(next_stream);
                }
            }

            let now = Instant::now();
            if now >= deadline {
                break None;
            }
            let sleep_dur = backoff.min(deadline.saturating_duration_since(now));
            backoff = (backoff * 2).min(Duration::from_secs(1));

            tokio::select! {
                _ = tokio::time::sleep(sleep_dur) => {}
                stdin_res = read_proxy_line(&mut stdin_buf, MAX_LINE_BYTES), if pending_outgoing.is_none() => {
                    match stdin_res {
                        Ok(ProxyLineRead::Eof) | Err(_) => return Ok(()),
                        Ok(ProxyLineRead::TooLarge) => {
                            let err_msg = json!({
                                "jsonrpc": "2.0",
                                "error": {"code": -32600, "message": "Message exceeds maximum size limit."},
                                "id": Value::Null
                            });
                            if let Ok(bytes) = encode_ndjson_frame(&err_msg, MAX_LINE_BYTES) {
                                stdout_writer.write_all(&bytes).await?;
                                stdout_writer.flush().await?;
                            }
                        }
                        Ok(ProxyLineRead::Line(line)) => {
                            let (outgoing, local_reply) = process_outgoing_frame(&line);
                            if let Some(frame) = outgoing {
                                pending_outgoing = Some(frame);
                            }
                            if let Some(reply_bytes) = local_reply {
                                stdout_writer.write_all(&reply_bytes).await?;
                                stdout_writer.flush().await?;
                            }
                        }
                    }
                }
            }
        };

        match reconnected {
            Some(next_stream) => {
                stream = next_stream;
            }
            None => {
                return Err(anyhow::anyhow!(
                    "Keeper service did not come back within {}s after disconnect",
                    RECONNECT_MAX_WAIT.as_secs()
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

    struct RestartingMockClient {
        attempt: Arc<AtomicUsize>,
        second_ready: Arc<std::sync::atomic::AtomicBool>,
        seen_on_second: Arc<Mutex<Vec<String>>>,
    }

    impl LocalTransportClient for RestartingMockClient {
        fn connect<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _endpoint: &'life1 str,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = keeper_win_sandbox::Result<Box<dyn AsyncTransportStream>>,
                    > + Send
                    + 'async_trait,
            >,
        >
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            Box::pin(async move {
                let n = self.attempt.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    // First connection: serve `initialize` and then immediately close to simulate
                    // `KeeperRunner` stopping during an MSI upgrade.
                    let (client_end, server_end) = tokio::io::duplex(16 * 1024);
                    tokio::spawn(async move {
                        let mut reader = BufReader::new(server_end);
                        let mut line = String::new();
                        // Read keeper/profile
                        let _ = reader.read_line(&mut line).await;
                        line.clear();
                        // Read initialize
                        let _ = reader.read_line(&mut line).await;
                        let reply = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2025-03-26\"}}\n";
                        let _ = reader.get_mut().write_all(reply).await;
                        let _ = reader.get_mut().flush().await;
                        // Read notifications/initialized then drop to simulate runner stop.
                        line.clear();
                        let _ = reader.read_line(&mut line).await;
                    });
                    return Ok(Box::new(client_end) as Box<dyn AsyncTransportStream>);
                }
                if !self.second_ready.load(Ordering::SeqCst) {
                    return Err(keeper_win_sandbox::SandboxError::Ipc(
                        "runner restarting".into(),
                    ));
                }
                let (client_end, server_end) = tokio::io::duplex(16 * 1024);
                let seen = Arc::clone(&self.seen_on_second);
                tokio::spawn(async move {
                    let mut reader = BufReader::new(server_end);
                    loop {
                        let mut line = String::new();
                        match reader.read_line(&mut line).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {
                                let trimmed = line.trim().to_owned();
                                seen.lock().await.push(trimmed.clone());
                                if let Ok(v) = serde_json::from_str::<Value>(&trimmed) {
                                    match v.get("method").and_then(Value::as_str) {
                                        Some("initialize") => {
                                            let id = v.get("id").cloned().unwrap_or(Value::Null);
                                            let r = format!(
                                                "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"protocolVersion\":\"2025-03-26\"}}}}\n"
                                            );
                                            let _ = reader.get_mut().write_all(r.as_bytes()).await;
                                            let _ = reader.get_mut().flush().await;
                                        }
                                        Some("tools/call") => {
                                            let id = v.get("id").cloned().unwrap_or(Value::Null);
                                            let r = format!(
                                                "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"result\":{{\"ok\":true}}}}\n"
                                            );
                                            let _ = reader.get_mut().write_all(r.as_bytes()).await;
                                            let _ = reader.get_mut().flush().await;
                                        }
                                        Some("keeper/eof") => break,
                                        _ => {}
                                    }
                                }
                            }
                        }
                    }
                });
                Ok(Box::new(client_end) as Box<dyn AsyncTransportStream>)
            })
        }
    }

    #[tokio::test]
    async fn run_with_client_survives_runner_restart_and_resumes_mcp_session() {
        let second_ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let seen_on_second = Arc::new(Mutex::new(Vec::new()));
        let client = RestartingMockClient {
            attempt: Arc::new(AtomicUsize::new(0)),
            second_ready: Arc::clone(&second_ready),
            seen_on_second: Arc::clone(&seen_on_second),
        };

        let (mut host_stdin_w, proxy_stdin_r) = tokio::io::duplex(16 * 1024);
        let (proxy_stdout_w, host_stdout_r) = tokio::io::duplex(16 * 1024);
        let mut host_stdout = BufReader::new(host_stdout_r);

        let proxy_task = tokio::spawn(async move {
            run_with_client(
                &client,
                r"\\.\pipe\keeper-connect-test",
                proxy_stdin_r,
                proxy_stdout_w,
                Some("agent-profile-1"),
            )
            .await
        });

        // 1. Complete initial MCP handshake on connection #1.
        host_stdin_w
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{}}\n")
            .await
            .unwrap();
        let mut init_reply = String::new();
        host_stdout.read_line(&mut init_reply).await.unwrap();
        assert!(init_reply.contains("\"id\":1"));

        // Sending notifications/initialized causes connection #1 to close (simulating upgrade).
        host_stdin_w
            .write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n")
            .await
            .unwrap();

        // Bring "upgraded" KeeperRunner back online after 250ms.
        let ready_bg = Arc::clone(&second_ready);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(250)).await;
            ready_bg.store(true, Ordering::SeqCst);
        });

        // 2. Send a tools/call during/after the restart window; proxy must seamlessly reconnect,
        //    replay keeper/profile + initialize + notifications/initialized (without leaking a
        //    duplicate id:1 reply), and return id:2!
        tokio::time::sleep(Duration::from_millis(80)).await;
        host_stdin_w
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"discover\",\"arguments\":{}}}\n")
            .await
            .unwrap();

        let mut call_reply = String::new();
        tokio::time::timeout(
            Duration::from_secs(5),
            host_stdout.read_line(&mut call_reply),
        )
        .await
        .expect("must receive tools/call reply after reconnect")
        .unwrap();
        assert!(
            call_reply.contains("\"id\":2") && call_reply.contains("\"ok\":true"),
            "unexpected reply after reconnect: {call_reply}"
        );

        drop(host_stdin_w);
        proxy_task
            .await
            .unwrap()
            .expect("proxy exits cleanly on stdin EOF");

        let replayed = seen_on_second.lock().await;
        assert!(replayed.iter().any(|l| l.contains("\"keeper/profile\"")));
        assert!(replayed.iter().any(|l| l.contains("\"initialize\"")));
        assert!(replayed
            .iter()
            .any(|l| l.contains("\"notifications/initialized\"")));
    }
}
