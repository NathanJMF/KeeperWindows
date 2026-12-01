//! Stdio <-> Named Pipe (`LocalTransport`) JSON-RPC 2.0 proxy for `keeper-connect`.
//!
//! Handles `--profile` startup `keeper/profile` notifications, `tools/list` schema
//! injection of `input_path` onto `use_password` and `ssh_upload`, and `tools/call`
//! local regular-file validation and base64 encoding (`input_path` -> `input_base64`).

use std::fs::OpenOptions;
use std::io::Read;
use std::path::Path;
use std::sync::{Arc, OnceLock};

use base64::engine::general_purpose::STANDARD as B64_STANDARD;
use base64::Engine;
use regex::Regex;
use serde_json::{json, Map, Value};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::Mutex;

use keeper_core::protocol::{
    encode_ndjson_frame, MAX_LINE_BYTES as CORE_MAX_LINE_BYTES, UPLOAD_LIMIT,
};
use keeper_win_sandbox::ipc::{AsyncTransportStream, LocalTransportClient};

use crate::schemas::{input_path_schema, INPUT_PATH_TOOLS, PROFILE_NAME_PATTERN};

/// Maximum `input_path` file size in bytes (8 MiB, matching `UPLOAD_LIMIT`).
pub const MAX_INPUT_BYTES: usize = UPLOAD_LIMIT;
/// Maximum stdio JSON-RPC proxy line size in bytes (16 MiB).
pub const MAX_LINE_BYTES: usize = CORE_MAX_LINE_BYTES;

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
    if fmeta.len() > MAX_INPUT_BYTES as u64 {
        return Err("input_path file exceeds the 8 MiB limit.");
    }

    let mut data = Vec::with_capacity((fmeta.len() as usize).min(MAX_INPUT_BYTES));
    let mut limited = file.take((MAX_INPUT_BYTES as u64) + 1);
    limited
        .read_to_end(&mut data)
        .map_err(|_| "Could not read input_path.")?;

    if data.is_empty() {
        return Err("input_path file must not be empty.");
    }
    if data.len() > MAX_INPUT_BYTES {
        return Err("input_path file exceeds the 8 MiB limit.");
    }
    Ok(data)
}

/// Processes one outgoing client->pipe JSON-RPC line, rewriting `input_path` into
/// `input_base64` on `use_password` and `ssh_upload` or returning a local tool error.
///
/// Returns `(outgoing_to_pipe, local_reply_to_stdout)`.
pub fn process_outgoing_line(line: &[u8]) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    let Ok(req_str) = std::str::from_utf8(line) else {
        return (Some(line.to_vec()), None);
    };
    let Ok(mut req) = serde_json::from_str::<Value>(req_str) else {
        return (Some(line.to_vec()), None);
    };
    let Some(req_obj) = req.as_object_mut() else {
        return (Some(line.to_vec()), None);
    };
    if req_obj.get("method").and_then(Value::as_str) != Some("tools/call") {
        return (Some(line.to_vec()), None);
    }
    let req_id = req_obj.get("id").cloned();
    let Some(params_obj) = req_obj.get_mut("params").and_then(Value::as_object_mut) else {
        return (Some(line.to_vec()), None);
    };
    let Some(tool_name) = params_obj.get("name").and_then(Value::as_str) else {
        return (Some(line.to_vec()), None);
    };
    if !INPUT_PATH_TOOLS.contains(&tool_name) {
        return (Some(line.to_vec()), None);
    }
    let Some(args_obj) = params_obj
        .get_mut("arguments")
        .and_then(Value::as_object_mut)
    else {
        return (Some(line.to_vec()), None);
    };
    if !args_obj.contains_key("input_path") {
        return (Some(line.to_vec()), None);
    }
    let error_reply = |msg: &str| -> (Option<Vec<u8>>, Option<Vec<u8>>) {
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

    let data = match read_regular_input_file(path_str) {
        Ok(bytes) => bytes,
        Err(msg) => return error_reply(msg),
    };

    args_obj.remove("input_path");
    args_obj.insert(
        "input_base64".to_owned(),
        Value::String(B64_STANDARD.encode(&data)),
    );

    match encode_ndjson_frame(&req, MAX_LINE_BYTES) {
        Ok(encoded) => (Some(encoded), None),
        Err(_) => error_reply("Message exceeds maximum size limit."),
    }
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
                    let (outgoing, local_reply) = process_outgoing_line(&line);
                    if let Some(out_bytes) = outgoing {
                        if pipe_write.write_all(&out_bytes).await.is_err()
                            || pipe_write.flush().await.is_err()
                        {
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

/// Connects to `endpoint` via `client` and proxies `stdin`/`stdout` until completion.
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
    if let Some(name) = profile {
        validate_profile_name(name).map_err(|m| anyhow::anyhow!(m))?;
    }
    let stream: Box<dyn AsyncTransportStream> = client.connect(endpoint).await?;
    proxy(stdin_reader, stdout_writer, stream, profile).await?;
    Ok(())
}
