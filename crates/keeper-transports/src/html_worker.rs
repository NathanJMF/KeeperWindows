//! Isolated subprocess HTML5 form inspection via script-disabled `scraper` DOM parsing.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use keeper_core::json_guard::{
    canonical_json_ascii, parse_strict_json_bytes, validate_json_value, REQUEST_MAX_DEPTH,
    RESULT_MAX_DEPTH,
};
use keeper_core::origin::{Destination, Scheme};
use keeper_core::protocol::RESPONSE_LIMIT;
use scraper::{Html, Selector};
use serde_json::{json, Map, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::time::timeout;
use url::Url;

use crate::contract::{BrowserFormRequest, BrowserFormResponse, TransportError};

const MAX_HTML_INPUT_BYTES: usize = 2 * 1024 * 1024;
const MAX_WORKER_FRAME_BYTES: usize = 4 * 1024 * 1024;
const WORKER_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_FORMS: usize = 64;
const MAX_INPUTS_PER_FORM: usize = 128;

#[cfg(windows)]
const HTML_WORKER_BIN_NAME: &str = "keeper-html-worker.exe";
#[cfg(not(windows))]
const HTML_WORKER_BIN_NAME: &str = "keeper-html-worker";

/// Runs isolated subprocess HTML form extraction by spawning `keeper-html-worker`
/// over strict JSON stdio IPC with cleared environment variables.
pub async fn inspect_html_forms(
    request: &BrowserFormRequest,
    worker_path_override: Option<&Path>,
) -> Result<BrowserFormResponse, TransportError> {
    Destination::parse(&request.url, &[Scheme::Https]).map_err(|e| {
        TransportError::InvalidUsage(format!("invalid browser form inspection URL: {e}"))
    })?;

    if request.html_bytes.len() > MAX_HTML_INPUT_BYTES {
        return Err(TransportError::TooLarge);
    }

    let worker_exe = resolve_worker_executable(worker_path_override)?;
    let req_val = serde_json::to_value(request).map_err(|e| {
        TransportError::InvalidUsage(format!("failed to serialize BrowserFormRequest: {e}"))
    })?;
    let payload_line = canonical_json_ascii(&req_val).map_err(|e| {
        TransportError::InvalidUsage(format!("request violates strict JSON rules: {e}"))
    })?;
    if payload_line.len() > MAX_WORKER_FRAME_BYTES {
        return Err(TransportError::TooLarge);
    }

    let mut cmd = Command::new(&worker_exe);
    cmd.env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd.spawn().map_err(|e| {
        TransportError::Unavailable(format!(
            "failed to spawn keeper-html-worker ({}): {e}",
            worker_exe.display()
        ))
    })?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| TransportError::Unavailable("missing worker stdin pipe".to_string()))?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| TransportError::Unavailable("missing worker stdout pipe".to_string()))?;

    let io_future = async move {
        stdin
            .write_all(payload_line.as_bytes())
            .await
            .map_err(|e| TransportError::Unavailable(format!("worker stdin write failed: {e}")))?;
        stdin
            .write_all(b"\n")
            .await
            .map_err(|e| TransportError::Unavailable(format!("worker stdin write failed: {e}")))?;
        stdin
            .shutdown()
            .await
            .map_err(|e| TransportError::Unavailable(format!("worker stdin close failed: {e}")))?;
        drop(stdin);

        let mut out_bytes = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            let n = stdout.read(&mut chunk).await.map_err(|e| {
                TransportError::Unavailable(format!("worker stdout read failed: {e}"))
            })?;
            if n == 0 {
                break;
            }
            if out_bytes.len().saturating_add(n) > RESPONSE_LIMIT {
                return Err(TransportError::TooLarge);
            }
            out_bytes.extend_from_slice(&chunk[..n]);
        }

        let status = child
            .wait()
            .await
            .map_err(|e| TransportError::Unavailable(format!("worker wait failed: {e}")))?;
        if !status.success() {
            return Err(TransportError::Unavailable(format!(
                "keeper-html-worker exited with status {status}"
            )));
        }

        let val = parse_strict_json_bytes(&out_bytes, RESULT_MAX_DEPTH).map_err(|e| {
            TransportError::Unavailable(format!("worker returned invalid JSON: {e}"))
        })?;
        let resp: BrowserFormResponse = serde_json::from_value(val).map_err(|e| {
            TransportError::Unavailable(format!("worker returned malformed form response: {e}"))
        })?;
        Ok(resp)
    };

    timeout(WORKER_TIMEOUT, io_future)
        .await
        .map_err(|_| TransportError::Timeout)?
}

/// Resolves the `keeper-html-worker` executable path from explicit override,
/// test harness env var, sibling directory, or parent directory of test binary (`target/debug`).
pub fn resolve_worker_executable(override_path: Option<&Path>) -> Result<PathBuf, TransportError> {
    if let Some(p) = override_path {
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
        return Err(TransportError::Unavailable(format!(
            "configured keeper-html-worker not found at {}",
            p.display()
        )));
    }

    if let Some(env_path) = std::env::var_os("CARGO_BIN_EXE_keeper-html-worker") {
        let p = PathBuf::from(env_path);
        if p.is_file() {
            return Ok(p);
        }
    }

    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join(HTML_WORKER_BIN_NAME);
            if sibling.is_file() {
                return Ok(sibling);
            }
            if let Some(parent) = dir.parent() {
                let target_bin = parent.join(HTML_WORKER_BIN_NAME);
                if target_bin.is_file() {
                    return Ok(target_bin);
                }
            }
        }
    }

    Err(TransportError::Unavailable(format!(
        "unable to locate {HTML_WORKER_BIN_NAME} executable"
    )))
}

/// Entrypoint logic invoked by the `keeper-html-worker` binary.
///
/// Reads a single strict JSON [`BrowserFormRequest`] from `reader`, parses static HTML
/// with scripting disabled via [`extract_forms_from_html`], and writes strict JSON
/// [`BrowserFormResponse`] to `writer`.
pub fn run_worker_stdio<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
) -> Result<(), TransportError> {
    let mut input = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = reader
            .read(&mut chunk)
            .map_err(|e| TransportError::Unavailable(format!("stdin read failed: {e}")))?;
        if n == 0 {
            break;
        }
        if input.len().saturating_add(n) > MAX_WORKER_FRAME_BYTES {
            return Err(TransportError::TooLarge);
        }
        input.extend_from_slice(&chunk[..n]);
    }

    let trimmed_str = std::str::from_utf8(&input)
        .map_err(|_| TransportError::InvalidUsage("worker input must be UTF-8 JSON".to_string()))?
        .trim();
    let val = parse_strict_json_bytes(trimmed_str.as_bytes(), REQUEST_MAX_DEPTH)
        .map_err(|e| TransportError::InvalidUsage(format!("invalid JSON request frame: {e}")))?;
    let req: BrowserFormRequest = serde_json::from_value(val)
        .map_err(|e| TransportError::InvalidUsage(format!("malformed BrowserFormRequest: {e}")))?;

    Destination::parse(&req.url, &[Scheme::Https])
        .map_err(|e| TransportError::InvalidUsage(format!("invalid request URL: {e}")))?;
    if req.html_bytes.len() > MAX_HTML_INPUT_BYTES {
        return Err(TransportError::TooLarge);
    }

    let mut response = extract_forms_from_html(&req.url, &req.html_bytes)?;
    if let Some(ref target_id) = req.check_element_id {
        response.element_id_count = Some(count_elements_with_id(&req.html_bytes, target_id));
    }
    let out_val = serde_json::to_value(&response)
        .map_err(|e| TransportError::Unavailable(format!("response serialization failed: {e}")))?;
    validate_json_value(&out_val, RESULT_MAX_DEPTH)
        .map_err(|e| TransportError::Unavailable(format!("invalid output JSON: {e}")))?;
    let line = canonical_json_ascii(&out_val)
        .map_err(|e| TransportError::Unavailable(format!("canonical JSON encode failed: {e}")))?;
    if line.len() > RESPONSE_LIMIT {
        return Err(TransportError::TooLarge);
    }

    writer
        .write_all(line.as_bytes())
        .and_then(|_| writer.write_all(b"\n"))
        .and_then(|_| writer.flush())
        .map_err(|e| TransportError::Unavailable(format!("stdout write failed: {e}")))?;
    Ok(())
}

/// Pure script-disabled HTML5 DOM extraction of `<form>` actions, methods, and inputs.
pub fn extract_forms_from_html(
    page_url: &str,
    html_bytes: &[u8],
) -> Result<BrowserFormResponse, TransportError> {
    if html_bytes.len() > MAX_HTML_INPUT_BYTES {
        return Err(TransportError::TooLarge);
    }
    let html_str = String::from_utf8_lossy(html_bytes);
    let document = Html::parse_document(&html_str);

    let page_parsed = Url::parse(page_url).map_err(|_| {
        TransportError::InvalidUsage("invalid page URL for base resolution".to_string())
    })?;
    let effective_base = resolve_same_origin_base(&document, &page_parsed).unwrap_or(page_parsed);

    let form_selector = Selector::parse("form").expect("valid static CSS selector");
    let control_selector =
        Selector::parse("input, select, textarea, button").expect("valid static CSS selector");

    let mut forms = Vec::new();
    for (idx, form_el) in document.select(&form_selector).take(MAX_FORMS).enumerate() {
        let attr = form_el.value();
        let form_id = attr.attr("id").map(|s| truncate_attr(s, 256));
        let form_name = attr.attr("name").map(|s| truncate_attr(s, 256));
        let method = attr
            .attr("method")
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|m| !m.is_empty())
            .unwrap_or_else(|| "GET".to_string());

        let action = resolve_form_action(attr.attr("action"), &effective_base);

        let mut inputs = Vec::new();
        for ctrl in form_el.select(&control_selector).take(MAX_INPUTS_PER_FORM) {
            let tag = ctrl.value().name();
            let c_attr = ctrl.value();
            let input_type = match tag {
                "input" => c_attr
                    .attr("type")
                    .map(|t| t.trim().to_ascii_lowercase())
                    .filter(|t| !t.is_empty())
                    .unwrap_or_else(|| "text".to_string()),
                "button" => c_attr
                    .attr("type")
                    .map(|t| t.trim().to_ascii_lowercase())
                    .filter(|t| !t.is_empty())
                    .unwrap_or_else(|| "submit".to_string()),
                other => other.to_string(),
            };

            let mut item = Map::new();
            item.insert("tag".to_string(), Value::String(tag.to_string()));
            item.insert("type".to_string(), Value::String(input_type.clone()));
            if let Some(name) = c_attr.attr("name") {
                item.insert("name".to_string(), Value::String(truncate_attr(name, 256)));
            }
            if let Some(id) = c_attr.attr("id") {
                item.insert("id".to_string(), Value::String(truncate_attr(id, 256)));
            }
            if tag == "input" && input_type == "hidden" {
                let val = c_attr.attr("value").unwrap_or("");
                item.insert("value".to_string(), Value::String(truncate_attr(val, 1024)));
            }
            if let Some(ac) = c_attr.attr("autocomplete") {
                item.insert(
                    "autocomplete".to_string(),
                    Value::String(truncate_attr(ac, 128)),
                );
            }
            item.insert(
                "required".to_string(),
                Value::Bool(c_attr.attr("required").is_some()),
            );
            item.insert(
                "disabled".to_string(),
                Value::Bool(c_attr.attr("disabled").is_some()),
            );
            inputs.push(Value::Object(item));
        }

        forms.push(json!({
            "index": idx,
            "id": form_id,
            "name": form_name,
            "method": method,
            "action": action,
            "inputs": inputs,
        }));
    }

    Ok(BrowserFormResponse {
        url: page_url.to_string(),
        forms,
        element_id_count: None,
    })
}

/// Counts elements with exact `id == target_id` in static HTML using script-disabled DOM parsing.
pub fn count_elements_with_id(html_bytes: &[u8], target_id: &str) -> usize {
    if html_bytes.len() > MAX_HTML_INPUT_BYTES || target_id.is_empty() {
        return 0;
    }
    let html_str = String::from_utf8_lossy(html_bytes);
    let document = Html::parse_document(&html_str);
    let selector = Selector::parse("[id]").expect("valid static CSS selector");
    document
        .select(&selector)
        .filter(|el| el.value().attr("id") == Some(target_id))
        .count()
}

fn resolve_same_origin_base(doc: &Html, page: &Url) -> Option<Url> {
    let base_sel = Selector::parse("base[href]").ok()?;
    let href = doc.select(&base_sel).next()?.value().attr("href")?.trim();
    let candidate = page.join(href).ok()?;
    if candidate.scheme() == "https" && candidate.origin() == page.origin() {
        Some(candidate)
    } else {
        None
    }
}

fn resolve_form_action(raw_action: Option<&str>, base: &Url) -> Option<String> {
    let raw = raw_action.map(str::trim).unwrap_or("");
    if raw.is_empty() {
        return Some(base.as_str().to_string());
    }
    let lowered = raw.to_ascii_lowercase();
    if lowered.starts_with("javascript:")
        || lowered.starts_with("data:")
        || lowered.starts_with("vbscript:")
    {
        return None;
    }
    let resolved = base.join(raw).ok()?;
    if matches!(resolved.scheme(), "https" | "http") {
        Some(resolved.into())
    } else {
        None
    }
}

fn truncate_attr(raw: &str, max_chars: usize) -> String {
    raw.chars()
        .filter(|ch| !ch.is_control())
        .take(max_chars)
        .collect()
}
