//! Fire-and-forget `https` / `https_body` secret injection with zero body return.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, USER_AGENT};
use http::{HeaderMap, HeaderValue, Method};
use keeper_core::origin::{Destination, Scheme};
use keeper_core::protocol::HTTPS_UPLOAD_LIMIT;
use keeper_core::scrub::{scrub_error_text, DEFAULT_SCRUB_MAX_LEN};
use keeper_core::totp::validate_custom_attr_name;
use keeper_core::usage::HTTPS_BODY_LIMIT;
use serde_json::{Map, Value};
use url::{form_urlencoded, Url};
use zeroize::Zeroizing;

use crate::contract::{
    BrowserFormRequest, BrowserSignInSpec, HttpsActionRequest, HttpsActionResponse, SecretMaterial,
    TransportError,
};
use crate::html_worker::{count_elements_with_id, extract_forms_from_html, inspect_html_forms};
use crate::tls::{
    build_multipart_body, execute_pinned_https, execute_pinned_https_raw_status,
    method_allows_body, parse_http_method, parse_safe_header_name, parse_safe_header_value,
    resolve_pin_for_origin, validate_http_query, TlsTrustOptions, DEFAULT_HTTPS_TIMEOUT_SECS,
    MAX_HTTPS_TIMEOUT_SECS,
};

const USER_AGENT_STR: &str = "keeper-agent/1";
const BROWSER_HTML_LIMIT: usize = 128 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActionAuthMode {
    Basic,
    Bearer,
    Template,
}

/// Executes an approved `https`, `https_body`, or `browser` credential injection request,
/// discarding any response body and returning status plus presented TLS leaf pin.
pub async fn execute_https_action(
    request: &HttpsActionRequest,
    trust: &TlsTrustOptions,
) -> Result<HttpsActionResponse, TransportError> {
    execute_https_action_with_worker(request, trust, None).await
}

/// Variant of [`execute_https_action`] allowing an explicit `keeper-html-worker` executable path
/// for `browser` form sign-ins.
pub async fn execute_https_action_with_worker(
    request: &HttpsActionRequest,
    trust: &TlsTrustOptions,
    html_worker_path: Option<&Path>,
) -> Result<HttpsActionResponse, TransportError> {
    let usage = request.usage_type.trim().to_ascii_lowercase();
    if usage == "browser" || usage == "browser_form_post" || request.browser.is_some() {
        return execute_browser_sign_in(request, trust, html_worker_path).await;
    }

    let dest = Destination::parse(&request.url, &[Scheme::Https]).map_err(|e| {
        TransportError::InvalidUsage(format!("invalid HTTPS action target URL: {e}"))
    })?;
    let origin = Destination {
        scheme: Scheme::Https,
        host: dest.host.clone(),
        port: dest.port,
        path: "/".to_string(),
    }
    .url();

    let expected_pin = resolve_pin_for_origin(
        &origin,
        request.certificate_sha256.as_deref(),
        &request.pinned_certificates,
    )?;

    let body_kind_count = usize::from(request.json_body.is_some())
        + usize::from(request.form_body.is_some())
        + usize::from(request.raw_body.is_some())
        + usize::from(request.multipart.is_some());
    if body_kind_count > 1 {
        return Err(TransportError::InvalidUsage(
            "specify at most one of json_body, form_body, raw_body, or multipart".to_string(),
        ));
    }
    let has_body = body_kind_count > 0 || request.upload_bytes.is_some();

    let default_method = if has_body { Method::POST } else { Method::GET };
    let method = parse_http_method(&request.method, default_method)?;

    if has_body && !method_allows_body(&method) {
        return Err(TransportError::InvalidUsage(format!(
            "HTTP method {method} does not allow a request body"
        )));
    }

    validate_http_query(&request.query)?;

    let mode = infer_auth_mode(request)?;
    let headers = build_action_headers(request, mode)?;
    let (body, default_content_type) = build_action_body(request, mode)?;

    let mut final_headers = headers;
    if let Some(ct) = default_content_type {
        let hv = parse_safe_header_value("Content-Type", &ct)?;
        if request.multipart.is_some()
            || request
                .raw_body
                .as_ref()
                .and_then(|r| r.content_type.as_ref())
                .is_some()
            || !final_headers.contains_key(CONTENT_TYPE)
        {
            final_headers.insert(CONTENT_TYPE, hv);
        }
    }
    if !final_headers.contains_key(USER_AGENT) {
        final_headers.insert(USER_AGENT, HeaderValue::from_static(USER_AGENT_STR));
    }

    let path_and_query = append_query_to_path(&dest.path, &request.query)?;
    let timeout_secs = clamp_timeout_secs(request.timeout_secs);

    let spec = crate::tls::HttpRequestSpec {
        destination: dest,
        path_and_query,
        method,
        headers: final_headers,
        body: body.to_vec(),
        expected_pin,
        timeout_duration: Duration::from_secs(timeout_secs),
        max_response_bytes: 0,
        discard_body: true,
    };

    match execute_pinned_https(spec, trust).await {
        Ok(resp) => Ok(HttpsActionResponse {
            status: resp.status,
            certificate_fingerprint: resp.certificate_fingerprint,
        }),
        Err(TransportError::HttpStatus { status, body }) => {
            let scrubbed = scrub_body_for_secret(body.as_deref(), &request.secret);
            Err(TransportError::HttpStatus {
                status,
                body: scrubbed,
            })
        }
        Err(other) => Err(other),
    }
}

fn scrub_body_for_secret(raw: Option<&str>, secret: &SecretMaterial) -> Option<String> {
    let text = raw?;
    if text.is_empty() {
        return None;
    }
    let mut forbidden: Vec<&str> = Vec::new();
    if !secret.password.is_empty() {
        forbidden.push(secret.password.as_str());
    }
    if let Some(totp) = &secret.totp_code {
        if !totp.is_empty() {
            forbidden.push(totp.as_str());
        }
    }
    for v in secret.custom_attributes.values() {
        if !v.is_empty() {
            forbidden.push(v.as_str());
        }
    }
    for v in &secret.forbidden_variants {
        if !v.is_empty() {
            forbidden.push(v.as_str());
        }
    }
    let cleaned = scrub_error_text(text, forbidden, DEFAULT_SCRUB_MAX_LEN);
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

async fn execute_browser_sign_in(
    request: &HttpsActionRequest,
    trust: &TlsTrustOptions,
    html_worker_path: Option<&Path>,
) -> Result<HttpsActionResponse, TransportError> {
    let browser: &BrowserSignInSpec = request.browser.as_ref().ok_or_else(|| {
        TransportError::InvalidUsage(
            "browser sign-in requires form_id, submit_url, username_field, password_field, and success_id"
                .to_string(),
        )
    })?;

    if request.secret.username.is_empty()
        || request.secret.password.is_empty()
        || request.secret.username.len() > 4096
        || request.secret.password.len() > 4096
    {
        return Err(TransportError::InvalidUsage(
            "The entry requires a username and password for browser sign-in.".to_string(),
        ));
    }

    let login_dest = Destination::parse(&request.url, &[Scheme::Https])
        .map_err(|e| TransportError::InvalidUsage(format!("invalid browser sign-in URL: {e}")))?;
    let submit_dest = Destination::parse(&browser.submit_url, &[Scheme::Https])
        .map_err(|e| TransportError::InvalidUsage(format!("invalid browser submit_url: {e}")))?;
    if (submit_dest.host.as_str(), submit_dest.port) != (login_dest.host.as_str(), login_dest.port)
    {
        return Err(TransportError::InvalidUsage(
            "Login, submit, and success pages must share the same HTTPS origin.".to_string(),
        ));
    }
    let success_dest = match browser
        .success_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(su) => {
            let dest = Destination::parse(su, &[Scheme::Https]).map_err(|e| {
                TransportError::InvalidUsage(format!("invalid browser success_url: {e}"))
            })?;
            if (dest.host.as_str(), dest.port) != (login_dest.host.as_str(), login_dest.port) {
                return Err(TransportError::InvalidUsage(
                    "Login, submit, and success pages must share the same HTTPS origin."
                        .to_string(),
                ));
            }
            Some(dest)
        }
        None => None,
    };

    let origin = Destination {
        scheme: Scheme::Https,
        host: login_dest.host.clone(),
        port: login_dest.port,
        path: "/".to_string(),
    }
    .url();
    let expected_pin = resolve_pin_for_origin(
        &origin,
        request.certificate_sha256.as_deref(),
        &request.pinned_certificates,
    )?;
    let timeout_dur = Duration::from_secs(clamp_timeout_secs(request.timeout_secs));
    let mut cookies: BTreeMap<String, String> = BTreeMap::new();

    // Step 1: Pinned GET login page
    let mut get_headers = HeaderMap::new();
    get_headers.insert(USER_AGENT, HeaderValue::from_static(USER_AGENT_STR));
    let get_spec = crate::tls::HttpRequestSpec {
        destination: login_dest.clone(),
        path_and_query: login_dest.path.clone(),
        method: Method::GET,
        headers: get_headers,
        body: Vec::new(),
        expected_pin: expected_pin.clone(),
        timeout_duration: timeout_dur,
        max_response_bytes: BROWSER_HTML_LIMIT,
        discard_body: false,
    };
    let get_resp = execute_pinned_https_raw_status(get_spec, trust).await?;
    if get_resp.status != 200 {
        return Err(TransportError::http_status(get_resp.status));
    }
    merge_set_cookies(&mut cookies, &get_resp.set_cookies);

    // Step 2: Inspect HTML forms via keeper-html-worker (with script-disabled in-process fallback).
    let form_req = BrowserFormRequest {
        url: login_dest.url(),
        html_bytes: get_resp.body,
        check_element_id: None,
    };
    let form_resp = match inspect_html_forms(&form_req, html_worker_path).await {
        Ok(resp) => resp,
        Err(_) => extract_forms_from_html(&form_req.url, &form_req.html_bytes)?,
    };

    let hidden_fields = extract_verified_hidden_fields(&form_resp.forms, browser, &submit_dest)?;

    // Step 3: Build x-www-form-urlencoded submission payload with hidden fields + stored credentials.
    let encoded_body = {
        let mut serializer = form_urlencoded::Serializer::new(String::new());
        for (k, v) in &hidden_fields {
            serializer.append_pair(k, v);
        }
        serializer.append_pair(&browser.username_field, &request.secret.username);
        serializer.append_pair(&browser.password_field, request.secret.password.as_str());
        Zeroizing::new(serializer.finish())
    };
    if encoded_body.len() > HTTPS_BODY_LIMIT {
        return Err(TransportError::TooLarge);
    }

    // Step 4: Pinned POST submit_url with cookies.
    let mut post_headers = HeaderMap::new();
    post_headers.insert(USER_AGENT, HeaderValue::from_static(USER_AGENT_STR));
    post_headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    attach_cookie_header(&mut post_headers, &cookies)?;

    let post_spec = crate::tls::HttpRequestSpec {
        destination: submit_dest.clone(),
        path_and_query: submit_dest.path.clone(),
        method: Method::POST,
        headers: post_headers,
        body: encoded_body.as_bytes().to_vec(),
        expected_pin: expected_pin.clone(),
        timeout_duration: timeout_dur,
        max_response_bytes: BROWSER_HTML_LIMIT,
        discard_body: false,
    };
    let post_resp = execute_pinned_https_raw_status(post_spec, trust).await?;
    merge_set_cookies(&mut cookies, &post_resp.set_cookies);

    let (final_url, final_html, final_status, cert_fp) = if (400..500).contains(&post_resp.status) {
        return Err(TransportError::http_status(post_resp.status));
    } else if matches!(post_resp.status, 302 | 303) {
        let Some(ref sdest) = success_dest else {
            return Err(TransportError::Unavailable(
                "Browser sign-in redirected without a configured success_url.".to_string(),
            ));
        };
        let location = post_resp.headers.get("location").ok_or_else(|| {
            TransportError::Unavailable(
                "Browser sign-in redirect missing Location header.".to_string(),
            )
        })?;
        let base_url = Url::parse(&submit_dest.url()).map_err(|_| {
            TransportError::Unavailable("Invalid submit URL base for redirect.".to_string())
        })?;
        let resolved = base_url.join(location).map_err(|_| {
            TransportError::Unavailable("Invalid browser sign-in redirect Location.".to_string())
        })?;
        let resolved_dest =
            Destination::parse(resolved.as_str(), &[Scheme::Https]).map_err(|_| {
                TransportError::Unavailable("Browser sign-in redirect escaped HTTPS.".to_string())
            })?;
        if resolved_dest.url() != sdest.url() {
            return Err(TransportError::Unavailable(
                "Browser sign-in redirected to an unexpected destination.".to_string(),
            ));
        }

        let mut succ_headers = HeaderMap::new();
        succ_headers.insert(USER_AGENT, HeaderValue::from_static(USER_AGENT_STR));
        attach_cookie_header(&mut succ_headers, &cookies)?;
        let succ_spec = crate::tls::HttpRequestSpec {
            destination: sdest.clone(),
            path_and_query: sdest.path.clone(),
            method: Method::GET,
            headers: succ_headers,
            body: Vec::new(),
            expected_pin,
            timeout_duration: timeout_dur,
            max_response_bytes: BROWSER_HTML_LIMIT,
            discard_body: false,
        };
        let succ_resp = execute_pinned_https_raw_status(succ_spec, trust).await?;
        if succ_resp.status != 200 {
            return Err(TransportError::http_status(succ_resp.status));
        }
        (
            sdest.url(),
            succ_resp.body,
            200u16,
            succ_resp
                .certificate_fingerprint
                .or(post_resp.certificate_fingerprint)
                .or(get_resp.certificate_fingerprint),
        )
    } else if (200..300).contains(&post_resp.status) {
        (
            submit_dest.url(),
            post_resp.body,
            post_resp.status,
            post_resp
                .certificate_fingerprint
                .or(get_resp.certificate_fingerprint),
        )
    } else {
        return Err(TransportError::Unavailable(format!(
            "Browser sign-in returned unexpected HTTP status {}.",
            post_resp.status
        )));
    };

    // Step 5: Verify unique presence of `success_id` in final HTML document.
    let verify_req = BrowserFormRequest {
        url: final_url,
        html_bytes: final_html,
        check_element_id: Some(browser.success_id.clone()),
    };
    let count = match inspect_html_forms(&verify_req, html_worker_path).await {
        Ok(resp) => resp
            .element_id_count
            .unwrap_or_else(|| count_elements_with_id(&verify_req.html_bytes, &browser.success_id)),
        Err(_) => count_elements_with_id(&verify_req.html_bytes, &browser.success_id),
    };
    if count != 1 {
        return Err(TransportError::Unavailable(format!(
            "Browser sign-in confirmation element '{}' was not uniquely present.",
            browser.success_id
        )));
    }

    Ok(HttpsActionResponse {
        status: final_status,
        certificate_fingerprint: cert_fp,
    })
}

fn merge_set_cookies(jar: &mut BTreeMap<String, String>, set_cookies: &[String]) {
    for raw in set_cookies {
        let Some(first) = raw.split(';').next() else {
            continue;
        };
        if let Some((name, val)) = first.split_once('=') {
            let n = name.trim();
            let v = val.trim();
            if !n.is_empty() && !n.contains(['\r', '\n', '\0']) && !v.contains(['\r', '\n', '\0']) {
                jar.insert(n.to_owned(), v.to_owned());
            }
        }
    }
}

fn attach_cookie_header(
    headers: &mut HeaderMap,
    jar: &BTreeMap<String, String>,
) -> Result<(), TransportError> {
    if jar.is_empty() {
        return Ok(());
    }
    let joined = jar
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("; ");
    let hv = HeaderValue::from_str(&joined)
        .map_err(|_| TransportError::Unavailable("Invalid cookie header value.".to_string()))?;
    headers.insert(COOKIE, hv);
    Ok(())
}

fn extract_verified_hidden_fields(
    forms: &[Value],
    browser: &BrowserSignInSpec,
    submit_dest: &Destination,
) -> Result<Vec<(String, String)>, TransportError> {
    let matching: Vec<&Value> = forms
        .iter()
        .filter(|f| f.get("id").and_then(Value::as_str) == Some(browser.form_id.as_str()))
        .collect();
    if matching.len() != 1 {
        return Err(TransportError::Unavailable(format!(
            "No unique sign-in form with id '{}'.",
            browser.form_id
        )));
    }
    let form = matching[0];
    let action_url = form.get("action").and_then(Value::as_str).ok_or_else(|| {
        TransportError::Unavailable("Sign-in form has no valid HTTPS action.".to_string())
    })?;
    let action_dest = Destination::parse(action_url, &[Scheme::Https]).map_err(|_| {
        TransportError::Unavailable("Sign-in form action is not a valid HTTPS URL.".to_string())
    })?;
    if action_dest.url() != submit_dest.url() {
        return Err(TransportError::Unavailable(
            "The sign-in form targets an unapproved endpoint.".to_string(),
        ));
    }

    let inputs = form
        .get("inputs")
        .and_then(Value::as_array)
        .ok_or_else(|| TransportError::Unavailable("Sign-in form missing inputs.".to_string()))?;

    let mut has_user = false;
    let mut has_pass = false;
    let mut seen_names: BTreeSet<String> = BTreeSet::new();
    seen_names.insert(browser.username_field.clone());
    seen_names.insert(browser.password_field.clone());

    let mut hidden: Vec<(String, String)> = Vec::new();
    for inp in inputs {
        if inp.get("disabled").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        let Some(name) = inp.get("name").and_then(Value::as_str) else {
            continue;
        };
        if name == browser.username_field {
            has_user = true;
            continue;
        }
        if name == browser.password_field {
            has_pass = true;
            continue;
        }
        if inp.get("tag").and_then(Value::as_str) == Some("input")
            && inp.get("type").and_then(Value::as_str) == Some("hidden")
        {
            if hidden.len() >= 16
                || name.is_empty()
                || name.len() > 80
                || !name.bytes().all(|b| (0x20..=0x7e).contains(&b))
                || !seen_names.insert(name.to_owned())
            {
                return Err(TransportError::Unavailable(
                    "Unsupported sign-in form hidden controls.".to_string(),
                ));
            }
            let val = inp.get("value").and_then(Value::as_str).unwrap_or("");
            if val.len() > 1024 || val.contains('\0') {
                return Err(TransportError::Unavailable(
                    "Unsupported sign-in form hidden value.".to_string(),
                ));
            }
            hidden.push((name.to_owned(), val.to_owned()));
        }
    }

    if !has_user || !has_pass {
        return Err(TransportError::Unavailable(
            "Sign-in form is missing configured username or password input.".to_string(),
        ));
    }
    Ok(hidden)
}

fn clamp_timeout_secs(secs: u64) -> u64 {
    if secs == 0 {
        DEFAULT_HTTPS_TIMEOUT_SECS
    } else {
        secs.min(MAX_HTTPS_TIMEOUT_SECS)
    }
}

fn infer_auth_mode(request: &HttpsActionRequest) -> Result<ActionAuthMode, TransportError> {
    let usage = request.usage_type.trim().to_ascii_lowercase();
    match usage.as_str() {
        "bearer" | "https_bearer_get" | "bearer_get" => Ok(ActionAuthMode::Bearer),
        "basic" | "https_basic_get" | "basic_get" => Ok(ActionAuthMode::Basic),
        "template" | "https_body" | "https_credential_template" => Ok(ActionAuthMode::Template),
        "" | "https" | "https_get" => {
            if has_placeholders_in_request(request) {
                Ok(ActionAuthMode::Template)
            } else {
                Ok(ActionAuthMode::Basic)
            }
        }
        other => Err(TransportError::InvalidUsage(format!(
            "unsupported HTTPS action usage_type '{other}'"
        ))),
    }
}

fn has_placeholders_in_request(request: &HttpsActionRequest) -> bool {
    if request.headers.values().any(|v| v.contains("{{")) {
        return true;
    }
    if let Some(form) = &request.form_body {
        if form.values().any(|v| v.contains("{{")) {
            return true;
        }
    }
    if let Some(json_val) = &request.json_body {
        if json_contains_placeholder(json_val) {
            return true;
        }
    }
    false
}

fn json_contains_placeholder(value: &Value) -> bool {
    match value {
        Value::String(s) => s.contains("{{"),
        Value::Array(arr) => arr.iter().any(json_contains_placeholder),
        Value::Object(obj) => obj.values().any(json_contains_placeholder),
        _ => false,
    }
}

fn build_action_headers(
    request: &HttpsActionRequest,
    mode: ActionAuthMode,
) -> Result<HeaderMap, TransportError> {
    if request.headers.len() > 16 {
        return Err(TransportError::InvalidUsage(
            "too many custom HTTP headers".to_string(),
        ));
    }

    let mut map = HeaderMap::new();
    for (raw_name, raw_val) in &request.headers {
        let name = parse_safe_header_name(raw_name)?;
        if mode != ActionAuthMode::Template && name == AUTHORIZATION {
            return Err(TransportError::InvalidUsage(
                "Authorization header cannot be overridden in basic/bearer mode".to_string(),
            ));
        }

        let rendered: Zeroizing<String> = if mode == ActionAuthMode::Template {
            render_template_string(raw_val, &request.secret)?
        } else {
            if raw_val.contains("{{") || raw_val.contains("}}") {
                return Err(TransportError::InvalidUsage(
                    "template placeholders are only permitted in template/https_body mode"
                        .to_string(),
                ));
            }
            Zeroizing::new(raw_val.clone())
        };

        let header_val = parse_safe_header_value(raw_name, &rendered)?;
        map.insert(name, header_val);
    }

    match mode {
        ActionAuthMode::Basic => {
            if request.secret.username.contains(':')
                || request.secret.username.contains(['\r', '\n', '\0'])
                || request.secret.password.contains(['\r', '\n', '\0'])
            {
                return Err(TransportError::InvalidUsage(
                    "credential contains characters forbidden in HTTP Basic authentication"
                        .to_string(),
                ));
            }
            let raw_pair = Zeroizing::new(format!(
                "{}:{}",
                request.secret.username,
                request.secret.password.as_str()
            ));
            let encoded = Zeroizing::new(BASE64_STANDARD.encode(raw_pair.as_bytes()));
            let auth_str = Zeroizing::new(format!("Basic {}", encoded.as_str()));
            let hv = HeaderValue::from_str(&auth_str).map_err(|_| {
                TransportError::InvalidUsage("invalid HTTP Basic Authorization header".to_string())
            })?;
            map.insert(AUTHORIZATION, hv);
        }
        ActionAuthMode::Bearer => {
            let token = if !request.secret.password.is_empty() {
                request.secret.password.as_str()
            } else {
                request.secret.username.as_str()
            };
            if token.is_empty() || token.contains(['\r', '\n', '\0']) {
                return Err(TransportError::InvalidUsage(
                    "missing or invalid bearer token credential".to_string(),
                ));
            }
            let auth_str = Zeroizing::new(format!("Bearer {token}"));
            let hv = HeaderValue::from_str(&auth_str).map_err(|_| {
                TransportError::InvalidUsage("invalid HTTP Bearer Authorization header".to_string())
            })?;
            map.insert(AUTHORIZATION, hv);
        }
        ActionAuthMode::Template => {}
    }

    Ok(map)
}

fn build_action_body(
    request: &HttpsActionRequest,
    mode: ActionAuthMode,
) -> Result<(Zeroizing<Vec<u8>>, Option<String>), TransportError> {
    if let Some(mp) = &request.multipart {
        let upload = request.upload_bytes.as_deref().ok_or_else(|| {
            TransportError::InvalidUsage(
                "multipart upload requires input_path or input_base64 file bytes".to_string(),
            )
        })?;
        let (body, ct) = build_multipart_body(mp, upload)?;
        return Ok((body, Some(ct)));
    }

    if let Some(raw) = &request.raw_body {
        let upload = request.upload_bytes.as_deref().ok_or_else(|| {
            TransportError::InvalidUsage(
                "raw_body upload requires input_path or input_base64 file bytes".to_string(),
            )
        })?;
        if upload.is_empty() || upload.len() > HTTPS_UPLOAD_LIMIT {
            return Err(TransportError::TooLarge);
        }
        let ct = raw
            .content_type
            .clone()
            .unwrap_or_else(|| "application/octet-stream".to_string());
        return Ok((Zeroizing::new(upload.to_vec()), Some(ct)));
    }

    if let Some(upload) = request.upload_bytes.as_deref() {
        if request.json_body.is_some() || request.form_body.is_some() {
            return Err(TransportError::InvalidUsage(
                "cannot combine binary upload with json_body or form_body".to_string(),
            ));
        }
        if upload.is_empty() || upload.len() > HTTPS_UPLOAD_LIMIT {
            return Err(TransportError::TooLarge);
        }
        return Ok((
            Zeroizing::new(upload.to_vec()),
            Some("application/octet-stream".to_string()),
        ));
    }

    if let Some(json_val) = &request.json_body {
        let rendered_val = if mode == ActionAuthMode::Template {
            render_json_value(json_val, &request.secret)?
        } else {
            if json_contains_placeholder(json_val) {
                return Err(TransportError::InvalidUsage(
                    "template placeholders are only permitted in template/https_body mode"
                        .to_string(),
                ));
            }
            json_val.clone()
        };
        let serialized = Zeroizing::new(serde_json::to_vec(&rendered_val).map_err(|e| {
            TransportError::InvalidUsage(format!("JSON serialization failed: {e}"))
        })?);
        if serialized.len() > HTTPS_BODY_LIMIT {
            return Err(TransportError::TooLarge);
        }
        return Ok((serialized, Some("application/json".to_string())));
    }

    if let Some(form) = &request.form_body {
        if form.len() > 16 {
            return Err(TransportError::InvalidUsage(
                "form body exceeds maximum field count".to_string(),
            ));
        }
        let mut ser = form_urlencoded::Serializer::new(String::new());
        for (k, v) in form {
            let rendered = if mode == ActionAuthMode::Template {
                render_template_string(v, &request.secret)?
            } else {
                if v.contains("{{") || v.contains("}}") {
                    return Err(TransportError::InvalidUsage(
                        "template placeholders are only permitted in template/https_body mode"
                            .to_string(),
                    ));
                }
                Zeroizing::new(v.clone())
            };
            ser.append_pair(k, &rendered);
        }
        let body_str = Zeroizing::new(ser.finish());
        if body_str.len() > HTTPS_BODY_LIMIT {
            return Err(TransportError::TooLarge);
        }
        return Ok((
            Zeroizing::new(body_str.as_bytes().to_vec()),
            Some("application/x-www-form-urlencoded".to_string()),
        ));
    }

    Ok((Zeroizing::new(Vec::new()), None))
}

/// Renders template placeholders (`{{username}}`, `{{password}}`, `{{totp}}`,
/// and `{{attr.<name>}}`) against `SecretMaterial`, rejecting unknown tokens.
pub fn render_template_string(
    template: &str,
    secret: &SecretMaterial,
) -> Result<Zeroizing<String>, TransportError> {
    let mut out = Zeroizing::new(String::with_capacity(template.len()));
    let mut rest = template;

    while let Some(start) = rest.find("{{") {
        let before = &rest[..start];
        if before.contains("}}") {
            return Err(TransportError::InvalidUsage(
                "unbalanced closing template brace".to_string(),
            ));
        }
        out.push_str(before);

        let after_open = &rest[start + 2..];
        let Some(end) = after_open.find("}}") else {
            return Err(TransportError::InvalidUsage(
                "unclosed template placeholder".to_string(),
            ));
        };
        let token = &after_open[..end];
        if token.contains("{{") {
            return Err(TransportError::InvalidUsage(
                "nested template placeholders are not allowed".to_string(),
            ));
        }
        let resolved = resolve_secret_token(token, secret)?;
        out.push_str(&resolved);
        rest = &after_open[end + 2..];
    }

    if rest.contains("}}") {
        return Err(TransportError::InvalidUsage(
            "unbalanced closing template brace".to_string(),
        ));
    }
    out.push_str(rest);
    Ok(out)
}

/// Resolves a single secret placeholder identifier (`username`, `password`, `totp`,
/// or `attr.<name>`).
pub fn resolve_secret_token(
    token: &str,
    secret: &SecretMaterial,
) -> Result<Zeroizing<String>, TransportError> {
    match token {
        "username" => Ok(Zeroizing::new(secret.username.clone())),
        "password" => Ok(secret.password.clone()),
        "totp" => secret.totp_code.clone().ok_or_else(|| {
            TransportError::InvalidUsage(
                "TOTP requested by descriptor but entry has no TOTP".to_string(),
            )
        }),
        _ if token.starts_with("attr.") => {
            let attr_name = &token["attr.".len()..];
            validate_custom_attr_name(attr_name).map_err(|_| {
                TransportError::InvalidUsage(format!("invalid custom attribute name '{attr_name}'"))
            })?;
            secret
                .custom_attributes
                .get(attr_name)
                .cloned()
                .ok_or_else(|| {
                    TransportError::InvalidUsage(format!(
                        "custom attribute '{attr_name}' is not present on entry"
                    ))
                })
        }
        other => Err(TransportError::InvalidUsage(format!(
            "unsupported secret template placeholder '{{{{{other}}}}}'"
        ))),
    }
}

/// Recursively renders string leaves inside a JSON template value.
pub fn render_json_value(value: &Value, secret: &SecretMaterial) -> Result<Value, TransportError> {
    render_json_value_depth(value, secret, 0)
}

fn render_json_value_depth(
    value: &Value,
    secret: &SecretMaterial,
    depth: usize,
) -> Result<Value, TransportError> {
    if depth > 16 {
        return Err(TransportError::InvalidUsage(
            "JSON request template exceeds nesting limit".to_string(),
        ));
    }
    match value {
        Value::String(s) => {
            let rendered = render_template_string(s, secret)?;
            Ok(Value::String(rendered.to_string()))
        }
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                out.push(render_json_value_depth(item, secret, depth + 1)?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(obj) => {
            let mut out = Map::new();
            for (k, v) in obj {
                if k.contains("{{") || k.contains("}}") {
                    return Err(TransportError::InvalidUsage(
                        "template placeholders are not allowed in JSON object keys".to_string(),
                    ));
                }
                out.insert(k.clone(), render_json_value_depth(v, secret, depth + 1)?);
            }
            Ok(Value::Object(out))
        }
        other => Ok(other.clone()),
    }
}

/// Encodes non-secret URL query parameters onto a path string.
pub fn append_query_to_path(
    base_path: &str,
    query: &BTreeMap<String, String>,
) -> Result<String, TransportError> {
    let path = if base_path.is_empty() { "/" } else { base_path };
    if query.is_empty() {
        return Ok(path.to_string());
    }
    let mut ser = form_urlencoded::Serializer::new(String::new());
    for (k, v) in query {
        if k.contains("{{") || v.contains("{{") {
            return Err(TransportError::InvalidUsage(
                "secret placeholders are not allowed in URL query parameters".to_string(),
            ));
        }
        ser.append_pair(k, v);
    }
    let qs = ser.finish();
    Ok(format!("{path}?{qs}"))
}
