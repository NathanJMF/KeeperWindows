//! Fire-and-forget `https` / `https_body` secret injection with zero body return.

use std::collections::BTreeMap;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use http::header::{AUTHORIZATION, CONTENT_TYPE, USER_AGENT};
use http::{HeaderMap, HeaderValue, Method};
use keeper_core::origin::{Destination, Scheme};
use keeper_core::totp::validate_custom_attr_name;
use keeper_core::usage::HTTPS_BODY_LIMIT;
use serde_json::{Map, Value};
use url::form_urlencoded;
use zeroize::Zeroizing;

use crate::contract::{
    HttpsActionRequest, HttpsActionResponse, SecretMaterial, TransportError,
};
use crate::tls::{
    execute_pinned_https, method_allows_body, parse_http_method, parse_safe_header_name,
    parse_safe_header_value, resolve_pin_for_origin, validate_http_query, TlsTrustOptions,
    DEFAULT_HTTPS_TIMEOUT_SECS, MAX_HTTPS_TIMEOUT_SECS,
};

const USER_AGENT_STR: &str = "keeper-agent/1";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActionAuthMode {
    Basic,
    Bearer,
    Template,
}

/// Executes an approved `https` or `https_body` credential injection request,
/// discarding any response body and returning status plus presented TLS leaf pin.
pub async fn execute_https_action(
    request: &HttpsActionRequest,
    trust: &TlsTrustOptions,
) -> Result<HttpsActionResponse, TransportError> {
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

    if request.json_body.is_some() && request.form_body.is_some() {
        return Err(TransportError::InvalidUsage(
            "specify either json_body or form_body, not both".to_string(),
        ));
    }

    let default_method = if request.json_body.is_some() || request.form_body.is_some() {
        Method::POST
    } else {
        Method::GET
    };
    let method = parse_http_method(&request.method, default_method)?;

    if (request.json_body.is_some() || request.form_body.is_some()) && !method_allows_body(&method) {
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
        if !final_headers.contains_key(CONTENT_TYPE) {
            final_headers.insert(CONTENT_TYPE, HeaderValue::from_static(ct));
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

    let resp = execute_pinned_https(spec, trust).await?;
    Ok(HttpsActionResponse {
        status: resp.status,
        certificate_fingerprint: resp.certificate_fingerprint,
    })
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
) -> Result<(Zeroizing<Vec<u8>>, Option<&'static str>), TransportError> {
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
        let serialized = Zeroizing::new(
            serde_json::to_vec(&rendered_val)
                .map_err(|e| TransportError::InvalidUsage(format!("JSON serialization failed: {e}")))?,
        );
        if serialized.len() > HTTPS_BODY_LIMIT {
            return Err(TransportError::TooLarge);
        }
        return Ok((serialized, Some("application/json")));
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
            Some("application/x-www-form-urlencoded"),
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
            TransportError::InvalidUsage("TOTP requested by descriptor but entry has no TOTP".to_string())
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
pub fn render_json_value(
    value: &Value,
    secret: &SecretMaterial,
) -> Result<Value, TransportError> {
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
