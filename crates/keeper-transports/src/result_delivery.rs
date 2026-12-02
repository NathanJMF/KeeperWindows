//! Projected `https_results` transport with private login exchange, session cache,
//! 5 MiB bounded decompression, strict JSON parsing, column projection, and secret scrubbing.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use http::header::{AUTHORIZATION, CONTENT_TYPE, USER_AGENT};
use http::{HeaderMap, HeaderValue, Method};
use keeper_core::json_guard::{parse_strict_json_bytes, validate_json_value, RESULT_MAX_DEPTH};
use keeper_core::origin::{Destination, Scheme};
use keeper_core::protocol::HTTPS_UPLOAD_LIMIT;
use keeper_core::scrub::{forbidden_variants, scrub_error_text, DEFAULT_SCRUB_MAX_LEN};
use keeper_core::usage::{
    HttpMethod, HttpsAuth, ResultProjection, ResultsLogin, ResultsRequest, HTTPS_BODY_LIMIT,
    MAX_RESULT_COLUMNS,
};
use parking_lot::Mutex;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use url::form_urlencoded;
use zeroize::Zeroizing;

use crate::contract::{HttpsResultRequest, HttpsResultResponse, SecretMaterial, TransportError};
use crate::https::{append_query_to_path, resolve_secret_token};
use crate::tls::{
    build_multipart_body, execute_pinned_https, method_allows_body, parse_safe_header_name,
    parse_safe_header_value, resolve_pin_for_origin, validate_http_query, HttpRequestSpec,
    TlsTrustOptions, DEFAULT_HTTPS_TIMEOUT_SECS, MAX_HTTPS_RESPONSE_BYTES,
    UPLOAD_HTTPS_TIMEOUT_SECS,
};

const USER_AGENT_STR: &str = "keeper-agent/1";
const MAX_FORM_OR_HEADER_KEYS: usize = 16;
const MAX_CAPTURE_VALUE_LEN: usize = 4096;
const DEFAULT_CACHE_TTL_SECS: u64 = 300;
const DEFAULT_CACHE_MAX_ENTRIES: usize = 64;

/// Maximum projected rows allowed in a single `https_results` response (`result_delivery.py:MAX_ROWS`).
pub const MAX_ROWS: usize = 512;
/// Maximum serialized byte size of a projected `https_results` JSON payload (`result_delivery.py:RESULT_LIMIT`).
pub const RESULT_LIMIT: usize = 256 * 1024;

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
    "set-cookie2",
    "authorization",
    "authentication-info",
    "x-auth-token",
    "x-csrf-token",
    "proxy-authenticate",
    "www-authenticate",
    "cookie",
];

fn is_private_result_column(name: &str) -> bool {
    let norm = |s: &str| -> String {
        s.chars()
            .filter(|c| c.is_alphanumeric())
            .flat_map(|c| c.to_lowercase())
            .collect()
    };
    let whole = norm(name);
    if PRIVATE_RESULT_COLUMNS.contains(&whole.as_str()) {
        return true;
    }
    name.split('.')
        .any(|seg| PRIVATE_RESULT_COLUMNS.contains(&norm(seg).as_str()))
}

#[derive(Debug, Clone)]
struct CachedSession {
    captured: BTreeMap<String, Zeroizing<String>>,
    login_private: Vec<Zeroizing<String>>,
    expires_at: Instant,
    last_used_seq: u64,
}

/// Per-token LRU + fixed-TTL cache for captured `https_results` login tokens/cookies.
#[derive(Debug)]
pub struct SessionLoginCache {
    ttl: Duration,
    max_entries: usize,
    inner: Mutex<CacheState>,
}

#[derive(Debug, Default)]
struct CacheState {
    seq: u64,
    entries: BTreeMap<String, CachedSession>,
}

impl Default for SessionLoginCache {
    fn default() -> Self {
        Self::new(
            Duration::from_secs(DEFAULT_CACHE_TTL_SECS),
            DEFAULT_CACHE_MAX_ENTRIES,
        )
    }
}

type CachedLoginPair = (BTreeMap<String, Zeroizing<String>>, Vec<Zeroizing<String>>);

impl SessionLoginCache {
    /// Creates a [`SessionLoginCache`] with fixed non-sliding `ttl` and bounded `max_entries`.
    pub fn new(ttl: Duration, max_entries: usize) -> Self {
        Self {
            ttl,
            max_entries: max_entries.max(1),
            inner: Mutex::new(CacheState::default()),
        }
    }

    /// Looks up valid non-expired captured session tokens for `cache_key`.
    pub fn get(&self, cache_key: &str) -> Option<BTreeMap<String, Zeroizing<String>>> {
        self.get_with_private(cache_key).map(|(c, _)| c)
    }

    pub(crate) fn get_with_private(&self, cache_key: &str) -> Option<CachedLoginPair> {
        let now = Instant::now();
        let mut guard = self.inner.lock();
        guard.entries.retain(|_, v| v.expires_at > now);
        guard.seq = guard.seq.saturating_add(1);
        let seq = guard.seq;
        if let Some(entry) = guard.entries.get_mut(cache_key) {
            entry.last_used_seq = seq;
            return Some((entry.captured.clone(), entry.login_private.clone()));
        }
        None
    }

    /// Inserts or refreshes captured session tokens under `cache_key`, evicting LRU if full.
    pub fn insert(&self, cache_key: String, captured: BTreeMap<String, Zeroizing<String>>) {
        self.insert_with_private(cache_key, captured, Vec::new());
    }

    pub(crate) fn insert_with_private(
        &self,
        cache_key: String,
        captured: BTreeMap<String, Zeroizing<String>>,
        login_private: Vec<Zeroizing<String>>,
    ) {
        let now = Instant::now();
        let mut guard = self.inner.lock();
        guard.entries.retain(|_, v| v.expires_at > now);
        if !guard.entries.contains_key(&cache_key) && guard.entries.len() >= self.max_entries {
            if let Some(oldest_key) = guard
                .entries
                .iter()
                .min_by_key(|(_, v)| v.last_used_seq)
                .map(|(k, _)| k.clone())
            {
                guard.entries.remove(&oldest_key);
            }
        }
        guard.seq = guard.seq.saturating_add(1);
        let seq = guard.seq;
        guard.entries.insert(
            cache_key,
            CachedSession {
                captured,
                login_private,
                expires_at: now + self.ttl,
                last_used_seq: seq,
            },
        );
    }

    /// Removes any cached session stored for `cache_key`.
    pub fn remove(&self, cache_key: &str) {
        self.inner.lock().entries.remove(cache_key);
    }

    /// Returns the count of currently stored entries (including expired before next sweep).
    pub fn len(&self) -> usize {
        self.inner.lock().entries.len()
    }

    /// Returns `true` if no entries are currently stored.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct RawResultsDescriptor {
    #[serde(rename = "type")]
    pub kind: Option<String>,
    pub origin: Option<String>,
    pub certificate_sha256: Option<String>,
    pub login: Option<ResultsLogin>,
    pub request: ResultsRequest,
    pub approve_write_once: Option<bool>,
    pub result: Option<ResultProjection>,
}

/// Optional body override used internally by `account_provision`.
#[derive(Debug, Clone)]
pub(crate) enum BodyOverride {
    Json(Value),
    Form(BTreeMap<String, Zeroizing<String>>),
}

/// Executes an approved `https_results` descriptor against a pinned HTTPS origin.
pub async fn execute_https_results(
    request: &HttpsResultRequest,
    cache: &SessionLoginCache,
    trust: &TlsTrustOptions,
) -> Result<HttpsResultResponse, TransportError> {
    execute_https_results_internal(request, cache, trust, None, &[]).await
}

pub(crate) async fn execute_https_results_internal(
    request: &HttpsResultRequest,
    cache: &SessionLoginCache,
    trust: &TlsTrustOptions,
    body_override: Option<BodyOverride>,
    extra_forbidden: &[Zeroizing<String>],
) -> Result<HttpsResultResponse, TransportError> {
    let parsed_desc = parse_and_validate_descriptor(request)?;
    let origin_str = resolve_origin(&request.origin, parsed_desc.origin.as_deref())?;
    let dest_origin = Destination::parse_https_origin(&origin_str)
        .map_err(|e| TransportError::InvalidUsage(format!("invalid https_results origin: {e}")))?;

    let expected_pin = resolve_combined_pin(
        &dest_origin.url(),
        request.certificate_sha256.as_deref(),
        parsed_desc.certificate_sha256.as_deref(),
        &request.pinned_certificates,
    )?;

    let is_get = parsed_desc.request.method.unwrap_or(HttpMethod::Get) == HttpMethod::Get;
    let cache_id = if is_get {
        request.session_cache_key.as_deref().and_then(|token| {
            parsed_desc.login.as_ref().map(|login| {
                compute_session_cache_id(
                    token,
                    request.vault_id.as_deref(),
                    request.entry_id.as_deref(),
                    request.use_revision.as_deref(),
                    &dest_origin.url(),
                    expected_pin.as_deref(),
                    login,
                    &request.secret.username,
                    request.allow_username,
                )
            })
        })
    } else {
        None
    };

    let mut used_cache = false;
    let mut fresh_capture_to_cache: Option<CachedLoginPair> = None;
    let (mut captured, mut login_private): (
        BTreeMap<String, Zeroizing<String>>,
        Vec<Zeroizing<String>>,
    ) = if let Some(ref key) = cache_id {
        if let Some(hit) = cache.get_with_private(key) {
            used_cache = true;
            hit
        } else {
            let fresh = perform_login_if_needed(
                &dest_origin,
                expected_pin.as_deref(),
                parsed_desc.login.as_ref(),
                &request.secret,
                request.allow_username,
                trust,
                extra_forbidden,
            )
            .await?;
            if let Some((ref creds, ref privs)) = fresh {
                fresh_capture_to_cache = Some((creds.clone(), privs.clone()));
            }
            fresh.unwrap_or_default()
        }
    } else {
        perform_login_if_needed(
            &dest_origin,
            expected_pin.as_deref(),
            parsed_desc.login.as_ref(),
            &request.secret,
            request.allow_username,
            trust,
            extra_forbidden,
        )
        .await?
        .unwrap_or_default()
    };

    let (spec, mut rendered_auth_headers) = build_resource_request_spec(
        &dest_origin,
        expected_pin.clone(),
        &parsed_desc.request,
        request.upload.as_deref(),
        body_override.as_ref(),
        &request.secret,
        &captured,
    )?;

    let resp = match execute_pinned_https(spec, trust).await {
        Ok(resp) => resp,
        Err(TransportError::HttpStatus {
            status: code @ (401 | 403),
            body: err_body,
        }) if used_cache && is_get => {
            if let Some(ref key) = cache_id {
                cache.remove(key);
            }
            // Refresh expired session once and retry STRICTLY for GET requests.
            if let Some((fresh, fresh_priv)) = perform_login_if_needed(
                &dest_origin,
                expected_pin.as_deref(),
                parsed_desc.login.as_ref(),
                &request.secret,
                request.allow_username,
                trust,
                extra_forbidden,
            )
            .await?
            {
                fresh_capture_to_cache = Some((fresh.clone(), fresh_priv.clone()));
                captured = fresh;
                login_private = fresh_priv;
                let (retry_spec, retry_auth_headers) = build_resource_request_spec(
                    &dest_origin,
                    expected_pin,
                    &parsed_desc.request,
                    request.upload.as_deref(),
                    body_override.as_ref(),
                    &request.secret,
                    &captured,
                )?;
                rendered_auth_headers = retry_auth_headers;
                match execute_pinned_https(retry_spec, trust).await {
                    Ok(r) => r,
                    Err(TransportError::HttpStatus { status, body }) => {
                        let all_extra: Vec<Zeroizing<String>> = extra_forbidden
                            .iter()
                            .chain(login_private.iter())
                            .chain(rendered_auth_headers.iter())
                            .cloned()
                            .collect();
                        let forbidden = build_forbidden_set(
                            &request.secret,
                            &captured,
                            &all_extra,
                            request.allow_username,
                        );
                        let scrubbed = body
                            .as_deref()
                            .map(|b| {
                                scrub_error_text(
                                    b,
                                    forbidden.iter().map(|z| z.as_str()),
                                    DEFAULT_SCRUB_MAX_LEN,
                                )
                            })
                            .filter(|s| !s.is_empty());
                        return Err(TransportError::HttpStatus {
                            status,
                            body: scrubbed,
                        });
                    }
                    Err(e) => return Err(e),
                }
            } else {
                let all_extra: Vec<Zeroizing<String>> = extra_forbidden
                    .iter()
                    .chain(login_private.iter())
                    .chain(rendered_auth_headers.iter())
                    .cloned()
                    .collect();
                let forbidden = build_forbidden_set(
                    &request.secret,
                    &captured,
                    &all_extra,
                    request.allow_username,
                );
                let scrubbed = err_body
                    .as_deref()
                    .map(|b| {
                        scrub_error_text(
                            b,
                            forbidden.iter().map(|z| z.as_str()),
                            DEFAULT_SCRUB_MAX_LEN,
                        )
                    })
                    .filter(|s| !s.is_empty());
                return Err(TransportError::HttpStatus {
                    status: code,
                    body: scrubbed,
                });
            }
        }
        Err(TransportError::HttpStatus { status, body }) => {
            let all_extra: Vec<Zeroizing<String>> = extra_forbidden
                .iter()
                .chain(login_private.iter())
                .chain(rendered_auth_headers.iter())
                .cloned()
                .collect();
            let forbidden = build_forbidden_set(
                &request.secret,
                &captured,
                &all_extra,
                request.allow_username,
            );
            let scrubbed = body
                .as_deref()
                .map(|b| {
                    scrub_error_text(
                        b,
                        forbidden.iter().map(|z| z.as_str()),
                        DEFAULT_SCRUB_MAX_LEN,
                    )
                })
                .filter(|s| !s.is_empty());
            return Err(TransportError::HttpStatus {
                status,
                body: scrubbed,
            });
        }
        Err(err) => return Err(err),
    };

    let all_extra: Vec<Zeroizing<String>> = extra_forbidden
        .iter()
        .chain(login_private.iter())
        .chain(rendered_auth_headers.iter())
        .cloned()
        .collect();
    let payload = build_projected_payload(
        resp.status,
        &resp.headers,
        &resp.body,
        parsed_desc.result.as_ref(),
        &request.secret,
        &captured,
        &all_extra,
        request.allow_username,
    )?;

    if is_get {
        if let (Some(ref key), Some((creds, privs))) = (cache_id, fresh_capture_to_cache) {
            cache.insert_with_private(key.clone(), creds, privs);
        }
    }

    Ok(HttpsResultResponse {
        status: resp.status,
        payload,
        certificate_fingerprint: resp.certificate_fingerprint,
    })
}

pub(crate) fn parse_and_validate_descriptor(
    request: &HttpsResultRequest,
) -> Result<RawResultsDescriptor, TransportError> {
    validate_json_value(&request.descriptor, RESULT_MAX_DEPTH)
        .map_err(|e| TransportError::InvalidUsage(format!("invalid descriptor JSON: {e}")))?;

    let desc: RawResultsDescriptor =
        serde_json::from_value(request.descriptor.clone()).map_err(|e| {
            TransportError::InvalidUsage(format!("invalid https_results descriptor: {e}"))
        })?;

    if let Some(kind) = desc.kind.as_deref() {
        if kind != "https_results" {
            return Err(TransportError::InvalidUsage(format!(
                "expected https_results descriptor, got '{kind}'"
            )));
        }
    }

    validate_resource_path(&desc.request.path)?;
    if let Some(flag) = desc.approve_write_once {
        let method = desc.request.method.unwrap_or(HttpMethod::Get);
        if !flag || !method.is_write() {
            return Err(TransportError::InvalidUsage(
                "approve_write_once=true requires a write HTTP method".to_string(),
            ));
        }
    }
    validate_headers_count(&desc.request.headers)?;
    validate_query_count(&desc.request.query)?;
    validate_http_query(&desc.request.query)?;

    if let Some(login) = &desc.login {
        validate_login_descriptor(login)?;
    }

    if let Some(proj) = &desc.result {
        validate_projection_descriptor(proj)?;
    }

    if desc.request.auth == HttpsAuth::Session && desc.login.is_none() {
        return Err(TransportError::InvalidUsage(
            "session auth requires a login descriptor".to_string(),
        ));
    }

    Ok(desc)
}

fn resolve_origin(req_origin: &str, desc_origin: Option<&str>) -> Result<String, TransportError> {
    let req_norm = Destination::parse_https_origin(req_origin)
        .map_err(|e| TransportError::InvalidUsage(format!("invalid request origin: {e}")))?;
    if let Some(raw_desc) = desc_origin {
        let desc_norm = Destination::parse_https_origin(raw_desc)
            .map_err(|e| TransportError::InvalidUsage(format!("invalid descriptor origin: {e}")))?;
        if desc_norm.url() != req_norm.url() {
            return Err(TransportError::InvalidUsage(
                "descriptor origin does not match request origin".to_string(),
            ));
        }
    }
    Ok(req_norm.url())
}

fn resolve_combined_pin(
    origin: &str,
    req_pin: Option<&str>,
    desc_pin: Option<&str>,
    pinned_certificates: &[(String, String)],
) -> Result<Option<String>, TransportError> {
    let merged_explicit = match (req_pin, desc_pin) {
        (Some(a), Some(b)) if !a.trim().eq_ignore_ascii_case(b.trim()) => {
            return Err(TransportError::InvalidUsage(
                "conflicting certificate_sha256 pins between request and descriptor".to_string(),
            ));
        }
        (Some(a), _) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    resolve_pin_for_origin(origin, merged_explicit, pinned_certificates)
}

#[allow(clippy::too_many_arguments)]
fn compute_session_cache_id(
    token: &str,
    vault_id: Option<&str>,
    entry_id: Option<&str>,
    use_revision: Option<&str>,
    origin: &str,
    expected_pin: Option<&str>,
    login: &ResultsLogin,
    username: &str,
    allow_username: bool,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(token.as_bytes());
    hasher.update(b"\0");
    hasher.update(vault_id.unwrap_or("").as_bytes());
    hasher.update(b"\0");
    hasher.update(entry_id.unwrap_or("").as_bytes());
    hasher.update(b"\0");
    hasher.update(use_revision.unwrap_or("").as_bytes());
    hasher.update(b"\0");
    hasher.update(origin.as_bytes());
    hasher.update(b"\0");
    hasher.update(expected_pin.unwrap_or("").as_bytes());
    hasher.update(b"\0");
    hasher.update(username.as_bytes());
    hasher.update(b"\0");
    hasher.update(if allow_username { b"1" } else { b"0" });
    hasher.update(b"\0");
    if let Ok(login_json) = serde_json::to_vec(login) {
        hasher.update(&login_json);
    }
    hex::encode(hasher.finalize())
}

fn validate_login_descriptor(login: &ResultsLogin) -> Result<(), TransportError> {
    validate_resource_path(&login.path)?;
    if let Some(method) = login.method {
        if method != HttpMethod::Post {
            return Err(TransportError::InvalidUsage(
                "results login method must be POST".to_string(),
            ));
        }
    }
    if login.form.is_some() && login.json.is_some() {
        return Err(TransportError::InvalidUsage(
            "login descriptor cannot specify both form and json".to_string(),
        ));
    }
    validate_headers_count(&login.headers)?;
    if let Some(form) = &login.form {
        if form.len() > MAX_FORM_OR_HEADER_KEYS {
            return Err(TransportError::InvalidUsage(
                "login form exceeds 16 key limit".to_string(),
            ));
        }
    }
    if login.capture.is_empty() || login.capture.len() > MAX_FORM_OR_HEADER_KEYS {
        return Err(TransportError::InvalidUsage(
            "login capture must define 1 to 16 entries".to_string(),
        ));
    }
    Ok(())
}

fn validate_projection_descriptor(proj: &ResultProjection) -> Result<(), TransportError> {
    if !proj.path.is_empty() && !proj.path.starts_with('/') {
        return Err(TransportError::InvalidUsage(
            "result.path must be empty or a valid JSON pointer starting with '/'".to_string(),
        ));
    }
    if let Some(cols) = &proj.columns {
        if cols.is_empty() || cols.len() > MAX_RESULT_COLUMNS {
            return Err(TransportError::InvalidUsage(
                "result.columns must contain 1 to 32 entries".to_string(),
            ));
        }
        for col in cols {
            if col.trim().is_empty() || is_private_result_column(col) {
                return Err(TransportError::InvalidUsage(format!(
                    "result column '{col}' is private and cannot be projected"
                )));
            }
        }
    }
    if let Some(scalar_col) = &proj.scalar {
        if scalar_col.trim().is_empty() || is_private_result_column(scalar_col) {
            return Err(TransportError::InvalidUsage(format!(
                "result scalar column '{scalar_col}' is private and cannot be projected"
            )));
        }
    }
    if let Some(hdrs) = &proj.headers {
        if hdrs.len() > MAX_FORM_OR_HEADER_KEYS {
            return Err(TransportError::InvalidUsage(
                "result.headers exceeds 16 entries".to_string(),
            ));
        }
        for h in hdrs {
            let lower = h.trim().to_ascii_lowercase();
            if lower.is_empty() || FORBIDDEN_RESULT_HEADERS.contains(&lower.as_str()) {
                return Err(TransportError::InvalidUsage(format!(
                    "response header '{h}' cannot be projected"
                )));
            }
        }
    }
    Ok(())
}

fn validate_resource_path(path: &str) -> Result<(), TransportError> {
    if path.is_empty()
        || path.len() > 2048
        || !path.starts_with('/')
        || path.starts_with("//")
        || !path.bytes().all(|b| (0x21..=0x7e).contains(&b))
        || path.contains(['?', '#', '\\'])
        || path.contains("{{")
    {
        return Err(TransportError::InvalidUsage(
            "resource path must be a clean root-relative path".to_string(),
        ));
    }
    Ok(())
}

fn validate_headers_count(headers: &BTreeMap<String, String>) -> Result<(), TransportError> {
    if headers.len() > MAX_FORM_OR_HEADER_KEYS {
        return Err(TransportError::InvalidUsage(
            "headers map exceeds 16 key limit".to_string(),
        ));
    }
    Ok(())
}

fn validate_query_count(query: &BTreeMap<String, String>) -> Result<(), TransportError> {
    if query.len() > MAX_FORM_OR_HEADER_KEYS {
        return Err(TransportError::InvalidUsage(
            "query map exceeds 16 key limit".to_string(),
        ));
    }
    Ok(())
}

async fn perform_login_if_needed(
    origin: &Destination,
    expected_pin: Option<&str>,
    login: Option<&ResultsLogin>,
    secret: &SecretMaterial,
    allow_username: bool,
    trust: &TlsTrustOptions,
    extra_forbidden: &[Zeroizing<String>],
) -> Result<Option<(BTreeMap<String, Zeroizing<String>>, Vec<Zeroizing<String>>)>, TransportError> {
    let Some(login) = login else {
        return Ok(None);
    };

    let empty_cap = BTreeMap::new();
    let mut headers = HeaderMap::new();
    let mut login_private: Vec<Zeroizing<String>> = Vec::new();
    for (k, v) in &login.headers {
        let name = parse_safe_header_name(k)?;
        let rendered = render_results_template(v, secret, &empty_cap, true)?;
        let hv = parse_safe_header_value(k, &rendered)?;
        if v.contains("{{") && !rendered.is_empty() {
            login_private.push(rendered.clone());
        }
        headers.insert(name, hv);
    }

    let (body, default_ct) = if let Some(json_val) = &login.json {
        let rendered = render_results_json(json_val, secret, &empty_cap, true)?;
        let bytes = Zeroizing::new(
            serde_json::to_vec(&rendered)
                .map_err(|e| TransportError::InvalidUsage(format!("login JSON error: {e}")))?,
        );
        if bytes.len() > HTTPS_BODY_LIMIT {
            return Err(TransportError::TooLarge);
        }
        if let Ok(text) = std::str::from_utf8(&bytes) {
            if !text.is_empty() {
                login_private.push(Zeroizing::new(text.to_owned()));
            }
        }
        (bytes, Some("application/json"))
    } else if let Some(form) = &login.form {
        let mut ser = form_urlencoded::Serializer::new(String::new());
        for (k, v) in form {
            let rendered = render_results_template(v, secret, &empty_cap, true)?;
            ser.append_pair(k, &rendered);
        }
        let body_str = Zeroizing::new(ser.finish());
        if body_str.len() > HTTPS_BODY_LIMIT {
            return Err(TransportError::TooLarge);
        }
        if !body_str.is_empty() {
            login_private.push(body_str.clone());
        }
        (
            Zeroizing::new(body_str.as_bytes().to_vec()),
            Some("application/x-www-form-urlencoded"),
        )
    } else {
        (Zeroizing::new(Vec::new()), None)
    };

    if let Some(ct) = default_ct {
        if !headers.contains_key(CONTENT_TYPE) {
            headers.insert(CONTENT_TYPE, HeaderValue::from_static(ct));
        }
    }
    if !headers.contains_key(USER_AGENT) {
        headers.insert(USER_AGENT, HeaderValue::from_static(USER_AGENT_STR));
    }

    let dest = Destination {
        scheme: Scheme::Https,
        host: origin.host.clone(),
        port: origin.port,
        path: login.path.clone(),
    };

    let spec = HttpRequestSpec {
        destination: dest,
        path_and_query: login.path.clone(),
        method: Method::POST,
        headers,
        body: body.to_vec(),
        expected_pin: expected_pin.map(ToOwned::to_owned),
        timeout_duration: Duration::from_secs(DEFAULT_HTTPS_TIMEOUT_SECS),
        max_response_bytes: MAX_HTTPS_RESPONSE_BYTES,
        discard_body: false,
    };

    let resp = match execute_pinned_https(spec, trust).await {
        Ok(r) => r,
        Err(TransportError::HttpStatus { status, body }) => {
            let combined_extra: Vec<Zeroizing<String>> = extra_forbidden
                .iter()
                .chain(login_private.iter())
                .cloned()
                .collect();
            let forbidden =
                build_forbidden_set(secret, &empty_cap, &combined_extra, allow_username);
            let scrubbed = body
                .as_deref()
                .map(|b| {
                    scrub_error_text(
                        b,
                        forbidden.iter().map(|z| z.as_str()),
                        DEFAULT_SCRUB_MAX_LEN,
                    )
                })
                .filter(|s| !s.is_empty());
            return Err(TransportError::HttpStatus {
                status,
                body: scrubbed,
            });
        }
        Err(e) => return Err(e),
    };

    harvest_private_response_headers(&resp.headers, &resp.set_cookies, &mut login_private)?;

    let mut json_parsed: Option<Value> = None;
    let mut captured = BTreeMap::new();
    for (cap_name, target) in &login.capture {
        let extracted = if let Some(hdr_name) = target.strip_prefix("header:") {
            let key = hdr_name.trim().to_ascii_lowercase();
            resp.headers
                .get(&key)
                .cloned()
                .ok_or(TransportError::AuthFailed)?
        } else if let Some(cookie_name) = target.strip_prefix("cookie:") {
            extract_cookie_value(&resp.set_cookies, cookie_name.trim())
                .ok_or(TransportError::AuthFailed)?
        } else {
            let ptr = target.strip_prefix("json:").unwrap_or(target);
            let parsed = if let Some(ref v) = json_parsed {
                v
            } else {
                let val = parse_strict_json_bytes(&resp.body, RESULT_MAX_DEPTH)
                    .map_err(|_| TransportError::AuthFailed)?;
                json_parsed = Some(val);
                json_parsed.as_ref().expect("just inserted")
            };
            extract_json_capture_scalar(parsed, ptr)?
        };

        if extracted.is_empty()
            || extracted.len() > MAX_CAPTURE_VALUE_LEN
            || extracted.contains(['\r', '\n', '\0'])
        {
            return Err(TransportError::AuthFailed);
        }
        captured.insert(cap_name.clone(), Zeroizing::new(extracted));
    }

    // Harvest private strings from the login JSON response body into forbidden set
    // (matching Linux `result_delivery.py:898-901`, exempting exact `username` when `allow_username`).
    if json_parsed.is_none() && !resp.body.iter().all(|b| b.is_ascii_whitespace()) {
        if let Ok(val) = parse_strict_json_bytes(&resp.body, RESULT_MAX_DEPTH) {
            json_parsed = Some(val);
        }
    }
    if let Some(ref doc) = json_parsed {
        harvest_private_json_strings(doc, allow_username, &secret.username, &mut login_private)?;
    }

    Ok(Some((captured, login_private)))
}

fn harvest_private_response_headers(
    headers: &BTreeMap<String, String>,
    set_cookies: &[String],
    out: &mut Vec<Zeroizing<String>>,
) -> Result<(), TransportError> {
    let mut count = 0usize;
    let mut total_size = 0usize;
    for sc in set_cookies {
        count += 1;
        total_size += sc.len();
        if count > 16 || total_size > 16_384 {
            return Err(TransportError::TooLarge);
        }
        if let Some(pair) = sc.split(';').next() {
            if let Some((_, val)) = pair.split_once('=') {
                let trimmed = val.trim();
                if trimmed.len() >= 12 {
                    out.push(Zeroizing::new(trimmed.to_owned()));
                }
            }
        }
    }
    for key in ["authorization", "proxy-authenticate", "www-authenticate"] {
        if let Some(val) = headers.get(key) {
            count += 1;
            total_size += val.len();
            if count > 16 || total_size > 16_384 {
                return Err(TransportError::TooLarge);
            }
            if val.len() >= 8 {
                out.push(Zeroizing::new(val.clone()));
            }
        }
    }
    Ok(())
}

fn is_private_login_key(key: Option<&str>) -> bool {
    let Some(k) = key else {
        return false;
    };
    let normalized: String = k
        .chars()
        .filter(|c| *c != '_' && *c != '-')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    const PRIVATE_TOKENS: &[&str] = &[
        "password",
        "passwd",
        "secret",
        "token",
        "ticket",
        "cookie",
        "csrf",
        "auth",
        "key",
        "session",
        "credential",
        "bearer",
        "jwt",
        "otp",
        "totp",
        "pin",
    ];
    PRIVATE_TOKENS.iter().any(|tok| normalized.contains(tok))
}

fn is_login_secret_candidate(value: &str, key: Option<&str>) -> bool {
    if is_private_login_key(key) {
        return true;
    }
    if value.len() < 8 {
        return false;
    }
    let lowered = value.trim().to_ascii_lowercase();
    if matches!(
        lowered.as_str(),
        "ok" | "true" | "false" | "null" | "none" | "success" | "succeeded" | "active" | "pending"
    ) {
        return false;
    }
    if lowered.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return false;
    }
    true
}

fn harvest_private_json_strings(
    doc: &Value,
    allow_username: bool,
    username: &str,
    out: &mut Vec<Zeroizing<String>>,
) -> Result<(), TransportError> {
    fn visit(
        val: &Value,
        key: Option<&str>,
        allow_username: bool,
        username: &str,
        out: &mut Vec<Zeroizing<String>>,
        total: &mut usize,
    ) -> Result<(), TransportError> {
        match val {
            Value::String(s) if !s.is_empty() => {
                if allow_username && !username.is_empty() && s == username {
                    return Ok(());
                }
                if !is_login_secret_candidate(s, key) {
                    return Ok(());
                }
                if s.len() > 4096 || out.len() >= 128 {
                    return Err(TransportError::TooLarge);
                }
                *total = total.saturating_add(s.len());
                if *total > 65_536 {
                    return Err(TransportError::TooLarge);
                }
                out.push(Zeroizing::new(s.clone()));
            }
            Value::Object(map) => {
                for (k, v) in map {
                    visit(v, Some(k.as_str()), allow_username, username, out, total)?;
                }
            }
            Value::Array(items) => {
                for item in items {
                    visit(item, key, allow_username, username, out, total)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
    let mut total = 0usize;
    visit(doc, None, allow_username, username, out, &mut total)
}

fn extract_cookie_value(set_cookies: &[String], target_name: &str) -> Option<String> {
    for header in set_cookies {
        let name_val = header.split(';').next()?.trim();
        let (name, val) = name_val.split_once('=')?;
        if name.trim() == target_name {
            let trimmed_val = val.trim();
            if !trimmed_val.is_empty() {
                return Some(trimmed_val.to_string());
            }
        }
    }
    None
}

fn extract_json_capture_scalar(doc: &Value, pointer: &str) -> Result<String, TransportError> {
    let target = if pointer.is_empty() {
        Some(doc)
    } else {
        doc.pointer(pointer)
    };
    let Some(val) = target else {
        return Err(TransportError::AuthFailed);
    };
    match val {
        Value::String(s) => Ok(s.clone()),
        Value::Number(n) => Ok(n.to_string()),
        Value::Bool(b) => Ok(b.to_string()),
        _ => Err(TransportError::AuthFailed),
    }
}

fn build_resource_request_spec(
    origin: &Destination,
    expected_pin: Option<String>,
    req_desc: &ResultsRequest,
    upload: Option<&[u8]>,
    body_override: Option<&BodyOverride>,
    secret: &SecretMaterial,
    captured: &BTreeMap<String, Zeroizing<String>>,
) -> Result<(HttpRequestSpec, Vec<Zeroizing<String>>), TransportError> {
    let method = to_http_method(req_desc.method.unwrap_or(HttpMethod::Get));
    let mut headers = HeaderMap::new();
    let mut rendered_auth_headers: Vec<Zeroizing<String>> = Vec::new();

    for (raw_k, raw_v) in &req_desc.headers {
        let name = parse_safe_header_name(raw_k)?;
        if matches!(req_desc.auth, HttpsAuth::Basic | HttpsAuth::Bearer) && name == AUTHORIZATION {
            return Err(TransportError::InvalidUsage(
                "Authorization header cannot be overridden in basic/bearer mode".to_string(),
            ));
        }
        let allow_secrets = req_desc.auth == HttpsAuth::Template;
        let rendered = render_results_template(raw_v, secret, captured, allow_secrets)?;
        let hv = parse_safe_header_value(raw_k, &rendered)?;
        if raw_v.contains("{{") && !rendered.is_empty() {
            rendered_auth_headers.push(rendered.clone());
        }
        headers.insert(name, hv);
    }

    match req_desc.auth {
        HttpsAuth::Basic => {
            if secret.username.contains(':')
                || secret.username.contains(['\r', '\n', '\0'])
                || secret.password.contains(['\r', '\n', '\0'])
            {
                return Err(TransportError::InvalidUsage(
                    "invalid Basic credential characters".to_string(),
                ));
            }
            let raw = Zeroizing::new(format!("{}:{}", secret.username, secret.password.as_str()));
            let enc = Zeroizing::new(BASE64_STANDARD.encode(raw.as_bytes()));
            let val = Zeroizing::new(format!("Basic {}", enc.as_str()));
            let hv = HeaderValue::from_str(&val).map_err(|_| {
                TransportError::InvalidUsage("invalid HTTP Basic Authorization header".to_string())
            })?;
            rendered_auth_headers.push(raw);
            rendered_auth_headers.push(enc);
            rendered_auth_headers.push(val);
            headers.insert(AUTHORIZATION, hv);
        }
        HttpsAuth::Bearer => {
            let token = if !secret.password.is_empty() {
                secret.password.as_str()
            } else {
                secret.username.as_str()
            };
            if token.is_empty() || token.contains(['\r', '\n', '\0']) {
                return Err(TransportError::InvalidUsage(
                    "missing or invalid Bearer token".to_string(),
                ));
            }
            let val = Zeroizing::new(format!("Bearer {token}"));
            let hv = HeaderValue::from_str(&val).map_err(|_| {
                TransportError::InvalidUsage("invalid HTTP Bearer Authorization header".to_string())
            })?;
            rendered_auth_headers.push(val);
            rendered_auth_headers.push(Zeroizing::new(token.to_owned()));
            headers.insert(AUTHORIZATION, hv);
        }
        HttpsAuth::Template | HttpsAuth::Session => {}
    }

    if !headers.contains_key(USER_AGENT) {
        headers.insert(USER_AGENT, HeaderValue::from_static(USER_AGENT_STR));
    }

    let (body, default_ct) =
        build_resource_body(req_desc, upload, body_override, secret, captured, &method)?;
    if let Some(ct) = default_ct {
        let hv = parse_safe_header_value("Content-Type", &ct)?;
        if req_desc.multipart.is_some()
            || req_desc
                .raw_body
                .as_ref()
                .and_then(|r| r.content_type.as_ref())
                .is_some()
            || !headers.contains_key(CONTENT_TYPE)
        {
            headers.insert(CONTENT_TYPE, hv);
        }
    }

    let path_and_query = append_query_to_path(&req_desc.path, &req_desc.query)?;
    let dest = Destination {
        scheme: Scheme::Https,
        host: origin.host.clone(),
        port: origin.port,
        path: req_desc.path.clone(),
    };
    let timeout_secs = if upload.is_some() {
        UPLOAD_HTTPS_TIMEOUT_SECS
    } else {
        DEFAULT_HTTPS_TIMEOUT_SECS
    };

    Ok((
        HttpRequestSpec {
            destination: dest,
            path_and_query,
            method,
            headers,
            body: body.to_vec(),
            expected_pin,
            timeout_duration: Duration::from_secs(timeout_secs),
            max_response_bytes: MAX_HTTPS_RESPONSE_BYTES,
            discard_body: false,
        },
        rendered_auth_headers,
    ))
}

fn build_resource_body(
    req_desc: &ResultsRequest,
    upload: Option<&[u8]>,
    body_override: Option<&BodyOverride>,
    secret: &SecretMaterial,
    captured: &BTreeMap<String, Zeroizing<String>>,
    method: &Method,
) -> Result<(Zeroizing<Vec<u8>>, Option<String>), TransportError> {
    if let Some(over) = body_override {
        if !method_allows_body(method) {
            return Err(TransportError::InvalidUsage(format!(
                "HTTP method {method} does not allow a provisioning request body"
            )));
        }
        return match over {
            BodyOverride::Json(val) => {
                let bytes = Zeroizing::new(serde_json::to_vec(val).map_err(|e| {
                    TransportError::InvalidUsage(format!("JSON serialization error: {e}"))
                })?);
                if bytes.len() > HTTPS_BODY_LIMIT {
                    return Err(TransportError::TooLarge);
                }
                Ok((bytes, Some("application/json".to_string())))
            }
            BodyOverride::Form(fields) => {
                if fields.len() > MAX_FORM_OR_HEADER_KEYS {
                    return Err(TransportError::InvalidUsage(
                        "form body exceeds 16 field limit".to_string(),
                    ));
                }
                let mut ser = form_urlencoded::Serializer::new(String::new());
                for (k, v) in fields {
                    ser.append_pair(k, v);
                }
                let encoded = Zeroizing::new(ser.finish());
                if encoded.len() > HTTPS_BODY_LIMIT {
                    return Err(TransportError::TooLarge);
                }
                Ok((
                    Zeroizing::new(encoded.as_bytes().to_vec()),
                    Some("application/x-www-form-urlencoded".to_string()),
                ))
            }
        };
    }

    let body_kind_count = usize::from(req_desc.form.is_some())
        + usize::from(req_desc.json.is_some())
        + usize::from(req_desc.raw_body.is_some())
        + usize::from(req_desc.multipart.is_some());
    if body_kind_count > 1 {
        return Err(TransportError::InvalidUsage(
            "request can specify at most one of form, json, raw_body, or multipart".to_string(),
        ));
    }

    if let Some(mp) = &req_desc.multipart {
        if !method_allows_body(method) {
            return Err(TransportError::InvalidUsage(format!(
                "HTTP method {method} does not allow a multipart upload body"
            )));
        }
        let raw_upload = upload.ok_or_else(|| {
            TransportError::InvalidUsage(
                "multipart upload requires input_path or input_base64 file bytes".to_string(),
            )
        })?;
        let (body, ct) = build_multipart_body(mp, raw_upload)?;
        return Ok((body, Some(ct)));
    }

    if let Some(raw) = &req_desc.raw_body {
        if !method_allows_body(method) {
            return Err(TransportError::InvalidUsage(format!(
                "HTTP method {method} does not allow a raw_body upload"
            )));
        }
        let raw_upload = upload.ok_or_else(|| {
            TransportError::InvalidUsage(
                "raw_body upload requires input_path or input_base64 file bytes".to_string(),
            )
        })?;
        if raw_upload.is_empty() || raw_upload.len() > HTTPS_UPLOAD_LIMIT {
            return Err(TransportError::TooLarge);
        }
        let ct = raw
            .content_type
            .clone()
            .unwrap_or_else(|| "application/octet-stream".to_string());
        return Ok((Zeroizing::new(raw_upload.to_vec()), Some(ct)));
    }

    if let Some(raw_upload) = upload {
        if !method_allows_body(method) {
            return Err(TransportError::InvalidUsage(format!(
                "HTTP method {method} does not allow an upload body"
            )));
        }
        if req_desc.form.is_some() || req_desc.json.is_some() {
            return Err(TransportError::InvalidUsage(
                "cannot combine binary upload with form or json body".to_string(),
            ));
        }
        if raw_upload.is_empty() || raw_upload.len() > HTTPS_UPLOAD_LIMIT {
            return Err(TransportError::TooLarge);
        }
        return Ok((
            Zeroizing::new(raw_upload.to_vec()),
            Some("application/octet-stream".to_string()),
        ));
    }

    if (req_desc.form.is_some() || req_desc.json.is_some()) && !method_allows_body(method) {
        return Err(TransportError::InvalidUsage(format!(
            "HTTP method {method} does not allow a request body"
        )));
    }

    let allow_secrets = req_desc.auth == HttpsAuth::Template;
    if let Some(json_val) = &req_desc.json {
        let rendered = render_results_json(json_val, secret, captured, allow_secrets)?;
        let bytes =
            Zeroizing::new(serde_json::to_vec(&rendered).map_err(|e| {
                TransportError::InvalidUsage(format!("JSON serialization error: {e}"))
            })?);
        if bytes.len() > HTTPS_BODY_LIMIT {
            return Err(TransportError::TooLarge);
        }
        return Ok((bytes, Some("application/json".to_string())));
    }

    if let Some(form) = &req_desc.form {
        if form.len() > MAX_FORM_OR_HEADER_KEYS {
            return Err(TransportError::InvalidUsage(
                "form body exceeds 16 key limit".to_string(),
            ));
        }
        let mut ser = form_urlencoded::Serializer::new(String::new());
        for (k, v) in form {
            let rendered = render_results_template(v, secret, captured, allow_secrets)?;
            ser.append_pair(k, &rendered);
        }
        let encoded = Zeroizing::new(ser.finish());
        if encoded.len() > HTTPS_BODY_LIMIT {
            return Err(TransportError::TooLarge);
        }
        return Ok((
            Zeroizing::new(encoded.as_bytes().to_vec()),
            Some("application/x-www-form-urlencoded".to_string()),
        ));
    }

    Ok((Zeroizing::new(Vec::new()), None))
}

fn to_http_method(m: HttpMethod) -> Method {
    match m {
        HttpMethod::Get => Method::GET,
        HttpMethod::Head => Method::HEAD,
        HttpMethod::Post => Method::POST,
        HttpMethod::Put => Method::PUT,
        HttpMethod::Patch => Method::PATCH,
        HttpMethod::Delete => Method::DELETE,
        HttpMethod::Options => Method::OPTIONS,
    }
}

fn render_results_template(
    template: &str,
    secret: &SecretMaterial,
    captured: &BTreeMap<String, Zeroizing<String>>,
    allow_secrets: bool,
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

        let resolved: Zeroizing<String> = if let Some(cap_key) = token
            .strip_prefix("session.")
            .or_else(|| token.strip_prefix("capture."))
        {
            captured.get(cap_key).cloned().ok_or_else(|| {
                TransportError::InvalidUsage(format!(
                    "captured session value '{cap_key}' is unavailable"
                ))
            })?
        } else if allow_secrets {
            resolve_secret_token(token, secret)?
        } else {
            return Err(TransportError::InvalidUsage(format!(
                "placeholder '{{{{{token}}}}}' is not permitted in this auth mode"
            )));
        };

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

fn render_results_json(
    value: &Value,
    secret: &SecretMaterial,
    captured: &BTreeMap<String, Zeroizing<String>>,
    allow_secrets: bool,
) -> Result<Value, TransportError> {
    render_results_json_depth(value, secret, captured, allow_secrets, 0)
}

fn render_results_json_depth(
    value: &Value,
    secret: &SecretMaterial,
    captured: &BTreeMap<String, Zeroizing<String>>,
    allow_secrets: bool,
    depth: usize,
) -> Result<Value, TransportError> {
    if depth > 16 {
        return Err(TransportError::InvalidUsage(
            "JSON template exceeds depth limit".to_string(),
        ));
    }
    match value {
        Value::String(s) => Ok(Value::String(
            render_results_template(s, secret, captured, allow_secrets)?.to_string(),
        )),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(render_results_json_depth(
                    item,
                    secret,
                    captured,
                    allow_secrets,
                    depth + 1,
                )?);
            }
            Ok(Value::Array(out))
        }
        Value::Object(obj) => {
            let mut out = Map::new();
            for (k, v) in obj {
                if k.contains("{{") || k.contains("}}") {
                    return Err(TransportError::InvalidUsage(
                        "template placeholders are not allowed in JSON keys".to_string(),
                    ));
                }
                out.insert(
                    k.clone(),
                    render_results_json_depth(v, secret, captured, allow_secrets, depth + 1)?,
                );
            }
            Ok(Value::Object(out))
        }
        other => Ok(other.clone()),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_projected_payload(
    status: u16,
    resp_headers: &BTreeMap<String, String>,
    body: &[u8],
    projection: Option<&ResultProjection>,
    secret: &SecretMaterial,
    captured: &BTreeMap<String, Zeroizing<String>>,
    extra_forbidden: &[Zeroizing<String>],
    allow_username: bool,
) -> Result<Value, TransportError> {
    let forbidden = build_forbidden_set(secret, captured, extra_forbidden, allow_username);

    let exported_headers = if let Some(proj) = projection {
        if let Some(wanted) = &proj.headers {
            Some(project_headers(resp_headers, wanted, &forbidden)?)
        } else {
            None
        }
    } else {
        None
    };

    if status == 204 || body.iter().all(|b| b.is_ascii_whitespace()) {
        let mut obj = Map::new();
        obj.insert(
            "outcome".to_string(),
            Value::String("succeeded".to_string()),
        );
        obj.insert("http_status".to_string(), json!(status));
        obj.insert("data".to_string(), Value::Array(Vec::new()));
        if let Some(hdrs) = exported_headers {
            obj.insert("headers".to_string(), Value::Object(hdrs));
        }
        return Ok(Value::Object(obj));
    }

    let doc = parse_strict_json_bytes(body, RESULT_MAX_DEPTH).map_err(|e| {
        TransportError::Unavailable(format!("upstream response was not valid JSON: {e}"))
    })?;

    let data = if let Some(proj) = projection {
        project_json_result(&doc, proj)?
    } else {
        Value::Null
    };

    check_value_for_forbidden(&data, &forbidden)?;

    let mut obj = Map::new();
    obj.insert(
        "outcome".to_string(),
        Value::String("succeeded".to_string()),
    );
    obj.insert("http_status".to_string(), json!(status));
    obj.insert("data".to_string(), data);
    if let Some(hdrs) = exported_headers {
        obj.insert("headers".to_string(), Value::Object(hdrs));
    }
    let payload = Value::Object(obj);
    let encoded_len = serde_json::to_vec(&payload)
        .map(|b| b.len())
        .unwrap_or(usize::MAX);
    if encoded_len > RESULT_LIMIT {
        return Err(TransportError::TooLarge);
    }
    Ok(payload)
}

fn project_headers(
    resp_headers: &BTreeMap<String, String>,
    wanted: &[String],
    forbidden: &[Zeroizing<String>],
) -> Result<Map<String, Value>, TransportError> {
    let mut map = Map::new();
    for raw_name in wanted {
        let lower = raw_name.trim().to_ascii_lowercase();
        if FORBIDDEN_RESULT_HEADERS.contains(&lower.as_str()) {
            return Err(TransportError::ForbiddenOutput);
        }
        if let Some(val) = resp_headers.get(&lower) {
            if contains_forbidden_substring(val, forbidden) {
                return Err(TransportError::ForbiddenOutput);
            }
            map.insert(raw_name.clone(), Value::String(val.clone()));
        } else {
            map.insert(raw_name.clone(), Value::Null);
        }
    }
    Ok(map)
}

fn project_json_result(doc: &Value, proj: &ResultProjection) -> Result<Value, TransportError> {
    let target = if proj.path.is_empty() {
        doc
    } else {
        doc.pointer(&proj.path).ok_or_else(|| {
            TransportError::Unavailable(format!(
                "result.path '{}' not found in response JSON",
                proj.path
            ))
        })?
    };

    if let Some(cols) = &proj.columns {
        if cols.is_empty() || cols.len() > MAX_RESULT_COLUMNS {
            return Err(TransportError::InvalidUsage(
                "result.columns must contain 1 to 32 entries".to_string(),
            ));
        }
        return match target {
            Value::Object(_) => Ok(Value::Array(vec![Value::Object(project_object_columns(
                target, cols,
            )?)])),
            Value::Array(items) => {
                if items.len() > MAX_ROWS {
                    return Err(TransportError::TooLarge);
                }
                let mut rows = Vec::with_capacity(items.len());
                for item in items {
                    if !item.is_object() {
                        return Err(TransportError::Unavailable(
                            "expected array of JSON objects for column projection".to_string(),
                        ));
                    }
                    rows.push(Value::Object(project_object_columns(item, cols)?));
                }
                Ok(Value::Array(rows))
            }
            _ => Err(TransportError::Unavailable(
                "result.columns projection requires a JSON object or array of objects".to_string(),
            )),
        };
    }

    if let Some(scalar_col) = &proj.scalar {
        if !is_json_scalar(target) {
            return Err(TransportError::Unavailable(
                "result.scalar target resolved to non-scalar JSON value".to_string(),
            ));
        }
        let mut row = Map::new();
        row.insert(scalar_col.clone(), target.clone());
        return Ok(Value::Array(vec![Value::Object(row)]));
    }

    if is_json_scalar(target) {
        return Ok(target.clone());
    }
    Err(TransportError::InvalidUsage(
        "result projection must specify columns or scalar for object/array targets".to_string(),
    ))
}

fn project_object_columns(
    obj: &Value,
    cols: &[String],
) -> Result<Map<String, Value>, TransportError> {
    let mut row = Map::new();
    let mut seen = BTreeSet::new();
    for col in cols {
        if is_private_result_column(col) {
            return Err(TransportError::InvalidUsage(format!(
                "result column '{col}' is private and cannot be projected"
            )));
        }
        if !seen.insert(col.as_str()) {
            continue;
        }
        let val = extract_dotted_field(obj, col).unwrap_or(Value::Null);
        if !is_json_scalar(&val) {
            return Err(TransportError::Unavailable(format!(
                "projected column '{col}' resolved to a non-scalar JSON value"
            )));
        }
        row.insert(col.clone(), val);
    }
    Ok(row)
}

fn extract_dotted_field(obj: &Value, field: &str) -> Option<Value> {
    if let Some(map) = obj.as_object() {
        if let Some(direct) = map.get(field) {
            return Some(direct.clone());
        }
    }
    let mut cur = obj;
    for seg in field.split('.') {
        cur = cur.as_object()?.get(seg)?;
    }
    Some(cur.clone())
}

fn is_json_scalar(val: &Value) -> bool {
    matches!(
        val,
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_)
    )
}

/// Builds the full list of normalized forbidden secret substrings (including derived
/// JSON-escaped, URL-encoded, and Base64 forms via `keeper_core::scrub::forbidden_variants`).
pub(crate) fn build_forbidden_set(
    secret: &SecretMaterial,
    captured: &BTreeMap<String, Zeroizing<String>>,
    extra_forbidden: &[Zeroizing<String>],
    allow_username: bool,
) -> Vec<Zeroizing<String>> {
    let mut raw_secrets: Vec<&str> = Vec::new();
    let user_pass_pair =
        if !allow_username && !secret.username.is_empty() && !secret.password.is_empty() {
            Some(Zeroizing::new(format!(
                "{}:{}",
                secret.username,
                secret.password.as_str()
            )))
        } else {
            None
        };
    if !allow_username && !secret.username.is_empty() {
        raw_secrets.push(secret.username.as_str());
    }
    if let Some(ref pair) = user_pass_pair {
        raw_secrets.push(pair.as_str());
    }
    if !secret.password.is_empty() {
        raw_secrets.push(secret.password.as_str());
    }
    if let Some(totp) = &secret.totp_code {
        if !totp.is_empty() {
            raw_secrets.push(totp.as_str());
        }
    }
    for v in secret.custom_attributes.values() {
        if !v.is_empty() {
            raw_secrets.push(v.as_str());
        }
    }
    if let Some(pk) = &secret.ssh_private_key {
        if !pk.is_empty() {
            raw_secrets.push(pk.as_str());
        }
    }
    if let Some(pp) = &secret.ssh_passphrase {
        if !pp.is_empty() {
            raw_secrets.push(pp.as_str());
        }
    }
    for v in &secret.forbidden_variants {
        if !v.is_empty() {
            raw_secrets.push(v.as_str());
        }
    }
    for v in captured.values() {
        if !v.is_empty() {
            raw_secrets.push(v.as_str());
        }
    }
    for v in extra_forbidden {
        if !v.is_empty() {
            raw_secrets.push(v.as_str());
        }
    }

    let mut variants = forbidden_variants(raw_secrets.iter().copied());
    // Also preserve exact non-trivial secrets >= 4 chars even if casing matches directly.
    for raw in raw_secrets {
        if raw.len() >= 4 && !variants.iter().any(|v| v.as_str() == raw) {
            variants.push(Zeroizing::new(raw.to_string()));
        }
    }
    variants
}

fn check_value_for_forbidden(
    val: &Value,
    forbidden: &[Zeroizing<String>],
) -> Result<(), TransportError> {
    if forbidden.is_empty() {
        return Ok(());
    }
    if let Ok(serialized) = serde_json::to_string(val) {
        if contains_forbidden_substring(&serialized, forbidden) {
            return Err(TransportError::ForbiddenOutput);
        }
    }
    check_value_leaves(val, forbidden)
}

fn check_value_leaves(val: &Value, forbidden: &[Zeroizing<String>]) -> Result<(), TransportError> {
    match val {
        Value::String(s) => {
            if contains_forbidden_substring(s, forbidden) {
                return Err(TransportError::ForbiddenOutput);
            }
        }
        Value::Array(items) => {
            for item in items {
                check_value_leaves(item, forbidden)?;
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                if contains_forbidden_substring(k, forbidden) {
                    return Err(TransportError::ForbiddenOutput);
                }
                check_value_leaves(v, forbidden)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Returns `true` if `haystack` contains any forbidden secret variant.
pub(crate) fn contains_forbidden_substring(
    haystack: &str,
    forbidden: &[Zeroizing<String>],
) -> bool {
    if haystack.is_empty() || forbidden.is_empty() {
        return false;
    }
    for needle in forbidden {
        if !needle.is_empty() && haystack.contains(needle.as_str()) {
            return true;
        }
    }
    false
}
