//! Pinned-leaf SHA-256 TLS verification and zero-redirect HTTPS client transport.

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use flate2::write::{DeflateDecoder, GzDecoder, ZlibDecoder};
use http::header::{CONTENT_LENGTH, HOST, LOCATION, SET_COOKIE};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Uri};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use keeper_core::origin::{Destination, Scheme};
use keeper_core::protocol::sanitize_error_detail;
use parking_lot::Mutex;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore,
    SignatureScheme,
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use crate::contract::TransportError;

/// Default maximum response size (5 MiB) for HTTPS result & provisioning calls.
pub const MAX_HTTPS_RESPONSE_BYTES: usize = 5 * 1024 * 1024;

/// Default HTTPS request timeout in seconds.
pub const DEFAULT_HTTPS_TIMEOUT_SECS: u64 = 10;

/// Extended HTTPS request timeout in seconds when uploading binary payloads (`raw_body`/`multipart`).
pub const UPLOAD_HTTPS_TIMEOUT_SECS: u64 = 90;

/// Maximum allowed HTTPS request timeout in seconds.
pub const MAX_HTTPS_TIMEOUT_SECS: u64 = 120;

/// Computes the lowercase 64-character SHA-256 hex fingerprint of a DER certificate.
pub fn cert_sha256_hex(cert: &CertificateDer<'_>) -> String {
    let digest = Sha256::digest(cert.as_ref());
    hex::encode(digest)
}

/// Validates and normalizes an explicit SHA-256 certificate pin to 64 lowercase hex chars.
pub fn normalize_sha256_pin(raw: &str) -> Result<String, TransportError> {
    let trimmed = raw.trim();
    let hex_part = trimmed
        .strip_prefix("sha256:")
        .or_else(|| trimmed.strip_prefix("SHA256:"))
        .unwrap_or(trimmed);
    if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(TransportError::InvalidUsage(
            "certificate_sha256 must be 64 hexadecimal characters".to_string(),
        ));
    }
    Ok(hex_part.to_ascii_lowercase())
}

/// Resolves and validates the expected SHA-256 certificate pin for an `https://` origin.
///
/// Rejects conflicting pins between `explicit_pin` and `pinned_certificates`.
pub fn resolve_pin_for_origin(
    origin: &str,
    explicit_pin: Option<&str>,
    pinned_certificates: &[(String, String)],
) -> Result<Option<String>, TransportError> {
    let normalized_origin = normalize_https_origin(origin)?;
    let explicit = explicit_pin.map(normalize_sha256_pin).transpose()?;

    let mut store_pin: Option<String> = None;
    for (entry_origin, entry_fp) in pinned_certificates {
        let entry_norm = match normalize_https_origin(entry_origin) {
            Ok(norm) => norm,
            Err(_) => continue,
        };
        if entry_norm == normalized_origin {
            let norm_fp = normalize_sha256_pin(entry_fp)?;
            if let Some(prev) = &store_pin {
                if prev != &norm_fp {
                    return Err(TransportError::InvalidUsage(
                        "conflicting pinned certificate fingerprints for origin".to_string(),
                    ));
                }
            }
            store_pin = Some(norm_fp);
        }
    }

    match (explicit, store_pin) {
        (Some(a), Some(b)) if a != b => Err(TransportError::InvalidUsage(
            "conflicting certificate_sha256 and pinned certificate values".to_string(),
        )),
        (Some(a), _) => Ok(Some(a)),
        (None, Some(b)) => Ok(Some(b)),
        (None, None) => Ok(None),
    }
}

/// Normalizes any `https://...` URL or origin to canonical `https://host:port/` form.
pub fn normalize_https_origin(raw: &str) -> Result<String, TransportError> {
    let dest = Destination::parse(raw, &[Scheme::Https])
        .map_err(|e| TransportError::InvalidUsage(format!("invalid HTTPS URL or origin: {e}")))?;
    let origin = Destination {
        scheme: Scheme::Https,
        host: dest.host,
        port: dest.port,
        path: "/".to_string(),
    };
    Ok(origin.url())
}

/// Shared TLS configuration options (such as additional test trust anchors).
#[derive(Clone, Default)]
pub struct TlsTrustOptions {
    /// Additional DER-encoded CA root certificates merged with native & WebPKI roots.
    pub extra_roots: Vec<CertificateDer<'static>>,
}

impl std::fmt::Debug for TlsTrustOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsTrustOptions")
            .field("extra_roots_count", &self.extra_roots.len())
            .finish()
    }
}

/// Custom `rustls` certificate verifier supporting pinned-leaf SHA-256 verification and
/// fallback to native/WebPKI trust anchors while capturing untrusted self-signed leaf pins.
#[derive(Debug)]
pub struct KeeperCertVerifier {
    expected_pin: Option<String>,
    fallback: Arc<dyn ServerCertVerifier>,
    provider: Arc<CryptoProvider>,
    presented_fingerprint: Arc<Mutex<Option<String>>>,
    pin_mismatch: Arc<AtomicBool>,
    requires_pin_fingerprint: Arc<Mutex<Option<String>>>,
}

impl KeeperCertVerifier {
    /// Constructs a [`KeeperCertVerifier`] with system + WebPKI roots and optional `extra_roots`.
    pub fn new(
        expected_pin: Option<String>,
        extra_roots: &[CertificateDer<'static>],
    ) -> Result<Self, TransportError> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let roots = build_root_store(extra_roots);
        let fallback =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
                .build()
                .map_err(|e| {
                    TransportError::Unavailable(format!("TLS verifier initialization failed: {e}"))
                })?;

        Ok(Self {
            expected_pin,
            fallback,
            provider,
            presented_fingerprint: Arc::new(Mutex::new(None)),
            pin_mismatch: Arc::new(AtomicBool::new(false)),
            requires_pin_fingerprint: Arc::new(Mutex::new(None)),
        })
    }

    /// Returns the SHA-256 lowercase hex fingerprint of the leaf cert presented in the handshake.
    pub fn presented_fingerprint(&self) -> Option<String> {
        self.presented_fingerprint.lock().clone()
    }

    /// Returns `true` if a pinned certificate check failed due to a fingerprint mismatch.
    pub fn had_pin_mismatch(&self) -> bool {
        self.pin_mismatch.load(Ordering::SeqCst)
    }

    /// Returns the untrusted self-signed/unknown-issuer leaf fingerprint when pinning is required.
    pub fn pin_required_fingerprint(&self) -> Option<String> {
        self.requires_pin_fingerprint.lock().clone()
    }
}

impl ServerCertVerifier for KeeperCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let presented = cert_sha256_hex(end_entity);
        *self.presented_fingerprint.lock() = Some(presented.clone());

        if let Some(ref expected) = self.expected_pin {
            if bool::from(expected.as_bytes().ct_eq(presented.as_bytes())) {
                return Ok(ServerCertVerified::assertion());
            }
            self.pin_mismatch.store(true, Ordering::SeqCst);
            return Err(TlsError::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }

        match self.fallback.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Ok(verified) => Ok(verified),
            Err(err) => {
                if matches!(
                    err,
                    TlsError::InvalidCertificate(
                        CertificateError::UnknownIssuer | CertificateError::Other(_)
                    )
                ) {
                    *self.requires_pin_fingerprint.lock() = Some(presented);
                }
                Err(err)
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn build_root_store(extra_roots: &[CertificateDer<'static>]) -> RootCertStore {
    let mut store = RootCertStore::empty();
    store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = store.add(cert);
    }
    for cert in extra_roots {
        let _ = store.add(cert.clone());
    }
    store
}

/// Builds a `rustls::ClientConfig` paired with its [`KeeperCertVerifier`].
pub fn build_tls_client_config(
    expected_pin: Option<String>,
    alpn_protocols: Vec<Vec<u8>>,
    trust: &TlsTrustOptions,
) -> Result<(Arc<ClientConfig>, Arc<KeeperCertVerifier>), TransportError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(KeeperCertVerifier::new(expected_pin, &trust.extra_roots)?);
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| {
            TransportError::Unavailable(format!("TLS protocol version setup failed: {e}"))
        })?
        .dangerous()
        .with_custom_certificate_verifier(Arc::clone(&verifier) as Arc<dyn ServerCertVerifier>)
        .with_no_client_auth();
    config.alpn_protocols = alpn_protocols;
    Ok((Arc::new(config), verifier))
}

/// Resolves `host:port`, opens a TCP connection, and performs a pinned/verified TLS handshake.
///
/// Returns the connected [`TlsStream`] and presented leaf SHA-256 hex fingerprint.
pub async fn connect_tls_stream(
    origin_for_error: &str,
    host: &str,
    port: u16,
    expected_pin: Option<String>,
    alpn_protocols: Vec<Vec<u8>>,
    trust: &TlsTrustOptions,
    timeout_duration: Duration,
) -> Result<(TlsStream<TcpStream>, Option<String>), TransportError> {
    let (client_config, verifier) = build_tls_client_config(expected_pin, alpn_protocols, trust)?;
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|_| TransportError::InvalidUsage(format!("invalid TLS server host '{host}'")))?;

    let addrs: Vec<SocketAddr> = timeout(timeout_duration, tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| TransportError::Timeout)?
        .map_err(|e| TransportError::Unavailable(sanitize_io_error("DNS lookup failed", &e)))?
        .collect();

    if addrs.is_empty() {
        return Err(TransportError::Unavailable(
            "remote host resolved to no addresses".to_string(),
        ));
    }

    let tcp = timeout(timeout_duration, connect_first_addr(&addrs))
        .await
        .map_err(|_| TransportError::Timeout)??;
    let _ = tcp.set_nodelay(true);

    let connector = TlsConnector::from(client_config);
    let tls = timeout(timeout_duration, connector.connect(server_name, tcp))
        .await
        .map_err(|_| TransportError::Timeout)?
        .map_err(|err| map_tls_handshake_error(origin_for_error, &verifier, &err))?;

    let presented = verifier.presented_fingerprint();
    Ok((tls, presented))
}

async fn connect_first_addr(addrs: &[SocketAddr]) -> Result<TcpStream, TransportError> {
    let mut last_err: Option<io::Error> = None;
    for addr in addrs {
        match TcpStream::connect(addr).await {
            Ok(stream) => return Ok(stream),
            Err(err) => last_err = Some(err),
        }
    }
    let detail = last_err
        .map(|e| sanitize_io_error("TCP connection failed", &e))
        .unwrap_or_else(|| "TCP connection failed".to_string());
    Err(TransportError::Unavailable(detail))
}

fn map_tls_handshake_error(
    origin: &str,
    verifier: &KeeperCertVerifier,
    err: &io::Error,
) -> TransportError {
    if verifier.had_pin_mismatch() {
        return TransportError::CertificateMismatch {
            origin: origin.to_string(),
        };
    }
    if let Some(fp) = verifier.pin_required_fingerprint() {
        return TransportError::CertificatePinRequired {
            origin: origin.to_string(),
            fingerprint: fp,
        };
    }
    TransportError::Unavailable(sanitize_io_error("TLS handshake failed", err))
}

fn sanitize_io_error(prefix: &str, err: &io::Error) -> String {
    match sanitize_error_detail(&err.to_string()) {
        Some(detail) => format!("{prefix}: {detail}"),
        None => prefix.to_string(),
    }
}

/// Request parameters for a single pinned zero-redirect HTTPS exchange.
#[derive(Clone, Debug)]
pub struct HttpRequestSpec {
    pub destination: Destination,
    pub path_and_query: String,
    pub method: Method,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
    pub expected_pin: Option<String>,
    pub timeout_duration: Duration,
    pub max_response_bytes: usize,
    pub discard_body: bool,
}

/// Response returned by [`execute_pinned_https`].
#[derive(Clone, Debug)]
pub struct HttpResponseData {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub set_cookies: Vec<String>,
    pub body: Vec<u8>,
    pub certificate_fingerprint: Option<String>,
}

/// Maximum error response body bytes read and scrubbed on non-2xx HTTPS responses.
pub const MAX_HTTP_ERROR_BODY_BYTES: usize = 4096;

/// Executes a single HTTPS request with pinned-leaf verification, strict timeout,
/// decompression/size limits, and zero redirect following.
pub async fn execute_pinned_https(
    spec: HttpRequestSpec,
    trust: &TlsTrustOptions,
) -> Result<HttpResponseData, TransportError> {
    execute_pinned_https_mode(spec, trust, false).await
}

/// Executes a single HTTPS request like [`execute_pinned_https`], but returns non-2xx
/// responses (including 302/303 with `Location` header) as [`HttpResponseData`] without
/// following redirects. Used by browser sign-in to inspect `302`/`303` `Location` headers.
pub async fn execute_pinned_https_raw_status(
    spec: HttpRequestSpec,
    trust: &TlsTrustOptions,
) -> Result<HttpResponseData, TransportError> {
    execute_pinned_https_mode(spec, trust, true).await
}

async fn execute_pinned_https_mode(
    spec: HttpRequestSpec,
    trust: &TlsTrustOptions,
    allow_non_2xx: bool,
) -> Result<HttpResponseData, TransportError> {
    let origin = Destination {
        scheme: Scheme::Https,
        host: spec.destination.host.clone(),
        port: spec.destination.port,
        path: "/".to_string(),
    }
    .url();

    let timeout_dur = spec.timeout_duration;
    timeout(
        timeout_dur,
        execute_pinned_https_inner(spec, &origin, trust, allow_non_2xx),
    )
    .await
    .map_err(|_| TransportError::Timeout)?
}

async fn execute_pinned_https_inner(
    spec: HttpRequestSpec,
    origin: &str,
    trust: &TlsTrustOptions,
    allow_non_2xx: bool,
) -> Result<HttpResponseData, TransportError> {
    let (tls, presented_fp) = connect_tls_stream(
        origin,
        &spec.destination.host,
        spec.destination.port,
        spec.expected_pin,
        vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        trust,
        spec.timeout_duration,
    )
    .await?;

    let is_h2 = tls.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
    let authority_host = format_host_header(&spec.destination.host, spec.destination.port);
    let uri = build_request_uri(is_h2, &authority_host, &spec.path_and_query)?;

    let mut req_builder = Request::builder().method(spec.method.clone()).uri(uri);
    let headers_mut = req_builder.headers_mut().ok_or_else(|| {
        TransportError::Unavailable("failed to construct HTTP headers".to_string())
    })?;

    for (name, val) in &spec.headers {
        headers_mut.append(name.clone(), val.clone());
    }
    if !is_h2 && !headers_mut.contains_key(HOST) {
        let host_val = HeaderValue::from_str(&authority_host).map_err(|_| {
            TransportError::InvalidUsage("invalid Host header authority".to_string())
        })?;
        headers_mut.insert(HOST, host_val);
    }

    let req = req_builder
        .body(Full::new(Bytes::from(spec.body)))
        .map_err(|e| TransportError::InvalidUsage(format!("invalid HTTP request: {e}")))?;

    let io = TokioIo::new(tls);
    let response = if is_h2 {
        let (mut sender, conn) = http2::handshake(TokioExecutor::new(), io)
            .await
            .map_err(|e| TransportError::Unavailable(format!("HTTP/2 handshake failed: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender
            .send_request(req)
            .await
            .map_err(|e| TransportError::Unavailable(format!("HTTP/2 request failed: {e}")))?
    } else {
        let (mut sender, conn) = http1::handshake(io)
            .await
            .map_err(|e| TransportError::Unavailable(format!("HTTP/1.1 handshake failed: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        sender
            .send_request(req)
            .await
            .map_err(|e| TransportError::Unavailable(format!("HTTP/1.1 request failed: {e}")))?
    };

    let status = response.status().as_u16();
    let set_cookies: Vec<String> = response
        .headers()
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok().map(ToOwned::to_owned))
        .collect();
    let resp_headers = collect_response_headers(response.headers());
    let content_encoding = resp_headers
        .get("content-encoding")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    // Never follow redirects (3xx) and reject non-2xx HTTP statuses unless raw status mode is enabled.
    if !allow_non_2xx && ((300..400).contains(&status) || !(200..300).contains(&status)) {
        if response.headers().contains_key(LOCATION) {
            tracing::debug!(status, "refusing to follow HTTPS redirect");
        }
        let err_raw = read_truncated_body(response.into_body(), MAX_HTTP_ERROR_BODY_BYTES).await;
        let err_decoded =
            decompress_truncated_error_body(&err_raw, &content_encoding, MAX_HTTP_ERROR_BODY_BYTES);
        let text = String::from_utf8_lossy(&err_decoded);
        let scrubbed = keeper_core::scrub::scrub_error_text(
            &text,
            std::iter::empty::<&str>(),
            keeper_core::scrub::DEFAULT_SCRUB_MAX_LEN,
        );
        let body = if scrubbed.is_empty() {
            None
        } else {
            Some(scrubbed)
        };
        return Err(TransportError::HttpStatus { status, body });
    }

    if spec.discard_body {
        drop(response);
        return Ok(HttpResponseData {
            status,
            headers: resp_headers,
            set_cookies,
            body: Vec::new(),
            certificate_fingerprint: presented_fp,
        });
    }

    if let Some(cl_val) = response.headers().get(CONTENT_LENGTH) {
        if let Ok(cl_str) = cl_val.to_str() {
            if let Ok(cl) = cl_str.trim().parse::<usize>() {
                if cl > spec.max_response_bytes {
                    return Err(TransportError::TooLarge);
                }
            }
        }
    }

    let raw_bytes = read_bounded_body(response.into_body(), spec.max_response_bytes).await?;
    let decoded = decompress_bounded_body(&raw_bytes, &content_encoding, spec.max_response_bytes)?;

    Ok(HttpResponseData {
        status,
        headers: resp_headers,
        set_cookies,
        body: decoded,
        certificate_fingerprint: presented_fp,
    })
}

fn build_request_uri(
    is_h2: bool,
    authority_host: &str,
    path_and_query: &str,
) -> Result<Uri, TransportError> {
    // HTTP/2 requests require an absolute URI so hyper populates the mandatory `:scheme` and
    // `:authority` pseudo-headers; HTTP/1.1 uses origin-form path-and-query plus a `Host` header.
    if is_h2 {
        format!("https://{authority_host}{path_and_query}")
            .parse()
            .map_err(|_| {
                TransportError::InvalidUsage("invalid HTTP/2 request target URI".to_string())
            })
    } else {
        path_and_query.parse().map_err(|_| {
            TransportError::InvalidUsage("invalid HTTP request target URI".to_string())
        })
    }
}

fn format_host_header(host: &str, port: u16) -> String {
    let bare = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    if port == 443 {
        bare
    } else {
        format!("{bare}:{port}")
    }
}

fn collect_response_headers(headers: &HeaderMap) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (name, val) in headers {
        if let Ok(s) = val.to_str() {
            let key = name.as_str().to_ascii_lowercase();
            map.entry(key)
                .and_modify(|existing: &mut String| {
                    if !existing.is_empty() {
                        existing.push_str(", ");
                    }
                    existing.push_str(s);
                })
                .or_insert_with(|| s.to_string());
        }
    }
    map
}

async fn read_bounded_body(
    mut body: Incoming,
    max_bytes: usize,
) -> Result<Vec<u8>, TransportError> {
    let mut out = Vec::new();
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|e| {
            TransportError::Unavailable(format!("failed to read HTTP response body: {e}"))
        })?;
        if let Some(chunk) = frame.data_ref() {
            if out.len().saturating_add(chunk.len()) > max_bytes {
                return Err(TransportError::TooLarge);
            }
            out.extend_from_slice(chunk);
        }
    }
    Ok(out)
}

async fn read_truncated_body(mut body: Incoming, max_bytes: usize) -> Vec<u8> {
    let mut out = Vec::new();
    while out.len() < max_bytes {
        match body.frame().await {
            Some(Ok(frame)) => {
                if let Some(chunk) = frame.data_ref() {
                    let take = (max_bytes - out.len()).min(chunk.len());
                    out.extend_from_slice(&chunk[..take]);
                    if take < chunk.len() {
                        break;
                    }
                }
            }
            _ => break,
        }
    }
    out
}

fn decompress_truncated_error_body(
    raw: &[u8],
    content_encoding: &str,
    max_bytes: usize,
) -> Vec<u8> {
    if raw.is_empty() {
        return Vec::new();
    }
    let enc = content_encoding.trim();
    if enc.is_empty() || enc == "identity" {
        return raw[..raw.len().min(max_bytes)].to_vec();
    }
    if enc == "gzip" || enc == "x-gzip" {
        let mut decoder = GzDecoder::new(BoundedSink::new(max_bytes));
        let _ = decoder.write_all(raw);
        let _ = decoder.flush();
        let buf = std::mem::take(&mut decoder.sink_mut().buf);
        if !buf.is_empty() {
            return buf;
        }
    } else if enc == "deflate" {
        let mut zlib_dec = ZlibDecoder::new(BoundedSink::new(max_bytes));
        let _ = zlib_dec.write_all(raw);
        let _ = zlib_dec.flush();
        let buf = std::mem::take(&mut zlib_dec.sink_mut().buf);
        if !buf.is_empty() {
            return buf;
        }
        let mut raw_dec = DeflateDecoder::new(BoundedSink::new(max_bytes));
        let _ = raw_dec.write_all(raw);
        let _ = raw_dec.flush();
        let buf2 = std::mem::take(&mut raw_dec.sink_mut().buf);
        if !buf2.is_empty() {
            return buf2;
        }
    }
    Vec::new()
}

struct BoundedSink {
    buf: Vec<u8>,
    limit: usize,
    overflowed: bool,
}

impl BoundedSink {
    fn new(limit: usize) -> Self {
        Self {
            buf: Vec::new(),
            limit,
            overflowed: false,
        }
    }
}

impl Write for BoundedSink {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.buf.len().saturating_add(data.len()) > self.limit {
            self.overflowed = true;
            return Err(io::Error::other("decompressed response exceeds size limit"));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn decompress_bounded_body(
    raw: &[u8],
    content_encoding: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, TransportError> {
    let enc = content_encoding.trim();
    if enc.is_empty() || enc == "identity" {
        if raw.len() > max_bytes {
            return Err(TransportError::TooLarge);
        }
        return Ok(raw.to_vec());
    }
    if enc == "gzip" || enc == "x-gzip" {
        let mut decoder = GzDecoder::new(BoundedSink::new(max_bytes));
        return finish_decoder(&mut decoder, raw);
    }
    if enc == "deflate" {
        let mut zlib_dec = ZlibDecoder::new(BoundedSink::new(max_bytes));
        match finish_decoder(&mut zlib_dec, raw) {
            Ok(bytes) => return Ok(bytes),
            Err(TransportError::TooLarge) => return Err(TransportError::TooLarge),
            Err(_) => {}
        }
        let mut raw_dec = DeflateDecoder::new(BoundedSink::new(max_bytes));
        return finish_decoder(&mut raw_dec, raw);
    }
    Err(TransportError::InvalidUsage(format!(
        "unsupported HTTP response Content-Encoding '{enc}'"
    )))
}

fn finish_decoder<D: Write + IntoInnerSink>(
    decoder: &mut D,
    raw: &[u8],
) -> Result<Vec<u8>, TransportError> {
    let write_res = decoder.write_all(raw);
    let flush_res = if write_res.is_ok() {
        decoder.flush()
    } else {
        Ok(())
    };
    if decoder.sink_ref().overflowed {
        return Err(TransportError::TooLarge);
    }
    if write_res.is_err() || flush_res.is_err() {
        return Err(TransportError::Unavailable(
            "failed to decompress HTTP response body".to_string(),
        ));
    }
    Ok(std::mem::take(&mut decoder.sink_mut().buf))
}

trait IntoInnerSink {
    fn sink_ref(&self) -> &BoundedSink;
    fn sink_mut(&mut self) -> &mut BoundedSink;
}

impl IntoInnerSink for GzDecoder<BoundedSink> {
    fn sink_ref(&self) -> &BoundedSink {
        self.get_ref()
    }
    fn sink_mut(&mut self) -> &mut BoundedSink {
        self.get_mut()
    }
}

impl IntoInnerSink for ZlibDecoder<BoundedSink> {
    fn sink_ref(&self) -> &BoundedSink {
        self.get_ref()
    }
    fn sink_mut(&mut self) -> &mut BoundedSink {
        self.get_mut()
    }
}

impl IntoInnerSink for DeflateDecoder<BoundedSink> {
    fn sink_ref(&self) -> &BoundedSink {
        self.get_ref()
    }
    fn sink_mut(&mut self) -> &mut BoundedSink {
        self.get_mut()
    }
}

/// Validates HTTP query keys and values for count, control characters, length, and
/// absence of credential template markers.
pub fn validate_http_query(query: &BTreeMap<String, String>) -> Result<(), TransportError> {
    if query.len() > 32 {
        return Err(TransportError::InvalidUsage(
            "use at most 32 query parameters".to_string(),
        ));
    }
    let mut encoded_len = 0usize;
    for (idx, (name, value)) in query.iter().enumerate() {
        let valid_chars = |s: &str| s.chars().all(|c| !c.is_control());
        if name.is_empty()
            || !valid_chars(name)
            || !valid_chars(value)
            || name.contains("{{")
            || value.contains("{{")
        {
            return Err(TransportError::InvalidUsage(
                "invalid HTTP query parameter".to_string(),
            ));
        }
        if idx > 0 {
            encoded_len += 1;
        }
        encoded_len += url::form_urlencoded::byte_serialize(name.as_bytes())
            .map(str::len)
            .sum::<usize>()
            + 1
            + url::form_urlencoded::byte_serialize(value.as_bytes())
                .map(str::len)
                .sum::<usize>();
    }
    if encoded_len > 2048 {
        return Err(TransportError::InvalidUsage(
            "query exceeds 2048 byte limit".to_string(),
        ));
    }
    Ok(())
}

/// Validates and parses an HTTP header name, rejecting reserved transport headers.
pub fn parse_safe_header_name(name: &str) -> Result<HeaderName, TransportError> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.contains(['\r', '\n', '\0']) || is_reserved_header(trimmed) {
        return Err(TransportError::InvalidUsage(format!(
            "header '{trimmed}' is invalid or reserved"
        )));
    }
    HeaderName::from_bytes(trimmed.as_bytes())
        .map_err(|_| TransportError::InvalidUsage(format!("invalid HTTP header name '{trimmed}'")))
}

/// Validates an HTTP header value (rejecting CR, LF, NUL, and excessive length).
pub fn parse_safe_header_value(name: &str, value: &str) -> Result<HeaderValue, TransportError> {
    if value.len() > 8192 || value.contains(['\r', '\n', '\0']) {
        return Err(TransportError::InvalidUsage(format!(
            "header '{name}' value contains illegal characters or exceeds length limit"
        )));
    }
    HeaderValue::from_str(value).map_err(|_| {
        TransportError::InvalidUsage(format!("header '{name}' contains non-ASCII value"))
    })
}

/// Builds an RFC 7578 `multipart/form-data` request body for `https` and `https_results`.
///
/// Returns `(body_bytes, content_type_header_value)`.
pub fn build_multipart_body(
    mp: &keeper_core::usage::MultipartUploadSpec,
    upload: &[u8],
) -> Result<(zeroize::Zeroizing<Vec<u8>>, String), TransportError> {
    if upload.is_empty() || upload.len() > keeper_core::protocol::HTTPS_UPLOAD_LIMIT {
        return Err(TransportError::TooLarge);
    }
    let boundary = format!("----KeeperBoundary{}", uuid::Uuid::new_v4().simple());
    let mut body = Vec::with_capacity(upload.len().saturating_add(1024));

    for (name, val) in &mp.fields {
        body.extend_from_slice(b"--");
        body.extend_from_slice(boundary.as_bytes());
        body.extend_from_slice(b"\r\nContent-Disposition: form-data; name=\"");
        body.extend_from_slice(name.as_bytes());
        body.extend_from_slice(b"\"\r\n\r\n");
        body.extend_from_slice(val.as_bytes());
        body.extend_from_slice(b"\r\n");
    }

    for (name, val) in &mp.json_fields {
        let serialized = serde_json::to_vec(val).map_err(|e| {
            TransportError::InvalidUsage(format!("multipart JSON field '{name}' error: {e}"))
        })?;
        body.extend_from_slice(b"--");
        body.extend_from_slice(boundary.as_bytes());
        body.extend_from_slice(b"\r\nContent-Disposition: form-data; name=\"");
        body.extend_from_slice(name.as_bytes());
        body.extend_from_slice(b"\"\r\nContent-Type: application/json\r\n\r\n");
        body.extend_from_slice(&serialized);
        body.extend_from_slice(b"\r\n");
    }

    let filename = mp.filename.as_deref().unwrap_or("upload.bin");
    let part_ct = mp
        .content_type
        .as_deref()
        .unwrap_or("application/octet-stream");
    body.extend_from_slice(b"--");
    body.extend_from_slice(boundary.as_bytes());
    body.extend_from_slice(b"\r\nContent-Disposition: form-data; name=\"");
    body.extend_from_slice(mp.file_field.as_bytes());
    body.extend_from_slice(b"\"; filename=\"");
    body.extend_from_slice(filename.as_bytes());
    body.extend_from_slice(b"\"\r\nContent-Type: ");
    body.extend_from_slice(part_ct.as_bytes());
    body.extend_from_slice(b"\r\n\r\n");
    body.extend_from_slice(upload);
    body.extend_from_slice(b"\r\n--");
    body.extend_from_slice(boundary.as_bytes());
    body.extend_from_slice(b"--\r\n");

    let content_type = format!("multipart/form-data; boundary={boundary}");
    Ok((zeroize::Zeroizing::new(body), content_type))
}

/// Returns `true` for hop-by-hop or framing headers controlled by the HTTP client.
pub fn is_reserved_header(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "host"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "upgrade"
    ) || lower.starts_with("proxy-")
        || lower.starts_with("sec-websocket-")
}

/// Parses an HTTP method string into an `http::Method`.
pub fn parse_http_method(raw: &str, default_method: Method) -> Result<Method, TransportError> {
    let m = raw.trim();
    if m.is_empty() {
        return Ok(default_method);
    }
    match m.to_ascii_uppercase().as_str() {
        "GET" => Ok(Method::GET),
        "HEAD" => Ok(Method::HEAD),
        "POST" => Ok(Method::POST),
        "PUT" => Ok(Method::PUT),
        "PATCH" => Ok(Method::PATCH),
        "DELETE" => Ok(Method::DELETE),
        "OPTIONS" => Ok(Method::OPTIONS),
        other => Err(TransportError::InvalidUsage(format!(
            "unsupported HTTP method '{other}'"
        ))),
    }
}

/// Returns `true` for HTTP methods permitted to carry a request body.
pub fn method_allows_body(method: &Method) -> bool {
    matches!(
        *method,
        Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http2_request_uri_includes_scheme_and_authority() {
        let h2_default = build_request_uri(
            true,
            &format_host_header("api.github.com", 443),
            "/repos/NathanJMF/KeeperWindows?per_page=1",
        )
        .unwrap();
        assert_eq!(h2_default.scheme_str(), Some("https"));
        assert_eq!(
            h2_default.authority().map(|a| a.as_str()),
            Some("api.github.com")
        );
        assert_eq!(
            h2_default.path_and_query().map(|pq| pq.as_str()),
            Some("/repos/NathanJMF/KeeperWindows?per_page=1")
        );

        let h2_custom_port =
            build_request_uri(true, &format_host_header("::1", 8443), "/v1/health").unwrap();
        assert_eq!(h2_custom_port.scheme_str(), Some("https"));
        assert_eq!(
            h2_custom_port.authority().map(|a| a.as_str()),
            Some("[::1]:8443")
        );

        let h1 = build_request_uri(
            false,
            &format_host_header("api.github.com", 443),
            "/repos/NathanJMF/KeeperWindows",
        )
        .unwrap();
        assert_eq!(h1.scheme_str(), None);
        assert_eq!(h1.authority(), None);
        assert_eq!(h1.path(), "/repos/NathanJMF/KeeperWindows");
    }
}
