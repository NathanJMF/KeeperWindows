//! Comprehensive unit and localhost integration tests for `keeper-transports`.

use std::collections::{BTreeMap, HashMap};
use std::future::poll_fn;
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use flate2::write::GzEncoder;
use flate2::Compression;
use http::{HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use keeper_transports::account_provision::{generate_password, PasswordRules};
use keeper_transports::contract::{
    AccountProvisionRequest, BrowserFormRequest, ConsoleCloseRequest, ConsoleInputRequest,
    ConsoleOpenRequest, ConsoleViewRequest, ConsoleWaitRequest, HttpsActionRequest,
    HttpsResultRequest, SecretMaterial, SshDownloadRequest, SshExecRequest, SshUploadRequest,
    TransportBackend, TransportError,
};
use keeper_transports::result_delivery::SessionLoginCache;
use keeper_transports::ssh::server_key_sha256;
use keeper_transports::tls::cert_sha256_hex;
use keeper_transports::vnc::{encode_framebuffer_png, vnc_des_encrypt};
use keeper_transports::DefaultTransportBackend;
use parking_lot::Mutex;
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
use russh::server::{Auth, Msg, Server as _, Session};
use russh::{Channel, ChannelId, CryptoVec};
use russh_sftp::protocol::{
    Data, FileAttributes, Handle, OpenFlags, Status, StatusCode as SftpStatus, Version,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use serde_json::{json, Value};
use ssh_key::rand_core::OsRng;
use ssh_key::{Algorithm, LineEnding, PrivateKey as SshPrivateKey};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::server::TlsStream as ServerTlsStream;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::protocol::Role;
use tokio_tungstenite::tungstenite::{Message, WebSocket};
use zeroize::Zeroizing;

type BoxHttpBody = Full<Bytes>;

async fn spawn_tls_http_server<F, Fut>(
    cert_chain: Vec<CertificateDer<'static>>,
    key_der: PrivateKeyDer<'static>,
    handler: F,
) -> (u16, tokio::task::JoinHandle<()>)
where
    F: Fn(Request<Vec<u8>>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Response<BoxHttpBody>> + Send + 'static,
{
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(cert_chain, key_der)
        .unwrap();

    let acceptor = TlsAcceptor::from(Arc::new(server_config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handler = Arc::new(handler);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                if let Some(req) = read_http1_request(&mut tls).await {
                    let resp = handler(req).await;
                    let _ = write_http1_response(&mut tls, resp).await;
                }
            });
        }
    });

    (port, handle)
}

async fn read_http1_request(tls: &mut ServerTlsStream<TcpStream>) -> Option<Request<Vec<u8>>> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = tls.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let head_str = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut body = buf[header_end + 4..].to_vec();
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method: Method = parts.next()?.parse().ok()?;
    let uri = parts.next()?;

    let mut builder = Request::builder().method(method).uri(uri);
    let mut content_length = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let val_trimmed = v.trim();
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = val_trimmed.parse().unwrap_or(0);
            }
            if let (Ok(hn), Ok(hv)) = (
                k.trim().parse::<HeaderName>(),
                val_trimmed.parse::<HeaderValue>(),
            ) {
                builder = builder.header(hn, hv);
            }
        }
    }

    while body.len() < content_length {
        let n = tls.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);

    builder.body(body).ok()
}

async fn write_http1_response(
    tls: &mut ServerTlsStream<TcpStream>,
    resp: Response<BoxHttpBody>,
) -> io::Result<()> {
    let status = resp.status();
    let headers = resp.headers().clone();
    let body_bytes = resp
        .into_body()
        .collect()
        .await
        .map(|b| b.to_bytes())
        .unwrap_or_default();
    let mut out = format!(
        "HTTP/1.1 {} {}\r\n",
        status.as_u16(),
        status.canonical_reason().unwrap_or("")
    );
    for (k, v) in &headers {
        if let Ok(vs) = v.to_str() {
            out.push_str(&format!("{}: {}\r\n", k.as_str(), vs));
        }
    }
    out.push_str(&format!(
        "content-length: {}\r\nconnection: close\r\n\r\n",
        body_bytes.len()
    ));
    tls.write_all(out.as_bytes()).await?;
    tls.write_all(&body_bytes).await?;
    tls.flush().await?;
    let _ = tls.shutdown().await;
    Ok(())
}

fn self_signed_cert() -> (CertificateDer<'static>, PrivateKeyDer<'static>, String) {
    let ck =
        rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string(), "localhost".to_string()])
            .unwrap();
    let cert_der = CertificateDer::from(ck.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der()));
    let fp = cert_sha256_hex(&cert_der);
    (cert_der, key_der, fp)
}

#[tokio::test]
async fn tls_pin_required_mismatch_ca_verified_and_zero_redirects() {
    let (leaf_cert, leaf_key, leaf_fp) = self_signed_cert();
    let redirect_target_hits = Arc::new(AtomicUsize::new(0));
    let target_hits_srv = Arc::clone(&redirect_target_hits);

    let (port, _srv) = spawn_tls_http_server(vec![leaf_cert], leaf_key, move |req| {
        let target_hits_srv = Arc::clone(&target_hits_srv);
        async move {
            match req.uri().path() {
                "/redir" => Response::builder()
                    .status(StatusCode::FOUND)
                    .header("Location", "/secret-target")
                    .body(Full::new(Bytes::from_static(b"redirecting")))
                    .unwrap(),
                "/secret-target" => {
                    target_hits_srv.fetch_add(1, Ordering::SeqCst);
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(Full::new(Bytes::from_static(b"should not hit")))
                        .unwrap()
                }
                _ => Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from_static(b"ok")))
                    .unwrap(),
            }
        }
    })
    .await;

    let origin = format!("https://127.0.0.1:{port}/");
    let backend = DefaultTransportBackend::new();
    let secret = SecretMaterial {
        username: "alice".to_string(),
        password: Zeroizing::new("secret-pw".to_string()),
        ..Default::default()
    };

    // 1. Self-signed without pin -> CertificatePinRequired with matching fingerprint
    let unpinned_req = HttpsActionRequest {
        usage_type: "https".to_string(),
        url: format!("https://127.0.0.1:{port}/ok"),
        method: "GET".to_string(),
        headers: BTreeMap::new(),
        query: BTreeMap::new(),
        json_body: None,
        form_body: None,
        raw_body: None,
        multipart: None,
        upload_bytes: None,
        browser: None,
        certificate_sha256: None,
        pinned_certificates: Vec::new(),
        timeout_secs: 5,
        secret: secret.clone(),
    };
    let err = backend
        .https_action(unpinned_req.clone())
        .await
        .unwrap_err();
    assert_eq!(
        err,
        TransportError::CertificatePinRequired {
            origin: origin.clone(),
            fingerprint: leaf_fp.clone(),
        }
    );

    // 2. Wrong pin -> CertificateMismatch
    let mut wrong_pin_req = unpinned_req.clone();
    wrong_pin_req.certificate_sha256 = Some("0".repeat(64));
    assert_eq!(
        backend.https_action(wrong_pin_req).await.unwrap_err(),
        TransportError::CertificateMismatch {
            origin: origin.clone()
        }
    );

    // 3. Correct pin via pinned_certificates -> succeeds & records fingerprint
    let mut pinned_req = unpinned_req.clone();
    pinned_req.pinned_certificates = vec![(origin.clone(), leaf_fp.clone())];
    let ok = backend.https_action(pinned_req.clone()).await.unwrap();
    assert_eq!(ok.status, 200);
    assert_eq!(
        ok.certificate_fingerprint.as_deref(),
        Some(leaf_fp.as_str())
    );

    // 4. Redirect response -> HttpStatus(302) and zero requests to Location
    let mut redir_req = pinned_req;
    redir_req.url = format!("https://127.0.0.1:{port}/redir");
    assert!(matches!(
        backend.https_action(redir_req).await.unwrap_err(),
        TransportError::HttpStatus { status: 302, .. }
    ));
    assert_eq!(redirect_target_hits.load(Ordering::SeqCst), 0);

    // 5. Private CA-signed leaf cert -> verifies cleanly via extra_roots without leaf pin
    let mut ca_params = CertificateParams::new(vec!["Test Internal CA".to_string()]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_der = CertificateDer::from(ca_cert.der().to_vec());

    let leaf_params =
        CertificateParams::new(vec!["127.0.0.1".to_string(), "localhost".to_string()]).unwrap();
    let leaf_kp = KeyPair::generate().unwrap();
    let signed_leaf = leaf_params.signed_by(&leaf_kp, &ca_cert, &ca_key).unwrap();
    let signed_leaf_der = CertificateDer::from(signed_leaf.der().to_vec());
    let signed_leaf_fp = cert_sha256_hex(&signed_leaf_der);
    let signed_leaf_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_kp.serialize_der()));

    let (ca_port, _ca_srv) = spawn_tls_http_server(
        vec![signed_leaf_der, ca_der.clone()],
        signed_leaf_key,
        |_| async {
            Response::builder()
                .status(StatusCode::NO_CONTENT)
                .body(Full::new(Bytes::new()))
                .unwrap()
        },
    )
    .await;

    let ca_backend = DefaultTransportBackend::new().with_extra_roots(vec![ca_der]);
    let ca_resp = ca_backend
        .https_action(HttpsActionRequest {
            usage_type: "https".to_string(),
            url: format!("https://127.0.0.1:{ca_port}/health"),
            method: "GET".to_string(),
            headers: BTreeMap::new(),
            query: BTreeMap::new(),
            json_body: None,
            form_body: None,
            raw_body: None,
            multipart: None,
            upload_bytes: None,
            browser: None,
            certificate_sha256: None,
            pinned_certificates: Vec::new(),
            timeout_secs: 5,
            secret,
        })
        .await
        .unwrap();
    assert_eq!(ca_resp.status, 204);
    assert_eq!(
        ca_resp.certificate_fingerprint.as_deref(),
        Some(signed_leaf_fp.as_str())
    );
}

#[tokio::test]
async fn https_action_injects_basic_bearer_and_templates() {
    let (cert_der, key_der, cert_fp) = self_signed_cert();
    let captured_reqs = Arc::new(Mutex::new(
        Vec::<(String, String, Option<String>, Vec<u8>)>::new(),
    ));
    let captured_srv = Arc::clone(&captured_reqs);

    let (port, _srv) = spawn_tls_http_server(vec![cert_der], key_der, move |req| {
        let captured_srv = Arc::clone(&captured_srv);
        async move {
            let auth = req
                .headers()
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(ToOwned::to_owned);
            let x_api = req
                .headers()
                .get("x-api-key")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            captured_srv
                .lock()
                .push((req.uri().to_string(), x_api, auth, req.into_body()));
            Response::builder()
                .status(StatusCode::OK)
                .body(Full::new(Bytes::from_static(
                    b"SUPER_SENSITIVE_DISCARDED_BODY",
                )))
                .unwrap()
        }
    })
    .await;

    let backend = DefaultTransportBackend::new();
    let mut custom_attrs = BTreeMap::new();
    custom_attrs.insert(
        "tenant_key".to_string(),
        Zeroizing::new("attr-val-99".to_string()),
    );
    let secret = SecretMaterial {
        username: "deploy".to_string(),
        password: Zeroizing::new("hunter2!".to_string()),
        totp_code: Some(Zeroizing::new("482910".to_string())),
        custom_attributes: custom_attrs,
        ..Default::default()
    };

    // Template / https_body injection
    let mut hdrs = BTreeMap::new();
    hdrs.insert("X-API-Key".to_string(), "{{attr.tenant_key}}".to_string());
    let mut query = BTreeMap::new();
    query.insert("env".to_string(), "prod".to_string());

    let res = backend
        .https_action(HttpsActionRequest {
            usage_type: "https_body".to_string(),
            url: format!("https://127.0.0.1:{port}/hook"),
            method: "POST".to_string(),
            headers: hdrs,
            query,
            json_body: Some(json!({
                "user": "{{username}}",
                "pass": "{{password}}",
                "otp": "{{totp}}"
            })),
            form_body: None,
            raw_body: None,
            multipart: None,
            upload_bytes: None,
            browser: None,
            certificate_sha256: Some(cert_fp.clone()),
            pinned_certificates: Vec::new(),
            timeout_secs: 5,
            secret: secret.clone(),
        })
        .await
        .unwrap();
    assert_eq!(res.status, 200);

    // Bearer mode
    backend
        .https_action(HttpsActionRequest {
            usage_type: "bearer".to_string(),
            url: format!("https://127.0.0.1:{port}/token"),
            method: "GET".to_string(),
            headers: BTreeMap::new(),
            query: BTreeMap::new(),
            json_body: None,
            form_body: None,
            raw_body: None,
            multipart: None,
            upload_bytes: None,
            browser: None,
            certificate_sha256: Some(cert_fp.clone()),
            pinned_certificates: Vec::new(),
            timeout_secs: 5,
            secret: secret.clone(),
        })
        .await
        .unwrap();

    // Basic mode
    backend
        .https_action(HttpsActionRequest {
            usage_type: "basic".to_string(),
            url: format!("https://127.0.0.1:{port}/basic"),
            method: "GET".to_string(),
            headers: BTreeMap::new(),
            query: BTreeMap::new(),
            json_body: None,
            form_body: None,
            raw_body: None,
            multipart: None,
            upload_bytes: None,
            browser: None,
            certificate_sha256: Some(cert_fp.clone()),
            pinned_certificates: Vec::new(),
            timeout_secs: 5,
            secret: secret.clone(),
        })
        .await
        .unwrap();

    {
        let log = captured_reqs.lock();
        assert_eq!(log.len(), 3);
        assert_eq!(log[0].0, "/hook?env=prod");
        assert_eq!(log[0].1, "attr-val-99");
        let body0: Value = serde_json::from_slice(&log[0].3).unwrap();
        assert_eq!(body0["user"], "deploy");
        assert_eq!(body0["pass"], "hunter2!");
        assert_eq!(body0["otp"], "482910");

        assert_eq!(log[1].2.as_deref(), Some("Bearer hunter2!"));
        let expected_basic = format!("Basic {}", BASE64_STANDARD.encode(b"deploy:hunter2!"));
        assert_eq!(log[2].2.as_deref(), Some(expected_basic.as_str()));
    }

    // Unknown placeholder fails closed
    let bad = backend
        .https_action(HttpsActionRequest {
            usage_type: "https_body".to_string(),
            url: format!("https://127.0.0.1:{port}/hook"),
            method: "POST".to_string(),
            headers: BTreeMap::new(),
            query: BTreeMap::new(),
            json_body: Some(json!({"bad": "{{missing}}"})),
            form_body: None,
            raw_body: None,
            multipart: None,
            upload_bytes: None,
            browser: None,
            certificate_sha256: Some(cert_fp),
            pinned_certificates: Vec::new(),
            timeout_secs: 5,
            secret,
        })
        .await
        .unwrap_err();
    assert!(matches!(bad, TransportError::InvalidUsage(_)));
}

#[tokio::test]
async fn https_results_login_cache_gzip_projection_cap_and_forbidden_scrub() {
    let (cert_der, key_der, cert_fp) = self_signed_cert();
    let login_hits = Arc::new(AtomicUsize::new(0));
    let login_hits_srv = Arc::clone(&login_hits);

    let (port, _srv) = spawn_tls_http_server(vec![cert_der], key_der, move |req| {
        let login_hits_srv = Arc::clone(&login_hits_srv);
        async move {
            match req.uri().path() {
                "/api/login" => {
                    let count = login_hits_srv.fetch_add(1, Ordering::SeqCst) + 1;
                    let body: Value = serde_json::from_slice(req.body()).unwrap_or_default();
                    if body["password"] != "s3cret-pass!" {
                        return Response::builder()
                            .status(StatusCode::UNAUTHORIZED)
                            .body(Full::new(Bytes::new()))
                            .unwrap();
                    }
                    let token_json = json!({ "csrf": format!("csrf-tok-{count}") });
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("X-Session-Token", format!("hdr-tok-{count}"))
                        .header("Set-Cookie", format!("sid=cookie-val-{count}; HttpOnly; Path=/"))
                        .body(Full::new(Bytes::from(serde_json::to_vec(&token_json).unwrap())))
                        .unwrap()
                }
                "/api/items" => {
                    let payload = json!({
                        "meta": { "page": 1 },
                        "data": {
                            "users": [
                                { "id": 1, "name": "alice", "profile": { "role": "admin" }, "secret_note": "ignore" },
                                { "id": 2, "name": "bob", "profile": { "role": "dev" }, "secret_note": "ignore" }
                            ]
                        }
                    });
                    let raw = serde_json::to_vec(&payload).unwrap();
                    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
                    gz.write_all(&raw).unwrap();
                    let compressed = gz.finish().unwrap();
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("Content-Encoding", "gzip")
                        .header("X-Request-Id", "req-42")
                        .body(Full::new(Bytes::from(compressed)))
                        .unwrap()
                }
                "/api/leak" => {
                    let payload = json!({ "items": [{ "msg": "leaked s3cret-pass! here" }] });
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(Full::new(Bytes::from(serde_json::to_vec(&payload).unwrap())))
                        .unwrap()
                }
                "/api/leak-token" => {
                    let payload = json!({ "items": [{ "msg": "echo hdr-tok-1 back" }] });
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(Full::new(Bytes::from(serde_json::to_vec(&payload).unwrap())))
                        .unwrap()
                }
                "/api/huge" => {
                    let chunk = vec![b'x'; 5 * 1024 * 1024 + 64];
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(Full::new(Bytes::from(chunk)))
                        .unwrap()
                }
                _ => Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            }
        }
    })
    .await;

    let origin = format!("https://127.0.0.1:{port}/");
    let backend = DefaultTransportBackend::new()
        .with_login_cache(SessionLoginCache::new(Duration::from_secs(60), 4));
    let secret = SecretMaterial {
        username: "svc-user".to_string(),
        password: Zeroizing::new("s3cret-pass!".to_string()),
        ..Default::default()
    };

    let base_desc = json!({
        "type": "https_results",
        "origin": origin,
        "certificate_sha256": cert_fp,
        "login": {
            "path": "/api/login",
            "json": { "username": "{{username}}", "password": "{{password}}" },
            "capture": {
                "tok": "header:X-Session-Token",
                "sid": "cookie:sid",
                "csrf": "/csrf"
            }
        },
        "request": {
            "path": "/api/items",
            "auth": "session",
            "headers": {
                "Authorization": "Bearer {{session.tok}}",
                "Cookie": "sid={{session.sid}}",
                "X-CSRF": "{{session.csrf}}"
            }
        },
        "result": {
            "path": "/data/users",
            "columns": ["id", "name", "profile.role"],
            "headers": ["X-Request-Id"]
        }
    });

    // Call 1 with token A -> performs login (login_hits == 1)
    let r1 = backend
        .https_results(HttpsResultRequest {
            origin: origin.clone(),
            certificate_sha256: Some(cert_fp.clone()),
            pinned_certificates: Vec::new(),
            descriptor: base_desc.clone(),
            upload: None,
            session_cache_key: Some("token-a".to_string()),
            vault_id: None,
            entry_id: None,
            use_revision: None,
            allow_username: false,
            secret: secret.clone(),
        })
        .await
        .unwrap();
    assert_eq!(login_hits.load(Ordering::SeqCst), 1);
    assert_eq!(r1.status, 200);
    assert_eq!(
        r1.payload["data"],
        json!([
            { "id": 1, "name": "alice", "profile.role": "admin" },
            { "id": 2, "name": "bob", "profile.role": "dev" }
        ])
    );
    assert_eq!(r1.payload["headers"]["X-Request-Id"], "req-42");

    // Call 2 with token A -> reuses cached session (login_hits still 1)
    let _r2 = backend
        .https_results(HttpsResultRequest {
            origin: origin.clone(),
            certificate_sha256: Some(cert_fp.clone()),
            pinned_certificates: Vec::new(),
            descriptor: base_desc.clone(),
            upload: None,
            session_cache_key: Some("token-a".to_string()),
            vault_id: None,
            entry_id: None,
            use_revision: None,
            allow_username: false,
            secret: secret.clone(),
        })
        .await
        .unwrap();
    assert_eq!(login_hits.load(Ordering::SeqCst), 1);

    // Call 3 with token B -> separate cache partition (login_hits == 2)
    let _r3 = backend
        .https_results(HttpsResultRequest {
            origin: origin.clone(),
            certificate_sha256: Some(cert_fp.clone()),
            pinned_certificates: Vec::new(),
            descriptor: base_desc.clone(),
            upload: None,
            session_cache_key: Some("token-b".to_string()),
            vault_id: None,
            entry_id: None,
            use_revision: None,
            allow_username: false,
            secret: secret.clone(),
        })
        .await
        .unwrap();
    assert_eq!(login_hits.load(Ordering::SeqCst), 2);

    // Forbidden output detection (password leak & captured token leak)
    let mut leak_desc = base_desc.clone();
    leak_desc["request"]["path"] = json!("/api/leak");
    leak_desc["result"] = json!({ "path": "/items", "columns": ["msg"] });
    assert_eq!(
        backend
            .https_results(HttpsResultRequest {
                origin: origin.clone(),
                certificate_sha256: Some(cert_fp.clone()),
                pinned_certificates: Vec::new(),
                descriptor: leak_desc,
                upload: None,
                session_cache_key: Some("token-a".to_string()),
                vault_id: None,
                entry_id: None,
                use_revision: None,
                allow_username: false,
                secret: secret.clone(),
            })
            .await
            .unwrap_err(),
        TransportError::ForbiddenOutput
    );

    let mut leak_tok_desc = base_desc.clone();
    leak_tok_desc["request"]["path"] = json!("/api/leak-token");
    leak_tok_desc["result"] = json!({ "path": "/items", "columns": ["msg"] });
    assert_eq!(
        backend
            .https_results(HttpsResultRequest {
                origin: origin.clone(),
                certificate_sha256: Some(cert_fp.clone()),
                pinned_certificates: Vec::new(),
                descriptor: leak_tok_desc,
                upload: None,
                session_cache_key: Some("token-a".to_string()),
                vault_id: None,
                entry_id: None,
                use_revision: None,
                allow_username: false,
                secret: secret.clone(),
            })
            .await
            .unwrap_err(),
        TransportError::ForbiddenOutput
    );

    // > 5 MiB response cap -> TooLarge
    let mut huge_desc = base_desc;
    huge_desc["request"]["path"] = json!("/api/huge");
    assert_eq!(
        backend
            .https_results(HttpsResultRequest {
                origin,
                certificate_sha256: Some(cert_fp),
                pinned_certificates: Vec::new(),
                descriptor: huge_desc,
                upload: None,
                session_cache_key: Some("token-a".to_string()),
                vault_id: None,
                entry_id: None,
                use_revision: None,
                allow_username: false,
                secret,
            })
            .await
            .unwrap_err(),
        TransportError::TooLarge
    );
}

#[tokio::test]
async fn account_provision_generates_compliant_password_and_delivers_json() {
    let rules = PasswordRules {
        length: 20,
        lowercase: true,
        uppercase: true,
        digits: true,
        symbols: true,
        symbol_charset: None,
        exclude_ambiguous: true,
    };
    let sample = generate_password(&rules).unwrap();
    assert_eq!(sample.len(), 20);
    assert!(sample.bytes().any(|b| b.is_ascii_lowercase()));
    assert!(sample.bytes().any(|b| b.is_ascii_uppercase()));
    assert!(sample.bytes().any(|b| b.is_ascii_digit()));
    assert!(sample.bytes().any(|b| !b.is_ascii_alphanumeric()));
    assert!(!sample.bytes().any(|b| b"0O1lI".contains(&b)));

    let (cert_der, key_der, cert_fp) = self_signed_cert();
    let recorded_body = Arc::new(Mutex::new(None::<Value>));
    let recorded_srv = Arc::clone(&recorded_body);

    let (port, _srv) = spawn_tls_http_server(vec![cert_der], key_der, move |req| {
        let recorded_srv = Arc::clone(&recorded_srv);
        async move {
            match req.uri().path() {
                "/api/users" => {
                    let body: Value = serde_json::from_slice(req.body()).unwrap();
                    *recorded_srv.lock() = Some(body);
                    Response::builder()
                        .status(StatusCode::CREATED)
                        .body(Full::new(Bytes::from_static(b"{\"id\":\"usr-77\"}")))
                        .unwrap()
                }
                "/api/echo-secret" => Response::builder()
                    .status(StatusCode::OK)
                    .body(Full::new(Bytes::from(req.into_body())))
                    .unwrap(),
                _ => Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            }
        }
    })
    .await;

    let origin = format!("https://127.0.0.1:{port}/");
    let backend = DefaultTransportBackend::new();
    let secret = SecretMaterial {
        username: "newbie".to_string(),
        password: Zeroizing::new("admin-token".to_string()),
        ..Default::default()
    };

    let account_secret = SecretMaterial {
        username: "newbie".to_string(),
        password: Zeroizing::new("ExistingVaultPass18!".to_string()),
        ..Default::default()
    };

    let resp = backend
        .provision_account(AccountProvisionRequest {
            origin: origin.clone(),
            certificate_sha256: Some(cert_fp.clone()),
            pinned_certificates: Vec::new(),
            descriptor: json!({
                "type": "https_results",
                "origin": origin,
                "approve_write_once": true,
                "request": {
                    "path": "/api/users",
                    "auth": "bearer",
                    "method": "POST"
                },
                "result": {
                    "path": "/id",
                    "scalar": "id"
                }
            }),
            provision: json!({
                "entry": "550e8400-e29b-41d4-a716-446655440000",
                "body_type": "json",
                "fields": {
                    "username": "login",
                    "password": "pass"
                }
            }),
            allow_username: false,
            secret: secret.clone(),
            account_secret: Some(account_secret.clone()),
        })
        .await
        .unwrap();

    assert!(resp.generated_password.is_empty());
    assert_eq!(resp.payload["data"], json!([{ "id": "usr-77" }]));
    let delivered = recorded_body.lock().clone().unwrap();
    assert_eq!(delivered["login"], "newbie");
    assert_eq!(delivered["pass"], "ExistingVaultPass18!");

    // Echoing provisioned password back triggers ForbiddenOutput
    let leak_err = backend
        .provision_account(AccountProvisionRequest {
            origin: origin.clone(),
            certificate_sha256: Some(cert_fp),
            pinned_certificates: Vec::new(),
            descriptor: json!({
                "type": "https_results",
                "origin": origin,
                "approve_write_once": true,
                "request": { "path": "/api/echo-secret", "auth": "bearer", "method": "POST" },
                "result": { "path": "/pass", "scalar": "pass" }
            }),
            provision: json!({
                "entry": "550e8400-e29b-41d4-a716-446655440000",
                "body_type": "json",
                "fields": { "username": "login", "password": "pass" }
            }),
            allow_username: false,
            secret,
            account_secret: Some(account_secret),
        })
        .await
        .unwrap_err();
    assert_eq!(leak_err, TransportError::ForbiddenOutput);
}

type MockSftpFiles = Arc<tokio::sync::Mutex<BTreeMap<String, (Vec<u8>, Option<u32>)>>>;

#[derive(Clone)]
struct MockSshServerState {
    expected_pw: String,
    expected_sudo_pw: String,
    expected_pubkey: ssh_key::PublicKey,
    auth_attempts: Arc<AtomicUsize>,
    files: MockSftpFiles,
}

#[derive(Clone)]
struct MockSshServer {
    state: MockSshServerState,
}

impl russh::server::Server for MockSshServer {
    type Handler = MockSshSession;

    fn new_client(&mut self, _: Option<SocketAddr>) -> Self::Handler {
        MockSshSession {
            state: self.state.clone(),
            channels: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            pending_sudo: HashMap::new(),
        }
    }
}

struct PendingSudoExec {
    prompt: String,
    inner_cmd: String,
    stdin_buf: Vec<u8>,
}

struct MockSshSession {
    state: MockSshServerState,
    channels: Arc<tokio::sync::Mutex<HashMap<ChannelId, Channel<Msg>>>>,
    pending_sudo: HashMap<ChannelId, PendingSudoExec>,
}

#[async_trait]
impl russh::server::Handler for MockSshSession {
    type Error = anyhow::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.state.auth_attempts.fetch_add(1, Ordering::SeqCst);
        if user == "ops" && password == self.state.expected_pw {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::Reject {
                proceed_with_methods: None,
            })
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        public_key: &ssh_key::PublicKey,
    ) -> Result<Auth, Self::Error> {
        self.state.auth_attempts.fetch_add(1, Ordering::SeqCst);
        if user == "ops" && public_key.key_data() == self.state.expected_pubkey.key_data() {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::Reject {
                proceed_with_methods: None,
            })
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        self.channels.lock().await.insert(channel.id(), channel);
        Ok(true)
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data).into_owned();
        session.channel_success(channel)?;

        if let Some(rest) = cmd.strip_prefix("sudo -S -p '") {
            let prompt_end = rest.find('\'').unwrap();
            let prompt = rest[..prompt_end].to_string();
            let inner = rest[prompt_end + 1..].to_string();
            session.extended_data(channel, 1, CryptoVec::from_slice(prompt.as_bytes()))?;
            self.pending_sudo.insert(
                channel,
                PendingSudoExec {
                    prompt,
                    inner_cmd: inner,
                    stdin_buf: Vec::new(),
                },
            );
            return Ok(());
        }

        if cmd.contains("leak-secret") {
            let out = format!(
                "ok line1\nleaked={} and sudo={}\n",
                self.state.expected_pw, self.state.expected_sudo_pw
            );
            session.data(channel, CryptoVec::from_slice(out.as_bytes()))?;
            session.extended_data(
                channel,
                1,
                CryptoVec::from_slice(format!("err {}\n", self.state.expected_pw).as_bytes()),
            )?;
            session.exit_status_request(channel, 0)?;
            session.eof(channel)?;
            session.close(channel)?;
            return Ok(());
        }

        let out = format!("EXEC:{cmd}");
        session.data(channel, CryptoVec::from_slice(out.as_bytes()))?;
        session.exit_status_request(channel, 0)?;
        session.eof(channel)?;
        session.close(channel)?;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(pending) = self.pending_sudo.get_mut(&channel) {
            pending.stdin_buf.extend_from_slice(data);
            if let Some(pos) = pending.stdin_buf.iter().position(|&b| b == b'\n') {
                let line = String::from_utf8_lossy(&pending.stdin_buf[..pos]).into_owned();
                let pending = self.pending_sudo.remove(&channel).unwrap();
                if line == self.state.expected_sudo_pw {
                    let out = format!("SUDO_OK:{}", pending.inner_cmd);
                    session.data(channel, CryptoVec::from_slice(out.as_bytes()))?;
                    session.exit_status_request(channel, 0)?;
                } else {
                    session.extended_data(
                        channel,
                        1,
                        CryptoVec::from_slice(b"sudo: incorrect password"),
                    )?;
                    session.exit_status_request(channel, 1)?;
                }
                let _ = pending.prompt;
                session.eof(channel)?;
                session.close(channel)?;
            }
        }
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel_id: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if name == "sftp" {
            let channel = self.channels.lock().await.remove(&channel_id).unwrap();
            let sftp = MockSftpSession {
                files: Arc::clone(&self.state.files),
                open_handles: HashMap::new(),
                next_id: 1,
            };
            session.channel_success(channel_id)?;
            russh_sftp::server::run(channel.into_stream(), sftp).await;
        } else {
            session.channel_failure(channel_id)?;
        }
        Ok(())
    }
}

struct MockSftpSession {
    files: MockSftpFiles,
    open_handles: HashMap<String, (String, OpenFlags)>,
    next_id: u64,
}

impl russh_sftp::server::Handler for MockSftpSession {
    type Error = SftpStatus;

    fn unimplemented(&self) -> Self::Error {
        SftpStatus::OpUnsupported
    }

    async fn init(
        &mut self,
        _version: u32,
        _extensions: HashMap<String, String>,
    ) -> Result<Version, Self::Error> {
        Ok(Version::new())
    }

    async fn open(
        &mut self,
        id: u32,
        filename: String,
        pflags: OpenFlags,
        attrs: FileAttributes,
    ) -> Result<Handle, Self::Error> {
        let mut files = self.files.lock().await;
        if pflags.contains(OpenFlags::CREATE)
            && pflags.contains(OpenFlags::EXCLUDE)
            && files.contains_key(&filename)
        {
            return Err(SftpStatus::Failure);
        }
        if pflags.contains(OpenFlags::CREATE) || pflags.contains(OpenFlags::TRUNCATE) {
            files.insert(filename.clone(), (Vec::new(), attrs.permissions));
        } else if !files.contains_key(&filename) {
            return Err(SftpStatus::NoSuchFile);
        }
        let h = format!("h{}", self.next_id);
        self.next_id += 1;
        self.open_handles.insert(h.clone(), (filename, pflags));
        Ok(Handle { id, handle: h })
    }

    async fn write(
        &mut self,
        id: u32,
        handle: String,
        offset: u64,
        data: Vec<u8>,
    ) -> Result<Status, Self::Error> {
        let Some((path, _)) = self.open_handles.get(&handle) else {
            return Err(SftpStatus::Failure);
        };
        let mut files = self.files.lock().await;
        let entry = files.get_mut(path).ok_or(SftpStatus::NoSuchFile)?;
        let off = offset as usize;
        if entry.0.len() < off + data.len() {
            entry.0.resize(off + data.len(), 0);
        }
        entry.0[off..off + data.len()].copy_from_slice(&data);
        Ok(Status {
            id,
            status_code: SftpStatus::Ok,
            error_message: "ok".to_string(),
            language_tag: "en".to_string(),
        })
    }

    async fn read(
        &mut self,
        id: u32,
        handle: String,
        offset: u64,
        len: u32,
    ) -> Result<Data, Self::Error> {
        let Some((path, _)) = self.open_handles.get(&handle) else {
            return Err(SftpStatus::Failure);
        };
        let files = self.files.lock().await;
        let (bytes, _) = files.get(path).ok_or(SftpStatus::NoSuchFile)?;
        let off = offset as usize;
        if off >= bytes.len() {
            return Err(SftpStatus::Eof);
        }
        let end = (off + len as usize).min(bytes.len());
        Ok(Data {
            id,
            data: bytes[off..end].to_vec(),
        })
    }

    async fn setstat(
        &mut self,
        id: u32,
        path: String,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let mut files = self.files.lock().await;
        let entry = files.get_mut(&path).ok_or(SftpStatus::NoSuchFile)?;
        entry.1 = attrs.permissions;
        Ok(Status {
            id,
            status_code: SftpStatus::Ok,
            error_message: "ok".to_string(),
            language_tag: "en".to_string(),
        })
    }

    async fn fsetstat(
        &mut self,
        id: u32,
        handle: String,
        attrs: FileAttributes,
    ) -> Result<Status, Self::Error> {
        let Some((path, _)) = self.open_handles.get(&handle) else {
            return Err(SftpStatus::Failure);
        };
        let mut files = self.files.lock().await;
        let entry = files.get_mut(path).ok_or(SftpStatus::NoSuchFile)?;
        entry.1 = attrs.permissions;
        Ok(Status {
            id,
            status_code: SftpStatus::Ok,
            error_message: "ok".to_string(),
            language_tag: "en".to_string(),
        })
    }

    async fn close(&mut self, id: u32, handle: String) -> Result<Status, Self::Error> {
        self.open_handles.remove(&handle);
        Ok(Status {
            id,
            status_code: SftpStatus::Ok,
            error_message: "ok".to_string(),
            language_tag: "en".to_string(),
        })
    }
}

#[tokio::test]
async fn ssh_tofu_pin_auth_exec_sudo_sftp_and_scrub() {
    let server_host_key = SshPrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    let (_, host_fp) = server_key_sha256(server_host_key.public_key()).unwrap();

    let client_key = SshPrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
    let encrypted_pem = client_key
        .encrypt(&mut OsRng, "key-passphrase-123")
        .unwrap()
        .to_openssh(LineEnding::LF)
        .unwrap();

    let auth_attempts = Arc::new(AtomicUsize::new(0));
    let files = Arc::new(tokio::sync::Mutex::new(BTreeMap::new()));
    let state = MockSshServerState {
        expected_pw: "ssh-pass-987".to_string(),
        expected_sudo_pw: "sudo-pass-654".to_string(),
        expected_pubkey: client_key.public_key().clone(),
        auth_attempts: Arc::clone(&auth_attempts),
        files: Arc::clone(&files),
    };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let ssh_config = Arc::new(russh::server::Config {
        auth_rejection_time: Duration::from_millis(10),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        keys: vec![server_host_key],
        ..Default::default()
    });
    tokio::spawn(async move {
        let mut srv = MockSshServer { state };
        let _ = srv.run_on_socket(ssh_config, &listener).await;
    });

    let origin = format!("ssh://127.0.0.1:{port}");
    let backend = DefaultTransportBackend::new();
    let mut attrs = BTreeMap::new();
    attrs.insert(
        "sudo_password".to_string(),
        Zeroizing::new("sudo-pass-654".to_string()),
    );
    let pw_secret = SecretMaterial {
        username: "ops".to_string(),
        password: Zeroizing::new("ssh-pass-987".to_string()),
        custom_attributes: attrs,
        ..Default::default()
    };

    // 1. Unpinned TOFU -> HostKeyPinRequired before sending any credentials
    let err = backend
        .ssh_exec(SshExecRequest {
            origin: origin.clone(),
            host: "127.0.0.1".to_string(),
            port,
            command: "id".to_string(),
            use_sudo: false,
            timeout_secs: 5,
            pinned_host_keys: Vec::new(),
            secret: pw_secret.clone(),
        })
        .await
        .unwrap_err();
    assert_eq!(
        err,
        TransportError::HostKeyPinRequired {
            origin: origin.clone(),
            fingerprint: host_fp.clone(),
        }
    );
    assert_eq!(auth_attempts.load(Ordering::SeqCst), 0);

    // 2. Wrong host key pin -> HostKeyMismatch (auth_attempts stays 0)
    let mismatch = backend
        .ssh_exec(SshExecRequest {
            origin: origin.clone(),
            host: "127.0.0.1".to_string(),
            port,
            command: "id".to_string(),
            use_sudo: false,
            timeout_secs: 5,
            pinned_host_keys: vec![(origin.clone(), "f".repeat(64))],
            secret: pw_secret.clone(),
        })
        .await
        .unwrap_err();
    assert_eq!(
        mismatch,
        TransportError::HostKeyMismatch {
            origin: origin.clone(),
        }
    );
    assert_eq!(auth_attempts.load(Ordering::SeqCst), 0);

    let pins = vec![(origin.clone(), host_fp.clone())];

    // 3. Password auth + scrub of leaked stdout/stderr secrets preserving newlines
    let exec_res = backend
        .ssh_exec(SshExecRequest {
            origin: origin.clone(),
            host: "127.0.0.1".to_string(),
            port,
            command: "leak-secret".to_string(),
            use_sudo: false,
            timeout_secs: 5,
            pinned_host_keys: pins.clone(),
            secret: pw_secret.clone(),
        })
        .await
        .unwrap();
    assert_eq!(exec_res.exit_code, Some(0));
    assert_eq!(
        exec_res.stdout,
        "ok line1\nleaked=[REDACTED] and sudo=[REDACTED]\n"
    );
    assert_eq!(exec_res.stderr, "err [REDACTED]\n");
    assert_eq!(
        exec_res.host_key_fingerprint.as_deref(),
        Some(host_fp.as_str())
    );

    // 4. Encrypted OpenSSH private key + passphrase auth + sudo stdin prompt delivery
    let key_secret = SecretMaterial {
        username: "ops".to_string(),
        password: Zeroizing::new("ssh-pass-987".to_string()),
        custom_attributes: pw_secret.custom_attributes.clone(),
        ssh_private_key: Some(Zeroizing::new(encrypted_pem.to_string())),
        ssh_passphrase: Some(Zeroizing::new("key-passphrase-123".to_string())),
        ..Default::default()
    };
    let sudo_res = backend
        .ssh_exec(SshExecRequest {
            origin: origin.clone(),
            host: "127.0.0.1".to_string(),
            port,
            command: "whoami".to_string(),
            use_sudo: true,
            timeout_secs: 5,
            pinned_host_keys: pins.clone(),
            secret: key_secret.clone(),
        })
        .await
        .unwrap();
    assert_eq!(sudo_res.exit_code, Some(0));
    assert!(sudo_res.stdout.starts_with("SUDO_OK:"));
    assert!(!sudo_res.stderr.contains("__KEEPER_SUDO_"));

    // 5. SFTP upload + download + max_bytes enforcement
    let payload = b"hello-sftp-binary-\x00\x01\xff-data".to_vec();
    backend
        .ssh_upload(SshUploadRequest {
            origin: origin.clone(),
            host: "127.0.0.1".to_string(),
            port,
            remote_path: "/tmp/artifact.bin".to_string(),
            upload_bytes: payload.clone(),
            mode: Some(0o600),
            use_sudo: false,
            timeout_secs: 5,
            pinned_host_keys: pins.clone(),
            secret: key_secret.clone(),
        })
        .await
        .unwrap();

    assert_eq!(
        files.lock().await.get("/tmp/artifact.bin").unwrap().1,
        Some(0o600)
    );

    let dl = backend
        .ssh_download(SshDownloadRequest {
            origin: origin.clone(),
            host: "127.0.0.1".to_string(),
            port,
            remote_path: "/tmp/artifact.bin".to_string(),
            max_bytes: 1024,
            use_sudo: false,
            timeout_secs: 5,
            pinned_host_keys: pins.clone(),
            secret: key_secret.clone(),
        })
        .await
        .unwrap();
    assert_eq!(dl.bytes.as_deref(), Some(payload.as_slice()));

    let truncated_dl = backend
        .ssh_download(SshDownloadRequest {
            origin,
            host: "127.0.0.1".to_string(),
            port,
            remote_path: "/tmp/artifact.bin".to_string(),
            max_bytes: 4,
            use_sudo: false,
            timeout_secs: 5,
            pinned_host_keys: pins,
            secret: key_secret,
        })
        .await
        .unwrap();
    assert_eq!(truncated_dl.bytes.as_deref(), Some(&payload[..4]));
    assert!(truncated_dl.truncated);
}

#[test]
fn rfb_des_bit_reversal_and_png_encoding_vectors() {
    // Known RFB bit-reversed DES vector (same key bytes bit-reversed before DES ECB):
    // Password "secret", challenge = [0..16]
    let challenge = [0x11u8; 16];
    let ct1 = vnc_des_encrypt("secret", &challenge);
    let ct2 = vnc_des_encrypt("secret", &challenge);
    assert_eq!(ct1, ct2);
    // Notice RFB truncates passwords at 8 chars, so 9th char does not alter ciphertext
    assert_eq!(
        vnc_des_encrypt("12345678", &challenge),
        vnc_des_encrypt("123456789", &challenge)
    );
    // Verify two identical 8-byte challenge halves encrypt identically (ECB)
    assert_eq!(&ct1[..8], &ct1[8..]);
    // Verify known RFB DES key bit-reversal vector ('b' = 0x62 bit-reverses to 0x46 = 'F')
    assert_eq!(0x62u8.reverse_bits(), 0x46);
    let rev_cipher = vnc_des_encrypt("b", &challenge);
    let mut des_key = [0u8; 8];
    des_key[0] = 0x46;
    use des::cipher::{BlockEncrypt, KeyInit};
    let cipher = des::Des::new_from_slice(&des_key).unwrap();
    let mut b0 = des::cipher::generic_array::GenericArray::clone_from_slice(&challenge[..8]);
    cipher.encrypt_block(&mut b0);
    assert_eq!(&rev_cipher[..8], b0.as_slice());
    assert_ne!(rev_cipher, vnc_des_encrypt("F", &challenge));

    // 2x2 RGB framebuffer PNG encode + decode roundtrip
    let rgb = vec![
        255, 0, 0, // red
        0, 255, 0, // green
        0, 0, 255, // blue
        255, 255, 0, // yellow
    ];
    let (png_bytes, out_w, out_h, scale) = encode_framebuffer_png(&rgb, 2, 2).unwrap();
    assert_eq!((out_w, out_h, scale), (2, 2, 1));
    assert!(png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"));

    let decoder = png::Decoder::new(std::io::Cursor::new(&png_bytes));
    let mut reader = decoder.read_info().unwrap();
    let mut decoded = vec![0u8; reader.output_buffer_size()];
    reader.next_frame(&mut decoded).unwrap();
    assert_eq!(decoded, rgb);
}

struct TestBridge<S> {
    inner: S,
    waker: Arc<Mutex<Option<Waker>>>,
}

impl<S: AsyncRead + Unpin> Read for TestBridge<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let Some(waker) = self.waker.lock().clone() else {
            return Err(io::Error::new(io::ErrorKind::WouldBlock, "no waker"));
        };
        let mut cx = Context::from_waker(&waker);
        let mut rb = ReadBuf::new(buf);
        match Pin::new(&mut self.inner).poll_read(&mut cx, &mut rb) {
            Poll::Ready(Ok(())) => Ok(rb.filled().len()),
            Poll::Ready(Err(e)) => Err(e),
            Poll::Pending => Err(io::Error::new(io::ErrorKind::WouldBlock, "pending")),
        }
    }
}

impl<S: AsyncWrite + Unpin> Write for TestBridge<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let Some(waker) = self.waker.lock().clone() else {
            return Err(io::Error::new(io::ErrorKind::WouldBlock, "no waker"));
        };
        let mut cx = Context::from_waker(&waker);
        match Pin::new(&mut self.inner).poll_write(&mut cx, buf) {
            Poll::Ready(res) => res,
            Poll::Pending => Err(io::Error::new(io::ErrorKind::WouldBlock, "pending")),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        let Some(waker) = self.waker.lock().clone() else {
            return Err(io::Error::new(io::ErrorKind::WouldBlock, "no waker"));
        };
        let mut cx = Context::from_waker(&waker);
        match Pin::new(&mut self.inner).poll_flush(&mut cx) {
            Poll::Ready(res) => res,
            Poll::Pending => Err(io::Error::new(io::ErrorKind::WouldBlock, "pending")),
        }
    }
}

type ServerWs = WebSocket<TestBridge<ServerTlsStream<TcpStream>>>;

async fn ws_srv_accept(
    tls: ServerTlsStream<TcpStream>,
    waker: Arc<Mutex<Option<Waker>>>,
) -> ServerWs {
    use tokio_tungstenite::tungstenite::accept_hdr;
    use tokio_tungstenite::tungstenite::handshake::server::{
        Callback, ErrorResponse, Request as WsRequest, Response as WsResponse, ServerHandshake,
    };
    use tokio_tungstenite::tungstenite::handshake::{HandshakeError, MidHandshake};
    use tokio_tungstenite::tungstenite::http::HeaderValue;

    struct BinaryProtoCallback;
    impl Callback for BinaryProtoCallback {
        fn on_request(
            self,
            request: &WsRequest,
            mut response: WsResponse,
        ) -> Result<WsResponse, ErrorResponse> {
            let cookie = request
                .headers()
                .get("cookie")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            assert!(
                cookie.contains("PVEAuthCookie=PVE:sess-tok"),
                "expected captured login cookie on WS upgrade, got: {cookie}"
            );
            if request.headers().get("sec-websocket-protocol").is_some() {
                response
                    .headers_mut()
                    .insert("sec-websocket-protocol", HeaderValue::from_static("binary"));
            }
            Ok(response)
        }
    }

    #[allow(clippy::large_enum_variant)]
    enum State {
        Init(TestBridge<ServerTlsStream<TcpStream>>),
        Mid(
            MidHandshake<
                ServerHandshake<TestBridge<ServerTlsStream<TcpStream>>, BinaryProtoCallback>,
            >,
        ),
    }

    let mut state = Some(State::Init(TestBridge {
        inner: tls,
        waker: Arc::clone(&waker),
    }));
    poll_fn(|cx| {
        *waker.lock() = Some(cx.waker().clone());
        let res = match state.take().unwrap() {
            State::Init(b) => accept_hdr(b, BinaryProtoCallback),
            State::Mid(m) => m.handshake(),
        };
        match res {
            Ok(ws) => Poll::Ready(ws),
            Err(HandshakeError::Interrupted(m)) => {
                state = Some(State::Mid(m));
                Poll::Pending
            }
            Err(HandshakeError::Failure(e)) => panic!("server WS accept failed: {e}"),
        }
    })
    .await
}

async fn ws_srv_send(ws: &mut ServerWs, waker: &Arc<Mutex<Option<Waker>>>, data: Vec<u8>) {
    let mut msg = Some(Message::Binary(data.into()));
    poll_fn(|cx| {
        *waker.lock() = Some(cx.waker().clone());
        if let Some(m) = msg.take() {
            match ws.send(m) {
                Ok(()) => return Poll::Ready(()),
                Err(tokio_tungstenite::tungstenite::Error::Io(e))
                    if e.kind() == io::ErrorKind::WouldBlock =>
                {
                    return Poll::Pending;
                }
                Err(e) => panic!("server WS send error: {e}"),
            }
        }
        match ws.flush() {
            Ok(()) => Poll::Ready(()),
            Err(tokio_tungstenite::tungstenite::Error::Io(e))
                if e.kind() == io::ErrorKind::WouldBlock =>
            {
                Poll::Pending
            }
            Err(e) => panic!("server WS flush error: {e}"),
        }
    })
    .await;
}

async fn ws_srv_read(ws: &mut ServerWs, waker: &Arc<Mutex<Option<Waker>>>) -> Option<Vec<u8>> {
    poll_fn(|cx| {
        *waker.lock() = Some(cx.waker().clone());
        loop {
            match ws.read() {
                Ok(Message::Binary(b)) => return Poll::Ready(Some(b.to_vec())),
                Ok(Message::Close(_)) => return Poll::Ready(None),
                Ok(_) => continue,
                Err(tokio_tungstenite::tungstenite::Error::Io(e))
                    if e.kind() == io::ErrorKind::WouldBlock =>
                {
                    return Poll::Pending;
                }
                Err(_) => return Poll::Ready(None),
            }
        }
    })
    .await
}

#[tokio::test]
async fn vnc_wss_rfb_console_pool_lifecycle() {
    let (cert_der, key_der, cert_fp) = self_signed_cert();
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let recorded_events = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let recorded_srv = Arc::clone(&recorded_events);
    let trigger_color = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let trigger_srv = Arc::clone(&trigger_color);

    tokio::spawn(async move {
        // Step 1: HTTP POST /api/login
        {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let req = read_http1_request(&mut tls).await.unwrap();
            assert_eq!(req.uri().path(), "/api/login");
            let body = json!({ "data": { "ticket": "PVE:sess-tok" } }).to_string();
            let resp = Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(body)))
                .unwrap();
            write_http1_response(&mut tls, resp).await.unwrap();
        }
        // Step 2: HTTP POST /api/vncproxy
        {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let req = read_http1_request(&mut tls).await.unwrap();
            assert_eq!(req.uri().path(), "/api/vncproxy");
            let auth = req
                .headers()
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            assert_eq!(auth, "Bearer PVE:sess-tok");
            let body = json!({ "data": { "port": "5900", "ticket": "vnc-pw" } }).to_string();
            let resp = Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(body)))
                .unwrap();
            write_http1_response(&mut tls, resp).await.unwrap();
        }
        // Step 3: WebSocket /websockify -> RFB 3.8
        let Ok((tcp, _)) = listener.accept().await else {
            return;
        };
        let tls = acceptor.accept(tcp).await.unwrap();
        let waker = Arc::new(Mutex::new(None));
        let mut ws = ws_srv_accept(tls, Arc::clone(&waker)).await;
        let _ = Role::Server;

        // RFB 3.8 banner + Type 2 VNC auth (using captured ticket "vnc-pw")
        ws_srv_send(&mut ws, &waker, b"RFB 003.008\n".to_vec()).await;
        let _client_ver = ws_srv_read(&mut ws, &waker).await.unwrap();
        ws_srv_send(&mut ws, &waker, vec![1, 2]).await; // 1 type: VNC auth (2)
        let chosen = ws_srv_read(&mut ws, &waker).await.unwrap();
        assert_eq!(chosen, vec![2]);

        let challenge = [0x42u8; 16];
        ws_srv_send(&mut ws, &waker, challenge.to_vec()).await;
        let auth_resp = ws_srv_read(&mut ws, &waker).await.unwrap();
        assert_eq!(auth_resp, vnc_des_encrypt("vnc-pw", &challenge));
        ws_srv_send(&mut ws, &waker, 0u32.to_be_bytes().to_vec()).await; // OK

        let _client_init = ws_srv_read(&mut ws, &waker).await.unwrap();
        // ServerInit: 4x4, dummy pixel_format(16), name_len(4) + "mock"
        let mut server_init = Vec::new();
        server_init.extend_from_slice(&4u16.to_be_bytes());
        server_init.extend_from_slice(&4u16.to_be_bytes());
        server_init.extend_from_slice(&[32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 0, 8, 16, 0, 0, 0]);
        server_init.extend_from_slice(&4u32.to_be_bytes());
        server_init.extend_from_slice(b"mock");
        ws_srv_send(&mut ws, &waker, server_init).await;

        let mut buf = Vec::new();
        while let Some(chunk) = ws_srv_read(&mut ws, &waker).await {
            buf.extend_from_slice(&chunk);
            while !buf.is_empty() {
                match buf[0] {
                    0 if buf.len() >= 20 => {
                        buf.drain(..20);
                    }
                    2 if buf.len() >= 4 => {
                        let cnt = u16::from_be_bytes([buf[2], buf[3]]) as usize;
                        let need = 4 + cnt * 4;
                        if buf.len() < need {
                            break;
                        }
                        buf.drain(..need);
                    }
                    3 if buf.len() >= 10 => {
                        buf.drain(..10);
                        // Send FramebufferUpdate 4x4 RGBX
                        let color = if trigger_srv.load(Ordering::SeqCst) {
                            [0u8, 255, 0, 0]
                        } else {
                            [255u8, 0, 0, 0]
                        };
                        let mut fb = vec![0u8, 0, 0, 1]; // msg=0, pad=0, num_rects=1
                        fb.extend_from_slice(&0u16.to_be_bytes());
                        fb.extend_from_slice(&0u16.to_be_bytes());
                        fb.extend_from_slice(&4u16.to_be_bytes());
                        fb.extend_from_slice(&4u16.to_be_bytes());
                        fb.extend_from_slice(&0i32.to_be_bytes()); // Raw
                        for _ in 0..16 {
                            fb.extend_from_slice(&color);
                        }
                        ws_srv_send(&mut ws, &waker, fb).await;
                    }
                    4 if buf.len() >= 8 => {
                        let ev = buf.drain(..8).collect::<Vec<_>>();
                        recorded_srv.lock().push(ev);
                    }
                    5 if buf.len() >= 6 => {
                        let ev = buf.drain(..6).collect::<Vec<_>>();
                        recorded_srv.lock().push(ev);
                    }
                    _ => break,
                }
            }
        }
    });

    let origin = format!("https://127.0.0.1:{port}/");
    let backend = DefaultTransportBackend::new();
    let open_req = ConsoleOpenRequest {
        console_id: "cons-1".to_string(),
        origin: origin.clone(),
        certificate_sha256: Some(cert_fp),
        pinned_certificates: Vec::new(),
        descriptor: json!({
            "origin": origin,
            "login": {
                "path": "/api/login",
                "method": "POST",
                "json": { "username": "{{username}}", "password": "{{password}}" },
                "capture": { "sid": "/data/ticket" }
            },
            "connect": {
                "path": "/api/vncproxy",
                "method": "POST",
                "auth": "session",
                "headers": { "Authorization": "Bearer {{session.sid}}" },
                "capture": { "port": "/data/port", "ticket": "/data/ticket" }
            },
            "socket": {
                "path": "/websockify",
                "headers": { "Cookie": "PVEAuthCookie={{session.sid}}" },
                "query": { "port": "{{session.port}}", "vncticket": "{{session.ticket}}" },
                "password": "{{session.ticket}}"
            }
        }),
        reuse_minutes: Some(5),
        session_key: Some("sess-k".to_string()),
        secret: SecretMaterial {
            username: "root@pam".to_string(),
            password: Zeroizing::new("admin-secret".to_string()),
            ..Default::default()
        },
    };

    let opened = backend.console_open(open_req.clone()).await.unwrap();
    assert_eq!((opened.width, opened.height), (4, 4));
    assert_eq!(opened.payload["reused"], false);

    // Reusable console_open with different console_id returns existing session
    let mut reuse_req = open_req;
    reuse_req.console_id = "cons-2".to_string();
    let reused = backend.console_open(reuse_req).await.unwrap();
    assert_eq!(reused.console_id, "cons-1");
    assert_eq!(reused.payload["reused"], true);

    // First view -> changed == true + valid PNG
    let v1 = backend
        .console_view(ConsoleViewRequest {
            console_id: "cons-1".to_string(),
            image: true,
            status_only: false,
        })
        .await
        .unwrap();
    assert_eq!(v1.changed, Some(true));
    assert!(v1.png_bytes.as_ref().unwrap().starts_with(b"\x89PNG"));

    // Second view without change -> changed == false
    let v2 = backend
        .console_view(ConsoleViewRequest {
            console_id: "cons-1".to_string(),
            image: true,
            status_only: false,
        })
        .await
        .unwrap();
    assert_eq!(v2.changed, Some(false));

    // Send Linux-parity input events (text + key + pointer click)
    backend
        .console_input(ConsoleInputRequest {
            console_id: "cons-1".to_string(),
            events: vec![
                json!({ "text": "a" }),
                json!({ "key": "Enter" }),
                json!({ "x": 2, "y": 3 }),
            ],
        })
        .await
        .unwrap();

    // Flip framebuffer color on server & wait
    trigger_color.store(true, Ordering::SeqCst);
    let waited = backend
        .console_wait(ConsoleWaitRequest {
            console_id: "cons-1".to_string(),
            timeout_secs: 2,
        })
        .await
        .unwrap();
    assert_eq!(waited.changed, Some(true));

    assert_eq!(recorded_events.lock().len(), 6); // a down/up, Enter down/up, click down/up

    let closed = backend
        .console_close(ConsoleCloseRequest {
            console_id: "cons-1".to_string(),
        })
        .await
        .unwrap();
    assert_eq!(closed.payload["closed"], true);
}

#[test]
fn session_cache_lru_and_ttl_eviction() {
    let cache = SessionLoginCache::new(Duration::from_secs(60), 2);
    let mut m1 = BTreeMap::new();
    m1.insert("tok".to_string(), Zeroizing::new("1".to_string()));
    let mut m2 = BTreeMap::new();
    m2.insert("tok".to_string(), Zeroizing::new("2".to_string()));
    let mut m3 = BTreeMap::new();
    m3.insert("tok".to_string(), Zeroizing::new("3".to_string()));

    cache.insert("k1".to_string(), m1);
    cache.insert("k2".to_string(), m2);
    // Touch k1 so k2 becomes least recently used
    assert_eq!(cache.get("k1").unwrap()["tok"].as_str(), "1");
    cache.insert("k3".to_string(), m3);

    assert!(cache.get("k1").is_some());
    assert!(cache.get("k2").is_none());
    assert!(cache.get("k3").is_some());
}

#[tokio::test]
async fn https_action_timeout_returns_timeout() {
    let (cert_der, key_der, cert_fp) = self_signed_cert();
    let (port, _srv) = spawn_tls_http_server(vec![cert_der], key_der, |_| async {
        tokio::time::sleep(Duration::from_secs(3)).await;
        Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::new()))
            .unwrap()
    })
    .await;

    let backend = DefaultTransportBackend::new();
    let err = backend
        .https_action(HttpsActionRequest {
            usage_type: "https".to_string(),
            url: format!("https://127.0.0.1:{port}/slow"),
            method: "GET".to_string(),
            headers: BTreeMap::new(),
            query: BTreeMap::new(),
            json_body: None,
            form_body: None,
            raw_body: None,
            multipart: None,
            upload_bytes: None,
            browser: None,
            certificate_sha256: Some(cert_fp),
            pinned_certificates: Vec::new(),
            timeout_secs: 1,
            secret: SecretMaterial::default(),
        })
        .await
        .unwrap_err();
    assert_eq!(err, TransportError::Timeout);
}

#[tokio::test]
async fn html_worker_live_subprocess_extracts_forms_safely() {
    let backend = DefaultTransportBackend::new();
    let html = br#"
        <!doctype html>
        <html>
          <head><script>window.pwned = true; document.forms[0].action = "https://evil.example";</script></head>
          <body>
            <form id="login-form" name="login" method="post" action="/session/login">
              <input type="text" id="u" name="username" autocomplete="username" required />
              <input type="password" id="p" name="password" required />
              <button type="submit">Sign In</button>
            </form>
            <form id="bad" action="javascript:alert(1)">
              <input type="text" name="q" />
            </form>
          </body>
        </html>
    "#;

    let resp = backend
        .inspect_html_forms(BrowserFormRequest {
            url: "https://portal.example.test/login".to_string(),
            html_bytes: html.to_vec(),
            check_element_id: None,
        })
        .await
        .unwrap();

    assert_eq!(resp.url, "https://portal.example.test/login");
    assert_eq!(resp.forms.len(), 2);
    assert_eq!(resp.forms[0]["id"], "login-form");
    assert_eq!(resp.forms[0]["method"], "POST");
    assert_eq!(
        resp.forms[0]["action"],
        "https://portal.example.test/session/login"
    );
    assert_eq!(resp.forms[0]["inputs"][0]["name"], "username");
    assert_eq!(resp.forms[0]["inputs"][0]["required"], true);
    assert_eq!(resp.forms[0]["inputs"][1]["type"], "password");
    // Script-disabled DOM ignores JS mutation & strips javascript: URI action
    assert_eq!(resp.forms[1]["action"], Value::Null);
}

#[tokio::test]
async fn browser_sign_in_end_to_end_extracts_csrf_submits_and_verifies_success_id() {
    let (cert_der, key_der, cert_fp) = self_signed_cert();
    let captured_post = Arc::new(Mutex::new(None::<(String, String)>));
    let captured_srv = Arc::clone(&captured_post);

    let (port, _srv) = spawn_tls_http_server(vec![cert_der], key_der, move |req| {
        let captured_srv = Arc::clone(&captured_srv);
        async move {
            let path = req.uri().path().to_string();
            let method = req.method().as_str().to_string();
            let cookie = req
                .headers()
                .get("cookie")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let body = String::from_utf8_lossy(&req.into_body()).to_string();
            match (method.as_str(), path.as_str()) {
                ("GET", "/login") => Response::builder()
                    .status(StatusCode::OK)
                    .header("set-cookie", "sid=pre-auth-cookie; Path=/; HttpOnly")
                    .header("content-type", "text/html")
                    .body(Full::new(Bytes::from(
                        r#"<!doctype html><html><body>
                        <form id="signin" method="post" action="/auth/submit">
                          <input type="hidden" name="_csrf" value="csrf-tok-99" />
                          <input type="text" name="user" />
                          <input type="password" name="pass" />
                        </form></body></html>"#,
                    )))
                    .unwrap(),
                ("POST", "/auth/submit") => {
                    *captured_srv.lock() = Some((cookie, body));
                    Response::builder()
                        .status(StatusCode::FOUND)
                        .header("location", "/dashboard")
                        .header("set-cookie", "sid=logged-in-cookie; Path=/; HttpOnly")
                        .body(Full::new(Bytes::new()))
                        .unwrap()
                }
                ("GET", "/dashboard") => {
                    assert!(cookie.contains("sid=logged-in-cookie"));
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "text/html")
                        .body(Full::new(Bytes::from(
                            r#"<!doctype html><html><body><div id="welcome-banner">OK</div></body></html>"#,
                        )))
                        .unwrap()
                }
                _ => Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            }
        }
    })
    .await;

    let backend = DefaultTransportBackend::new();
    let secret = SecretMaterial {
        username: "alice".to_string(),
        password: Zeroizing::new("BrowserPass!77".to_string()),
        ..Default::default()
    };

    let resp = backend
        .https_action(HttpsActionRequest {
            usage_type: "browser".to_string(),
            url: format!("https://127.0.0.1:{port}/login"),
            method: "GET".to_string(),
            headers: BTreeMap::new(),
            query: BTreeMap::new(),
            json_body: None,
            form_body: None,
            raw_body: None,
            multipart: None,
            upload_bytes: None,
            browser: Some(keeper_transports::contract::BrowserSignInSpec {
                submit_url: format!("https://127.0.0.1:{port}/auth/submit"),
                form_id: "signin".to_string(),
                username_field: "user".to_string(),
                password_field: "pass".to_string(),
                success_id: "welcome-banner".to_string(),
                success_url: Some(format!("https://127.0.0.1:{port}/dashboard")),
            }),
            certificate_sha256: Some(cert_fp),
            pinned_certificates: Vec::new(),
            timeout_secs: 5,
            secret,
        })
        .await
        .unwrap();

    assert_eq!(resp.status, 200);
    let (cookie, post_body) = captured_post.lock().clone().unwrap();
    assert!(cookie.contains("sid=pre-auth-cookie"));
    assert!(post_body.contains("_csrf=csrf-tok-99"));
    assert!(post_body.contains("user=alice"));
    assert!(post_body.contains("pass=BrowserPass%2177"));
}

#[tokio::test]
async fn https_results_scalar_single_object_204_and_non_2xx_scrubbed_body() {
    let (cert_der, key_der, cert_fp) = self_signed_cert();
    let (port, _srv) = spawn_tls_http_server(vec![cert_der], key_der, |req| async move {
        match req.uri().path() {
            "/scalar" => Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(
                    json!({ "data": { "vmid": 105 } }).to_string(),
                )))
                .unwrap(),
            "/single" => Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(
                    json!({ "data": { "status": "running", "cpu": 4 } }).to_string(),
                )))
                .unwrap(),
            "/empty204" => Response::builder()
                .status(StatusCode::NO_CONTENT)
                .body(Full::new(Bytes::new()))
                .unwrap(),
            "/fail400" => Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .header("content-type", "text/plain")
                .body(Full::new(Bytes::from(
                    "invalid token super-secret-pw in request",
                )))
                .unwrap(),
            _ => Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        }
    })
    .await;

    let origin = format!("https://127.0.0.1:{port}/");
    let backend = DefaultTransportBackend::new();
    let secret = SecretMaterial {
        username: "ops".to_string(),
        password: Zeroizing::new("super-secret-pw".to_string()),
        ..Default::default()
    };

    // 1. Scalar wraps into [{scalar: value}]
    let sc = backend
        .https_results(HttpsResultRequest {
            origin: origin.clone(),
            certificate_sha256: Some(cert_fp.clone()),
            pinned_certificates: Vec::new(),
            descriptor: json!({
                "type": "https_results",
                "origin": origin,
                "request": { "path": "/scalar", "auth": "bearer", "method": "GET" },
                "result": { "path": "/data/vmid", "scalar": "vm_id" }
            }),
            upload: None,
            session_cache_key: None,
            vault_id: None,
            entry_id: None,
            use_revision: None,
            allow_username: false,
            secret: secret.clone(),
        })
        .await
        .unwrap();
    assert_eq!(sc.payload["data"], json!([{ "vm_id": 105 }]));

    // 2. Single-object columns returns 1-element [row]
    let obj = backend
        .https_results(HttpsResultRequest {
            origin: origin.clone(),
            certificate_sha256: Some(cert_fp.clone()),
            pinned_certificates: Vec::new(),
            descriptor: json!({
                "type": "https_results",
                "origin": origin,
                "request": { "path": "/single", "auth": "bearer", "method": "GET" },
                "result": { "path": "/data", "columns": ["status", "cpu"] }
            }),
            upload: None,
            session_cache_key: None,
            vault_id: None,
            entry_id: None,
            use_revision: None,
            allow_username: false,
            secret: secret.clone(),
        })
        .await
        .unwrap();
    assert_eq!(
        obj.payload["data"],
        json!([{ "status": "running", "cpu": 4 }])
    );

    // 3. HTTP 204 returns succeeded with empty data: []
    let empty = backend
        .https_results(HttpsResultRequest {
            origin: origin.clone(),
            certificate_sha256: Some(cert_fp.clone()),
            pinned_certificates: Vec::new(),
            descriptor: json!({
                "type": "https_results",
                "origin": origin,
                "request": { "path": "/empty204", "auth": "bearer", "method": "DELETE" },
                "result": { "path": "", "columns": ["id"] }
            }),
            upload: None,
            session_cache_key: None,
            vault_id: None,
            entry_id: None,
            use_revision: None,
            allow_username: false,
            secret: secret.clone(),
        })
        .await
        .unwrap();
    assert_eq!(empty.status, 204);
    assert_eq!(empty.payload["outcome"], "succeeded");
    assert_eq!(empty.payload["data"], json!([]));

    // 4. Non-2xx returns HttpStatus with scrubbed body (no secret leak!)
    let err = backend
        .https_results(HttpsResultRequest {
            origin: origin.clone(),
            certificate_sha256: Some(cert_fp),
            pinned_certificates: Vec::new(),
            descriptor: json!({
                "type": "https_results",
                "origin": origin,
                "request": { "path": "/fail400", "auth": "bearer", "method": "GET" },
                "result": { "path": "", "columns": ["id"] }
            }),
            upload: None,
            session_cache_key: None,
            vault_id: None,
            entry_id: None,
            use_revision: None,
            allow_username: false,
            secret,
        })
        .await
        .unwrap_err();
    match err {
        TransportError::HttpStatus { status, body } => {
            assert_eq!(status, 400);
            let b = body.unwrap();
            assert!(
                !b.contains("super-secret-pw"),
                "secret leaked in error body: {b}"
            );
            assert!(b.contains("[REDACTED]"), "expected redacted marker in: {b}");
        }
        other => panic!("expected HttpStatus(400), got {other:?}"),
    }
}

#[tokio::test]
async fn https_results_enforces_scalar_only_projection_private_columns_headers_and_size_bounds() {
    let (cert_der, key_der, cert_fp) = self_signed_cert();
    let (port, _srv) = spawn_tls_http_server(vec![cert_der], key_der, |req| async move {
        match req.uri().path() {
            "/nested" => Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from_static(
                    br#"{"data":{"id":1,"meta":{"password":"leaked","ok":true},"tags":["a","b"]}}"#,
                )))
                .unwrap(),
            "/many-rows" => {
                let rows: Vec<Value> = (0..513).map(|i| json!({ "id": i })).collect();
                let body = serde_json::to_vec(&json!({ "rows": rows })).unwrap();
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from(body)))
                    .unwrap()
            }
            "/huge-payload" => {
                let big = "x".repeat(300 * 1024);
                let body = serde_json::to_vec(&json!({ "rows": [{ "blob": big }] })).unwrap();
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from(body)))
                    .unwrap()
            }
            _ => Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .header("authentication-info", "nextnonce=abc")
                .header("x-auth-token", "tok-1")
                .header("x-csrf-token", "csrf-1")
                .body(Full::new(Bytes::from_static(br#"{"id":1}"#)))
                .unwrap(),
        }
    })
    .await;
    let origin = format!("https://127.0.0.1:{port}/");
    let backend = DefaultTransportBackend::new();
    let secret = SecretMaterial {
        username: "ops".to_string(),
        password: Zeroizing::new("secret-token-xyz".to_string()),
        ..Default::default()
    };

    // 1. Projecting an object column (bypassing PRIVATE_RESULT_COLUMNS) is rejected.
    let obj_err = backend
        .https_results(HttpsResultRequest {
            origin: origin.clone(),
            certificate_sha256: Some(cert_fp.clone()),
            pinned_certificates: Vec::new(),
            descriptor: json!({
                "type": "https_results",
                "origin": origin,
                "request": { "path": "/nested", "auth": "bearer", "method": "GET" },
                "result": { "path": "/data", "columns": ["id", "meta"] }
            }),
            upload: None,
            session_cache_key: None,
            vault_id: None,
            entry_id: None,
            use_revision: None,
            allow_username: false,
            secret: secret.clone(),
        })
        .await
        .unwrap_err();
    assert!(
        matches!(obj_err, TransportError::Unavailable(_)),
        "{obj_err:?}"
    );

    // 2. Projecting an array column is also rejected.
    let arr_err = backend
        .https_results(HttpsResultRequest {
            origin: origin.clone(),
            certificate_sha256: Some(cert_fp.clone()),
            pinned_certificates: Vec::new(),
            descriptor: json!({
                "type": "https_results",
                "origin": origin,
                "request": { "path": "/nested", "auth": "bearer", "method": "GET" },
                "result": { "path": "/data", "columns": ["id", "tags"] }
            }),
            upload: None,
            session_cache_key: None,
            vault_id: None,
            entry_id: None,
            use_revision: None,
            allow_username: false,
            secret: secret.clone(),
        })
        .await
        .unwrap_err();
    assert!(
        matches!(arr_err, TransportError::Unavailable(_)),
        "{arr_err:?}"
    );

    // 3. Private column names (including snake_case / dotted segments) are rejected.
    for col in [
        "password",
        "api_key",
        "meta.password",
        "csrf_token",
        "access_token",
    ] {
        let priv_err = backend
            .https_results(HttpsResultRequest {
                origin: origin.clone(),
                certificate_sha256: Some(cert_fp.clone()),
                pinned_certificates: Vec::new(),
                descriptor: json!({
                    "type": "https_results",
                    "origin": origin,
                    "request": { "path": "/nested", "auth": "bearer", "method": "GET" },
                    "result": { "path": "/data", "columns": [col] }
                }),
                upload: None,
                session_cache_key: None,
                vault_id: None,
                entry_id: None,
                use_revision: None,
                allow_username: false,
                secret: secret.clone(),
            })
            .await
            .unwrap_err();
        assert!(
            matches!(priv_err, TransportError::InvalidUsage(_)),
            "expected InvalidUsage for private column {col}, got {priv_err:?}"
        );
    }

    // 4. Newly added forbidden headers are rejected.
    for hdr in ["authentication-info", "X-Auth-Token", "x-csrf-token"] {
        let hdr_err = backend
            .https_results(HttpsResultRequest {
                origin: origin.clone(),
                certificate_sha256: Some(cert_fp.clone()),
                pinned_certificates: Vec::new(),
                descriptor: json!({
                    "type": "https_results",
                    "origin": origin,
                    "request": { "path": "/ok", "auth": "bearer", "method": "GET" },
                    "result": { "path": "", "columns": ["id"], "headers": [hdr] }
                }),
                upload: None,
                session_cache_key: None,
                vault_id: None,
                entry_id: None,
                use_revision: None,
                allow_username: false,
                secret: secret.clone(),
            })
            .await
            .unwrap_err();
        assert!(
            matches!(hdr_err, TransportError::InvalidUsage(_)),
            "expected InvalidUsage for forbidden header {hdr}, got {hdr_err:?}"
        );
    }

    // 5. > 512 rows rejected with TooLarge.
    let rows_err = backend
        .https_results(HttpsResultRequest {
            origin: origin.clone(),
            certificate_sha256: Some(cert_fp.clone()),
            pinned_certificates: Vec::new(),
            descriptor: json!({
                "type": "https_results",
                "origin": origin,
                "request": { "path": "/many-rows", "auth": "bearer", "method": "GET" },
                "result": { "path": "/rows", "columns": ["id"] }
            }),
            upload: None,
            session_cache_key: None,
            vault_id: None,
            entry_id: None,
            use_revision: None,
            allow_username: false,
            secret: secret.clone(),
        })
        .await
        .unwrap_err();
    assert_eq!(rows_err, TransportError::TooLarge);

    // 6. > 256 KiB projected result rejected with TooLarge.
    let size_err = backend
        .https_results(HttpsResultRequest {
            origin: origin.clone(),
            certificate_sha256: Some(cert_fp),
            pinned_certificates: Vec::new(),
            descriptor: json!({
                "type": "https_results",
                "origin": origin,
                "request": { "path": "/huge-payload", "auth": "bearer", "method": "GET" },
                "result": { "path": "/rows", "columns": ["blob"] }
            }),
            upload: None,
            session_cache_key: None,
            vault_id: None,
            entry_id: None,
            use_revision: None,
            allow_username: false,
            secret,
        })
        .await
        .unwrap_err();
    assert_eq!(size_err, TransportError::TooLarge);
}

#[test]
fn ssh_contains_forbidden_bytes_catches_multiline_pem_key_lines() {
    let pem_key = "-----BEGIN OPENSSH PRIVATE KEY-----\r\nb3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHI=\r\nSENSITIVE_KEY_BODY_LINE_42_XYZ\r\n-----END OPENSSH PRIVATE KEY-----\r\n";
    let secret = SecretMaterial {
        username: "ops".to_string(),
        password: Zeroizing::new("pw-123".to_string()),
        ssh_private_key: Some(Zeroizing::new(pem_key.to_string())),
        ..Default::default()
    };

    // Single leaked body line (even with LF-only vs CRLF key) is detected.
    assert!(keeper_transports::ssh::contains_forbidden_bytes(
        b"leaked: SENSITIVE_KEY_BODY_LINE_42_XYZ\n",
        &secret,
        None,
    ));
    // Unrelated benign text is allowed (generic PEM header alone is not added as a line secret).
    assert!(!keeper_transports::ssh::contains_forbidden_bytes(
        b"hello clean output\n",
        &secret,
        None,
    ));
}

#[tokio::test]
async fn https_results_username_redaction_and_allow_username_exemption() {
    let (cert_der, key_der, cert_fp) = self_signed_cert();
    let (port, _srv) = spawn_tls_http_server(vec![cert_der], key_der, |req| async move {
        match req.uri().path() {
            "/login" => Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(
                    json!({
                        "token": "login-tok-secret-999",
                        "user": "unapproved-svc-user"
                    })
                    .to_string(),
                )))
                .unwrap(),
            "/whoami" => Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(
                    json!({
                        "data": [{ "id": 1, "owner": "unapproved-svc-user" }]
                    })
                    .to_string(),
                )))
                .unwrap(),
            "/echo-basic-b64" => {
                // Base64("unapproved-svc-user:SuperPass#88") = "dW5hcHByb3ZlZC1zdmMtdXNlcjpTdXBlclBhc3MjODg="
                Response::builder()
                    .status(StatusCode::OK)
                    .header("content-type", "application/json")
                    .body(Full::new(Bytes::from(
                        json!({
                            "data": [{ "msg": "dW5hcHByb3ZlZC1zdmMtdXNlcjpTdXBlclBhc3MjODg=" }]
                        })
                        .to_string(),
                    )))
                    .unwrap()
            }
            "/err-user" => Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .header("content-type", "text/plain")
                .body(Full::new(Bytes::from(
                    "rejected login for unapproved-svc-user",
                )))
                .unwrap(),
            _ => Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        }
    })
    .await;

    let origin = format!("https://127.0.0.1:{port}/");
    let backend = DefaultTransportBackend::new();
    let secret = SecretMaterial {
        username: "unapproved-svc-user".to_string(),
        password: Zeroizing::new("SuperPass#88".to_string()),
        ..Default::default()
    };

    let session_desc = json!({
        "type": "https_results",
        "origin": origin,
        "certificate_sha256": cert_fp,
        "login": {
            "path": "/login",
            "json": { "username": "{{username}}", "password": "{{password}}" },
            "capture": { "tok": "/token" }
        },
        "request": {
            "path": "/whoami",
            "auth": "session",
            "method": "GET",
            "headers": { "Authorization": "Bearer {{session.tok}}" }
        },
        "result": { "path": "/data", "columns": ["id", "owner"] }
    });

    // 1. When allow_username == false, echoing secret.username in data is rejected with ForbiddenOutput.
    let err = backend
        .https_results(HttpsResultRequest {
            origin: origin.clone(),
            certificate_sha256: Some(cert_fp.clone()),
            pinned_certificates: Vec::new(),
            descriptor: session_desc.clone(),
            upload: None,
            session_cache_key: None,
            vault_id: None,
            entry_id: None,
            use_revision: None,
            allow_username: false,
            secret: secret.clone(),
        })
        .await
        .unwrap_err();
    assert_eq!(err, TransportError::ForbiddenOutput);

    // 2. When allow_username == true, exact username in login JSON is exempted from private
    //    harvesting, so projected response returning the username succeeds!
    let ok = backend
        .https_results(HttpsResultRequest {
            origin: origin.clone(),
            certificate_sha256: Some(cert_fp.clone()),
            pinned_certificates: Vec::new(),
            descriptor: session_desc,
            upload: None,
            session_cache_key: None,
            vault_id: None,
            entry_id: None,
            use_revision: None,
            allow_username: true,
            secret: secret.clone(),
        })
        .await
        .unwrap();
    assert_eq!(
        ok.payload["data"],
        json!([{ "id": 1, "owner": "unapproved-svc-user" }])
    );

    // 3. Rendered Basic auth header base64(username:password) is ALWAYS forbidden even if allow_username == true.
    let b64_err = backend
        .https_results(HttpsResultRequest {
            origin: origin.clone(),
            certificate_sha256: Some(cert_fp.clone()),
            pinned_certificates: Vec::new(),
            descriptor: json!({
                "type": "https_results",
                "origin": origin,
                "certificate_sha256": cert_fp,
                "request": { "path": "/echo-basic-b64", "auth": "basic", "method": "GET" },
                "result": { "path": "/data", "columns": ["msg"] }
            }),
            upload: None,
            session_cache_key: None,
            vault_id: None,
            entry_id: None,
            use_revision: None,
            allow_username: true,
            secret: secret.clone(),
        })
        .await
        .unwrap_err();
    assert_eq!(b64_err, TransportError::ForbiddenOutput);

    // 4. When allow_username == false, HTTP error bodies scrub the unapproved username.
    let err_body = backend
        .https_results(HttpsResultRequest {
            origin: origin.clone(),
            certificate_sha256: Some(cert_fp.clone()),
            pinned_certificates: Vec::new(),
            descriptor: json!({
                "type": "https_results",
                "origin": origin,
                "certificate_sha256": cert_fp,
                "request": { "path": "/err-user", "auth": "bearer", "method": "GET" },
                "result": { "path": "/data", "columns": ["id"] }
            }),
            upload: None,
            session_cache_key: None,
            vault_id: None,
            entry_id: None,
            use_revision: None,
            allow_username: false,
            secret,
        })
        .await
        .unwrap_err();
    match err_body {
        TransportError::HttpStatus { status, body } => {
            assert_eq!(status, 400);
            let b = body.unwrap();
            assert!(
                !b.contains("unapproved-svc-user"),
                "unapproved username leaked in error body: {b}"
            );
            assert!(b.contains("[REDACTED]"));
        }
        other => panic!("expected HttpStatus(400), got {other:?}"),
    }
}

#[tokio::test]
async fn https_results_session_cache_keying_and_get_only_no_write_replay() {
    let (cert_der, key_der, cert_fp) = self_signed_cert();
    let login_hits = Arc::new(AtomicUsize::new(0));
    let post_hits = Arc::new(AtomicUsize::new(0));
    let get_hits = Arc::new(AtomicUsize::new(0));
    let fail_next_get_401 = Arc::new(std::sync::atomic::AtomicBool::new(false));

    let l_hits = Arc::clone(&login_hits);
    let p_hits = Arc::clone(&post_hits);
    let g_hits = Arc::clone(&get_hits);
    let f_get = Arc::clone(&fail_next_get_401);

    let (port, _srv) = spawn_tls_http_server(vec![cert_der], key_der, move |req| {
        let l_hits = Arc::clone(&l_hits);
        let p_hits = Arc::clone(&p_hits);
        let g_hits = Arc::clone(&g_hits);
        let f_get = Arc::clone(&f_get);
        async move {
            match (req.method().as_str(), req.uri().path()) {
                ("POST", "/login") => {
                    let n = l_hits.fetch_add(1, Ordering::SeqCst) + 1;
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/json")
                        .body(Full::new(Bytes::from(
                            json!({ "tok": format!("sess-tok-{n}") }).to_string(),
                        )))
                        .unwrap()
                }
                ("GET", "/read") => {
                    g_hits.fetch_add(1, Ordering::SeqCst);
                    if f_get.swap(false, Ordering::SeqCst) {
                        return Response::builder()
                            .status(StatusCode::UNAUTHORIZED)
                            .body(Full::new(Bytes::from("expired")))
                            .unwrap();
                    }
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/json")
                        .body(Full::new(Bytes::from(
                            json!({ "data": [{ "id": 1 }] }).to_string(),
                        )))
                        .unwrap()
                }
                ("POST", "/write-401") => {
                    p_hits.fetch_add(1, Ordering::SeqCst);
                    Response::builder()
                        .status(StatusCode::UNAUTHORIZED)
                        .body(Full::new(Bytes::from("write denied")))
                        .unwrap()
                }
                ("POST", "/write-ok") => {
                    p_hits.fetch_add(1, Ordering::SeqCst);
                    Response::builder()
                        .status(StatusCode::CREATED)
                        .header("content-type", "application/json")
                        .body(Full::new(Bytes::from(
                            json!({ "data": [{ "id": 2 }] }).to_string(),
                        )))
                        .unwrap()
                }
                _ => Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            }
        }
    })
    .await;

    let origin = format!("https://127.0.0.1:{port}/");
    let backend = DefaultTransportBackend::new()
        .with_login_cache(SessionLoginCache::new(Duration::from_secs(60), 16));
    let secret = SecretMaterial {
        username: "shared-username".to_string(),
        password: Zeroizing::new("PassOne!23".to_string()),
        ..Default::default()
    };

    let get_desc = json!({
        "type": "https_results",
        "origin": origin,
        "certificate_sha256": cert_fp,
        "login": {
            "path": "/login",
            "json": { "u": "{{username}}", "p": "{{password}}" },
            "capture": { "tok": "/tok" }
        },
        "request": {
            "path": "/read",
            "auth": "session",
            "method": "GET",
            "headers": { "Authorization": "Bearer {{session.tok}}" }
        },
        "result": { "path": "/data", "columns": ["id"] }
    });

    // 1. Entry A, rev 1 -> login_hits = 1
    backend
        .https_results(HttpsResultRequest {
            origin: origin.clone(),
            certificate_sha256: Some(cert_fp.clone()),
            pinned_certificates: Vec::new(),
            descriptor: get_desc.clone(),
            upload: None,
            session_cache_key: Some("tok-1".to_string()),
            vault_id: Some("vault-1".to_string()),
            entry_id: Some("entry-A".to_string()),
            use_revision: Some("rev-1".to_string()),
            allow_username: false,
            secret: secret.clone(),
        })
        .await
        .unwrap();
    assert_eq!(login_hits.load(Ordering::SeqCst), 1);

    // 2. Entry A, rev 1 again -> cache hit (login_hits still 1)
    backend
        .https_results(HttpsResultRequest {
            origin: origin.clone(),
            certificate_sha256: Some(cert_fp.clone()),
            pinned_certificates: Vec::new(),
            descriptor: get_desc.clone(),
            upload: None,
            session_cache_key: Some("tok-1".to_string()),
            vault_id: Some("vault-1".to_string()),
            entry_id: Some("entry-A".to_string()),
            use_revision: Some("rev-1".to_string()),
            allow_username: false,
            secret: secret.clone(),
        })
        .await
        .unwrap();
    assert_eq!(login_hits.load(Ordering::SeqCst), 1);

    // 3. Entry B with SAME username + SAME token -> must NOT collide (login_hits = 2)!
    backend
        .https_results(HttpsResultRequest {
            origin: origin.clone(),
            certificate_sha256: Some(cert_fp.clone()),
            pinned_certificates: Vec::new(),
            descriptor: get_desc.clone(),
            upload: None,
            session_cache_key: Some("tok-1".to_string()),
            vault_id: Some("vault-1".to_string()),
            entry_id: Some("entry-B".to_string()),
            use_revision: Some("rev-1".to_string()),
            allow_username: false,
            secret: secret.clone(),
        })
        .await
        .unwrap();
    assert_eq!(login_hits.load(Ordering::SeqCst), 2);

    // 4. Entry A with rotated use_revision "rev-2" -> invalidates cached session (login_hits = 3)!
    backend
        .https_results(HttpsResultRequest {
            origin: origin.clone(),
            certificate_sha256: Some(cert_fp.clone()),
            pinned_certificates: Vec::new(),
            descriptor: get_desc.clone(),
            upload: None,
            session_cache_key: Some("tok-1".to_string()),
            vault_id: Some("vault-1".to_string()),
            entry_id: Some("entry-A".to_string()),
            use_revision: Some("rev-2".to_string()),
            allow_username: false,
            secret: secret.clone(),
        })
        .await
        .unwrap();
    assert_eq!(login_hits.load(Ordering::SeqCst), 3);

    // 5. Mutating POST with SAME cache key MUST NOT reuse cached GET login, MUST NOT store,
    //    and on 401 MUST NOT replay the POST!
    let post_401_desc = json!({
        "type": "https_results",
        "origin": origin,
        "certificate_sha256": cert_fp,
        "approve_write_once": true,
        "login": {
            "path": "/login",
            "json": { "u": "{{username}}", "p": "{{password}}" },
            "capture": { "tok": "/tok" }
        },
        "request": {
            "path": "/write-401",
            "auth": "session",
            "method": "POST",
            "headers": { "Authorization": "Bearer {{session.tok}}" }
        },
        "result": { "path": "/data", "columns": ["id"] }
    });
    let err = backend
        .https_results(HttpsResultRequest {
            origin: origin.clone(),
            certificate_sha256: Some(cert_fp.clone()),
            pinned_certificates: Vec::new(),
            descriptor: post_401_desc,
            upload: None,
            session_cache_key: Some("tok-1".to_string()),
            vault_id: Some("vault-1".to_string()),
            entry_id: Some("entry-A".to_string()),
            use_revision: Some("rev-2".to_string()),
            allow_username: false,
            secret: secret.clone(),
        })
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        TransportError::HttpStatus { status: 401, .. }
    ));
    assert_eq!(
        login_hits.load(Ordering::SeqCst),
        4,
        "POST must perform fresh login, never use GET cache"
    );
    assert_eq!(
        post_hits.load(Ordering::SeqCst),
        1,
        "POST 401 must NEVER be replayed!"
    );

    // 6. Successful POST also never populates the login cache for a fresh entry C.
    let post_ok_desc = json!({
        "type": "https_results",
        "origin": origin,
        "certificate_sha256": cert_fp,
        "approve_write_once": true,
        "login": {
            "path": "/login",
            "json": { "u": "{{username}}", "p": "{{password}}" },
            "capture": { "tok": "/tok" }
        },
        "request": {
            "path": "/write-ok",
            "auth": "session",
            "method": "POST",
            "headers": { "Authorization": "Bearer {{session.tok}}" }
        },
        "result": { "path": "/data", "columns": ["id"] }
    });
    backend
        .https_results(HttpsResultRequest {
            origin: origin.clone(),
            certificate_sha256: Some(cert_fp.clone()),
            pinned_certificates: Vec::new(),
            descriptor: post_ok_desc,
            upload: None,
            session_cache_key: Some("tok-1".to_string()),
            vault_id: Some("vault-1".to_string()),
            entry_id: Some("entry-C".to_string()),
            use_revision: Some("rev-1".to_string()),
            allow_username: false,
            secret: secret.clone(),
        })
        .await
        .unwrap();
    assert_eq!(login_hits.load(Ordering::SeqCst), 5);
    // Subsequent GET for entry C still performs a fresh login because POST did not store in cache.
    backend
        .https_results(HttpsResultRequest {
            origin: origin.clone(),
            certificate_sha256: Some(cert_fp.clone()),
            pinned_certificates: Vec::new(),
            descriptor: get_desc.clone(),
            upload: None,
            session_cache_key: Some("tok-1".to_string()),
            vault_id: Some("vault-1".to_string()),
            entry_id: Some("entry-C".to_string()),
            use_revision: Some("rev-1".to_string()),
            allow_username: false,
            secret: secret.clone(),
        })
        .await
        .unwrap();
    assert_eq!(login_hits.load(Ordering::SeqCst), 6);

    // 7. GET with cached session that receives 401 DOES refresh and retry once!
    let before_get_hits = get_hits.load(Ordering::SeqCst);
    fail_next_get_401.store(true, Ordering::SeqCst);
    backend
        .https_results(HttpsResultRequest {
            origin,
            certificate_sha256: Some(cert_fp),
            pinned_certificates: Vec::new(),
            descriptor: get_desc,
            upload: None,
            session_cache_key: Some("tok-1".to_string()),
            vault_id: Some("vault-1".to_string()),
            entry_id: Some("entry-C".to_string()),
            use_revision: Some("rev-1".to_string()),
            allow_username: false,
            secret,
        })
        .await
        .unwrap();
    assert_eq!(login_hits.load(Ordering::SeqCst), 7);
    assert_eq!(get_hits.load(Ordering::SeqCst), before_get_hits + 2);
}

#[tokio::test]
async fn browser_sign_in_error_returns_status_only_never_leaks_html_cookies_or_csrf() {
    let (cert_der, key_der, cert_fp) = self_signed_cert();
    let (port, _srv) = spawn_tls_http_server(vec![cert_der], key_der, |req| async move {
        match (req.method().as_str(), req.uri().path()) {
            ("GET", "/login") => Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "text/html")
                .body(Full::new(Bytes::from(
                    r#"<!doctype html><html><body>
                    <form id="signin" method="post" action="/auth/fail-post">
                      <input type="hidden" name="_csrf" value="csrf-secret-99" />
                      <input type="text" name="user" />
                      <input type="password" name="pass" />
                    </form></body></html>"#,
                )))
                .unwrap(),
            ("POST", "/auth/fail-post") => Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .header("content-type", "text/html")
                .body(Full::new(Bytes::from(
                    "<html>error: Set-Cookie: sid=LEAKED_COOKIE_VAL csrf=LEAKED_CSRF_TOKEN</html>",
                )))
                .unwrap(),
            ("GET", "/login-redir") => Response::builder()
                .status(StatusCode::OK)
                .header("content-type", "text/html")
                .body(Full::new(Bytes::from(
                    r#"<!doctype html><html><body>
                    <form id="signin" method="post" action="/auth/redir">
                      <input type="text" name="user" />
                      <input type="password" name="pass" />
                    </form></body></html>"#,
                )))
                .unwrap(),
            ("POST", "/auth/redir") => Response::builder()
                .status(StatusCode::FOUND)
                .header("location", "/dashboard-500")
                .body(Full::new(Bytes::new()))
                .unwrap(),
            ("GET", "/dashboard-500") => Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .header("content-type", "text/html")
                .body(Full::new(Bytes::from(
                    "<html>stack trace with LEAKED_SESSION_COOKIE</html>",
                )))
                .unwrap(),
            _ => Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        }
    })
    .await;

    let backend = DefaultTransportBackend::new();
    let secret = SecretMaterial {
        username: "alice".to_string(),
        password: Zeroizing::new("BrowserPass!77".to_string()),
        ..Default::default()
    };

    // 1. Failed POST returns HttpStatus with body: None (never leaks CSRF/cookie HTML).
    let post_err = backend
        .https_action(HttpsActionRequest {
            usage_type: "browser".to_string(),
            url: format!("https://127.0.0.1:{port}/login"),
            method: "GET".to_string(),
            headers: BTreeMap::new(),
            query: BTreeMap::new(),
            json_body: None,
            form_body: None,
            raw_body: None,
            multipart: None,
            upload_bytes: None,
            browser: Some(keeper_transports::contract::BrowserSignInSpec {
                submit_url: format!("https://127.0.0.1:{port}/auth/fail-post"),
                form_id: "signin".to_string(),
                username_field: "user".to_string(),
                password_field: "pass".to_string(),
                success_id: "welcome".to_string(),
                success_url: None,
            }),
            certificate_sha256: Some(cert_fp.clone()),
            pinned_certificates: Vec::new(),
            timeout_secs: 5,
            secret: secret.clone(),
        })
        .await
        .unwrap_err();
    assert_eq!(
        post_err,
        TransportError::HttpStatus {
            status: 401,
            body: None
        }
    );

    // 2. Failed confirmation GET returns HttpStatus with body: None.
    let confirm_err = backend
        .https_action(HttpsActionRequest {
            usage_type: "browser".to_string(),
            url: format!("https://127.0.0.1:{port}/login-redir"),
            method: "GET".to_string(),
            headers: BTreeMap::new(),
            query: BTreeMap::new(),
            json_body: None,
            form_body: None,
            raw_body: None,
            multipart: None,
            upload_bytes: None,
            browser: Some(keeper_transports::contract::BrowserSignInSpec {
                submit_url: format!("https://127.0.0.1:{port}/auth/redir"),
                form_id: "signin".to_string(),
                username_field: "user".to_string(),
                password_field: "pass".to_string(),
                success_id: "welcome".to_string(),
                success_url: Some(format!("https://127.0.0.1:{port}/dashboard-500")),
            }),
            certificate_sha256: Some(cert_fp),
            pinned_certificates: Vec::new(),
            timeout_secs: 5,
            secret,
        })
        .await
        .unwrap_err();
    assert_eq!(
        confirm_err,
        TransportError::HttpStatus {
            status: 500,
            body: None
        }
    );
}

#[tokio::test]
async fn https_and_https_results_support_roblox_multipart_and_raw_body_uploads() {
    let (cert_der, key_der, cert_fp) = self_signed_cert();
    let ogg_bytes: Vec<u8> =
        b"OggS\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00FAKE_DOJO_THEME_AUDIO".to_vec();
    let rbxlx_bytes: Vec<u8> =
        b"<roblox version=\"4\"><Item class=\"Workspace\"/></roblox>".to_vec();
    let expected_ogg = ogg_bytes.clone();
    let expected_rbxlx = rbxlx_bytes.clone();

    let (port, _srv) = spawn_tls_http_server(vec![cert_der], key_der, move |req| {
        let expected_ogg = expected_ogg.clone();
        let expected_rbxlx = expected_rbxlx.clone();
        async move {
            let method = req.method().clone();
            let path_and_q = req
                .uri()
                .path_and_query()
                .map(|pq| pq.as_str().to_string())
                .unwrap_or_default();
            let api_key = req
                .headers()
                .get("x-api-key")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let content_type = req
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let body = req.into_body();

            if api_key != "rblx_secret_key_42" {
                return Response::builder()
                    .status(StatusCode::UNAUTHORIZED)
                    .body(Full::new(Bytes::new()))
                    .unwrap();
            }

            match (method.as_str(), path_and_q.as_str()) {
                ("POST", "/assets/v1/assets") => {
                    assert!(
                        content_type.starts_with("multipart/form-data; boundary=----KeeperBoundary"),
                        "unexpected multipart content-type: {content_type}"
                    );
                    let body_str = String::from_utf8_lossy(&body);
                    assert!(body_str.contains("name=\"request\""));
                    assert!(body_str.contains("\"assetType\":\"Audio\""));
                    assert!(body_str.contains("\"groupId\":\"664938989\""));
                    assert!(body_str.contains(
                        "name=\"fileContent\"; filename=\"dojo_hub_theme.ogg\"\r\nContent-Type: audio/ogg\r\n\r\n"
                    ));
                    assert!(
                        body.windows(expected_ogg.len()).any(|w| w == expected_ogg.as_slice()),
                        "raw OGG binary payload missing in multipart body"
                    );
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/json")
                        .body(Full::new(Bytes::from(
                            r#"{"path":"operations/op-dojo-1","operationId":"op-dojo-1","done":false}"#,
                        )))
                        .unwrap()
                }
                (
                    "POST",
                    "/universes/v1/10780503066/places/115186175831587/versions?versionType=Saved",
                ) => {
                    assert_eq!(content_type, "application/xml");
                    assert_eq!(body.as_slice(), expected_rbxlx.as_slice());
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "application/json")
                        .body(Full::new(Bytes::from(r#"{"versionNumber":42}"#)))
                        .unwrap()
                }
                _ => Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            }
        }
    })
    .await;

    let backend = DefaultTransportBackend::new();
    let secret = SecretMaterial {
        username: "roblox-bot".to_string(),
        password: Zeroizing::new("rblx_secret_key_42".to_string()),
        ..Default::default()
    };

    // 1. https_results multipart upload (Roblox Open Cloud Assets v1).
    let mp_res = backend
        .https_results(HttpsResultRequest {
            origin: format!("https://127.0.0.1:{port}/"),
            certificate_sha256: Some(cert_fp.clone()),
            pinned_certificates: Vec::new(),
            descriptor: json!({
                "type": "https_results",
                "origin": format!("https://127.0.0.1:{port}/"),
                "request": {
                    "path": "/assets/v1/assets",
                    "auth": "template",
                    "method": "POST",
                    "headers": { "X-API-Key": "{{password}}" },
                    "multipart": {
                        "file_field": "fileContent",
                        "filename": "dojo_hub_theme.ogg",
                        "content_type": "audio/ogg",
                        "json_fields": {
                            "request": {
                                "assetType": "Audio",
                                "displayName": "Dojo Hub Theme",
                                "creationContext": { "creator": { "groupId": "664938989" } }
                            }
                        }
                    }
                },
                "result": {
                    "path": "",
                    "columns": ["path", "operationId", "done"]
                }
            }),
            upload: Some(ogg_bytes.clone()),
            session_cache_key: None,
            vault_id: None,
            entry_id: None,
            use_revision: None,
            allow_username: false,
            secret: secret.clone(),
        })
        .await
        .expect("multipart https_results succeeds");
    assert_eq!(mp_res.status, 200);
    assert_eq!(mp_res.payload["data"][0]["operationId"], "op-dojo-1");
    assert_eq!(mp_res.payload["data"][0]["done"], false);

    // 2. https_results raw_body upload (Roblox Place Publishing).
    let raw_res = backend
        .https_results(HttpsResultRequest {
            origin: format!("https://127.0.0.1:{port}/"),
            certificate_sha256: Some(cert_fp.clone()),
            pinned_certificates: Vec::new(),
            descriptor: json!({
                "type": "https_results",
                "origin": format!("https://127.0.0.1:{port}/"),
                "request": {
                    "path": "/universes/v1/10780503066/places/115186175831587/versions",
                    "auth": "template",
                    "method": "POST",
                    "headers": { "X-API-Key": "{{password}}" },
                    "query": { "versionType": "Saved" },
                    "raw_body": { "content_type": "application/xml" }
                },
                "result": {
                    "path": "",
                    "columns": ["versionNumber"]
                }
            }),
            upload: Some(rbxlx_bytes.clone()),
            session_cache_key: None,
            vault_id: None,
            entry_id: None,
            use_revision: None,
            allow_username: false,
            secret: secret.clone(),
        })
        .await
        .expect("raw_body https_results succeeds");
    assert_eq!(raw_res.status, 200);
    assert_eq!(raw_res.payload["data"][0]["versionNumber"], 42);

    // 3. Plain https action with multipart and raw_body.
    let mut headers = BTreeMap::new();
    headers.insert("X-API-Key".to_string(), "{{password}}".to_string());
    let mut json_fields = BTreeMap::new();
    json_fields.insert(
        "request".to_string(),
        json!({
            "assetType": "Audio",
            "creationContext": { "creator": { "groupId": "664938989" } }
        }),
    );
    let act_mp = backend
        .https_action(HttpsActionRequest {
            usage_type: "https_credential_template".to_string(),
            url: format!("https://127.0.0.1:{port}/assets/v1/assets"),
            method: "POST".to_string(),
            headers: headers.clone(),
            query: BTreeMap::new(),
            json_body: None,
            form_body: None,
            raw_body: None,
            multipart: Some(keeper_core::usage::MultipartUploadSpec {
                file_field: "fileContent".to_string(),
                filename: Some("dojo_hub_theme.ogg".to_string()),
                content_type: Some("audio/ogg".to_string()),
                fields: BTreeMap::new(),
                json_fields,
            }),
            upload_bytes: Some(ogg_bytes),
            browser: None,
            certificate_sha256: Some(cert_fp.clone()),
            pinned_certificates: Vec::new(),
            timeout_secs: 30,
            secret: secret.clone(),
        })
        .await
        .expect("https_action multipart succeeds");
    assert_eq!(act_mp.status, 200);

    let mut q = BTreeMap::new();
    q.insert("versionType".to_string(), "Saved".to_string());
    let act_raw = backend
        .https_action(HttpsActionRequest {
            usage_type: "https_credential_template".to_string(),
            url: format!(
                "https://127.0.0.1:{port}/universes/v1/10780503066/places/115186175831587/versions"
            ),
            method: "POST".to_string(),
            headers,
            query: q,
            json_body: None,
            form_body: None,
            raw_body: Some(keeper_core::usage::RawBodySpec {
                content_type: Some("application/xml".to_string()),
            }),
            multipart: None,
            upload_bytes: Some(rbxlx_bytes),
            browser: None,
            certificate_sha256: Some(cert_fp),
            pinned_certificates: Vec::new(),
            timeout_secs: 30,
            secret,
        })
        .await
        .expect("https_action raw_body succeeds");
    assert_eq!(act_raw.status, 200);
}
