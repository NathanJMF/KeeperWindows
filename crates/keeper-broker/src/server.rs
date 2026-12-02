//! NDJSON IPC server (`BrokerServer`) and unified multi-module dispatcher (`BrokerService`) over
//! [`keeper_win_sandbox::ipc::LocalTransportServer`], implementing strict `version: 1` framing and
//! the two-phase `{"upload":true}\n` binary upload handshake.

use keeper_core::json_guard::{parse_strict_json_bytes, validate_json_value, REQUEST_MAX_DEPTH};
use keeper_core::protocol::{
    encode_ndjson_frame, ErrorCode, FrameError, CLIENT_TIMEOUT, CONSOLE_OPERATIONS,
    GUEST_OPERATIONS, HTTPS_UPLOAD_LIMIT, PROTOCOL_VERSION, REQUEST_LIMIT, RESPONSE_LIMIT,
    SSH_OPERATIONS, UPLOAD_LIMIT, WORKFLOW_OPERATIONS,
};
use keeper_policy::{ActivityStore, ApprovalQueue, GrantStore, Workspace};
use keeper_transports::contract::TransportBackend;
use keeper_win_sandbox::ipc::{LocalConnection, LocalTransportServer, PeerIdentity};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::watch;

use crate::console::ConsoleAccess;
use crate::error::{protocol_error_to_json, BrokerError, BrokerResult};
use crate::guest::GuestAccess;
use crate::scoped::{BrokerRequestContext, CallerIdentity, CommandRunner, ScopedBroker};
use crate::ssh::SshAccess;
use crate::util::{
    opt_string_field, proto_err, reject_unknown_keys, req_nonempty_str, req_u64_field, sha256_hex,
};
use crate::vault_provider::VaultSecretProvider;
use crate::workflow::WorkflowAccess;

/// Unified broker service combining [`ScopedBroker`] with [`GuestAccess`], [`ConsoleAccess`],
/// [`SshAccess`], and [`WorkflowAccess`].
#[derive(Clone)]
pub struct BrokerService {
    scoped: ScopedBroker,
    guest: GuestAccess,
    console: ConsoleAccess,
    ssh: SshAccess,
    workflow: WorkflowAccess,
}

impl BrokerService {
    /// Constructs a full broker service stack sharing one set of policy, vault, and transport
    /// backends.
    pub fn new(
        workspace: Workspace,
        grants: GrantStore,
        activity: ActivityStore,
        approvals: Arc<ApprovalQueue>,
        vault: Arc<dyn VaultSecretProvider>,
        transport: Arc<dyn TransportBackend>,
        command_runner: Arc<dyn CommandRunner>,
    ) -> Self {
        let scoped = ScopedBroker::new(
            workspace,
            grants,
            activity,
            approvals,
            vault,
            transport,
            command_runner,
        );
        Self::from_scoped(scoped)
    }

    /// Constructs the guest, console, SSH, and workflow coordinators around an existing
    /// [`ScopedBroker`].
    pub fn from_scoped(scoped: ScopedBroker) -> Self {
        let guest = GuestAccess::new(scoped.clone());
        let console = ConsoleAccess::new(scoped.clone());
        let ssh = SshAccess::new(scoped.clone());
        let workflow = WorkflowAccess::new(scoped.clone(), console.clone(), guest.clone());
        Self {
            scoped,
            guest,
            console,
            ssh,
            workflow,
        }
    }

    /// Returns the core [`ScopedBroker`].
    pub fn scoped(&self) -> &ScopedBroker {
        &self.scoped
    }

    /// Returns the [`GuestAccess`] coordinator.
    pub fn guest(&self) -> &GuestAccess {
        &self.guest
    }

    /// Returns the [`ConsoleAccess`] coordinator.
    pub fn console(&self) -> &ConsoleAccess {
        &self.console
    }

    /// Returns the [`SshAccess`] coordinator.
    pub fn ssh(&self) -> &SshAccess {
        &self.ssh
    }

    /// Returns the [`WorkflowAccess`] coordinator.
    pub fn workflow(&self) -> &WorkflowAccess {
        &self.workflow
    }

    /// Dispatches one JSON request frame to the owning coordinator and returns the serialized
    /// response JSON (`Ok` payload or sanitized `{"error", "detail"?}`).
    pub async fn dispatch(&self, req_val: Value, ctx: BrokerRequestContext) -> Value {
        let op = req_val
            .as_object()
            .and_then(|o| o.get("operation"))
            .and_then(Value::as_str)
            .map(str::to_owned);

        let rev_before = self.scoped.state_revision();
        let response = match op.as_deref() {
            Some(name) if GUEST_OPERATIONS.contains(&name) => {
                self.guest.handle_request(req_val, ctx).await
            }
            Some(name) if CONSOLE_OPERATIONS.contains(&name) => {
                self.console.handle_request(req_val, ctx).await
            }
            Some(name) if SSH_OPERATIONS.contains(&name) => {
                self.ssh.handle_request(req_val, ctx).await
            }
            Some(name) if WORKFLOW_OPERATIONS.contains(&name) => {
                self.workflow.handle_request(req_val, ctx).await
            }
            _ => self.scoped.handle_request(req_val, ctx).await,
        };

        if is_state_mutating_operation(op.as_deref()) && self.scoped.state_revision() == rev_before
        {
            self.scoped.notify_state_changed();
        }
        response
    }
}

fn is_state_mutating_operation(op: Option<&str>) -> bool {
    !matches!(
        op,
        None | Some(
            "discover"
                | "access_status"
                | "edit_status"
                | "write_status"
                | "list_vaults"
                | "list_entries"
                | "guest_status"
                | "console_view"
                | "console_wait"
                | "workflow_status"
        )
    )
}

/// Strategy mapping authenticated IPC [`PeerIdentity`] into policy [`CallerIdentity`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerCallerMapping {
    /// Uses OS Windows SID (`uid = 0, os_sid = Some(peer.sid)`), matching Windows Named Pipes.
    WindowsSid,
    /// Uses explicit UNIX UID (`uid, os_sid = None`), matching Linux peer-credential sockets.
    UnixUid { uid: i64 },
}

#[allow(clippy::derivable_impls)]
impl Default for PeerCallerMapping {
    fn default() -> Self {
        #[cfg(windows)]
        {
            Self::WindowsSid
        }
        #[cfg(not(windows))]
        {
            Self::UnixUid {
                uid: current_unix_uid(),
            }
        }
    }
}

#[cfg(not(windows))]
fn current_unix_uid() -> i64 {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        if let Ok(meta) = std::fs::metadata("/proc/self") {
            return meta.uid() as i64;
        }
    }
    0
}

/// Configuration for [`BrokerServer`].
#[derive(Debug, Clone)]
pub struct BrokerServerConfig {
    /// Maps IPC peer credentials (`PeerIdentity`) into `CallerIdentity`.
    pub peer_mapping: PeerCallerMapping,
    /// Timeout waiting for an inbound request frame or upload stream.
    pub io_timeout: Duration,
    /// Overall request deadline (default `CLIENT_TIMEOUT = 95s`).
    pub request_timeout: Duration,
}

impl Default for BrokerServerConfig {
    fn default() -> Self {
        Self {
            peer_mapping: PeerCallerMapping::default(),
            io_timeout: Duration::from_secs(keeper_core::protocol::REQUEST_TIMEOUT),
            request_timeout: Duration::from_secs(CLIENT_TIMEOUT),
        }
    }
}

/// NDJSON + two-phase binary upload server over [`LocalTransportServer`].
#[derive(Clone)]
pub struct BrokerServer {
    service: BrokerService,
    config: BrokerServerConfig,
}

impl BrokerServer {
    /// Creates a [`BrokerServer`] with default platform [`BrokerServerConfig`].
    pub fn new(service: BrokerService) -> Self {
        Self {
            service,
            config: BrokerServerConfig::default(),
        }
    }

    /// Creates a [`BrokerServer`] with explicit [`BrokerServerConfig`].
    pub fn with_config(service: BrokerService, config: BrokerServerConfig) -> Self {
        Self { service, config }
    }

    /// Returns a reference to the underlying [`BrokerService`].
    pub fn service(&self) -> &BrokerService {
        &self.service
    }

    /// Converts an authenticated [`PeerIdentity`] into a policy [`CallerIdentity`].
    pub fn caller_for_peer(&self, peer: &PeerIdentity) -> CallerIdentity {
        match &self.config.peer_mapping {
            PeerCallerMapping::WindowsSid => CallerIdentity {
                uid: 0,
                os_sid: Some(peer.sid.clone()),
            },
            PeerCallerMapping::UnixUid { uid } => CallerIdentity {
                uid: *uid,
                os_sid: None,
            },
        }
    }

    /// Runs the accept loop on `listener` until `shutdown` transitions to `true`.
    pub async fn serve(
        &self,
        listener: Arc<dyn LocalTransportServer>,
        mut shutdown: watch::Receiver<bool>,
    ) -> std::io::Result<()> {
        loop {
            if *shutdown.borrow() {
                break;
            }
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok(conn) => {
                            let server = self.clone();
                            tokio::spawn(async move {
                                server.handle_connection(conn).await;
                            });
                        }
                        Err(err) => {
                            tracing::warn!("local transport accept failed: {err}");
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Processes NDJSON requests on one authenticated [`LocalConnection`].
    pub async fn handle_connection(&self, conn: LocalConnection) {
        let caller = self.caller_for_peer(&conn.peer);
        let client_key = format!("pid:{}:{}", conn.peer.pid, conn.peer.sid);
        let (read_half, mut write_half) = tokio::io::split(conn.stream);
        let mut reader = BufReader::new(read_half);

        loop {
            let mut raw_line = Vec::new();
            let read_res = {
                let mut limited = (&mut reader).take((REQUEST_LIMIT + 1) as u64);
                tokio::time::timeout(
                    self.config.io_timeout,
                    limited.read_until(b'\n', &mut raw_line),
                )
                .await
            };

            let bytes_read = match read_res {
                Ok(Ok(0)) => break, // Clean EOF at frame boundary.
                Ok(Ok(n)) => n,
                Ok(Err(_)) => break,
                Err(_) => {
                    let reply = protocol_error_to_json(
                        &proto_err(ErrorCode::WaitElapsed, "Timed out reading request frame."),
                        &[],
                    );
                    let _ = write_ndjson_reply(&mut write_half, &reply).await;
                    break;
                }
            };

            if bytes_read > REQUEST_LIMIT || raw_line.len() > REQUEST_LIMIT {
                let reply = protocol_error_to_json(
                    &proto_err(ErrorCode::TooLarge, "Request frame exceeds size limit."),
                    &[],
                );
                let _ = write_ndjson_reply(&mut write_half, &reply).await;
                break;
            }

            if !raw_line.ends_with(b"\n") {
                let reply = protocol_error_to_json(
                    &proto_err(
                        ErrorCode::InvalidRequest,
                        "Request frame must end with newline.",
                    ),
                    &[],
                );
                let _ = write_ndjson_reply(&mut write_half, &reply).await;
                break;
            }

            let trimmed = raw_line
                .strip_suffix(b"\n")
                .unwrap_or(&raw_line)
                .strip_suffix(b"\r")
                .unwrap_or_else(|| raw_line.strip_suffix(b"\n").unwrap_or(&raw_line));

            let req_val = match parse_strict_json_bytes(trimmed, REQUEST_MAX_DEPTH).and_then(|v| {
                validate_json_value(&v, REQUEST_MAX_DEPTH)?;
                Ok(v)
            }) {
                Ok(v) if v.is_object() => v,
                Ok(_) => {
                    let reply = protocol_error_to_json(
                        &proto_err(
                            ErrorCode::InvalidRequest,
                            "Request frame must be a JSON object.",
                        ),
                        &[],
                    );
                    let _ = write_ndjson_reply(&mut write_half, &reply).await;
                    continue;
                }
                Err(err) => {
                    let proto = BrokerError::Json(err).into_protocol_error(&[]);
                    let reply = protocol_error_to_json(&proto, &[]);
                    let _ = write_ndjson_reply(&mut write_half, &reply).await;
                    continue;
                }
            };

            // Two-phase `{"upload":true}\n` binary upload handshake when upload is declared.
            let upload_payload = match inspect_declared_upload(&req_val) {
                Ok(None) => None,
                Ok(Some((size, expected_sha))) => {
                    // Fail fast before asking caller to stream up to 8 MiB.
                    if let Err(err) = self.preflight_before_upload(&req_val, &caller) {
                        let proto = err.into_protocol_error(&[]);
                        let reply = protocol_error_to_json(&proto, &[]);
                        let _ = write_ndjson_reply(&mut write_half, &reply).await;
                        continue;
                    }
                    if write_upload_prompt(&mut write_half).await.is_err() {
                        break;
                    }
                    match read_exact_upload(
                        &mut reader,
                        size,
                        &expected_sha,
                        self.config.request_timeout,
                    )
                    .await
                    {
                        Ok(bytes) => Some(bytes),
                        Err(err) => {
                            let proto = err.into_protocol_error(&[]);
                            let reply = protocol_error_to_json(&proto, &[]);
                            let _ = write_ndjson_reply(&mut write_half, &reply).await;
                            break;
                        }
                    }
                }
                Err(err) => {
                    let proto = err.into_protocol_error(&[]);
                    let reply = protocol_error_to_json(&proto, &[]);
                    let _ = write_ndjson_reply(&mut write_half, &reply).await;
                    continue;
                }
            };

            let live_flag = Arc::new(AtomicBool::new(true));
            let live_reader = Arc::clone(&live_flag);
            let ctx = BrokerRequestContext {
                caller: caller.clone(),
                upload: upload_payload,
                live: Arc::new(move || live_reader.load(Ordering::Acquire)),
                client_key: client_key.clone(),
            };

            let dispatch_fut = self.service.dispatch(req_val, ctx);
            let reply = tokio::select! {
                res = dispatch_fut => res,
                _ = wait_for_peer_eof(&mut reader, &live_flag) => {
                    // Peer disconnected while waiting on approval/execution.
                    break;
                }
                _ = tokio::time::sleep(self.config.request_timeout) => {
                    live_flag.store(false, Ordering::Release);
                    protocol_error_to_json(
                        &proto_err(ErrorCode::WaitElapsed, "Broker request deadline exceeded."),
                        &[],
                    )
                }
            };

            if write_ndjson_reply(&mut write_half, &reply).await.is_err() {
                break;
            }
        }
    }

    fn preflight_before_upload(
        &self,
        req_val: &Value,
        caller: &CallerIdentity,
    ) -> BrokerResult<()> {
        let obj = req_val
            .as_object()
            .ok_or_else(|| proto_err(ErrorCode::InvalidRequest, "Request must be an object."))?;
        let Some(ver) = obj.get("version").and_then(Value::as_u64) else {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "Protocol version must be integer 1.",
            )
            .into());
        };
        if ver != PROTOCOL_VERSION as u64 {
            return Err(
                proto_err(ErrorCode::InvalidRequest, "Unsupported protocol version.").into(),
            );
        }
        let op = req_nonempty_str(obj, "operation")?;
        if op != "use_password" && op != "ssh_upload" {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "Binary upload is not supported for this operation.",
            )
            .into());
        }
        let cred = opt_string_field(obj, "token")?.ok_or_else(|| {
            proto_err(
                ErrorCode::TokenRequired,
                "A broker token is required for upload.",
            )
        })?;
        let mut st = self.service.scoped().lock_state();
        if st.workspace.paused {
            return Err(proto_err(ErrorCode::Paused, "Agent access is paused.").into());
        }
        let crate::scoped::BrokerState {
            workspace,
            grants,
            activity,
        } = &mut *st;
        let record = grants.authenticate(
            workspace,
            activity,
            cred,
            caller.uid,
            caller.os_sid.as_deref(),
            false,
            keeper_policy::now_unix_secs(),
        )?;
        if !keeper_policy::GrantStore::is_active(Some(&record), keeper_policy::now_unix_secs()) {
            return Err(proto_err(
                ErrorCode::Ineligible,
                "An active token is required for upload.",
            )
            .into());
        }
        Ok(())
    }
}

fn inspect_declared_upload(req_val: &Value) -> BrokerResult<Option<(usize, String)>> {
    let Some(obj) = req_val.as_object() else {
        return Ok(None);
    };
    let Some(upload_val) = obj.get("upload") else {
        return Ok(None);
    };
    if upload_val.is_null() {
        return Ok(None);
    }
    let meta = upload_val
        .as_object()
        .ok_or_else(|| proto_err(ErrorCode::InvalidRequest, "upload must be an object."))?;
    reject_unknown_keys(meta, &["size", "sha256"])?;
    let is_https_upload = obj.get("operation").and_then(Value::as_str) == Some("use_password")
        && matches!(
            obj.get("usage")
                .and_then(|u| u.get("type"))
                .and_then(Value::as_str),
            Some("https" | "https_results")
        );
    let max_bytes = if is_https_upload {
        HTTPS_UPLOAD_LIMIT
    } else {
        UPLOAD_LIMIT
    };
    let size = req_u64_field(meta, "size")?;
    if size == 0 || size as usize > max_bytes {
        return Err(proto_err(
            ErrorCode::TooLarge,
            format!("upload.size must be between 1 and {max_bytes} bytes."),
        )
        .into());
    }
    let sha = req_nonempty_str(meta, "sha256")?;
    if sha.len() != 64 || !sha.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(proto_err(
            ErrorCode::InvalidRequest,
            "upload.sha256 must be 64 lowercase hexadecimal characters.",
        )
        .into());
    }
    Ok(Some((size as usize, sha.to_owned())))
}

async fn write_upload_prompt<W: AsyncWriteExt + Unpin>(writer: &mut W) -> std::io::Result<()> {
    writer.write_all(b"{\"upload\":true}\n").await?;
    writer.flush().await
}

async fn read_exact_upload<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    size: usize,
    expected_sha256: &str,
    timeout: Duration,
) -> BrokerResult<Vec<u8>> {
    let mut buf = vec![0u8; size];
    match tokio::time::timeout(timeout, reader.read_exact(&mut buf)).await {
        Ok(Ok(_)) => {}
        Ok(Err(_)) => {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "Connection closed before receiving declared upload payload.",
            )
            .into())
        }
        Err(_) => {
            return Err(proto_err(
                ErrorCode::WaitElapsed,
                "Timed out waiting for binary upload payload.",
            )
            .into())
        }
    }
    if sha256_hex(&buf) != expected_sha256 {
        return Err(proto_err(
            ErrorCode::InvalidRequest,
            "Uploaded binary payload SHA-256 did not match upload.sha256.",
        )
        .into());
    }
    Ok(buf)
}

async fn write_ndjson_reply<W: AsyncWriteExt + Unpin>(
    writer: &mut W,
    reply: &Value,
) -> std::io::Result<()> {
    let frame = match encode_ndjson_frame(reply, RESPONSE_LIMIT) {
        Ok(f) => f,
        Err(FrameError::TooLarge { .. }) => {
            let err_val = json!({ "error": ErrorCode::TooLarge.as_str() });
            encode_ndjson_frame(&err_val, RESPONSE_LIMIT)
                .unwrap_or_else(|_| b"{\"error\":\"too_large\"}\n".to_vec())
        }
        Err(_) => b"{\"error\":\"invalid_response\"}\n".to_vec(),
    };
    writer.write_all(&frame).await?;
    writer.flush().await
}

async fn wait_for_peer_eof<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    live_flag: &AtomicBool,
) {
    loop {
        match reader.fill_buf().await {
            Ok([]) => {
                live_flag.store(false, Ordering::Release);
                return;
            }
            Ok(_buf) => {
                // Next request frame is already buffered; do not consume it and stop watching EOF.
                std::future::pending::<()>().await;
            }
            Err(_) => {
                live_flag.store(false, Ordering::Release);
                return;
            }
        }
    }
}
