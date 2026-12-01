//! Async IPC transport abstraction, `LocalPipeClient` over `keeper-win-sandbox`,
//! NDJSON wire framing, and an in-memory mock transport for unit tests.

use std::fmt;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use keeper_core::json_guard::{parse_strict_json_bytes, RESULT_MAX_DEPTH};
use keeper_core::protocol::{
    encode_ndjson_frame, validate_ndjson_frame, ErrorCode, FrameError, ProtocolError,
    CLIENT_TIMEOUT, REQUEST_LIMIT, REQUEST_TIMEOUT, RESPONSE_LIMIT,
};
use keeper_win_sandbox::ipc::{AsyncTransportStream, LocalTransportClient};
use serde_json::Value;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::sync::{mpsc, Mutex};

/// Boxed `Send` future returned by object-safe [`CliTransport`] methods.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Errors raised by `keeper-cli` transport, framing, validation, and profile checks.
#[derive(Debug, Error)]
pub enum CliError {
    /// Structured wire protocol or client-validated broker error.
    #[error("{0}")]
    Protocol(#[from] ProtocolError),
    /// Runner profile has not enrolled a token credential yet.
    #[error("This runner profile has no token. Request access first.")]
    UninitializedProfile,
    /// Invalid local CLI usage or entrypoint registration failure.
    #[error("{0}")]
    Usage(String),
}

impl CliError {
    /// Constructs a [`CliError::Protocol`] with optional detail text.
    pub fn protocol(code: ErrorCode, detail: Option<&str>) -> Self {
        Self::Protocol(ProtocolError::new(code, detail))
    }

    /// Returns the wire [`ErrorCode`] if this is a [`CliError::Protocol`].
    pub fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Protocol(err) => Some(err.error),
            Self::UninitializedProfile | Self::Usage(_) => None,
        }
    }
}

/// Cross-platform async client transport connecting to the local Keeper broker endpoint.
pub trait CliTransport: Send + Sync {
    /// Opens an async byte stream to `endpoint` (a Windows Named Pipe or Unix socket path).
    fn connect<'a>(
        &'a self,
        endpoint: &'a str,
    ) -> BoxFuture<'a, Result<Box<dyn AsyncTransportStream>, CliError>>;
}

/// Supported endpoint validation mode for [`LocalPipeClient`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointKind {
    /// Windows Named Pipe path (`\\.\pipe\<name>`).
    NamedPipe,
    /// Unix domain socket absolute filesystem path.
    UnixSocket,
}

/// [`CliTransport`] adapter backed by [`keeper_win_sandbox::ipc::LocalTransportClient`].
#[derive(Clone)]
pub struct LocalPipeClient {
    inner: Arc<dyn LocalTransportClient>,
    endpoint_kind: EndpointKind,
    expected_server_sids: Vec<String>,
}

impl fmt::Debug for LocalPipeClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LocalPipeClient")
            .field("endpoint_kind", &self.endpoint_kind)
            .field("expected_server_sids", &self.expected_server_sids)
            .finish()
    }
}

impl LocalPipeClient {
    /// Wraps any [`LocalTransportClient`] with explicit endpoint validation semantics.
    pub fn new(inner: Arc<dyn LocalTransportClient>, endpoint_kind: EndpointKind) -> Self {
        Self {
            inner,
            endpoint_kind,
            expected_server_sids: Vec::new(),
        }
    }

    /// Returns the expected Windows Named Pipe server SIDs configured on this client, if any.
    pub fn expected_server_sids(&self) -> &[String] {
        &self.expected_server_sids
    }

    /// Resolves the default trusted Windows Named Pipe server SIDs: the current user SID
    /// and `NT AUTHORITY\SYSTEM` (`S-1-5-18`).
    #[cfg(windows)]
    pub fn default_expected_server_sids() -> Result<Vec<String>, CliError> {
        let owner_sid = keeper_win_sandbox::current_user_sid().map_err(|err| {
            CliError::Usage(format!(
                "Failed to resolve current Windows user SID for Named Pipe server authentication: {err}"
            ))
        })?;
        Ok(vec![
            owner_sid,
            keeper_win_sandbox::paths::LOCAL_SYSTEM_SID.to_owned(),
        ])
    }

    /// Creates a Windows Named Pipe client verifying that the broker server SID matches
    /// one of `expected_server_sids` when non-empty.
    #[cfg(windows)]
    pub fn windows_pipe(expected_server_sids: Vec<String>) -> Self {
        Self {
            inner: Arc::new(
                keeper_win_sandbox::ipc::windows_pipe::WindowsNamedPipeClient {
                    expected_server_sids: expected_server_sids.clone(),
                },
            ),
            endpoint_kind: EndpointKind::NamedPipe,
            expected_server_sids,
        }
    }

    /// Creates the default Unix-domain-socket client for non-Windows builds and local integration tests.
    #[cfg(not(windows))]
    pub fn unix_socket() -> Self {
        Self::new(
            Arc::new(keeper_win_sandbox::ipc::mock_pipe::UnixLocalTransportClient),
            EndpointKind::UnixSocket,
        )
    }

    /// Wraps a [`keeper_win_sandbox::ipc::mock_pipe::MockPipeClient`] for unit tests.
    pub fn from_mock_pipe(client: keeper_win_sandbox::ipc::mock_pipe::MockPipeClient) -> Self {
        Self::new(Arc::new(client), EndpointKind::NamedPipe)
    }

    /// Creates the platform-appropriate default local client, failing closed on Windows if
    /// the current user's SID cannot be resolved for Named Pipe server authentication.
    pub fn platform_default_authenticated() -> Result<Self, CliError> {
        #[cfg(windows)]
        {
            Ok(Self::windows_pipe(Self::default_expected_server_sids()?))
        }
        #[cfg(not(windows))]
        {
            Ok(Self::unix_socket())
        }
    }

    /// Creates the platform-appropriate default local client.
    ///
    /// On Windows this authenticates the Named Pipe server against the current user SID and
    /// `NT AUTHORITY\SYSTEM` (`S-1-5-18`) rather than skipping server SID verification.
    pub fn platform_default() -> Self {
        #[cfg(windows)]
        {
            let expected_server_sids = Self::default_expected_server_sids()
                .unwrap_or_else(|_| vec![keeper_win_sandbox::paths::LOCAL_SYSTEM_SID.to_owned()]);
            Self::windows_pipe(expected_server_sids)
        }
        #[cfg(not(windows))]
        {
            Self::unix_socket()
        }
    }

    fn validate_endpoint(&self, endpoint: &str) -> Result<(), CliError> {
        if endpoint.is_empty() || endpoint.contains('\0') {
            return Err(CliError::protocol(ErrorCode::Unavailable, None));
        }
        match self.endpoint_kind {
            EndpointKind::NamedPipe => {
                keeper_win_sandbox::ipc::validate_pipe_path(endpoint)
                    .map_err(|_| CliError::protocol(ErrorCode::Unavailable, None))?;
            }
            EndpointKind::UnixSocket => {
                if !Path::new(endpoint).is_absolute() {
                    return Err(CliError::protocol(ErrorCode::Unavailable, None));
                }
            }
        }
        Ok(())
    }
}

impl CliTransport for LocalPipeClient {
    fn connect<'a>(
        &'a self,
        endpoint: &'a str,
    ) -> BoxFuture<'a, Result<Box<dyn AsyncTransportStream>, CliError>> {
        Box::pin(async move {
            self.validate_endpoint(endpoint)?;
            self.inner
                .connect(endpoint)
                .await
                .map_err(|_| CliError::protocol(ErrorCode::Unavailable, None))
        })
    }
}

/// In-memory duplex stream pair used to test full wire framing, uploads, and timeouts without OS sockets.
#[derive(Clone)]
pub struct MockCliTransport {
    tx: mpsc::UnboundedSender<(String, DuplexStream)>,
}

/// Server-side acceptor paired with [`MockCliTransport`].
pub struct MockTransportAcceptor {
    rx: Mutex<mpsc::UnboundedReceiver<(String, DuplexStream)>>,
}

impl MockCliTransport {
    /// Creates an in-memory mock transport and its server-side stream acceptor.
    pub fn channel() -> (Self, MockTransportAcceptor) {
        let (tx, rx) = mpsc::unbounded_channel();
        (Self { tx }, MockTransportAcceptor { rx: Mutex::new(rx) })
    }
}

impl MockTransportAcceptor {
    /// Accepts the next `(endpoint, stream)` opened via [`MockCliTransport::connect`].
    pub async fn accept(&self) -> Option<(String, DuplexStream)> {
        self.rx.lock().await.recv().await
    }
}

impl CliTransport for MockCliTransport {
    fn connect<'a>(
        &'a self,
        endpoint: &'a str,
    ) -> BoxFuture<'a, Result<Box<dyn AsyncTransportStream>, CliError>> {
        Box::pin(async move {
            if endpoint.is_empty() || endpoint.contains('\0') {
                return Err(CliError::protocol(ErrorCode::Unavailable, None));
            }
            let (client_side, server_side) = tokio::io::duplex(64 * 1024);
            self.tx
                .send((endpoint.to_owned(), server_side))
                .map_err(|_| CliError::protocol(ErrorCode::Unavailable, None))?;
            Ok(Box::new(client_side) as Box<dyn AsyncTransportStream>)
        })
    }
}

fn timeout_error(bounded: bool, deadline: Instant) -> CliError {
    if bounded && Instant::now() >= deadline {
        CliError::protocol(ErrorCode::WaitElapsed, None)
    } else {
        CliError::protocol(ErrorCode::Unavailable, None)
    }
}

fn remaining_duration(deadline: Instant, bounded: bool) -> Result<Duration, CliError> {
    let now = Instant::now();
    if now >= deadline {
        Err(timeout_error(bounded, deadline))
    } else {
        Ok(deadline.saturating_duration_since(now))
    }
}

async fn read_ndjson_frame_async<S: AsyncTransportStream + ?Sized>(
    stream: &mut S,
    limit: usize,
    deadline: Instant,
    bounded: bool,
) -> Result<Vec<u8>, CliError> {
    let mut data = Vec::new();
    // Heap-allocate the 64 KiB chunk buffer so async future state machines stay tiny on Windows 1 MiB stacks.
    let mut buf = vec![0u8; 65_536];
    while data.len() < limit {
        let rem = remaining_duration(deadline, bounded)?;
        let to_read = buf.len().min(limit - data.len());
        let read_res = tokio::time::timeout(rem, stream.read(&mut buf[..to_read])).await;
        let read_len = match read_res {
            Ok(Ok(n)) => n,
            Ok(Err(_)) => return Err(CliError::protocol(ErrorCode::Unavailable, None)),
            Err(_) => return Err(timeout_error(bounded, deadline)),
        };
        if read_len == 0 {
            return Err(CliError::protocol(ErrorCode::Unavailable, None));
        }
        let start = data.len();
        data.extend_from_slice(&buf[..read_len]);
        if let Some(rel_pos) = data[start..].iter().position(|&b| b == b'\n') {
            let newline_pos = start + rel_pos;
            if newline_pos + 1 != data.len() {
                return Err(CliError::protocol(ErrorCode::InvalidResponse, None));
            }
            return Ok(data);
        }
    }
    Err(CliError::protocol(ErrorCode::TooLarge, None))
}

fn decode_response_frame(frame: &[u8]) -> Result<Value, CliError> {
    let payload = validate_ndjson_frame(frame, RESPONSE_LIMIT).map_err(|err| match err {
        FrameError::TooLarge { .. } => CliError::protocol(ErrorCode::TooLarge, None),
        FrameError::InvalidFrame(_) | FrameError::TrailingData | FrameError::Serialize(_) => {
            CliError::protocol(ErrorCode::InvalidResponse, None)
        }
        FrameError::UnexpectedEof | FrameError::Io(_) => {
            CliError::protocol(ErrorCode::Unavailable, None)
        }
    })?;
    parse_strict_json_bytes(payload, RESULT_MAX_DEPTH)
        .map_err(|_| CliError::protocol(ErrorCode::InvalidResponse, None))
}

fn is_upload_ack(value: &Value) -> bool {
    let Some(obj) = value.as_object() else {
        return false;
    };
    obj.len() == 1 && obj.get("upload") == Some(&Value::Bool(true))
}

/// Sends one NDJSON broker request over `transport`, handles the optional `{"upload": true}`
/// binary upload handshake, and returns the strictly parsed JSON response value.
pub async fn send_broker_request(
    transport: &dyn CliTransport,
    endpoint: &str,
    payload: &Value,
    input_data: Option<&[u8]>,
    deadline: Option<Instant>,
) -> Result<Value, CliError> {
    let frame = encode_ndjson_frame(payload, REQUEST_LIMIT).map_err(|err| match err {
        FrameError::TooLarge { .. } => CliError::protocol(ErrorCode::TooLarge, None),
        _ => CliError::protocol(ErrorCode::InvalidRequest, None),
    })?;

    let bounded = deadline.is_some();
    let effective_deadline =
        deadline.unwrap_or_else(|| Instant::now() + Duration::from_secs(CLIENT_TIMEOUT));

    let connect_limit =
        remaining_duration(effective_deadline, bounded)?.min(Duration::from_secs(REQUEST_TIMEOUT));
    let mut stream = match tokio::time::timeout(connect_limit, transport.connect(endpoint)).await {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) => return Err(err),
        Err(_) => return Err(timeout_error(bounded, effective_deadline)),
    };

    let write_limit = remaining_duration(effective_deadline, bounded)?;
    match tokio::time::timeout(write_limit, async {
        stream.write_all(&frame).await?;
        stream.flush().await
    })
    .await
    {
        Ok(Ok(())) => {}
        Ok(Err(_)) => return Err(CliError::protocol(ErrorCode::Unavailable, None)),
        Err(_) => return Err(timeout_error(bounded, effective_deadline)),
    }

    let first_frame =
        read_ndjson_frame_async(&mut *stream, RESPONSE_LIMIT, effective_deadline, bounded).await?;
    let first_value = decode_response_frame(&first_frame)?;

    if let Some(bytes) = input_data {
        if is_upload_ack(&first_value) {
            let upload_limit = remaining_duration(effective_deadline, bounded)?;
            match tokio::time::timeout(upload_limit, async {
                stream.write_all(bytes).await?;
                stream.flush().await
            })
            .await
            {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return Err(CliError::protocol(ErrorCode::Unavailable, None)),
                Err(_) => return Err(timeout_error(bounded, effective_deadline)),
            }

            let second_frame =
                read_ndjson_frame_async(&mut *stream, RESPONSE_LIMIT, effective_deadline, bounded)
                    .await?;
            return decode_response_frame(&second_frame);
        }
    }

    Ok(first_value)
}

#[cfg(test)]
mod tests {
    use keeper_win_sandbox::ipc::mock_pipe::MockPipeServer;
    use keeper_win_sandbox::ipc::{broker_pipe_path, build_pipe_sddl, PipeServerConfig};
    use serde_json::json;
    use tokio::io::{AsyncBufReadExt, BufReader};

    use super::*;

    #[tokio::test]
    async fn mock_cli_transport_roundtrips_request_and_upload() {
        let (transport, acceptor) = MockCliTransport::channel();
        let server_task = tokio::spawn(async move {
            let (endpoint, server_stream) = acceptor.accept().await.unwrap();
            assert_eq!(endpoint, r"\\.\pipe\keeper-broker-test");
            let (reader, mut writer) = tokio::io::split(server_stream);
            let mut buf_reader = BufReader::new(reader);
            let mut line = String::new();
            buf_reader.read_line(&mut line).await.unwrap();
            let req: Value = serde_json::from_str(&line).unwrap();
            assert_eq!(req["operation"], "ssh_upload");

            writer.write_all(b"{\"upload\":true}\n").await.unwrap();
            writer.flush().await.unwrap();

            let mut uploaded = vec![0u8; 6];
            buf_reader.read_exact(&mut uploaded).await.unwrap();
            assert_eq!(&uploaded, b"binary");

            writer
                .write_all(
                    b"{\"outcome\":\"succeeded\",\"remote_path\":\"/tmp/a\",\"bytes_written\":6}\n",
                )
                .await
                .unwrap();
            writer.flush().await.unwrap();
        });

        let payload = json!({
            "version": 1,
            "operation": "ssh_upload",
            "upload": {"size": 6, "sha256": "00"}
        });
        let reply = send_broker_request(
            &transport,
            r"\\.\pipe\keeper-broker-test",
            &payload,
            Some(b"binary"),
            None,
        )
        .await
        .unwrap();

        assert_eq!(reply["outcome"], "succeeded");
        assert_eq!(reply["bytes_written"], 6);
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn local_pipe_client_works_with_mock_pipe_server() {
        let owner_sid = "S-1-5-21-100-200-300-1001";
        let runner_sid = "S-1-5-21-100-200-300-1002";
        let pipe_path = broker_pipe_path(owner_sid).unwrap();
        let sddl = build_pipe_sddl(owner_sid, runner_sid).unwrap();
        let cfg = PipeServerConfig::new(
            pipe_path.clone(),
            sddl,
            vec![owner_sid.to_owned(), runner_sid.to_owned()],
        )
        .unwrap();
        let server = MockPipeServer::bind(cfg);
        let client = LocalPipeClient::from_mock_pipe(server.client_for_peer(42, runner_sid));

        let server_task = tokio::spawn(async move {
            use keeper_win_sandbox::ipc::LocalTransportServer;
            let mut conn = server.accept().await.unwrap();
            let mut line = Vec::new();
            let mut byte = [0u8; 1];
            loop {
                conn.read_exact(&mut byte).await.unwrap();
                line.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
            }
            let req: Value = serde_json::from_slice(&line).unwrap();
            assert_eq!(req["operation"], "list_vaults");
            conn.write_all(b"{\"vaults\":[]}\n").await.unwrap();
            conn.flush().await.unwrap();
        });

        let reply = send_broker_request(
            &client,
            &pipe_path,
            &json!({"version": 1, "operation": "list_vaults"}),
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(reply, json!({"vaults": []}));
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn invalid_response_and_bounded_timeout_map_to_expected_error_codes() {
        let (transport, acceptor) = MockCliTransport::channel();
        let server_task = tokio::spawn(async move {
            let (_ep, mut stream) = acceptor.accept().await.unwrap();
            let mut buf = [0u8; 128];
            let _ = stream.read(&mut buf).await.unwrap();
            // Trailing data after newline -> invalid_response.
            stream.write_all(b"{\"ok\":true}\nextra").await.unwrap();
            stream.flush().await.unwrap();
        });
        let err = send_broker_request(
            &transport,
            "ep",
            &json!({"version": 1, "operation": "list_vaults"}),
            None,
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(err.error_code(), Some(ErrorCode::InvalidResponse));
        server_task.await.unwrap();

        let (transport2, acceptor2) = MockCliTransport::channel();
        let server_task2 = tokio::spawn(async move {
            let (_ep, mut stream) = acceptor2.accept().await.unwrap();
            let mut buf = [0u8; 128];
            let _ = stream.read(&mut buf).await.unwrap();
            tokio::time::sleep(Duration::from_millis(80)).await;
        });
        let err2 = send_broker_request(
            &transport2,
            "ep",
            &json!({"version": 1, "operation": "console_view"}),
            None,
            Some(Instant::now() + Duration::from_millis(20)),
        )
        .await
        .unwrap_err();
        assert_eq!(err2.error_code(), Some(ErrorCode::WaitElapsed));
        server_task2.await.unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn windows_default_pipe_client_authenticates_owner_and_system_sids() {
        let owner_sid = keeper_win_sandbox::current_user_sid().unwrap();
        let expected = vec![
            owner_sid,
            keeper_win_sandbox::paths::LOCAL_SYSTEM_SID.to_owned(),
        ];

        let auth_client = LocalPipeClient::platform_default_authenticated().unwrap();
        assert_eq!(auth_client.expected_server_sids(), expected.as_slice());

        let default_client = LocalPipeClient::platform_default();
        assert_eq!(default_client.expected_server_sids(), expected.as_slice());

        let custom_client = LocalPipeClient::windows_pipe(vec!["S-1-5-18".to_owned()]);
        assert_eq!(custom_client.expected_server_sids(), &["S-1-5-18"]);
    }
}
