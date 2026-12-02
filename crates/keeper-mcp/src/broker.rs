//! Async broker transport abstraction, Named Pipe client, and in-memory test mock.
//!
//! Because `keeper-broker` is decoupled behind IPC, [`BrokerTransport`] defines the exact
//! newline-delimited wire contract (plus the two-phase `{"upload":true}` artifact stream)
//! over [`keeper_win_sandbox::ipc::LocalTransportClient`].

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use serde_json::Value;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWriteExt, BufReader};

use keeper_core::json_guard::{parse_strict_json_bytes, RESULT_MAX_DEPTH};
use keeper_core::protocol::{
    encode_ndjson_frame, ErrorCode, FrameError, ProtocolError, HTTPS_UPLOAD_LIMIT, REQUEST_LIMIT,
    REQUEST_TIMEOUT_DURATION, RESPONSE_LIMIT, UPLOAD_LIMIT,
};
use keeper_win_sandbox::ipc::{AsyncTransportStream, LocalTransportClient};

/// Boxed future alias used by [`BrokerTransport`] for `dyn`-compatibility without `async-trait`.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Async wire transport to Keeper's owner broker (`version: 1` NDJSON + optional upload stream).
pub trait BrokerTransport: Send + Sync {
    /// Sends one broker request `payload` with optional raw `upload` bytes within `timeout`.
    ///
    /// Implementations must enforce [`REQUEST_LIMIT`], [`RESPONSE_LIMIT`], and [`UPLOAD_LIMIT`],
    /// execute the `{"upload":true}` handshake when `upload` is `Some`, and convert wire
    /// `{"error": "...", "detail"?: "..."}` replies into [`ProtocolError`].
    fn call<'a>(
        &'a self,
        payload: Value,
        upload: Option<&'a [u8]>,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<Value, ProtocolError>>;
}

/// [`BrokerTransport`] client backed by [`LocalTransportClient`] (Win32 Named Pipe or Unix socket).
pub struct LocalPipeBrokerClient {
    endpoint: String,
    client: Arc<dyn LocalTransportClient>,
}

impl LocalPipeBrokerClient {
    /// Creates a new broker client targeting `endpoint` via `client`.
    pub fn new(endpoint: impl Into<String>, client: Arc<dyn LocalTransportClient>) -> Self {
        Self {
            endpoint: endpoint.into(),
            client,
        }
    }

    /// Returns the configured broker endpoint string.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
}

impl BrokerTransport for LocalPipeBrokerClient {
    fn call<'a>(
        &'a self,
        payload: Value,
        upload: Option<&'a [u8]>,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<Value, ProtocolError>> {
        Box::pin(async move {
            let frame = match encode_ndjson_frame(&payload, REQUEST_LIMIT) {
                Ok(f) => f,
                Err(FrameError::TooLarge { .. }) => {
                    return Err(ProtocolError::new(ErrorCode::TooLarge, None));
                }
                Err(_) => return Err(ProtocolError::new(ErrorCode::InvalidRequest, None)),
            };

            if let Some(bytes) = upload {
                let is_https_upload = payload.get("operation").and_then(Value::as_str)
                    == Some("use_password")
                    && matches!(
                        payload
                            .get("usage")
                            .and_then(|u| u.get("type"))
                            .and_then(Value::as_str),
                        Some("https" | "https_results")
                    );
                let max_bytes = if is_https_upload {
                    HTTPS_UPLOAD_LIMIT
                } else {
                    UPLOAD_LIMIT
                };
                if bytes.is_empty() || bytes.len() > max_bytes {
                    return Err(ProtocolError::new(ErrorCode::TooLarge, None));
                }
            }

            let deadline = tokio::time::Instant::now() + timeout;
            let connect_budget = REQUEST_TIMEOUT_DURATION.min(timeout);

            let stream: Box<dyn AsyncTransportStream> =
                match tokio::time::timeout(connect_budget, self.client.connect(&self.endpoint))
                    .await
                {
                    Ok(Ok(s)) => s,
                    Ok(Err(_)) => return Err(ProtocolError::new(ErrorCode::Unavailable, None)),
                    Err(_) => {
                        return Err(timeout_error(deadline));
                    }
                };

            let (read_half, mut write_half) = tokio::io::split(stream);
            let mut reader = BufReader::new(read_half);

            let write_fut = async {
                write_half.write_all(&frame).await?;
                write_half.flush().await
            };
            match tokio::time::timeout_at(deadline, write_fut).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return Err(ProtocolError::new(ErrorCode::Unavailable, None)),
                Err(_) => return Err(timeout_error(deadline)),
            }

            let first = read_and_parse_response(&mut reader, deadline).await?;
            let reply = if let Some(bytes) = upload {
                if is_upload_prompt(&first) {
                    let upload_fut = async {
                        write_half.write_all(bytes).await?;
                        write_half.flush().await
                    };
                    match tokio::time::timeout_at(deadline, upload_fut).await {
                        Ok(Ok(())) => {}
                        Ok(Err(_)) => return Err(ProtocolError::new(ErrorCode::Unavailable, None)),
                        Err(_) => return Err(timeout_error(deadline)),
                    }
                    read_and_parse_response(&mut reader, deadline).await?
                } else {
                    first
                }
            } else {
                first
            };

            extract_protocol_error(&reply)?;
            Ok(reply)
        })
    }
}

fn timeout_error(deadline: tokio::time::Instant) -> ProtocolError {
    if tokio::time::Instant::now() >= deadline {
        ProtocolError::new(ErrorCode::WaitElapsed, None)
    } else {
        ProtocolError::new(ErrorCode::Unavailable, None)
    }
}

fn is_upload_prompt(val: &Value) -> bool {
    let Some(obj) = val.as_object() else {
        return false;
    };
    obj.len() == 1 && obj.get("upload") == Some(&Value::Bool(true))
}

/// Checks whether a broker reply object is an error envelope (`{"error": ..., "detail"?: ...}`).
pub fn extract_protocol_error(reply: &Value) -> Result<(), ProtocolError> {
    let Some(obj) = reply.as_object() else {
        return Err(ProtocolError::new(ErrorCode::InvalidResponse, None));
    };
    let only_error_keys = !obj.is_empty()
        && obj.contains_key("error")
        && obj.keys().all(|k| k == "error" || k == "detail");
    if !only_error_keys {
        return Ok(());
    }
    let Some(code_str) = obj.get("error").and_then(Value::as_str) else {
        return Err(ProtocolError::new(ErrorCode::InvalidResponse, None));
    };
    let Ok(code) = code_str.parse::<ErrorCode>() else {
        return Err(ProtocolError::new(ErrorCode::InvalidResponse, None));
    };
    let detail = match obj.get("detail") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => return Err(ProtocolError::new(ErrorCode::InvalidResponse, None)),
    };
    Err(ProtocolError::new(code, detail))
}

async fn read_and_parse_response<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    deadline: tokio::time::Instant,
) -> Result<Value, ProtocolError> {
    let line =
        match tokio::time::timeout_at(deadline, read_ndjson_line_async(reader, RESPONSE_LIMIT))
            .await
        {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(FrameError::TooLarge { .. })) => {
                return Err(ProtocolError::new(ErrorCode::TooLarge, None));
            }
            Ok(Err(FrameError::UnexpectedEof | FrameError::Io(_))) => {
                return Err(ProtocolError::new(ErrorCode::Unavailable, None));
            }
            Ok(Err(_)) => return Err(ProtocolError::new(ErrorCode::InvalidResponse, None)),
            Err(_) => return Err(timeout_error(deadline)),
        };
    let trimmed = line.strip_suffix(b"\n").unwrap_or(&line);
    parse_strict_json_bytes(trimmed, RESULT_MAX_DEPTH)
        .map_err(|_| ProtocolError::new(ErrorCode::InvalidResponse, None))
}

/// Reads a single `\n`-terminated line up to `limit` bytes from an async buffered reader.
pub async fn read_ndjson_line_async<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    limit: usize,
) -> Result<Vec<u8>, FrameError> {
    let mut line = Vec::new();
    let mut total = 0usize;
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Err(FrameError::UnexpectedEof);
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if total.saturating_add(take) > limit {
                reader.consume(take);
                return Err(FrameError::TooLarge { limit });
            }
            line.extend_from_slice(&available[..take]);
            reader.consume(take);
            return Ok(line);
        }
        let len = available.len();
        if total.saturating_add(len) > limit {
            reader.consume(len);
            return Err(FrameError::TooLarge { limit });
        }
        line.extend_from_slice(available);
        total += len;
        reader.consume(len);
    }
}

/// Recorded invocation observed by [`MockBrokerTransport`].
#[derive(Debug, Clone, PartialEq)]
pub struct RecordedBrokerCall {
    pub payload: Value,
    pub upload: Option<Vec<u8>>,
    pub timeout: Duration,
}

type MockHandler =
    Arc<dyn Fn(&Value, Option<&[u8]>, Duration) -> Result<Value, ProtocolError> + Send + Sync>;

/// In-memory [`BrokerTransport`] mock supporting queued responses or a dynamic handler.
#[derive(Clone, Default)]
pub struct MockBrokerTransport {
    calls: Arc<Mutex<Vec<RecordedBrokerCall>>>,
    responses: Arc<Mutex<VecDeque<Result<Value, ProtocolError>>>>,
    handler: Arc<Mutex<Option<MockHandler>>>,
}

impl MockBrokerTransport {
    /// Creates a new empty mock broker transport.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a mock broker transport driven by a synchronous handler closure.
    pub fn with_handler<F>(handler: F) -> Self
    where
        F: Fn(&Value, Option<&[u8]>, Duration) -> Result<Value, ProtocolError>
            + Send
            + Sync
            + 'static,
    {
        Self {
            calls: Arc::new(Mutex::new(Vec::new())),
            responses: Arc::new(Mutex::new(VecDeque::new())),
            handler: Arc::new(Mutex::new(Some(Arc::new(handler)))),
        }
    }

    /// Enqueues a deterministic response to be returned by the next [`BrokerTransport::call`].
    pub fn push_response(&self, response: Result<Value, ProtocolError>) {
        self.responses.lock().push_back(response);
    }

    /// Replaces the dynamic handler closure.
    pub fn set_handler<F>(&self, handler: F)
    where
        F: Fn(&Value, Option<&[u8]>, Duration) -> Result<Value, ProtocolError>
            + Send
            + Sync
            + 'static,
    {
        *self.handler.lock() = Some(Arc::new(handler));
    }

    /// Returns a snapshot of all recorded broker calls in order.
    pub fn calls(&self) -> Vec<RecordedBrokerCall> {
        self.calls.lock().clone()
    }
}

impl BrokerTransport for MockBrokerTransport {
    fn call<'a>(
        &'a self,
        payload: Value,
        upload: Option<&'a [u8]>,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<Value, ProtocolError>> {
        Box::pin(async move {
            let mut normalized = payload;
            // Verify the payload fits within REQUEST_LIMIT and round-trips cleanly.
            let encoded = match encode_ndjson_frame(&normalized, REQUEST_LIMIT) {
                Ok(bytes) => bytes,
                Err(FrameError::TooLarge { .. }) => {
                    return Err(ProtocolError::new(ErrorCode::TooLarge, None));
                }
                Err(_) => return Err(ProtocolError::new(ErrorCode::InvalidRequest, None)),
            };
            normalized =
                parse_strict_json_bytes(encoded.strip_suffix(b"\n").unwrap_or(&encoded), 32)
                    .map_err(|_| ProtocolError::new(ErrorCode::InvalidRequest, None))?;

            if let Some(bytes) = upload {
                let is_https_upload = normalized.get("operation").and_then(Value::as_str)
                    == Some("use_password")
                    && matches!(
                        normalized
                            .get("usage")
                            .and_then(|u| u.get("type"))
                            .and_then(Value::as_str),
                        Some("https" | "https_results")
                    );
                let max_bytes = if is_https_upload {
                    HTTPS_UPLOAD_LIMIT
                } else {
                    UPLOAD_LIMIT
                };
                if bytes.is_empty() || bytes.len() > max_bytes {
                    return Err(ProtocolError::new(ErrorCode::TooLarge, None));
                }
            }

            self.calls.lock().push(RecordedBrokerCall {
                payload: normalized.clone(),
                upload: upload.map(|b| b.to_vec()),
                timeout,
            });

            if let Some(next) = self.responses.lock().pop_front() {
                return next;
            }
            if let Some(handler) = self.handler.lock().clone() {
                return handler(&normalized, upload, timeout);
            }
            Err(ProtocolError::new(ErrorCode::Unavailable, None))
        })
    }
}
