//! Pinned TLS WebSocket RFB 3.8 VNC console client, DES auth, framebuffer decoder,
//! PNG encoder, and time-bounded console session pool.

use std::collections::{BTreeMap, HashMap};
use std::future::poll_fn;
use std::io::{self, Read, Write};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use des::cipher::generic_array::GenericArray;
use des::cipher::{BlockEncrypt, KeyInit};
use des::Des;
use http::header::{HeaderName, HeaderValue, CONTENT_TYPE, HOST, USER_AGENT};
use http::{HeaderMap, Method, Request};
use keeper_core::json_guard::{parse_strict_json_bytes, RESULT_MAX_DEPTH};
use keeper_core::origin::{Destination, Scheme};
use keeper_core::protocol::{CONSOLE_SECONDS, MAX_CONSOLE_REUSE_MINUTES, MAX_WAIT_SECONDS};
use keeper_core::usage::HTTPS_BODY_LIMIT;
use keeper_core::{ConsoleInputEvent, ConsoleOpenDescriptor};
use parking_lot::Mutex;
use png::{BitDepth, ColorType, Encoder as PngEncoder};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::client::TlsStream;
use tokio_tungstenite::tungstenite::client::client_with_config;
use tokio_tungstenite::tungstenite::handshake::client::{ClientHandshake, Response as WsResponse};
use tokio_tungstenite::tungstenite::handshake::{HandshakeError, MidHandshake};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::{Error as WsError, Message, WebSocket};
use url::form_urlencoded;
use zeroize::Zeroizing;

use crate::contract::{
    ConsoleCloseRequest, ConsoleInputRequest, ConsoleOpenRequest, ConsoleResponse,
    ConsoleViewRequest, ConsoleWaitRequest, SecretMaterial, TransportError,
};
use crate::https::{append_query_to_path, resolve_secret_token};
use crate::tls::{
    connect_tls_stream, execute_pinned_https, is_reserved_header, parse_safe_header_name,
    parse_safe_header_value, resolve_pin_for_origin, HttpRequestSpec, TlsTrustOptions,
    DEFAULT_HTTPS_TIMEOUT_SECS, MAX_HTTPS_RESPONSE_BYTES,
};

const MAX_PNG_BYTES: usize = 700_000;
const MAX_FRAMEBUFFER_DIM: u16 = 4096;
const MAX_FRAMEBUFFER_PIXELS: usize = 16_777_216;
const MAX_ACTIVE_SESSIONS: usize = 16;
const MAX_INPUT_EVENTS: usize = 16;
const DEFAULT_WAIT_SECS: u64 = 5;
const CONSOLE_USER_AGENT: &str = "keeper-agent/1";

const RFB_ENCODING_RAW: i32 = 0;
const RFB_ENCODING_DESKTOP_SIZE: i32 = -223;

/// Encrypts a 16-byte RFB VNC challenge with bit-reversed-key 8-byte DES ECB.
///
/// Matches RFC 6143 §7.2.2 (`VNC Authentication`): key truncated/zero-padded to 8 bytes
/// and every byte bit-reversed before DES ECB block encryption of both 8-byte halves.
pub fn vnc_des_encrypt(password: &str, challenge: &[u8; 16]) -> [u8; 16] {
    let mut key_bytes = Zeroizing::new([0u8; 8]);
    let pw_bytes = password.as_bytes();
    let copy_len = pw_bytes.len().min(8);
    for i in 0..copy_len {
        key_bytes[i] = pw_bytes[i].reverse_bits();
    }

    let cipher = Des::new_from_slice(&key_bytes[..]).expect("DES key is 8 bytes");
    let mut out = *challenge;
    let mut b0 = GenericArray::clone_from_slice(&out[..8]);
    let mut b1 = GenericArray::clone_from_slice(&out[8..]);
    cipher.encrypt_block(&mut b0);
    cipher.encrypt_block(&mut b1);
    out[..8].copy_from_slice(&b0);
    out[8..].copy_from_slice(&b1);
    out
}

/// Safe `std::io::Read + std::io::Write` adapter driving a Tokio `AsyncRead + AsyncWrite`
/// stream via a shared async waker inside `std::future::poll_fn`.
struct BridgeStream<S> {
    inner: S,
    waker: Arc<Mutex<Option<Waker>>>,
}

impl<S> BridgeStream<S> {
    fn new(inner: S, waker: Arc<Mutex<Option<Waker>>>) -> Self {
        Self { inner, waker }
    }
}

impl<S: AsyncRead + Unpin> Read for BridgeStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let Some(waker) = self.waker.lock().clone() else {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "bridge read called outside poll",
            ));
        };
        let mut cx = Context::from_waker(&waker);
        let mut rbuf = ReadBuf::new(buf);
        match Pin::new(&mut self.inner).poll_read(&mut cx, &mut rbuf) {
            Poll::Ready(Ok(())) => Ok(rbuf.filled().len()),
            Poll::Ready(Err(e)) => Err(e),
            Poll::Pending => Err(io::Error::new(io::ErrorKind::WouldBlock, "pending")),
        }
    }
}

impl<S: AsyncWrite + Unpin> Write for BridgeStream<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let Some(waker) = self.waker.lock().clone() else {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "bridge write called outside poll",
            ));
        };
        let mut cx = Context::from_waker(&waker);
        match Pin::new(&mut self.inner).poll_write(&mut cx, buf) {
            Poll::Ready(res) => res,
            Poll::Pending => Err(io::Error::new(io::ErrorKind::WouldBlock, "pending")),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        let Some(waker) = self.waker.lock().clone() else {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "bridge flush called outside poll",
            ));
        };
        let mut cx = Context::from_waker(&waker);
        match Pin::new(&mut self.inner).poll_flush(&mut cx) {
            Poll::Ready(res) => res,
            Poll::Pending => Err(io::Error::new(io::ErrorKind::WouldBlock, "pending")),
        }
    }
}

type TlsWs = WebSocket<BridgeStream<TlsStream<TcpStream>>>;

enum WsHandshakeState {
    Init(Request<()>, BridgeStream<TlsStream<TcpStream>>),
    Mid(MidHandshake<ClientHandshake<BridgeStream<TlsStream<TcpStream>>>>),
}

async fn ws_handshake_over_bridge(
    request: Request<()>,
    tls: TlsStream<TcpStream>,
    waker_slot: Arc<Mutex<Option<Waker>>>,
    ws_config: WebSocketConfig,
) -> Result<(TlsWs, WsResponse), TransportError> {
    let bridge = BridgeStream::new(tls, Arc::clone(&waker_slot));
    let mut state = Some(WsHandshakeState::Init(request, bridge));

    poll_fn(|cx| {
        *waker_slot.lock() = Some(cx.waker().clone());
        let res = match state.take().expect("handshake state") {
            WsHandshakeState::Init(req, stream) => client_with_config(req, stream, Some(ws_config)),
            WsHandshakeState::Mid(mid) => mid.handshake(),
        };
        match res {
            Ok(pair) => Poll::Ready(Ok(pair)),
            Err(HandshakeError::Interrupted(mid)) => {
                state = Some(WsHandshakeState::Mid(mid));
                Poll::Pending
            }
            Err(HandshakeError::Failure(err)) => Poll::Ready(Err(TransportError::Unavailable(
                format!("WebSocket handshake failed: {err}"),
            ))),
        }
    })
    .await
}

async fn ws_send(
    ws: &mut TlsWs,
    waker_slot: &Arc<Mutex<Option<Waker>>>,
    msg: Message,
) -> Result<(), TransportError> {
    let mut pending_msg = Some(msg);
    poll_fn(|cx| {
        *waker_slot.lock() = Some(cx.waker().clone());
        if let Some(m) = pending_msg.take() {
            match ws.send(m) {
                Ok(()) => return Poll::Ready(Ok(())),
                Err(WsError::Io(e)) if e.kind() == io::ErrorKind::WouldBlock => {
                    return Poll::Pending;
                }
                Err(e) => {
                    return Poll::Ready(Err(TransportError::Unavailable(format!(
                        "WebSocket send failed: {e}"
                    ))));
                }
            }
        }
        match ws.flush() {
            Ok(()) => Poll::Ready(Ok(())),
            Err(WsError::Io(e)) if e.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
            Err(e) => Poll::Ready(Err(TransportError::Unavailable(format!(
                "WebSocket flush failed: {e}"
            )))),
        }
    })
    .await
}

async fn ws_read(
    ws: &mut TlsWs,
    waker_slot: &Arc<Mutex<Option<Waker>>>,
) -> Result<Option<Message>, TransportError> {
    poll_fn(|cx| {
        *waker_slot.lock() = Some(cx.waker().clone());
        match ws.read() {
            Ok(msg) => Poll::Ready(Ok(Some(msg))),
            Err(WsError::Io(e)) if e.kind() == io::ErrorKind::WouldBlock => Poll::Pending,
            Err(WsError::ConnectionClosed | WsError::AlreadyClosed) => Poll::Ready(Ok(None)),
            Err(e) => Poll::Ready(Err(TransportError::Unavailable(format!(
                "WebSocket read failed: {e}"
            )))),
        }
    })
    .await
}

/// RGB framebuffer + incremental RFB WebSocket session state.
struct RfBClientSession {
    ws: TlsWs,
    waker_slot: Arc<Mutex<Option<Waker>>>,
    rx_buf: Vec<u8>,
    width: u16,
    height: u16,
    rgb: Vec<u8>,
    frame_hash: [u8; 32],
    last_viewed_hash: Option<[u8; 32]>,
    expires_at: Instant,
    reuse_until: Option<Instant>,
    reuse_window: Option<Duration>,
    origin: String,
    session_key: Option<String>,
}

impl RfBClientSession {
    fn touch_reuse(&mut self) {
        if let Some(window) = self.reuse_window {
            let candidate = Instant::now() + window;
            self.reuse_until = Some(candidate.min(self.expires_at));
        }
    }

    fn is_expired(&self, now: Instant) -> bool {
        now >= self.expires_at
    }

    fn is_reusable(&self, origin: &str, session_key: Option<&str>, now: Instant) -> bool {
        if self.is_expired(now) || self.origin != origin {
            return false;
        }
        matches!(
            (self.session_key.as_deref(), session_key, self.reuse_until),
            (Some(a), Some(b), Some(until)) if a == b && now < until
        )
    }

    async fn read_exact_rfb(&mut self, n: usize) -> Result<Vec<u8>, TransportError> {
        while self.rx_buf.len() < n {
            let Some(msg) = ws_read(&mut self.ws, &self.waker_slot).await? else {
                return Err(TransportError::Unavailable(
                    "VNC WebSocket stream closed unexpectedly".to_string(),
                ));
            };
            match msg {
                Message::Binary(bytes) => self.rx_buf.extend_from_slice(&bytes),
                Message::Ping(payload) => {
                    ws_send(&mut self.ws, &self.waker_slot, Message::Pong(payload)).await?;
                }
                Message::Close(_) => {
                    return Err(TransportError::Unavailable(
                        "VNC WebSocket closed by remote server".to_string(),
                    ));
                }
                _ => {}
            }
        }
        let tail = self.rx_buf.split_off(n);
        let chunk = std::mem::replace(&mut self.rx_buf, tail);
        Ok(chunk)
    }

    async fn write_rfb(&mut self, bytes: &[u8]) -> Result<(), TransportError> {
        ws_send(
            &mut self.ws,
            &self.waker_slot,
            Message::Binary(bytes.to_vec().into()),
        )
        .await
    }

    async fn send_framebuffer_update_request(
        &mut self,
        incremental: bool,
    ) -> Result<(), TransportError> {
        let mut msg = [0u8; 10];
        msg[0] = 3; // FramebufferUpdateRequest
        msg[1] = if incremental { 1 } else { 0 };
        msg[2..4].copy_from_slice(&0u16.to_be_bytes());
        msg[4..6].copy_from_slice(&0u16.to_be_bytes());
        msg[6..8].copy_from_slice(&self.width.to_be_bytes());
        msg[8..10].copy_from_slice(&self.height.to_be_bytes());
        self.write_rfb(&msg).await
    }

    async fn send_key_event(&mut self, down: bool, keysym: u32) -> Result<(), TransportError> {
        let mut msg = [0u8; 8];
        msg[0] = 4; // KeyEvent
        msg[1] = if down { 1 } else { 0 };
        msg[4..8].copy_from_slice(&keysym.to_be_bytes());
        self.write_rfb(&msg).await
    }

    async fn send_pointer_event(
        &mut self,
        button_mask: u8,
        x: u16,
        y: u16,
    ) -> Result<(), TransportError> {
        let mut msg = [0u8; 6];
        msg[0] = 5; // PointerEvent
        msg[1] = button_mask;
        msg[2..4].copy_from_slice(&x.to_be_bytes());
        msg[4..6].copy_from_slice(&y.to_be_bytes());
        self.write_rfb(&msg).await
    }

    async fn consume_one_server_message(&mut self) -> Result<bool, TransportError> {
        let hdr = self.read_exact_rfb(1).await?;
        match hdr[0] {
            0 => {
                // FramebufferUpdate: pad(1) + num_rects(2)
                let meta = self.read_exact_rfb(3).await?;
                let num_rects = u16::from_be_bytes([meta[1], meta[2]]);
                let mut updated = false;
                for _ in 0..num_rects {
                    let rect_hdr = self.read_exact_rfb(12).await?;
                    let x = u16::from_be_bytes([rect_hdr[0], rect_hdr[1]]);
                    let y = u16::from_be_bytes([rect_hdr[2], rect_hdr[3]]);
                    let w = u16::from_be_bytes([rect_hdr[4], rect_hdr[5]]);
                    let h = u16::from_be_bytes([rect_hdr[6], rect_hdr[7]]);
                    let encoding =
                        i32::from_be_bytes([rect_hdr[8], rect_hdr[9], rect_hdr[10], rect_hdr[11]]);

                    if encoding == RFB_ENCODING_RAW {
                        let byte_len = (w as usize)
                            .checked_mul(h as usize)
                            .and_then(|px| px.checked_mul(4))
                            .ok_or(TransportError::TooLarge)?;
                        if byte_len > MAX_FRAMEBUFFER_PIXELS * 4 {
                            return Err(TransportError::TooLarge);
                        }
                        let pixels = self.read_exact_rfb(byte_len).await?;
                        self.apply_raw_rect_rgbx(x, y, w, h, &pixels);
                        updated = true;
                    } else if encoding == RFB_ENCODING_DESKTOP_SIZE {
                        self.resize_framebuffer(w, h)?;
                        updated = true;
                    } else {
                        return Err(TransportError::Unavailable(format!(
                            "unsupported RFB rectangle encoding {encoding}"
                        )));
                    }
                }
                if updated {
                    self.frame_hash = Sha256::digest(&self.rgb).into();
                }
                Ok(updated)
            }
            1 => {
                // SetColourMapEntries: pad(1) + first_colour(2) + num_colours(2)
                let meta = self.read_exact_rfb(5).await?;
                let count = u16::from_be_bytes([meta[3], meta[4]]) as usize;
                let _ = self.read_exact_rfb(count * 6).await?;
                Ok(false)
            }
            2 => {
                // Bell
                Ok(false)
            }
            3 => {
                // ServerCutText: pad(3) + length(4)
                let meta = self.read_exact_rfb(7).await?;
                let len = u32::from_be_bytes([meta[3], meta[4], meta[5], meta[6]]) as usize;
                if len > MAX_FRAMEBUFFER_PIXELS {
                    return Err(TransportError::TooLarge);
                }
                let _ = self.read_exact_rfb(len).await?;
                Ok(false)
            }
            other => Err(TransportError::Unavailable(format!(
                "unsupported RFB server message type {other}"
            ))),
        }
    }

    fn resize_framebuffer(&mut self, w: u16, h: u16) -> Result<(), TransportError> {
        validate_dimensions(w, h)?;
        self.width = w;
        self.height = h;
        self.rgb = vec![0u8; (w as usize) * (h as usize) * 3];
        Ok(())
    }

    fn apply_raw_rect_rgbx(&mut self, x: u16, y: u16, w: u16, h: u16, rgbx: &[u8]) {
        let fb_w = self.width as usize;
        let fb_h = self.height as usize;
        let rect_w = w as usize;
        let rect_h = h as usize;
        let x0 = x as usize;
        let y0 = y as usize;

        for row in 0..rect_h {
            let dst_y = y0 + row;
            if dst_y >= fb_h {
                break;
            }
            for col in 0..rect_w {
                let dst_x = x0 + col;
                if dst_x >= fb_w {
                    break;
                }
                let src_off = (row * rect_w + col) * 4;
                let dst_off = (dst_y * fb_w + dst_x) * 3;
                self.rgb[dst_off] = rgbx[src_off];
                self.rgb[dst_off + 1] = rgbx[src_off + 1];
                self.rgb[dst_off + 2] = rgbx[src_off + 2];
            }
        }
    }

    async fn poll_updates(&mut self, window: Duration) -> Result<(), TransportError> {
        let deadline = Instant::now() + window;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(());
            }
            match timeout(remaining, self.consume_one_server_message()).await {
                Ok(Ok(updated)) => {
                    if updated {
                        return Ok(());
                    }
                }
                Ok(Err(err)) => return Err(err),
                Err(_) => return Ok(()),
            }
        }
    }
}

fn validate_dimensions(w: u16, h: u16) -> Result<(), TransportError> {
    if w == 0 || h == 0 || w > MAX_FRAMEBUFFER_DIM || h > MAX_FRAMEBUFFER_DIM {
        return Err(TransportError::InvalidUsage(
            "VNC framebuffer dimensions outside 1..=4096".to_string(),
        ));
    }
    let pixels = (w as usize).saturating_mul(h as usize);
    if pixels > MAX_FRAMEBUFFER_PIXELS {
        return Err(TransportError::TooLarge);
    }
    Ok(())
}

/// Encodes an RGB framebuffer into a size-bounded PNG image (downsampling by `1/2/4/8` if needed).
pub fn encode_framebuffer_png(
    rgb: &[u8],
    width: u16,
    height: u16,
) -> Result<(Vec<u8>, u16, u16, u8), TransportError> {
    validate_dimensions(width, height)?;
    let expected_len = (width as usize) * (height as usize) * 3;
    if rgb.len() != expected_len {
        return Err(TransportError::InvalidUsage(
            "RGB framebuffer slice length does not match dimensions".to_string(),
        ));
    }

    for &scale in &[1u8, 2u8, 4u8, 8u8] {
        let (sw, sh, scaled_rgb) = if scale == 1 {
            (width, height, rgb.to_vec())
        } else {
            downsample_rgb(rgb, width, height, scale)
        };
        let mut png_out = Vec::new();
        {
            let mut encoder = PngEncoder::new(&mut png_out, sw as u32, sh as u32);
            encoder.set_color(ColorType::Rgb);
            encoder.set_depth(BitDepth::Eight);
            let mut writer = encoder.write_header().map_err(|e| {
                TransportError::Unavailable(format!("PNG header encode error: {e}"))
            })?;
            writer
                .write_image_data(&scaled_rgb)
                .map_err(|e| TransportError::Unavailable(format!("PNG image encode error: {e}")))?;
        }
        if png_out.len() <= MAX_PNG_BYTES || scale == 8 {
            if png_out.len() > MAX_PNG_BYTES {
                return Err(TransportError::TooLarge);
            }
            return Ok((png_out, sw, sh, scale));
        }
    }
    Err(TransportError::TooLarge)
}

fn downsample_rgb(rgb: &[u8], width: u16, height: u16, scale: u8) -> (u16, u16, Vec<u8>) {
    let s = scale as usize;
    let sw = (width as usize).div_ceil(s).max(1) as u16;
    let sh = (height as usize).div_ceil(s).max(1) as u16;
    let mut out = Vec::with_capacity((sw as usize) * (sh as usize) * 3);
    for row in 0..(sh as usize) {
        let src_y = (row * s).min(height as usize - 1);
        for col in 0..(sw as usize) {
            let src_x = (col * s).min(width as usize - 1);
            let off = (src_y * (width as usize) + src_x) * 3;
            out.extend_from_slice(&rgb[off..off + 3]);
        }
    }
    (sw, sh, out)
}

/// Manages active pinned WebSocket RFB console sessions bounded by 900 s max lifetime
/// and configurable `reuse_minutes` window.
pub struct ConsolePool {
    sessions: tokio::sync::Mutex<HashMap<String, Arc<tokio::sync::Mutex<RfBClientSession>>>>,
}

impl Default for ConsolePool {
    fn default() -> Self {
        Self::new()
    }
}

impl ConsolePool {
    /// Creates an empty [`ConsolePool`].
    pub fn new() -> Self {
        Self {
            sessions: tokio::sync::Mutex::new(HashMap::new()),
        }
    }

    fn sweep_expired_locked(
        map: &mut HashMap<String, Arc<tokio::sync::Mutex<RfBClientSession>>>,
        now: Instant,
    ) {
        map.retain(|_, arc| match arc.try_lock() {
            Ok(guard) => !guard.is_expired(now),
            Err(_) => true,
        });
    }

    /// Opens a new pinned TLS WebSocket RFB 3.8 console session or reuses an active one
    /// matching `(origin, session_key)` within `reuse_minutes`.
    pub async fn console_open(
        &self,
        request: &ConsoleOpenRequest,
        trust: &TlsTrustOptions,
    ) -> Result<ConsoleResponse, TransportError> {
        let origin_dest = Destination::parse_https_origin(&request.origin)
            .map_err(|e| TransportError::InvalidUsage(format!("invalid console origin: {e}")))?;
        let origin = origin_dest.url();

        if let Some(mins) = request.reuse_minutes {
            if mins == 0 || mins > MAX_CONSOLE_REUSE_MINUTES {
                return Err(TransportError::InvalidUsage(format!(
                    "reuse_minutes must be 1..={MAX_CONSOLE_REUSE_MINUTES}"
                )));
            }
        }

        let reuse_window = request
            .reuse_minutes
            .map(|m| Duration::from_secs(m.saturating_mul(60)));
        let now = Instant::now();

        // Check reusable session first.
        if let Some(ref skey) = request.session_key {
            let mut guard = self.sessions.lock().await;
            Self::sweep_expired_locked(&mut guard, now);
            let mut matched_id: Option<(String, Arc<tokio::sync::Mutex<RfBClientSession>>)> = None;
            for (id, sess_arc) in guard.iter() {
                if let Ok(sess) = sess_arc.try_lock() {
                    if sess.is_reusable(&origin, Some(skey.as_str()), now) {
                        matched_id = Some((id.clone(), Arc::clone(sess_arc)));
                        break;
                    }
                }
            }
            if let Some((existing_id, sess_arc)) = matched_id {
                let mut sess = sess_arc.lock().await;
                sess.touch_reuse();
                let expires_in = sess
                    .expires_at
                    .saturating_duration_since(Instant::now())
                    .as_secs();
                return Ok(ConsoleResponse {
                    console_id: existing_id.clone(),
                    width: sess.width,
                    height: sess.height,
                    scale: 1,
                    png_bytes: None,
                    changed: Some(false),
                    payload: json!({
                        "console": existing_id,
                        "expires_in": expires_in,
                        "width": sess.width,
                        "height": sess.height,
                        "reused": true,
                    }),
                });
            }
        }

        if request.console_id.trim().is_empty() {
            return Err(TransportError::InvalidUsage(
                "console_id must be non-empty".to_string(),
            ));
        }

        {
            let mut guard = self.sessions.lock().await;
            Self::sweep_expired_locked(&mut guard, now);
            if guard.len() >= MAX_ACTIVE_SESSIONS {
                return Err(TransportError::TooLarge);
            }
        }

        let session =
            open_rfb_websocket_session(request, &origin_dest, reuse_window, trust).await?;
        let width = session.width;
        let height = session.height;
        let expires_in = session
            .expires_at
            .saturating_duration_since(Instant::now())
            .as_secs();
        let console_id = request.console_id.clone();

        {
            let mut guard = self.sessions.lock().await;
            guard.insert(
                console_id.clone(),
                Arc::new(tokio::sync::Mutex::new(session)),
            );
        }

        Ok(ConsoleResponse {
            console_id: console_id.clone(),
            width,
            height,
            scale: 1,
            png_bytes: None,
            changed: Some(true),
            payload: json!({
                "console": console_id,
                "expires_in": expires_in,
                "width": width,
                "height": height,
                "reused": false,
            }),
        })
    }

    async fn get_session(
        &self,
        console_id: &str,
    ) -> Result<Arc<tokio::sync::Mutex<RfBClientSession>>, TransportError> {
        let now = Instant::now();
        let mut guard = self.sessions.lock().await;
        Self::sweep_expired_locked(&mut guard, now);
        guard.get(console_id).cloned().ok_or_else(|| {
            TransportError::Unavailable(format!(
                "console session '{console_id}' not found or expired"
            ))
        })
    }

    /// Reads the current framebuffer and returns optional rendered PNG + change indicator.
    pub async fn console_view(
        &self,
        request: &ConsoleViewRequest,
    ) -> Result<ConsoleResponse, TransportError> {
        let sess_arc = self.get_session(&request.console_id).await?;
        let mut sess = sess_arc.lock().await;
        if sess.is_expired(Instant::now()) {
            return Err(TransportError::Timeout);
        }

        sess.send_framebuffer_update_request(true).await?;
        sess.poll_updates(Duration::from_millis(150)).await?;

        let changed = sess
            .last_viewed_hash
            .is_none_or(|prev| prev != sess.frame_hash);
        let expires_in = sess
            .expires_at
            .saturating_duration_since(Instant::now())
            .as_secs();

        if request.status_only || !request.image {
            sess.last_viewed_hash = Some(sess.frame_hash);
            return Ok(ConsoleResponse {
                console_id: request.console_id.clone(),
                width: sess.width,
                height: sess.height,
                scale: 1,
                png_bytes: None,
                changed: Some(changed),
                payload: json!({
                    "console": request.console_id,
                    "width": sess.width,
                    "height": sess.height,
                    "changed": changed,
                    "expires_in": expires_in,
                }),
            });
        }

        let (png_bytes, out_w, out_h, scale) =
            encode_framebuffer_png(&sess.rgb, sess.width, sess.height)?;
        sess.last_viewed_hash = Some(sess.frame_hash);
        let b64 = BASE64_STANDARD.encode(&png_bytes);

        Ok(ConsoleResponse {
            console_id: request.console_id.clone(),
            width: out_w,
            height: out_h,
            scale,
            png_bytes: Some(png_bytes),
            changed: Some(changed),
            payload: json!({
                "console": request.console_id,
                "width": out_w,
                "height": out_h,
                "scale": scale,
                "changed": changed,
                "png_base64": b64,
                "expires_in": expires_in,
            }),
        })
    }

    /// Dispatches ordered keyboard, text, or pointer click events to an active VNC session.
    pub async fn console_input(
        &self,
        request: &ConsoleInputRequest,
    ) -> Result<ConsoleResponse, TransportError> {
        if request.events.is_empty() || request.events.len() > MAX_INPUT_EVENTS {
            return Err(TransportError::InvalidUsage(format!(
                "console_input expects 1 to {MAX_INPUT_EVENTS} events"
            )));
        }

        let sess_arc = self.get_session(&request.console_id).await?;
        let mut sess = sess_arc.lock().await;
        if sess.is_expired(Instant::now()) {
            return Err(TransportError::Timeout);
        }

        for ev in &request.events {
            dispatch_rfb_input_event(&mut sess, ev).await?;
        }
        sess.touch_reuse();

        Ok(ConsoleResponse {
            console_id: request.console_id.clone(),
            width: sess.width,
            height: sess.height,
            scale: 1,
            png_bytes: None,
            changed: None,
            payload: json!({
                "console": request.console_id,
                "dispatched": request.events.len(),
            }),
        })
    }

    /// Waits up to `timeout_secs` (clamped at 60 s) for a framebuffer change.
    pub async fn console_wait(
        &self,
        request: &ConsoleWaitRequest,
    ) -> Result<ConsoleResponse, TransportError> {
        let wait_secs = if request.timeout_secs == 0 {
            DEFAULT_WAIT_SECS
        } else {
            request.timeout_secs.min(MAX_WAIT_SECONDS)
        };
        let sess_arc = self.get_session(&request.console_id).await?;
        let mut sess = sess_arc.lock().await;
        if sess.is_expired(Instant::now()) {
            return Err(TransportError::Timeout);
        }

        let baseline = sess.last_viewed_hash.unwrap_or(sess.frame_hash);
        if baseline != sess.frame_hash {
            return Ok(ConsoleResponse {
                console_id: request.console_id.clone(),
                width: sess.width,
                height: sess.height,
                scale: 1,
                png_bytes: None,
                changed: Some(true),
                payload: json!({
                    "console": request.console_id,
                    "width": sess.width,
                    "height": sess.height,
                    "changed": true,
                }),
            });
        }

        let deadline = Instant::now() + Duration::from_secs(wait_secs);
        let mut changed = false;
        while Instant::now() < deadline {
            sess.send_framebuffer_update_request(true).await?;
            let slice = deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(250));
            if slice.is_zero() {
                break;
            }
            sess.poll_updates(slice).await?;
            if sess.frame_hash != baseline {
                changed = true;
                break;
            }
        }

        Ok(ConsoleResponse {
            console_id: request.console_id.clone(),
            width: sess.width,
            height: sess.height,
            scale: 1,
            png_bytes: None,
            changed: Some(changed),
            payload: json!({
                "console": request.console_id,
                "width": sess.width,
                "height": sess.height,
                "changed": changed,
            }),
        })
    }

    /// Closes an active console session cleanly.
    pub async fn console_close(
        &self,
        request: &ConsoleCloseRequest,
    ) -> Result<ConsoleResponse, TransportError> {
        let removed = {
            let mut guard = self.sessions.lock().await;
            guard.remove(&request.console_id)
        };
        let Some(sess_arc) = removed else {
            return Err(TransportError::Unavailable(format!(
                "console session '{}' not found",
                request.console_id
            )));
        };

        let mut sess = sess_arc.lock().await;
        let width = sess.width;
        let height = sess.height;
        let waker_slot = Arc::clone(&sess.waker_slot);
        let _ = ws_send(&mut sess.ws, &waker_slot, Message::Close(None)).await;

        Ok(ConsoleResponse {
            console_id: request.console_id.clone(),
            width,
            height,
            scale: 1,
            png_bytes: None,
            changed: None,
            payload: json!({
                "console": request.console_id,
                "closed": true,
            }),
        })
    }
}

async fn open_rfb_websocket_session(
    request: &ConsoleOpenRequest,
    origin_dest: &Destination,
    reuse_window: Option<Duration>,
    trust: &TlsTrustOptions,
) -> Result<RfBClientSession, TransportError> {
    let raw_desc: ConsoleOpenDescriptor = serde_json::from_value(request.descriptor.clone())
        .map_err(|e| TransportError::InvalidUsage(format!("invalid console descriptor: {e}")))?;
    let desc = raw_desc
        .validate()
        .map_err(|e| TransportError::InvalidUsage(e.to_string()))?;

    if desc.origin != origin_dest.url() {
        return Err(TransportError::InvalidUsage(
            "console descriptor origin mismatches request origin".to_string(),
        ));
    }

    let merged_pin = match (&request.certificate_sha256, &desc.certificate_sha256) {
        (Some(a), Some(b)) if !a.trim().eq_ignore_ascii_case(b.trim()) => {
            return Err(TransportError::InvalidUsage(
                "conflicting console certificate_sha256 pins".to_string(),
            ));
        }
        (Some(a), _) => Some(a.as_str()),
        (None, Some(b)) => Some(b.as_str()),
        (None, None) => None,
    };
    let expected_pin =
        resolve_pin_for_origin(&origin_dest.url(), merged_pin, &request.pinned_certificates)?;

    let timeout_dur = Duration::from_secs(DEFAULT_HTTPS_TIMEOUT_SECS);
    let mut captured: BTreeMap<String, Zeroizing<String>> = BTreeMap::new();

    // Stage 1: Private login POST (`desc.login`).
    execute_console_stage(
        origin_dest,
        expected_pin.as_deref(),
        &desc.login.path,
        &BTreeMap::new(),
        &desc.login.headers,
        desc.login.form.as_ref(),
        desc.login.json.as_ref(),
        &desc.login.capture,
        &request.secret,
        &mut captured,
        true,
        timeout_dur,
        trust,
    )
    .await?;

    // Stage 2: Private console ticket/port/password creation POST (`desc.connect`).
    execute_console_stage(
        origin_dest,
        expected_pin.as_deref(),
        &desc.connect.path,
        &desc.connect.query,
        &desc.connect.headers,
        desc.connect.form.as_ref(),
        desc.connect.json.as_ref(),
        &desc.connect.capture,
        &request.secret,
        &mut captured,
        false,
        timeout_dur,
        trust,
    )
    .await?;

    // Stage 3: Render WebSocket query, headers, and optional RFB password from captured values.
    let mut rendered_query: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in &desc.socket.query {
        let rendered = render_console_template(v, &request.secret, &captured, false)?;
        rendered_query.insert(k.clone(), rendered.to_string());
    }
    let path_and_query = append_query_to_path(&desc.socket.path, &rendered_query)?;

    let rfb_password = match &desc.socket.password {
        Some(tmpl) => Some(render_console_template(
            tmpl,
            &request.secret,
            &captured,
            false,
        )?),
        None => None,
    };

    let (tls, _) = connect_tls_stream(
        &origin_dest.url(),
        &origin_dest.host,
        origin_dest.port,
        expected_pin,
        vec![b"http/1.1".to_vec()],
        trust,
        timeout_dur,
    )
    .await?;

    let authority = format_ws_authority(&origin_dest.host, origin_dest.port);
    let ws_uri = format!("wss://{authority}{path_and_query}");
    let mut ws_builder = Request::builder().method("GET").uri(&ws_uri);
    {
        let hdrs = ws_builder.headers_mut().ok_or_else(|| {
            TransportError::Unavailable("failed to create WebSocket request headers".to_string())
        })?;
        hdrs.insert(
            HOST,
            HeaderValue::from_str(&authority)
                .map_err(|_| TransportError::InvalidUsage("invalid Host authority".to_string()))?,
        );
        hdrs.insert(
            HeaderName::from_static("origin"),
            HeaderValue::from_str(origin_dest.url().trim_end_matches('/'))
                .map_err(|_| TransportError::InvalidUsage("invalid Origin header".to_string()))?,
        );

        let mut ws_key = [0u8; 16];
        {
            use ssh_key::rand_core::{OsRng, RngCore};
            OsRng.fill_bytes(&mut ws_key);
        }
        let sec_key = BASE64_STANDARD.encode(ws_key);
        hdrs.insert(
            HeaderName::from_static("sec-websocket-key"),
            HeaderValue::from_str(&sec_key).expect("base64 key is valid ASCII"),
        );
        hdrs.insert(
            HeaderName::from_static("sec-websocket-version"),
            HeaderValue::from_static("13"),
        );
        hdrs.insert(
            HeaderName::from_static("sec-websocket-protocol"),
            HeaderValue::from_static("binary"),
        );
        hdrs.insert(
            HeaderName::from_static("connection"),
            HeaderValue::from_static("Upgrade"),
        );
        hdrs.insert(
            HeaderName::from_static("upgrade"),
            HeaderValue::from_static("websocket"),
        );

        for (k, v) in &desc.socket.headers {
            let lower = k.to_ascii_lowercase();
            if lower == "origin" || lower.starts_with("sec-websocket-") || is_reserved_header(k) {
                return Err(TransportError::InvalidUsage(format!(
                    "reserved header '{k}' is forbidden in console descriptor"
                )));
            }
            let name = parse_safe_header_name(k)?;
            let rendered = render_console_template(v, &request.secret, &captured, false)?;
            let hv = parse_safe_header_value(k, &rendered)?;
            hdrs.insert(name, hv);
        }
    }

    let ws_req = ws_builder
        .body(())
        .map_err(|e| TransportError::InvalidUsage(format!("invalid WebSocket request: {e}")))?;

    let waker_slot = Arc::new(Mutex::new(None));
    let mut ws_config = WebSocketConfig::default();
    ws_config.max_message_size = Some(64 * 1024 * 1024);
    ws_config.max_frame_size = Some(16 * 1024 * 1024);

    let (ws, _) = timeout(
        timeout_dur,
        ws_handshake_over_bridge(ws_req, tls, Arc::clone(&waker_slot), ws_config),
    )
    .await
    .map_err(|_| TransportError::Timeout)??;

    let now = Instant::now();
    let expires_at = now + Duration::from_secs(CONSOLE_SECONDS);
    let reuse_until = reuse_window.map(|w| (now + w).min(expires_at));

    let mut session = RfBClientSession {
        ws,
        waker_slot,
        rx_buf: Vec::new(),
        width: 1,
        height: 1,
        rgb: vec![0u8; 3],
        frame_hash: [0u8; 32],
        last_viewed_hash: None,
        expires_at,
        reuse_until,
        reuse_window,
        origin: origin_dest.url(),
        session_key: request.session_key.clone(),
    };

    timeout(
        timeout_dur,
        rfb_handshake(&mut session, rfb_password.as_deref().map(String::as_str)),
    )
    .await
    .map_err(|_| TransportError::Timeout)??;

    Ok(session)
}

#[allow(clippy::too_many_arguments)]
async fn execute_console_stage(
    origin_dest: &Destination,
    expected_pin: Option<&str>,
    path: &str,
    query: &BTreeMap<String, String>,
    raw_headers: &BTreeMap<String, String>,
    form: Option<&BTreeMap<String, String>>,
    json_body: Option<&Value>,
    captures: &BTreeMap<String, String>,
    secret: &SecretMaterial,
    captured: &mut BTreeMap<String, Zeroizing<String>>,
    allow_secrets: bool,
    timeout_dur: Duration,
    trust: &TlsTrustOptions,
) -> Result<(), TransportError> {
    let mut headers = HeaderMap::new();
    for (k, v) in raw_headers {
        let name = parse_safe_header_name(k)?;
        let rendered = render_console_template(v, secret, captured, allow_secrets)?;
        let hv = parse_safe_header_value(k, &rendered)?;
        headers.insert(name, hv);
    }

    let (body, default_ct) = if let Some(json_val) = json_body {
        let rendered = render_console_json(json_val, secret, captured, allow_secrets, 0)?;
        let bytes = Zeroizing::new(
            serde_json::to_vec(&rendered)
                .map_err(|e| TransportError::InvalidUsage(format!("console JSON error: {e}")))?,
        );
        if bytes.len() > HTTPS_BODY_LIMIT {
            return Err(TransportError::TooLarge);
        }
        (bytes, Some("application/json"))
    } else if let Some(form_map) = form {
        let mut ser = form_urlencoded::Serializer::new(String::new());
        for (k, v) in form_map {
            let rendered = render_console_template(v, secret, captured, allow_secrets)?;
            ser.append_pair(k, &rendered);
        }
        let body_str = Zeroizing::new(ser.finish());
        if body_str.len() > HTTPS_BODY_LIMIT {
            return Err(TransportError::TooLarge);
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
        headers.insert(USER_AGENT, HeaderValue::from_static(CONSOLE_USER_AGENT));
    }

    let path_and_query = append_query_to_path(path, query)?;
    let dest = Destination {
        scheme: Scheme::Https,
        host: origin_dest.host.clone(),
        port: origin_dest.port,
        path: path.to_owned(),
    };
    let spec = HttpRequestSpec {
        destination: dest,
        path_and_query,
        method: Method::POST,
        headers,
        body: body.to_vec(),
        expected_pin: expected_pin.map(ToOwned::to_owned),
        timeout_duration: timeout_dur,
        max_response_bytes: MAX_HTTPS_RESPONSE_BYTES,
        discard_body: false,
    };

    let resp = execute_pinned_https(spec, trust).await?;

    let mut parsed_json: Option<Value> = None;
    for (cap_name, target) in captures {
        let value = if let Some(hdr_name) = target.strip_prefix("header:") {
            let key = hdr_name.trim().to_ascii_lowercase();
            resp.headers
                .get(&key)
                .cloned()
                .ok_or(TransportError::AuthFailed)?
        } else if let Some(cookie_name) = target.strip_prefix("cookie:") {
            extract_console_cookie(&resp.set_cookies, cookie_name.trim())
                .ok_or(TransportError::AuthFailed)?
        } else {
            let ptr = target.strip_prefix("json:").unwrap_or(target);
            let doc = if let Some(ref v) = parsed_json {
                v
            } else {
                let val = parse_strict_json_bytes(&resp.body, RESULT_MAX_DEPTH)
                    .map_err(|_| TransportError::AuthFailed)?;
                parsed_json = Some(val);
                parsed_json.as_ref().expect("just inserted")
            };
            let selected = if ptr.is_empty() {
                Some(doc)
            } else {
                doc.pointer(ptr)
            }
            .ok_or(TransportError::AuthFailed)?;
            match selected {
                Value::String(s) => s.clone(),
                Value::Number(n) => {
                    let Some(u) = n.as_u64() else {
                        return Err(TransportError::AuthFailed);
                    };
                    if u > 65535 {
                        return Err(TransportError::AuthFailed);
                    }
                    u.to_string()
                }
                _ => return Err(TransportError::AuthFailed),
            }
        };

        if value.is_empty()
            || value.len() > 2048
            || !value.bytes().all(|b| (0x20..=0x7e).contains(&b))
        {
            return Err(TransportError::AuthFailed);
        }
        captured.insert(cap_name.clone(), Zeroizing::new(value));
    }
    Ok(())
}

fn extract_console_cookie(set_cookies: &[String], target_name: &str) -> Option<String> {
    let mut matched = None;
    for header in set_cookies {
        let pair = header.split(';').next()?.trim();
        let (name, val) = pair.split_once('=')?;
        if name.trim() == target_name {
            let v = val.trim();
            if !v.is_empty() {
                matched = Some(v.to_owned());
            }
        }
    }
    matched
}

fn render_console_template(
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
        let resolved = if let Some(cap_key) = token.strip_prefix("session.") {
            captured.get(cap_key).cloned().ok_or_else(|| {
                TransportError::InvalidUsage(format!(
                    "captured console value '{cap_key}' is unavailable"
                ))
            })?
        } else if allow_secrets {
            resolve_secret_token(token, secret)?
        } else {
            return Err(TransportError::InvalidUsage(format!(
                "placeholder '{{{{{token}}}}}' is not permitted in this console stage"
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

fn render_console_json(
    value: &Value,
    secret: &SecretMaterial,
    captured: &BTreeMap<String, Zeroizing<String>>,
    allow_secrets: bool,
    depth: usize,
) -> Result<Value, TransportError> {
    if depth > 16 {
        return Err(TransportError::InvalidUsage(
            "console JSON template exceeds depth limit".to_string(),
        ));
    }
    match value {
        Value::String(s) => Ok(Value::String(
            render_console_template(s, secret, captured, allow_secrets)?.to_string(),
        )),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(render_console_json(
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
                out.insert(
                    k.clone(),
                    render_console_json(v, secret, captured, allow_secrets, depth + 1)?,
                );
            }
            Ok(Value::Object(out))
        }
        other => Ok(other.clone()),
    }
}

fn format_ws_authority(host: &str, port: u16) -> String {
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

async fn rfb_handshake(
    session: &mut RfBClientSession,
    rfb_password: Option<&str>,
) -> Result<(), TransportError> {
    let ver = session.read_exact_rfb(12).await?;
    if !ver.starts_with(b"RFB ") || !ver.ends_with(b"\n") {
        return Err(TransportError::Unavailable(
            "invalid RFB protocol banner from VNC endpoint".to_string(),
        ));
    }

    let is_rfb33 = &ver == b"RFB 003.003\n";
    let reply_ver: &[u8; 12] = if is_rfb33 {
        b"RFB 003.003\n"
    } else if &ver == b"RFB 003.007\n" {
        b"RFB 003.007\n"
    } else {
        b"RFB 003.008\n"
    };
    session.write_rfb(reply_ver).await?;

    let password_non_empty = rfb_password.filter(|p| !p.is_empty());

    if is_rfb33 {
        let sec_type_bytes = session.read_exact_rfb(4).await?;
        let sec_type = u32::from_be_bytes([
            sec_type_bytes[0],
            sec_type_bytes[1],
            sec_type_bytes[2],
            sec_type_bytes[3],
        ]);
        match sec_type {
            0 => return Err(read_rfb_failure_reason(session).await),
            1 => {}
            2 => perform_vnc_auth(session, password_non_empty).await?,
            _other => {
                return Err(TransportError::AuthFailed);
            }
        }
    } else {
        let n_types = session.read_exact_rfb(1).await?[0] as usize;
        if n_types == 0 {
            return Err(read_rfb_failure_reason(session).await);
        }
        let types = session.read_exact_rfb(n_types).await?;
        if let Some(pw) = password_non_empty {
            if !types.contains(&2) {
                return Err(TransportError::AuthFailed);
            }
            session.write_rfb(&[2]).await?;
            perform_vnc_auth(session, Some(pw)).await?;
        } else if types.contains(&1) {
            session.write_rfb(&[1]).await?;
            if reply_ver == b"RFB 003.008\n" {
                let result = session.read_exact_rfb(4).await?;
                if u32::from_be_bytes([result[0], result[1], result[2], result[3]]) != 0 {
                    return Err(TransportError::AuthFailed);
                }
            }
        } else {
            return Err(TransportError::AuthFailed);
        }
    }

    // ClientInit: shared = 1
    session.write_rfb(&[1]).await?;

    // ServerInit: width(2), height(2), pixel_format(16), name_len(4)
    let init = session.read_exact_rfb(24).await?;
    let width = u16::from_be_bytes([init[0], init[1]]);
    let height = u16::from_be_bytes([init[2], init[3]]);
    let name_len = u32::from_be_bytes([init[20], init[21], init[22], init[23]]) as usize;
    if name_len > 4096 {
        return Err(TransportError::TooLarge);
    }
    let _ = session.read_exact_rfb(name_len).await?;
    session.resize_framebuffer(width, height)?;

    // SetPixelFormat: 32bpp, depth 24, little-endian, true-colour, RGBX
    let mut spf = [0u8; 20];
    spf[0] = 0; // msg-type = SetPixelFormat
    spf[4] = 32; // bits-per-pixel
    spf[5] = 24; // depth
    spf[6] = 0; // big-endian-flag = 0
    spf[7] = 1; // true-colour-flag = 1
    spf[8..10].copy_from_slice(&255u16.to_be_bytes());
    spf[10..12].copy_from_slice(&255u16.to_be_bytes());
    spf[12..14].copy_from_slice(&255u16.to_be_bytes());
    spf[14] = 0; // red-shift
    spf[15] = 8; // green-shift
    spf[16] = 16; // blue-shift
    session.write_rfb(&spf).await?;

    // SetEncodings: Raw (0), DesktopSize (-223)
    let mut enc = [0u8; 12];
    enc[0] = 2; // SetEncodings
    enc[2..4].copy_from_slice(&2u16.to_be_bytes());
    enc[4..8].copy_from_slice(&RFB_ENCODING_RAW.to_be_bytes());
    enc[8..12].copy_from_slice(&RFB_ENCODING_DESKTOP_SIZE.to_be_bytes());
    session.write_rfb(&enc).await?;

    // Request initial non-incremental frame
    session.send_framebuffer_update_request(false).await?;
    session.poll_updates(Duration::from_secs(2)).await?;
    Ok(())
}

async fn perform_vnc_auth(
    session: &mut RfBClientSession,
    password: Option<&str>,
) -> Result<(), TransportError> {
    let Some(pw) = password.filter(|p| !p.is_empty()) else {
        return Err(TransportError::AuthFailed);
    };
    let ch_vec = session.read_exact_rfb(16).await?;
    let challenge: [u8; 16] = ch_vec
        .try_into()
        .map_err(|_| TransportError::Unavailable("invalid VNC challenge length".to_string()))?;
    let response = vnc_des_encrypt(pw, &challenge);
    session.write_rfb(&response).await?;

    let status = session.read_exact_rfb(4).await?;
    let code = u32::from_be_bytes([status[0], status[1], status[2], status[3]]);
    if code != 0 {
        return Err(TransportError::AuthFailed);
    }
    Ok(())
}

async fn read_rfb_failure_reason(session: &mut RfBClientSession) -> TransportError {
    if let Ok(len_bytes) = session.read_exact_rfb(4).await {
        let len = u32::from_be_bytes([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]])
            .min(1024) as usize;
        let _ = session.read_exact_rfb(len).await;
    }
    TransportError::AuthFailed
}

fn is_shifted_us_char(ch: char) -> bool {
    ch.is_ascii_uppercase()
        || matches!(
            ch,
            '~' | '!'
                | '@'
                | '#'
                | '$'
                | '%'
                | '^'
                | '&'
                | '*'
                | '('
                | ')'
                | '_'
                | '+'
                | '{'
                | '}'
                | '|'
                | ':'
                | '"'
                | '<'
                | '>'
                | '?'
        )
}

async fn dispatch_rfb_input_event(
    session: &mut RfBClientSession,
    ev: &Value,
) -> Result<(), TransportError> {
    let parsed: ConsoleInputEvent = serde_json::from_value(ev.clone())
        .map_err(|e| TransportError::InvalidUsage(format!("invalid console input event: {e}")))?;
    parsed
        .validate()
        .map_err(|e| TransportError::InvalidUsage(e.to_string()))?;

    match parsed {
        ConsoleInputEvent::Text { text } => {
            for ch in text.chars() {
                let keysym = char_to_keysym(ch).ok_or_else(|| {
                    TransportError::InvalidUsage(format!("unsupported text console char '{ch}'"))
                })?;
                let needs_shift = is_shifted_us_char(ch);
                if needs_shift {
                    session.send_key_event(true, 0xffe1).await?;
                }
                session.send_key_event(true, keysym).await?;
                session.send_key_event(false, keysym).await?;
                if needs_shift {
                    session.send_key_event(false, 0xffe1).await?;
                }
            }
            Ok(())
        }
        ConsoleInputEvent::Key { key } => {
            let (mod_syms, base) = parse_console_key_combo(&key)?;
            if mod_syms.is_empty() {
                let keysym = named_or_char_keysym(&base)?;
                let needs_shift =
                    base.len() == 1 && base.chars().next().is_some_and(is_shifted_us_char);
                if needs_shift {
                    session.send_key_event(true, 0xffe1).await?;
                }
                session.send_key_event(true, keysym).await?;
                session.send_key_event(false, keysym).await?;
                if needs_shift {
                    session.send_key_event(false, 0xffe1).await?;
                }
            } else {
                // Match Linux console_transport.py:_key_press: Ctrl+<UPPER> without Shift maps to lowercase.
                let effective_base = if mod_syms.contains(&0xffe3)
                    && !mod_syms.contains(&0xffe1)
                    && base.len() == 1
                    && base.as_bytes()[0].is_ascii_uppercase()
                {
                    base.to_ascii_lowercase()
                } else {
                    base
                };
                let keysym = named_or_char_keysym(&effective_base)?;
                for &ms in &mod_syms {
                    session.send_key_event(true, ms).await?;
                }
                session.send_key_event(true, keysym).await?;
                session.send_key_event(false, keysym).await?;
                for &ms in mod_syms.iter().rev() {
                    session.send_key_event(false, ms).await?;
                }
            }
            Ok(())
        }
        ConsoleInputEvent::Click { x, y } => {
            session.send_pointer_event(1, x, y).await?;
            session.send_pointer_event(0, x, y).await
        }
    }
}

fn parse_console_key_combo(spec: &str) -> Result<(Vec<u32>, String), TransportError> {
    if spec.len() == 1 || !spec.contains('+') {
        return Ok((Vec::new(), spec.to_owned()));
    }
    let parts: Vec<&str> = if let Some(prefix) = spec.strip_suffix("++") {
        let mut v: Vec<&str> = prefix.split('+').collect();
        v.push("+");
        v
    } else {
        spec.split('+').collect()
    };
    if parts.len() < 2 {
        return Err(TransportError::InvalidUsage(
            "Unsupported key specification.".to_string(),
        ));
    }
    let mut mod_syms = Vec::with_capacity(parts.len() - 1);
    for &part in &parts[..parts.len() - 1] {
        let code = match part.to_ascii_lowercase().as_str() {
            "ctrl" | "control" => 0xffe3,
            "alt" => 0xffe9,
            "shift" => 0xffe1,
            "super" | "meta" => 0xffeb,
            _ => {
                return Err(TransportError::InvalidUsage(
                    "Unsupported key modifier.".to_string(),
                ));
            }
        };
        mod_syms.push(code);
    }
    Ok((mod_syms, parts[parts.len() - 1].to_owned()))
}

fn char_to_keysym(ch: char) -> Option<u32> {
    match ch {
        '\n' | '\r' => Some(0xff0d),
        '\t' => Some(0xff09),
        c if (' '..='~').contains(&c) => Some(c as u32),
        _ => None,
    }
}

fn named_or_char_keysym(raw: &str) -> Result<u32, TransportError> {
    if let Some(hex_val) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        return u32::from_str_radix(hex_val, 16)
            .map_err(|_| TransportError::InvalidUsage(format!("invalid hex keysym '{raw}'")));
    }
    let mut chars = raw.chars();
    if let (Some(ch), None) = (chars.next(), chars.next()) {
        if let Some(ks) = char_to_keysym(ch) {
            return Ok(ks);
        }
    }
    let lower = raw.trim().to_ascii_lowercase();
    let sym = match lower.as_str() {
        "backspace" => 0xff08,
        "tab" => 0xff09,
        "return" | "enter" => 0xff0d,
        "escape" | "esc" => 0xff1b,
        "delete" | "del" => 0xffff,
        "home" => 0xff50,
        "left" => 0xff51,
        "up" => 0xff52,
        "right" => 0xff53,
        "down" => 0xff54,
        "pageup" | "page_up" => 0xff55,
        "pagedown" | "page_down" => 0xff56,
        "end" => 0xff57,
        "insert" => 0xff63,
        "space" => 0x0020,
        "f1" => 0xffbe,
        "f2" => 0xffbf,
        "f3" => 0xffc0,
        "f4" => 0xffc1,
        "f5" => 0xffc2,
        "f6" => 0xffc3,
        "f7" => 0xffc4,
        "f8" => 0xffc5,
        "f9" => 0xffc6,
        "f10" => 0xffc7,
        "f11" => 0xffc8,
        "f12" => 0xffc9,
        "shift" | "shift_l" => 0xffe1,
        "shift_r" => 0xffe2,
        "ctrl" | "control" | "control_l" => 0xffe3,
        "control_r" => 0xffe4,
        "alt" | "alt_l" => 0xffe9,
        "alt_r" => 0xffea,
        "super" | "super_l" | "meta" => 0xffeb,
        other => {
            return Err(TransportError::InvalidUsage(format!(
                "unknown console key name '{other}'"
            )));
        }
    };
    Ok(sym)
}
