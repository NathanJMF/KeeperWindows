//! Async Tokio loopback SOCKS5 relay (`127.0.0.1:0`) with mandatory RFC 1929
//! username/password authentication, constant-time token comparison, exact
//! `host:port` + pre-resolved `approved_addresses` allowlisting, cumulative
//! `16 MiB` byte cap, max `8` concurrent tunnels, and `18s` per-tunnel timeout.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};
use zeroize::Zeroizing;

use crate::{Result, SandboxError};

/// SOCKS protocol version 5.
pub const SOCKS5_VERSION: u8 = 0x05;

/// SOCKS5 authentication method: RFC 1929 username/password (`0x02`).
pub const SOCKS5_AUTH_USER_PASS: u8 = 0x02;

/// SOCKS5 authentication reply: no acceptable methods (`0xFF`).
pub const SOCKS5_AUTH_NO_ACCEPTABLE: u8 = 0xFF;

/// RFC 1929 username/password subnegotiation version (`0x01`).
pub const RFC1929_VERSION: u8 = 0x01;

/// SOCKS5 command: `CONNECT` (`0x01`).
pub const SOCKS5_CMD_CONNECT: u8 = 0x01;

/// SOCKS5 address types.
pub const SOCKS5_ATYP_IPV4: u8 = 0x01;
pub const SOCKS5_ATYP_DOMAIN: u8 = 0x03;
pub const SOCKS5_ATYP_IPV6: u8 = 0x04;

/// Maximum concurrent active tunnels per SOCKS5 relay (`_TUNNELS = 8`).
pub const MAX_SOCKS5_CONCURRENT_TUNNELS: usize = 8;

/// Maximum cumulative bytes relayed across all tunnels (`_BYTES = 16 MiB`).
pub const MAX_SOCKS5_TOTAL_BYTES: usize = 16 * 1024 * 1024;

/// Maximum per-tunnel forwarding lifetime (`18s`, matching `command_network.py`).
pub const SOCKS5_TUNNEL_TIMEOUT: Duration = Duration::from_secs(18);

/// Handshake and upstream connect timeout (`2s`).
pub const SOCKS5_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);

/// Per-job RFC 1929 credentials used between sandboxed client and loopback SOCKS5 relay.
#[derive(Clone)]
pub struct Socks5AuthCredentials {
    /// Non-empty ASCII username (`1..=255` bytes).
    pub username: String,
    /// High-entropy per-job password token inside a zeroizing buffer (`1..=255` bytes).
    pub password: Zeroizing<String>,
}

impl std::fmt::Debug for Socks5AuthCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Socks5AuthCredentials")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

impl Socks5AuthCredentials {
    /// Generates fresh random per-job credentials (128-bit user + 256-bit password token).
    pub fn generate() -> Self {
        let mut user_bytes = [0u8; 16];
        let mut pass_bytes = [0u8; 32];
        OsRng.fill_bytes(&mut user_bytes);
        OsRng.fill_bytes(&mut pass_bytes);
        Self {
            username: format!("kpr-{}", hex::encode(user_bytes)),
            password: Zeroizing::new(hex::encode(pass_bytes)),
        }
    }

    /// Validates credential byte lengths for RFC 1929 framing (`1..=255` bytes).
    pub fn validate(&self) -> Result<()> {
        if self.username.is_empty() || self.username.len() > 255 {
            return Err(SandboxError::Proxy(
                "SOCKS5 username must be 1..=255 bytes".into(),
            ));
        }
        if self.password.is_empty() || self.password.len() > 255 {
            return Err(SandboxError::Proxy(
                "SOCKS5 password must be 1..=255 bytes".into(),
            ));
        }
        Ok(())
    }

    /// Formats `socks5h://<username>:<password>@127.0.0.1:<port>` inside a `Zeroizing<String>`.
    pub fn socks5h_proxy_uri(&self, port: u16) -> Zeroizing<String> {
        Zeroizing::new(format!(
            "socks5h://{}:{}@127.0.0.1:{port}",
            self.username,
            self.password.as_str()
        ))
    }
}

/// Configuration for [`Socks5Relay`].
#[derive(Debug, Clone)]
pub struct Socks5RelayConfig {
    /// Approved destination host (normalized lowercase hostname or IP literal).
    pub approved_host: String,
    /// Approved destination TCP port (`1..=65535`).
    pub approved_port: u16,
    /// Pre-resolved allowlist of IP addresses the relay is permitted to dial upstream.
    pub approved_addresses: Vec<IpAddr>,
    /// Per-job RFC 1929 username/password credentials.
    pub credentials: Socks5AuthCredentials,
    /// Maximum cumulative relayed bytes (`<= 16 MiB`).
    pub max_total_bytes: usize,
    /// Maximum concurrent tunnels (`<= 8`).
    pub max_concurrent_tunnels: usize,
    /// Per-tunnel duration limit (`<= 18s`).
    pub tunnel_timeout: Duration,
    /// Whether the relay immediately accepts tunnels (`true`) or waits for `activate()` (`false`).
    pub active_on_start: bool,
}

impl Socks5RelayConfig {
    /// Builds a standard configuration enforcing Linux/Windows sandbox parity limits.
    pub fn new(
        approved_host: impl Into<String>,
        approved_port: u16,
        approved_addresses: Vec<IpAddr>,
    ) -> Self {
        Self {
            approved_host: approved_host.into(),
            approved_port,
            approved_addresses,
            credentials: Socks5AuthCredentials::generate(),
            max_total_bytes: MAX_SOCKS5_TOTAL_BYTES,
            max_concurrent_tunnels: MAX_SOCKS5_CONCURRENT_TUNNELS,
            tunnel_timeout: SOCKS5_TUNNEL_TIMEOUT,
            active_on_start: true,
        }
    }

    /// Validates all relay bounds and normalizes `approved_host`.
    pub fn validate(&self) -> Result<String> {
        self.credentials.validate()?;
        if self.approved_port == 0 {
            return Err(SandboxError::Proxy("approved_port must be non-zero".into()));
        }
        if self.approved_addresses.is_empty() {
            return Err(SandboxError::Proxy(
                "approved_addresses allowlist must not be empty".into(),
            ));
        }
        if self.max_total_bytes == 0 || self.max_total_bytes > MAX_SOCKS5_TOTAL_BYTES {
            return Err(SandboxError::Proxy(format!(
                "max_total_bytes must be within 1..={MAX_SOCKS5_TOTAL_BYTES}"
            )));
        }
        if self.max_concurrent_tunnels == 0
            || self.max_concurrent_tunnels > MAX_SOCKS5_CONCURRENT_TUNNELS
        {
            return Err(SandboxError::Proxy(format!(
                "max_concurrent_tunnels must be within 1..={MAX_SOCKS5_CONCURRENT_TUNNELS}"
            )));
        }
        if self.tunnel_timeout.is_zero() || self.tunnel_timeout > SOCKS5_TUNNEL_TIMEOUT {
            return Err(SandboxError::Proxy(
                "tunnel_timeout must be non-zero and at most 18s".into(),
            ));
        }

        let normalized_host = normalize_host_for_socks5(&self.approved_host)?;
        if let Ok(ip) = normalized_host.parse::<IpAddr>() {
            if !self.approved_addresses.contains(&ip)
                || self.approved_addresses.iter().any(|a| *a != ip)
            {
                return Err(SandboxError::Proxy(
                    "IP-literal approved_host must match approved_addresses exactly".into(),
                ));
            }
        }
        Ok(normalized_host)
    }
}

/// Normalizes a hostname or IP literal (including bracketed IPv6) consistently with SOCKS5 matching.
pub fn normalize_host_for_socks5(raw_host: &str) -> Result<String> {
    let trimmed = raw_host.trim();
    if trimmed.is_empty() || trimmed.len() > 255 || !trimmed.is_ascii() {
        return Err(SandboxError::Proxy("invalid SOCKS5 target host".into()));
    }
    if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(SandboxError::Proxy(
            "SOCKS5 target host contains whitespace or control bytes".into(),
        ));
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Pre-resolves `host` into a deduplicated IP allowlist (without wildcard/empty fallback).
pub async fn resolve_approved_addresses(host: &str) -> Result<Vec<IpAddr>> {
    let normalized = normalize_host_for_socks5(host)?;
    if let Ok(ip) = normalized.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    let resolved = tokio::time::timeout(
        SOCKS5_HANDSHAKE_TIMEOUT,
        tokio::net::lookup_host((normalized.as_str(), 0)),
    )
    .await
    .map_err(|_| SandboxError::Proxy("timed out resolving approved destination".into()))?
    .map_err(|_| SandboxError::Proxy("could not resolve approved destination".into()))?;

    let mut addrs = Vec::new();
    for sock in resolved {
        let ip = sock.ip();
        if !addrs.contains(&ip) {
            addrs.push(ip);
        }
    }
    if addrs.is_empty() {
        return Err(SandboxError::Proxy(
            "approved destination resolved to zero IP addresses".into(),
        ));
    }
    Ok(addrs)
}

/// Constant-time credential verification using `subtle::ConstantTimeEq` over SHA-256 digests
/// and byte lengths, preventing timing side channels on length or prefix.
pub fn constant_time_verify_credentials(
    submitted_user: &[u8],
    submitted_pass: &[u8],
    expected_user: &[u8],
    expected_pass: &[u8],
) -> bool {
    let user_digest_ok = Sha256::digest(submitted_user).ct_eq(&Sha256::digest(expected_user));
    let pass_digest_ok = Sha256::digest(submitted_pass).ct_eq(&Sha256::digest(expected_pass));
    let user_len_ok = (submitted_user.len() as u64).ct_eq(&(expected_user.len() as u64));
    let pass_len_ok = (submitted_pass.len() as u64).ct_eq(&(expected_pass.len() as u64));

    let combined = user_digest_ok & pass_digest_ok & user_len_ok & pass_len_ok;
    bool::from(combined)
}

struct RelayShared {
    approved_host: String,
    approved_port: u16,
    approved_addresses: Vec<IpAddr>,
    credentials: Socks5AuthCredentials,
    active: AtomicBool,
    transferred: AtomicBool,
    bytes_left: AtomicUsize,
    max_total_bytes: usize,
    tunnel_timeout: Duration,
    semaphore: Arc<Semaphore>,
}

impl RelayShared {
    fn bytes_remaining(&self) -> usize {
        self.bytes_left.load(Ordering::SeqCst)
    }

    /// Atomically reserves up to `requested` bytes from the global `16 MiB` relay budget.
    /// Returns `0` when the cumulative budget is already exhausted.
    fn reserve_bytes(&self, requested: usize) -> usize {
        let mut current = self.bytes_left.load(Ordering::SeqCst);
        loop {
            if current == 0 {
                return 0;
            }
            let granted = requested.min(current);
            let next = current - granted;
            match self.bytes_left.compare_exchange_weak(
                current,
                next,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return granted,
                Err(observed) => current = observed,
            }
        }
    }
}

/// Live async Tokio loopback SOCKS5 relay listening on `127.0.0.1:<ephemeral>`.
pub struct Socks5Relay {
    listen_addr: SocketAddr,
    shared: Arc<RelayShared>,
    shutdown_tx: watch::Sender<bool>,
    accept_task: Option<tokio::task::JoinHandle<()>>,
}

impl Socks5Relay {
    /// Binds on `127.0.0.1:0` and starts serving authenticated SOCKS5 `CONNECT` tunnels.
    pub async fn bind(config: Socks5RelayConfig) -> Result<Self> {
        let approved_host = config.validate()?;
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
        let listen_addr = listener.local_addr()?;

        let shared = Arc::new(RelayShared {
            approved_host,
            approved_port: config.approved_port,
            approved_addresses: config.approved_addresses,
            credentials: config.credentials,
            active: AtomicBool::new(config.active_on_start),
            transferred: AtomicBool::new(false),
            bytes_left: AtomicUsize::new(config.max_total_bytes),
            max_total_bytes: config.max_total_bytes,
            tunnel_timeout: config.tunnel_timeout,
            semaphore: Arc::new(Semaphore::new(config.max_concurrent_tunnels)),
        });

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let shared_bg = Arc::clone(&shared);
        let accept_task = tokio::spawn(async move {
            run_accept_loop(listener, shared_bg, shutdown_rx).await;
        });

        Ok(Self {
            listen_addr,
            shared,
            shutdown_tx,
            accept_task: Some(accept_task),
        })
    }

    /// Returns the bound loopback `SocketAddr` (`127.0.0.1:<port>`).
    pub fn listen_addr(&self) -> SocketAddr {
        self.listen_addr
    }

    /// Returns the bound loopback TCP port (`1..=65535`).
    pub fn port(&self) -> u16 {
        self.listen_addr.port()
    }

    /// Returns the per-job RFC 1929 credentials required by this relay.
    pub fn credentials(&self) -> &Socks5AuthCredentials {
        &self.shared.credentials
    }

    /// Returns `socks5h://<user>:<pass>@127.0.0.1:<port>` inside a `Zeroizing<String>`.
    pub fn socks5h_proxy_uri(&self) -> Zeroizing<String> {
        self.shared.credentials.socks5h_proxy_uri(self.port())
    }

    /// Enables tunnel forwarding once command startup verification succeeds.
    pub fn activate(&self) {
        self.shared.active.store(true, Ordering::SeqCst);
    }

    /// Returns `true` if at least one byte was forwarded through any tunnel.
    pub fn has_transferred(&self) -> bool {
        self.shared.transferred.load(Ordering::SeqCst)
    }

    /// Returns cumulative bytes relayed across all tunnels so far.
    pub fn bytes_relayed(&self) -> usize {
        self.shared
            .max_total_bytes
            .saturating_sub(self.shared.bytes_remaining())
    }

    /// Signals the accept loop and active tunnels to shut down cleanly.
    pub async fn shutdown(mut self) {
        self.shared.active.store(false, Ordering::SeqCst);
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.accept_task.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for Socks5Relay {
    fn drop(&mut self) {
        self.shared.active.store(false, Ordering::SeqCst);
        let _ = self.shutdown_tx.send(true);
        if let Some(handle) = self.accept_task.take() {
            handle.abort();
        }
    }
}

async fn run_accept_loop(
    listener: TcpListener,
    shared: Arc<RelayShared>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let Ok((client, _peer)) = accepted else {
                    break;
                };
                if !shared.active.load(Ordering::SeqCst) {
                    drop(client);
                    continue;
                }
                let Ok(permit) = Arc::clone(&shared.semaphore).try_acquire_owned() else {
                    // Concurrent tunnel cap (8) reached: drop immediately without spawning.
                    drop(client);
                    continue;
                };
                let shared_conn = Arc::clone(&shared);
                let conn_shutdown = shutdown_rx.clone();
                tokio::spawn(async move {
                    handle_socks5_client(client, shared_conn, permit, conn_shutdown).await;
                });
            }
        }
    }
}

async fn handle_socks5_client(
    mut client: TcpStream,
    shared: Arc<RelayShared>,
    _permit: OwnedSemaphorePermit,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let handshake = tokio::time::timeout(
        SOCKS5_HANDSHAKE_TIMEOUT,
        perform_server_handshake(&mut client, &shared),
    )
    .await;

    let Ok(Ok(mut remote)) = handshake else {
        let _ = client.shutdown().await;
        return;
    };

    let tunnel_fut = forward_bidirectional(&mut client, &mut remote, &shared);
    tokio::select! {
        _ = tokio::time::timeout(shared.tunnel_timeout, tunnel_fut) => {}
        _ = wait_for_shutdown(&mut shutdown_rx) => {}
    }

    let _ = client.shutdown().await;
    let _ = remote.shutdown().await;
}

async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

async fn perform_server_handshake(
    client: &mut TcpStream,
    shared: &RelayShared,
) -> Result<TcpStream> {
    // 1. Greeting: [VER=5, NMETHODS, METHODS...]
    let mut header = [0u8; 2];
    client.read_exact(&mut header).await?;
    let ver = header[0];
    let nmethods = header[1] as usize;
    if ver != SOCKS5_VERSION || nmethods == 0 || nmethods > 16 {
        let _ = client
            .write_all(&[SOCKS5_VERSION, SOCKS5_AUTH_NO_ACCEPTABLE])
            .await;
        return Err(SandboxError::Proxy("unsupported SOCKS5 greeting".into()));
    }
    let mut methods = vec![0u8; nmethods];
    client.read_exact(&mut methods).await?;
    if !methods.contains(&SOCKS5_AUTH_USER_PASS) {
        // Strictly reject NO AUTH (0x00) or anything other than RFC 1929 (0x02).
        let _ = client
            .write_all(&[SOCKS5_VERSION, SOCKS5_AUTH_NO_ACCEPTABLE])
            .await;
        return Err(SandboxError::Proxy(
            "client did not offer RFC 1929 username/password auth".into(),
        ));
    }
    client
        .write_all(&[SOCKS5_VERSION, SOCKS5_AUTH_USER_PASS])
        .await?;

    // 2. RFC 1929 authentication: [0x01, ULEN, UNAME, PLEN, PASSWD]
    let mut auth_hdr = [0u8; 2];
    client.read_exact(&mut auth_hdr).await?;
    if auth_hdr[0] != RFC1929_VERSION || auth_hdr[1] == 0 {
        let _ = client.write_all(&[RFC1929_VERSION, 0x01]).await;
        return Err(SandboxError::Proxy("invalid RFC 1929 auth header".into()));
    }
    let mut user = vec![0u8; auth_hdr[1] as usize];
    client.read_exact(&mut user).await?;

    let mut plen = [0u8; 1];
    client.read_exact(&mut plen).await?;
    if plen[0] == 0 {
        let _ = client.write_all(&[RFC1929_VERSION, 0x01]).await;
        return Err(SandboxError::Proxy("empty RFC 1929 password".into()));
    }
    let mut pass = Zeroizing::new(vec![0u8; plen[0] as usize]);
    client.read_exact(&mut pass).await?;

    let authed = constant_time_verify_credentials(
        &user,
        &pass,
        shared.credentials.username.as_bytes(),
        shared.credentials.password.as_bytes(),
    );
    if !authed {
        let _ = client.write_all(&[RFC1929_VERSION, 0x01]).await;
        return Err(SandboxError::Proxy("SOCKS5 authentication rejected".into()));
    }
    client.write_all(&[RFC1929_VERSION, 0x00]).await?;

    // 3. CONNECT request: [VER=5, CMD=1, RSV=0, ATYP, DST.ADDR, DST.PORT]
    let mut req_hdr = [0u8; 4];
    client.read_exact(&mut req_hdr).await?;
    if req_hdr[0] != SOCKS5_VERSION || req_hdr[2] != 0x00 {
        let _ = send_socks5_reply(client, 0x01).await;
        return Err(SandboxError::Proxy(
            "malformed SOCKS5 CONNECT header".into(),
        ));
    }
    if req_hdr[1] != SOCKS5_CMD_CONNECT {
        let _ = send_socks5_reply(client, 0x07).await; // Command not supported
        return Err(SandboxError::Proxy("unsupported SOCKS5 command".into()));
    }

    let target_host = match req_hdr[3] {
        SOCKS5_ATYP_IPV4 => {
            let mut octets = [0u8; 4];
            client.read_exact(&mut octets).await?;
            IpAddr::V4(Ipv4Addr::from(octets)).to_string()
        }
        SOCKS5_ATYP_IPV6 => {
            let mut octets = [0u8; 16];
            client.read_exact(&mut octets).await?;
            IpAddr::V6(std::net::Ipv6Addr::from(octets)).to_string()
        }
        SOCKS5_ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            if len[0] == 0 {
                let _ = send_socks5_reply(client, 0x01).await;
                return Err(SandboxError::Proxy("empty domain in SOCKS5 CONNECT".into()));
            }
            let mut domain = vec![0u8; len[0] as usize];
            client.read_exact(&mut domain).await?;
            let host_str = std::str::from_utf8(&domain)
                .map_err(|_| SandboxError::Proxy("non-UTF-8 SOCKS5 domain".into()))?;
            normalize_host_for_socks5(host_str)?
        }
        _ => {
            let _ = send_socks5_reply(client, 0x08).await; // Address type not supported
            return Err(SandboxError::Proxy("unsupported SOCKS5 ATYP".into()));
        }
    };

    let mut port_bytes = [0u8; 2];
    client.read_exact(&mut port_bytes).await?;
    let target_port = u16::from_be_bytes(port_bytes);

    if target_host != shared.approved_host || target_port != shared.approved_port {
        let _ = send_socks5_reply(client, 0x02).await; // Connection not allowed by ruleset
        return Err(SandboxError::Proxy(
            "SOCKS5 destination rejected by approved origin allowlist".into(),
        ));
    }

    // Dial ONLY pre-resolved `approved_addresses` (never DNS).
    let mut remote_opt = None;
    for &addr in &shared.approved_addresses {
        let dest = SocketAddr::new(addr, shared.approved_port);
        if let Ok(Ok(stream)) =
            tokio::time::timeout(Duration::from_secs(1), TcpStream::connect(dest)).await
        {
            remote_opt = Some(stream);
            break;
        }
    }

    let Some(remote) = remote_opt else {
        let _ = send_socks5_reply(client, 0x05).await; // Connection refused
        return Err(SandboxError::Proxy(
            "failed connecting to approved upstream address".into(),
        ));
    };

    send_socks5_reply(client, 0x00).await?;
    Ok(remote)
}

async fn send_socks5_reply(client: &mut TcpStream, rep: u8) -> Result<()> {
    let reply = [
        SOCKS5_VERSION,
        rep,
        0x00,
        SOCKS5_ATYP_IPV4,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    client.write_all(&reply).await?;
    client.flush().await?;
    Ok(())
}

async fn forward_bidirectional(
    client: &mut TcpStream,
    remote: &mut TcpStream,
    shared: &RelayShared,
) -> Result<()> {
    let (mut c_read, mut c_write) = client.split();
    let (mut r_read, mut r_write) = remote.split();

    let c2r = copy_with_budget(&mut c_read, &mut r_write, shared);
    let r2c = copy_with_budget(&mut r_read, &mut c_write, shared);

    tokio::try_join!(c2r, r2c)?;
    Ok(())
}

async fn copy_with_budget<R, W>(reader: &mut R, writer: &mut W, shared: &RelayShared) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        if shared.bytes_remaining() == 0 {
            return Err(SandboxError::Proxy(
                "SOCKS5 16 MiB relay budget exhausted".into(),
            ));
        }
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            let _ = writer.shutdown().await;
            return Ok(());
        }
        let granted = shared.reserve_bytes(n);
        if granted == 0 {
            return Err(SandboxError::Proxy(
                "SOCKS5 16 MiB relay budget exhausted".into(),
            ));
        }
        shared.transferred.store(true, Ordering::SeqCst);
        writer.write_all(&buf[..granted]).await?;
        writer.flush().await?;
        if granted < n {
            return Err(SandboxError::Proxy(
                "SOCKS5 16 MiB relay budget exhausted".into(),
            ));
        }
    }
}

/// Performs a client-side SOCKS5 `CONNECT` handshake (with optional RFC 1929 auth)
/// over any async stream (TCP loopback or Named Pipe / `LocalTransport`).
pub async fn socks5_client_connect<S>(
    stream: &mut S,
    host: &str,
    port: u16,
    credentials: Option<&Socks5AuthCredentials>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if port == 0 || host.is_empty() || host.len() > 255 {
        return Err(SandboxError::Proxy(
            "invalid SOCKS5 target host or port".into(),
        ));
    }

    if let Some(creds) = credentials {
        creds.validate()?;
        stream
            .write_all(&[SOCKS5_VERSION, 0x01, SOCKS5_AUTH_USER_PASS])
            .await?;
        stream.flush().await?;
        let mut choice = [0u8; 2];
        stream.read_exact(&mut choice).await?;
        if choice != [SOCKS5_VERSION, SOCKS5_AUTH_USER_PASS] {
            return Err(SandboxError::Proxy(
                "SOCKS5 relay rejected RFC 1929 auth method".into(),
            ));
        }

        let u_bytes = creds.username.as_bytes();
        let p_bytes = creds.password.as_bytes();
        let mut auth_msg = Zeroizing::new(Vec::with_capacity(3 + u_bytes.len() + p_bytes.len()));
        auth_msg.push(RFC1929_VERSION);
        auth_msg.push(u_bytes.len() as u8);
        auth_msg.extend_from_slice(u_bytes);
        auth_msg.push(p_bytes.len() as u8);
        auth_msg.extend_from_slice(p_bytes);
        stream.write_all(&auth_msg).await?;
        stream.flush().await?;

        let mut auth_resp = [0u8; 2];
        stream.read_exact(&mut auth_resp).await?;
        if auth_resp != [RFC1929_VERSION, 0x00] {
            return Err(SandboxError::Proxy(
                "SOCKS5 RFC 1929 authentication failed".into(),
            ));
        }
    } else {
        stream.write_all(&[SOCKS5_VERSION, 0x01, 0x00]).await?;
        stream.flush().await?;
        let mut choice = [0u8; 2];
        stream.read_exact(&mut choice).await?;
        if choice != [SOCKS5_VERSION, 0x00] {
            return Err(SandboxError::Proxy(
                "SOCKS5 relay rejected unauthenticated greeting".into(),
            ));
        }
    }

    let unbracketed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    let mut req = Vec::with_capacity(7 + host.len());
    req.push(SOCKS5_VERSION);
    req.push(SOCKS5_CMD_CONNECT);
    req.push(0x00);
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                req.push(SOCKS5_ATYP_IPV4);
                req.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                req.push(SOCKS5_ATYP_IPV6);
                req.extend_from_slice(&v6.octets());
            }
        }
    } else {
        if !host.is_ascii() {
            return Err(SandboxError::Proxy("non-ASCII SOCKS5 hostname".into()));
        }
        req.push(SOCKS5_ATYP_DOMAIN);
        req.push(host.len() as u8);
        req.extend_from_slice(host.as_bytes());
    }
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req).await?;
    stream.flush().await?;

    let mut reply_hdr = [0u8; 4];
    stream.read_exact(&mut reply_hdr).await?;
    if reply_hdr[0] != SOCKS5_VERSION || reply_hdr[1] != 0x00 {
        return Err(SandboxError::Proxy(format!(
            "SOCKS5 CONNECT failed with reply code {:#04x}",
            reply_hdr[1]
        )));
    }
    match reply_hdr[3] {
        SOCKS5_ATYP_IPV4 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip).await?;
        }
        SOCKS5_ATYP_IPV6 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip).await?;
        }
        SOCKS5_ATYP_DOMAIN => {
            let mut dlen = [0u8; 1];
            stream.read_exact(&mut dlen).await?;
            let mut skip = vec![0u8; dlen[0] as usize + 2];
            stream.read_exact(&mut skip).await?;
        }
        _ => {
            return Err(SandboxError::Proxy("invalid SOCKS5 reply ATYP".into()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::Ipv6Addr;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    async fn spawn_echo_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 64 * 1024];
                    loop {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if sock.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        (addr, handle)
    }

    #[tokio::test]
    async fn socks5_live_loopback_relay_roundtrip_and_ipv4_ipv6_domain() {
        let (echo_addr, echo_task) = spawn_echo_server().await;
        let cfg = Socks5RelayConfig::new(
            "api.example.test",
            echo_addr.port(),
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        );
        let creds = cfg.credentials.clone();
        let relay = Socks5Relay::bind(cfg).await.unwrap();

        let mut client = TcpStream::connect(relay.listen_addr()).await.unwrap();
        socks5_client_connect(
            &mut client,
            "API.Example.Test",
            echo_addr.port(),
            Some(&creds),
        )
        .await
        .unwrap();
        client.write_all(b"keeper-socks5-ok").await.unwrap();
        let mut buf = [0u8; 16];
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"keeper-socks5-ok");
        assert!(relay.has_transferred());
        assert_eq!(relay.bytes_relayed(), 32);

        relay.shutdown().await;
        echo_task.abort();
    }

    #[tokio::test]
    async fn socks5_rejects_wrong_password_no_auth_and_unapproved_host_or_port() {
        let (echo_addr, echo_task) = spawn_echo_server().await;
        let cfg = Socks5RelayConfig::new(
            "127.0.0.1",
            echo_addr.port(),
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        );
        let good_creds = cfg.credentials.clone();
        let relay = Socks5Relay::bind(cfg).await.unwrap();

        // 1. Reject no-auth (0x00).
        let mut no_auth = TcpStream::connect(relay.listen_addr()).await.unwrap();
        assert!(
            socks5_client_connect(&mut no_auth, "127.0.0.1", echo_addr.port(), None)
                .await
                .is_err()
        );

        // 2. Reject wrong RFC 1929 password.
        let bad_creds = Socks5AuthCredentials {
            username: good_creds.username.clone(),
            password: Zeroizing::new("wrong-token-value".to_owned()),
        };
        let mut wrong_pw = TcpStream::connect(relay.listen_addr()).await.unwrap();
        assert!(socks5_client_connect(
            &mut wrong_pw,
            "127.0.0.1",
            echo_addr.port(),
            Some(&bad_creds)
        )
        .await
        .is_err());

        // 3. Reject unapproved host (IPv4 / IPv6 / domain) and unapproved port.
        let mut bad_host = TcpStream::connect(relay.listen_addr()).await.unwrap();
        assert!(socks5_client_connect(
            &mut bad_host,
            "evil.example.com",
            echo_addr.port(),
            Some(&good_creds)
        )
        .await
        .is_err());

        let mut bad_ipv6 = TcpStream::connect(relay.listen_addr()).await.unwrap();
        assert!(socks5_client_connect(
            &mut bad_ipv6,
            &Ipv6Addr::LOCALHOST.to_string(),
            echo_addr.port(),
            Some(&good_creds)
        )
        .await
        .is_err());

        let mut bad_port = TcpStream::connect(relay.listen_addr()).await.unwrap();
        assert!(socks5_client_connect(
            &mut bad_port,
            "127.0.0.1",
            echo_addr.port().wrapping_add(1).max(1),
            Some(&good_creds)
        )
        .await
        .is_err());

        relay.shutdown().await;
        echo_task.abort();
    }

    #[tokio::test]
    async fn socks5_enforces_16mib_total_cap_and_8_concurrent_tunnel_cap() {
        // Sink server that accepts connections and reads forever without replying,
        // allowing clean measurement of unidirectional 16 MiB cap & 8 concurrent tunnels.
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
            .await
            .unwrap();
        let sink_addr = listener.local_addr().unwrap();
        let sink_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut drain = [0u8; 64 * 1024];
                    while let Ok(n) = sock.read(&mut drain).await {
                        if n == 0 {
                            break;
                        }
                    }
                });
            }
        });

        let cfg = Socks5RelayConfig::new(
            "127.0.0.1",
            sink_addr.port(),
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        );
        let creds = cfg.credentials.clone();
        let relay = Socks5Relay::bind(cfg).await.unwrap();

        // Open 8 concurrent tunnels and hold them open.
        let mut open_tunnels = Vec::new();
        for _ in 0..MAX_SOCKS5_CONCURRENT_TUNNELS {
            let mut s = TcpStream::connect(relay.listen_addr()).await.unwrap();
            socks5_client_connect(&mut s, "127.0.0.1", sink_addr.port(), Some(&creds))
                .await
                .unwrap();
            open_tunnels.push(s);
        }

        // 9th concurrent tunnel must be rejected immediately.
        let mut ninth = TcpStream::connect(relay.listen_addr()).await.unwrap();
        assert!(
            socks5_client_connect(&mut ninth, "127.0.0.1", sink_addr.port(), Some(&creds))
                .await
                .is_err()
        );

        // Close 7 tunnels, keep 1 open, and test 16 MiB total byte cap.
        open_tunnels.truncate(1);
        let mut tunnel = open_tunnels.pop().unwrap();
        let chunk = vec![b'K'; 64 * 1024];
        let chunks_for_16_mib = MAX_SOCKS5_TOTAL_BYTES / chunk.len();
        for _ in 0..chunks_for_16_mib {
            tunnel.write_all(&chunk).await.unwrap();
        }
        // Writing beyond 16 MiB triggers cap closure on the relay side.
        let mut hit_cap = false;
        for _ in 0..8 {
            if tunnel.write_all(&chunk).await.is_err() {
                hit_cap = true;
                break;
            }
            let mut probe = [0u8; 1];
            match tokio::time::timeout(Duration::from_millis(100), tunnel.read(&mut probe)).await {
                Ok(Ok(0)) | Ok(Err(_)) => {
                    hit_cap = true;
                    break;
                }
                _ => {}
            }
        }
        assert!(hit_cap, "tunnel should close once 16 MiB cap is reached");
        assert!(relay.bytes_relayed() <= MAX_SOCKS5_TOTAL_BYTES);

        relay.shutdown().await;
        sink_task.abort();
    }

    #[tokio::test]
    async fn socks5_enforces_per_tunnel_timeout_and_constant_time_check() {
        assert!(constant_time_verify_credentials(
            b"user1",
            b"secret-token",
            b"user1",
            b"secret-token"
        ));
        assert!(!constant_time_verify_credentials(
            b"user1",
            b"secret-tokeN",
            b"user1",
            b"secret-token"
        ));
        assert!(!constant_time_verify_credentials(
            b"user1",
            b"short",
            b"user1",
            b"secret-token"
        ));

        let (echo_addr, echo_task) = spawn_echo_server().await;
        let mut cfg = Socks5RelayConfig::new(
            "127.0.0.1",
            echo_addr.port(),
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        );
        cfg.tunnel_timeout = Duration::from_millis(80);
        let creds = cfg.credentials.clone();
        let relay = Socks5Relay::bind(cfg).await.unwrap();

        let mut client = TcpStream::connect(relay.listen_addr()).await.unwrap();
        socks5_client_connect(&mut client, "127.0.0.1", echo_addr.port(), Some(&creds))
            .await
            .unwrap();
        let mut buf = [0u8; 8];
        let read_res = tokio::time::timeout(Duration::from_millis(500), client.read(&mut buf))
            .await
            .unwrap();
        assert_eq!(read_res.unwrap(), 0);

        relay.shutdown().await;
        echo_task.abort();
    }

    #[tokio::test]
    async fn socks5_supports_ipv6_target_and_validates_preresolved_address_invariants() {
        // IP-literal approved_host must match approved_addresses exactly.
        let mismatched = Socks5RelayConfig::new(
            "127.0.0.1",
            443,
            vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))],
        );
        assert!(mismatched.validate().is_err());
        assert_eq!(
            resolve_approved_addresses("[::1]").await.unwrap(),
            vec![IpAddr::V6(Ipv6Addr::LOCALHOST)]
        );

        // Exercise live IPv6 CONNECT roundtrip if the host kernel has ::1 enabled.
        if let Ok(v6_listener) = TcpListener::bind(SocketAddr::from((Ipv6Addr::LOCALHOST, 0))).await
        {
            let v6_addr = v6_listener.local_addr().unwrap();
            let v6_task = tokio::spawn(async move {
                let (mut sock, _) = v6_listener.accept().await.unwrap();
                let mut buf = [0u8; 32];
                let n = sock.read(&mut buf).await.unwrap();
                sock.write_all(&buf[..n]).await.unwrap();
            });
            let cfg = Socks5RelayConfig::new(
                "::1",
                v6_addr.port(),
                vec![IpAddr::V6(Ipv6Addr::LOCALHOST)],
            );
            let creds = cfg.credentials.clone();
            let relay = Socks5Relay::bind(cfg).await.unwrap();

            let mut client = TcpStream::connect(relay.listen_addr()).await.unwrap();
            socks5_client_connect(&mut client, "[::1]", v6_addr.port(), Some(&creds))
                .await
                .unwrap();
            client.write_all(b"ipv6-ok").await.unwrap();
            let mut reply = [0u8; 7];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"ipv6-ok");

            relay.shutdown().await;
            v6_task.await.unwrap();
        }
    }
}
