//! Sandbox `_ASKPASS` prompt verifier, one-shot secret pipe delivery,
//! and `--proxy-stdio <host> <port>` relay client (`keeper-prompt.exe`).
//!
//! Mirrors Linux `command_prompt.py`:
//! - Fails closed if `_ASKPASS` prompt text does not match `prompt_contains` (case-insensitive)
//!   or default `"Password"` prefix when non-generic.
//! - Delivers the secret at most once over an authenticated `LocalTransport` (Named Pipe
//!   on Windows, Unix socket / mock in cross-platform tests) and zeroizes buffers.
//! - Bridges stdin/stdout to either a SOCKS5 loopback relay or a Named Pipe relay for
//!   `ProxyCommand` jobs.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use zeroize::Zeroizing;

use crate::appcontainer::{PROMPT_SECRET_LIMIT, SANDBOX_READY_BANNER, SANDBOX_START_BYTE};
use crate::ipc::{LocalTransportClient, LocalTransportServer};
use crate::socks5::{socks5_client_connect, Socks5AuthCredentials};
use crate::wire_json::{encode_string_map, parse_string_map};
use crate::{Result, SandboxError};

/// Maximum accepted `_ASKPASS` prompt length in bytes (`_LIMIT = 4096`).
pub const MAX_ASKPASS_PROMPT_BYTES: usize = PROMPT_SECRET_LIMIT;

/// Prompt verification policy applied before reading or printing any secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PromptMatchPolicy {
    /// Standard non-generic `_ASKPASS` mode: prompt must start with `"Password"`.
    StartsWithPassword,
    /// Case-insensitive substring check (`prompt_contains`), failing closed on mismatch.
    ContainsCaseInsensitive(String),
}

impl PromptMatchPolicy {
    /// Derives the prompt policy from `generic` and `prompt_contains` flags/env values.
    pub fn from_settings(generic: bool, prompt_contains: Option<&str>) -> Result<Self> {
        if generic {
            let needle = prompt_contains.unwrap_or("password");
            validate_prompt_needle(needle)?;
            return Ok(Self::ContainsCaseInsensitive(needle.to_owned()));
        }
        if let Some(needle) = prompt_contains {
            validate_prompt_needle(needle)?;
            return Ok(Self::ContainsCaseInsensitive(needle.to_owned()));
        }
        Ok(Self::StartsWithPassword)
    }
}

fn validate_prompt_needle(needle: &str) -> Result<()> {
    if needle.trim().is_empty()
        || needle.len() > 80
        || needle.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(SandboxError::Prompt(
            "prompt_contains must be a non-empty printable substring (<= 80 bytes)".into(),
        ));
    }
    Ok(())
}

fn is_valid_prompt_char(ch: char) -> bool {
    if matches!(ch, '\r' | '\n' | '\t') {
        return true;
    }
    if ch.is_ascii() {
        return (' '..='~').contains(&ch);
    }
    !ch.is_control() && !ch.is_whitespace()
}

/// Validates `_ASKPASS` prompt text against length/character rules and `policy`.
///
/// Fails closed if `prompt` is empty, oversized, contains control/invisible characters,
/// or fails the `prompt_contains` (case-insensitive) / `"Password"` check.
pub fn verify_askpass_prompt(prompt: &str, policy: &PromptMatchPolicy) -> Result<()> {
    if prompt.is_empty() || prompt.len() > MAX_ASKPASS_PROMPT_BYTES {
        return Err(SandboxError::Prompt(
            "prompt text length is out of bounds".into(),
        ));
    }
    if !prompt.chars().all(is_valid_prompt_char) {
        return Err(SandboxError::Prompt(
            "prompt contains forbidden control or invisible characters".into(),
        ));
    }
    match policy {
        PromptMatchPolicy::StartsWithPassword => {
            if !prompt.starts_with("Password") {
                return Err(SandboxError::Prompt(
                    "prompt does not match required 'Password' prefix".into(),
                ));
            }
        }
        PromptMatchPolicy::ContainsCaseInsensitive(needle) => {
            validate_prompt_needle(needle)?;
            let prompt_cf = prompt.to_lowercase();
            let needle_cf = needle.to_lowercase();
            if !prompt_cf.contains(&needle_cf) {
                return Err(SandboxError::Prompt(
                    "prompt failed prompt_contains verification".into(),
                ));
            }
        }
    }
    Ok(())
}

/// Validates a prompt secret (`1..=4096` UTF-8 bytes without `\0`, `\r`, or `\n`).
pub fn validate_prompt_secret(secret: &[u8]) -> Result<()> {
    if secret.is_empty() || secret.len() > PROMPT_SECRET_LIMIT {
        return Err(SandboxError::Prompt(
            "prompt secret length is out of bounds".into(),
        ));
    }
    if secret.iter().any(|&b| matches!(b, b'\0' | b'\r' | b'\n')) {
        return Err(SandboxError::Prompt(
            "prompt secret must not contain NUL, CR, or LF".into(),
        ));
    }
    std::str::from_utf8(secret)
        .map_err(|_| SandboxError::Prompt("prompt secret must be valid UTF-8".into()))?;
    Ok(())
}

/// Serves `secret` at most ONCE over `server` (`!H` big-endian length + raw UTF-8 secret),
/// verifying peer SID via [`LocalTransportServer::accept`] before writing anything.
///
/// Any second caller fails closed because this listener exits after serving one valid client.
pub async fn serve_one_shot_prompt<S: LocalTransportServer>(
    server: &S,
    secret: Zeroizing<Vec<u8>>,
) -> Result<()> {
    validate_prompt_secret(&secret)?;
    let mut conn = server.accept().await?;
    let len_u16 = u16::try_from(secret.len())
        .map_err(|_| SandboxError::Prompt("secret exceeds u16 frame length".into()))?;
    let mut frame = Zeroizing::new(Vec::with_capacity(2 + secret.len()));
    frame.extend_from_slice(&len_u16.to_be_bytes());
    frame.extend_from_slice(&secret);

    tokio::time::timeout(Duration::from_secs(2), conn.write_all(&frame))
        .await
        .map_err(|_| SandboxError::Prompt("timed out sending prompt secret".into()))??;
    conn.flush().await?;
    let _ = conn.shutdown().await;
    // Wait (bounded) for the client to finish draining the secret and close its end so
    // the kernel pipe handle stays open until `keeper-prompt.exe` has read the full frame.
    let mut eof = [0u8; 1];
    let _ = tokio::time::timeout(Duration::from_secs(2), conn.read(&mut eof)).await;
    Ok(())
}

/// Verifies `prompt` against `policy`, reads the one-shot secret from `endpoint` via `client`,
/// validates it, and returns it inside a `Zeroizing<String>`.
pub async fn fetch_verified_askpass_secret<C: LocalTransportClient>(
    prompt: &str,
    policy: &PromptMatchPolicy,
    client: &C,
    endpoint: &str,
) -> Result<Zeroizing<String>> {
    // Fail closed BEFORE contacting the secret transport.
    verify_askpass_prompt(prompt, policy)?;

    let mut stream = tokio::time::timeout(Duration::from_secs(2), client.connect(endpoint))
        .await
        .map_err(|_| SandboxError::Prompt("timed out connecting to prompt pipe".into()))??;

    let mut len_buf = [0u8; 2];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut len_buf))
        .await
        .map_err(|_| SandboxError::Prompt("timed out reading prompt secret length".into()))??;

    let len = u16::from_be_bytes(len_buf) as usize;
    if len == 0 || len > PROMPT_SECRET_LIMIT {
        return Err(SandboxError::Prompt(
            "prompt pipe returned invalid secret length".into(),
        ));
    }

    let mut raw = Zeroizing::new(vec![0u8; len]);
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut raw))
        .await
        .map_err(|_| SandboxError::Prompt("timed out reading prompt secret payload".into()))??;
    validate_prompt_secret(&raw)?;

    let text = std::str::from_utf8(&raw)
        .map_err(|_| SandboxError::Prompt("prompt secret is not valid UTF-8".into()))?;
    Ok(Zeroizing::new(text.to_owned()))
}

/// Runs the full `_ASKPASS` flow, writing `<secret>\n` to `output` and zeroizing buffers.
pub async fn run_askpass_to_writer<C, W>(
    prompt: &str,
    policy: &PromptMatchPolicy,
    client: &C,
    endpoint: &str,
    output: &mut W,
) -> Result<()>
where
    C: LocalTransportClient,
    W: AsyncWrite + Unpin,
{
    let secret = fetch_verified_askpass_secret(prompt, policy, client, endpoint).await?;
    let mut line = Zeroizing::new(Vec::with_capacity(secret.len() + 1));
    line.extend_from_slice(secret.as_bytes());
    line.push(b'\n');
    output.write_all(&line).await?;
    output.flush().await?;
    Ok(())
}

/// Target relay configuration for `--proxy-stdio <host> <port>`.
#[derive(Debug, Clone)]
pub enum ProxyStdioTarget {
    /// Loopback TCP SOCKS5 relay (`127.0.0.1:<port>`) with optional RFC 1929 auth.
    Socks5Tcp {
        /// Relay socket address (`127.0.0.1:<relay_port>`).
        relay_addr: SocketAddr,
        /// Optional RFC 1929 credentials.
        credentials: Option<Socks5AuthCredentials>,
    },
    /// SOCKS5 protocol carried over a Named Pipe / `LocalTransport` endpoint (no WFP needed).
    Socks5LocalTransport {
        /// Pipe or Unix socket endpoint.
        endpoint: String,
        /// Optional RFC 1929 credentials.
        credentials: Option<Socks5AuthCredentials>,
    },
    /// Direct raw Named Pipe / `LocalTransport` stream (without SOCKS5 framing).
    RawLocalTransport {
        /// Pipe or Unix socket endpoint.
        endpoint: String,
    },
}

/// Validates `--proxy-stdio <host> <port>` arguments.
pub fn validate_proxy_stdio_target(host: &str, port: u16) -> Result<()> {
    if port == 0 {
        return Err(SandboxError::Proxy(
            "proxy-stdio port must be 1..=65535".into(),
        ));
    }
    if host.is_empty() || host.len() > 255 || !host.is_ascii() {
        return Err(SandboxError::Proxy("invalid proxy-stdio host".into()));
    }
    if host.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err(SandboxError::Proxy(
            "proxy-stdio host contains whitespace or control bytes".into(),
        ));
    }
    Ok(())
}

/// Bridges `stdio_in` / `stdio_out` to `target` for `(host, port)` until EOF.
pub async fn run_proxy_stdio<C, R, W>(
    host: &str,
    port: u16,
    target: &ProxyStdioTarget,
    local_client: Option<&C>,
    stdio_in: R,
    stdio_out: W,
) -> Result<()>
where
    C: LocalTransportClient,
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    validate_proxy_stdio_target(host, port)?;

    match target {
        ProxyStdioTarget::Socks5Tcp {
            relay_addr,
            credentials,
        } => {
            let mut tcp =
                tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(*relay_addr))
                    .await
                    .map_err(|_| {
                        SandboxError::Proxy("timed out connecting to SOCKS5 relay".into())
                    })??;
            tokio::time::timeout(
                Duration::from_secs(5),
                socks5_client_connect(&mut tcp, host, port, credentials.as_ref()),
            )
            .await
            .map_err(|_| SandboxError::Proxy("SOCKS5 relay handshake timed out".into()))??;
            bridge_stdio_stream(stdio_in, stdio_out, tcp).await
        }
        ProxyStdioTarget::Socks5LocalTransport {
            endpoint,
            credentials,
        } => {
            let client = local_client.ok_or_else(|| {
                SandboxError::Proxy("local transport client required for Named Pipe relay".into())
            })?;
            let mut stream = tokio::time::timeout(Duration::from_secs(5), client.connect(endpoint))
                .await
                .map_err(|_| SandboxError::Proxy("timed out connecting to relay pipe".into()))??;
            tokio::time::timeout(
                Duration::from_secs(5),
                socks5_client_connect(&mut stream, host, port, credentials.as_ref()),
            )
            .await
            .map_err(|_| SandboxError::Proxy("Named Pipe SOCKS5 handshake timed out".into()))??;
            bridge_stdio_stream(stdio_in, stdio_out, stream).await
        }
        ProxyStdioTarget::RawLocalTransport { endpoint } => {
            let client = local_client.ok_or_else(|| {
                SandboxError::Proxy("local transport client required for Named Pipe relay".into())
            })?;
            let stream = tokio::time::timeout(Duration::from_secs(5), client.connect(endpoint))
                .await
                .map_err(|_| SandboxError::Proxy("timed out connecting to relay pipe".into()))??;
            bridge_stdio_stream(stdio_in, stdio_out, stream).await
        }
    }
}

async fn bridge_stdio_stream<R, W, S>(mut stdio_in: R, mut stdio_out: W, mut relay: S) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut r_read, mut r_write) = tokio::io::split(&mut relay);

    let in_to_relay = async {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = stdio_in.read(&mut buf).await?;
            if n == 0 {
                let _ = r_write.shutdown().await;
                return Ok::<(), SandboxError>(());
            }
            r_write.write_all(&buf[..n]).await?;
            r_write.flush().await?;
        }
    };

    let relay_to_out = async {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = r_read.read(&mut buf).await?;
            if n == 0 {
                let _ = stdio_out.flush().await;
                return Ok::<(), SandboxError>(());
            }
            stdio_out.write_all(&buf[..n]).await?;
            stdio_out.flush().await?;
        }
    };

    tokio::pin!(in_to_relay);
    tokio::pin!(relay_to_out);

    tokio::select! {
        res = &mut relay_to_out => res,
        res = &mut in_to_relay => {
            res?;
            relay_to_out.await
        }
    }
}

/// Reads the supervisor startup frame (`\x01` + `!H` length + UTF-8 secret) after printing
/// `keeper-ready\n`, returning the secret inside a `Zeroizing<Vec<u8>>`.
pub async fn read_launch_secret_frame<R, W>(
    ready_out: &mut W,
    secret_in: &mut R,
) -> Result<Zeroizing<Vec<u8>>>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    ready_out.write_all(SANDBOX_READY_BANNER).await?;
    ready_out.flush().await?;

    let mut start = [0u8; 1];
    secret_in.read_exact(&mut start).await?;
    if start[0] != SANDBOX_START_BYTE {
        return Err(SandboxError::Prompt("invalid sandbox start byte".into()));
    }

    let mut len_buf = [0u8; 2];
    secret_in.read_exact(&mut len_buf).await?;
    let len = u16::from_be_bytes(len_buf) as usize;
    let mut secret = Zeroizing::new(vec![0u8; len]);
    secret_in.read_exact(&mut secret).await?;
    validate_prompt_secret(&secret)?;
    Ok(secret)
}

/// Encodes a declared environment map to compact JSON for `--launch-generic`.
pub fn encode_declared_env_json(map: &BTreeMap<String, String>) -> String {
    encode_string_map(map)
}

/// Parses a declared environment JSON object for `--launch-generic`.
pub fn parse_declared_env_json(json_str: &str) -> Result<BTreeMap<String, String>> {
    let parsed = parse_string_map(json_str)?;
    // Never allow declared env overrides to alter Keeper prompt/proxy routing.
    for key in parsed.keys() {
        let upper = key.to_ascii_uppercase();
        if upper.starts_with("KEEPER_") || upper.ends_with("_ASKPASS") {
            return Err(SandboxError::Prompt(format!(
                "forbidden declared environment variable: {key}"
            )));
        }
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tokio::io::duplex;

    use super::*;
    use crate::ipc::mock_pipe::MockPipeServer;
    use crate::ipc::{build_pipe_sddl, PipeServerConfig};

    const OWNER_SID: &str = "S-1-5-21-3623811015-3361044348-30300820-1001";

    #[test]
    fn askpass_prompt_verifier_handles_prompt_contains_case_insensitively_and_fails_closed() {
        let policy = PromptMatchPolicy::from_settings(true, Some("Token Phrase")).unwrap();
        assert!(verify_askpass_prompt("Enter your token phrase for git:", &policy).is_ok());
        assert!(verify_askpass_prompt("TOKEN PHRASE:", &policy).is_ok());

        // Mismatch fails closed.
        assert!(verify_askpass_prompt("Username:", &policy).is_err());
        assert!(verify_askpass_prompt("", &policy).is_err());
        assert!(verify_askpass_prompt("bad\x00token phrase", &policy).is_err());

        // Default non-generic mode requires `Password` prefix.
        let strict = PromptMatchPolicy::from_settings(false, None).unwrap();
        assert!(verify_askpass_prompt("Password for 'https://git.example':", &strict).is_ok());
        assert!(verify_askpass_prompt("Enter password:", &strict).is_err());

        // Empty/whitespace prompt_contains must fail closed.
        assert!(PromptMatchPolicy::from_settings(true, Some("   ")).is_err());
    }

    #[tokio::test]
    async fn one_shot_askpass_pipe_serves_once_verifies_prompt_and_rejects_second_read() {
        let cfg = PipeServerConfig::new(
            r"\\.\pipe\keeper-prompt-test".to_owned(),
            build_pipe_sddl(OWNER_SID, OWNER_SID).unwrap(),
            vec![OWNER_SID.to_owned()],
        )
        .unwrap();
        let server = Arc::new(MockPipeServer::bind(cfg));
        let client = server.client_for_peer(4242, OWNER_SID);
        let endpoint = server.endpoint().to_owned();

        let srv_task = {
            let server = Arc::clone(&server);
            tokio::spawn(async move {
                serve_one_shot_prompt(&*server, Zeroizing::new(b"s3cr3t-askpass".to_vec())).await
            })
        };

        let policy = PromptMatchPolicy::from_settings(true, Some("passphrase")).unwrap();

        // Mismatched prompt must fail closed WITHOUT consuming the one-shot pipe!
        assert!(
            fetch_verified_askpass_secret("Enter username:", &policy, &client, &endpoint)
                .await
                .is_err()
        );

        // Valid prompt consumes the one-shot secret and prints `<secret>\n`.
        let mut stdout_buf = Vec::new();
        run_askpass_to_writer(
            "Enter PASSPHRASE for key:",
            &policy,
            &client,
            &endpoint,
            &mut stdout_buf,
        )
        .await
        .unwrap();
        assert_eq!(&stdout_buf, b"s3cr3t-askpass\n");
        srv_task.await.unwrap().unwrap();

        // Second prompt attempt must fail closed (one-shot exhausted).
        assert!(
            fetch_verified_askpass_secret("Enter passphrase:", &policy, &client, &endpoint)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn proxy_stdio_bridges_stdin_stdout_through_socks5_relay() {
        let echo_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            let (mut sock, _) = echo_listener.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(&buf[..n]).await.unwrap();
            let _ = sock.shutdown().await;
        });

        let cfg = crate::socks5::Socks5RelayConfig::new(
            "127.0.0.1",
            echo_addr.port(),
            vec![std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)],
        );
        let creds = cfg.credentials.clone();
        let relay = crate::socks5::Socks5Relay::bind(cfg).await.unwrap();

        let (mut stdin_writer, stdin_reader) = duplex(1024);
        let (stdout_writer, mut stdout_reader) = duplex(1024);

        let target = ProxyStdioTarget::Socks5Tcp {
            relay_addr: relay.listen_addr(),
            credentials: Some(creds),
        };
        let proxy_task = tokio::spawn(async move {
            run_proxy_stdio(
                "127.0.0.1",
                echo_addr.port(),
                &target,
                None::<&crate::ipc::mock_pipe::MockPipeClient>,
                stdin_reader,
                stdout_writer,
            )
            .await
        });

        stdin_writer.write_all(b"ssh-proxy-stdio-ok").await.unwrap();
        stdin_writer.shutdown().await.unwrap();
        let mut out = Vec::new();
        stdout_reader.read_to_end(&mut out).await.unwrap();
        assert_eq!(&out, b"ssh-proxy-stdio-ok");

        proxy_task.await.unwrap().unwrap();
        relay.shutdown().await;
        echo_task.await.unwrap();
    }

    #[tokio::test]
    async fn proxy_stdio_bridges_over_local_transport_named_pipe_without_wfp() {
        let cfg = PipeServerConfig::new(
            r"\\.\pipe\keeper-proxy-stdio-test".to_owned(),
            build_pipe_sddl(OWNER_SID, OWNER_SID).unwrap(),
            vec![OWNER_SID.to_owned()],
        )
        .unwrap();
        let server = Arc::new(MockPipeServer::bind(cfg));
        let client = server.client_for_peer(100, OWNER_SID);
        let endpoint = server.endpoint().to_owned();

        let srv_task = {
            let server = Arc::clone(&server);
            tokio::spawn(async move {
                let mut conn = server.accept().await.unwrap();
                let mut buf = [0u8; 32];
                let n = conn.read(&mut buf).await.unwrap();
                conn.write_all(&buf[..n]).await.unwrap();
                let _ = conn.shutdown().await;
            })
        };

        let (mut stdin_writer, stdin_reader) = duplex(512);
        let (stdout_writer, mut stdout_reader) = duplex(512);
        let target = ProxyStdioTarget::RawLocalTransport { endpoint };
        let proxy_task = tokio::spawn(async move {
            run_proxy_stdio(
                "host.internal",
                22,
                &target,
                Some(&client),
                stdin_reader,
                stdout_writer,
            )
            .await
        });

        stdin_writer.write_all(b"pipe-tunnel").await.unwrap();
        stdin_writer.shutdown().await.unwrap();
        let mut out = Vec::new();
        stdout_reader.read_to_end(&mut out).await.unwrap();
        assert_eq!(&out, b"pipe-tunnel");

        proxy_task.await.unwrap().unwrap();
        srv_task.await.unwrap();
    }

    #[tokio::test]
    async fn launch_secret_frame_emits_ready_banner_and_rejects_bad_env_overrides() {
        let (mut out_w, mut out_r) = duplex(256);
        let (mut in_w, mut in_r) = duplex(256);
        let secret = b"launch-pw-99";
        let mut frame = vec![SANDBOX_START_BYTE];
        frame.extend_from_slice(&(secret.len() as u16).to_be_bytes());
        frame.extend_from_slice(secret);
        in_w.write_all(&frame).await.unwrap();
        in_w.shutdown().await.unwrap();

        let parsed = read_launch_secret_frame(&mut out_w, &mut in_r)
            .await
            .unwrap();
        assert_eq!(&*parsed, secret);
        let mut banner = [0u8; 13];
        out_r.read_exact(&mut banner).await.unwrap();
        assert_eq!(&banner, SANDBOX_READY_BANNER);

        assert!(parse_declared_env_json(r#"{"KEEPER_PROMPT_PIPE":"evil"}"#).is_err());
        assert!(parse_declared_env_json(r#"{"SSH_ASKPASS":"evil"}"#).is_err());
        let ok_map = parse_declared_env_json(r#"{"FOO":"bar"}"#).unwrap();
        assert_eq!(ok_map.get("FOO").map(String::as_str), Some("bar"));
    }
}
