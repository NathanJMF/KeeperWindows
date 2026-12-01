//! Hardened SSH/SFTP client transport via `russh` and `russh-sftp`.
//!
//! Enforces SHA-256 host-key TOFU pinning before sending credentials, validates sudo stdin
//! password delivery strictly when requested, enforces per-operation timeouts and output/file
//! caps, and scrubs stdout/stderr using `keeper_core::scrub`.

use std::io::Cursor;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use base64::Engine as _;
use keeper_core::origin::{Destination, Scheme};
use keeper_core::protocol::{MAX_SSH_TIMEOUT, UPLOAD_LIMIT};
use keeper_core::scrub::{forbidden_variants, scrub_multiline_output};
use russh::client::{self, Handle};
use russh::keys::decode_secret_key;
use russh::keys::key::PrivateKeyWithHashAlg;
use russh::ChannelMsg;
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::{FileAttributes, OpenFlags};
use sha2::{Digest, Sha256};
use ssh_key::rand_core::{OsRng, RngCore};
use ssh_key::{Algorithm, HashAlg, PublicKey};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use zeroize::Zeroizing;

use crate::contract::{
    SecretMaterial, SshDownloadRequest, SshExecRequest, SshResultResponse, SshUploadRequest,
    TransportError,
};

const DEFAULT_SSH_TIMEOUT_SECS: u64 = 30;
const MAX_SSH_COMMAND_BYTES: usize = 65_536;
const MAX_SSH_OUTPUT_BYTES: usize = 5 * 1024 * 1024;
const MAX_REMOTE_PATH_BYTES: usize = 4096;

/// Parses a 64-character hex digest or OpenSSH `SHA256:<base64>` host-key fingerprint
/// into raw 32-byte digest form.
pub fn parse_ssh_fingerprint_bytes(raw: &str) -> Result<[u8; 32], TransportError> {
    let trimmed = raw.trim();
    if let Some(b64) = trimmed.strip_prefix("SHA256:") {
        let stripped = b64.trim_end_matches('=');
        let decoded = STANDARD_NO_PAD.decode(stripped).map_err(|_| {
            TransportError::InvalidUsage("invalid OpenSSH SHA256 host-key fingerprint".to_string())
        })?;
        return decoded.try_into().map_err(|_| {
            TransportError::InvalidUsage(
                "SSH SHA256 fingerprint must decode to 32 bytes".to_string(),
            )
        });
    }

    let hex_part = trimmed.strip_prefix("sha256:").unwrap_or(trimmed);
    if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(TransportError::InvalidUsage(
            "SSH host-key fingerprint must be 64 hex chars or SHA256:<base64>".to_string(),
        ));
    }
    let decoded = hex::decode(hex_part).map_err(|_| {
        TransportError::InvalidUsage("invalid hex SSH host-key fingerprint".to_string())
    })?;
    decoded.try_into().map_err(|_| {
        TransportError::InvalidUsage("SSH host-key fingerprint must be 32 bytes".to_string())
    })
}

/// Normalizes either a 64-char hex digest or an OpenSSH `SHA256:<base64>` host-key fingerprint
/// into canonical 64-character lowercase hexadecimal.
pub fn normalize_ssh_fingerprint_hex(raw: &str) -> Result<String, TransportError> {
    let bytes = parse_ssh_fingerprint_bytes(raw)?;
    Ok(hex::encode(bytes))
}

/// Computes the 32-byte SHA-256 digest and lowercase hex string of an SSH server public key.
pub fn server_key_sha256(key: &PublicKey) -> Result<([u8; 32], String), TransportError> {
    let wire = key.to_bytes().map_err(|e| {
        TransportError::Unavailable(format!("failed to serialize SSH server public key: {e}"))
    })?;
    let digest: [u8; 32] = Sha256::digest(&wire).into();
    let hex_fp = hex::encode(digest);
    Ok((digest, hex_fp))
}

fn normalize_ssh_origin(
    origin: &str,
    host: &str,
    port: u16,
) -> Result<(String, String, u16), TransportError> {
    if port == 0 {
        return Err(TransportError::InvalidUsage(
            "SSH target port must be 1..=65535".to_string(),
        ));
    }
    let parsed_origin = if origin.trim().is_empty() {
        let host_trimmed = host.trim();
        let authority = if host_trimmed.contains(':') && !host_trimmed.starts_with('[') {
            format!("ssh://[{host_trimmed}]:{port}")
        } else {
            format!("ssh://{host_trimmed}:{port}")
        };
        Destination::parse_origin(&authority, &[Scheme::Ssh])
    } else {
        Destination::parse_origin(origin, &[Scheme::Ssh])
    }
    .map_err(|e| TransportError::InvalidUsage(format!("invalid SSH origin: {e}")))?;

    if !host.trim().is_empty() && !host.trim().eq_ignore_ascii_case(&parsed_origin.host) {
        return Err(TransportError::InvalidUsage(
            "SSH host does not match origin authority".to_string(),
        ));
    }
    if parsed_origin.port != port {
        return Err(TransportError::InvalidUsage(
            "SSH port does not match origin port".to_string(),
        ));
    }

    Ok((parsed_origin.url(), parsed_origin.host, parsed_origin.port))
}

fn resolve_expected_host_key(
    normalized_origin: &str,
    pinned_host_keys: &[(String, String)],
) -> Result<Option<[u8; 32]>, TransportError> {
    let mut expected: Option<[u8; 32]> = None;
    for (entry_origin, entry_fp) in pinned_host_keys {
        let entry_norm = match Destination::parse_origin(entry_origin, &[Scheme::Ssh]) {
            Ok(d) => d.url(),
            Err(_) => continue,
        };
        if entry_norm == normalized_origin {
            let digest = parse_ssh_fingerprint_bytes(entry_fp)?;
            if let Some(prev) = expected {
                if !bool::from(prev.ct_eq(&digest)) {
                    return Err(TransportError::InvalidUsage(
                        "conflicting SSH host-key pins for origin".to_string(),
                    ));
                }
            }
            expected = Some(digest);
        }
    }
    Ok(expected)
}

#[derive(Clone)]
struct SshClientHandler {
    expected_digest: Option<[u8; 32]>,
    presented_hex: Arc<parking_lot::Mutex<Option<String>>>,
    pin_required: Arc<AtomicBool>,
    pin_mismatch: Arc<AtomicBool>,
}

impl SshClientHandler {
    fn new(expected_digest: Option<[u8; 32]>) -> Self {
        Self {
            expected_digest,
            presented_hex: Arc::new(parking_lot::Mutex::new(None)),
            pin_required: Arc::new(AtomicBool::new(false)),
            pin_mismatch: Arc::new(AtomicBool::new(false)),
        }
    }
}

#[async_trait]
impl client::Handler for SshClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKey,
    ) -> Result<bool, Self::Error> {
        let Ok((digest, hex_fp)) = server_key_sha256(server_public_key) else {
            return Ok(false);
        };
        *self.presented_hex.lock() = Some(hex_fp);

        match self.expected_digest {
            None => {
                self.pin_required.store(true, Ordering::SeqCst);
                Ok(false)
            }
            Some(expected) => {
                if bool::from(expected.ct_eq(&digest)) {
                    Ok(true)
                } else {
                    self.pin_mismatch.store(true, Ordering::SeqCst);
                    Ok(false)
                }
            }
        }
    }
}

async fn connect_and_authenticate(
    origin: &str,
    host: &str,
    port: u16,
    pinned_host_keys: &[(String, String)],
    secret: &SecretMaterial,
    timeout_dur: Duration,
) -> Result<(Handle<SshClientHandler>, String), TransportError> {
    let expected = resolve_expected_host_key(origin, pinned_host_keys)?;
    let handler = SshClientHandler::new(expected);
    let presented_hex = Arc::clone(&handler.presented_hex);
    let pin_required = Arc::clone(&handler.pin_required);
    let pin_mismatch = Arc::clone(&handler.pin_mismatch);

    let config = Arc::new(client::Config {
        inactivity_timeout: Some(timeout_dur),
        ..Default::default()
    });

    let mut session =
        match timeout(timeout_dur, client::connect(config, (host, port), handler)).await {
            Ok(Ok(handle)) => handle,
            Ok(Err(err)) => {
                if pin_mismatch.load(Ordering::SeqCst) {
                    return Err(TransportError::HostKeyMismatch {
                        origin: origin.to_string(),
                    });
                }
                if pin_required.load(Ordering::SeqCst) {
                    let fp = presented_hex.lock().clone().unwrap_or_default();
                    return Err(TransportError::HostKeyPinRequired {
                        origin: origin.to_string(),
                        fingerprint: fp,
                    });
                }
                return Err(TransportError::Unavailable(format!(
                    "SSH connection failed: {err}"
                )));
            }
            Err(_) => return Err(TransportError::Timeout),
        };

    let host_fp = presented_hex
        .lock()
        .clone()
        .ok_or_else(|| TransportError::Unavailable("missing SSH server host key".to_string()))?;

    authenticate_session(&mut session, secret, timeout_dur).await?;
    Ok((session, host_fp))
}

async fn authenticate_session(
    session: &mut Handle<SshClientHandler>,
    secret: &SecretMaterial,
    timeout_dur: Duration,
) -> Result<(), TransportError> {
    if secret.username.trim().is_empty() || secret.username.contains(['\r', '\n', '\0']) {
        return Err(TransportError::InvalidUsage(
            "invalid SSH username".to_string(),
        ));
    }

    if let Some(key_pem) = secret
        .ssh_private_key
        .as_ref()
        .filter(|s| !s.trim().is_empty())
    {
        let passphrase = secret
            .ssh_passphrase
            .as_ref()
            .filter(|s| !s.is_empty())
            .map(|s| s.as_str());
        let private_key = decode_secret_key(key_pem.as_str(), passphrase)
            .map_err(|_| TransportError::AuthFailed)?;
        let key_arc = Arc::new(private_key);

        let hash_candidates: &[Option<HashAlg>] = match key_arc.algorithm() {
            Algorithm::Rsa { .. } => &[Some(HashAlg::Sha512), Some(HashAlg::Sha256), None],
            _ => &[None],
        };

        for &hash_alg in hash_candidates {
            let key_with_alg = PrivateKeyWithHashAlg::new(Arc::clone(&key_arc), hash_alg)
                .map_err(|e| TransportError::Unavailable(format!("SSH key error: {e}")))?;
            let authed = timeout(
                timeout_dur,
                session.authenticate_publickey(&secret.username, key_with_alg),
            )
            .await
            .map_err(|_| TransportError::Timeout)?
            .map_err(|e| TransportError::Unavailable(format!("SSH key auth error: {e}")))?;
            if authed {
                return Ok(());
            }
        }
        return Err(TransportError::AuthFailed);
    }

    if secret.password.is_empty() {
        return Err(TransportError::AuthFailed);
    }
    let authed = timeout(
        timeout_dur,
        session.authenticate_password(&secret.username, secret.password.as_str()),
    )
    .await
    .map_err(|_| TransportError::Timeout)?
    .map_err(|e| TransportError::Unavailable(format!("SSH password auth error: {e}")))?;
    if !authed {
        return Err(TransportError::AuthFailed);
    }
    Ok(())
}

/// Executes a remote command over SSH, optionally delivering a sudo password on stdin
/// strictly when `request.use_sudo` is `true` and a nonce-tagged prompt is observed.
pub async fn ssh_exec(request: &SshExecRequest) -> Result<SshResultResponse, TransportError> {
    let (origin, host, port) = normalize_ssh_origin(&request.origin, &request.host, request.port)?;
    validate_ssh_command(&request.command)?;
    let timeout_dur = Duration::from_secs(clamp_ssh_timeout(request.timeout_secs));

    let sudo_secret = if request.use_sudo {
        Some(resolve_sudo_password(&request.secret)?)
    } else {
        None
    };

    let (session, host_fp) = connect_and_authenticate(
        &origin,
        &host,
        port,
        &request.pinned_host_keys,
        &request.secret,
        timeout_dur,
    )
    .await?;

    let prompt_token = if request.use_sudo {
        Some(generate_sudo_prompt_token())
    } else {
        None
    };

    let remote_cmd = match &prompt_token {
        Some(token) => format!(
            "sudo -S -p {} -- /bin/sh -lc {}",
            shell_quote(&format!("{token}:")),
            shell_quote(&request.command)
        ),
        None => request.command.clone(),
    };

    let exec_result = timeout(
        timeout_dur,
        run_ssh_command_channel(
            &session,
            &remote_cmd,
            prompt_token.as_deref(),
            sudo_secret.as_ref(),
        ),
    )
    .await;

    let _ = session
        .disconnect(russh::Disconnect::ByApplication, "", "en")
        .await;

    let (exit_code, raw_stdout, raw_stderr, channel_truncated) = match exec_result {
        Ok(res) => res?,
        Err(_) => return Err(TransportError::Timeout),
    };

    let raw_secrets = ssh_raw_secrets(&request.secret, sudo_secret.as_ref());
    let secret_refs: Vec<&str> = raw_secrets.iter().map(String::as_str).collect();
    let (stdout, out_trunc) =
        scrub_multiline_output(&raw_stdout, &secret_refs, MAX_SSH_OUTPUT_BYTES);
    let (stderr, err_trunc) =
        scrub_multiline_output(&raw_stderr, &secret_refs, MAX_SSH_OUTPUT_BYTES);

    Ok(SshResultResponse {
        exit_code,
        stdout,
        stderr,
        bytes: None,
        truncated: channel_truncated || out_trunc || err_trunc,
        host_key_fingerprint: Some(host_fp),
    })
}

/// Uploads raw bytes over SFTP (and applies `sudo mv`/`chmod` staging when `use_sudo` is `true`).
pub async fn ssh_upload(request: &SshUploadRequest) -> Result<SshResultResponse, TransportError> {
    let (origin, host, port) = normalize_ssh_origin(&request.origin, &request.host, request.port)?;
    validate_remote_path(&request.remote_path)?;
    if request.upload_bytes.len() > UPLOAD_LIMIT {
        return Err(TransportError::TooLarge);
    }
    if let Some(mode) = request.mode {
        if mode > 0o7777 {
            return Err(TransportError::InvalidUsage(
                "invalid POSIX file mode".to_string(),
            ));
        }
    }
    let sudo_secret = if request.use_sudo {
        Some(resolve_sudo_password(&request.secret)?)
    } else {
        None
    };
    let timeout_dur = Duration::from_secs(clamp_ssh_timeout(request.timeout_secs));

    let (session, host_fp) = connect_and_authenticate(
        &origin,
        &host,
        port,
        &request.pinned_host_keys,
        &request.secret,
        timeout_dur,
    )
    .await?;

    let op_res = timeout(timeout_dur, async {
        let sftp = open_sftp_session(&session).await?;
        let target_path = if request.use_sudo {
            generate_remote_staging_path()
        } else {
            request.remote_path.clone()
        };

        let effective_mode = request.mode.unwrap_or(0o600) & 0o7777;
        let open_flags = if request.use_sudo {
            OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE
        } else {
            OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE
        };
        let open_mode = if request.use_sudo {
            0o600
        } else {
            effective_mode
        };
        let open_attrs = FileAttributes {
            permissions: Some(open_mode),
            ..Default::default()
        };

        let write_res: Result<(), TransportError> = async {
            let mut file = sftp
                .open_with_flags_and_attributes(&target_path, open_flags, open_attrs.clone())
                .await
                .map_err(|e| TransportError::Unavailable(format!("SFTP open failed: {e}")))?;

            // Enforce permissions on the open handle (FSETSTAT) BEFORE writing any payload bytes
            // so server umask or pre-existing files never expose uploaded contents.
            file.set_metadata(open_attrs)
                .await
                .map_err(|e| TransportError::Unavailable(format!("SFTP chmod failed: {e}")))?;

            file.write_all(&request.upload_bytes)
                .await
                .map_err(|e| TransportError::Unavailable(format!("SFTP write failed: {e}")))?;
            file.flush()
                .await
                .map_err(|e| TransportError::Unavailable(format!("SFTP flush failed: {e}")))?;
            file.shutdown()
                .await
                .map_err(|e| TransportError::Unavailable(format!("SFTP close failed: {e}")))?;
            Ok(())
        }
        .await;

        if let Err(err) = write_res {
            if request.use_sudo {
                let _ = sftp.remove_file(&target_path).await;
            }
            let _ = sftp.close().await;
            return Err(err);
        }

        if request.use_sudo {
            let token = generate_sudo_prompt_token();
            let mode_cmd = format!(
                " && chmod {:04o} {}",
                effective_mode,
                shell_quote(&request.remote_path)
            );
            let move_cmd = format!(
                "sudo -S -p {} -- /bin/sh -lc {}",
                shell_quote(&format!("{token}:")),
                shell_quote(&format!(
                    "mv -f {} {}{}",
                    shell_quote(&target_path),
                    shell_quote(&request.remote_path),
                    mode_cmd
                ))
            );
            let res =
                run_ssh_command_channel(&session, &move_cmd, Some(&token), sudo_secret.as_ref())
                    .await;
            match res {
                Ok((code, stdout_raw, stderr_raw, channel_truncated)) => {
                    let _ = sftp.close().await;
                    let raw_secrets = ssh_raw_secrets(&request.secret, sudo_secret.as_ref());
                    let secret_refs: Vec<&str> = raw_secrets.iter().map(String::as_str).collect();
                    let (stdout, out_trunc) =
                        scrub_multiline_output(&stdout_raw, &secret_refs, MAX_SSH_OUTPUT_BYTES);
                    let (stderr, err_trunc) =
                        scrub_multiline_output(&stderr_raw, &secret_refs, MAX_SSH_OUTPUT_BYTES);
                    return Ok(SshResultResponse {
                        exit_code: code,
                        stdout,
                        stderr,
                        bytes: None,
                        truncated: channel_truncated || out_trunc || err_trunc,
                        host_key_fingerprint: Some(host_fp.clone()),
                    });
                }
                Err(err) => {
                    let _ = sftp.remove_file(&target_path).await;
                    let _ = sftp.close().await;
                    return Err(err);
                }
            }
        }

        let _ = sftp.close().await;
        Ok(SshResultResponse {
            exit_code: Some(0),
            stdout: String::new(),
            stderr: String::new(),
            bytes: None,
            truncated: false,
            host_key_fingerprint: Some(host_fp.clone()),
        })
    })
    .await;

    let _ = session
        .disconnect(russh::Disconnect::ByApplication, "", "en")
        .await;

    match op_res {
        Ok(res) => res,
        Err(_) => Err(TransportError::Timeout),
    }
}

/// Downloads raw bytes over SFTP (or `sudo cat` when `use_sudo` is `true`), capped at `max_bytes`.
pub async fn ssh_download(
    request: &SshDownloadRequest,
) -> Result<SshResultResponse, TransportError> {
    let (origin, host, port) = normalize_ssh_origin(&request.origin, &request.host, request.port)?;
    validate_remote_path(&request.remote_path)?;
    let sudo_secret = if request.use_sudo {
        Some(resolve_sudo_password(&request.secret)?)
    } else {
        None
    };
    let timeout_dur = Duration::from_secs(clamp_ssh_timeout(request.timeout_secs));

    let (session, host_fp) = connect_and_authenticate(
        &origin,
        &host,
        port,
        &request.pinned_host_keys,
        &request.secret,
        timeout_dur,
    )
    .await?;

    let op_res = timeout(timeout_dur, async {
        if request.use_sudo {
            let token = generate_sudo_prompt_token();
            let cmd = format!(
                "sudo -S -p {} -- cat -- {}",
                shell_quote(&format!("{token}:")),
                shell_quote(&request.remote_path)
            );
            let (code, stdout_raw, stderr_raw, truncated) = run_ssh_command_bytes_channel(
                &session,
                &cmd,
                Some(&token),
                sudo_secret.as_ref(),
                request.max_bytes,
            )
            .await?;
            let raw_secrets = ssh_raw_secrets(&request.secret, sudo_secret.as_ref());
            let secret_refs: Vec<&str> = raw_secrets.iter().map(String::as_str).collect();
            let (stderr, _) = scrub_multiline_output(
                &String::from_utf8_lossy(&stderr_raw),
                &secret_refs,
                MAX_SSH_OUTPUT_BYTES,
            );
            if code != Some(0) {
                return Ok(SshResultResponse {
                    exit_code: code,
                    stdout: String::new(),
                    stderr,
                    bytes: None,
                    truncated: false,
                    host_key_fingerprint: Some(host_fp.clone()),
                });
            }
            return Ok(SshResultResponse {
                exit_code: Some(0),
                stdout: String::new(),
                stderr,
                bytes: Some(stdout_raw),
                truncated,
                host_key_fingerprint: Some(host_fp.clone()),
            });
        }

        let sftp = open_sftp_session(&session).await?;
        let mut file = sftp
            .open_with_flags(&request.remote_path, OpenFlags::READ)
            .await
            .map_err(|e| TransportError::Unavailable(format!("SFTP open failed: {e}")))?;

        let mut downloaded = Vec::new();
        let mut truncated = false;
        let mut chunk = [0u8; 16_384];
        loop {
            let n = file
                .read(&mut chunk)
                .await
                .map_err(|e| TransportError::Unavailable(format!("SFTP read failed: {e}")))?;
            if n == 0 {
                break;
            }
            let remaining = request.max_bytes.saturating_sub(downloaded.len());
            if remaining == 0 {
                truncated = true;
                break;
            }
            if n > remaining {
                downloaded.extend_from_slice(&chunk[..remaining]);
                truncated = true;
                break;
            }
            downloaded.extend_from_slice(&chunk[..n]);
        }
        let _ = file.shutdown().await;
        let _ = sftp.close().await;

        Ok(SshResultResponse {
            exit_code: Some(0),
            stdout: String::new(),
            stderr: String::new(),
            bytes: Some(downloaded),
            truncated,
            host_key_fingerprint: Some(host_fp.clone()),
        })
    })
    .await;

    let _ = session
        .disconnect(russh::Disconnect::ByApplication, "", "en")
        .await;

    match op_res {
        Ok(res) => res,
        Err(_) => Err(TransportError::Timeout),
    }
}

async fn open_sftp_session(
    session: &Handle<SshClientHandler>,
) -> Result<SftpSession, TransportError> {
    let channel = session
        .channel_open_session()
        .await
        .map_err(|e| TransportError::Unavailable(format!("SSH channel open failed: {e}")))?;
    channel
        .request_subsystem(true, "sftp")
        .await
        .map_err(|e| TransportError::Unavailable(format!("SFTP subsystem request failed: {e}")))?;
    SftpSession::new(channel.into_stream())
        .await
        .map_err(|e| TransportError::Unavailable(format!("SFTP session handshake failed: {e}")))
}

async fn run_ssh_command_channel(
    session: &Handle<SshClientHandler>,
    command: &str,
    sudo_prompt_token: Option<&str>,
    sudo_password: Option<&Zeroizing<String>>,
) -> Result<(Option<i32>, String, String, bool), TransportError> {
    let (code, stdout_bytes, stderr_bytes, truncated) = run_ssh_command_bytes_channel(
        session,
        command,
        sudo_prompt_token,
        sudo_password,
        MAX_SSH_OUTPUT_BYTES,
    )
    .await?;
    Ok((
        code,
        String::from_utf8_lossy(&stdout_bytes).into_owned(),
        String::from_utf8_lossy(&stderr_bytes).into_owned(),
        truncated,
    ))
}

async fn run_ssh_command_bytes_channel(
    session: &Handle<SshClientHandler>,
    command: &str,
    sudo_prompt_token: Option<&str>,
    sudo_password: Option<&Zeroizing<String>>,
    max_stdout_bytes: usize,
) -> Result<(Option<i32>, Vec<u8>, Vec<u8>, bool), TransportError> {
    let mut channel = session
        .channel_open_session()
        .await
        .map_err(|e| TransportError::Unavailable(format!("SSH channel open failed: {e}")))?;

    channel
        .exec(true, command)
        .await
        .map_err(|e| TransportError::Unavailable(format!("SSH exec request failed: {e}")))?;

    let mut stdout_buf = Vec::new();
    let mut stderr_buf = Vec::new();
    let mut exit_code: Option<i32> = None;
    let mut truncated = false;
    let mut sudo_sent = false;
    let prompt_marker = sudo_prompt_token.map(|t| format!("{t}:"));

    while let Some(msg) = channel.wait().await {
        match msg {
            ChannelMsg::Data { data } => {
                let remaining = max_stdout_bytes.saturating_sub(stdout_buf.len());
                if remaining == 0 {
                    truncated = true;
                } else if data.len() > remaining {
                    stdout_buf.extend_from_slice(&data[..remaining]);
                    truncated = true;
                } else {
                    stdout_buf.extend_from_slice(&data);
                }
            }
            ChannelMsg::ExtendedData { data, ext } => {
                if ext == 1 {
                    let remaining = MAX_SSH_OUTPUT_BYTES.saturating_sub(stderr_buf.len());
                    if remaining == 0 {
                        truncated = true;
                    } else if data.len() > remaining {
                        stderr_buf.extend_from_slice(&data[..remaining]);
                        truncated = true;
                    } else {
                        stderr_buf.extend_from_slice(&data);
                    }

                    if !sudo_sent {
                        if let (Some(marker), Some(pw)) = (&prompt_marker, sudo_password) {
                            let stderr_lossy = String::from_utf8_lossy(&stderr_buf);
                            if stderr_lossy.contains(marker.as_str()) {
                                sudo_sent = true;
                                let line = Zeroizing::new(format!("{}\n", pw.as_str()));
                                channel
                                    .data(Cursor::new(line.as_bytes()))
                                    .await
                                    .map_err(|e| {
                                        TransportError::Unavailable(format!(
                                            "failed to send sudo password on stdin: {e}"
                                        ))
                                    })?;
                            }
                        }
                    }
                }
            }
            ChannelMsg::ExitStatus { exit_status } => {
                exit_code = Some(i32::try_from(exit_status).unwrap_or(-1));
            }
            ChannelMsg::ExitSignal { .. } if exit_code.is_none() => {
                exit_code = Some(-1);
            }
            _ => {}
        }
    }

    if let Some(marker) = &prompt_marker {
        let cleaned = String::from_utf8_lossy(&stderr_buf).replace(marker.as_str(), "");
        stderr_buf = cleaned.into_bytes();
    }

    Ok((exit_code, stdout_buf, stderr_buf, truncated))
}

fn clamp_ssh_timeout(secs: u64) -> u64 {
    if secs == 0 {
        DEFAULT_SSH_TIMEOUT_SECS
    } else {
        secs.min(MAX_SSH_TIMEOUT)
    }
}

fn validate_ssh_command(cmd: &str) -> Result<(), TransportError> {
    if cmd.trim().is_empty() || cmd.len() > MAX_SSH_COMMAND_BYTES || cmd.contains('\0') {
        return Err(TransportError::InvalidUsage(
            "SSH command must be non-empty, <= 65536 bytes, and contain no NUL bytes".to_string(),
        ));
    }
    Ok(())
}

fn validate_remote_path(path: &str) -> Result<(), TransportError> {
    if path.is_empty() || path.len() > MAX_REMOTE_PATH_BYTES || path.contains(['\r', '\n', '\0']) {
        return Err(TransportError::InvalidUsage(
            "invalid remote SSH/SFTP file path".to_string(),
        ));
    }
    Ok(())
}

fn resolve_sudo_password(secret: &SecretMaterial) -> Result<Zeroizing<String>, TransportError> {
    let pw = secret
        .custom_attributes
        .get("sudo_password")
        .filter(|s| !s.is_empty())
        .unwrap_or(&secret.password);
    if pw.is_empty() {
        return Err(TransportError::InvalidUsage(
            "sudo requested but no password is available on entry".to_string(),
        ));
    }
    if pw.contains(['\r', '\n', '\0']) {
        return Err(TransportError::InvalidUsage(
            "sudo password contains forbidden newline or NUL character".to_string(),
        ));
    }
    Ok(pw.clone())
}

fn generate_sudo_prompt_token() -> String {
    let mut nonce = [0u8; 16];
    OsRng.fill_bytes(&mut nonce);
    format!("__KEEPER_SUDO_{}__", hex::encode(nonce))
}

fn generate_remote_staging_path() -> String {
    let mut nonce = [0u8; 12];
    OsRng.fill_bytes(&mut nonce);
    format!("/tmp/.keeper-upload-{}", hex::encode(nonce))
}

fn shell_quote(arg: &str) -> String {
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('\'');
    for ch in arg.chars() {
        if ch == '\'' {
            out.push_str("'\"'\"'");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

fn push_secret_with_lines(out: &mut Vec<String>, value: &str) {
    if value.is_empty() {
        return;
    }
    out.push(value.to_owned());
    if value.contains('\n') || value.contains('\r') {
        for line in value.lines() {
            let trimmed = line.trim();
            if trimmed.len() >= 4
                && !trimmed.starts_with("-----BEGIN ")
                && !trimmed.starts_with("-----END ")
            {
                out.push(trimmed.to_owned());
            }
        }
    }
}

fn ssh_raw_secrets(
    secret: &SecretMaterial,
    sudo_password: Option<&Zeroizing<String>>,
) -> Vec<String> {
    let mut raw: Vec<String> = Vec::new();
    push_secret_with_lines(&mut raw, secret.password.as_str());
    if let Some(totp) = &secret.totp_code {
        push_secret_with_lines(&mut raw, totp.as_str());
    }
    for v in secret.custom_attributes.values() {
        push_secret_with_lines(&mut raw, v.as_str());
    }
    if let Some(pk) = &secret.ssh_private_key {
        push_secret_with_lines(&mut raw, pk.as_str());
    }
    if let Some(pp) = &secret.ssh_passphrase {
        push_secret_with_lines(&mut raw, pp.as_str());
    }
    for v in &secret.forbidden_variants {
        push_secret_with_lines(&mut raw, v.as_str());
    }
    if let Some(sp) = sudo_password {
        push_secret_with_lines(&mut raw, sp.as_str());
    }
    raw
}

/// Returns `true` when raw downloaded bytes contain any protected secret material or its
/// derived encodings (matching Linux `ssh_transport.py:_contains_forbidden_bytes`).
pub fn contains_forbidden_bytes(
    data: &[u8],
    secret: &SecretMaterial,
    sudo_password: Option<&Zeroizing<String>>,
) -> bool {
    if data.is_empty() {
        return false;
    }
    let raw_secrets = ssh_raw_secrets(secret, sudo_password);
    let variants = forbidden_variants(raw_secrets.iter().map(String::as_str));
    if variants.is_empty() {
        return false;
    }
    let lossy = String::from_utf8_lossy(data);
    for variant in &variants {
        let needle = variant.as_bytes();
        if needle.is_empty() {
            continue;
        }
        if data.windows(needle.len()).any(|w| w == needle) || lossy.contains(variant.as_str()) {
            return true;
        }
    }
    false
}
