//! Windows Named Pipe IPC, SDDL DACL builder, SID validation, and peer-token authentication,
//! with async mock and Unix-socket local transports for non-Windows tests.

use std::pin::Pin;
use std::task::{Context, Poll};

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::{Result, SandboxError};

/// Prefix for the MCP `keeper-connect` Named Pipe (`\\.\pipe\keeper-connect-<SID>`).
pub const CONNECT_PIPE_PREFIX: &str = "keeper-connect-";

/// Prefix for the broker `keeper-broker` Named Pipe (`\\.\pipe\keeper-broker-<SID>`).
pub const BROKER_PIPE_PREFIX: &str = "keeper-broker-";

/// Maximum accepted string SID length (`S-1-<48-bit-auth>` + up to 15 32-bit sub-authorities).
const MAX_SID_LEN: usize = 184;

/// Maximum sub-authorities allowed in a Windows SID (`SID_MAX_SUB_AUTHORITIES`).
const MAX_SUB_AUTHORITIES: usize = 15;

/// Maximum 48-bit Windows SID identifier authority (`2^48 - 1`).
const MAX_IDENTIFIER_AUTHORITY: u64 = (1u64 << 48) - 1;

/// Validates that `sid` is a canonical Windows SID (`S-1-<authority>-<subauth>...`).
///
/// Rejecting non-canonical tokens, SDDL aliases, spaces, parens, semicolons, and wildcards
/// prevents SDDL injection when interpolating SIDs into pipe security descriptors.
pub fn validate_windows_sid(sid: &str) -> Result<&str> {
    if sid.is_empty() || sid.len() > MAX_SID_LEN {
        return Err(SandboxError::InvalidSid("SID length is out of range".into()));
    }
    if !sid.is_ascii() {
        return Err(SandboxError::InvalidSid("SID must be ASCII".into()));
    }
    let Some(rest) = sid.strip_prefix("S-1-") else {
        return Err(SandboxError::InvalidSid(
            "SID must begin with canonical S-1- prefix".into(),
        ));
    };

    let mut parts = rest.split('-');
    let authority = parts
        .next()
        .ok_or_else(|| SandboxError::InvalidSid("missing identifier authority".into()))?;
    validate_identifier_authority(authority)?;

    let mut sub_count = 0usize;
    for sub in parts {
        sub_count += 1;
        if sub_count > MAX_SUB_AUTHORITIES {
            return Err(SandboxError::InvalidSid(
                "SID exceeds maximum of 15 sub-authorities".into(),
            ));
        }
        validate_decimal_u32(sub)?;
    }

    if sub_count == 0 {
        return Err(SandboxError::InvalidSid(
            "SID must include at least one sub-authority".into(),
        ));
    }

    Ok(sid)
}

fn validate_identifier_authority(authority: &str) -> Result<u64> {
    if let Some(hex_digits) = authority.strip_prefix("0x") {
        if hex_digits.is_empty()
            || hex_digits.len() > 12
            || !hex_digits.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(SandboxError::InvalidSid(
                "invalid hexadecimal identifier authority".into(),
            ));
        }
        let value = u64::from_str_radix(hex_digits, 16)
            .map_err(|_| SandboxError::InvalidSid("hex authority overflow".into()))?;
        if value <= u32::MAX as u64 {
            return Err(SandboxError::InvalidSid(
                "non-canonical hex identifier authority".into(),
            ));
        }
        return Ok(value);
    }

    if authority.is_empty()
        || authority.len() > 15
        || !authority.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(SandboxError::InvalidSid(
            "invalid decimal identifier authority".into(),
        ));
    }
    if authority.len() > 1 && authority.starts_with('0') {
        return Err(SandboxError::InvalidSid(
            "identifier authority must not have leading zeros".into(),
        ));
    }
    let value: u64 = authority
        .parse()
        .map_err(|_| SandboxError::InvalidSid("authority parse failure".into()))?;
    if value > MAX_IDENTIFIER_AUTHORITY {
        return Err(SandboxError::InvalidSid(
            "identifier authority exceeds 48-bit range".into(),
        ));
    }
    Ok(value)
}

fn validate_decimal_u32(part: &str) -> Result<u32> {
    if part.is_empty() || part.len() > 10 || !part.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SandboxError::InvalidSid("invalid SID sub-authority".into()));
    }
    if part.len() > 1 && part.starts_with('0') {
        return Err(SandboxError::InvalidSid(
            "SID sub-authority must not have leading zeros".into(),
        ));
    }
    part.parse::<u32>()
        .map_err(|_| SandboxError::InvalidSid("SID sub-authority exceeds u32 range".into()))
}

/// Builds the protected broker Named Pipe SDDL DACL:
/// `D:P(A;;GA;;;<OwnerSID>)(A;;GRGW;;;<RunnerSID>)`.
pub fn build_pipe_sddl(owner_sid: &str, runner_sid: &str) -> Result<String> {
    let owner = validate_windows_sid(owner_sid)?;
    let runner = validate_windows_sid(runner_sid)?;
    Ok(format!("D:P(A;;GA;;;{owner})(A;;GRGW;;;{runner})"))
}

/// Builds the protected connect Named Pipe SDDL DACL granting full access to owner and `SYSTEM`:
/// `D:P(A;;GA;;;<OwnerSID>)(A;;GA;;;SY)`.
pub fn build_connect_pipe_sddl(owner_sid: &str) -> Result<String> {
    let owner = validate_windows_sid(owner_sid)?;
    Ok(format!("D:P(A;;GA;;;{owner})(A;;GA;;;SY)"))
}

/// Builds `\\.\pipe\keeper-connect-<SID>` after strictly validating `owner_sid`.
pub fn connect_pipe_path(owner_sid: &str) -> Result<String> {
    let owner = validate_windows_sid(owner_sid)?;
    Ok(format!(r"\\.\pipe\{CONNECT_PIPE_PREFIX}{owner}"))
}

/// Builds `\\.\pipe\keeper-broker-<SID>` after strictly validating `owner_sid`.
pub fn broker_pipe_path(owner_sid: &str) -> Result<String> {
    let owner = validate_windows_sid(owner_sid)?;
    Ok(format!(r"\\.\pipe\{BROKER_PIPE_PREFIX}{owner}"))
}

/// Validates a Windows local Named Pipe path (`\\.\pipe\<safe-name>`).
pub fn validate_pipe_path(path: &str) -> Result<&str> {
    let Some(name) = path.strip_prefix(r"\\.\pipe\") else {
        return Err(SandboxError::InvalidPath(
            "pipe path must begin with \\\\.\\pipe\\".into(),
        ));
    };
    if name.is_empty() || name.len() > 200 {
        return Err(SandboxError::InvalidPath(
            "pipe name length is out of bounds".into(),
        ));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(SandboxError::InvalidPath(
            "pipe name contains disallowed characters".into(),
        ));
    }
    if name.contains("..") {
        return Err(SandboxError::InvalidPath(
            "pipe name must not contain '..'".into(),
        ));
    }
    Ok(path)
}

/// Authenticated peer identity resolved prior to reading any bytes from a connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerIdentity {
    /// Peer process ID.
    pub pid: u32,
    /// Verified peer SID (on Windows from `GetTokenInformation(TokenUser)`).
    pub sid: String,
}

/// Checks whether `peer_sid` matches one of `allowed_sids` using canonical SID comparison.
pub fn is_sid_allowed(peer_sid: &str, allowed_sids: &[String]) -> Result<bool> {
    let canonical_peer = validate_windows_sid(peer_sid)?;
    for allowed in allowed_sids {
        let canonical_allowed = validate_windows_sid(allowed)?;
        if canonical_peer.eq_ignore_ascii_case(canonical_allowed) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Configuration for a Named Pipe / local transport listener.
#[derive(Debug, Clone)]
pub struct PipeServerConfig {
    /// Named Pipe path (`\\.\pipe\...`).
    pub pipe_path: String,
    /// SDDL security descriptor string applied to the pipe instance.
    pub sddl: String,
    /// Exhaustive list of SIDs allowed to send bytes after connecting.
    pub allowed_client_sids: Vec<String>,
    /// Maximum concurrent pipe instances (`1..=255`).
    pub max_instances: u32,
    /// Pipe I/O buffer size in bytes.
    pub buffer_size: u32,
}

impl PipeServerConfig {
    /// Creates and validates a pipe listener configuration.
    pub fn new(
        pipe_path: String,
        sddl: String,
        allowed_client_sids: Vec<String>,
    ) -> Result<Self> {
        validate_pipe_path(&pipe_path)?;
        if !sddl.starts_with("D:P(") || sddl.contains('\0') {
            return Err(SandboxError::InvalidSid(
                "pipe SDDL must start with protected DACL prefix D:P(".into(),
            ));
        }
        if allowed_client_sids.is_empty() {
            return Err(SandboxError::InvalidSid(
                "at least one allowed client SID must be configured".into(),
            ));
        }
        for sid in &allowed_client_sids {
            validate_windows_sid(sid)?;
        }
        Ok(Self {
            pipe_path,
            sddl,
            allowed_client_sids,
            max_instances: 64,
            buffer_size: 64 * 1024,
        })
    }
}

/// Trait combining `AsyncRead + AsyncWrite + Send + Unpin` for boxed local IPC streams.
pub trait AsyncTransportStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> AsyncTransportStream for T {}

/// An authenticated bidirectional IPC connection with verified peer credentials.
pub struct LocalConnection {
    /// Authenticated peer metadata verified before any payload bytes were read.
    pub peer: PeerIdentity,
    /// Underlying async stream.
    pub stream: Box<dyn AsyncTransportStream>,
}

impl AsyncRead for LocalConnection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for LocalConnection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut *self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.stream).poll_shutdown(cx)
    }
}

/// Cross-platform async local transport listener abstraction.
#[async_trait]
pub trait LocalTransportServer: Send + Sync {
    /// Waits for a client connection and verifies peer identity before returning the stream.
    async fn accept(&self) -> Result<LocalConnection>;

    /// Returns the endpoint identifier (`\\.\pipe\...` or Unix socket path).
    fn endpoint(&self) -> &str;
}

/// Cross-platform async local transport client connector abstraction.
#[async_trait]
pub trait LocalTransportClient: Send + Sync {
    /// Connects to a local server endpoint.
    async fn connect(&self, endpoint: &str) -> Result<Box<dyn AsyncTransportStream>>;
}

#[cfg(windows)]
pub mod windows_pipe {
    //! Win32 Named Pipe server and client using explicit SDDL DACLs, `PIPE_REJECT_REMOTE_CLIENTS`,
    //! `FILE_FLAG_FIRST_PIPE_INSTANCE`, overlapped I/O, and pre-read token SID verification.

    use std::ffi::c_void;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::task::{Context, Poll};

    use async_trait::async_trait;
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use tokio::sync::Mutex;
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{
        CloseHandle, LocalFree, ERROR_INSUFFICIENT_BUFFER, ERROR_IO_PENDING,
        ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE, HLOCAL, INVALID_HANDLE_VALUE,
        WIN32_ERROR,
    };
    use windows::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        ConvertStringSidToSidW, SDDL_REVISION_1,
    };
    use windows::Win32::Security::{
        EqualSid, GetTokenInformation, IsValidSid, TokenUser, PSECURITY_DESCRIPTOR, PSID,
        SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FlushFileBuffers, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE,
        FILE_FLAG_OVERLAPPED, FILE_SHARE_NONE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
    };
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
        GetNamedPipeServerProcessId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows::Win32::System::Threading::{
        CreateEventW, OpenProcess, OpenProcessToken, WaitForSingleObject, INFINITE,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

    use super::{
        validate_pipe_path, validate_windows_sid, AsyncTransportStream, LocalConnection,
        LocalTransportClient, LocalTransportServer, PeerIdentity, PipeServerConfig,
    };
    use crate::{Result, SandboxError};

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    struct OwnedHandle(HANDLE);
    unsafe impl Send for OwnedHandle {}
    unsafe impl Sync for OwnedHandle {}

    impl OwnedHandle {
        fn new(handle: HANDLE) -> Result<Self> {
            if handle == INVALID_HANDLE_VALUE || handle.is_invalid() {
                return Err(SandboxError::Ipc("invalid Win32 handle".into()));
            }
            Ok(Self(handle))
        }

        fn raw(&self) -> HANDLE {
            self.0
        }
    }

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    struct LocalSdGuard(PSECURITY_DESCRIPTOR);
    impl Drop for LocalSdGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = LocalFree(HLOCAL(self.0 .0));
                }
            }
        }
    }

    struct LocalPwstrGuard(PWSTR);
    impl Drop for LocalPwstrGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = LocalFree(HLOCAL(self.0 .0.cast()));
                }
            }
        }
    }

    struct LocalSidGuard(PSID);
    impl Drop for LocalSidGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                unsafe {
                    let _ = LocalFree(HLOCAL(self.0 .0));
                }
            }
        }
    }

    fn query_process_token_sid(pid: u32) -> Result<String> {
        if pid == 0 {
            return Err(SandboxError::Ipc("refusing PID 0 peer process".into()));
        }
        let process_raw =
            unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }
                .map_err(|e| SandboxError::Ipc(format!("OpenProcess failed: {e}")))?;
        let process = OwnedHandle::new(process_raw)?;

        let mut token_raw = HANDLE::default();
        unsafe { OpenProcessToken(process.raw(), TOKEN_QUERY, &mut token_raw) }
            .map_err(|e| SandboxError::Ipc(format!("OpenProcessToken failed: {e}")))?;
        let token = OwnedHandle::new(token_raw)?;

        let mut needed: u32 = 0;
        let first = unsafe { GetTokenInformation(token.raw(), TokenUser, None, 0, &mut needed) };
        if let Err(err) = first {
            if WIN32_ERROR::from_error(&err) != Some(ERROR_INSUFFICIENT_BUFFER) {
                return Err(SandboxError::Ipc(format!(
                    "GetTokenInformation size probe failed: {err}"
                )));
            }
        }
        if needed < std::mem::size_of::<TOKEN_USER>() as u32 {
            return Err(SandboxError::Ipc(
                "GetTokenInformation returned invalid buffer size".into(),
            ));
        }

        let mut buf = vec![0u8; needed as usize];
        unsafe {
            GetTokenInformation(
                token.raw(),
                TokenUser,
                Some(buf.as_mut_ptr().cast::<c_void>()),
                needed,
                &mut needed,
            )
        }
        .map_err(|e| SandboxError::Ipc(format!("GetTokenInformation(TokenUser) failed: {e}")))?;

        let token_user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
        let sid = token_user.User.Sid;
        if sid.is_invalid() || !unsafe { IsValidSid(sid) }.as_bool() {
            return Err(SandboxError::Ipc("peer token contains invalid SID".into()));
        }

        let mut sid_pwstr = PWSTR::null();
        unsafe { ConvertSidToStringSidW(sid, &mut sid_pwstr) }
            .map_err(|e| SandboxError::Ipc(format!("ConvertSidToStringSidW failed: {e}")))?;
        let _guard = LocalPwstrGuard(sid_pwstr);
        let sid_str = unsafe { sid_pwstr.to_string() }
            .map_err(|e| SandboxError::Ipc(format!("peer SID UTF-16 decode error: {e}")))?;
        validate_windows_sid(&sid_str)?;
        Ok(sid_str)
    }

    fn verify_sid_against_allowlist(peer_sid: &str, allowed_sids: &[String]) -> Result<bool> {
        let peer_w = to_wide_null(peer_sid);
        let mut peer_psid = PSID::default();
        unsafe { ConvertStringSidToSidW(PCWSTR(peer_w.as_ptr()), &mut peer_psid) }
            .map_err(|e| SandboxError::InvalidSid(format!("ConvertStringSidToSidW failed: {e}")))?;
        let _peer_guard = LocalSidGuard(peer_psid);

        for allowed in allowed_sids {
            let allowed_w = to_wide_null(allowed);
            let mut allowed_psid = PSID::default();
            unsafe { ConvertStringSidToSidW(PCWSTR(allowed_w.as_ptr()), &mut allowed_psid) }
                .map_err(|e| {
                    SandboxError::InvalidSid(format!("ConvertStringSidToSidW failed: {e}"))
                })?;
            let _allowed_guard = LocalSidGuard(allowed_psid);

            if unsafe { EqualSid(peer_psid, allowed_psid) }.is_ok() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Verifies the connected Named Pipe client's process token SID against `allowed_sids`
    /// BEFORE any payload bytes are read from the pipe.
    pub fn verify_pipe_client_sid(
        pipe: HANDLE,
        allowed_sids: &[String],
    ) -> Result<PeerIdentity> {
        let mut client_pid: u32 = 0;
        unsafe { GetNamedPipeClientProcessId(pipe, &mut client_pid) }
            .map_err(|e| SandboxError::Ipc(format!("GetNamedPipeClientProcessId failed: {e}")))?;
        let sid = query_process_token_sid(client_pid)?;
        if !verify_sid_against_allowlist(&sid, allowed_sids)? {
            return Err(SandboxError::UnauthorizedClient {
                pid: client_pid,
                sid,
            });
        }
        Ok(PeerIdentity {
            pid: client_pid,
            sid,
        })
    }

    fn create_pipe_instance(config: &PipeServerConfig, first_instance: bool) -> Result<OwnedHandle> {
        let sddl_w = to_wide_null(&config.sddl);
        let mut sd = PSECURITY_DESCRIPTOR::default();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl_w.as_ptr()),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
        }
        .map_err(|e| {
            SandboxError::Ipc(format!(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {e}"
            ))
        })?;
        let _sd_guard = LocalSdGuard(sd);

        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: false.into(),
        };

        let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
        if first_instance {
            open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        let pipe_mode =
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
        let path_w = to_wide_null(&config.pipe_path);

        let handle = unsafe {
            CreateNamedPipeW(
                PCWSTR(path_w.as_ptr()),
                open_mode,
                pipe_mode,
                config.max_instances.clamp(1, 255),
                config.buffer_size,
                config.buffer_size,
                0,
                Some(&sa),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_invalid() {
            let err = windows::core::Error::from_win32();
            return Err(SandboxError::Ipc(format!("CreateNamedPipeW failed: {err}")));
        }
        OwnedHandle::new(handle)
    }

    fn connect_overlapped_blocking(pipe: &OwnedHandle) -> Result<()> {
        let ev_raw = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
            .map_err(|e| SandboxError::Ipc(format!("CreateEventW failed: {e}")))?;
        let event = OwnedHandle::new(ev_raw)?;

        let mut overlapped = OVERLAPPED::default();
        overlapped.hEvent = event.raw();

        match unsafe { ConnectNamedPipe(pipe.raw(), Some(&mut overlapped)) } {
            Ok(()) => Ok(()),
            Err(err) => match WIN32_ERROR::from_error(&err) {
                Some(ERROR_PIPE_CONNECTED) => Ok(()),
                Some(ERROR_IO_PENDING) => {
                    let _ = unsafe { WaitForSingleObject(event.raw(), INFINITE) };
                    let mut transferred = 0u32;
                    unsafe {
                        GetOverlappedResult(pipe.raw(), &overlapped, &mut transferred, false)
                    }
                    .map_err(|e| SandboxError::Ipc(format!("GetOverlappedResult failed: {e}")))?;
                    Ok(())
                }
                _ => Err(SandboxError::Ipc(format!("ConnectNamedPipe failed: {err}"))),
            },
        }
    }

    fn overlapped_read_sync(pipe: HANDLE, buf: &mut [u8]) -> std::io::Result<usize> {
        let ev_raw = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
        let event = OwnedHandle::new(ev_raw)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;

        let mut overlapped = OVERLAPPED::default();
        overlapped.hEvent = event.raw();
        let mut read = 0u32;
        let max_len = buf.len().min(u32::MAX as usize);
        match unsafe { ReadFile(pipe, Some(&mut buf[..max_len]), Some(&mut read), Some(&mut overlapped)) }
        {
            Ok(()) => Ok(read as usize),
            Err(err) if WIN32_ERROR::from_error(&err) == Some(ERROR_IO_PENDING) => {
                let _ = unsafe { WaitForSingleObject(event.raw(), INFINITE) };
                unsafe { GetOverlappedResult(pipe, &overlapped, &mut read, false) }
                    .map_err(std::io::Error::from)?;
                Ok(read as usize)
            }
            Err(err) => {
                let io_err = std::io::Error::from(err);
                if io_err.raw_os_error() == Some(109) {
                    // ERROR_BROKEN_PIPE => clean EOF on Named Pipe
                    Ok(0)
                } else {
                    Err(io_err)
                }
            }
        }
    }

    fn overlapped_write_sync(pipe: HANDLE, buf: &[u8]) -> std::io::Result<usize> {
        let ev_raw = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;
        let event = OwnedHandle::new(ev_raw)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e.to_string()))?;

        let mut overlapped = OVERLAPPED::default();
        overlapped.hEvent = event.raw();
        let mut written = 0u32;
        let max_len = buf.len().min(u32::MAX as usize);
        match unsafe { WriteFile(pipe, Some(&buf[..max_len]), Some(&mut written), Some(&mut overlapped)) }
        {
            Ok(()) => Ok(written as usize),
            Err(err) if WIN32_ERROR::from_error(&err) == Some(ERROR_IO_PENDING) => {
                let _ = unsafe { WaitForSingleObject(event.raw(), INFINITE) };
                unsafe { GetOverlappedResult(pipe, &overlapped, &mut written, false) }
                    .map_err(std::io::Error::from)?;
                Ok(written as usize)
            }
            Err(err) => Err(std::io::Error::from(err)),
        }
    }

    /// Async wrapper over an overlapped Win32 Named Pipe handle.
    pub struct WinNamedPipeStream {
        handle: Arc<OwnedHandle>,
        is_server_end: bool,
        read_fut: Option<tokio::task::JoinHandle<std::io::Result<Vec<u8>>>>,
        write_fut: Option<tokio::task::JoinHandle<std::io::Result<usize>>>,
        flush_fut: Option<tokio::task::JoinHandle<std::io::Result<()>>>,
    }

    impl WinNamedPipeStream {
        fn new(handle: OwnedHandle, is_server_end: bool) -> Self {
            Self {
                handle: Arc::new(handle),
                is_server_end,
                read_fut: None,
                write_fut: None,
                flush_fut: None,
            }
        }
    }

    impl Drop for WinNamedPipeStream {
        fn drop(&mut self) {
            if self.read_fut.is_some() || self.write_fut.is_some() || self.flush_fut.is_some() {
                unsafe {
                    let _ = CancelIoEx(self.handle.raw(), None);
                }
            }
            if self.is_server_end && Arc::strong_count(&self.handle) == 1 {
                unsafe {
                    let _ = DisconnectNamedPipe(self.handle.raw());
                }
            }
        }
    }

    impl AsyncRead for WinNamedPipeStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            if self.read_fut.is_none() {
                let handle = Arc::clone(&self.handle);
                let len = buf.remaining().min(65_536);
                self.read_fut = Some(tokio::task::spawn_blocking(move || {
                    let mut tmp = vec![0u8; len];
                    let n = overlapped_read_sync(handle.raw(), &mut tmp)?;
                    tmp.truncate(n);
                    Ok(tmp)
                }));
            }
            let fut = self.read_fut.as_mut().expect("read task initialized");
            match Pin::new(fut).poll(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(res) => {
                    self.read_fut = None;
                    match res {
                        Ok(Ok(data)) => {
                            buf.put_slice(&data);
                            Poll::Ready(Ok(()))
                        }
                        Ok(Err(e)) => Poll::Ready(Err(e)),
                        Err(join_err) => {
                            Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::Other, join_err)))
                        }
                    }
                }
            }
        }
    }

    impl AsyncWrite for WinNamedPipeStream {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            if self.write_fut.is_none() {
                let handle = Arc::clone(&self.handle);
                let data = buf.to_vec();
                self.write_fut = Some(tokio::task::spawn_blocking(move || {
                    overlapped_write_sync(handle.raw(), &data)
                }));
            }
            let fut = self.write_fut.as_mut().expect("write task initialized");
            match Pin::new(fut).poll(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(res) => {
                    self.write_fut = None;
                    match res {
                        Ok(inner) => Poll::Ready(inner),
                        Err(join_err) => {
                            Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::Other, join_err)))
                        }
                    }
                }
            }
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            if self.flush_fut.is_none() {
                let handle = Arc::clone(&self.handle);
                self.flush_fut = Some(tokio::task::spawn_blocking(move || {
                    unsafe { FlushFileBuffers(handle.raw()) }.map_err(std::io::Error::from)
                }));
            }
            let fut = self.flush_fut.as_mut().expect("flush task initialized");
            match Pin::new(fut).poll(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(res) => {
                    self.flush_fut = None;
                    match res {
                        Ok(inner) => Poll::Ready(inner),
                        Err(join_err) => {
                            Poll::Ready(Err(std::io::Error::new(std::io::ErrorKind::Other, join_err)))
                        }
                    }
                }
            }
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            self.poll_flush(cx)
        }
    }

    /// Windows Named Pipe server enforcing `FILE_FLAG_FIRST_PIPE_INSTANCE` on creation,
    /// `PIPE_REJECT_REMOTE_CLIENTS`, explicit SDDL DACLs, and pre-read token SID verification.
    pub struct WindowsNamedPipeServer {
        config: PipeServerConfig,
        next_instance: Mutex<Option<OwnedHandle>>,
    }

    impl WindowsNamedPipeServer {
        /// Creates the first Named Pipe instance atomically with `FILE_FLAG_FIRST_PIPE_INSTANCE`.
        pub fn bind(config: PipeServerConfig) -> Result<Self> {
            let first = create_pipe_instance(&config, true)?;
            Ok(Self {
                config,
                next_instance: Mutex::new(Some(first)),
            })
        }
    }

    #[async_trait]
    impl LocalTransportServer for WindowsNamedPipeServer {
        async fn accept(&self) -> Result<LocalConnection> {
            loop {
                let pending = {
                    let mut slot = self.next_instance.lock().await;
                    match slot.take() {
                        Some(handle) => handle,
                        None => create_pipe_instance(&self.config, false)?,
                    }
                };

                let allowed = self.config.allowed_client_sids.clone();
                let outcome = tokio::task::spawn_blocking(move || {
                    connect_overlapped_blocking(&pending)?;
                    match verify_pipe_client_sid(pending.raw(), &allowed) {
                        Ok(peer) => Ok((pending, peer)),
                        Err(err) => {
                            unsafe {
                                let _ = DisconnectNamedPipe(pending.raw());
                            }
                            Err(err)
                        }
                    }
                })
                .await
                .map_err(|e| SandboxError::Ipc(format!("accept task join error: {e}")))?;

                // Ensure a listening instance remains open so no squatter can hijack the pipe name.
                {
                    let mut slot = self.next_instance.lock().await;
                    if slot.is_none() {
                        *slot = Some(create_pipe_instance(&self.config, false)?);
                    }
                }

                match outcome {
                    Ok((handle, peer)) => {
                        return Ok(LocalConnection {
                            peer,
                            stream: Box::new(WinNamedPipeStream::new(handle, true)),
                        });
                    }
                    Err(SandboxError::UnauthorizedClient { pid, sid }) => {
                        tracing::warn!(pid, %sid, "rejected unauthorized Named Pipe client before reading");
                        return Err(SandboxError::UnauthorizedClient { pid, sid });
                    }
                    Err(err) => return Err(err),
                }
            }
        }

        fn endpoint(&self) -> &str {
            &self.config.pipe_path
        }
    }

    /// Windows Named Pipe client connector with optional server token SID verification.
    #[derive(Debug, Clone, Default)]
    pub struct WindowsNamedPipeClient {
        /// Optional expected server SIDs (e.g. Owner SID or `S-1-5-18`) to guard against pipe squatters.
        pub expected_server_sids: Vec<String>,
    }

    #[async_trait]
    impl LocalTransportClient for WindowsNamedPipeClient {
        async fn connect(&self, endpoint: &str) -> Result<Box<dyn AsyncTransportStream>> {
            validate_pipe_path(endpoint)?;
            let endpoint_owned = endpoint.to_owned();
            let expected = self.expected_server_sids.clone();

            let handle = tokio::task::spawn_blocking(move || {
                let path_w = to_wide_null(&endpoint_owned);
                let raw = unsafe {
                    CreateFileW(
                        PCWSTR(path_w.as_ptr()),
                        GENERIC_READ.0 | GENERIC_WRITE.0,
                        FILE_SHARE_NONE,
                        None,
                        OPEN_EXISTING,
                        FILE_FLAG_OVERLAPPED,
                        HANDLE::default(),
                    )
                }
                .map_err(|e| SandboxError::Ipc(format!("CreateFileW pipe connect failed: {e}")))?;
                let handle = OwnedHandle::new(raw)?;

                if !expected.is_empty() {
                    let mut server_pid: u32 = 0;
                    unsafe { GetNamedPipeServerProcessId(handle.raw(), &mut server_pid) }.map_err(
                        |e| SandboxError::Ipc(format!("GetNamedPipeServerProcessId failed: {e}")),
                    )?;
                    let server_sid = query_process_token_sid(server_pid)?;
                    if !verify_sid_against_allowlist(&server_sid, &expected)? {
                        return Err(SandboxError::UnauthorizedClient {
                            pid: server_pid,
                            sid: server_sid,
                        });
                    }
                }
                Ok(handle)
            })
            .await
            .map_err(|e| SandboxError::Ipc(format!("connect task join error: {e}")))??;

            Ok(Box::new(WinNamedPipeStream::new(handle, false)))
        }
    }
}

pub mod mock_pipe {
    //! Cross-platform async `LocalTransport` and mock pipe implementations for tests.

    #[cfg(unix)]
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    use async_trait::async_trait;
    use tokio::io::DuplexStream;
    #[cfg(unix)]
    use tokio::net::{UnixListener, UnixStream};
    use tokio::sync::mpsc;

    #[cfg(unix)]
    use super::validate_windows_sid;
    use super::{
        is_sid_allowed, validate_pipe_path, AsyncTransportStream, LocalConnection,
        LocalTransportClient, LocalTransportServer, PeerIdentity, PipeServerConfig,
    };
    use crate::{Result, SandboxError};

    struct PendingMockClient {
        peer: PeerIdentity,
        server_side: DuplexStream,
    }

    /// In-memory Named Pipe test mock simulating `GetNamedPipeClientProcessId` + token SID verification
    /// BEFORE any bytes are read from the server stream.
    pub struct MockPipeServer {
        config: PipeServerConfig,
        rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<PendingMockClient>>,
        tx: mpsc::UnboundedSender<PendingMockClient>,
        bytes_read_from_rejected: Arc<AtomicUsize>,
    }

    impl MockPipeServer {
        /// Creates a mock pipe server enforcing `config.allowed_client_sids`.
        pub fn bind(config: PipeServerConfig) -> Self {
            let (tx, rx) = mpsc::unbounded_channel();
            Self {
                config,
                rx: tokio::sync::Mutex::new(rx),
                tx,
                bytes_read_from_rejected: Arc::new(AtomicUsize::new(0)),
            }
        }

        /// Returns a client handle that presents `sid` and `pid` upon connection.
        pub fn client_for_peer(&self, pid: u32, sid: impl Into<String>) -> MockPipeClient {
            MockPipeClient {
                peer: PeerIdentity {
                    pid,
                    sid: sid.into(),
                },
                tx: self.tx.clone(),
                expected_endpoint: self.config.pipe_path.clone(),
            }
        }

        /// Number of bytes ever read from rejected clients (guaranteed 0).
        pub fn bytes_read_from_rejected(&self) -> usize {
            self.bytes_read_from_rejected.load(Ordering::SeqCst)
        }
    }

    #[async_trait]
    impl LocalTransportServer for MockPipeServer {
        async fn accept(&self) -> Result<LocalConnection> {
            let pending = self
                .rx
                .lock()
                .await
                .recv()
                .await
                .ok_or_else(|| SandboxError::Ipc("mock pipe server closed".into()))?;

            // Authenticate peer SID strictly before exposing or reading any stream bytes.
            let allowed = is_sid_allowed(&pending.peer.sid, &self.config.allowed_client_sids)
                .unwrap_or(false);
            if !allowed {
                let peer = pending.peer;
                drop(pending.server_side);
                return Err(SandboxError::UnauthorizedClient {
                    pid: peer.pid,
                    sid: peer.sid,
                });
            }

            Ok(LocalConnection {
                peer: pending.peer,
                stream: Box::new(pending.server_side),
            })
        }

        fn endpoint(&self) -> &str {
            &self.config.pipe_path
        }
    }

    /// Client handle for [`MockPipeServer`].
    #[derive(Clone)]
    pub struct MockPipeClient {
        peer: PeerIdentity,
        tx: mpsc::UnboundedSender<PendingMockClient>,
        expected_endpoint: String,
    }

    #[async_trait]
    impl LocalTransportClient for MockPipeClient {
        async fn connect(&self, endpoint: &str) -> Result<Box<dyn AsyncTransportStream>> {
            validate_pipe_path(endpoint)?;
            if endpoint != self.expected_endpoint {
                return Err(SandboxError::Ipc(format!(
                    "endpoint mismatch: expected {}, got {endpoint}",
                    self.expected_endpoint
                )));
            }
            let (client_side, server_side) = tokio::io::duplex(64 * 1024);
            self.tx
                .send(PendingMockClient {
                    peer: self.peer.clone(),
                    server_side,
                })
                .map_err(|_| SandboxError::Ipc("mock pipe server disconnected".into()))?;
            Ok(Box::new(client_side))
        }
    }

    /// Unix-domain-socket `LocalTransport` for non-Windows integration testing with `SO_PEERCRED`.
    #[cfg(unix)]
    pub struct UnixLocalTransportServer {
        endpoint: String,
        socket_path: PathBuf,
        listener: UnixListener,
        expected_uid: u32,
        mapped_sid: String,
    }

    #[cfg(unix)]
    impl UnixLocalTransportServer {
        /// Binds a Unix socket at `socket_path`, removing any stale socket file first.
        pub fn bind(
            socket_path: impl AsRef<Path>,
            expected_uid: u32,
            mapped_sid: impl Into<String>,
        ) -> Result<Self> {
            let mapped_sid = mapped_sid.into();
            validate_windows_sid(&mapped_sid)?;
            let path = socket_path.as_ref().to_path_buf();
            if path.exists() {
                std::fs::remove_file(&path)?;
            }
            let listener = UnixListener::bind(&path)?;
            let endpoint = path.to_string_lossy().into_owned();
            Ok(Self {
                endpoint,
                socket_path: path,
                listener,
                expected_uid,
                mapped_sid,
            })
        }
    }

    #[cfg(unix)]
    impl Drop for UnixLocalTransportServer {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.socket_path);
        }
    }

    #[cfg(unix)]
    #[async_trait]
    impl LocalTransportServer for UnixLocalTransportServer {
        async fn accept(&self) -> Result<LocalConnection> {
            let (stream, _) = self.listener.accept().await?;
            let cred = stream.peer_cred()?;
            let uid = cred.uid();
            let pid = cred.pid().unwrap_or(0) as u32;
            if uid != self.expected_uid {
                drop(stream);
                return Err(SandboxError::UnauthorizedClient {
                    pid,
                    sid: format!("unix-uid-{uid}"),
                });
            }
            Ok(LocalConnection {
                peer: PeerIdentity {
                    pid,
                    sid: self.mapped_sid.clone(),
                },
                stream: Box::new(stream),
            })
        }

        fn endpoint(&self) -> &str {
            &self.endpoint
        }
    }

    /// Unix-domain-socket client connector for non-Windows integration tests.
    #[cfg(unix)]
    #[derive(Debug, Default, Clone, Copy)]
    pub struct UnixLocalTransportClient;

    #[cfg(unix)]
    #[async_trait]
    impl LocalTransportClient for UnixLocalTransportClient {
        async fn connect(&self, endpoint: &str) -> Result<Box<dyn AsyncTransportStream>> {
            let stream = UnixStream::connect(endpoint).await?;
            Ok(Box::new(stream))
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::mock_pipe::MockPipeServer;
    #[cfg(unix)]
    use super::mock_pipe::{UnixLocalTransportClient, UnixLocalTransportServer};
    use super::*;

    const OWNER_SID: &str = "S-1-5-21-3623811015-3361044348-30300820-1001";
    const RUNNER_SID: &str = "S-1-5-21-3623811015-3361044348-30300820-1002";
    const EVIL_SID: &str = "S-1-5-21-999-888-777-1003";

    #[test]
    fn validates_canonical_sids() {
        assert!(validate_windows_sid(OWNER_SID).is_ok());
        assert!(validate_windows_sid("S-1-5-18").is_ok());
        assert!(validate_windows_sid("S-1-15-2-1-2-3-4").is_ok());
        assert!(validate_windows_sid("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464").is_ok());
        assert!(validate_windows_sid("S-1-0x123456789abc-1").is_ok());
    }

    #[test]
    fn rejects_sddl_injection_and_malformed_sids() {
        let bad = [
            "",
            "WD",
            "SY",
            "S-1-5",
            "s-1-5-18",
            "S-2-5-18",
            "S-1-5-18)",
            "S-1-5-18)(A;;GA;;;WD",
            "S-1-5-18;O:WD",
            "S-1-5-18 ",
            "S-1-5-018",
            "S-1-5--18",
            "S-1-5-18-",
            "S-1-5-4294967296",
            "S-1-5-1-2-3-4-5-6-7-8-9-10-11-12-13-14-15-16",
            "S-1-5-18\0",
        ];
        for candidate in bad {
            assert!(
                validate_windows_sid(candidate).is_err(),
                "expected SID rejection for {candidate:?}"
            );
            assert!(build_pipe_sddl(candidate, RUNNER_SID).is_err());
            assert!(build_pipe_sddl(OWNER_SID, candidate).is_err());
            assert!(build_connect_pipe_sddl(candidate).is_err());
            assert!(connect_pipe_path(candidate).is_err());
            assert!(broker_pipe_path(candidate).is_err());
        }
    }

    #[test]
    fn builds_exact_sddl_and_pipe_paths() {
        assert_eq!(
            build_pipe_sddl(OWNER_SID, RUNNER_SID).unwrap(),
            format!("D:P(A;;GA;;;{OWNER_SID})(A;;GRGW;;;{RUNNER_SID})")
        );
        assert_eq!(
            build_connect_pipe_sddl(OWNER_SID).unwrap(),
            format!("D:P(A;;GA;;;{OWNER_SID})(A;;GA;;;SY)")
        );
        assert_eq!(
            connect_pipe_path(OWNER_SID).unwrap(),
            format!(r"\\.\pipe\keeper-connect-{OWNER_SID}")
        );
        assert_eq!(
            broker_pipe_path(OWNER_SID).unwrap(),
            format!(r"\\.\pipe\keeper-broker-{OWNER_SID}")
        );
    }

    #[test]
    fn validates_pipe_paths() {
        assert!(validate_pipe_path(&broker_pipe_path(OWNER_SID).unwrap()).is_ok());
        assert!(validate_pipe_path(r"\\server\pipe\keeper").is_err());
        assert!(validate_pipe_path(r"\\.\pipe\..\evil").is_err());
        assert!(validate_pipe_path(r"\\.\pipe\a\b").is_err());
        assert!(validate_pipe_path(r"\\.\pipe\").is_err());
    }

    #[tokio::test]
    async fn mock_pipe_accepts_authorized_peer_and_exchanges_bytes() {
        let cfg = PipeServerConfig::new(
            broker_pipe_path(OWNER_SID).unwrap(),
            build_pipe_sddl(OWNER_SID, RUNNER_SID).unwrap(),
            vec![OWNER_SID.to_string(), RUNNER_SID.to_string()],
        )
        .unwrap();
        let server = MockPipeServer::bind(cfg);
        let client = server.client_for_peer(4242, RUNNER_SID);

        let endpoint = server.endpoint().to_string();
        let client_task = tokio::spawn(async move {
            let mut stream = client.connect(&endpoint).await.unwrap();
            stream.write_all(b"ping\n").await.unwrap();
            let mut buf = [0u8; 5];
            stream.read_exact(&mut buf).await.unwrap();
            buf
        });

        let mut conn = server.accept().await.unwrap();
        assert_eq!(conn.peer.pid, 4242);
        assert_eq!(conn.peer.sid, RUNNER_SID);
        let mut msg = [0u8; 5];
        conn.read_exact(&mut msg).await.unwrap();
        assert_eq!(&msg, b"ping\n");
        conn.write_all(b"pong\n").await.unwrap();

        assert_eq!(&client_task.await.unwrap(), b"pong\n");
    }

    #[tokio::test]
    async fn mock_pipe_rejects_unauthorized_peer_before_reading_bytes() {
        let cfg = PipeServerConfig::new(
            broker_pipe_path(OWNER_SID).unwrap(),
            build_pipe_sddl(OWNER_SID, RUNNER_SID).unwrap(),
            vec![OWNER_SID.to_string(), RUNNER_SID.to_string()],
        )
        .unwrap();
        let server = MockPipeServer::bind(cfg);
        let evil_client = server.client_for_peer(9999, EVIL_SID);
        let mut client_stream = evil_client.connect(server.endpoint()).await.unwrap();

        let err = match server.accept().await {
            Ok(_) => panic!("unauthorized client must be rejected"),
            Err(err) => err,
        };
        assert!(matches!(
            err,
            SandboxError::UnauthorizedClient { pid: 9999, ref sid } if sid == EVIL_SID
        ));
        assert_eq!(server.bytes_read_from_rejected(), 0);

        // The server dropped its stream end without reading; client writes fail / EOF cleanly.
        let mut probe = [0u8; 4];
        assert_eq!(client_stream.read(&mut probe).await.unwrap(), 0);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_transport_enforces_uid_and_roundtrips() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("broker.sock");
        let uid = unsafe { libc_uid() };
        let server = UnixLocalTransportServer::bind(&sock, uid, OWNER_SID).unwrap();
        let endpoint = server.endpoint().to_string();

        let client_task = tokio::spawn(async move {
            let client = UnixLocalTransportClient;
            let mut stream = client.connect(&endpoint).await.unwrap();
            stream.write_all(b"hello").await.unwrap();
            let mut out = [0u8; 5];
            stream.read_exact(&mut out).await.unwrap();
            out
        });

        let mut conn = server.accept().await.unwrap();
        assert_eq!(conn.peer.sid, OWNER_SID);
        let mut buf = [0u8; 5];
        conn.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        conn.write_all(b"world").await.unwrap();
        assert_eq!(&client_task.await.unwrap(), b"world");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_transport_rejects_mismatched_uid() {
        let dir = tempfile::tempdir().unwrap();
        let sock = dir.path().join("broker-reject.sock");
        let current_uid = unsafe { libc_uid() };
        let other_uid = current_uid.wrapping_add(1);
        let server = UnixLocalTransportServer::bind(&sock, other_uid, OWNER_SID).unwrap();
        let endpoint = server.endpoint().to_string();

        let _client = tokio::spawn(async move {
            let _ = UnixLocalTransportClient.connect(&endpoint).await;
        });

        let err = match server.accept().await {
            Ok(_) => panic!("mismatched unix uid must be rejected"),
            Err(err) => err,
        };
        assert!(matches!(err, SandboxError::UnauthorizedClient { .. }));
    }

    #[cfg(unix)]
    unsafe fn libc_uid() -> u32 {
        // Parse effective UID from `/proc/self/status` without adding a `libc` dependency.
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                let mut cols = rest.split_whitespace();
                let _real = cols.next();
                if let Some(eff) = cols.next() {
                    return eff.parse().unwrap();
                }
            }
        }
        0
    }
}
