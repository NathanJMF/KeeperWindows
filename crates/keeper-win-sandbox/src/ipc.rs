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
        return Err(SandboxError::InvalidSid(
            "SID length is out of range".into(),
        ));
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

/// Builds the protected broker Named Pipe SDDL descriptor with explicit owner SID:
/// - Standard peer: `O:<OwnerSID>D:P(A;;GA;;;<OwnerSID>)(A;;GRGW;;;<RunnerSID>)`
/// - AppContainer peer (`S-1-15-2-...`): appends the Low Mandatory Label SACL `S:(ML;;NW;;;LW)`
///   so a Low-IL AppContainer child can open the pipe for `GENERIC_READ | GENERIC_WRITE`
///   without Windows Mandatory Integrity Control (`NO_WRITE_UP`) blocking `CreateFileW`.
pub fn build_pipe_sddl(owner_sid: &str, runner_sid: &str) -> Result<String> {
    let owner = validate_windows_sid(owner_sid)?;
    let runner = validate_windows_sid(runner_sid)?;
    if runner.starts_with("S-1-15-2-") {
        Ok(format!(
            "O:{owner}D:P(A;;GA;;;{owner})(A;;GRGW;;;{runner})S:(ML;;NW;;;LW)"
        ))
    } else {
        Ok(format!("O:{owner}D:P(A;;GA;;;{owner})(A;;GRGW;;;{runner})"))
    }
}

/// Builds an AppContainer-accessible protected Named Pipe SDDL descriptor with explicit owner SID
/// and Low Mandatory Label SACL (`S:(ML;;NW;;;LW)`).
pub fn build_appcontainer_pipe_sddl(owner_sid: &str, appcontainer_sid: &str) -> Result<String> {
    let owner = validate_windows_sid(owner_sid)?;
    let ac = crate::appcontainer::validate_app_container_sid(appcontainer_sid)?;
    Ok(format!(
        "O:{owner}D:P(A;;GA;;;{owner})(A;;GRGW;;;{ac})S:(ML;;NW;;;LW)"
    ))
}

/// Builds the protected connect Named Pipe SDDL descriptor granting full access to owner and
/// `SYSTEM` with explicit owner SID (`O:<OwnerSID>` so elevated split-token admins do not stamp
/// `BUILTIN\Administrators` as the pipe owner):
/// `O:<OwnerSID>D:P(A;;GA;;;<OwnerSID>)(A;;GA;;;SY)`.
pub fn build_connect_pipe_sddl(owner_sid: &str) -> Result<String> {
    let owner = validate_windows_sid(owner_sid)?;
    Ok(format!("O:{owner}D:P(A;;GA;;;{owner})(A;;GA;;;SY)"))
}

/// Builds the protected broker Named Pipe SDDL when the OS-isolated `NT SERVICE\KeeperRunner`
/// virtual service account connects alongside the desktop owner:
/// `O:<OwnerSID>D:P(A;;GA;;;<OwnerSID>)(A;;GA;;;SY)(A;;GRGW;;;<RunnerSID>)`.
pub fn build_broker_pipe_sddl_for_runner(owner_sid: &str, runner_sid: &str) -> Result<String> {
    let owner = validate_windows_sid(owner_sid)?;
    let runner = validate_windows_sid(runner_sid)?;
    Ok(format!(
        "O:{owner}D:P(A;;GA;;;{owner})(A;;GA;;;SY)(A;;GRGW;;;{runner})"
    ))
}

/// Builds the protected connect Named Pipe SDDL owned by the OS-isolated `NT SERVICE\KeeperRunner`
/// virtual service account and accessible to the desktop user's `keeper-connect.exe`:
/// `O:<RunnerSID>D:P(A;;GA;;;<RunnerSID>)(A;;GA;;;SY)(A;;GRGW;;;<OwnerSID>)`.
pub fn build_runner_connect_pipe_sddl(runner_sid: &str, owner_sid: &str) -> Result<String> {
    let runner = validate_windows_sid(runner_sid)?;
    let owner = validate_windows_sid(owner_sid)?;
    Ok(format!(
        "O:{runner}D:P(A;;GA;;;{runner})(A;;GA;;;SY)(A;;GRGW;;;{owner})"
    ))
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
    /// Verified peer SID (on Windows from `ImpersonateNamedPipeClient` + `GetTokenInformation(TokenUser)`).
    pub sid: String,
    /// Verified peer AppContainer SID (`S-1-15-2-...`) when the peer runs inside an AppContainer.
    pub appcontainer_sid: Option<String>,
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

/// Validates that a pipe SDDL contains a protected DACL (`D:P(`), optional canonical owner
/// prefix (`O:<SID>`), and optional Low Mandatory Label SACL (`S:(ML;;NW;;;LW)`).
fn validate_pipe_sddl(sddl: &str) -> Result<()> {
    if sddl.contains('\0') || !sddl.is_ascii() {
        return Err(SandboxError::InvalidSid(
            "pipe SDDL contains invalid characters".into(),
        ));
    }
    let rest = if let Some(after_o) = sddl.strip_prefix("O:") {
        let Some(d_idx) = after_o.find("D:P(") else {
            return Err(SandboxError::InvalidSid(
                "pipe SDDL with owner prefix must include protected DACL D:P(".into(),
            ));
        };
        validate_windows_sid(&after_o[..d_idx])?;
        &after_o[d_idx..]
    } else {
        sddl
    };
    if !rest.starts_with("D:P(") {
        return Err(SandboxError::InvalidSid(
            "pipe SDDL must start with protected DACL prefix D:P(".into(),
        ));
    }
    if let Some(s_idx) = rest.find("S:") {
        let sacl = &rest[s_idx..];
        if sacl != "S:(ML;;NW;;;LW)" {
            return Err(SandboxError::InvalidSid(
                "pipe SDDL SACL may only be Low Mandatory Label S:(ML;;NW;;;LW)".into(),
            ));
        }
    }
    Ok(())
}

/// Configuration for a Named Pipe / local transport listener.
#[derive(Debug, Clone)]
pub struct PipeServerConfig {
    /// Named Pipe path (`\\.\pipe\...`).
    pub pipe_path: String,
    /// SDDL security descriptor string applied to the pipe instance.
    pub sddl: String,
    /// Exhaustive list of user SIDs allowed to send bytes after connecting.
    pub allowed_client_sids: Vec<String>,
    /// Optional allowlist of AppContainer SIDs (`S-1-15-2-...`). When non-empty, ONLY peers
    /// running inside one of these AppContainers (`TokenAppContainerSid`) are accepted,
    /// rejecting unsandboxed same-user processes before any bytes are read.
    pub allowed_appcontainer_sids: Vec<String>,
    /// Maximum concurrent pipe instances (`1..=255`).
    pub max_instances: u32,
    /// Pipe I/O buffer size in bytes.
    pub buffer_size: u32,
}

impl PipeServerConfig {
    /// Creates and validates a pipe listener configuration.
    pub fn new(pipe_path: String, sddl: String, allowed_client_sids: Vec<String>) -> Result<Self> {
        validate_pipe_path(&pipe_path)?;
        validate_pipe_sddl(&sddl)?;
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
            allowed_appcontainer_sids: Vec::new(),
            max_instances: 64,
            buffer_size: 64 * 1024,
        })
    }

    /// Restricts accepted peers to ONLY processes running inside one of `appcontainer_sids`
    /// (`S-1-15-2-...`), rejecting unsandboxed same-user processes.
    pub fn with_allowed_appcontainer_sids(
        mut self,
        appcontainer_sids: Vec<String>,
    ) -> Result<Self> {
        for sid in &appcontainer_sids {
            crate::appcontainer::validate_app_container_sid(sid)?;
        }
        self.allowed_appcontainer_sids = appcontainer_sids;
        Ok(self)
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
        CloseHandle, GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE,
        ERROR_CANNOT_IMPERSONATE, ERROR_INSUFFICIENT_BUFFER, ERROR_IO_PENDING, ERROR_PIPE_BUSY,
        ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED, ERROR_SEM_TIMEOUT, GENERIC_READ,
        GENERIC_WRITE, HANDLE, HLOCAL, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WIN32_ERROR,
    };
    use windows::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        ConvertStringSidToSidW, GetSecurityInfo, SDDL_REVISION_1, SE_KERNEL_OBJECT,
    };
    use windows::Win32::Security::{
        EqualSid, GetTokenInformation, IsValidSid, RevertToSelf, TokenAppContainerSid, TokenUser,
        GROUP_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
        SECURITY_ATTRIBUTES, TOKEN_APPCONTAINER_INFORMATION, TOKEN_QUERY, TOKEN_USER,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
        FILE_SHARE_NONE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION,
        SECURITY_SQOS_PRESENT,
    };
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
        GetNamedPipeServerProcessId, ImpersonateNamedPipeClient, WaitNamedPipeW,
        PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows::Win32::System::Threading::{
        CreateEventW, GetCurrentThread, OpenProcess, OpenProcessToken, OpenThreadToken,
        WaitForSingleObject, INFINITE, PROCESS_QUERY_LIMITED_INFORMATION,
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

    struct RevertToSelfGuard;
    impl Drop for RevertToSelfGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = RevertToSelf();
            }
        }
    }

    fn psid_to_canonical_string(sid: PSID) -> Result<String> {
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

    fn query_token_user_sid(token: HANDLE) -> Result<String> {
        let mut needed: u32 = 0;
        let first = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut needed) };
        if let Err(err) = first {
            if WIN32_ERROR::from_error(&err) != Some(ERROR_INSUFFICIENT_BUFFER) {
                return Err(SandboxError::Ipc(format!(
                    "GetTokenInformation(TokenUser) size probe failed: {err}"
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
                token,
                TokenUser,
                Some(buf.as_mut_ptr().cast::<c_void>()),
                needed,
                &mut needed,
            )
        }
        .map_err(|e| SandboxError::Ipc(format!("GetTokenInformation(TokenUser) failed: {e}")))?;

        let token_user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
        psid_to_canonical_string(token_user.User.Sid)
    }

    fn query_token_appcontainer_sid(token: HANDLE) -> Result<Option<String>> {
        let mut needed: u32 = 0;
        let first =
            unsafe { GetTokenInformation(token, TokenAppContainerSid, None, 0, &mut needed) };
        if let Err(err) = first {
            if WIN32_ERROR::from_error(&err) != Some(ERROR_INSUFFICIENT_BUFFER) {
                return Err(SandboxError::Ipc(format!(
                    "GetTokenInformation(TokenAppContainerSid) size probe failed: {err}"
                )));
            }
        }
        if needed < std::mem::size_of::<TOKEN_APPCONTAINER_INFORMATION>() as u32 {
            return Ok(None);
        }

        let mut buf = vec![0u8; needed as usize];
        unsafe {
            GetTokenInformation(
                token,
                TokenAppContainerSid,
                Some(buf.as_mut_ptr().cast::<c_void>()),
                needed,
                &mut needed,
            )
        }
        .map_err(|e| {
            SandboxError::Ipc(format!(
                "GetTokenInformation(TokenAppContainerSid) failed: {e}"
            ))
        })?;

        let info = unsafe { &*(buf.as_ptr() as *const TOKEN_APPCONTAINER_INFORMATION) };
        if info.TokenAppContainer.is_invalid() || info.TokenAppContainer.0.is_null() {
            return Ok(None);
        }
        let ac_sid = psid_to_canonical_string(info.TokenAppContainer)?;
        crate::appcontainer::validate_app_container_sid(&ac_sid)?;
        Ok(Some(ac_sid))
    }

    fn is_access_denied(err: &windows::core::Error) -> bool {
        WIN32_ERROR::from_error(err) == Some(ERROR_ACCESS_DENIED)
    }

    fn query_process_token_sid_or_access_denied(pid: u32) -> Result<Option<String>> {
        if pid == 0 {
            return Err(SandboxError::Ipc("refusing PID 0 peer process".into()));
        }
        let process_raw =
            match unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
                Ok(h) => h,
                Err(e) if is_access_denied(&e) => return Ok(None),
                Err(e) => return Err(SandboxError::Ipc(format!("OpenProcess failed: {e}"))),
            };
        let process = OwnedHandle::new(process_raw)?;

        let mut token_raw = HANDLE::default();
        match unsafe { OpenProcessToken(process.raw(), TOKEN_QUERY, &mut token_raw) } {
            Ok(()) => {}
            Err(e) if is_access_denied(&e) => return Ok(None),
            Err(e) => return Err(SandboxError::Ipc(format!("OpenProcessToken failed: {e}"))),
        }
        let token = OwnedHandle::new(token_raw)?;

        Ok(Some(query_token_user_sid(token.raw())?))
    }

    /// Queries the kernel object owner and primary group SIDs of an open Named Pipe handle.
    ///
    /// Used as a secure Mandatory-Integrity-Control fallback when a lower-integrity client
    /// (for example Medium-IL `keeper.exe` talking to `SYSTEM` `keeper-service.exe`, or an
    /// AppContainer talking to Medium-IL `keeper.exe`) cannot call `OpenProcessToken` on the
    /// higher-integrity server process.
    fn query_pipe_object_owner_and_group_sids(pipe: HANDLE) -> Result<(String, Option<String>)> {
        let mut owner_psid = PSID::default();
        let mut group_psid = PSID::default();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let err = unsafe {
            GetSecurityInfo(
                pipe,
                SE_KERNEL_OBJECT,
                OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION,
                Some(&mut owner_psid),
                Some(&mut group_psid),
                None,
                None,
                Some(&mut sd),
            )
        };
        err.ok()
            .map_err(|e| SandboxError::Ipc(format!("GetSecurityInfo on pipe failed: {e}")))?;
        let _sd_guard = LocalSdGuard(sd);

        let owner_sid = psid_to_canonical_string(owner_psid)?;
        let group_sid = if !group_psid.is_invalid() && !group_psid.0.is_null() {
            psid_to_canonical_string(group_psid).ok()
        } else {
            None
        };
        Ok((owner_sid, group_sid))
    }

    /// Opens the connected Named Pipe client's token directly via `ImpersonateNamedPipeClient`
    /// + `OpenThreadToken` (the gold-standard zero-PID-race Win32 check).
    ///
    /// Returns `Ok(Some(token))` when impersonation succeeds, `Ok(None)` when Windows returns
    /// `ERROR_CANNOT_IMPERSONATE` (1368) because no byte has been read from the pipe yet, or
    /// `Err(...)` for any other failure.
    fn try_open_impersonated_pipe_token(pipe: HANDLE) -> Result<Option<OwnedHandle>> {
        match unsafe { ImpersonateNamedPipeClient(pipe) } {
            Ok(()) => {
                let _revert_guard = RevertToSelfGuard;
                let mut token_raw = HANDLE::default();
                unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut token_raw) }
                    .map_err(|e| SandboxError::Ipc(format!("OpenThreadToken failed: {e}")))?;
                Ok(Some(OwnedHandle::new(token_raw)?))
            }
            Err(err) if WIN32_ERROR::from_error(&err) == Some(ERROR_CANNOT_IMPERSONATE) => Ok(None),
            Err(err) => Err(SandboxError::Ipc(format!(
                "ImpersonateNamedPipeClient failed: {err}"
            ))),
        }
    }

    enum ProcessTokenLookup {
        Found(u32, OwnedHandle),
        /// Windows Mandatory Integrity Control blocked `OpenProcess` / `OpenProcessToken`
        /// because the client runs at a higher integrity level than this server (e.g. an
        /// elevated Administrator CLI/IDE connecting to a Medium-IL Keeper process).
        AccessDenied(u32),
    }

    /// Opens the connected pipe client's process token while eliminating the PID-reuse TOCTOU
    /// race by re-verifying `GetNamedPipeClientProcessId(pipe) == pid` while holding the
    /// opened process handle.
    fn open_verified_pipe_process_token(pipe: HANDLE) -> Result<ProcessTokenLookup> {
        let mut client_pid: u32 = 0;
        unsafe { GetNamedPipeClientProcessId(pipe, &mut client_pid) }
            .map_err(|e| SandboxError::Ipc(format!("GetNamedPipeClientProcessId failed: {e}")))?;
        if client_pid == 0 {
            return Err(SandboxError::Ipc("refusing PID 0 peer process".into()));
        }

        let process_raw =
            match unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, client_pid) } {
                Ok(h) => h,
                Err(e) if is_access_denied(&e) => {
                    return Ok(ProcessTokenLookup::AccessDenied(client_pid));
                }
                Err(e) => return Err(SandboxError::Ipc(format!("OpenProcess failed: {e}"))),
            };
        let process = OwnedHandle::new(process_raw)?;

        // Confirm the pipe still belongs to the exact same PID while we hold `process` open
        // (preventing PID reuse between the initial PID query and `OpenProcess`).
        let mut confirm_pid: u32 = 0;
        unsafe { GetNamedPipeClientProcessId(pipe, &mut confirm_pid) }.map_err(|e| {
            SandboxError::Ipc(format!("GetNamedPipeClientProcessId confirm failed: {e}"))
        })?;
        if confirm_pid != client_pid {
            return Err(SandboxError::Ipc(
                "Named Pipe client PID changed during verification".into(),
            ));
        }

        let mut token_raw = HANDLE::default();
        match unsafe { OpenProcessToken(process.raw(), TOKEN_QUERY, &mut token_raw) } {
            Ok(()) => Ok(ProcessTokenLookup::Found(
                client_pid,
                OwnedHandle::new(token_raw)?,
            )),
            Err(e) if is_access_denied(&e) => Ok(ProcessTokenLookup::AccessDenied(client_pid)),
            Err(e) => Err(SandboxError::Ipc(format!("OpenProcessToken failed: {e}"))),
        }
    }

    fn verify_token_against_allowlists(
        token: HANDLE,
        client_pid: u32,
        allowed_sids: &[String],
        allowed_appcontainer_sids: &[String],
    ) -> Result<PeerIdentity> {
        let sid = query_token_user_sid(token)?;
        let appcontainer_sid = query_token_appcontainer_sid(token)?;

        if !verify_sid_against_allowlist(&sid, allowed_sids)? {
            return Err(SandboxError::UnauthorizedClient {
                pid: client_pid,
                sid,
            });
        }

        if !allowed_appcontainer_sids.is_empty() {
            let Some(ref peer_ac_sid) = appcontainer_sid else {
                return Err(SandboxError::UnauthorizedClient {
                    pid: client_pid,
                    sid,
                });
            };
            if !verify_sid_against_allowlist(peer_ac_sid, allowed_appcontainer_sids)? {
                return Err(SandboxError::UnauthorizedClient {
                    pid: client_pid,
                    sid: peer_ac_sid.clone(),
                });
            }
        }

        Ok(PeerIdentity {
            pid: client_pid,
            sid,
            appcontainer_sid,
        })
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

    /// Verifies the connected Named Pipe client's token (`TokenUser` and optional
    /// `TokenAppContainerSid`) against `allowed_sids` and `allowed_appcontainer_sids` BEFORE any
    /// payload bytes are exposed.
    ///
    /// Prefers `ImpersonateNamedPipeClient` + `OpenThreadToken`; when called before the first
    /// `ReadFile` on a newly connected pipe (`ERROR_CANNOT_IMPERSONATE`), falls back to
    /// double-checked `GetNamedPipeClientProcessId` + `OpenProcessToken`, and `WinNamedPipeStream`
    /// additionally re-verifies via `ImpersonateNamedPipeClient` + `OpenThreadToken` on the first
    /// read before returning any bytes to the application.
    pub fn verify_pipe_client_identity(
        pipe: HANDLE,
        allowed_sids: &[String],
        allowed_appcontainer_sids: &[String],
    ) -> Result<PeerIdentity> {
        if let Some(impersonated_token) = try_open_impersonated_pipe_token(pipe)? {
            let mut client_pid: u32 = 0;
            let _ = unsafe { GetNamedPipeClientProcessId(pipe, &mut client_pid) };
            return verify_token_against_allowlists(
                impersonated_token.raw(),
                client_pid,
                allowed_sids,
                allowed_appcontainer_sids,
            );
        }

        match open_verified_pipe_process_token(pipe)? {
            ProcessTokenLookup::Found(client_pid, process_token) => {
                verify_token_against_allowlists(
                    process_token.raw(),
                    client_pid,
                    allowed_sids,
                    allowed_appcontainer_sids,
                )
            }
            ProcessTokenLookup::AccessDenied(client_pid) => Err(SandboxError::Ipc(format!(
                "OpenProcessToken access denied for higher-integrity client PID {client_pid}"
            ))),
        }
    }

    /// Maximum wait (ms) for a higher-integrity client to send its first byte so
    /// `ImpersonateNamedPipeClient` can verify its token when Mandatory Integrity Control
    /// blocks `OpenProcessToken`.
    const HIGH_IL_FIRST_BYTE_TIMEOUT_MS: u32 = 10_000;

    /// Verifies a newly accepted pipe client, transparently handling Windows Mandatory Integrity
    /// Control (MIC) when a higher-integrity client (e.g. elevated Administrator terminal/IDE)
    /// connects to a Medium-IL server.
    ///
    /// Returns `(peer_identity, optional_prefetched_first_byte, strict_impersonation_completed)`.
    fn verify_pipe_client_on_accept(
        pipe: HANDLE,
        allowed_sids: &[String],
        allowed_appcontainer_sids: &[String],
    ) -> Result<(PeerIdentity, Option<u8>, bool)> {
        if let Some(impersonated_token) = try_open_impersonated_pipe_token(pipe)? {
            let mut client_pid: u32 = 0;
            let _ = unsafe { GetNamedPipeClientProcessId(pipe, &mut client_pid) };
            let peer = verify_token_against_allowlists(
                impersonated_token.raw(),
                client_pid,
                allowed_sids,
                allowed_appcontainer_sids,
            )?;
            return Ok((peer, None, true));
        }

        match open_verified_pipe_process_token(pipe)? {
            ProcessTokenLookup::Found(client_pid, process_token) => {
                let peer = verify_token_against_allowlists(
                    process_token.raw(),
                    client_pid,
                    allowed_sids,
                    allowed_appcontainer_sids,
                )?;
                Ok((peer, None, false))
            }
            ProcessTokenLookup::AccessDenied(client_pid) => {
                // AppContainers always run at Low/AppContainer integrity, never higher than
                // Medium-IL; `ERROR_ACCESS_DENIED` on `OpenProcessToken` can never come from an
                // authorized AppContainer client.
                if !allowed_appcontainer_sids.is_empty() {
                    return Err(SandboxError::UnauthorizedClient {
                        pid: client_pid,
                        sid: "higher-integrity-non-appcontainer".into(),
                    });
                }

                // Read 1 byte into a private stack buffer so Windows binds the client's security
                // context to the pipe, then strictly authenticate via `ImpersonateNamedPipeClient`
                // + `OpenThreadToken` BEFORE any byte is exposed to the application.
                let mut first = [0u8; 1];
                let n =
                    overlapped_read_sync_timeout(pipe, &mut first, HIGH_IL_FIRST_BYTE_TIMEOUT_MS)
                        .map_err(|e| {
                        SandboxError::Ipc(format!(
                            "failed reading initial byte for impersonation check: {e}"
                        ))
                    })?;
                if n == 0 {
                    return Err(SandboxError::Ipc(
                        "client closed pipe before identity verification".into(),
                    ));
                }

                match verify_pipe_client_impersonated_strict(
                    pipe,
                    allowed_sids,
                    allowed_appcontainer_sids,
                ) {
                    Ok(mut peer) => {
                        if peer.pid == 0 {
                            peer.pid = client_pid;
                        }
                        Ok((peer, Some(first[0]), true))
                    }
                    Err(err) => {
                        zeroize::Zeroize::zeroize(&mut first);
                        Err(err)
                    }
                }
            }
        }
    }

    /// Strictly verifies the connected Named Pipe client using `ImpersonateNamedPipeClient` +
    /// `OpenThreadToken` after the first `ReadFile` has bound the client's security context.
    fn verify_pipe_client_impersonated_strict(
        pipe: HANDLE,
        allowed_sids: &[String],
        allowed_appcontainer_sids: &[String],
    ) -> Result<PeerIdentity> {
        let token = try_open_impersonated_pipe_token(pipe)?.ok_or_else(|| {
            SandboxError::Ipc(
                "ImpersonateNamedPipeClient returned ERROR_CANNOT_IMPERSONATE after ReadFile"
                    .into(),
            )
        })?;
        let mut client_pid: u32 = 0;
        let _ = unsafe { GetNamedPipeClientProcessId(pipe, &mut client_pid) };
        verify_token_against_allowlists(
            token.raw(),
            client_pid,
            allowed_sids,
            allowed_appcontainer_sids,
        )
    }

    /// Verifies the connected Named Pipe client's token SID against `allowed_sids`
    /// BEFORE any payload bytes are read from the pipe.
    pub fn verify_pipe_client_sid(pipe: HANDLE, allowed_sids: &[String]) -> Result<PeerIdentity> {
        verify_pipe_client_identity(pipe, allowed_sids, &[])
    }

    fn create_pipe_instance(
        config: &PipeServerConfig,
        first_instance: bool,
    ) -> Result<OwnedHandle> {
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

    fn connect_overlapped_blocking(
        pipe: &OwnedHandle,
        cancelled: &std::sync::atomic::AtomicBool,
    ) -> Result<()> {
        use std::sync::atomic::Ordering;

        if cancelled.load(Ordering::Acquire) {
            return Err(SandboxError::Ipc("Named Pipe accept cancelled".into()));
        }

        let ev_raw = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
            .map_err(|e| SandboxError::Ipc(format!("CreateEventW failed: {e}")))?;
        let event = OwnedHandle::new(ev_raw)?;

        let mut overlapped = OVERLAPPED {
            hEvent: event.raw(),
            ..Default::default()
        };

        match unsafe { ConnectNamedPipe(pipe.raw(), Some(&mut overlapped)) } {
            Ok(()) => Ok(()),
            Err(err) => match WIN32_ERROR::from_error(&err) {
                Some(ERROR_PIPE_CONNECTED) => Ok(()),
                Some(ERROR_IO_PENDING) => {
                    if cancelled.load(Ordering::Acquire) {
                        let mut transferred = 0u32;
                        unsafe {
                            let _ = CancelIoEx(pipe.raw(), Some(&overlapped));
                            let _ = GetOverlappedResult(
                                pipe.raw(),
                                &overlapped,
                                &mut transferred,
                                true,
                            );
                        }
                        return Err(SandboxError::Ipc("Named Pipe accept cancelled".into()));
                    }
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

    struct CancelPipeIoOnDrop {
        handle: Arc<OwnedHandle>,
        cancelled: Arc<std::sync::atomic::AtomicBool>,
        armed: bool,
    }

    impl CancelPipeIoOnDrop {
        fn disarm(&mut self) {
            self.armed = false;
        }
    }

    impl Drop for CancelPipeIoOnDrop {
        fn drop(&mut self) {
            if self.armed {
                self.cancelled
                    .store(true, std::sync::atomic::Ordering::Release);
                unsafe {
                    let _ = CancelIoEx(self.handle.raw(), None);
                }
            }
        }
    }

    fn overlapped_read_sync(pipe: HANDLE, buf: &mut [u8]) -> std::io::Result<usize> {
        overlapped_read_sync_timeout(pipe, buf, INFINITE)
    }

    fn overlapped_read_sync_timeout(
        pipe: HANDLE,
        buf: &mut [u8],
        timeout_ms: u32,
    ) -> std::io::Result<usize> {
        let ev_raw = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let event = OwnedHandle::new(ev_raw).map_err(|e| std::io::Error::other(e.to_string()))?;

        let mut overlapped = OVERLAPPED {
            hEvent: event.raw(),
            ..Default::default()
        };
        let mut read = 0u32;
        let max_len = buf.len().min(u32::MAX as usize);
        match unsafe {
            ReadFile(
                pipe,
                Some(&mut buf[..max_len]),
                Some(&mut read),
                Some(&mut overlapped),
            )
        } {
            Ok(()) => Ok(read as usize),
            Err(err) if WIN32_ERROR::from_error(&err) == Some(ERROR_IO_PENDING) => {
                let wait = unsafe { WaitForSingleObject(event.raw(), timeout_ms) };
                if wait != WAIT_OBJECT_0 {
                    // Cancel pending overlapped I/O and wait for completion BEFORE `overlapped`
                    // and `buf` leave the stack to prevent kernel writes to freed stack memory.
                    unsafe {
                        let _ = CancelIoEx(pipe, Some(&overlapped));
                        let _ = GetOverlappedResult(pipe, &overlapped, &mut read, true);
                    }
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "Named Pipe read timed out",
                    ));
                }
                match unsafe { GetOverlappedResult(pipe, &overlapped, &mut read, false) } {
                    Ok(()) => Ok(read as usize),
                    Err(err) => {
                        if matches!(
                            WIN32_ERROR::from_error(&err),
                            Some(ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED)
                        ) {
                            Ok(0)
                        } else {
                            Err(std::io::Error::from(err))
                        }
                    }
                }
            }
            Err(err) => {
                if matches!(
                    WIN32_ERROR::from_error(&err),
                    Some(ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED)
                ) {
                    // ERROR_BROKEN_PIPE (109) / ERROR_PIPE_NOT_CONNECTED (233) => clean EOF
                    Ok(0)
                } else {
                    Err(std::io::Error::from(err))
                }
            }
        }
    }

    fn overlapped_write_sync(pipe: HANDLE, buf: &[u8]) -> std::io::Result<usize> {
        let ev_raw = unsafe { CreateEventW(None, true, false, PCWSTR::null()) }
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let event = OwnedHandle::new(ev_raw).map_err(|e| std::io::Error::other(e.to_string()))?;

        let mut overlapped = OVERLAPPED {
            hEvent: event.raw(),
            ..Default::default()
        };
        let mut written = 0u32;
        let max_len = buf.len().min(u32::MAX as usize);
        match unsafe {
            WriteFile(
                pipe,
                Some(&buf[..max_len]),
                Some(&mut written),
                Some(&mut overlapped),
            )
        } {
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

    /// Server-side peer allowlist re-checked via `ImpersonateNamedPipeClient` + `OpenThreadToken`
    /// on the very first `ReadFile` before exposing any payload bytes to the caller.
    #[derive(Clone)]
    struct FirstReadImpersonationCheck {
        allowed_client_sids: Arc<Vec<String>>,
        allowed_appcontainer_sids: Arc<Vec<String>>,
    }

    /// Async wrapper over an overlapped Win32 Named Pipe handle.
    pub struct WinNamedPipeStream {
        handle: Arc<OwnedHandle>,
        is_server_end: bool,
        pending_bytes: std::collections::VecDeque<u8>,
        pending_impersonation_check: Option<FirstReadImpersonationCheck>,
        read_fut: Option<tokio::task::JoinHandle<std::io::Result<Vec<u8>>>>,
        write_fut: Option<tokio::task::JoinHandle<std::io::Result<usize>>>,
    }

    impl WinNamedPipeStream {
        fn new_client(handle: OwnedHandle) -> Self {
            Self {
                handle: Arc::new(handle),
                is_server_end: false,
                pending_bytes: std::collections::VecDeque::new(),
                pending_impersonation_check: None,
                read_fut: None,
                write_fut: None,
            }
        }

        fn new_server(
            handle: Arc<OwnedHandle>,
            prefetched: Option<u8>,
            strict_verified: bool,
            allowed_client_sids: Vec<String>,
            allowed_appcontainer_sids: Vec<String>,
        ) -> Self {
            let mut pending_bytes = std::collections::VecDeque::new();
            if let Some(b) = prefetched {
                pending_bytes.push_back(b);
            }
            Self {
                handle,
                is_server_end: true,
                pending_bytes,
                pending_impersonation_check: if strict_verified {
                    None
                } else {
                    Some(FirstReadImpersonationCheck {
                        allowed_client_sids: Arc::new(allowed_client_sids),
                        allowed_appcontainer_sids: Arc::new(allowed_appcontainer_sids),
                    })
                },
                read_fut: None,
                write_fut: None,
            }
        }
    }

    impl Drop for WinNamedPipeStream {
        fn drop(&mut self) {
            if self.read_fut.is_some() || self.write_fut.is_some() {
                unsafe {
                    let _ = CancelIoEx(self.handle.raw(), None);
                }
            }
            // Note: Do NOT call `DisconnectNamedPipe` on normal drop. Each accepted client owns
            // a dedicated non-reused pipe handle; Microsoft's `DisconnectNamedPipe` forcibly
            // discards unread bytes buffered in the kernel pipe and returns ERROR_BROKEN_PIPE to
            // clients (like `keeper-prompt.exe`) that have not finished calling `ReadFile`.
            // Simply closing the handle via `OwnedHandle::drop` (`CloseHandle`) preserves all
            // written bytes for the client to drain cleanly before observing EOF. Unauthorized
            // peers are still forcibly disconnected explicitly via `DisconnectNamedPipe`.
            let _ = self.is_server_end;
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
            if !self.pending_bytes.is_empty() {
                let to_copy = self.pending_bytes.len().min(buf.remaining());
                for _ in 0..to_copy {
                    if let Some(b) = self.pending_bytes.pop_front() {
                        buf.put_slice(&[b]);
                    }
                }
                return Poll::Ready(Ok(()));
            }
            if self.read_fut.is_none() {
                let handle = Arc::clone(&self.handle);
                let len = buf.remaining().min(65_536);
                let impersonation_check = self.pending_impersonation_check.take();
                self.read_fut = Some(tokio::task::spawn_blocking(move || {
                    let mut tmp = vec![0u8; len];
                    let n = overlapped_read_sync(handle.raw(), &mut tmp)?;
                    if n > 0 {
                        if let Some(check) = impersonation_check {
                            if let Err(err) = verify_pipe_client_impersonated_strict(
                                handle.raw(),
                                &check.allowed_client_sids,
                                &check.allowed_appcontainer_sids,
                            ) {
                                tmp.fill(0);
                                unsafe {
                                    let _ = DisconnectNamedPipe(handle.raw());
                                }
                                return Err(std::io::Error::new(
                                    std::io::ErrorKind::PermissionDenied,
                                    err.to_string(),
                                ));
                            }
                        }
                    }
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
                            let take = data.len().min(buf.remaining());
                            buf.put_slice(&data[..take]);
                            if take < data.len() {
                                self.pending_bytes.extend(&data[take..]);
                            }
                            Poll::Ready(Ok(()))
                        }
                        Ok(Err(e)) => Poll::Ready(Err(e)),
                        Err(join_err) => Poll::Ready(Err(std::io::Error::other(join_err))),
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
                        Err(join_err) => Poll::Ready(Err(std::io::Error::other(join_err))),
                    }
                }
            }
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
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
            let pending = Arc::new({
                let mut slot = self.next_instance.lock().await;
                match slot.take() {
                    Some(handle) => handle,
                    None => create_pipe_instance(&self.config, false)?,
                }
            });

            let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let mut cancel_guard = CancelPipeIoOnDrop {
                handle: Arc::clone(&pending),
                cancelled: Arc::clone(&cancelled),
                armed: true,
            };

            let pending_for_connect = Arc::clone(&pending);
            let cancelled_for_connect = Arc::clone(&cancelled);
            let connected = tokio::task::spawn_blocking(move || {
                connect_overlapped_blocking(&pending_for_connect, &cancelled_for_connect)?;
                Ok::<(), SandboxError>(())
            })
            .await
            .map_err(|e| SandboxError::Ipc(format!("accept task join error: {e}")))?;

            // Immediately create the next listening instance BEFORE verifying the connected peer,
            // so concurrent clients never hit ERROR_PIPE_BUSY and no squatter can claim the name.
            {
                let mut slot = self.next_instance.lock().await;
                if slot.is_none() {
                    *slot = Some(create_pipe_instance(&self.config, false)?);
                }
            }

            connected?;
            let allowed = self.config.allowed_client_sids.clone();
            let allowed_ac = self.config.allowed_appcontainer_sids.clone();
            let pending_for_verify = Arc::clone(&pending);
            let outcome = tokio::task::spawn_blocking(move || {
                match verify_pipe_client_on_accept(pending_for_verify.raw(), &allowed, &allowed_ac)
                {
                    Ok((peer, prefetched, strict_verified)) => {
                        Ok((peer, prefetched, strict_verified))
                    }
                    Err(err) => {
                        unsafe {
                            let _ = DisconnectNamedPipe(pending_for_verify.raw());
                        }
                        Err(err)
                    }
                }
            })
            .await
            .map_err(|e| SandboxError::Ipc(format!("verify task join error: {e}")))?;
            cancel_guard.disarm();

            match outcome {
                Ok((peer, prefetched, strict_verified)) => Ok(LocalConnection {
                    peer,
                    stream: Box::new(WinNamedPipeStream::new_server(
                        pending,
                        prefetched,
                        strict_verified,
                        self.config.allowed_client_sids.clone(),
                        self.config.allowed_appcontainer_sids.clone(),
                    )),
                }),
                Err(SandboxError::UnauthorizedClient { pid, sid }) => {
                    tracing::warn!(pid, %sid, "rejected unauthorized Named Pipe client before reading");
                    Err(SandboxError::UnauthorizedClient { pid, sid })
                }
                Err(err) => Err(err),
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
                let mut raw = None;
                let mut last_err = None;
                for attempt in 0..5 {
                    match unsafe {
                        CreateFileW(
                            PCWSTR(path_w.as_ptr()),
                            GENERIC_READ.0 | GENERIC_WRITE.0,
                            FILE_SHARE_NONE,
                            None,
                            OPEN_EXISTING,
                            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                            HANDLE::default(),
                        )
                    } {
                        Ok(h) => {
                            raw = Some(h);
                            break;
                        }
                        Err(e)
                            if WIN32_ERROR::from_error(&e) == Some(ERROR_PIPE_BUSY)
                                && attempt < 4 =>
                        {
                            let _ = unsafe { WaitNamedPipeW(PCWSTR(path_w.as_ptr()), 500) };
                            last_err = Some(e);
                        }
                        Err(e) => {
                            last_err = Some(e);
                            break;
                        }
                    }
                }
                let raw = raw.ok_or_else(|| {
                    SandboxError::Ipc(format!(
                        "CreateFileW pipe connect failed: {}",
                        last_err.map(|e| e.to_string()).unwrap_or_default()
                    ))
                })?;
                let handle = OwnedHandle::new(raw)?;

                if !expected.is_empty() {
                    let mut server_pid: u32 = 0;
                    unsafe { GetNamedPipeServerProcessId(handle.raw(), &mut server_pid) }.map_err(
                        |e| SandboxError::Ipc(format!("GetNamedPipeServerProcessId failed: {e}")),
                    )?;
                    if let Some(server_sid) = query_process_token_sid_or_access_denied(server_pid)?
                    {
                        if !verify_sid_against_allowlist(&server_sid, &expected)? {
                            return Err(SandboxError::UnauthorizedClient {
                                pid: server_pid,
                                sid: server_sid,
                            });
                        }
                    } else {
                        // Lower-integrity client connecting to a higher-integrity server (e.g.
                        // Medium-IL broker -> LocalSystem WFP helper, or AppContainer -> Medium-IL
                        // broker): verify the kernel pipe object's Owner/Group SIDs instead.
                        let (owner_sid, group_sid) =
                            query_pipe_object_owner_and_group_sids(handle.raw())?;
                        let owner_allowed = verify_sid_against_allowlist(&owner_sid, &expected)?;
                        let local_system_default_owner = owner_sid
                            .eq_ignore_ascii_case("S-1-5-32-544")
                            && group_sid
                                .as_deref()
                                .is_some_and(|g| g.eq_ignore_ascii_case("S-1-5-18"))
                            && verify_sid_against_allowlist("S-1-5-18", &expected)?;
                        if !owner_allowed && !local_system_default_owner {
                            return Err(SandboxError::UnauthorizedClient {
                                pid: server_pid,
                                sid: owner_sid,
                            });
                        }
                    }
                }
                Ok(handle)
            })
            .await
            .map_err(|e| SandboxError::Ipc(format!("connect task join error: {e}")))??;

            Ok(Box::new(WinNamedPipeStream::new_client(handle)))
        }
    }

    /// Probes whether a local Windows Named Pipe endpoint is currently hosted without consuming
    /// a pipe instance.
    pub fn named_pipe_exists(pipe_path: &str) -> bool {
        if validate_pipe_path(pipe_path).is_err() {
            return false;
        }
        let wide = to_wide_null(pipe_path);
        if unsafe { WaitNamedPipeW(PCWSTR(wide.as_ptr()), 50) }.as_bool() {
            return true;
        }
        matches!(
            unsafe { GetLastError() },
            ERROR_SEM_TIMEOUT | ERROR_PIPE_BUSY
        )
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

        /// Returns a client handle that presents `sid` and `pid` upon connection (unsandboxed).
        pub fn client_for_peer(&self, pid: u32, sid: impl Into<String>) -> MockPipeClient {
            MockPipeClient {
                peer: PeerIdentity {
                    pid,
                    sid: sid.into(),
                    appcontainer_sid: None,
                },
                tx: self.tx.clone(),
                expected_endpoint: self.config.pipe_path.clone(),
            }
        }

        /// Returns a client handle that presents `sid`, `pid`, and an AppContainer SID upon connection.
        pub fn client_for_appcontainer(
            &self,
            pid: u32,
            sid: impl Into<String>,
            appcontainer_sid: impl Into<String>,
        ) -> MockPipeClient {
            MockPipeClient {
                peer: PeerIdentity {
                    pid,
                    sid: sid.into(),
                    appcontainer_sid: Some(appcontainer_sid.into()),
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

            if !self.config.allowed_appcontainer_sids.is_empty() {
                let ac_allowed = pending
                    .peer
                    .appcontainer_sid
                    .as_deref()
                    .and_then(|ac| is_sid_allowed(ac, &self.config.allowed_appcontainer_sids).ok())
                    .unwrap_or(false);
                if !ac_allowed {
                    let peer = pending.peer;
                    drop(pending.server_side);
                    return Err(SandboxError::UnauthorizedClient {
                        pid: peer.pid,
                        sid: peer.appcontainer_sid.unwrap_or(peer.sid),
                    });
                }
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
                    appcontainer_sid: None,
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
        assert!(validate_windows_sid(
            "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
        )
        .is_ok());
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
        const AC_SID: &str = "S-1-15-2-10-20-30-40-50-60-70";
        assert_eq!(
            build_pipe_sddl(OWNER_SID, RUNNER_SID).unwrap(),
            format!("O:{OWNER_SID}D:P(A;;GA;;;{OWNER_SID})(A;;GRGW;;;{RUNNER_SID})")
        );
        assert_eq!(
            build_pipe_sddl(OWNER_SID, AC_SID).unwrap(),
            format!("O:{OWNER_SID}D:P(A;;GA;;;{OWNER_SID})(A;;GRGW;;;{AC_SID})S:(ML;;NW;;;LW)")
        );
        assert_eq!(
            build_appcontainer_pipe_sddl(OWNER_SID, AC_SID).unwrap(),
            format!("O:{OWNER_SID}D:P(A;;GA;;;{OWNER_SID})(A;;GRGW;;;{AC_SID})S:(ML;;NW;;;LW)")
        );
        assert_eq!(
            build_connect_pipe_sddl(OWNER_SID).unwrap(),
            format!("O:{OWNER_SID}D:P(A;;GA;;;{OWNER_SID})(A;;GA;;;SY)")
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

    #[tokio::test]
    async fn mock_pipe_enforces_allowed_appcontainer_sids_rejecting_unsandboxed_same_user() {
        const AC_SID: &str = "S-1-15-2-10-20-30-40-50-60-70";
        const OTHER_AC_SID: &str = "S-1-15-2-99-98-97-96-95-94-93";

        let cfg = PipeServerConfig::new(
            broker_pipe_path(OWNER_SID).unwrap(),
            build_pipe_sddl(OWNER_SID, AC_SID).unwrap(),
            vec![OWNER_SID.to_string()],
        )
        .unwrap()
        .with_allowed_appcontainer_sids(vec![AC_SID.to_string()])
        .unwrap();
        let server = MockPipeServer::bind(cfg);

        // Unsandboxed same-user process MUST be rejected!
        let unsandboxed = server.client_for_peer(1111, OWNER_SID);
        let _stream1 = unsandboxed.connect(server.endpoint()).await.unwrap();
        assert!(matches!(
            server.accept().await,
            Err(SandboxError::UnauthorizedClient { pid: 1111, .. })
        ));

        // Wrong AppContainer SID MUST be rejected!
        let wrong_ac = server.client_for_appcontainer(2222, OWNER_SID, OTHER_AC_SID);
        let _stream2 = wrong_ac.connect(server.endpoint()).await.unwrap();
        assert!(matches!(
            server.accept().await,
            Err(SandboxError::UnauthorizedClient { pid: 2222, .. })
        ));

        // Matching AppContainer SID is accepted!
        let good_ac = server.client_for_appcontainer(3333, OWNER_SID, AC_SID);
        let _stream3 = good_ac.connect(server.endpoint()).await.unwrap();
        let conn = server.accept().await.unwrap();
        assert_eq!(conn.peer.pid, 3333);
        assert_eq!(conn.peer.sid, OWNER_SID);
        assert_eq!(conn.peer.appcontainer_sid.as_deref(), Some(AC_SID));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_named_pipe_impersonates_peer_and_enforces_appcontainer_sids() {
        use super::windows_pipe::{WindowsNamedPipeClient, WindowsNamedPipeServer};

        let owner_sid = crate::paths::current_user_sid().unwrap();
        let unique = uuid::Uuid::new_v4();

        // 1. Same-user client accepted via ImpersonateNamedPipeClient when no AppContainer allowlist.
        let pipe_ok = format!(r"\\.\pipe\keeper-test-impersonate-{unique}");
        let sddl = build_pipe_sddl(&owner_sid, &owner_sid).unwrap();
        let cfg_ok =
            PipeServerConfig::new(pipe_ok.clone(), sddl.clone(), vec![owner_sid.clone()]).unwrap();
        let server_ok = WindowsNamedPipeServer::bind(cfg_ok).unwrap();

        let client_ep = pipe_ok.clone();
        let expected_sid = owner_sid.clone();
        let client_task = tokio::spawn(async move {
            let client = WindowsNamedPipeClient {
                expected_server_sids: vec![expected_sid],
            };
            let mut stream = client.connect(&client_ep).await.unwrap();
            stream.write_all(b"hi").await.unwrap();
            let mut resp = [0u8; 2];
            stream.read_exact(&mut resp).await.unwrap();
            resp
        });

        let mut conn = server_ok.accept().await.unwrap();
        assert_eq!(conn.peer.sid, owner_sid);
        assert_eq!(conn.peer.appcontainer_sid, None);
        let mut req = [0u8; 2];
        conn.read_exact(&mut req).await.unwrap();
        assert_eq!(&req, b"hi");
        conn.write_all(b"ok").await.unwrap();
        assert_eq!(&client_task.await.unwrap(), b"ok");

        // 2. Unsandboxed same-user client MUST be rejected when allowed_appcontainer_sids is set!
        let pipe_ac = format!(r"\\.\pipe\keeper-test-ac-only-{unique}");
        let cfg_ac = PipeServerConfig::new(pipe_ac.clone(), sddl, vec![owner_sid.clone()])
            .unwrap()
            .with_allowed_appcontainer_sids(vec!["S-1-15-2-1-2-3-4-5-6-7".to_string()])
            .unwrap();
        let server_ac = WindowsNamedPipeServer::bind(cfg_ac).unwrap();

        let ac_ep = pipe_ac.clone();
        let _client_ac = tokio::spawn(async move {
            let client = WindowsNamedPipeClient::default();
            let _ = client.connect(&ac_ep).await;
        });

        let err = match server_ac.accept().await {
            Ok(_) => {
                panic!("unsandboxed same-user client must be rejected on AppContainer-only pipe")
            }
            Err(e) => e,
        };
        assert!(matches!(err, SandboxError::UnauthorizedClient { .. }));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_named_pipe_server_drop_preserves_buffered_reply_for_delayed_client_read() {
        let owner_sid = crate::paths::current_user_sid().unwrap();
        let pipe_path = format!(
            r"\\.\pipe\keeper-drop-buf-{}",
            uuid::Uuid::new_v4().simple()
        );
        let sddl = build_pipe_sddl(&owner_sid, &owner_sid).unwrap();
        let cfg = PipeServerConfig::new(pipe_path.clone(), sddl, vec![owner_sid.clone()]).unwrap();
        let server = windows_pipe::WindowsNamedPipeServer::bind(cfg).unwrap();

        let ep = pipe_path.clone();
        let expected_sid = owner_sid.clone();
        let client_task = tokio::spawn(async move {
            let client = windows_pipe::WindowsNamedPipeClient {
                expected_server_sids: vec![expected_sid],
            };
            let mut stream = client.connect(&ep).await.unwrap();
            // Simulate a delayed client read (e.g., keeper-prompt.exe under heavy load) AFTER
            // the server has already written the reply and dropped its handle.
            tokio::time::sleep(std::time::Duration::from_millis(80)).await;
            let mut buf = Vec::new();
            stream.read_to_end(&mut buf).await.unwrap();
            buf
        });

        let mut conn = server.accept().await.unwrap();
        conn.write_all(b"buffered-secret-frame").await.unwrap();
        drop(conn);

        let received = client_task.await.unwrap();
        assert_eq!(received, b"buffered-secret-frame");
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_named_pipe_handles_concurrent_clients_with_sqos_identification() {
        use super::windows_pipe::{WindowsNamedPipeClient, WindowsNamedPipeServer};
        use std::sync::Arc;

        let owner_sid = crate::paths::current_user_sid().unwrap();
        let unique = uuid::Uuid::new_v4();
        let pipe = format!(r"\\.\pipe\keeper-test-concurrent-{unique}");
        let sddl = build_pipe_sddl(&owner_sid, &owner_sid).unwrap();
        let cfg = PipeServerConfig::new(pipe.clone(), sddl, vec![owner_sid.clone()]).unwrap();
        let server = Arc::new(WindowsNamedPipeServer::bind(cfg).unwrap());

        let srv = Arc::clone(&server);
        let accept_loop = tokio::spawn(async move {
            for _ in 0..4 {
                let mut conn = srv.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4];
                    conn.read_exact(&mut buf).await.unwrap();
                    conn.write_all(&buf).await.unwrap();
                });
            }
        });

        let mut tasks = Vec::new();
        for idx in 0u8..4 {
            let ep = pipe.clone();
            let sid = owner_sid.clone();
            tasks.push(tokio::spawn(async move {
                let client = WindowsNamedPipeClient {
                    expected_server_sids: vec![sid],
                };
                let mut stream = client.connect(&ep).await.unwrap();
                let payload = [b'p', b'i', b'n', b'0' + idx];
                stream.write_all(&payload).await.unwrap();
                let mut reply = [0u8; 4];
                stream.read_exact(&mut reply).await.unwrap();
                assert_eq!(reply, payload);
            }));
        }

        for t in tasks {
            t.await.unwrap();
        }
        accept_loop.await.unwrap();
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_named_pipe_accept_cancels_cleanly_on_abort() {
        use super::windows_pipe::WindowsNamedPipeServer;

        let owner_sid = crate::paths::current_user_sid().unwrap();
        let unique = uuid::Uuid::new_v4();
        let pipe = format!(r"\\.\pipe\keeper-test-cancel-{unique}");
        let sddl = build_appcontainer_pipe_sddl(&owner_sid, "S-1-15-2-1-2-3-4-5-6-7").unwrap();
        let cfg = PipeServerConfig::new(pipe, sddl, vec![owner_sid]).unwrap();
        let server = WindowsNamedPipeServer::bind(cfg).unwrap();

        let task = tokio::spawn(async move {
            let _ = server.accept().await;
        });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        task.abort();
        let _ = task.await;
        // If `CancelIoEx` did not wake the blocking `ConnectNamedPipe`, the Tokio runtime drop
        // at the end of this test would hang indefinitely.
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
