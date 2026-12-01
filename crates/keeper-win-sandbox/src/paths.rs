//! Trusted Windows executable path canonicalization, DACL ownership/write-ACE
//! verification, and SHA-256 digest computation.

use std::io::Read;
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::ipc::validate_windows_sid;
use crate::{Result, SandboxError};

/// `NT SERVICE\TrustedInstaller` SID.
pub const TRUSTED_INSTALLER_SID: &str =
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

/// Windows SCM service name for the OS-isolated Keeper MCP runner (`NT SERVICE\KeeperRunner`).
pub const KEEPER_RUNNER_SERVICE_NAME: &str = "KeeperRunner";

/// Deterministic Windows Virtual Service Account SID (`sc.exe showsid KeeperRunner`) derived from
/// `SHA-1(UTF-16LE("KEEPERRUNNER"))` under `NT SERVICE` (`S-1-5-80-...`).
pub const KEEPER_RUNNER_SERVICE_SID: &str =
    "S-1-5-80-676917887-2544083614-2925613176-352222489-2823171897";

/// `NT AUTHORITY\SYSTEM` SID.
pub const LOCAL_SYSTEM_SID: &str = "S-1-5-18";

/// `BUILTIN\Administrators` SID.
pub const BUILTIN_ADMINISTRATORS_SID: &str = "S-1-5-32-544";

/// `CREATOR OWNER` SID (permitted only on `INHERIT_ONLY_ACE` entries).
pub const CREATOR_OWNER_SID: &str = "S-1-3-0";

/// File/directory access mask bits representing write, append, delete, or ACL modification.
pub const WRITE_ACCESS_MASK: u32 = 0x0002 // FILE_WRITE_DATA / FILE_ADD_FILE
    | 0x0004 // FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY
    | 0x0010 // FILE_WRITE_EA
    | 0x0100 // FILE_WRITE_ATTRIBUTES
    | 0x0001_0000 // DELETE
    | 0x0004_0000 // WRITE_DAC
    | 0x0008_0000 // WRITE_OWNER
    | 0x0200_0000 // MAXIMUM_ALLOWED
    | 0x1000_0000 // GENERIC_ALL
    | 0x4000_0000; // GENERIC_WRITE

/// Trusted Windows root directories allowed to host `local_command` / `networked_command` binaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedRootConfig {
    roots: Vec<String>,
}

impl TrustedRootConfig {
    /// Default standard Windows trusted installation roots (`System32`, `SysWOW64`,
    /// `Program Files`, `Program Files (x86)`).
    pub fn default_windows_roots() -> Self {
        Self {
            roots: vec![
                r"C:\Windows\System32".to_owned(),
                r"C:\Windows\SysWOW64".to_owned(),
                r"C:\Program Files".to_owned(),
                r"C:\Program Files (x86)".to_owned(),
            ],
        }
    }

    /// Builds trusted roots from `%SystemRoot%` (`System32` + `SysWOW64`), `%ProgramFiles%`,
    /// and `%ProgramFiles(x86)%`, validating each root path and falling back safely when unset.
    pub fn from_env() -> Result<Self> {
        let mut roots = Vec::new();
        let mut push_unique = |candidate: String| {
            if !roots
                .iter()
                .any(|existing: &String| existing.eq_ignore_ascii_case(&candidate))
            {
                roots.push(candidate);
            }
        };
        if let Ok(sys_root) = std::env::var("SystemRoot") {
            let trimmed = sys_root.trim_end_matches(['\\', '/']);
            push_unique(normalize_root_path(&format!(r"{trimmed}\System32"))?);
            push_unique(normalize_root_path(&format!(r"{trimmed}\SysWOW64"))?);
        }
        if let Ok(pf) = std::env::var("ProgramFiles") {
            push_unique(normalize_root_path(&pf)?);
        }
        if let Ok(pf86) = std::env::var("ProgramFiles(x86)") {
            push_unique(normalize_root_path(&pf86)?);
        }
        if roots.is_empty() {
            return Ok(Self::default_windows_roots());
        }
        Ok(Self { roots })
    }

    /// Creates a custom trusted root configuration (useful for tests).
    pub fn new(roots: Vec<String>) -> Result<Self> {
        if roots.is_empty() {
            return Err(SandboxError::UntrustedExecutable(
                "at least one trusted root directory is required".into(),
            ));
        }
        let mut normalized = Vec::with_capacity(roots.len());
        for root in roots {
            normalized.push(normalize_root_path(&root)?);
        }
        Ok(Self { roots: normalized })
    }

    /// Returns the normalized trusted root paths.
    pub fn roots(&self) -> &[String] {
        &self.roots
    }
}

fn normalize_root_path(path: &str) -> Result<String> {
    let stripped = strip_extended_length_prefix(path)?;
    validate_windows_directory_syntax(stripped)
}

/// Strips the Win32 `\\?\` extended-length local drive prefix and rejects UNC / device paths.
pub fn strip_extended_length_prefix(path: &str) -> Result<&str> {
    if path.is_empty() || path.contains('\0') {
        return Err(SandboxError::InvalidPath(
            "path must not be empty or contain NUL bytes".into(),
        ));
    }
    if path.starts_with(r"\\?\UNC\") || path.starts_with(r"\\?\unc\") {
        return Err(SandboxError::UntrustedExecutable(
            "UNC paths are forbidden".into(),
        ));
    }
    if let Some(local) = path.strip_prefix(r"\\?\") {
        if local.as_bytes().get(1) != Some(&b':') {
            return Err(SandboxError::UntrustedExecutable(
                "extended path must resolve to a local drive letter".into(),
            ));
        }
        return Ok(local);
    }
    if path.starts_with(r"\\") || path.starts_with("//") || path.starts_with(r"\??\") {
        return Err(SandboxError::UntrustedExecutable(
            "UNC and device namespace paths are forbidden".into(),
        ));
    }
    Ok(path)
}

fn validate_windows_components(path: &str) -> Result<String> {
    let stripped = strip_extended_length_prefix(path)?;
    if stripped.contains('/') {
        return Err(SandboxError::InvalidPath(
            "Windows executable path must use canonical backslashes".into(),
        ));
    }
    let bytes = stripped.as_bytes();
    if bytes.len() < 4 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\' {
        return Err(SandboxError::InvalidPath(
            "path must be an absolute Windows drive path (e.g. C:\\...)".into(),
        ));
    }
    let rest = &stripped[3..];
    if rest.is_empty() || rest.ends_with('\\') {
        return Err(SandboxError::InvalidPath(
            "path must not be empty or end with a trailing backslash".into(),
        ));
    }
    let mut normalized_parts = Vec::new();
    for comp in rest.split('\\') {
        if comp.is_empty() || comp == "." || comp == ".." {
            return Err(SandboxError::InvalidPath(
                "path must not contain empty, '.', or '..' components".into(),
            ));
        }
        if comp.contains(':') {
            return Err(SandboxError::InvalidPath(
                "path components must not contain ':' (alternate data streams forbidden)".into(),
            ));
        }
        if comp.ends_with(' ') || comp.ends_with('.') {
            return Err(SandboxError::InvalidPath(
                "path components must not end with trailing spaces or dots".into(),
            ));
        }
        if comp.bytes().any(|b| b < 0x20) {
            return Err(SandboxError::InvalidPath(
                "path contains control characters".into(),
            ));
        }
        normalized_parts.push(comp);
    }
    let drive = (bytes[0] as char).to_ascii_uppercase();
    Ok(format!("{drive}:\\{}", normalized_parts.join("\\")))
}

fn validate_windows_directory_syntax(path: &str) -> Result<String> {
    let trimmed = path.trim_end_matches('\\');
    validate_windows_components(trimmed)
}

/// Validates syntax of an executable path (`.exe` or `.com`) prior to opening it on Windows.
pub fn validate_windows_executable_syntax(path: &str) -> Result<String> {
    let normalized = validate_windows_components(path)?;
    let lower = normalized.to_ascii_lowercase();
    if !(lower.ends_with(".exe") || lower.ends_with(".com")) {
        return Err(SandboxError::UntrustedExecutable(
            "executable must have .exe or .com extension".into(),
        ));
    }
    Ok(normalized)
}

/// Checks whether `canonical_path` resides strictly inside one of `roots` (case-insensitive).
pub fn is_within_trusted_root(canonical_path: &str, roots: &[String]) -> bool {
    let lower_path = canonical_path.to_ascii_lowercase();
    for root in roots {
        let lower_root = root.trim_end_matches('\\').to_ascii_lowercase();
        if lower_path.len() > lower_root.len()
            && lower_path.starts_with(&lower_root)
            && lower_path.as_bytes()[lower_root.len()] == b'\\'
        {
            return true;
        }
    }
    false
}

/// Returns the matching trusted root prefix for `canonical_path`, if any.
pub fn matching_trusted_root<'a>(canonical_path: &str, roots: &'a [String]) -> Option<&'a str> {
    let lower_path = canonical_path.to_ascii_lowercase();
    for root in roots {
        let trimmed = root.trim_end_matches('\\');
        let lower_root = trimmed.to_ascii_lowercase();
        if lower_path.len() > lower_root.len()
            && lower_path.starts_with(&lower_root)
            && lower_path.as_bytes()[lower_root.len()] == b'\\'
        {
            return Some(trimmed);
        }
    }
    None
}

/// Parsed Windows ACE classification used by the platform-independent DACL policy checker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AceKind {
    Allow,
    Deny,
    Other(u8),
}

/// Platform-independent representation of one Windows DACL ACE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAce {
    /// ACE type (`ACCESS_ALLOWED_ACE_TYPE`, `ACCESS_DENIED_ACE_TYPE`, or other).
    pub kind: AceKind,
    /// Raw ACE flags (`INHERIT_ONLY_ACE`, etc.).
    pub flags: u8,
    /// Access mask granted or denied.
    pub mask: u32,
    /// Canonical Windows SID string (`S-1-...`).
    pub sid: String,
    /// True if `INHERIT_ONLY_ACE` (0x08) is set.
    pub inherit_only: bool,
}

/// Returns `true` when `sid` is one of the trusted Windows system/admin owner principals.
pub fn is_trusted_admin_sid(sid: &str) -> bool {
    sid.eq_ignore_ascii_case(TRUSTED_INSTALLER_SID)
        || sid.eq_ignore_ascii_case(LOCAL_SYSTEM_SID)
        || sid.eq_ignore_ascii_case(BUILTIN_ADMINISTRATORS_SID)
}

/// Verifies owner SID and DACL ACEs against Keeper's fail-closed Windows security policy:
/// - Owner MUST be `TrustedInstaller`, `SYSTEM`, or `Administrators`.
/// - DACL MUST be present and non-empty (NULL DACL grants Everyone full access -> rejected).
/// - No unknown/callback ACE types are allowed (fail-closed).
/// - No non-admin/untrusted SID (including `current_user_sid`, `Users`, `Everyone`,
///   `Authenticated Users`) may have an `ACCESS_ALLOWED` ACE containing any write/modify/ACL bit.
pub fn verify_dacl_aces(
    owner_sid: &str,
    dacl: Option<&[ParsedAce]>,
    current_user_sid: Option<&str>,
) -> Result<()> {
    let owner = validate_windows_sid(owner_sid)?;
    if !is_trusted_admin_sid(owner) {
        return Err(SandboxError::UntrustedExecutable(format!(
            "untrusted object owner SID: {owner}"
        )));
    }

    if let Some(user_sid) = current_user_sid {
        validate_windows_sid(user_sid)?;
    }

    let Some(aces) = dacl else {
        return Err(SandboxError::UntrustedExecutable(
            "object has a NULL DACL (unrestricted access)".into(),
        ));
    };
    if aces.is_empty() {
        return Err(SandboxError::UntrustedExecutable(
            "object has an empty DACL".into(),
        ));
    }

    for ace in aces {
        let sid = validate_windows_sid(&ace.sid)?;
        match ace.kind {
            AceKind::Deny => {
                // Deny ACEs reduce access; continue scanning remaining ACEs.
            }
            AceKind::Allow => {
                if (ace.mask & WRITE_ACCESS_MASK) == 0 {
                    continue;
                }
                if is_trusted_admin_sid(sid) {
                    continue;
                }
                if ace.inherit_only && sid.eq_ignore_ascii_case(CREATOR_OWNER_SID) {
                    // Standard Windows Program Files inherit-only CREATOR OWNER template ACE;
                    // non-admins cannot create files here because they lack write ACEs.
                    continue;
                }
                if let Some(user_sid) = current_user_sid {
                    if sid.eq_ignore_ascii_case(user_sid) {
                        return Err(SandboxError::UntrustedExecutable(format!(
                            "current user SID {sid} holds write access mask {:#x}",
                            ace.mask
                        )));
                    }
                }
                return Err(SandboxError::UntrustedExecutable(format!(
                    "non-admin SID {sid} holds write access mask {:#x}",
                    ace.mask
                )));
            }
            AceKind::Other(ace_type) => {
                return Err(SandboxError::UntrustedExecutable(format!(
                    "unsupported or conditional ACE type {ace_type} (fail-closed)"
                )));
            }
        }
    }

    Ok(())
}

/// Computes lowercase hex SHA-256 of an in-memory byte slice.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Streams `reader` to compute `(byte_length, lowercase_sha256_hex)`.
pub fn sha256_reader<R: Read>(mut reader: R) -> Result<(u64, String)> {
    let mut hasher = Sha256::new();
    let mut total: u64 = 0;
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((total, hex::encode(hasher.finalize())))
}

/// Returns the canonical Windows SID string (`S-1-...`) of the current process's user token.
///
/// Centralizes current-user SID resolution so downstream crates (`keeper-broker`, `keeper-cli`,
/// `keeper-mcp`, `keeper-ui`, `keeper-policy`) do not duplicate raw unsafe Win32 FFI.
pub fn current_user_sid() -> Result<String> {
    #[cfg(windows)]
    {
        windows_paths::current_process_user_sid()
    }
    #[cfg(not(windows))]
    {
        Err(SandboxError::Ipc(
            "current_user_sid is only available on Windows".into(),
        ))
    }
}

/// Applies owner-only filesystem permissions to `path` (file or directory):
/// - On Windows: sets a protected NTFS DACL (`PROTECTED_DACL_SECURITY_INFORMATION`) granting
///   full access (`FA`) exclusively to the current user SID (with `OICI` inheritance on
///   directories) and stripping all inherited ACEs.
/// - On Unix: sets POSIX mode `0o700` for directories and `0o600` for files.
pub fn restrict_path_to_owner(path: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        windows_paths::apply_owner_only_dacl(path)
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            return Err(SandboxError::InvalidPath(
                "refusing to change permissions on a symlink".into(),
            ));
        }
        let mode = if meta.is_dir() { 0o700 } else { 0o600 };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
        Ok(())
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = path;
        Ok(())
    }
}

/// Result of canonicalizing and verifying a Windows trusted executable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedExecutable {
    /// Resolved canonical path (`C:\...`, never UNC, never extended prefix).
    pub canonical_path: String,
    /// Verified owner SID (`TrustedInstaller`, `SYSTEM`, or `Administrators`).
    pub owner_sid: String,
    /// Lowercase hex SHA-256 digest of the verified file handle.
    pub sha256_hex: String,
    /// Executable size in bytes.
    pub size_bytes: u64,
}

#[cfg(windows)]
pub mod windows_paths {
    //! Win32 canonical executable verification (`GetFinalPathNameByHandleW`, reparse-point
    //! checks, `GetSecurityInfo` owner/DACL audit, and handle-based SHA-256 computation).

    use std::ffi::c_void;
    use std::path::Path;

    use sha2::{Digest, Sha256};
    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{
        CloseHandle, LocalFree, BOOL, ERROR_INSUFFICIENT_BUFFER, GENERIC_READ, HANDLE, HLOCAL,
        INVALID_HANDLE_VALUE, WIN32_ERROR,
    };
    use windows::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetSecurityInfo, SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows::Win32::Security::{
        AclSizeInformation, GetAce, GetAclInformation, GetLengthSid, GetSecurityDescriptorDacl,
        GetSecurityDescriptorOwner, GetTokenInformation, IsValidSid, TokenUser, ACCESS_ALLOWED_ACE,
        ACCESS_DENIED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION,
        INHERIT_ONLY_ACE, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY, TOKEN_USER,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, GetFileInformationByHandle, GetFinalPathNameByHandleW, ReadFile,
        BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_NAME_NORMALIZED, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        GETFINALPATHNAMEBYHANDLE_FLAGS, OPEN_EXISTING, READ_CONTROL, VOLUME_NAME_DOS,
    };
    use windows::Win32::System::SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE};
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use super::{
        is_within_trusted_root, matching_trusted_root, strip_extended_length_prefix,
        validate_windows_executable_syntax, verify_dacl_aces, AceKind, ParsedAce,
        TrustedRootConfig, VerifiedExecutable,
    };
    use crate::ipc::validate_windows_sid;
    use crate::{Result, SandboxError};

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    struct OwnedHandle(HANDLE);
    impl OwnedHandle {
        fn new(handle: HANDLE) -> Result<Self> {
            if handle == INVALID_HANDLE_VALUE || handle.is_invalid() {
                return Err(SandboxError::UntrustedExecutable(
                    "invalid Win32 file handle".into(),
                ));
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
                    let _ = LocalFree(HLOCAL(self.0 .0.cast::<c_void>()));
                }
            }
        }
    }

    fn sid_to_string(sid: PSID) -> Result<String> {
        if sid.is_invalid() || !unsafe { IsValidSid(sid) }.as_bool() {
            return Err(SandboxError::UntrustedExecutable(
                "invalid Windows SID in security descriptor".into(),
            ));
        }
        let mut pwstr = PWSTR::null();
        unsafe { ConvertSidToStringSidW(sid, &mut pwstr) }.map_err(|e| {
            SandboxError::UntrustedExecutable(format!("ConvertSidToStringSidW failed: {e}"))
        })?;
        let _guard = LocalPwstrGuard(pwstr);
        let s = unsafe { pwstr.to_string() }.map_err(|e| {
            SandboxError::UntrustedExecutable(format!("SID UTF-16 decode error: {e}"))
        })?;
        validate_windows_sid(&s)?;
        Ok(s)
    }

    pub(super) fn current_process_user_sid() -> Result<String> {
        let mut token_raw = HANDLE::default();
        unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token_raw) }.map_err(
            |e| SandboxError::UntrustedExecutable(format!("OpenProcessToken failed: {e}")),
        )?;
        let token = OwnedHandle::new(token_raw)?;

        let mut needed: u32 = 0;
        let first = unsafe { GetTokenInformation(token.raw(), TokenUser, None, 0, &mut needed) };
        if let Err(err) = first {
            if WIN32_ERROR::from_error(&err) != Some(ERROR_INSUFFICIENT_BUFFER) {
                return Err(SandboxError::UntrustedExecutable(format!(
                    "GetTokenInformation probe failed: {err}"
                )));
            }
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
        .map_err(|e| {
            SandboxError::UntrustedExecutable(format!("GetTokenInformation failed: {e}"))
        })?;

        let token_user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
        sid_to_string(token_user.User.Sid)
    }

    /// Applies a protected owner-only NTFS owner + DACL
    /// (`O:<OwnerSID>D:P(A;[OICI;]FA;;;<OwnerSID>)`) to `path`.
    ///
    /// Setting the explicit Owner SID ensures files created from an elevated Administrator
    /// token (whose Windows default `TokenOwner` is `BUILTIN\Administrators`, `S-1-5-32-544`)
    /// are still owned by the current user's canonical SID and pass owner-only verification.
    pub(super) fn apply_owner_only_dacl(path: &Path) -> Result<()> {
        let meta = std::fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() {
            return Err(SandboxError::InvalidPath(
                "refusing to apply NTFS DACL to a symlink".into(),
            ));
        }

        let owner_sid = current_process_user_sid()?;
        let sddl = if meta.is_dir() {
            format!("O:{owner_sid}D:P(A;OICI;FA;;;{owner_sid})")
        } else {
            format!("O:{owner_sid}D:P(A;;FA;;;{owner_sid})")
        };

        let sddl_w = to_wide_null(&sddl);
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
            SandboxError::InvalidPath(format!(
                "ConvertStringSecurityDescriptorToSecurityDescriptorW failed: {e}"
            ))
        })?;
        let _sd_guard = LocalSdGuard(sd);

        let mut powner = PSID::default();
        let mut owner_defaulted = BOOL(0);
        unsafe { GetSecurityDescriptorOwner(sd, &mut powner, &mut owner_defaulted) }.map_err(
            |e| SandboxError::InvalidPath(format!("GetSecurityDescriptorOwner failed: {e}")),
        )?;
        if powner.is_invalid() || powner.0.is_null() {
            return Err(SandboxError::InvalidPath(
                "owner-only SDDL produced an empty owner SID".into(),
            ));
        }

        let mut dacl_present = BOOL(0);
        let mut pdacl: *mut ACL = std::ptr::null_mut();
        let mut dacl_defaulted = BOOL(0);
        unsafe {
            GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut pdacl, &mut dacl_defaulted)
        }
        .map_err(|e| SandboxError::InvalidPath(format!("GetSecurityDescriptorDacl failed: {e}")))?;
        if !dacl_present.as_bool() || pdacl.is_null() {
            return Err(SandboxError::InvalidPath(
                "owner-only SDDL produced an empty DACL".into(),
            ));
        }

        let path_w = to_wide_null(&path.to_string_lossy());
        let err = unsafe {
            SetNamedSecurityInfoW(
                PCWSTR(path_w.as_ptr()),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION
                    | DACL_SECURITY_INFORMATION
                    | PROTECTED_DACL_SECURITY_INFORMATION,
                powner,
                PSID::default(),
                Some(pdacl),
                None,
            )
        };
        if err != WIN32_ERROR(0) {
            return Err(SandboxError::InvalidPath(format!(
                "SetNamedSecurityInfoW failed: {err:?}"
            )));
        }
        Ok(())
    }

    fn final_path_from_handle(handle: HANDLE) -> Result<String> {
        let mut buf = vec![0u16; 1024];
        let flags = GETFINALPATHNAMEBYHANDLE_FLAGS(FILE_NAME_NORMALIZED.0 | VOLUME_NAME_DOS.0);
        let mut len = unsafe { GetFinalPathNameByHandleW(handle, &mut buf, flags) };
        if len == 0 {
            let err = windows::core::Error::from_win32();
            return Err(SandboxError::UntrustedExecutable(format!(
                "GetFinalPathNameByHandleW failed: {err}"
            )));
        }
        if len as usize >= buf.len() {
            buf.resize(len as usize + 1, 0);
            len = unsafe { GetFinalPathNameByHandleW(handle, &mut buf, flags) };
            if len == 0 || len as usize >= buf.len() {
                let err = windows::core::Error::from_win32();
                return Err(SandboxError::UntrustedExecutable(format!(
                    "GetFinalPathNameByHandleW retry failed: {err}"
                )));
            }
        }
        let raw_path = String::from_utf16(&buf[..len as usize]).map_err(|e| {
            SandboxError::UntrustedExecutable(format!("final path UTF-16 decode error: {e}"))
        })?;
        let stripped = strip_extended_length_prefix(&raw_path)?;
        Ok(stripped.to_owned())
    }

    fn inspect_handle_security(handle: HANDLE, current_user_sid: &str) -> Result<String> {
        let mut owner_psid = PSID::default();
        let mut pdacl: *mut ACL = std::ptr::null_mut();
        let mut sd = PSECURITY_DESCRIPTOR::default();

        unsafe {
            GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                Some(&mut owner_psid),
                None,
                Some(&mut pdacl),
                None,
                Some(&mut sd),
            )
        }
        .ok()
        .map_err(|e| SandboxError::UntrustedExecutable(format!("GetSecurityInfo failed: {e}")))?;
        let _sd_guard = LocalSdGuard(sd);

        let owner_sid = sid_to_string(owner_psid)?;
        if pdacl.is_null() {
            verify_dacl_aces(&owner_sid, None, Some(current_user_sid))?;
            unreachable!("verify_dacl_aces always rejects NULL DACL");
        }

        let mut acl_info = ACL_SIZE_INFORMATION::default();
        unsafe {
            GetAclInformation(
                pdacl,
                (&mut acl_info as *mut ACL_SIZE_INFORMATION).cast::<c_void>(),
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        }
        .map_err(|e| SandboxError::UntrustedExecutable(format!("GetAclInformation failed: {e}")))?;

        let mut parsed_aces = Vec::with_capacity(acl_info.AceCount as usize);
        for index in 0..acl_info.AceCount {
            let mut ace_ptr: *mut c_void = std::ptr::null_mut();
            unsafe { GetAce(pdacl, index, &mut ace_ptr) }.map_err(|e| {
                SandboxError::UntrustedExecutable(format!("GetAce({index}) failed: {e}"))
            })?;
            if ace_ptr.is_null() {
                return Err(SandboxError::UntrustedExecutable(
                    "GetAce returned null ACE pointer".into(),
                ));
            }
            let header = unsafe { &*(ace_ptr as *const ACE_HEADER) };
            let inherit_only = (header.AceFlags & (INHERIT_ONLY_ACE.0 as u8)) != 0;
            let ace_type = header.AceType as u32;

            if ace_type == ACCESS_ALLOWED_ACE_TYPE {
                if (header.AceSize as usize) < std::mem::size_of::<ACCESS_ALLOWED_ACE>() {
                    return Err(SandboxError::UntrustedExecutable(
                        "truncated ALLOW ACE".into(),
                    ));
                }
                let ace = unsafe { &*(ace_ptr as *const ACCESS_ALLOWED_ACE) };
                let psid = PSID(std::ptr::addr_of!(ace.SidStart) as *mut c_void);
                let sid_offset = std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart);
                if !unsafe { IsValidSid(psid) }.as_bool()
                    || sid_offset + (unsafe { GetLengthSid(psid) } as usize)
                        > header.AceSize as usize
                {
                    return Err(SandboxError::UntrustedExecutable(
                        "ALLOW ACE contains invalid or truncated SID".into(),
                    ));
                }
                let sid = sid_to_string(psid)?;
                parsed_aces.push(ParsedAce {
                    kind: AceKind::Allow,
                    flags: header.AceFlags,
                    mask: ace.Mask,
                    sid,
                    inherit_only,
                });
            } else if ace_type == ACCESS_DENIED_ACE_TYPE {
                if (header.AceSize as usize) < std::mem::size_of::<ACCESS_DENIED_ACE>() {
                    return Err(SandboxError::UntrustedExecutable(
                        "truncated DENY ACE".into(),
                    ));
                }
                let ace = unsafe { &*(ace_ptr as *const ACCESS_DENIED_ACE) };
                let psid = PSID(std::ptr::addr_of!(ace.SidStart) as *mut c_void);
                let sid_offset = std::mem::offset_of!(ACCESS_DENIED_ACE, SidStart);
                if !unsafe { IsValidSid(psid) }.as_bool()
                    || sid_offset + (unsafe { GetLengthSid(psid) } as usize)
                        > header.AceSize as usize
                {
                    return Err(SandboxError::UntrustedExecutable(
                        "DENY ACE contains invalid or truncated SID".into(),
                    ));
                }
                let sid = sid_to_string(psid)?;
                parsed_aces.push(ParsedAce {
                    kind: AceKind::Deny,
                    flags: header.AceFlags,
                    mask: ace.Mask,
                    sid,
                    inherit_only,
                });
            } else {
                parsed_aces.push(ParsedAce {
                    kind: AceKind::Other(header.AceType),
                    flags: header.AceFlags,
                    mask: 0,
                    sid: crate::paths::LOCAL_SYSTEM_SID.to_owned(),
                    inherit_only,
                });
            }
        }

        verify_dacl_aces(&owner_sid, Some(&parsed_aces), Some(current_user_sid))?;
        Ok(owner_sid)
    }

    fn verify_parent_chain_and_reparse(
        canonical_exe: &str,
        trusted_root: &str,
        current_user_sid: &str,
    ) -> Result<()> {
        let rel = canonical_exe
            .get(trusted_root.len()..)
            .and_then(|s| s.strip_prefix('\\'))
            .ok_or_else(|| {
                SandboxError::UntrustedExecutable("canonical path is not under trusted root".into())
            })?;

        let mut dir_path = trusted_root.to_owned();
        let parts: Vec<&str> = rel.split('\\').collect();
        // Check the trusted root itself plus every intermediate parent directory (exclude leaf file).
        let dir_count = parts.len().saturating_sub(1);
        for idx in 0..=dir_count {
            if idx > 0 {
                dir_path.push('\\');
                dir_path.push_str(parts[idx - 1]);
            }
            let wide = to_wide_null(&dir_path);
            let dir_handle_raw = unsafe {
                CreateFileW(
                    PCWSTR(wide.as_ptr()),
                    READ_CONTROL.0,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    None,
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                    HANDLE::default(),
                )
            }
            .map_err(|e| {
                SandboxError::UntrustedExecutable(format!(
                    "failed opening directory {dir_path} for security check: {e}"
                ))
            })?;
            let dir_handle = OwnedHandle::new(dir_handle_raw)?;

            let mut info = BY_HANDLE_FILE_INFORMATION::default();
            unsafe { GetFileInformationByHandle(dir_handle.raw(), &mut info) }.map_err(|e| {
                SandboxError::UntrustedExecutable(format!(
                    "GetFileInformationByHandle failed on {dir_path}: {e}"
                ))
            })?;
            if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) == 0 {
                return Err(SandboxError::UntrustedExecutable(format!(
                    "expected directory in path chain: {dir_path}"
                )));
            }
            if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
                return Err(SandboxError::UntrustedExecutable(format!(
                    "reparse point / junction forbidden in trusted directory chain: {dir_path}"
                )));
            }
            let _ = inspect_handle_security(dir_handle.raw(), current_user_sid)?;
        }
        Ok(())
    }

    fn hash_open_file_handle(handle: HANDLE) -> Result<(u64, String)> {
        let mut hasher = Sha256::new();
        let mut total = 0u64;
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let mut read = 0u32;
            unsafe { ReadFile(handle, Some(&mut buf), Some(&mut read), None) }.map_err(|e| {
                SandboxError::UntrustedExecutable(format!("ReadFile failed while hashing: {e}"))
            })?;
            if read == 0 {
                break;
            }
            hasher.update(&buf[..read as usize]);
            total = total.saturating_add(read as u64);
        }
        Ok((total, hex::encode(hasher.finalize())))
    }

    /// Opens `path`, resolves its canonical path via `GetFinalPathNameByHandleW`, rejects UNC
    /// paths and reparse points outside trusted roots, checks owner/DACL on both the executable
    /// and its parent directories, and computes SHA-256 directly from the verified handle.
    pub fn verify_trusted_executable(
        path: &str,
        roots: &TrustedRootConfig,
    ) -> Result<VerifiedExecutable> {
        let requested_norm = validate_windows_executable_syntax(path)?;
        if !is_within_trusted_root(&requested_norm, roots.roots()) {
            return Err(SandboxError::UntrustedExecutable(format!(
                "requested executable path is outside trusted roots: {requested_norm}"
            )));
        }

        let wide = to_wide_null(&requested_norm);
        let handle_raw = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                GENERIC_READ.0 | READ_CONTROL.0,
                FILE_SHARE_READ,
                None,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                HANDLE::default(),
            )
        }
        .map_err(|e| {
            SandboxError::UntrustedExecutable(format!(
                "CreateFileW failed for {requested_norm}: {e}"
            ))
        })?;
        let handle = OwnedHandle::new(handle_raw)?;

        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        unsafe { GetFileInformationByHandle(handle.raw(), &mut info) }.map_err(|e| {
            SandboxError::UntrustedExecutable(format!("GetFileInformationByHandle failed: {e}"))
        })?;
        if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0 {
            return Err(SandboxError::UntrustedExecutable(
                "executable path resolves to a directory".into(),
            ));
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0 {
            return Err(SandboxError::UntrustedExecutable(
                "resolved executable is still a reparse point".into(),
            ));
        }

        let canonical_raw = final_path_from_handle(handle.raw())?;
        let canonical_path = validate_windows_executable_syntax(&canonical_raw)?;
        let Some(matched_root) = matching_trusted_root(&canonical_path, roots.roots()) else {
            return Err(SandboxError::UntrustedExecutable(format!(
                "canonical target escapes trusted roots: {canonical_path}"
            )));
        };

        let current_user = current_process_user_sid()?;
        verify_parent_chain_and_reparse(&canonical_path, matched_root, &current_user)?;
        let owner_sid = inspect_handle_security(handle.raw(), &current_user)?;
        let (size_bytes, digest_hex) = hash_open_file_handle(handle.raw())?;

        Ok(VerifiedExecutable {
            canonical_path,
            owner_sid,
            sha256_hex: digest_hex,
            size_bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER_SID: &str = "S-1-5-21-3623811015-3361044348-30300820-1001";
    const USERS_GROUP_SID: &str = "S-1-5-32-545";
    const EVERYONE_SID: &str = "S-1-1-0";

    #[test]
    fn validates_windows_paths_and_rejects_unc_and_traversal() {
        assert_eq!(
            validate_windows_executable_syntax(r"c:\Windows\System32\OpenSSH\ssh.exe").unwrap(),
            r"C:\Windows\System32\OpenSSH\ssh.exe"
        );
        assert_eq!(
            validate_windows_executable_syntax(r"\\?\C:\Program Files\Git\cmd\git.exe").unwrap(),
            r"C:\Program Files\Git\cmd\git.exe"
        );
        assert_eq!(
            validate_windows_executable_syntax(r"C:\Windows\System32\mode.COM").unwrap(),
            r"C:\Windows\System32\mode.COM"
        );

        let bad = [
            "",
            r"\\server\share\evil.exe",
            r"\\?\UNC\server\share\evil.exe",
            r"\\.\C:\Windows\System32\cmd.exe",
            r"\??\C:\Windows\System32\cmd.exe",
            r"C:\Windows\System32\..\Temp\evil.exe",
            r"C:\Windows\System32\.\cmd.exe",
            r"Windows\System32\cmd.exe",
            r"C:cmd.exe",
            r"C:\Windows\System32\cmd.exe:stream",
            r"C:\Windows\System32\script.bat",
            r"C:\Windows\System32\cmd.exe ",
            r"C:\Windows\System32\cmd.exe.",
            "C:/Windows/System32/cmd.exe",
        ];
        for candidate in bad {
            assert!(
                validate_windows_executable_syntax(candidate).is_err(),
                "expected rejection for {candidate:?}"
            );
        }
    }

    #[test]
    fn enforces_trusted_root_boundaries_without_prefix_confusion() {
        let roots = TrustedRootConfig::default_windows_roots();
        assert!(is_within_trusted_root(
            r"C:\Windows\System32\OpenSSH\ssh.exe",
            roots.roots()
        ));
        assert!(is_within_trusted_root(
            r"c:\program files\git\cmd\git.exe",
            roots.roots()
        ));
        assert!(is_within_trusted_root(
            r"C:\Program Files (x86)\Tool\app.exe",
            roots.roots()
        ));

        // Prefix confusion attacks must fail.
        assert!(!is_within_trusted_root(
            r"C:\Program FilesEvil\git.exe",
            roots.roots()
        ));
        assert!(!is_within_trusted_root(
            r"C:\Windows\System32",
            roots.roots()
        ));
        assert!(!is_within_trusted_root(
            r"C:\Users\nathan\AppData\Local\evil.exe",
            roots.roots()
        ));
    }

    #[test]
    fn verifies_dacl_owner_and_rejects_user_write_aces() {
        let valid_dacl = vec![
            ParsedAce {
                kind: AceKind::Allow,
                flags: 0,
                mask: 0x001F_01FF, // FULL_CONTROL
                sid: TRUSTED_INSTALLER_SID.to_owned(),
                inherit_only: false,
            },
            ParsedAce {
                kind: AceKind::Allow,
                flags: 0,
                mask: 0x001F_01FF,
                sid: LOCAL_SYSTEM_SID.to_owned(),
                inherit_only: false,
            },
            ParsedAce {
                kind: AceKind::Allow,
                flags: 0,
                mask: 0x001F_01FF,
                sid: BUILTIN_ADMINISTRATORS_SID.to_owned(),
                inherit_only: false,
            },
            ParsedAce {
                kind: AceKind::Allow,
                flags: 0,
                mask: 0x0012_00A9, // Read & Execute only
                sid: USERS_GROUP_SID.to_owned(),
                inherit_only: false,
            },
            ParsedAce {
                kind: AceKind::Allow,
                flags: 0x0B,
                mask: 0x1000_0000, // GENERIC_ALL but inherit-only CREATOR OWNER
                sid: CREATOR_OWNER_SID.to_owned(),
                inherit_only: true,
            },
        ];

        assert!(verify_dacl_aces(TRUSTED_INSTALLER_SID, Some(&valid_dacl), Some(USER_SID)).is_ok());
        assert!(verify_dacl_aces(LOCAL_SYSTEM_SID, Some(&valid_dacl), Some(USER_SID)).is_ok());
        assert!(verify_dacl_aces(
            BUILTIN_ADMINISTRATORS_SID,
            Some(&valid_dacl),
            Some(USER_SID)
        )
        .is_ok());

        // Untrusted owner (e.g. interactive user) must be rejected.
        assert!(verify_dacl_aces(USER_SID, Some(&valid_dacl), Some(USER_SID)).is_err());

        // NULL or empty DACL must fail closed.
        assert!(verify_dacl_aces(LOCAL_SYSTEM_SID, None, Some(USER_SID)).is_err());
        assert!(verify_dacl_aces(LOCAL_SYSTEM_SID, Some(&[]), Some(USER_SID)).is_err());

        // Write ACE for Users or Everyone or current user must be rejected.
        let mut with_user_write = valid_dacl.clone();
        with_user_write.push(ParsedAce {
            kind: AceKind::Allow,
            flags: 0,
            mask: 0x0002, // FILE_WRITE_DATA
            sid: USERS_GROUP_SID.to_owned(),
            inherit_only: false,
        });
        assert!(
            verify_dacl_aces(LOCAL_SYSTEM_SID, Some(&with_user_write), Some(USER_SID)).is_err()
        );

        let mut with_everyone_write_dac = valid_dacl.clone();
        with_everyone_write_dac.push(ParsedAce {
            kind: AceKind::Allow,
            flags: 0,
            mask: 0x0004_0000, // WRITE_DAC
            sid: EVERYONE_SID.to_owned(),
            inherit_only: false,
        });
        assert!(verify_dacl_aces(
            LOCAL_SYSTEM_SID,
            Some(&with_everyone_write_dac),
            Some(USER_SID)
        )
        .is_err());

        // Unknown ACE type fails closed.
        let mut with_unknown_ace = valid_dacl;
        with_unknown_ace.push(ParsedAce {
            kind: AceKind::Other(9),
            flags: 0,
            mask: 0,
            sid: LOCAL_SYSTEM_SID.to_owned(),
            inherit_only: false,
        });
        assert!(
            verify_dacl_aces(LOCAL_SYSTEM_SID, Some(&with_unknown_ace), Some(USER_SID)).is_err()
        );
    }

    #[test]
    fn computes_streaming_sha256() {
        let data = b"keeper-trusted-binary-fixture";
        let expected = sha256_hex(data);
        let (len, streamed) = sha256_reader(&data[..]).unwrap();
        assert_eq!(len, data.len() as u64);
        assert_eq!(streamed, expected);
        assert_eq!(expected.len(), 64);
    }

    #[test]
    fn trusted_roots_include_syswow64_and_restrict_path_to_owner_works() {
        let roots = TrustedRootConfig::default_windows_roots();
        assert!(is_within_trusted_root(
            r"C:\Windows\SysWOW64\cmd.exe",
            roots.roots()
        ));

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("secret.json");
        std::fs::write(&file, b"{}").unwrap();
        restrict_path_to_owner(dir.path()).unwrap();
        restrict_path_to_owner(&file).unwrap();

        #[cfg(windows)]
        {
            let sid = current_user_sid().unwrap();
            assert!(validate_windows_sid(&sid).is_ok());
        }
    }
}
