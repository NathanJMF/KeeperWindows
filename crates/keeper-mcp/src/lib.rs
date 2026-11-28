//! MCP stdio-to-Named-Pipe proxy (`keeper-connect`) and 27-tool JSON-RPC 2.0 server
//! (`keeper-runner`).

pub mod broker;
pub mod connect;
pub mod runner;
pub mod schemas;

/// Crate identifier for MCP proxy and runner binaries.
pub const MCP_CRATE_NAME: &str = "keeper-mcp";

#[cfg(unix)]
/// Returns the effective Unix user ID of the current process.
pub fn current_effective_uid() -> std::io::Result<u32> {
    use std::os::unix::fs::MetadataExt;
    Ok(std::fs::metadata("/proc/self")?.uid())
}

/// Resolves the current process user SID on Windows via `advapi32` / `kernel32` FFI
/// without adding extra crate dependencies.
#[cfg(windows)]
pub fn current_windows_user_sid() -> anyhow::Result<String> {
    use std::ffi::c_void;

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_USER_CLASS: u32 = 1;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

    #[repr(C)]
    struct SidAndAttributes {
        sid: *mut c_void,
        attributes: u32,
    }

    #[repr(C)]
    struct TokenUser {
        user: SidAndAttributes,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(object: *mut c_void) -> i32;
        fn GetLastError() -> u32;
        fn LocalFree(hmem: *mut c_void) -> *mut c_void;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn OpenProcessToken(
            process_handle: *mut c_void,
            desired_access: u32,
            token_handle: *mut *mut c_void,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: *mut c_void,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
        fn ConvertSidToStringSidW(sid: *mut c_void, string_sid: *mut *mut u16) -> i32;
    }

    struct HandleGuard(*mut c_void);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct LocalFreeGuard(*mut c_void);
    impl Drop for LocalFreeGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0);
                }
            }
        }
    }

    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            anyhow::bail!("OpenProcessToken failed with Win32 error {}", GetLastError());
        }
        let _token_guard = HandleGuard(token);

        let mut needed: u32 = 0;
        let ok = GetTokenInformation(token, TOKEN_USER_CLASS, std::ptr::null_mut(), 0, &mut needed);
        if ok == 0 && GetLastError() != ERROR_INSUFFICIENT_BUFFER {
            anyhow::bail!(
                "GetTokenInformation size probe failed with Win32 error {}",
                GetLastError()
            );
        }
        if (needed as usize) < std::mem::size_of::<TokenUser>() {
            anyhow::bail!("GetTokenInformation returned invalid buffer size");
        }

        let mut buf = vec![0u8; needed as usize];
        if GetTokenInformation(
            token,
            TOKEN_USER_CLASS,
            buf.as_mut_ptr().cast::<c_void>(),
            needed,
            &mut needed,
        ) == 0
        {
            anyhow::bail!(
                "GetTokenInformation(TokenUser) failed with Win32 error {}",
                GetLastError()
            );
        }

        let token_user = &*(buf.as_ptr().cast::<TokenUser>());
        let mut wide_ptr: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(token_user.user.sid, &mut wide_ptr) == 0 || wide_ptr.is_null() {
            anyhow::bail!(
                "ConvertSidToStringSidW failed with Win32 error {}",
                GetLastError()
            );
        }
        let _wide_guard = LocalFreeGuard(wide_ptr.cast::<c_void>());

        let mut len = 0usize;
        while *wide_ptr.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(wide_ptr, len);
        let sid = String::from_utf16(slice)?;
        keeper_win_sandbox::ipc::validate_windows_sid(&sid)?;
        Ok(sid)
    }
}

#[cfg(test)]
mod tests {
    use super::MCP_CRATE_NAME;

    #[test]
    fn mcp_crate_smoke() {
        assert_eq!(MCP_CRATE_NAME, "keeper-mcp");
    }
}
