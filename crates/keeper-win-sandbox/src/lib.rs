//! Windows security boundary primitives (Named Pipes, DPAPI/CredMan, session lock
//! monitoring, secure clipboard, trusted executable verification, AppContainer/Job
//! sandboxing, dynamic WFP isolation, loopback SOCKS5 relay, `_ASKPASS` prompt, and
//! Windows Service dispatch) with cross-platform abstractions and test implementations
//! for non-Windows builds.

pub mod appcontainer;
pub mod ipc;
pub mod keyring;
pub mod paths;
pub mod prompt;
pub mod service;
pub mod session;
pub mod socks5;
pub mod wfp;
mod wire_json;

pub use appcontainer::AppContainerLoopbackExemption;
pub use keeper_core::WIRE_PROTOCOL_VERSION;
pub use paths::{current_user_sid, restrict_path_to_owner};

/// Crate identifier used by sandbox helper binaries.
pub const SANDBOX_CRATE_NAME: &str = "keeper-win-sandbox";

/// Errors returned by `keeper-win-sandbox` security boundary primitives.
#[derive(Debug, thiserror::Error)]
pub enum SandboxError {
    /// A Windows SID failed strict `S-1-...` syntax validation.
    #[error("invalid Windows SID: {0}")]
    InvalidSid(String),

    /// A Windows pipe or executable path failed validation.
    #[error("invalid path: {0}")]
    InvalidPath(String),

    /// An executable or parent directory failed canonicalization, ownership, or DACL checks.
    #[error("untrusted executable: {0}")]
    UntrustedExecutable(String),

    /// A Named Pipe / local transport peer did not match an authorized SID.
    #[error("unauthorized peer client (pid={pid}, sid={sid})")]
    UnauthorizedClient {
        /// OS process ID of the rejected peer.
        pid: u32,
        /// Security identifier of the rejected peer.
        sid: String,
    },

    /// Named Pipe or local IPC transport failure.
    #[error("IPC error: {0}")]
    Ipc(String),

    /// Keyring storage or retrieval failure (never includes secret material).
    #[error("keyring error: {0}")]
    Keyring(String),

    /// Session lock monitor failure.
    #[error("session lock error: {0}")]
    Session(String),

    /// Secure clipboard operation failure.
    #[error("clipboard error: {0}")]
    Clipboard(String),

    /// AppContainer profile, Job Object, or root CA export failure.
    #[error("AppContainer sandbox error: {0}")]
    AppContainer(String),

    /// Dynamic Windows Filtering Platform policy or filter installation failure.
    #[error("WFP error: {0}")]
    Wfp(String),

    /// Loopback SOCKS5 relay or `--proxy-stdio` error.
    #[error("SOCKS5 relay error: {0}")]
    Proxy(String),

    /// `_ASKPASS` prompt verification or one-shot prompt delivery failure.
    #[error("prompt verification error: {0}")]
    Prompt(String),

    /// Windows Service Control Manager or helper service error.
    #[error("Windows service error: {0}")]
    Service(String),

    /// Underlying I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Result alias for `keeper-win-sandbox`.
pub type Result<T> = std::result::Result<T, SandboxError>;

#[cfg(test)]
mod tests {
    use super::{SANDBOX_CRATE_NAME, WIRE_PROTOCOL_VERSION};

    #[test]
    fn sandbox_crate_smoke() {
        assert_eq!(SANDBOX_CRATE_NAME, "keeper-win-sandbox");
        assert_eq!(WIRE_PROTOCOL_VERSION, 1);
    }
}
