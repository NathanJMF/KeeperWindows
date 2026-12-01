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

/// Resolves the current process user SID on Windows via `keeper-win-sandbox`.
#[cfg(windows)]
pub fn current_windows_user_sid() -> anyhow::Result<String> {
    keeper_win_sandbox::current_user_sid().map_err(anyhow::Error::from)
}

#[cfg(test)]
mod tests {
    use super::MCP_CRATE_NAME;

    #[test]
    fn mcp_crate_smoke() {
        assert_eq!(MCP_CRATE_NAME, "keeper-mcp");
    }
}
