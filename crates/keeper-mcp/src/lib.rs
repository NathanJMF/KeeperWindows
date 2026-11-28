//! MCP stdio-to-Named-Pipe proxy (`keeper-connect`) and 27-tool JSON-RPC 2.0 server
//! (`keeper-runner`).

/// Crate identifier for MCP proxy and runner binaries.
pub const MCP_CRATE_NAME: &str = "keeper-mcp";

#[cfg(test)]
mod tests {
    use super::MCP_CRATE_NAME;

    #[test]
    fn mcp_crate_smoke() {
        assert_eq!(MCP_CRATE_NAME, "keeper-mcp");
    }
}
