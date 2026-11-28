//! Command-line interfaces (`keeper-agent` and `keepassxc-agent`).

/// Crate identifier for CLI binaries.
pub const CLI_CRATE_NAME: &str = "keeper-cli";

#[cfg(test)]
mod tests {
    use super::CLI_CRATE_NAME;

    #[test]
    fn cli_crate_smoke() {
        assert_eq!(CLI_CRATE_NAME, "keeper-cli");
    }
}
