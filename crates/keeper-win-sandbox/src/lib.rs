//! Windows security boundary primitives (Named Pipes, DPAPI/CredMan, AppContainer, Job Objects,
//! WFP ALE filters, SOCKS5 relay, WTS session lock monitoring, and secure clipboard) with
//! cross-platform stubs for non-Windows development builds.

pub use keeper_core::WIRE_PROTOCOL_VERSION;

/// Crate identifier used by sandbox helper binaries.
pub const SANDBOX_CRATE_NAME: &str = "keeper-win-sandbox";

#[cfg(test)]
mod tests {
    use super::SANDBOX_CRATE_NAME;

    #[test]
    fn sandbox_crate_smoke() {
        assert_eq!(SANDBOX_CRATE_NAME, "keeper-win-sandbox");
    }
}
