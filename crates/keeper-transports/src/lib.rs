//! Pinned HTTPS requests/results, account provisioning, SSH/SFTP, VNC console, and
//! script-disabled HTML5 DOM analysis.

pub mod contract;

pub use contract::*;

/// Crate identifier for transport workers.
pub const TRANSPORTS_CRATE_NAME: &str = "keeper-transports";

#[cfg(test)]
mod tests {
    use super::TRANSPORTS_CRATE_NAME;

    #[test]
    fn transports_crate_smoke() {
        assert_eq!(TRANSPORTS_CRATE_NAME, "keeper-transports");
    }
}
