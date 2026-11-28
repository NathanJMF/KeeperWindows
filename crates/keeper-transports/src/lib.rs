//! Pinned HTTPS requests/results, account provisioning, SSH/SFTP, VNC console, and
//! script-disabled HTML5 DOM analysis.

pub mod account_provision;
pub mod backend;
pub mod contract;
pub mod html_worker;
pub mod https;
pub mod result_delivery;
pub mod ssh;
pub mod tls;
pub mod vnc;

pub use backend::DefaultTransportBackend;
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
