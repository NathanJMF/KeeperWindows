//! Scoped broker orchestration, rate limits, concurrency guards, and guest/console/SSH/workflow
//! session coordinators.

/// Crate identifier for broker diagnostics.
pub const BROKER_CRATE_NAME: &str = "keeper-broker";

#[cfg(test)]
mod tests {
    use super::BROKER_CRATE_NAME;

    #[test]
    fn broker_crate_smoke() {
        assert_eq!(BROKER_CRATE_NAME, "keeper-broker");
    }
}
