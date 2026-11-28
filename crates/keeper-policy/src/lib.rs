//! Access settings, scoped grant lifecycle, edit requests, discovery catalog, approval queue,
//! and SQLite audit store.

/// Crate identifier for policy storage.
pub const POLICY_CRATE_NAME: &str = "keeper-policy";

#[cfg(test)]
mod tests {
    use super::POLICY_CRATE_NAME;

    #[test]
    fn policy_crate_smoke() {
        assert_eq!(POLICY_CRATE_NAME, "keeper-policy");
    }
}
