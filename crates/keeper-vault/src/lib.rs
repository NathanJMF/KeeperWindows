//! KDBX 4 read/edit engine and isolated vault worker subprocess coordination.

/// Crate identifier for vault worker diagnostics.
pub const VAULT_CRATE_NAME: &str = "keeper-vault";

#[cfg(test)]
mod tests {
    use super::VAULT_CRATE_NAME;

    #[test]
    fn vault_crate_smoke() {
        assert_eq!(VAULT_CRATE_NAME, "keeper-vault");
    }
}
