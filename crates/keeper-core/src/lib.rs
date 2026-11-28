//! Core wire protocol, strict JSON validation, origin normalization, TOTP, and secret scrubbing.

/// Wire protocol version matching Linux Keeper.
pub const WIRE_PROTOCOL_VERSION: u32 = 1;

#[cfg(test)]
mod tests {
    use super::WIRE_PROTOCOL_VERSION;

    #[test]
    fn wire_protocol_version_matches_parity() {
        assert_eq!(WIRE_PROTOCOL_VERSION, 1);
    }
}
