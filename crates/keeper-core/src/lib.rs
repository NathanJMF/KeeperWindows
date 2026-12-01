//! Core wire protocol, strict JSON validation, origin normalization, TOTP, and secret scrubbing.

pub mod contracts;
pub mod json_guard;
pub mod origin;
pub mod protocol;
pub mod scrub;
pub mod totp;
pub mod usage;

pub use contracts::{
    validate_console_inputs, validate_console_key_spec, BodyEncoding, ConsoleConnectRequest,
    ConsoleInputEvent, ConsoleOpenDescriptor, ConsoleSocketSpec, ContractError,
    GuestAutoApprovalKey, GuestPollSpec, GuestSubmitSpec, GuestWorkflowDescriptor,
    ProvisionAccountFields, ProvisionAccountPayload, ReviewActionKey, ScopedAutoApprovalKey,
};
pub use protocol::PROTOCOL_VERSION as WIRE_PROTOCOL_VERSION;

/// Returns `true` when `ch` matches Python's `str.isprintable()` semantics.
///
/// Rejects ASCII/C1 control characters, non-ASCII whitespace/separators, and
/// invisible Unicode format characters (such as bidi overrides and zero-width marks).
pub(crate) fn is_printable_char(ch: char) -> bool {
    if ch.is_ascii() {
        return (' '..='~').contains(&ch);
    }
    if ch.is_control() || ch.is_whitespace() {
        return false;
    }
    !matches!(
        ch as u32,
        0x00AD
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x180E
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

/// Returns `true` when `value` is a 64-character lowercase hexadecimal SHA-256 digest.
pub(crate) fn is_lower_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

/// Escapes non-ASCII characters in an already valid JSON string into `\uXXXX` sequences
/// to match Python's `json.dumps(..., ensure_ascii=True)`.
pub(crate) fn escape_json_to_ascii(json: &str) -> String {
    if json.is_ascii() {
        return json.to_owned();
    }
    let mut out = String::with_capacity(json.len());
    let mut utf16 = [0u16; 2];
    for ch in json.chars() {
        if ch.is_ascii() {
            out.push(ch);
        } else {
            for unit in ch.encode_utf16(&mut utf16) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::WIRE_PROTOCOL_VERSION;

    #[test]
    fn wire_protocol_version_matches_parity() {
        assert_eq!(WIRE_PROTOCOL_VERSION, 1);
    }
}
