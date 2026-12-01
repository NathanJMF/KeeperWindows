//! Internal helpers for strict JSON extraction, base64 encoding/decoding, SHA-256 digests,
//! UUID parsing, and secret-scrubbing across broker modules.

use keeper_core::json_guard::validate_json_value;
use keeper_core::protocol::{sanitize_error_detail, ErrorCode, ProtocolError};
use keeper_core::scrub::{forbidden_variants, scrub_error_text};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Computes a lowercase hexadecimal SHA-256 digest of `bytes`.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

/// Encodes arbitrary bytes using standard RFC 4648 base64 with `=` padding.
pub(crate) fn encode_base64(input: &[u8]) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = if chunk.len() > 1 {
            chunk[1] as usize
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            chunk[2] as usize
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ALPHABET[(n >> 18) & 0x3f] as char);
        out.push(B64_ALPHABET[(n >> 12) & 0x3f] as char);
        if chunk.len() > 1 {
            out.push(B64_ALPHABET[(n >> 6) & 0x3f] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_ALPHABET[n & 0x3f] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Decodes standard RFC 4648 base64 with strict padding and canonical trailing bits.
pub(crate) fn decode_base64(input: &str) -> Result<Vec<u8>, &'static str> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err("Base64 length must be a multiple of 4.");
    }

    let decode_val = |b: u8| -> Result<u8, &'static str> {
        match b {
            b'A'..=b'Z' => Ok(b - b'A'),
            b'a'..=b'z' => Ok(b - b'a' + 26),
            b'0'..=b'9' => Ok(b - b'0' + 52),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err("Invalid base64 character."),
        }
    };

    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    let num_chunks = bytes.len() / 4;
    for (idx, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let is_last = idx + 1 == num_chunks;
        let v0 = decode_val(chunk[0])?;
        let v1 = decode_val(chunk[1])?;
        match (chunk[2], chunk[3]) {
            (b'=', b'=') => {
                if !is_last {
                    return Err("Unexpected base64 padding before end.");
                }
                if (v1 & 0x0f) != 0 {
                    return Err("Non-canonical trailing bits in base64.");
                }
                out.push((v0 << 2) | (v1 >> 4));
            }
            (c2, b'=') => {
                if !is_last {
                    return Err("Unexpected base64 padding before end.");
                }
                let v2 = decode_val(c2)?;
                if (v2 & 0x03) != 0 {
                    return Err("Non-canonical trailing bits in base64.");
                }
                out.push((v0 << 2) | (v1 >> 4));
                out.push(((v1 & 0x0f) << 4) | (v2 >> 2));
            }
            (b'=', _) => return Err("Malformed base64 padding."),
            (c2, c3) => {
                let v2 = decode_val(c2)?;
                let v3 = decode_val(c3)?;
                out.push((v0 << 2) | (v1 >> 4));
                out.push(((v1 & 0x0f) << 4) | (v2 >> 2));
                out.push(((v2 & 0x03) << 6) | v3);
            }
        }
    }
    Ok(out)
}

/// Scrubs any secret material and sanitizes to <= 240 printable ASCII characters.
pub(crate) fn scrub_detail(raw: &str, secrets: &[&str]) -> String {
    let scrubbed = scrub_error_text(raw, secrets, 240);
    sanitize_error_detail(&scrubbed).unwrap_or_default()
}

/// Constructs a `ProtocolError` with a borrowed detail message.
pub(crate) fn proto_err(code: ErrorCode, detail: impl AsRef<str>) -> ProtocolError {
    let msg = detail.as_ref();
    if msg.is_empty() {
        ProtocolError::new(code, None)
    } else {
        ProtocolError::new(code, Some(msg))
    }
}

/// Formats a UUID as lowercase canonical hyphenated ASCII string.
pub(crate) fn uuid_str(id: Uuid) -> String {
    id.as_hyphenated().to_string()
}

/// Parses a strict UUID string (canonical 36-char dashed or 32-char hex without braces/URN).
pub(crate) fn parse_uuid_str(raw: &str, field: &str) -> Result<Uuid, ProtocolError> {
    if !raw.is_ascii()
        || raw.contains('{')
        || raw.contains('}')
        || raw.starts_with("urn:")
        || (raw.len() != 36 && raw.len() != 32)
    {
        return Err(proto_err(
            ErrorCode::InvalidRequest,
            format!("Invalid UUID for {field}."),
        ));
    }
    Uuid::parse_str(raw).map_err(|_| {
        proto_err(
            ErrorCode::InvalidRequest,
            format!("Invalid UUID for {field}."),
        )
    })
}

/// Ensures `obj` has no keys outside `allowed`.
pub(crate) fn reject_unknown_keys(
    obj: &Map<String, Value>,
    allowed: &[&str],
) -> Result<(), ProtocolError> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                format!("Unsupported parameter: {key}."),
            ));
        }
    }
    Ok(())
}

/// Reads an optional UUID field from `obj`. Null is treated as `None`.
pub(crate) fn opt_uuid_field(
    obj: &Map<String, Value>,
    key: &str,
) -> Result<Option<Uuid>, ProtocolError> {
    let Some(val) = obj.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let Some(s) = val.as_str() else {
        return Err(proto_err(
            ErrorCode::InvalidRequest,
            format!("{key} must be a UUID string."),
        ));
    };
    parse_uuid_str(s, key).map(Some)
}

/// Reads a required UUID field from `obj`.
pub(crate) fn req_uuid_field(obj: &Map<String, Value>, key: &str) -> Result<Uuid, ProtocolError> {
    let Some(val) = obj.get(key) else {
        return Err(proto_err(
            ErrorCode::InvalidRequest,
            format!("{key} is required."),
        ));
    };
    let Some(s) = val.as_str() else {
        return Err(proto_err(
            ErrorCode::InvalidRequest,
            format!("{key} must be a UUID string."),
        ));
    };
    parse_uuid_str(s, key)
}

/// Reads an optional string field from `obj`. Null is treated as `None`.
pub(crate) fn opt_string_field<'a>(
    obj: &'a Map<String, Value>,
    key: &str,
) -> Result<Option<&'a str>, ProtocolError> {
    let Some(val) = obj.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    val.as_str().map(Some).ok_or_else(|| {
        proto_err(
            ErrorCode::InvalidRequest,
            format!("{key} must be a string."),
        )
    })
}

/// Reads a required non-empty trimmed string field.
pub(crate) fn req_nonempty_str<'a>(
    obj: &'a Map<String, Value>,
    key: &str,
) -> Result<&'a str, ProtocolError> {
    let Some(val) = obj.get(key) else {
        return Err(proto_err(
            ErrorCode::InvalidRequest,
            format!("{key} is required."),
        ));
    };
    let Some(s) = val.as_str() else {
        return Err(proto_err(
            ErrorCode::InvalidRequest,
            format!("{key} must be a string."),
        ));
    };
    if s.trim().is_empty() {
        return Err(proto_err(
            ErrorCode::InvalidRequest,
            format!("{key} must not be empty."),
        ));
    }
    Ok(s)
}

/// Reads an optional boolean field without applying a default (`None` when absent or null).
pub(crate) fn opt_explicit_bool_field(
    obj: &Map<String, Value>,
    key: &str,
) -> Result<Option<bool>, ProtocolError> {
    let Some(val) = obj.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    val.as_bool().map(Some).ok_or_else(|| {
        proto_err(
            ErrorCode::InvalidRequest,
            format!("{key} must be a boolean."),
        )
    })
}

/// Reads an optional boolean field (default if missing/null).
pub(crate) fn opt_bool_field(
    obj: &Map<String, Value>,
    key: &str,
    default: bool,
) -> Result<bool, ProtocolError> {
    let Some(val) = obj.get(key) else {
        return Ok(default);
    };
    if val.is_null() {
        return Ok(default);
    }
    val.as_bool().ok_or_else(|| {
        proto_err(
            ErrorCode::InvalidRequest,
            format!("{key} must be a boolean."),
        )
    })
}

/// Reads an optional strict JSON integer (`i64`) field.
pub(crate) fn opt_i64_field(
    obj: &Map<String, Value>,
    key: &str,
) -> Result<Option<i64>, ProtocolError> {
    let Some(val) = obj.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    val.as_i64().map(Some).ok_or_else(|| {
        proto_err(
            ErrorCode::InvalidRequest,
            format!("{key} must be an integer."),
        )
    })
}

/// Reads a required strict JSON integer (`u64`) field.
pub(crate) fn req_u64_field(obj: &Map<String, Value>, key: &str) -> Result<u64, ProtocolError> {
    let Some(val) = obj.get(key) else {
        return Err(proto_err(
            ErrorCode::InvalidRequest,
            format!("{key} is required."),
        ));
    };
    val.as_u64().ok_or_else(|| {
        proto_err(
            ErrorCode::InvalidRequest,
            format!("{key} must be a non-negative integer."),
        )
    })
}

/// Reads an optional strict JSON `u64` field.
pub(crate) fn opt_u64_field(
    obj: &Map<String, Value>,
    key: &str,
) -> Result<Option<u64>, ProtocolError> {
    let Some(val) = obj.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    val.as_u64().map(Some).ok_or_else(|| {
        proto_err(
            ErrorCode::InvalidRequest,
            format!("{key} must be a non-negative integer."),
        )
    })
}

/// Validates JSON depth/types and checks that no credential secret variants appear in keys or values.
pub(crate) fn validate_params_safe(
    value: &Value,
    secrets: &[&str],
    max_depth: usize,
) -> Result<(), ProtocolError> {
    validate_json_value(value, max_depth)
        .map_err(|_| proto_err(ErrorCode::InvalidRequest, "Invalid request structure."))?;

    let filtered: Vec<&str> = secrets.iter().copied().filter(|s| s.len() >= 4).collect();
    if filtered.is_empty() {
        return Ok(());
    }
    let variants: Vec<Zeroizing<String>> = forbidden_variants(filtered)
        .into_iter()
        .filter(|v| v.len() >= 4)
        .collect();
    if variants.is_empty() {
        return Ok(());
    }

    if value_contains_any_variant(value, &variants) {
        return Err(proto_err(
            ErrorCode::InvalidRequest,
            "Credential values must not appear in request parameters.",
        ));
    }
    Ok(())
}

/// Rejects requests that echo the bearer `token` credential inside any other parameter
/// (matching Linux `scoped_broker.py:250-257`).
pub(crate) fn reject_token_echo_in_params(
    obj: &Map<String, Value>,
    token: &str,
) -> Result<(), ProtocolError> {
    if token.is_empty() {
        return Ok(());
    }
    let needle = [Zeroizing::new(token.to_owned())];
    for (k, v) in obj {
        if k == "token" || k == "credential" {
            continue;
        }
        if k.contains(token) || value_contains_any_variant(v, &needle) {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "Do not include the token credential inside request parameters.",
            ));
        }
    }
    Ok(())
}

fn value_contains_any_variant(val: &Value, variants: &[Zeroizing<String>]) -> bool {
    match val {
        Value::String(s) => variants.iter().any(|v| s.contains(v.as_str())),
        Value::Array(items) => items
            .iter()
            .any(|item| value_contains_any_variant(item, variants)),
        Value::Object(map) => map.iter().any(|(k, v)| {
            variants.iter().any(|var| k.contains(var.as_str()))
                || value_contains_any_variant(v, variants)
        }),
        _ => false,
    }
}
