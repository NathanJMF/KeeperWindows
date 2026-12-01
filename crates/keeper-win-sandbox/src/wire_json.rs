//! Minimal, strict flat-JSON codec internal to `keeper-win-sandbox`.
//!
//! Avoids adding `serde` / `serde_json` to `keeper-win-sandbox`'s locked dependency graph
//! while enforcing unique object keys, printable ASCII strings, bounded payloads, and
//! rejection of trailing data or malformed literals.

use std::collections::{BTreeMap, HashSet};

use crate::{Result, SandboxError};

/// Maximum JSON wire payload accepted by internal sandbox helpers.
pub(crate) const MAX_WIRE_JSON_BYTES: usize = 16_384;

/// Parsed scalar or flat integer-list JSON value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum JsonValue {
    Str(String),
    U64(u64),
    Bool(bool),
    Null,
    U64Array(Vec<u64>),
}

/// Escapes a Rust string as a JSON string literal (with surrounding double quotes).
pub(crate) fn encode_json_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c if c.is_ascii() => out.push(c),
            c => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
    out
}

/// Encodes a flat `BTreeMap<String, String>` to compact ASCII JSON.
pub(crate) fn encode_string_map(map: &BTreeMap<String, String>) -> String {
    let mut out = String::from("{");
    for (idx, (k, v)) in map.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&encode_json_string(k));
        out.push(':');
        out.push_str(&encode_json_string(v));
    }
    out.push('}');
    out
}

/// Parses a flat JSON object whose values are strings, unsigned integers, booleans, null,
/// or arrays of unsigned integers. Rejects duplicate keys, nested objects, and trailing bytes.
pub(crate) fn parse_flat_json_object(
    input: &str,
    max_bytes: usize,
) -> Result<BTreeMap<String, JsonValue>> {
    if input.len() > max_bytes {
        return Err(SandboxError::Ipc(format!(
            "wire JSON payload exceeds {max_bytes} bytes"
        )));
    }
    let mut parser = Parser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    parser.skip_ws();
    parser.expect_byte(b'{')?;
    parser.skip_ws();

    let mut out = BTreeMap::new();
    let mut seen = HashSet::new();

    if parser.peek() == Some(b'}') {
        parser.pos += 1;
        parser.skip_ws();
        if parser.pos != parser.bytes.len() {
            return Err(SandboxError::Ipc("trailing data after JSON object".into()));
        }
        return Ok(out);
    }

    loop {
        parser.skip_ws();
        let key = parser.parse_string()?;
        if !seen.insert(key.clone()) {
            return Err(SandboxError::Ipc(format!("duplicate JSON key: {key}")));
        }
        parser.skip_ws();
        parser.expect_byte(b':')?;
        parser.skip_ws();
        let val = parser.parse_value()?;
        out.insert(key, val);
        parser.skip_ws();
        match parser.peek() {
            Some(b',') => {
                parser.pos += 1;
            }
            Some(b'}') => {
                parser.pos += 1;
                break;
            }
            _ => {
                return Err(SandboxError::Ipc(
                    "expected ',' or '}' in JSON object".into(),
                ));
            }
        }
    }

    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(SandboxError::Ipc("trailing data after JSON object".into()));
    }
    Ok(out)
}

/// Parses a flat JSON object containing strictly string values (`{"K":"V"}`).
pub(crate) fn parse_string_map(input: &str) -> Result<BTreeMap<String, String>> {
    let parsed = parse_flat_json_object(input, MAX_WIRE_JSON_BYTES)?;
    let mut out = BTreeMap::new();
    for (k, v) in parsed {
        match v {
            JsonValue::Str(s) => {
                out.insert(k, s);
            }
            _ => {
                return Err(SandboxError::Prompt(format!(
                    "expected string value for JSON key {k}"
                )));
            }
        }
    }
    Ok(out)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<()> {
        if self.peek() == Some(expected) {
            self.pos += 1;
            Ok(())
        } else {
            Err(SandboxError::Ipc(format!(
                "expected '{}' in JSON payload",
                expected as char
            )))
        }
    }

    fn parse_string(&mut self) -> Result<String> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    if self.pos >= self.bytes.len() {
                        return Err(SandboxError::Ipc("unterminated JSON escape".into()));
                    }
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err(SandboxError::Ipc(
                                        "unpaired UTF-16 high surrogate in JSON".into(),
                                    ));
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(SandboxError::Ipc(
                                        "invalid UTF-16 low surrogate in JSON".into(),
                                    ));
                                }
                                let combined = 0x10000
                                    + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                let ch = char::from_u32(combined).ok_or_else(|| {
                                    SandboxError::Ipc("invalid Unicode scalar in JSON".into())
                                })?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(SandboxError::Ipc(
                                    "unexpected UTF-16 low surrogate in JSON".into(),
                                ));
                            } else {
                                let ch = char::from_u32(code as u32).ok_or_else(|| {
                                    SandboxError::Ipc("invalid Unicode escape in JSON".into())
                                })?;
                                out.push(ch);
                            }
                        }
                        _ => {
                            return Err(SandboxError::Ipc(
                                "unsupported JSON escape sequence".into(),
                            ))
                        }
                    }
                }
                0x00..=0x1f => {
                    return Err(SandboxError::Ipc(
                        "unescaped control character in JSON string".into(),
                    ));
                }
                ascii if ascii < 0x80 => {
                    out.push(ascii as char);
                }
                _ => {
                    // Decode UTF-8 sequence starting at `self.pos - 1`.
                    let start = self.pos - 1;
                    let rest = std::str::from_utf8(&self.bytes[start..])
                        .map_err(|_| SandboxError::Ipc("invalid UTF-8 in JSON string".into()))?;
                    let ch = rest
                        .chars()
                        .next()
                        .ok_or_else(|| SandboxError::Ipc("empty UTF-8 char".into()))?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
        Err(SandboxError::Ipc("unterminated JSON string".into()))
    }

    fn parse_hex4(&mut self) -> Result<u16> {
        if self.pos + 4 > self.bytes.len() {
            return Err(SandboxError::Ipc("truncated \\uXXXX escape".into()));
        }
        let hex_slice = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| SandboxError::Ipc("non-UTF-8 hex escape".into()))?;
        self.pos += 4;
        u16::from_str_radix(hex_slice, 16)
            .map_err(|_| SandboxError::Ipc("invalid \\uXXXX hex escape".into()))
    }

    fn parse_value(&mut self) -> Result<JsonValue> {
        match self.peek() {
            Some(b'"') => self.parse_string().map(JsonValue::Str),
            Some(b't') => {
                self.consume_literal(b"true")?;
                Ok(JsonValue::Bool(true))
            }
            Some(b'f') => {
                self.consume_literal(b"false")?;
                Ok(JsonValue::Bool(false))
            }
            Some(b'n') => {
                self.consume_literal(b"null")?;
                Ok(JsonValue::Null)
            }
            Some(b'[') => self.parse_u64_array().map(JsonValue::U64Array),
            Some(b'0'..=b'9') => self.parse_u64().map(JsonValue::U64),
            _ => Err(SandboxError::Ipc("unsupported JSON value".into())),
        }
    }

    fn consume_literal(&mut self, lit: &[u8]) -> Result<()> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(SandboxError::Ipc("invalid JSON literal".into()))
        }
    }

    fn parse_u64(&mut self) -> Result<u64> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(SandboxError::Ipc(
                "expected unsigned integer in JSON".into(),
            ));
        }
        // Reject floats (`1.0`, `1e5`) and leading zeros (`01`).
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(SandboxError::Ipc(
                "floating-point numbers are forbidden".into(),
            ));
        }
        let digits = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| SandboxError::Ipc("invalid integer bytes".into()))?;
        if digits.len() > 1 && digits.starts_with('0') {
            return Err(SandboxError::Ipc(
                "leading zeros forbidden in JSON integer".into(),
            ));
        }
        digits
            .parse::<u64>()
            .map_err(|_| SandboxError::Ipc("JSON integer overflows u64".into()))
    }

    fn parse_u64_array(&mut self) -> Result<Vec<u64>> {
        self.expect_byte(b'[')?;
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(items);
        }
        loop {
            self.skip_ws();
            if items.len() >= 64 {
                return Err(SandboxError::Ipc("JSON array exceeds 64 items".into()));
            }
            items.push(self.parse_u64()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(SandboxError::Ipc(
                        "expected ',' or ']' in JSON integer array".into(),
                    ));
                }
            }
        }
        Ok(items)
    }
}
