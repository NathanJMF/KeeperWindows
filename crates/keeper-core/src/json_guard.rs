//! Strict JSON parser enforcing unique object keys, bounded nesting depth,
//! finite numbers, and rejection of trailing non-whitespace data.

use std::cell::RefCell;
use std::fmt;

use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use thiserror::Error;

use crate::escape_json_to_ascii;

/// Default maximum JSON nesting depth for protected result payloads (`result_delivery.py`).
pub const RESULT_MAX_DEPTH: usize = 24;
/// Maximum JSON nesting depth for request bodies (`canonical_request_json`).
pub const REQUEST_MAX_DEPTH: usize = 16;

/// Errors raised by strict JSON parsing and validation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum JsonGuardError {
    #[error("duplicate JSON object key: {0}")]
    DuplicateKey(String),
    #[error("JSON nesting depth exceeds maximum of {max_depth}")]
    MaxDepthExceeded { max_depth: usize },
    #[error("non-finite JSON number is not permitted")]
    NonFiniteNumber,
    #[error("trailing non-whitespace data after JSON value")]
    TrailingData,
    #[error("JSON input is not valid UTF-8")]
    InvalidUtf8,
    #[error("invalid JSON syntax: {0}")]
    Syntax(String),
}

struct StrictSeed<'a> {
    depth: usize,
    max_depth: usize,
    guard_err: &'a RefCell<Option<JsonGuardError>>,
}

impl<'a> StrictSeed<'a> {
    fn child(&self, next_depth: usize) -> Self {
        Self {
            depth: next_depth,
            max_depth: self.max_depth,
            guard_err: self.guard_err,
        }
    }

    fn record_error(&self, err: JsonGuardError) {
        let mut slot = self.guard_err.borrow_mut();
        if slot.is_none() {
            *slot = Some(err);
        }
    }
}

impl<'de, 'a> DeserializeSeed<'de> for StrictSeed<'a> {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de, 'a> Visitor<'de> for StrictSeed<'a> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a strict JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        Ok(Value::Number(v.into()))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if !v.is_finite() {
            self.record_error(JsonGuardError::NonFiniteNumber);
            return Err(de::Error::custom("non-finite JSON number"));
        }
        match Number::from_f64(v) {
            Some(num) => Ok(Value::Number(num)),
            None => {
                self.record_error(JsonGuardError::NonFiniteNumber);
                Err(de::Error::custom("non-finite JSON number"))
            }
        }
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
        Ok(Value::String(v))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let next_depth = self.depth + 1;
        if next_depth > self.max_depth {
            self.record_error(JsonGuardError::MaxDepthExceeded {
                max_depth: self.max_depth,
            });
            return Err(de::Error::custom("JSON nesting limit exceeded"));
        }
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(self.child(next_depth))? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let next_depth = self.depth + 1;
        if next_depth > self.max_depth {
            self.record_error(JsonGuardError::MaxDepthExceeded {
                max_depth: self.max_depth,
            });
            return Err(de::Error::custom("JSON nesting limit exceeded"));
        }
        let mut out = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if out.contains_key(&key) {
                self.record_error(JsonGuardError::DuplicateKey(key));
                return Err(de::Error::custom("duplicate JSON key"));
            }
            let value = map.next_value_seed(self.child(next_depth))?;
            out.insert(key, value);
        }
        Ok(Value::Object(out))
    }
}

/// Checks whether a `serde_json` parse error at `line`/`column` corresponds to a
/// non-finite token (`NaN`, `Infinity`, `-Infinity`, `+Infinity`, or overflowed float).
fn is_nonfinite_token_error(input: &str, err: &serde_json::Error) -> bool {
    let msg = err.to_string();
    if msg.contains("number out of range") {
        return true;
    }
    let line = err.line();
    let col = err.column();
    if line == 0 || col == 0 {
        return false;
    }
    let Some(line_str) = input.split('\n').nth(line - 1) else {
        return false;
    };
    let rest = line_str
        .chars()
        .skip(col.saturating_sub(1))
        .collect::<String>();
    let trimmed = rest.trim_start();
    trimmed.starts_with("NaN")
        || trimmed.starts_with("Infinity")
        || trimmed.starts_with("-Infinity")
        || trimmed.starts_with("+Infinity")
}

/// Parses JSON from UTF-8 text while rejecting duplicate keys at every nesting level,
/// container depths above `max_depth`, non-finite numbers (`NaN`/`Infinity`),
/// and trailing non-whitespace bytes.
pub fn parse_strict_json(input: &str, max_depth: usize) -> Result<Value, JsonGuardError> {
    let guard_err = RefCell::new(None);
    let mut de = serde_json::Deserializer::from_str(input);
    let seed = StrictSeed {
        depth: 0,
        max_depth,
        guard_err: &guard_err,
    };

    match seed.deserialize(&mut de) {
        Ok(value) => {
            if let Err(err) = de.end() {
                return Err(if err.to_string().contains("trailing characters") {
                    JsonGuardError::TrailingData
                } else {
                    JsonGuardError::Syntax(err.to_string())
                });
            }
            Ok(value)
        }
        Err(err) => {
            if let Some(captured) = guard_err.into_inner() {
                return Err(captured);
            }
            if err.is_syntax() && is_nonfinite_token_error(input, &err) {
                return Err(JsonGuardError::NonFiniteNumber);
            }
            if err.to_string().contains("trailing characters") {
                return Err(JsonGuardError::TrailingData);
            }
            Err(JsonGuardError::Syntax(err.to_string()))
        }
    }
}

/// Parses strict JSON from raw UTF-8 bytes.
pub fn parse_strict_json_bytes(input: &[u8], max_depth: usize) -> Result<Value, JsonGuardError> {
    let text = std::str::from_utf8(input).map_err(|_| JsonGuardError::InvalidUtf8)?;
    parse_strict_json(text, max_depth)
}

/// Parses strict JSON and requires the root value to be a JSON object.
pub fn parse_strict_object(
    input: &str,
    max_depth: usize,
) -> Result<Map<String, Value>, JsonGuardError> {
    match parse_strict_json(input, max_depth)? {
        Value::Object(map) => Ok(map),
        _ => Err(JsonGuardError::Syntax("expected a JSON object".to_owned())),
    }
}

/// Validates an already-constructed [`Value`] for maximum nesting depth and finite numbers.
pub fn validate_json_value(value: &Value, max_depth: usize) -> Result<(), JsonGuardError> {
    fn visit(value: &Value, depth: usize, max_depth: usize) -> Result<(), JsonGuardError> {
        match value {
            Value::Null | Value::Bool(_) | Value::String(_) => Ok(()),
            Value::Number(num) => {
                if let Some(f) = num.as_f64() {
                    if !f.is_finite() {
                        return Err(JsonGuardError::NonFiniteNumber);
                    }
                }
                Ok(())
            }
            Value::Array(items) => {
                let next = depth + 1;
                if next > max_depth {
                    return Err(JsonGuardError::MaxDepthExceeded { max_depth });
                }
                for item in items {
                    visit(item, next, max_depth)?;
                }
                Ok(())
            }
            Value::Object(map) => {
                let next = depth + 1;
                if next > max_depth {
                    return Err(JsonGuardError::MaxDepthExceeded { max_depth });
                }
                for item in map.values() {
                    visit(item, next, max_depth)?;
                }
                Ok(())
            }
        }
    }

    visit(value, 0, max_depth)
}

/// Serializes a [`Value`] to compact canonical UTF-8 JSON (keys sorted by `BTreeMap`).
pub fn canonical_json_utf8(value: &Value) -> Result<String, JsonGuardError> {
    // Reject any non-finite numbers before serializing.
    validate_json_value(value, usize::MAX / 2)?;
    serde_json::to_string(value).map_err(|err| JsonGuardError::Syntax(err.to_string()))
}

/// Serializes a [`Value`] to compact canonical ASCII JSON matching Python `_json()`.
pub fn canonical_json_ascii(value: &Value) -> Result<String, JsonGuardError> {
    let utf8 = canonical_json_utf8(value)?;
    Ok(escape_json_to_ascii(&utf8))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_duplicate_keys_at_every_nesting_level() {
        assert!(matches!(
            parse_strict_json(r#"{"a": 1, "a": 2}"#, RESULT_MAX_DEPTH),
            Err(JsonGuardError::DuplicateKey(k)) if k == "a"
        ));
        // Escaped duplicate key.
        assert!(matches!(
            parse_strict_json(r#"{"\u0061": 1, "a": 2}"#, RESULT_MAX_DEPTH),
            Err(JsonGuardError::DuplicateKey(k)) if k == "a"
        ));
        // Nested inside array and object.
        assert!(matches!(
            parse_strict_json(r#"{"outer": [{"x": 1, "x": 2}]}"#, RESULT_MAX_DEPTH),
            Err(JsonGuardError::DuplicateKey(k)) if k == "x"
        ));
    }

    #[test]
    fn enforces_configurable_nesting_depth_including_depth_25_rejection() {
        let make_nested_objects = |depth: usize| -> String {
            let mut s = String::new();
            for _ in 0..depth {
                s.push_str(r#"{"k":"#);
            }
            s.push('1');
            for _ in 0..depth {
                s.push('}');
            }
            s
        };
        let make_nested_arrays = |depth: usize| -> String {
            format!("{}1{}", "[".repeat(depth), "]".repeat(depth))
        };

        assert!(parse_strict_json(&make_nested_objects(24), RESULT_MAX_DEPTH).is_ok());
        assert!(matches!(
            parse_strict_json(&make_nested_objects(25), RESULT_MAX_DEPTH),
            Err(JsonGuardError::MaxDepthExceeded { max_depth: 24 })
        ));
        assert!(parse_strict_json(&make_nested_arrays(24), RESULT_MAX_DEPTH).is_ok());
        assert!(matches!(
            parse_strict_json(&make_nested_arrays(25), RESULT_MAX_DEPTH),
            Err(JsonGuardError::MaxDepthExceeded { max_depth: 24 })
        ));
        // Empty container chain of depth 25 also rejected.
        let empty_25 = format!("{}{}", "[".repeat(25), "]".repeat(25));
        assert!(matches!(
            parse_strict_json(&empty_25, RESULT_MAX_DEPTH),
            Err(JsonGuardError::MaxDepthExceeded { max_depth: 24 })
        ));

        // Request depth limit 16.
        assert!(parse_strict_json(&make_nested_objects(16), REQUEST_MAX_DEPTH).is_ok());
        assert!(matches!(
            parse_strict_json(&make_nested_objects(17), REQUEST_MAX_DEPTH),
            Err(JsonGuardError::MaxDepthExceeded { max_depth: 16 })
        ));
    }

    #[test]
    fn rejects_nonfinite_numbers_and_trailing_bytes() {
        for bad in [
            r#"{"v": NaN}"#,
            r#"{"v": Infinity}"#,
            r#"{"v": -Infinity}"#,
            r#"{"v": 1e500}"#,
        ] {
            assert!(
                matches!(
                    parse_strict_json(bad, RESULT_MAX_DEPTH),
                    Err(JsonGuardError::NonFiniteNumber)
                ),
                "expected NonFiniteNumber for {bad}"
            );
        }

        for trailing in [r#"{"a":1}{"b":2}"#, r#"{"a":1} trailing"#, r#"123 456"#] {
            assert!(
                matches!(
                    parse_strict_json(trailing, RESULT_MAX_DEPTH),
                    Err(JsonGuardError::TrailingData)
                ),
                "expected TrailingData for {trailing}"
            );
        }

        // Trailing whitespace is valid JSON.
        assert!(parse_strict_json(" \n\t{\"b\": 2, \"a\": 1}\r\n ", RESULT_MAX_DEPTH).is_ok());
    }

    #[test]
    fn rejects_invalid_utf8_bytes() {
        assert!(matches!(
            parse_strict_json_bytes(&[0xff, 0xfe], RESULT_MAX_DEPTH),
            Err(JsonGuardError::InvalidUtf8)
        ));
    }

    #[test]
    fn canonical_ascii_json_sorts_keys_and_escapes_unicode() {
        let val = parse_strict_json(r#"{"z": "café", "a": 1}"#, RESULT_MAX_DEPTH).unwrap();
        assert_eq!(
            canonical_json_ascii(&val).unwrap(),
            r#"{"a":1,"z":"caf\u00e9"}"#
        );
    }
}
