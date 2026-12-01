//! Secret variant generation and error-text scrubbing (`result_delivery.py`).

use std::collections::BTreeSet;
use std::sync::OnceLock;

use base64::engine::general_purpose::{
    STANDARD as B64_STANDARD, STANDARD_NO_PAD as B64_STANDARD_NO_PAD, URL_SAFE as B64_URL_SAFE,
    URL_SAFE_NO_PAD as B64_URL_SAFE_NO_PAD,
};
use base64::Engine;
use regex::Regex;
use zeroize::Zeroizing;

use crate::{escape_json_to_ascii, is_printable_char};

/// Default maximum length for scrubbed error text (`result_delivery.py:scrub_error_text`).
pub const DEFAULT_SCRUB_MAX_LEN: usize = 512;

fn ansi_osc_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)").unwrap())
}

fn ansi_csi_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\x1b\[[0-?]*[ -/]*[@-~]").unwrap())
}

fn pem_private_key_block_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        )
        .unwrap()
    })
}

fn pem_private_key_truncated_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*$").unwrap())
}

/// Redacts complete or truncated PEM private key blocks (matching Linux `ssh_transport.py`
/// `_PEM_BLOCK_RE` and `_PEM_TRUNCATED_RE`).
pub fn redact_pem_private_keys(text: &str) -> String {
    if !text.contains("PRIVATE KEY-----") {
        return text.to_owned();
    }
    let after_full = pem_private_key_block_regex().replace_all(text, "[REDACTED]");
    pem_private_key_truncated_regex()
        .replace_all(&after_full, "[REDACTED]")
        .into_owned()
}

/// Percent-encodes UTF-8 bytes matching Python's `urllib.parse.quote(value, safe="")`
/// (or `quote_plus` when `space_as_plus` is `true`).
fn percent_encode_utf8(value: &str, space_as_plus: bool) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(value.len());
    for &byte in value.as_bytes() {
        let unreserved = byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-' | b'~');
        if unreserved {
            out.push(byte as char);
        } else if space_as_plus && byte == b' ' {
            out.push('+');
        } else {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    out
}

/// Generates JSON-escaped inner string representation (`json.dumps(s, ensure_ascii=True)[1:-1]`).
fn json_escaped_inner(value: &str) -> String {
    let serialized = serde_json::to_string(value).unwrap_or_default();
    let ascii = escape_json_to_ascii(&serialized);
    ascii
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(&ascii)
        .to_owned()
}

/// Generates all encoded secret variants matching `result_delivery.py:_forbidden_variants`.
///
/// For each non-empty secret in `forbidden`:
/// - Always includes the raw secret string.
/// - Includes derived forms of length `>= 4`: JSON-escaped, percent-encoded (`quote` and
///   `quote_plus`), standard Base64, URL-safe Base64, lowercase hex, and uppercase hex.
///
/// Returns variants sorted longest-first inside [`Zeroizing`] wrappers.
pub fn forbidden_variants<I, S>(forbidden: I) -> Vec<Zeroizing<String>>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut set: BTreeSet<String> = BTreeSet::new();

    for item in forbidden {
        let value = item.as_ref();
        if value.is_empty() {
            continue;
        }
        set.insert(value.to_owned());

        let raw = value.as_bytes();
        let candidates = [
            json_escaped_inner(value),
            percent_encode_utf8(value, false),
            percent_encode_utf8(value, true),
            B64_STANDARD.encode(raw),
            B64_STANDARD_NO_PAD.encode(raw),
            B64_URL_SAFE.encode(raw),
            B64_URL_SAFE_NO_PAD.encode(raw),
            hex::encode(raw),
            hex::encode_upper(raw),
        ];

        for candidate in candidates {
            if candidate.len() >= 4 {
                set.insert(candidate);
            }
        }
    }

    let mut ordered: Vec<String> = set.into_iter().collect();
    ordered.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    ordered.into_iter().map(Zeroizing::new).collect()
}

fn strip_ansi_and_control(text: &str) -> String {
    let no_osc = ansi_osc_regex().replace_all(text, "");
    let no_csi = ansi_csi_regex().replace_all(&no_osc, "");
    let mut printable = String::with_capacity(no_csi.len());
    for ch in no_csi.chars() {
        if is_printable_char(ch) || matches!(ch, '\n' | '\t' | '\r') {
            printable.push(ch);
        }
    }
    printable
}

fn redact_variants<I, S>(text: String, forbidden: I) -> String
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let variants = forbidden_variants(forbidden);
    if variants.is_empty() {
        return text;
    }
    let mut alternation = String::new();
    for (idx, secret) in variants.iter().enumerate() {
        if idx > 0 {
            alternation.push('|');
        }
        alternation.push_str(&regex::escape(secret.as_str()));
    }
    match Regex::new(&alternation) {
        Ok(re) => re.replace_all(&text, "[REDACTED]").into_owned(),
        Err(_) => {
            // Fail-closed sequential longest-first redaction if alternation exceeds regex size limit.
            let mut acc = text;
            for secret in &variants {
                acc = acc.replace(secret.as_str(), "[REDACTED]");
            }
            acc
        }
    }
}

/// Strips ANSI OSC/CSI sequences and non-printable control characters, redacts every
/// secret variant longest-first with `[REDACTED]`, collapses whitespace, and bounds
/// output length to `max_len` characters (matching `result_delivery.py:scrub_error_text`).
pub fn scrub_error_text<I, S>(text: &str, forbidden: I, max_len: usize) -> String
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    if text.is_empty() {
        return String::new();
    }

    let printable = strip_ansi_and_control(text);
    let pem_redacted = redact_pem_private_keys(&printable);
    let redacted = redact_variants(pem_redacted, forbidden);

    let collapsed = redacted.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        return String::new();
    }

    let char_count = collapsed.chars().count();
    if char_count > max_len {
        if max_len <= 3 {
            return collapsed.chars().take(max_len).collect();
        }
        let mut truncated: String = collapsed.chars().take(max_len - 3).collect();
        truncated.push_str("...");
        return truncated;
    }

    collapsed
}

/// Strips ANSI CSI/OSC escape sequences and non-printable control characters and redacts all
/// encoded secret variants with `[REDACTED]` while PRESERVING `\n`, `\r`, `\t`, indentation,
/// and valid UTF-8/Unicode characters (no whitespace flattening).
///
/// Truncates cleanly on a UTF-8 character boundary to at most `max_bytes` UTF-8 bytes and
/// returns `(scrubbed, truncated)`.
pub fn scrub_multiline_output(raw: &str, secrets: &[&str], max_bytes: usize) -> (String, bool) {
    if raw.is_empty() {
        return (String::new(), false);
    }

    let printable = strip_ansi_and_control(raw);
    let pem_redacted = redact_pem_private_keys(&printable);
    let redacted = redact_variants(pem_redacted, secrets.iter().copied());

    if redacted.len() <= max_bytes {
        return (redacted, false);
    }

    let mut cut = 0usize;
    for (idx, ch) in redacted.char_indices() {
        let next = idx + ch.len_utf8();
        if next > max_bytes {
            break;
        }
        cut = next;
    }
    (redacted[..cut].to_owned(), true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forbidden_variants_generates_all_encodings_and_honors_len_threshold() {
        let secret = "p@ss w/rd\"1";
        let variants = forbidden_variants([secret, "ab"]);
        let as_strs: Vec<&str> = variants.iter().map(|z| z.as_str()).collect();

        // Raw secret always present (even short "ab").
        assert!(as_strs.contains(&secret));
        assert!(as_strs.contains(&"ab"));

        // Raw secret always present (even short "ab" or "!"), while derived encodings of len < 4
        // (such as hex "21" or percent-encoded "%21" for "!") are omitted; Base64 "IQ==" (len 4) is kept.
        let short = forbidden_variants(["!"]);
        let short_strs: Vec<&str> = short.iter().map(|z| z.as_str()).collect();
        assert_eq!(short_strs, vec!["IQ==", "!"]);

        // All encodings for `secret`:
        assert!(as_strs.contains(&r#"p@ss w/rd\"1"#)); // JSON-escaped
        assert!(as_strs.contains(&"p%40ss%20w%2Frd%221")); // percent-encoded
        assert!(as_strs.contains(&"p%40ss+w%2Frd%221")); // quote_plus
        assert!(as_strs.contains(&B64_STANDARD.encode(secret.as_bytes()).as_str()));
        assert!(as_strs.contains(&B64_URL_SAFE.encode(secret.as_bytes()).as_str()));
        assert!(as_strs.contains(&hex::encode(secret.as_bytes()).as_str()));
        assert!(as_strs.contains(&hex::encode_upper(secret.as_bytes()).as_str()));

        // Sorted longest-first.
        for pair in variants.windows(2) {
            assert!(pair[0].len() >= pair[1].len());
        }
    }

    #[test]
    fn scrub_error_text_strips_ansi_and_redacts_longest_first_and_bounds_len() {
        let secret = "s3cr3t/pw+?";
        let b64 = B64_STANDARD.encode(secret.as_bytes());
        let urlsafe = B64_URL_SAFE.encode(secret.as_bytes());
        let pct = "s3cr3t%2Fpw%2B%3F";
        let hex_lo = hex::encode(secret.as_bytes());
        let hex_hi = hex::encode_upper(secret.as_bytes());

        let dirty = format!(
            "\x1b]0;title\x07\x1b[31mError:\x1b[0m raw={secret}\n\tb64={b64} url={urlsafe} pct={pct} hex={hex_lo} HEX={hex_hi}\x00"
        );
        let scrubbed = scrub_error_text(&dirty, [secret], DEFAULT_SCRUB_MAX_LEN);

        assert!(!scrubbed.contains('\x1b'));
        assert!(!scrubbed.contains('\x07'));
        assert!(!scrubbed.contains("title"));
        for leaked in [secret, &b64, &urlsafe, pct, &hex_lo, &hex_hi] {
            assert!(!scrubbed.contains(leaked), "leaked variant: {leaked}");
        }
        assert_eq!(
            scrubbed,
            "Error: raw=[REDACTED] b64=[REDACTED] url=[REDACTED] pct=[REDACTED] hex=[REDACTED] HEX=[REDACTED]"
        );

        // Longest-first avoids partial "[REDACTED]123" leak when both "sec" and "sec123" exist.
        let ordered = scrub_error_text("leaked sec123 here", ["sec", "sec123"], 512);
        assert_eq!(ordered, "leaked [REDACTED] here");

        // Truncation behavior.
        let long = "token ".repeat(200);
        let bounded = scrub_error_text(&long, &[] as &[&str], 40);
        assert_eq!(bounded.chars().count(), 40);
        assert!(bounded.ends_with("..."));
        assert_eq!(scrub_error_text("hello", &[] as &[&str], 3), "hel");
    }

    #[test]
    fn scrub_multiline_output_preserves_formatting_unicode_redacts_and_truncates_on_utf8_boundary()
    {
        let secret = "SuperS3cret!";
        let b64 = B64_STANDARD.encode(secret.as_bytes());
        let raw = format!(
            "\x1b]0;xterm\x07\x1b[32mline 1\x1b[0m\r\n\tindented: {secret}\n\tcafé 日本語 {b64}\x00\n"
        );
        let (out, truncated) = scrub_multiline_output(&raw, &[secret], 4096);
        assert!(!truncated);
        assert_eq!(
            out,
            "line 1\r\n\tindented: [REDACTED]\n\tcafé 日本語 [REDACTED]\n"
        );

        // UTF-8 boundary truncation must never panic or split multibyte chars.
        let (cut, is_trunc) = scrub_multiline_output("ab日本語", &[], 4);
        assert!(is_trunc);
        assert_eq!(cut, "ab"); // "日" takes 3 bytes (2+3=5 > 4)

        let (cut2, is_trunc2) = scrub_multiline_output("ab日本語", &[], 5);
        assert!(is_trunc2);
        assert_eq!(cut2, "ab日");

        let (empty, empty_trunc) = scrub_multiline_output("abc", &[], 0);
        assert!(empty_trunc);
        assert_eq!(empty, "");
    }
}
