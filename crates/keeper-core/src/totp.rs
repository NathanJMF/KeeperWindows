//! RFC 6238 TOTP generation, `otpauth://totp` URI parsing, KeePassXC `TOTP Settings`
//! support, and `Zeroizing` secret wrappers.

use std::fmt;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use data_encoding::{Specification, BASE32};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use thiserror::Error;
use url::Url;
use zeroize::Zeroizing;

/// Supported HMAC digest algorithms for RFC 6238 TOTP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TotpAlgorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

impl TotpAlgorithm {
    /// Canonical uppercase algorithm name.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }
}

impl fmt::Display for TotpAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Errors produced during TOTP parsing or code generation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum TotpError {
    #[error("empty TOTP secret")]
    EmptySecret,
    #[error("invalid Base32 TOTP secret")]
    InvalidBase32Secret,
    #[error("unsupported OTP URI; only otpauth://totp is supported")]
    UnsupportedOtpUri,
    #[error("missing secret in TOTP URI")]
    MissingSecretInUri,
    #[error("invalid TOTP {0}")]
    InvalidParameter(&'static str),
    #[error("unsupported TOTP algorithm")]
    UnsupportedAlgorithm,
    #[error("invalid TOTP timestamp")]
    InvalidTimestamp,
    #[error("invalid TOTP Settings")]
    InvalidTotpSettings,
    #[error("entry has no TOTP secret")]
    NoTotpSecret,
    #[error("invalid custom attribute name")]
    InvalidCustomAttributeName,
}

impl FromStr for TotpAlgorithm {
    type Err = TotpError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "SHA1" => Ok(Self::Sha1),
            "SHA256" => Ok(Self::Sha256),
            "SHA512" => Ok(Self::Sha512),
            _ => Err(TotpError::UnsupportedAlgorithm),
        }
    }
}

/// Parsed TOTP parameters with a `Zeroizing<String>` Base32 secret.
#[derive(Clone, PartialEq, Eq)]
pub struct TotpConfig {
    pub secret: Zeroizing<String>,
    pub digits: u32,
    pub period: u32,
    pub algorithm: TotpAlgorithm,
}

impl fmt::Debug for TotpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpConfig")
            .field("secret", &"[REDACTED]")
            .field("digits", &self.digits)
            .field("period", &self.period)
            .field("algorithm", &self.algorithm)
            .finish()
    }
}

fn permissive_base32_encoding() -> data_encoding::Encoding {
    let mut spec: Specification = BASE32.specification();
    spec.check_trailing_bits = false;
    spec.encoding().expect("valid Base32 specification")
}

/// Decodes a Base32 secret (ignoring spaces/hyphens, case-insensitive, optional trailing `=`),
/// returning key bytes wrapped in [`Zeroizing`].
pub fn decode_base32_secret(secret: &str) -> Result<Zeroizing<Vec<u8>>, TotpError> {
    let mut cleaned = Zeroizing::new(String::with_capacity(secret.len()));
    for ch in secret.trim().chars() {
        if ch == ' ' || ch == '-' {
            continue;
        }
        cleaned.push(ch.to_ascii_uppercase());
    }
    if cleaned.is_empty() {
        return Err(TotpError::InvalidBase32Secret);
    }

    // Require [A-Z2-7]+=* with at least one Base32 symbol before any padding.
    let mut seen_pad = false;
    let mut has_data = false;
    for byte in cleaned.bytes() {
        if byte == b'=' {
            seen_pad = true;
        } else if !seen_pad && (byte.is_ascii_uppercase() || (b'2'..=b'7').contains(&byte)) {
            has_data = true;
        } else {
            return Err(TotpError::InvalidBase32Secret);
        }
    }
    if !has_data {
        return Err(TotpError::InvalidBase32Secret);
    }

    let padded = if seen_pad {
        if !cleaned.len().is_multiple_of(8) {
            return Err(TotpError::InvalidBase32Secret);
        }
        cleaned
    } else {
        let pad_len = (8 - (cleaned.len() % 8)) % 8;
        let mut buf = cleaned;
        for _ in 0..pad_len {
            buf.push('=');
        }
        buf
    };

    let enc = permissive_base32_encoding();
    let key = enc
        .decode(padded.as_bytes())
        .map_err(|_| TotpError::InvalidBase32Secret)?;
    if key.is_empty() {
        return Err(TotpError::EmptySecret);
    }
    Ok(Zeroizing::new(key))
}

fn parse_int_param(
    value: &str,
    low: u32,
    high: u32,
    label: &'static str,
) -> Result<u32, TotpError> {
    let trimmed = value.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(TotpError::InvalidParameter(label));
    }
    let parsed: u32 = trimmed
        .parse()
        .map_err(|_| TotpError::InvalidParameter(label))?;
    if !(low..=high).contains(&parsed) {
        return Err(TotpError::InvalidParameter(label));
    }
    Ok(parsed)
}

/// Extracts the raw `secret` query parameter from an `otpauth://totp` URI,
/// returning `None` for non-URI values or malformed/non-TOTP URIs.
pub fn otp_uri_secret(otp_value: &str) -> Option<Zeroizing<String>> {
    let raw = otp_value.trim();
    if !raw.to_ascii_lowercase().starts_with("otpauth://") {
        return None;
    }
    let parsed = Url::parse(raw).ok()?;
    if !parsed.scheme().eq_ignore_ascii_case("otpauth") {
        return None;
    }
    let host = parsed.host_str()?;
    if !host.eq_ignore_ascii_case("totp")
        || parsed.port().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return None;
    }
    let mut secret: Option<Zeroizing<String>> = None;
    for (k, v) in parsed.query_pairs() {
        if k == "secret" {
            if secret.is_some() {
                return None;
            }
            let trimmed = v.trim();
            if trimmed.is_empty() {
                return None;
            }
            secret = Some(Zeroizing::new(trimmed.to_owned()));
        }
    }
    secret
}

/// Parses an `otpauth://totp` URI or raw Base32 secret into a [`TotpConfig`].
pub fn parse_totp_config(otp_value: &str) -> Result<TotpConfig, TotpError> {
    let raw = otp_value.trim();
    if raw.is_empty() {
        return Err(TotpError::EmptySecret);
    }

    if raw.to_ascii_lowercase().starts_with("otpauth://") || raw.contains("://") {
        let parsed = Url::parse(raw).map_err(|_| TotpError::UnsupportedOtpUri)?;
        if !parsed.scheme().eq_ignore_ascii_case("otpauth") {
            return Err(TotpError::UnsupportedOtpUri);
        }
        let host = parsed.host_str().ok_or(TotpError::UnsupportedOtpUri)?;
        if !host.eq_ignore_ascii_case("totp")
            || parsed.port().is_some()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
        {
            return Err(TotpError::UnsupportedOtpUri);
        }

        let mut secret: Option<Zeroizing<String>> = None;
        let mut digits_raw: Option<String> = None;
        let mut period_raw: Option<String> = None;
        let mut alg_raw: Option<String> = None;

        for (k, v) in parsed.query_pairs() {
            match k.as_ref() {
                "secret" => {
                    if secret.is_some() {
                        return Err(TotpError::MissingSecretInUri);
                    }
                    let trimmed = v.trim();
                    if trimmed.is_empty() {
                        return Err(TotpError::MissingSecretInUri);
                    }
                    secret = Some(Zeroizing::new(trimmed.to_owned()));
                }
                "digits" => {
                    if digits_raw.is_some() {
                        return Err(TotpError::InvalidParameter("digits"));
                    }
                    digits_raw = Some(v.into_owned());
                }
                "period" => {
                    if period_raw.is_some() {
                        return Err(TotpError::InvalidParameter("period"));
                    }
                    period_raw = Some(v.into_owned());
                }
                "algorithm" => {
                    if alg_raw.is_some() {
                        return Err(TotpError::InvalidParameter("algorithm"));
                    }
                    alg_raw = Some(v.into_owned());
                }
                _ => {}
            }
        }

        let secret = secret.ok_or(TotpError::MissingSecretInUri)?;
        let digits = match digits_raw {
            Some(d) => parse_int_param(&d, 6, 10, "digits")?,
            None => 6,
        };
        let period = match period_raw {
            Some(p) => parse_int_param(&p, 1, 300, "period")?,
            None => 30,
        };
        let algorithm = match alg_raw {
            Some(a) => TotpAlgorithm::from_str(&a)?,
            None => TotpAlgorithm::Sha1,
        };

        return Ok(TotpConfig {
            secret,
            digits,
            period,
            algorithm,
        });
    }

    Ok(TotpConfig {
        secret: Zeroizing::new(raw.to_owned()),
        digits: 6,
        period: 30,
        algorithm: TotpAlgorithm::Sha1,
    })
}

/// Parses KeePassXC's `TOTP Settings` format (`"period;digits"`, e.g. `"30;6"` or `"30;8"`).
pub fn parse_keepassxc_totp_settings(settings: &str) -> Result<(u32, u32), TotpError> {
    let trimmed = settings.trim();
    let mut parts = trimmed.split(';');
    let Some(period_str) = parts.next() else {
        return Err(TotpError::InvalidTotpSettings);
    };
    let Some(digits_str) = parts.next() else {
        return Err(TotpError::InvalidTotpSettings);
    };
    if parts.next().is_some() {
        return Err(TotpError::InvalidTotpSettings);
    }
    let period = parse_int_param(period_str, 1, 300, "period")?;
    let digits = parse_int_param(digits_str, 6, 10, "digits")?;
    Ok((period, digits))
}

fn current_unix_seconds() -> Result<u64, TotpError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| TotpError::InvalidTimestamp)
}

fn hmac_digest(algorithm: TotpAlgorithm, key: &[u8], msg: &[u8; 8]) -> Vec<u8> {
    match algorithm {
        TotpAlgorithm::Sha1 => {
            let mut mac = Hmac::<Sha1>::new_from_slice(key).expect("HMAC accepts any key length");
            mac.update(msg);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha256 => {
            let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
            mac.update(msg);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha512 => {
            let mut mac = Hmac::<Sha512>::new_from_slice(key).expect("HMAC accepts any key length");
            mac.update(msg);
            mac.finalize().into_bytes().to_vec()
        }
    }
}

/// Generates an RFC 6238 TOTP code for explicit parameters and Unix timestamp in seconds.
pub fn generate_totp(
    config: &TotpConfig,
    unix_timestamp_secs: u64,
) -> Result<Zeroizing<String>, TotpError> {
    if !(6..=10).contains(&config.digits) {
        return Err(TotpError::InvalidParameter("digits"));
    }
    if !(1..=300).contains(&config.period) {
        return Err(TotpError::InvalidParameter("period"));
    }
    let key = decode_base32_secret(&config.secret)?;
    let counter = unix_timestamp_secs / u64::from(config.period);
    let msg = counter.to_be_bytes();
    let digest = Zeroizing::new(hmac_digest(config.algorithm, &key, &msg));
    let offset = usize::from(digest[digest.len() - 1] & 0x0f);
    let binary = (u32::from(digest[offset] & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    let modulo = 10_u64.pow(config.digits);
    let code = u64::from(binary) % modulo;
    Ok(Zeroizing::new(format!(
        "{code:0width$}",
        width = config.digits as usize
    )))
}

/// Computes an RFC 6238 TOTP code from an `otpauth://totp` URI or raw Base32 secret.
///
/// When `now_unix_secs` is `None`, the current system clock is used.
pub fn compute_totp(
    otp_value: &str,
    now_unix_secs: Option<u64>,
) -> Result<Zeroizing<String>, TotpError> {
    let config = parse_totp_config(otp_value)?;
    let ts = match now_unix_secs {
        Some(t) => t,
        None => current_unix_seconds()?,
    };
    generate_totp(&config, ts)
}

/// Computes an RFC 6238 TOTP code from a floating-point timestamp, validating finiteness and `>= 0`.
pub fn compute_totp_f64(otp_value: &str, now_secs: f64) -> Result<Zeroizing<String>, TotpError> {
    if !now_secs.is_finite() || now_secs < 0.0 || now_secs >= (u64::MAX as f64) {
        return Err(TotpError::InvalidTimestamp);
    }
    compute_totp(otp_value, Some(now_secs as u64))
}

/// Resolves TOTP code and source secret/URI from KeePass entry attributes matching `totp.py:entry_totp`:
/// 1. `otp_attr` (standard `otp` attribute)
/// 2. `otp_prop` (`custom_properties["otp"]`)
/// 3. `totp_seed` (`custom_properties["TOTP Seed"]`) + optional `totp_settings` (`"period;digits"`)
pub fn entry_totp(
    otp_attr: Option<&str>,
    otp_prop: Option<&str>,
    totp_seed: Option<&str>,
    totp_settings: Option<&str>,
    now_unix_secs: Option<u64>,
) -> Result<(Zeroizing<String>, Zeroizing<String>), TotpError> {
    if let Some(val) = otp_attr.filter(|s| !s.trim().is_empty()) {
        let code = compute_totp(val, now_unix_secs)?;
        return Ok((code, Zeroizing::new(val.to_owned())));
    }
    if let Some(val) = otp_prop.filter(|s| !s.trim().is_empty()) {
        let code = compute_totp(val, now_unix_secs)?;
        return Ok((code, Zeroizing::new(val.to_owned())));
    }
    if let Some(seed) = totp_seed.filter(|s| !s.trim().is_empty()) {
        if let Some(settings) = totp_settings.filter(|s| !s.trim().is_empty()) {
            if !seed.trim().to_ascii_lowercase().starts_with("otpauth://") {
                let (period, digits) = parse_keepassxc_totp_settings(settings)?;
                let config = TotpConfig {
                    secret: Zeroizing::new(seed.to_owned()),
                    digits,
                    period,
                    algorithm: TotpAlgorithm::Sha1,
                };
                let ts = match now_unix_secs {
                    Some(t) => t,
                    None => current_unix_seconds()?,
                };
                let code = generate_totp(&config, ts)?;
                return Ok((code, Zeroizing::new(seed.to_owned())));
            }
        }
        let code = compute_totp(seed, now_unix_secs)?;
        return Ok((code, Zeroizing::new(seed.to_owned())));
    }
    Err(TotpError::NoTotpSecret)
}

/// Validates a KeePass custom attribute name for template substitution (`totp.py:entry_custom_attr`).
///
/// Rejects reserved TOTP attributes (`otp`, `TOTP Seed`, `TOTP Settings`) and names outside
/// `^[A-Za-z0-9_.-]{1,64}$`.
pub fn validate_custom_attr_name(name: &str) -> Result<(), TotpError> {
    if name.is_empty()
        || name.len() > 64
        || matches!(name, "otp" | "TOTP Seed" | "TOTP Settings")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(TotpError::InvalidCustomAttributeName);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc6238_appendix_b_vectors_pass_for_sha1_sha256_sha512() {
        let sha1_b32 = BASE32.encode(b"12345678901234567890");
        let sha256_b32 = BASE32.encode(b"12345678901234567890123456789012");
        let sha512_b32 =
            BASE32.encode(b"1234567890123456789012345678901234567890123456789012345678901234");

        let vectors: &[(u64, &str, &str, &str)] = &[
            (59, "sha1", &sha1_b32, "94287082"),
            (59, "sha256", &sha256_b32, "46119246"),
            (59, "sha512", &sha512_b32, "90693936"),
            (1_111_111_109, "sha1", &sha1_b32, "07081804"),
            (1_111_111_109, "sha256", &sha256_b32, "68084774"),
            (1_111_111_109, "sha512", &sha512_b32, "25091201"),
            (1_111_111_111, "sha1", &sha1_b32, "14050471"),
            (1_111_111_111, "sha256", &sha256_b32, "67062674"),
            (1_111_111_111, "sha512", &sha512_b32, "99943326"),
            (1_234_567_890, "sha1", &sha1_b32, "89005924"),
            (1_234_567_890, "sha256", &sha256_b32, "91819424"),
            (1_234_567_890, "sha512", &sha512_b32, "93441116"),
            (2_000_000_000, "sha1", &sha1_b32, "69279037"),
            (2_000_000_000, "sha256", &sha256_b32, "90698825"),
            (2_000_000_000, "sha512", &sha512_b32, "38618901"),
            (20_000_000_000, "sha1", &sha1_b32, "65353130"),
            (20_000_000_000, "sha256", &sha256_b32, "77737706"),
            (20_000_000_000, "sha512", &sha512_b32, "47863826"),
        ];

        for &(ts, alg, b32, expected) in vectors {
            let uri =
                format!("otpauth://totp/Test:user?secret={b32}&algorithm={alg}&digits=8&period=30");
            let code = compute_totp(&uri, Some(ts)).unwrap();
            assert_eq!(code.as_str(), expected, "ts={ts} alg={alg}");
        }
    }

    #[test]
    fn keepassxc_settings_and_unpadded_base32_and_ten_digits_work() {
        let sha1_b32 = BASE32.encode(b"12345678901234567890");
        let unpadded = sha1_b32.trim_end_matches('=');

        let (code, seed) = entry_totp(None, None, Some(unpadded), Some("30;8"), Some(59)).unwrap();
        assert_eq!(code.as_str(), "94287082");
        assert_eq!(seed.as_str(), unpadded);

        // Spaced/hyphenated lowercase Base32 and unpadded "MY" -> b"f".
        assert_eq!(
            compute_totp("MY", Some(59)).unwrap().as_str(),
            compute_totp("MY======", Some(59)).unwrap().as_str()
        );
        let spaced = "gezd gn bv gy3t qojq gezd gn bv gy3t qojq";
        let hyphenated = "GEZD-GNBV-GY3T-QOJQ-GEZD-GNBV-GY3T-QOJQ";
        assert_eq!(
            compute_totp(spaced, Some(59)).unwrap().as_str(),
            compute_totp(hyphenated, Some(59)).unwrap().as_str()
        );

        // 10-digit TOTP must not overflow u32.
        let uri10 = format!("otpauth://totp/Ex?secret={sha1_b32}&digits=10&period=60");
        let code10 = compute_totp(&uri10, Some(120)).unwrap();
        assert_eq!(code10.len(), 10);

        assert_eq!(otp_uri_secret(&uri10).unwrap().as_str(), sha1_b32);
        assert!(otp_uri_secret("RAWSECRET").is_none());
    }

    #[test]
    fn rejects_invalid_uris_secrets_timestamps_and_attr_names() {
        let valid_b32 = BASE32.encode(b"12345678901234567890");
        for bad in [
            "",
            "   ",
            "not-valid-base32!@#",
            "====",
            "A",
            "JBSWY3DP====",
            &format!("otpauth://hotp/Test?secret={valid_b32}&counter=1"),
            &format!("http://totp/Test?secret={valid_b32}"),
            "otpauth://totp/Test?digits=6",
            "otpauth://totp/Test?secret=",
            &format!("otpauth://totp/Test?secret={valid_b32}&secret={valid_b32}"),
            &format!("otpauth://totp/Test?secret={valid_b32}&digits=5"),
            &format!("otpauth://totp/Test?secret={valid_b32}&digits=11"),
            &format!("otpauth://totp/Test?secret={valid_b32}&digits=abc"),
            &format!("otpauth://totp/Test?secret={valid_b32}&period=0"),
            &format!("otpauth://totp/Test?secret={valid_b32}&period=301"),
            &format!("otpauth://totp/Test?secret={valid_b32}&algorithm=MD5"),
        ] {
            assert!(
                compute_totp(bad, Some(59)).is_err(),
                "expected error for {bad}"
            );
        }

        for bad_ts in [-1.0, -0.1, f64::NAN, f64::INFINITY] {
            assert!(compute_totp_f64(&valid_b32, bad_ts).is_err());
        }

        assert!(entry_totp(None, None, Some(&valid_b32), Some("bad"), Some(59)).is_err());
        assert!(matches!(
            entry_totp(None, None, None, None, Some(59)),
            Err(TotpError::NoTotpSecret)
        ));

        assert!(validate_custom_attr_name("api_key").is_ok());
        for bad_attr in ["", "bad name", "otp", "TOTP Seed", "TOTP Settings"] {
            assert!(validate_custom_attr_name(bad_attr).is_err());
        }
    }
}
