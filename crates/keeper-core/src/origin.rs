//! Destination endpoint parser and canonical normalizer (`https://`, `tcp://`, `ssh://`).

use std::fmt;
use std::net::Ipv6Addr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Supported destination schemes in Keeper grants and actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scheme {
    Https,
    Ssh,
    Tcp,
}

impl Scheme {
    /// Lowercase scheme string.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Https => "https",
            Self::Ssh => "ssh",
            Self::Tcp => "tcp",
        }
    }

    /// Default port for `https` (443) and `ssh` (22); `None` for `tcp` which requires an explicit port.
    pub const fn default_port(&self) -> Option<u16> {
        match self {
            Self::Https => Some(443),
            Self::Ssh => Some(22),
            Self::Tcp => None,
        }
    }
}

impl fmt::Display for Scheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Errors produced when parsing or normalizing a [`Destination`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum OriginError {
    #[error("endpoint must be printable non-whitespace ASCII between 1 and 2048 characters")]
    InvalidCharacters,
    #[error("endpoint cannot contain query, fragment, or backslash characters")]
    ForbiddenCharacters,
    #[error("unsupported or disallowed endpoint scheme")]
    UnsupportedScheme,
    #[error("endpoint cannot contain userinfo or percent-encoded authority")]
    UserinfoOrEncodingForbidden,
    #[error("invalid endpoint authority or port")]
    InvalidAuthority,
    #[error("TCP endpoints require an explicit port")]
    MissingTcpPort,
    #[error("invalid endpoint host")]
    InvalidHost,
    #[error("non-root path is not permitted on this endpoint")]
    NonRootPath,
    #[error("invalid endpoint path")]
    InvalidPath,
}

/// Parsed and normalized remote endpoint (`scheme`, normalized `host`, explicit `port`, and `path`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Destination {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl Destination {
    /// Parses and normalizes an endpoint string permitting any of `allowed_schemes`.
    ///
    /// Matches `access_settings.py:Destination.parse`:
    /// - `https://`: defaults to port `443` and path `"/"`; allows non-`//` paths unless
    ///   [`Destination::parse_origin`] is used.
    /// - `ssh://`: defaults to port `22`, forbids non-root paths, normalizes `path` to `""`.
    /// - `tcp://`: requires explicit port `1..=65535`, forbids non-root paths, normalizes `path` to `""`.
    /// - Rejects userinfo (`@`), `%` in netloc, queries (`?`), fragments (`#`), and backslashes (`\`).
    pub fn parse(raw: &str, allowed_schemes: &[Scheme]) -> Result<Self, OriginError> {
        if raw.is_empty() || raw.len() > 2048 || !raw.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
            return Err(OriginError::InvalidCharacters);
        }
        if raw.contains('?') || raw.contains('#') || raw.contains('\\') {
            return Err(OriginError::ForbiddenCharacters);
        }

        let (scheme_str, after_scheme) = raw
            .split_once("://")
            .ok_or(OriginError::UnsupportedScheme)?;
        let scheme = match scheme_str.to_ascii_lowercase().as_str() {
            "https" => Scheme::Https,
            "ssh" => Scheme::Ssh,
            "tcp" => Scheme::Tcp,
            _ => return Err(OriginError::UnsupportedScheme),
        };
        if !allowed_schemes.contains(&scheme) {
            return Err(OriginError::UnsupportedScheme);
        }

        let (netloc, raw_path) = match after_scheme.find('/') {
            Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
            None => (after_scheme, ""),
        };
        if netloc.is_empty() {
            return Err(OriginError::InvalidAuthority);
        }
        if netloc.contains('@') || netloc.contains('%') {
            return Err(OriginError::UserinfoOrEncodingForbidden);
        }

        let (host, port) = parse_authority(netloc, scheme)?;

        let path = match scheme {
            Scheme::Ssh | Scheme::Tcp => {
                if !raw_path.is_empty() && raw_path != "/" {
                    return Err(OriginError::NonRootPath);
                }
                String::new()
            }
            Scheme::Https => {
                let p = if raw_path.is_empty() { "/" } else { raw_path };
                if p.starts_with("//") {
                    return Err(OriginError::InvalidPath);
                }
                p.to_owned()
            }
        };

        Ok(Self {
            scheme,
            host,
            port,
            path,
        })
    }

    /// Parses and normalizes an origin endpoint, requiring `https://` destinations to have path `"/"`.
    pub fn parse_origin(raw: &str, allowed_schemes: &[Scheme]) -> Result<Self, OriginError> {
        let dest = Self::parse(raw, allowed_schemes)?;
        if dest.scheme == Scheme::Https && dest.path != "/" {
            return Err(OriginError::NonRootPath);
        }
        Ok(dest)
    }

    /// Convenience parser for an `https://` origin (`path == "/"`).
    pub fn parse_https_origin(raw: &str) -> Result<Self, OriginError> {
        Self::parse_origin(raw, &[Scheme::Https])
    }

    /// Canonical normalized URL string with explicit port.
    ///
    /// - `https://`: `https://host:port/path` (with `[ipv6]` brackets for IPv6 hosts)
    /// - `ssh://` / `tcp://`: `scheme://host:port`
    pub fn url(&self) -> String {
        let authority_host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        match self.scheme {
            Scheme::Ssh | Scheme::Tcp => {
                format!("{}://{}:{}", self.scheme, authority_host, self.port)
            }
            Scheme::Https => format!(
                "{}://{}:{}{}",
                self.scheme, authority_host, self.port, self.path
            ),
        }
    }
}

impl fmt::Display for Destination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.url())
    }
}

fn parse_authority(netloc: &str, scheme: Scheme) -> Result<(String, u16), OriginError> {
    let (raw_host, port_opt) = if let Some(rest) = netloc.strip_prefix('[') {
        let (addr_part, after_bracket) =
            rest.split_once(']').ok_or(OriginError::InvalidAuthority)?;
        if addr_part.is_empty()
            || !addr_part
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return Err(OriginError::InvalidAuthority);
        }
        let port = if after_bracket.is_empty() {
            None
        } else if let Some(port_str) = after_bracket.strip_prefix(':') {
            Some(parse_port(port_str)?)
        } else {
            return Err(OriginError::InvalidAuthority);
        };
        let ip: Ipv6Addr = addr_part.parse().map_err(|_| OriginError::InvalidHost)?;
        (ip.to_string(), port)
    } else {
        let (host_part, port) = match netloc.split_once(':') {
            Some((h, port_str)) => (h, Some(parse_port(port_str)?)),
            None => (netloc, None),
        };
        if !is_valid_dns_or_ipv4_host(host_part) {
            return Err(OriginError::InvalidHost);
        }
        (host_part.to_ascii_lowercase(), port)
    };

    let port = match port_opt {
        Some(p) => p,
        None => scheme.default_port().ok_or(OriginError::MissingTcpPort)?,
    };
    Ok((raw_host, port))
}

fn parse_port(port_str: &str) -> Result<u16, OriginError> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(OriginError::InvalidAuthority);
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| OriginError::InvalidAuthority)?;
    if port == 0 {
        return Err(OriginError::InvalidAuthority);
    }
    Ok(port)
}

fn is_valid_dns_or_ipv4_host(host: &str) -> bool {
    if host.is_empty() {
        return false;
    }
    host.split('.').all(|label| {
        let bytes = label.as_bytes();
        !bytes.is_empty()
            && bytes[0].is_ascii_alphanumeric()
            && bytes[bytes.len() - 1].is_ascii_alphanumeric()
            && bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_normalizes_https_tcp_and_ssh() {
        let https =
            Destination::parse_origin("HTTPS://Api.Example.COM/", &[Scheme::Https]).unwrap();
        assert_eq!(https.url(), "https://api.example.com:443/");
        assert_eq!(https.port, 443);

        let https_port =
            Destination::parse_origin("https://example.com:8443", &[Scheme::Https]).unwrap();
        assert_eq!(https_port.url(), "https://example.com:8443/");

        let github_bare =
            Destination::parse_origin("https://github.com", &[Scheme::Https]).unwrap();
        let github_slash =
            Destination::parse_origin("https://github.com/", &[Scheme::Https]).unwrap();
        assert_eq!(github_bare, github_slash);
        assert_eq!(github_bare.url(), "https://github.com:443/");
        assert_eq!(
            Destination::parse_https_origin("https://github.com").unwrap(),
            Destination::parse_https_origin("https://github.com/").unwrap()
        );

        let ipv6 = Destination::parse_origin("https://[2001:0db8::1]/", &[Scheme::Https]).unwrap();
        assert_eq!(ipv6.url(), "https://[2001:db8::1]:443/");

        let ssh = Destination::parse_origin("ssh://bastion.internal", &[Scheme::Ssh]).unwrap();
        assert_eq!(ssh.port, 22);
        assert_eq!(ssh.url(), "ssh://bastion.internal:22");

        let ssh_root =
            Destination::parse_origin("ssh://bastion.internal:2222/", &[Scheme::Ssh]).unwrap();
        assert_eq!(ssh_root.url(), "ssh://bastion.internal:2222");

        let tcp = Destination::parse_origin("tcp://127.0.0.1:5432", &[Scheme::Tcp]).unwrap();
        assert_eq!(tcp.url(), "tcp://127.0.0.1:5432");
    }

    #[test]
    fn rejects_userinfo_query_fragment_missing_tcp_port_and_non_root_paths() {
        let all = &[Scheme::Https, Scheme::Ssh, Scheme::Tcp];
        for bad in [
            "https://user:pass@example.com/",
            "https://user@example.com/",
            "https://example.com/?q=1",
            "https://example.com/#frag",
            "https://example.com\\path",
            "https://example.com//double",
            "https://example.com:0/",
            "https://example.com:65536/",
            "https://example.com:/",
            "https://[fe80::1%25eth0]/",
            "tcp://127.0.0.1",
            "tcp://127.0.0.1:5432/path",
            "ssh://host.example/etc/passwd",
            "http://example.com/",
            "https://example.com/sub/path",
        ] {
            assert!(
                Destination::parse_origin(bad, all).is_err(),
                "expected origin rejection for {bad}"
            );
        }

        // Destination::parse permits non-double-slash paths for HTTPS action URLs.
        let action_url =
            Destination::parse("https://example.com/v2/check", &[Scheme::Https]).unwrap();
        assert_eq!(action_url.url(), "https://example.com:443/v2/check");
    }
}
