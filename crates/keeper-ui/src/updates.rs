//! `installation.json` metadata persistence, GitHub Releases update checking, and
//! SHA-256-verified Windows MSI self-update launcher.
//!
//! Defaults strictly to the Windows upstream repository
//! `https://github.com/NathanJMF/KeeperWindows.git` (distinct from the Linux
//! `KeePassXCAgentAccess` upstream).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use http::{header, Request, StatusCode};
use http_body_util::{BodyExt, Empty};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use rustls::RootCertStore;
use rustls_pki_types::ServerName;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;

/// Canonical upstream Git repository for KeeperWindows.
pub const DEFAULT_UPSTREAM_REPO: &str = "https://github.com/NathanJMF/KeeperWindows.git";

/// Canonical upstream GitHub Releases page for KeeperWindows.
pub const DEFAULT_RELEASE_FEED_URL: &str =
    "https://github.com/NathanJMF/KeeperWindows/releases/latest";

/// Canonical GitHub Releases API endpoint for KeeperWindows.
pub const DEFAULT_RELEASES_API_URL: &str =
    "https://api.github.com/repos/NathanJMF/KeeperWindows/releases/latest";

/// Metadata filename stored inside the Keeper data directory.
pub const INSTALLATION_METADATA_FILENAME: &str = "installation.json";

/// Current schema version for `installation.json`.
pub const INSTALLATION_SCHEMA_VERSION: u32 = 1;

const LINUX_UPSTREAM_MARKER: &str = "KeePassXCAgentAccess";
const MAX_API_RESPONSE_BYTES: usize = 2 * 1024 * 1024; // 2 MiB
const MAX_MSI_DOWNLOAD_BYTES: usize = 200 * 1024 * 1024; // 200 MiB
const MIN_MSI_BYTES: usize = 512;
const MAX_REDIRECTS: usize = 5;
const API_TIMEOUT: Duration = Duration::from_secs(20);
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(120);
/// OLE Compound Document magic header required on every valid Windows `.msi` package.
const MSI_OLE_MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

/// Release channel tracked by this KeeperWindows installation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateChannel {
    #[default]
    Stable,
    Beta,
}

/// How KeeperWindows was provisioned on this machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstallMethod {
    #[default]
    Msi,
    Winget,
    Portable,
    Cargo,
}

/// Persistent installation record saved to `<data_dir>/installation.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InstallationMetadata {
    pub version: u32,
    pub install_id: String,
    pub installed_version: String,
    pub repository_url: String,
    pub release_feed_url: String,
    pub channel: UpdateChannel,
    pub install_method: InstallMethod,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_dir: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_checked_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_known_version: Option<String>,
}

impl Default for InstallationMetadata {
    fn default() -> Self {
        Self {
            version: INSTALLATION_SCHEMA_VERSION,
            install_id: String::new(),
            installed_version: env!("CARGO_PKG_VERSION").to_owned(),
            repository_url: DEFAULT_UPSTREAM_REPO.to_owned(),
            release_feed_url: DEFAULT_RELEASE_FEED_URL.to_owned(),
            channel: UpdateChannel::Stable,
            install_method: InstallMethod::Msi,
            install_dir: None,
            last_checked_at: None,
            latest_known_version: None,
        }
    }
}

impl InstallationMetadata {
    /// Constructs default metadata for a given `install_id` and optional installation folder.
    pub fn new(install_id: impl Into<String>, install_dir: Option<String>) -> Self {
        Self {
            install_id: install_id.into(),
            install_dir,
            ..Self::default()
        }
    }

    /// Validates schema invariants and rejects non-Windows upstream URLs (`KeePassXCAgentAccess`).
    pub fn validate(&self) -> Result<(), UpdateError> {
        if self.version != INSTALLATION_SCHEMA_VERSION {
            return Err(UpdateError::Validation(format!(
                "Unsupported installation.json schema version {}",
                self.version
            )));
        }
        if self.install_id.trim().is_empty() {
            return Err(UpdateError::Validation(
                "install_id must not be empty.".to_owned(),
            ));
        }
        if !self.repository_url.starts_with("https://") {
            return Err(UpdateError::Validation(
                "repository_url must use https://.".to_owned(),
            ));
        }
        if !self.release_feed_url.starts_with("https://") {
            return Err(UpdateError::Validation(
                "release_feed_url must use https://.".to_owned(),
            ));
        }
        if self.repository_url.contains(LINUX_UPSTREAM_MARKER)
            || self.release_feed_url.contains(LINUX_UPSTREAM_MARKER)
        {
            return Err(UpdateError::Validation(
                "KeeperWindows installation metadata must not target the Linux KeePassXCAgentAccess repository."
                    .to_owned(),
            ));
        }
        Ok(())
    }
}

/// Errors produced while reading, validating, checking, or applying updates.
#[derive(Debug, Error)]
pub enum UpdateError {
    #[error("Update validation failed: {0}")]
    Validation(String),
    #[error("Update network error: {0}")]
    Network(String),
    #[error("Installation metadata I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Invalid installation or release JSON: {0}")]
    Json(#[from] serde_json::Error),
}

/// Parsed upstream release metadata used by [`evaluate_update_non_destructive`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseAdvisory {
    pub version: String,
    pub tag: String,
    pub release_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub msi_download_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub msi_asset_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksums_url: Option<String>,
}

/// Outcome of a read-only / non-destructive update check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateStatus {
    UpToDate,
    UpdateAvailable,
    AheadOfRelease,
    CheckSkipped { reason: String },
}

/// Structured update check result presented to the UI or diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateCheckOutcome {
    pub current_version: String,
    pub latest_version: Option<String>,
    pub status: UpdateStatus,
    pub repository_url: String,
    pub release_url: String,
    pub checked_at: i64,
    /// Always `true` for check operations (checking never modifies installed binaries).
    pub non_destructive: bool,
    pub notes: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub msi_download_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub msi_sha256: Option<String>,
}

/// Result returned after downloading, verifying, and launching a Windows MSI update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateApplyOutcome {
    pub started: bool,
    pub downloaded_path: String,
    pub sha256: String,
    pub message: String,
}

/// Validates that an initial update API or release asset URL strictly targets the
/// `NathanJMF/KeeperWindows` GitHub repository over HTTPS (never arbitrary `githubusercontent.com`
/// URLs from other repositories).
pub fn validate_trusted_update_url(raw: &str) -> Result<Url, UpdateError> {
    validate_update_url_with_mode(raw, false)
}

fn validate_trusted_redirect_url(raw: &str) -> Result<Url, UpdateError> {
    validate_update_url_with_mode(raw, true)
}

fn validate_update_url_with_mode(raw: &str, allow_cdn_redirect: bool) -> Result<Url, UpdateError> {
    if raw.contains(LINUX_UPSTREAM_MARKER) {
        return Err(UpdateError::Validation(
            "Update URL must belong to KeeperWindows, not KeePassXCAgentAccess.".to_owned(),
        ));
    }
    let parsed = Url::parse(raw)
        .map_err(|_| UpdateError::Validation("Update URL is not a valid URL.".to_owned()))?;
    if parsed.scheme() != "https" {
        return Err(UpdateError::Validation(
            "Update URL must use https://.".to_owned(),
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(UpdateError::Validation(
            "Update URL must not contain embedded credentials.".to_owned(),
        ));
    }
    let host = parsed
        .host_str()
        .map(|h| h.to_ascii_lowercase())
        .ok_or_else(|| UpdateError::Validation("Update URL is missing a hostname.".to_owned()))?;
    let path = parsed.path();

    let trusted = match host.as_str() {
        "api.github.com" => path.starts_with("/repos/NathanJMF/KeeperWindows/"),
        "github.com" => path.starts_with("/NathanJMF/KeeperWindows/"),
        "objects.githubusercontent.com"
        | "release-assets.githubusercontent.com"
        | "github-releases.githubusercontent.com" => allow_cdn_redirect,
        _ => false,
    };
    if !trusted {
        return Err(UpdateError::Validation(format!(
            "Untrusted update download origin '{host}'."
        )));
    }
    Ok(parsed)
}

fn normalize_sha256_hex(raw: &str) -> Option<String> {
    let stripped = raw
        .trim()
        .strip_prefix("sha256:")
        .or_else(|| raw.trim().strip_prefix("SHA256:"))
        .unwrap_or(raw.trim());
    if stripped.len() == 64 && stripped.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(stripped.to_ascii_lowercase())
    } else {
        None
    }
}

/// Parses a `SHA256SUMS.txt` file and returns the lowercase 64-hex digest matching `asset_name`.
pub fn parse_sha256sums_for_asset(sums_text: &str, asset_name: &str) -> Option<String> {
    let target = asset_name.trim();
    if target.is_empty() {
        return None;
    }
    for line in sums_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(hash_token) = parts.next() else {
            continue;
        };
        let Some(file_token) = parts.next() else {
            continue;
        };
        let file_clean = file_token
            .trim_start_matches('*')
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(file_token);
        if file_clean.eq_ignore_ascii_case(target) {
            if let Some(hex_digest) = normalize_sha256_hex(hash_token) {
                return Some(hex_digest);
            }
        }
    }
    None
}

/// Validates MSI file size, OLE Compound Document header, and mandatory SHA-256 digest.
///
/// Fails closed if `expected_sha256` is missing, malformed, or does not match the downloaded bytes.
/// Returns the verified lowercase SHA-256 hex digest on success.
pub fn verify_msi_payload(bytes: &[u8], expected_sha256: &str) -> Result<String, UpdateError> {
    let expected = normalize_sha256_hex(expected_sha256).ok_or_else(|| {
        UpdateError::Validation(
            "A valid 64-character SHA-256 checksum is required before installing an update."
                .to_owned(),
        )
    })?;
    if bytes.len() < MIN_MSI_BYTES {
        return Err(UpdateError::Validation(
            "Downloaded MSI package is unexpectedly small.".to_owned(),
        ));
    }
    if bytes.len() > MAX_MSI_DOWNLOAD_BYTES {
        return Err(UpdateError::Validation(
            "Downloaded MSI package exceeds maximum permitted size.".to_owned(),
        ));
    }
    if bytes.get(..MSI_OLE_MAGIC.len()) != Some(MSI_OLE_MAGIC.as_slice()) {
        return Err(UpdateError::Validation(
            "Downloaded file is not a valid Windows MSI package (OLE header mismatch).".to_owned(),
        ));
    }
    let computed = hex::encode(Sha256::digest(bytes));
    if computed != expected {
        return Err(UpdateError::Validation(format!(
            "Downloaded MSI SHA-256 mismatch (expected {expected}, got {computed})."
        )));
    }
    Ok(computed)
}

/// Parses a GitHub Releases API JSON response (`/releases/latest`) into [`ReleaseAdvisory`].
pub fn parse_github_release_advisory(raw_json: &str) -> Result<ReleaseAdvisory, UpdateError> {
    #[derive(Deserialize)]
    struct RawAsset {
        name: String,
        browser_download_url: String,
        #[serde(default)]
        digest: Option<String>,
    }
    #[derive(Deserialize)]
    struct RawRelease {
        tag_name: String,
        html_url: String,
        #[serde(default)]
        published_at: Option<String>,
        #[serde(default)]
        assets: Vec<RawAsset>,
    }

    let raw: RawRelease = serde_json::from_str(raw_json)?;
    if !raw.html_url.starts_with("https://") {
        return Err(UpdateError::Validation(
            "Release html_url must use https://.".to_owned(),
        ));
    }
    if raw.html_url.contains(LINUX_UPSTREAM_MARKER) {
        return Err(UpdateError::Validation(
            "Release html_url must belong to KeeperWindows, not KeePassXCAgentAccess.".to_owned(),
        ));
    }
    let version = normalize_version_tag(&raw.tag_name).ok_or_else(|| {
        UpdateError::Validation(format!("Invalid semantic release tag '{}'.", raw.tag_name))
    })?;

    let msi_asset = raw
        .assets
        .iter()
        .find(|a| {
            let lower = a.name.to_ascii_lowercase();
            lower.ends_with(".msi") && lower.contains("x64")
        })
        .or_else(|| {
            raw.assets
                .iter()
                .find(|a| a.name.to_ascii_lowercase().ends_with(".msi"))
        });

    let (msi_download_url, msi_asset_name, sha256) = if let Some(asset) = msi_asset {
        validate_trusted_update_url(&asset.browser_download_url)?;
        (
            Some(asset.browser_download_url.clone()),
            Some(asset.name.clone()),
            asset.digest.as_deref().and_then(normalize_sha256_hex),
        )
    } else {
        (None, None, None)
    };

    let checksums_url = raw
        .assets
        .iter()
        .find(|a| {
            let lower = a.name.to_ascii_lowercase();
            lower == "sha256sums.txt" || lower == "sha256sums"
        })
        .and_then(|a| {
            validate_trusted_update_url(&a.browser_download_url)
                .ok()
                .map(|_| a.browser_download_url.clone())
        });

    Ok(ReleaseAdvisory {
        version,
        tag: raw.tag_name,
        release_url: raw.html_url,
        sha256,
        published_at: raw.published_at,
        msi_download_url,
        msi_asset_name,
        checksums_url,
    })
}

fn build_tls_config() -> Result<Arc<rustls::ClientConfig>, UpdateError> {
    let mut roots = RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        let _ = roots.add(cert);
    }
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

async fn https_get_trusted(
    initial_url: &str,
    accept: &str,
    max_bytes: usize,
    timeout: Duration,
) -> Result<Vec<u8>, UpdateError> {
    let mut current = validate_trusted_update_url(initial_url)?;
    let tls_cfg = build_tls_config()?;
    let user_agent = format!("KeeperWindows/{}", env!("CARGO_PKG_VERSION"));

    for _hop in 0..=MAX_REDIRECTS {
        let host = current
            .host_str()
            .ok_or_else(|| UpdateError::Validation("Missing hostname in update URL.".to_owned()))?
            .to_owned();
        let port = current.port_or_known_default().unwrap_or(443);
        let path_and_query = match current.query() {
            Some(q) => format!("{}?{q}", current.path()),
            None => current.path().to_owned(),
        };

        let tcp = tokio::time::timeout(timeout, TcpStream::connect((host.as_str(), port)))
            .await
            .map_err(|_| UpdateError::Network("Timed out connecting to GitHub.".to_owned()))?
            .map_err(|e| UpdateError::Network(format!("TCP connection failed: {e}")))?;

        let server_name = ServerName::try_from(host.clone())
            .map_err(|_| UpdateError::Validation(format!("Invalid TLS server name '{host}'.")))?;
        let connector = TlsConnector::from(Arc::clone(&tls_cfg));
        let tls_stream = tokio::time::timeout(timeout, connector.connect(server_name, tcp))
            .await
            .map_err(|_| UpdateError::Network("TLS handshake timed out.".to_owned()))?
            .map_err(|e| UpdateError::Network(format!("TLS handshake failed: {e}")))?;

        let io = TokioIo::new(tls_stream);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| UpdateError::Network(format!("HTTP handshake failed: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let req = Request::builder()
            .method("GET")
            .uri(path_and_query)
            .header(header::HOST, &host)
            .header(header::USER_AGENT, &user_agent)
            .header(header::ACCEPT, accept)
            .header(header::CONNECTION, "close")
            .body(Empty::<Bytes>::new())
            .map_err(|e| UpdateError::Network(format!("Failed to build request: {e}")))?;

        let resp = tokio::time::timeout(timeout, sender.send_request(req))
            .await
            .map_err(|_| UpdateError::Network("Update request timed out.".to_owned()))?
            .map_err(|e| UpdateError::Network(format!("Update request failed: {e}")))?;

        let status = resp.status();
        if matches!(
            status,
            StatusCode::MOVED_PERMANENTLY
                | StatusCode::FOUND
                | StatusCode::SEE_OTHER
                | StatusCode::TEMPORARY_REDIRECT
                | StatusCode::PERMANENT_REDIRECT
        ) {
            let location = resp
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| {
                    UpdateError::Network("Redirect response missing Location header.".to_owned())
                })?;
            let resolved = current
                .join(location)
                .map_err(|_| UpdateError::Validation("Invalid redirect URL.".to_owned()))?;
            current = validate_trusted_redirect_url(resolved.as_str())?;
            continue;
        }

        if status == StatusCode::NOT_FOUND {
            return Err(UpdateError::Network(
                "No published GitHub release was found yet for KeeperWindows.".to_owned(),
            ));
        }
        if !status.is_success() {
            return Err(UpdateError::Network(format!(
                "GitHub returned HTTP {}.",
                status.as_u16()
            )));
        }

        let mut body = resp.into_body();
        let mut out = Vec::new();
        while let Some(frame_res) = tokio::time::timeout(timeout, body.frame())
            .await
            .map_err(|_| UpdateError::Network("Timed out reading update payload.".to_owned()))?
        {
            let frame = frame_res
                .map_err(|e| UpdateError::Network(format!("Failed reading update payload: {e}")))?;
            if let Some(chunk) = frame.data_ref() {
                if out.len().saturating_add(chunk.len()) > max_bytes {
                    return Err(UpdateError::Validation(
                        "Update download exceeded maximum permitted size.".to_owned(),
                    ));
                }
                out.extend_from_slice(chunk);
            }
        }
        return Ok(out);
    }

    Err(UpdateError::Network(
        "Update download exceeded maximum redirect limit.".to_owned(),
    ))
}

/// Queries GitHub Releases (`/releases/latest`) over TLS and enriches the MSI SHA-256 digest
/// from `SHA256SUMS.txt` if present.
pub async fn fetch_latest_release_advisory(api_url: &str) -> Result<ReleaseAdvisory, UpdateError> {
    let raw_bytes = https_get_trusted(
        api_url,
        "application/vnd.github+json",
        MAX_API_RESPONSE_BYTES,
        API_TIMEOUT,
    )
    .await?;
    let raw_text = String::from_utf8(raw_bytes)
        .map_err(|_| UpdateError::Validation("Release API response was not UTF-8.".to_owned()))?;
    let mut advisory = parse_github_release_advisory(&raw_text)?;

    if advisory.sha256.is_none() {
        if let (Some(sums_url), Some(asset_name)) = (
            advisory.checksums_url.as_deref(),
            advisory.msi_asset_name.as_deref(),
        ) {
            if let Ok(sums_bytes) =
                https_get_trusted(sums_url, "text/plain", 256 * 1024, API_TIMEOUT).await
            {
                if let Ok(sums_text) = String::from_utf8(sums_bytes) {
                    advisory.sha256 = parse_sha256sums_for_asset(&sums_text, asset_name);
                }
            }
        }
    }

    Ok(advisory)
}

/// Downloads a KeeperWindows `.msi` release from a validated GitHub repository URL, verifies its
/// MSI OLE header and mandatory SHA-256 checksum (failing closed on missing/mismatched digest),
/// stores it in an owner-restricted `<data_dir>/updates/` directory, and launches
/// `msiexec.exe /i <path> /passive` on Windows.
pub async fn download_and_launch_msi_update(
    data_dir: &Path,
    msi_url: &str,
    expected_sha256: &str,
) -> Result<UpdateApplyOutcome, UpdateError> {
    validate_trusted_update_url(msi_url)?;
    let _ = normalize_sha256_hex(expected_sha256).ok_or_else(|| {
        UpdateError::Validation(
            "A verified SHA-256 checksum is required before downloading an update.".to_owned(),
        )
    })?;
    let bytes = https_get_trusted(
        msi_url,
        "application/octet-stream",
        MAX_MSI_DOWNLOAD_BYTES,
        DOWNLOAD_TIMEOUT,
    )
    .await?;
    let verified_sha256 = verify_msi_payload(&bytes, expected_sha256)?;

    let updates_dir = data_dir.join("updates");
    fs::create_dir_all(&updates_dir)?;
    let _ = keeper_win_sandbox::restrict_path_to_owner(&updates_dir);

    let msi_path = updates_dir.join(format!(
        "KeeperWindows-update-{}.msi",
        &verified_sha256[..12]
    ));
    let tmp_path = updates_dir.join(format!(".KeeperWindows-update-{}.tmp", std::process::id()));
    {
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp_path)?;
        f.write_all(&bytes)?;
        f.sync_all()?;
    }
    let _ = keeper_win_sandbox::restrict_path_to_owner(&tmp_path);
    if msi_path.exists() {
        let _ = fs::remove_file(&msi_path);
    }
    if let Err(err) = fs::rename(&tmp_path, &msi_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    let _ = keeper_win_sandbox::restrict_path_to_owner(&msi_path);

    let path_str = msi_path.to_string_lossy().into_owned();

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
        let msiexec = Path::new(&system_root).join("System32").join("msiexec.exe");
        std::process::Command::new(msiexec)
            .arg("/i")
            .arg(&msi_path)
            .arg("/passive")
            .creation_flags(CREATE_NEW_PROCESS_GROUP)
            .spawn()?;
        Ok(UpdateApplyOutcome {
            started: true,
            downloaded_path: path_str,
            sha256: verified_sha256,
            message: "Verified MSI downloaded and Windows Installer started. Follow the UAC prompt to complete the upgrade.".to_owned(),
        })
    }

    #[cfg(not(windows))]
    {
        Ok(UpdateApplyOutcome {
            started: false,
            downloaded_path: path_str,
            sha256: verified_sha256,
            message:
                "Verified MSI downloaded (Windows Installer launch is only available on Windows)."
                    .to_owned(),
        })
    }
}

/// Evaluates whether a newer upstream release exists without touching installed binaries.
///
/// Returns an updated copy of [`InstallationMetadata`] (updating only `last_checked_at` and
/// `latest_known_version`) alongside an [`UpdateCheckOutcome`] with `non_destructive: true`.
pub fn evaluate_update_non_destructive(
    meta: &InstallationMetadata,
    advisory: Option<&ReleaseAdvisory>,
    now_secs: i64,
) -> Result<(InstallationMetadata, UpdateCheckOutcome), UpdateError> {
    meta.validate()?;
    let mut updated = meta.clone();
    updated.last_checked_at = Some(now_secs);

    let Some(adv) = advisory else {
        return Ok((
            updated,
            UpdateCheckOutcome {
                current_version: meta.installed_version.clone(),
                latest_version: meta.latest_known_version.clone(),
                status: UpdateStatus::CheckSkipped {
                    reason: "No release advisory queried (offline/deferred check).".to_owned(),
                },
                repository_url: meta.repository_url.clone(),
                release_url: meta.release_feed_url.clone(),
                checked_at: now_secs,
                non_destructive: true,
                notes: "Check completed non-destructively without modifying installation files."
                    .to_owned(),
                msi_download_url: None,
                msi_sha256: None,
            },
        ));
    };

    if !adv.release_url.starts_with("https://") || adv.release_url.contains(LINUX_UPSTREAM_MARKER) {
        return Err(UpdateError::Validation(
            "Release advisory URL failed KeeperWindows repository validation.".to_owned(),
        ));
    }

    let current = parse_semver(&meta.installed_version).ok_or_else(|| {
        UpdateError::Validation(format!(
            "Invalid installed version '{}'.",
            meta.installed_version
        ))
    })?;
    let latest = parse_semver(&adv.version).ok_or_else(|| {
        UpdateError::Validation(format!("Invalid advisory version '{}'.", adv.version))
    })?;

    updated.latest_known_version = Some(adv.version.clone());

    let (status, notes) = if latest > current {
        (
            UpdateStatus::UpdateAvailable,
            if adv.msi_download_url.is_some() {
                format!(
                    "KeeperWindows {} is available (installed {}). Click Download & Install Update to verify and launch the MSI.",
                    adv.version, meta.installed_version
                )
            } else {
                format!(
                    "KeeperWindows {} is available (installed {}). Download MSI from {}.",
                    adv.version, meta.installed_version, adv.release_url
                )
            },
        )
    } else if latest == current {
        (
            UpdateStatus::UpToDate,
            format!("KeeperWindows {} is up to date.", meta.installed_version),
        )
    } else {
        (
            UpdateStatus::AheadOfRelease,
            format!(
                "Installed build {} is newer than release {}.",
                meta.installed_version, adv.version
            ),
        )
    };

    Ok((
        updated,
        UpdateCheckOutcome {
            current_version: meta.installed_version.clone(),
            latest_version: Some(adv.version.clone()),
            status,
            repository_url: meta.repository_url.clone(),
            release_url: adv.release_url.clone(),
            checked_at: now_secs,
            non_destructive: true,
            notes,
            msi_download_url: adv.msi_download_url.clone(),
            msi_sha256: adv.sha256.clone(),
        },
    ))
}

/// Loads `<data_dir>/installation.json`, or creates and validates it if absent.
pub fn load_or_init_installation(
    data_dir: &Path,
    default_install_id: &str,
    default_install_dir: Option<&str>,
) -> Result<InstallationMetadata, UpdateError> {
    fs::create_dir_all(data_dir)?;
    let path = data_dir.join(INSTALLATION_METADATA_FILENAME);
    if path.exists() {
        let raw = fs::read_to_string(&path)?;
        let mut parsed: InstallationMetadata = serde_json::from_str(&raw)?;
        if parsed.install_id.trim().is_empty() {
            parsed.install_id = default_install_id.to_owned();
        }
        if parsed.install_dir.is_none() {
            parsed.install_dir = default_install_dir.map(str::to_owned);
        }
        let running_version = env!("CARGO_PKG_VERSION");
        let version_updated = parsed.installed_version != running_version;
        if version_updated {
            parsed.installed_version = running_version.to_owned();
        }
        parsed.validate()?;
        if version_updated {
            let _ = save_installation(data_dir, &parsed);
        }
        return Ok(parsed);
    }

    let fresh =
        InstallationMetadata::new(default_install_id, default_install_dir.map(str::to_owned));
    fresh.validate()?;
    save_installation(data_dir, &fresh)?;
    Ok(fresh)
}

/// Atomically persists `<data_dir>/installation.json` after schema validation.
pub fn save_installation(data_dir: &Path, meta: &InstallationMetadata) -> Result<(), UpdateError> {
    meta.validate()?;
    fs::create_dir_all(data_dir)?;
    let path = data_dir.join(INSTALLATION_METADATA_FILENAME);
    let tmp_path = data_dir.join(format!(
        ".{INSTALLATION_METADATA_FILENAME}.tmp.{}",
        std::process::id()
    ));
    let mut payload = serde_json::to_vec_pretty(meta)?;
    payload.push(b'\n');

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&tmp_path)?;
        f.write_all(&payload)?;
        f.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp_path)?;
        f.write_all(&payload)?;
        f.sync_all()?;
    }

    if let Err(err) = fs::rename(&tmp_path, &path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    Ok(())
}

fn normalize_version_tag(tag: &str) -> Option<String> {
    let trimmed = tag.trim().strip_prefix('v').unwrap_or(tag.trim());
    let _ = parse_semver(trimmed)?;
    Some(trimmed.to_owned())
}

fn parse_semver(raw: &str) -> Option<(u64, u64, u64)> {
    let core = raw.trim().split('-').next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn defaults_point_to_keeper_windows_git_not_linux_upstream() {
        let meta = InstallationMetadata::new("install-01", None);
        assert_eq!(meta.repository_url, DEFAULT_UPSTREAM_REPO);
        assert_eq!(
            meta.repository_url,
            "https://github.com/NathanJMF/KeeperWindows.git"
        );
        assert!(!meta.repository_url.contains("KeePassXCAgentAccess"));
        assert!(meta.validate().is_ok());

        let mut linux_polluted = meta.clone();
        linux_polluted.repository_url =
            "https://github.com/NathanJMF/KeePassXCAgentAccess.git".to_owned();
        assert!(linux_polluted.validate().is_err());
    }

    #[test]
    fn load_init_and_non_destructive_update_check() {
        let dir = tempdir().expect("tempdir");
        let loaded =
            load_or_init_installation(dir.path(), "win-inst-42", Some(r"C:\Program Files\Keeper"))
                .expect("init installation.json");
        assert!(dir.path().join("installation.json").is_file());
        assert_eq!(loaded.install_id, "win-inst-42");

        let advisory = parse_github_release_advisory(
            r#"{
                "tag_name":"v9.9.9",
                "html_url":"https://github.com/NathanJMF/KeeperWindows/releases/tag/v9.9.9",
                "published_at":"2026-11-28T00:00:00Z",
                "assets":[
                    {
                        "name":"KeeperWindows-9.9.9-x64.msi",
                        "browser_download_url":"https://github.com/NathanJMF/KeeperWindows/releases/download/v9.9.9/KeeperWindows-9.9.9-x64.msi",
                        "digest":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                    },
                    {
                        "name":"SHA256SUMS.txt",
                        "browser_download_url":"https://github.com/NathanJMF/KeeperWindows/releases/download/v9.9.9/SHA256SUMS.txt"
                    }
                ]
            }"#,
        )
        .expect("parse advisory");
        assert_eq!(
            advisory.msi_asset_name.as_deref(),
            Some("KeeperWindows-9.9.9-x64.msi")
        );
        assert_eq!(
            advisory.sha256.as_deref(),
            Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        );
        let (updated, outcome) =
            evaluate_update_non_destructive(&loaded, Some(&advisory), 1_764_346_000)
                .expect("evaluate update");
        assert!(outcome.non_destructive);
        assert_eq!(outcome.status, UpdateStatus::UpdateAvailable);
        assert_eq!(updated.latest_known_version.as_deref(), Some("9.9.9"));
        assert_eq!(updated.last_checked_at, Some(1_764_346_000));
        assert_eq!(updated.installed_version, loaded.installed_version);
        assert!(outcome.msi_download_url.is_some());
    }

    #[test]
    fn trusted_update_url_validation_rejects_untrusted_origins_and_http() {
        assert!(validate_trusted_update_url(DEFAULT_RELEASES_API_URL).is_ok());
        assert!(validate_trusted_update_url(
            "https://github.com/NathanJMF/KeeperWindows/releases/download/v0.2.0/KeeperWindows-0.2.0-x64.msi"
        )
        .is_ok());
        // Initial URLs must be pinned to NathanJMF/KeeperWindows, NOT arbitrary githubusercontent URLs.
        assert!(validate_trusted_update_url(
            "https://objects.githubusercontent.com/github-production-release-asset/123"
        )
        .is_err());
        assert!(validate_trusted_redirect_url(
            "https://objects.githubusercontent.com/github-production-release-asset/123"
        )
        .is_ok());
        assert!(
            validate_trusted_update_url("http://github.com/NathanJMF/KeeperWindows/a.msi").is_err()
        );
        assert!(validate_trusted_update_url("https://evil.example/KeeperWindows.msi").is_err());
        assert!(validate_trusted_update_url("https://github.com/other/repo/a.msi").is_err());
        assert!(validate_trusted_update_url(
            "https://github.com/NathanJMF/KeePassXCAgentAccess/releases/latest"
        )
        .is_err());
    }

    #[test]
    fn parse_sha256sums_and_verify_msi_payload_fail_closed() {
        let mut fake_msi = vec![0u8; 1024];
        fake_msi[..8].copy_from_slice(&MSI_OLE_MAGIC);
        let good_hash = hex::encode(Sha256::digest(&fake_msi));

        let sums = format!("# release checksums\n{good_hash}  dist/KeeperWindows-0.2.0-x64.msi\n");
        assert_eq!(
            parse_sha256sums_for_asset(&sums, "KeeperWindows-0.2.0-x64.msi").as_deref(),
            Some(good_hash.as_str())
        );

        assert_eq!(
            verify_msi_payload(&fake_msi, &good_hash).unwrap(),
            good_hash
        );
        // Missing/empty or mismatched checksum must fail closed.
        assert!(verify_msi_payload(&fake_msi, "").is_err());
        let wrong_hash = "f".repeat(64);
        assert!(verify_msi_payload(&fake_msi, &wrong_hash).is_err());

        // Non-MSI payload must fail closed even if hash matches.
        let bad_magic = vec![0x4D; 1024];
        let bad_magic_hash = hex::encode(Sha256::digest(&bad_magic));
        assert!(verify_msi_payload(&bad_magic, &bad_magic_hash).is_err());
    }
}
